// .vxbackup v1 container — see docs/06-backup-format.md (decryptable WITHOUT this app).

import {
  deriveKek, defaultKdfParams, hkdfSha256, aesGcmEncrypt, aesGcmDecrypt,
  sha256, toB64url, fromB64url, utf8, fromUtf8, randomBytes,
} from '@vaultx/crypto';
import type { KdfParams } from '@vaultx/crypto';
import type { VaultDoc } from '@vaultx/vault';

const MAGIC = utf8('VXB1');
const CHUNK_SIZE = 4 * 1024 * 1024;

export interface BackupFileEntry {
  id: string;
  name: string;
  mime: string;
  bytes: string; // base64
}

export interface BackupHeader {
  format: 'vxbackup';
  version: 1;
  createdAt: string;
  generator: string;
  vaultId: string;
  backupType: 'full';
  kdf: KdfParams;
  chunking: { size: number; count: number; plainSizes: number[] };
  nonces: string[];
  payloadSha256: string;
  included: string[];
}

export interface CreateBackupInput {
  doc: VaultDoc;
  files?: BackupFileEntry[];
  included?: string[];
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function chunkAad(index: number, total: number): Uint8Array {
  const out = new Uint8Array(4 + 4 + 4);
  out.set(MAGIC, 0);
  new DataView(out.buffer).setUint32(4, index, true);
  new DataView(out.buffer).setUint32(8, total, true);
  return out;
}

function concatBytes(...arrs: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return toB64url(await sha256(bytes));
}

/** Create a .vxbackup container (own password, independent of master password). */
export async function createBackup(input: CreateBackupInput, password: string): Promise<Uint8Array> {
  const payload = utf8(
    JSON.stringify({
      vault: input.doc,
      files: input.files ?? [],
    }),
  );
  const kdf = defaultKdfParams();
  const vaultId = toB64url(randomBytes(16));
  const kek = await deriveKek(password, kdf);
  const fileKey = await hkdfSha256(kek, utf8(`vxbackup:v1:${vaultId}`), 'chunk-key', 32);
  kek.fill(0);

  const plainSizes: number[] = [];
  const chunks: Uint8Array[] = [];
  for (let off = 0; off < payload.length || chunks.length === 0; off += CHUNK_SIZE) {
    const slice = payload.subarray(off, Math.min(off + CHUNK_SIZE, payload.length));
    plainSizes.push(slice.length);
    chunks.push(new Uint8Array(slice));
    if (payload.length === 0) break;
  }
  const total = chunks.length;
  const nonces: string[] = [];
  const sealed: Uint8Array[] = [];
  for (let i = 0; i < total; i++) {
    const { ct, iv } = await aesGcmEncrypt(fileKey, chunks[i], chunkAad(i, total));
    nonces.push(toB64url(iv));
    sealed.push(ct);
  }

  const header: BackupHeader = {
    format: 'vxbackup',
    version: 1,
    createdAt: new Date().toISOString(),
    generator: 'VaultX 0.1.0',
    vaultId,
    backupType: 'full',
    kdf,
    chunking: { size: CHUNK_SIZE, count: total, plainSizes },
    nonces,
    payloadSha256: await sha256Hex(payload),
    included: input.included ?? ['vault', 'files', 'settings', 'automation', 'notes'],
  };
  const headerBytes = utf8(JSON.stringify(header));
  const head = concatBytes(MAGIC, u32le(headerBytes.length), headerBytes);
  const body = concatBytes(...sealed);
  const partial = concatBytes(head, body);
  const trailer = await sha256(partial);
  return concatBytes(partial, trailer);
}

/** Structural verification without the password (magic, trailer, header parse). */
export async function verifyBackupIntegrity(bytes: Uint8Array): Promise<{ ok: boolean; header?: BackupHeader; error?: string }> {
  if (bytes.length < 8 + 32) return { ok: false, error: 'file too small' };
  for (let i = 0; i < 4; i++) if (bytes[i] !== MAGIC[i]) return { ok: false, error: 'not a VXB1 backup' };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const hlen = view.getUint32(4, true);
  if (8 + hlen + 32 > bytes.length) return { ok: false, error: 'truncated header' };
  let header: BackupHeader;
  try {
    header = JSON.parse(fromUtf8(bytes.subarray(8, 8 + hlen))) as BackupHeader;
  } catch {
    return { ok: false, error: 'corrupt header' };
  }
  const partial = bytes.subarray(0, bytes.length - 32);
  const expected = bytes.subarray(bytes.length - 32);
  const actual = await sha256(partial);
  for (let i = 0; i < 32; i++) {
    if (actual[i] !== expected[i]) return { ok: false, header, error: 'integrity trailer mismatch (file corrupted or truncated)' };
  }
  return { ok: true, header };
}

/** Full restore: verify + decrypt + parse payload. */
export async function restoreBackup(
  bytes: Uint8Array,
  password: string,
): Promise<{ header: BackupHeader; doc: VaultDoc; files: BackupFileEntry[] }> {
  const check = await verifyBackupIntegrity(bytes);
  if (!check.ok || !check.header) throw new Error(check.error ?? 'backup verification failed');
  const header = check.header;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const hlen = view.getUint32(4, true);
  const body = bytes.subarray(8 + hlen, bytes.length - 32);

  const kek = await deriveKek(password, header.kdf);
  const fileKey = await hkdfSha256(kek, utf8(`vxbackup:v1:${header.vaultId}`), 'chunk-key', 32);
  kek.fill(0);

  const plainParts: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < header.chunking.count; i++) {
    const size = header.chunking.plainSizes[i];
    const ctLen = size + 16; // GCM tag
    const ct = body.subarray(offset, offset + ctLen);
    if (ct.length !== ctLen) throw new Error(`backup truncated at chunk ${i}`);
    const iv = fromB64url(header.nonces[i]);
    let part: Uint8Array;
    try {
      part = await aesGcmDecrypt(fileKey, ct, iv, chunkAad(i, header.chunking.count));
    } catch {
      throw new Error(`chunk ${i} failed authentication (wrong password or tampered data)`);
    }
    plainParts.push(part);
    offset += ctLen;
  }
  const payload = concatBytes(...plainParts);
  if ((await sha256Hex(payload)) !== header.payloadSha256) {
    throw new Error('payload hash mismatch after decryption');
  }
  const parsed = JSON.parse(fromUtf8(payload)) as { vault: VaultDoc; files: BackupFileEntry[] };
  return { header, doc: parsed.vault, files: parsed.files ?? [] };
}

export { randomBytes };
