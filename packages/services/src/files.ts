// Encrypted file store helpers: part-based AEAD, dedup, versions, trash retention.

import { aesGcmEncrypt, aesGcmDecrypt, sha256, toHex, toB64url, fromB64url, randomBytes } from '@vaultx/crypto';
import type { VaultDoc, VaultFile, FileVersion } from '@vaultx/vault';
import { touch } from '@vaultx/vault';

export const PART_SIZE = 4 * 1024 * 1024;

function partAad(fileId: string, index: number, total: number): Uint8Array {
  return new TextEncoder().encode(`file|${fileId}|part|${index}|${total}`);
}

export interface EncryptedParts {
  parts: { blobId: string; ct: Uint8Array; iv: Uint8Array }[];
  sha256: string;
  size: number;
}

/** Split plaintext into 4 MiB parts, each AES-256-GCM sealed with position-bound AAD. */
export async function encryptFileParts(key: Uint8Array, fileId: string, data: Uint8Array): Promise<EncryptedParts> {
  const hash = toHex(await sha256(data));
  const total = Math.max(1, Math.ceil(data.length / PART_SIZE));
  const parts: EncryptedParts['parts'] = [];
  for (let i = 0; i < total; i++) {
    const slice = data.subarray(i * PART_SIZE, Math.min((i + 1) * PART_SIZE, data.length));
    const { ct, iv } = await aesGcmEncrypt(key, slice, partAad(fileId, i, total));
    parts.push({ blobId: randomId(), ct, iv });
  }
  return { parts, sha256: hash, size: data.length };
}

/** Decrypt all parts (order + position + truncation protected by AAD + GCM tags). */
export async function decryptFileParts(
  key: Uint8Array,
  fileId: string,
  parts: { ct: Uint8Array; iv: Uint8Array }[],
  expectedTotal?: number,
): Promise<Uint8Array> {
  if (!parts.length) throw new Error('no parts');
  const total = expectedTotal ?? parts.length;
  if (parts.length !== total) throw new Error(`expected ${total} parts, got ${parts.length}`);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.ct.length - 16, 0));
  let off = 0;
  for (let i = 0; i < total; i++) {
    let plain: Uint8Array;
    try {
      plain = await aesGcmDecrypt(key, parts[i].ct, parts[i].iv, partAad(fileId, i, total));
    } catch {
      throw new Error(`file part ${i} failed authentication (corrupted or reordered)`);
    }
    out.set(plain, off);
    off += plain.length;
  }
  return out.subarray(0, off);
}

export function randomId(): string {
  return toB64url(randomBytes(16));
}

/** Dedup report: files sharing the same content hash. */
export function findDuplicates(files: VaultFile[]): { sha256: string; files: VaultFile[] }[] {
  const byHash = new Map<string, VaultFile[]>();
  for (const f of files.filter((x) => !x.deletedAt)) {
    const arr = byHash.get(f.sha256) ?? [];
    arr.push(f);
    byHash.set(f.sha256, arr);
  }
  return [...byHash.entries()]
    .filter(([, arr]) => arr.length > 1)
    .map(([sha256, arr]) => ({ sha256, files: arr }));
}

// ---- doc-level file operations ----

export function addFileMeta(
  doc: VaultDoc,
  meta: { name: string; mime: string; size: number; folderId: string | null; sha256: string; blobIds: string[]; tags?: string[]; meta?: VaultFile['meta'] },
  now = new Date().toISOString(),
): { doc: VaultDoc; file: VaultFile } {
  const version: FileVersion = { id: randomId(), at: now, size: meta.size, sha256: meta.sha256, blobIds: meta.blobIds };
  const file: VaultFile = {
    id: randomId(),
    name: meta.name,
    mime: meta.mime,
    size: meta.size,
    folderId: meta.folderId,
    tags: [...new Set(meta.tags ?? [])],
    favorite: false,
    sha256: meta.sha256,
    versions: [version],
    createdAt: now,
    updatedAt: now,
    meta: meta.meta,
  };
  return { doc: touch({ ...doc, files: [...doc.files, file] }, now), file };
}

export function addFileVersion(
  doc: VaultDoc,
  fileId: string,
  v: { size: number; sha256: string; blobIds: string[] },
  now = new Date().toISOString(),
): VaultDoc {
  const files = doc.files.map((f) => {
    if (f.id !== fileId) return f;
    const version: FileVersion = { id: randomId(), at: now, ...v };
    return { ...f, versions: [...f.versions, version], size: v.size, sha256: v.sha256, updatedAt: now };
  });
  return touch({ ...doc, files }, now);
}

export function trashFile(doc: VaultDoc, fileId: string, retentionDays = 30, now = new Date().toISOString()): VaultDoc {
  const purgeAfter = new Date(new Date(now).getTime() + retentionDays * 86_400_000).toISOString();
  const files = doc.files.map((f) => (f.id === fileId ? { ...f, deletedAt: now, purgeAfter, updatedAt: now } : f));
  return touch({ ...doc, files }, now);
}

export function restoreFile(doc: VaultDoc, fileId: string, now = new Date().toISOString()): VaultDoc {
  const files = doc.files.map((f) => {
    if (f.id !== fileId) return f;
    const { deletedAt, purgeAfter, ...rest } = f;
    void deletedAt;
    void purgeAfter;
    return { ...rest, updatedAt: now };
  });
  return touch({ ...doc, files }, now);
}

/** Purge trash entries past their retention deadline. Returns purged file ids (blobs to delete). */
export function purgeExpired(doc: VaultDoc, now = new Date().toISOString()): { doc: VaultDoc; purged: VaultFile[] } {
  const purged = doc.files.filter((f) => f.deletedAt && f.purgeAfter && f.purgeAfter <= now);
  if (!purged.length) return { doc, purged: [] };
  const ids = new Set(purged.map((f) => f.id));
  return { doc: touch({ ...doc, files: doc.files.filter((f) => !ids.has(f.id)) }, now), purged };
}

export { toB64url, fromB64url };
