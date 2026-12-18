// Key hierarchy: master password (+optional device key) -> KEK -> wraps random DEK -> HKDF subkeys.

import { fromB64url, randomBytes, toB64url, wipe } from './bytes.ts';
import { open, seal } from './aead.ts';
import type { Envelope } from './aead.ts';
import { deriveKek, defaultKdfParams, assertKdfAboveFloor } from './kdf.ts';
import type { KdfParams } from './kdf.ts';
import { hkdfSha256, sha256 } from './primitives.ts';

export interface VaultCryptoHeader {
  version: 1;
  vaultId: string; // b64url 16B
  kdf: KdfParams;
  wrappedDek: Envelope;
  createdAt: string;
  /** Present only if vault was created with a device key; stored LOCALLY, never synced. */
  hasDeviceKey: boolean;
}

export interface UnlockedVault {
  vaultId: string;
  /** Domain-separated subkey. Callers must only ever use their own domain. */
  subkey(domain: string): Promise<Uint8Array>;
  /** Raw DEK — required for re-wrapping on password change; never export. */
  readonly dek: Uint8Array;
  lock(): void;
}

const AAD_WRAP = (vaultId: string): Uint8Array => new TextEncoder().encode(`dek-wrap|${vaultId}|1`);

export interface CreateVaultResult {
  header: VaultCryptoHeader;
  /** 32B device key — persist ONLY in local device storage, never in synced data. */
  deviceKey: Uint8Array | null;
  unlocked: UnlockedVault;
}

/** Create a new vault: random DEK wrapped under a fresh KEK. */
export async function createVault(
  masterPassword: string,
  opts: { withDeviceKey?: boolean } = {},
): Promise<CreateVaultResult> {
  if (masterPassword.length < 8) throw new Error('master password must be at least 8 characters');
  const vaultId = toB64url(randomBytes(16));
  const dek = randomBytes(32);
  const deviceKey = opts.withDeviceKey ? randomBytes(32) : null;
  const kdf = defaultKdfParams();
  const kek = await deriveKek(masterPassword, kdf, deviceKey ?? undefined);
  const wrappedDek = await seal(kek, dek, AAD_WRAP(vaultId));
  kek.fill(0);
  const header: VaultCryptoHeader = {
    version: 1,
    vaultId,
    kdf,
    wrappedDek,
    createdAt: new Date().toISOString(),
    hasDeviceKey: deviceKey !== null,
  };
  return { header, deviceKey, unlocked: makeUnlocked(vaultId, dek) };
}

/** Unlock: derive KEK, unwrap DEK. Throws on wrong password (GCM auth failure). */
export async function unlockVault(
  masterPassword: string,
  header: VaultCryptoHeader,
  deviceKey?: Uint8Array | null,
): Promise<UnlockedVault> {
  if (header.version !== 1) throw new Error('unsupported vault header version');
  assertKdfAboveFloor(header.kdf);
  if (header.hasDeviceKey && !deviceKey) {
    throw new Error('this vault requires its device key (stored locally on the creating device)');
  }
  const kek = await deriveKek(masterPassword, header.kdf, deviceKey ?? undefined);
  let dek: Uint8Array;
  try {
    dek = await open(kek, header.wrappedDek, AAD_WRAP(header.vaultId));
  } catch {
    throw new Error('incorrect master password');
  } finally {
    kek.fill(0);
  }
  if (dek.length !== 32) throw new Error('corrupt DEK');
  return makeUnlocked(header.vaultId, dek);
}

/** Fast path master-password change: re-wrap the same DEK under a new KEK. */
export async function changeMasterPassword(
  header: VaultCryptoHeader,
  oldPassword: string,
  newPassword: string,
  opts: { withDeviceKey?: boolean; oldDeviceKey?: Uint8Array | null } = {},
): Promise<{ header: VaultCryptoHeader; deviceKey: Uint8Array | null; unlocked: UnlockedVault }> {
  if (newPassword.length < 8) throw new Error('new master password must be at least 8 characters');
  // unwrap with old password (pass opts.oldDeviceKey for device-key vaults)
  const unlockedOld = await unlockVault(oldPassword, header, opts.oldDeviceKey ?? null);
  const dek = new Uint8Array(unlockedOld.dek); // copy BEFORE lock() wipes the original
  unlockedOld.lock();
  const deviceKey = opts.withDeviceKey ? randomBytes(32) : null;
  const kdf = defaultKdfParams(header.kdf.alg);
  const kek = await deriveKek(newPassword, kdf, deviceKey ?? undefined);
  const wrappedDek = await seal(kek, dek, AAD_WRAP(header.vaultId));
  kek.fill(0);
  const newHeader: VaultCryptoHeader = { ...header, kdf, wrappedDek, hasDeviceKey: deviceKey !== null };
  return { header: newHeader, deviceKey, unlocked: makeUnlocked(header.vaultId, dek) };
}

function makeUnlocked(vaultId: string, dek: Uint8Array): UnlockedVault {
  const subkeyCache = new Map<string, Uint8Array>();
  let wiped = false;
  return {
    vaultId,
    get dek() {
      if (wiped) throw new Error('vault locked');
      return dek;
    },
    async subkey(domain: string) {
      if (wiped) throw new Error('vault locked');
      const cached = subkeyCache.get(domain);
      if (cached) return cached;
      const key = await hkdfSha256(dek, new TextEncoder().encode(vaultId), `vaultx:${domain}:v1`, 32);
      subkeyCache.set(domain, key);
      return key;
    },
    lock() {
      if (wiped) return;
      wipe(dek);
      for (const k of subkeyCache.values()) wipe(k);
      subkeyCache.clear();
      wiped = true;
    },
  };
}

/** Recover the raw DEK from a password + header (used by backup verification tooling). */
export async function recoverDek(
  masterPassword: string,
  header: VaultCryptoHeader,
  deviceKey?: Uint8Array | null,
): Promise<Uint8Array> {
  const u = await unlockVault(masterPassword, header, deviceKey);
  const copy = new Uint8Array(u.dek);
  u.lock();
  return copy;
}

export { fromB64url, toB64url, sha256 };
