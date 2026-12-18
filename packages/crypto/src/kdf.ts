// KDF registry: pluggable algorithms with a hard floor (client rejects weak params).

import { fromB64url, randomBytes, toB64url, utf8 } from './bytes.ts';
import { pbkdf2Sha256 } from './primitives.ts';
import { scrypt } from './scrypt.ts';

export type KdfParams =
  | { alg: 'scrypt'; salt: string; N: number; r: number; p: number; keyLen: number }
  | { alg: 'pbkdf2-sha256'; salt: string; iterations: number; keyLen: number };

/** Hard floors — enforced on read AND write, regardless of stored params. */
export const KDF_FLOOR = {
  scrypt: { N: 1 << 14, r: 8, p: 1 }, // 16384
  'pbkdf2-sha256': { iterations: 600_000 },
} as const;

export function assertKdfAboveFloor(params: KdfParams): void {
  if (params.alg === 'scrypt') {
    const f = KDF_FLOOR.scrypt;
    if (params.N < f.N || params.r < f.r || params.p < f.p) {
      throw new Error(
        `KDF parameters below security floor (scrypt N>=${f.N}, r>=${f.r}, p>=${f.p}); refusing to use stored params`,
      );
    }
  } else if (params.alg === 'pbkdf2-sha256') {
    if (params.iterations < KDF_FLOOR['pbkdf2-sha256'].iterations) {
      throw new Error(
        `KDF parameters below security floor (PBKDF2-SHA256 >= ${KDF_FLOOR['pbkdf2-sha256'].iterations} iterations)`,
      );
    }
  } else {
    throw new Error(`unknown KDF algorithm: ${(params as { alg: string }).alg}`);
  }
}

/**
 * Default for new vaults: memory-hard scrypt. N chosen so a pure-JS unlock lands
 * around ~1s on a typical laptop (see perf test; benchmarked in CI test).
 */
export function defaultKdfParams(alg: 'scrypt' | 'pbkdf2-sha256' = 'scrypt'): KdfParams {
  const salt = toB64url(randomBytes(16));
  if (alg === 'scrypt') {
    return { alg, salt, N: 1 << 15, r: 8, p: 1, keyLen: 32 }; // 32 MiB, ~1s class
  }
  return { alg, salt, iterations: 600_000, keyLen: 32 };
}

/**
 * Derive the key-encryption-key (KEK) from the master password.
 * `extraSecret` (optional device key) is appended to the password bytes before KDF —
 * a stolen sync envelope alone can then never be brute-forced without the device.
 */
export async function deriveKek(
  masterPassword: string,
  params: KdfParams,
  extraSecret?: Uint8Array,
): Promise<Uint8Array> {
  assertKdfAboveFloor(params);
  let pwBytes = utf8(masterPassword);
  if (extraSecret) {
    const joined = new Uint8Array(pwBytes.length + extraSecret.length);
    joined.set(pwBytes, 0);
    joined.set(extraSecret, pwBytes.length);
    pwBytes = joined;
  }
  const salt = fromB64url(params.salt);
  let kek: Uint8Array;
  if (params.alg === 'scrypt') {
    kek = await scrypt(pwBytes, salt, { N: params.N, r: params.r, p: params.p, keyLen: params.keyLen });
  } else {
    kek = await pbkdf2Sha256(pwBytes, salt, params.iterations, params.keyLen);
  }
  pwBytes.fill(0);
  return kek;
}
