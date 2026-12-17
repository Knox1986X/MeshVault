// Thin wrappers over Web Crypto (available in browsers and Node >= 22).

import { utf8 } from './bytes.ts';

const subtle = (): SubtleCrypto => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('Web Crypto subtle unavailable');
  return s;
};

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest('SHA-256', data));
}

/** SHA-1 — used ONLY for HIBP-style k-anonymity breach checks (never for security decisions). */
export async function sha1(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest('SHA-1', data));
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle().sign('HMAC', k, data));
}

export async function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  keyLen: number,
): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle().deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    k,
    keyLen * 8,
  );
  return new Uint8Array(bits);
}

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array | string,
  length: number,
): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const infoBytes = typeof info === 'string' ? utf8(info) : info;
  const bits = await subtle().deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: infoBytes },
    k,
    length * 8,
  );
  return new Uint8Array(bits);
}

export interface AesGcmResult {
  ct: Uint8Array; // ciphertext || tag(16)
  iv: Uint8Array;
}

/** AES-256-GCM encrypt with fresh random 96-bit nonce; returns ct||tag and the nonce used. */
export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<AesGcmResult> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const k = await subtle().importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad }, k, plaintext);
  return { ct: new Uint8Array(ct), iv };
}

/** AES-256-GCM decrypt; throws on authentication failure (tamper / wrong key / wrong AAD). */
export async function aesGcmDecrypt(
  key: Uint8Array,
  ct: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const k = await subtle().importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
  try {
    const pt = await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad }, k, ct);
    return new Uint8Array(pt);
  } catch {
    throw new Error('decryption failed: ciphertext tampered, wrong key, or wrong AAD');
  }
}
