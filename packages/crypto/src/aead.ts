// Authenticated envelope format v1: AES-256-GCM with AAD binding.

import { fromB64url, toB64url, utf8 } from './bytes.ts';
import { aesGcmDecrypt, aesGcmEncrypt } from './primitives.ts';

export interface Envelope {
  v: 1;
  alg: 'A256GCM';
  iv: string; // base64url 12B
  aad: string; // base64url — what was bound (stored for audit; verified on open)
  ct: string; // base64url ciphertext||tag
}

/**
 * Canonical AAD string. Binds purpose, vault, object identity and revision so a
 * ciphertext cannot be relocated, renumbered, or replayed at another revision.
 */
export function makeAad(purpose: string, vaultId: string, objectId: string, rev: number | string): Uint8Array {
  return utf8(`${purpose}|${vaultId}|${objectId}|${rev}`);
}

export async function seal(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Envelope> {
  if (key.length !== 32) throw new Error('seal: key must be 256 bits');
  const { ct, iv } = await aesGcmEncrypt(key, plaintext, aad);
  return { v: 1, alg: 'A256GCM', iv: toB64url(iv), aad: toB64url(aad), ct: toB64url(ct) };
}

/**
 * Open an envelope. If `expectedAad` is given, the envelope's own AAD must match it
 * (prevents an attacker from re-sealing stolen ciphertext under a different AAD claim).
 */
export async function open(
  key: Uint8Array,
  env: Envelope,
  expectedAad?: Uint8Array,
): Promise<Uint8Array> {
  if (env.v !== 1 || env.alg !== 'A256GCM') throw new Error('unsupported envelope version/algorithm');
  const aad = fromB64url(env.aad);
  if (expectedAad) {
    if (aad.length !== expectedAad.length) throw new Error('AAD mismatch');
    for (let i = 0; i < aad.length; i++) if (aad[i] !== expectedAad[i]) throw new Error('AAD mismatch');
  }
  return aesGcmDecrypt(key, fromB64url(env.ct), fromB64url(env.iv), aad);
}

export async function sealJson(key: Uint8Array, value: unknown, aad: Uint8Array): Promise<Envelope> {
  return seal(key, utf8(JSON.stringify(value)), aad);
}

export async function openJson<T>(key: Uint8Array, env: Envelope, expectedAad?: Uint8Array): Promise<T> {
  const bytes = await open(key, env, expectedAad);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}
