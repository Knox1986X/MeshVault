// Byte / encoding helpers — browser & Node safe (no Buffer dependency).

export const te = new TextEncoder();
export const td = new TextDecoder();

export function utf8(s: string): Uint8Array {
  return te.encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return td.decode(b);
}

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** base64url without padding (browser-safe, no atob dependence for Node compat we use manual impl). */
export function toB64url(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64URL_ALPHABET[(n >>> 18) & 63];
    out += B64URL_ALPHABET[(n >>> 12) & 63];
    out += B64URL_ALPHABET[(n >>> 6) & 63];
    out += B64URL_ALPHABET[n & 63];
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63];
    out += B64URL_ALPHABET[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64URL_ALPHABET[(n >>> 18) & 63];
    out += B64URL_ALPHABET[(n >>> 12) & 63];
    out += B64URL_ALPHABET[(n >>> 6) & 63];
  }
  return out;
}

export function fromB64url(s: string): Uint8Array {
  const clean = s.replace(/=+$/, '');
  const outLen = Math.floor((clean.length * 6) / 8);
  const out = new Uint8Array(outLen);
  let buffer = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < clean.length; i++) {
    const idx = B64URL_ALPHABET.indexOf(clean[i]);
    if (idx < 0) throw new Error('invalid base64url character');
    buffer = (buffer << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buffer >>> bits) & 0xff;
    }
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('odd-length hex string');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error('invalid hex string');
    out[i] = byte;
  }
  return out;
}

export function concat(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/** Best-effort wipe of secret material (JS cannot guarantee physical erasure). */
export function wipe(...arrays: (Uint8Array | undefined)[]): void {
  for (const a of arrays) if (a) a.fill(0);
}

/** CSPRNG random bytes (chunked for inputs > 65536). */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.getRandomValues) throw new Error('CSPRNG unavailable');
  const MAX = 65536;
  for (let off = 0; off < length; off += MAX) {
    cryptoObj.getRandomValues(out.subarray(off, Math.min(off + MAX, length)));
  }
  return out;
}

/** Constant-time comparison (length-leak only). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Rejection sampling for an unbiased random integer in [0, max), any max >= 1. */
export function randomIndex(max: number): number {
  if (max <= 0) throw new Error('max must be positive');
  if (max === 1) return 0;
  // bytes needed so that 256^k >= max
  const k = Math.ceil(Math.log(max) / Math.log(256));
  const space = 256 ** k;
  const limit = space - (space % max);
  const buf = new Uint8Array(k);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    let value = 0;
    for (let i = 0; i < k; i++) value = value * 256 + buf[i];
    if (value < limit) return value % max;
  }
}
