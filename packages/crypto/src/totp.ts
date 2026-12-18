// RFC 6238 TOTP (HMAC-SHA1 default) — codes are computed locally, seeds never leave the vault.

import { fromB64url, toB64url, utf8 } from './bytes.ts';
import { hmacSha256 } from './primitives.ts';

async function hmacSha1(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await globalThis.crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  return new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', k, data));
}

export interface TotpOptions {
  digits?: number; // 6 | 8
  period?: number; // seconds, default 30
  algorithm?: 'SHA1' | 'SHA256';
  timestamp?: number; // ms, default now (test hook)
}

export interface TotpResult {
  code: string;
  /** ms until the current step expires */
  remainingMs: number;
  period: number;
}

export async function totp(secret: Uint8Array, opts: TotpOptions = {}): Promise<TotpResult> {
  const digits = opts.digits ?? 6;
  const period = opts.period ?? 30;
  const ts = opts.timestamp ?? Date.now();
  const counter = Math.floor(ts / 1000 / period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c % 256;
    c = Math.floor(c / 256);
  }
  const mac =
    opts.algorithm === 'SHA256'
      ? await hmacSha256(secret, msg)
      : await hmacSha1(secret, msg);
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  const code = (bin % 10 ** digits).toString().padStart(digits, '0');
  const remainingMs = period * 1000 - ((ts / 1000) % period) * 1000;
  return { code, remainingMs, period };
}

export async function totpVerify(
  secret: Uint8Array,
  code: string,
  opts: TotpOptions & { window?: number } = {},
): Promise<boolean> {
  const window = opts.window ?? 1;
  const period = opts.period ?? 30;
  const ts = opts.timestamp ?? Date.now();
  for (let w = -window; w <= window; w++) {
    const r = await totp(secret, { ...opts, timestamp: ts + w * period * 1000 });
    if (r.code === code) return true;
  }
  return false;
}

/** otpauth:// URI for manual entry (QR rendering is a UI concern). */
export function otpauthUri(params: {
  secret: Uint8Array | string;
  account: string;
  issuer?: string;
  digits?: number;
  period?: number;
  algorithm?: 'SHA1' | 'SHA256';
}): string {
  const secret = typeof params.secret === 'string' ? params.secret : toB64url(params.secret);
  const label = params.issuer
    ? `${encodeURIComponent(params.issuer)}:${encodeURIComponent(params.account)}`
    : encodeURIComponent(params.account);
  const q = new URLSearchParams({
    secret,
    digits: String(params.digits ?? 6),
    period: String(params.period ?? 30),
    algorithm: params.algorithm ?? 'SHA1',
  });
  if (params.issuer) q.set('issuer', params.issuer);
  return `otpauth://totp/${label}?${q.toString()}`;
}

/** Generate a new base32 TOTP secret (160-bit default, RFC 4226 recommended). */
export function generateTotpSecret(bytes = 20): Uint8Array {
  const out = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(out);
  return out;
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function fromBase32(s: string): Uint8Array {
  const clean = s.replace(/[\s=]/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export { fromB64url, toB64url, utf8 };
