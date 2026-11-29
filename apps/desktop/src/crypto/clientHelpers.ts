export function decodeBase32(input: string): Uint8Array {
  const clean = input.replace(/[\s=-]/g, "").toUpperCase();
  if (!clean.length) {
    throw new Error("Empty Base32 secret");
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;

  for (const ch of clean) {
    const code = ch.charCodeAt(0);
    let val: number;
    if (code >= 65 && code <= 90) {
      val = code - 65;
    } else if (code >= 50 && code <= 55) {
      val = 26 + (code - 50);
    } else {
      throw new Error(`Invalid Base32 char: ${ch}`);
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      bytes.push((buffer >> bitsLeft) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export async function generateTotpFromBytes(
  secretBytes: Uint8Array,
  unixSeconds: number,
  period = 30,
  digits = 6
): Promise<{ code: string; remaining: number; period: number }> {
  const counter = Math.floor(unixSeconds / period);
  const msg = new Uint8Array(8);
  const view = new DataView(msg.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const rawKey = new Uint8Array(secretBytes);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", cryptoKey, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const bin =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  const mod = 10 ** digits;
  const code = String(bin % mod).padStart(digits, "0");
  return { code, remaining: period - (unixSeconds % period), period };
}

export async function generateTotpBase32(
  secretBase32: string,
  unixSeconds = Math.floor(Date.now() / 1000),
  period = 30,
  digits = 6
) {
  return generateTotpFromBytes(decodeBase32(secretBase32), unixSeconds, period, digits);
}

export function generateSecurePassword(length = 24, includeSymbols = true): string {
  const base = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const syms = "!@#$%^&*()-_=+[]{}";
  const charset = includeSymbols ? base + syms : base;
  const limit = 256 - (256 % charset.length);
  const buf = new Uint8Array(64);
  let out = "";

  while (out.length < length) {
    globalThis.crypto.getRandomValues(buf);
    for (const b of buf) {
      if (b < limit) {
        out += charset[b % charset.length];
        if (out.length === length) break;
      }
    }
  }
  return out;
}

export function estimateEntropyBits(pw: string): number {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;

  const unique = new Set(pw).size;
  const raw = pw.length * Math.log2(Math.max(pool, 1));
  const ratio = Math.min(1, Math.max(0.35, unique / pw.length));
  let score = raw * ratio;
  const lower = pw.toLowerCase();
  for (const seq of ["1234", "qwerty", "password", "admin", "abcd", "0000"]) {
    if (lower.includes(seq)) {
      score *= 0.55;
      break;
    }
  }
  return Number(score.toFixed(1));
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}
