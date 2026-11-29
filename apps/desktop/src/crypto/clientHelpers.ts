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

const CLIENT_WORDS = (
  "amber anchor apple apricot arctic arrow atlas aurora autumn badger bamboo beacon " +
  "berry bison blade bloom breeze bridge bronze brook canyon carbon cedar cherry " +
  "cinder cipher citadel cloud clover cobalt comet compass copper coral cosmos crater " +
  "creek crimson crystal cypress dagger dawn delta desert diamond dolphin dragon drift " +
  "eagle echo eclipse ember emerald falcon feather fern field fjord flame flint forest " +
  "forge fossil frost galaxy garnet geyser glacier granite griffin harbor harvest haven " +
  "hazel helium horizon hunter indigo iris island ivory jade jaguar jasper juniper"
).split(" ");

export function generatePassphraseWords(wordCount = 5, separator = "-"): string {
  const count = Math.max(3, Math.min(10, wordCount));
  const buf = new Uint16Array(count + 1);
  crypto.getRandomValues(buf);
  const picked: string[] = [];
  for (let i = 0; i < count; i++) {
    picked.push(CLIENT_WORDS[buf[i] % CLIENT_WORDS.length]);
  }
  picked.push(String((buf[count] % 90) + 10));
  return picked.join(separator || "-");
}

export function parseTotpUriOrSecret(
  raw: string
): { secretBase32: string; issuer: string | null; account: string | null } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!trimmed.toLowerCase().startsWith("otpauth://totp/")) {
    const clean = trimmed.replace(/[\s\-=]/g, "").toUpperCase();
    try {
      decodeBase32(clean);
      return { secretBase32: clean, issuer: null, account: null };
    } catch {
      return null;
    }
  }
  const rest = trimmed.slice("otpauth://totp/".length);
  const qIdx = rest.indexOf("?");
  const label = decodeURIComponent(qIdx >= 0 ? rest.slice(0, qIdx) : rest);
  const query = qIdx >= 0 ? rest.slice(qIdx + 1) : "";
  const colon = label.indexOf(":");
  let issuer = colon >= 0 ? label.slice(0, colon).trim() || null : null;
  const account = (colon >= 0 ? label.slice(colon + 1) : label).trim() || null;
  const params = new URLSearchParams(query);
  const rawSecret = (params.get("secret") ?? "").replace(/[\s\-=]/g, "").toUpperCase();
  if (!rawSecret) return null;
  try {
    decodeBase32(rawSecret);
  } catch {
    return null;
  }
  const issParam = params.get("issuer")?.trim();
  if (issParam) issuer = issParam;
  return { secretBase32: rawSecret, issuer, account };
}

export function parseCsvLoginRows(csvText: string): Array<{
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totp: string | null;
}> {
  const text = csvText.replace(/^\ufeff/, "");
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < text.length && text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"' && field.length === 0) {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field.trim());
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field.trim());
      field = "";
      if (row.some((c) => c.length > 0)) rows.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((c) => c.length > 0)) rows.push(row);
  }
  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const findIdx = (names: string[]) => headers.findIndex((h) => names.includes(h));
  const iTitle = findIdx(["name", "title", "service", "account"]);
  const iUser = findIdx(["username", "login_username", "user", "login", "email"]);
  const iPass = findIdx(["password", "login_password", "pass"]);
  const iUrl = findIdx(["url", "login_uri", "uri", "website", "origin", "hostname"]);
  const iNotes = findIdx(["note", "notes", "extra", "comment"]);
  const iTotp = findIdx(["totp", "login_totp", "otp", "2fa"]);
  const iType = findIdx(["type", "kind"]);
  const out: Array<{
    title: string;
    username: string;
    password: string;
    url: string;
    notes: string;
    totp: string | null;
  }> = [];
  for (const r of rows.slice(1)) {
    const kind = (iType >= 0 ? r[iType] ?? "" : "").toLowerCase();
    if (kind === "note" || kind === "card" || kind === "identity") continue;
    const username = iUser >= 0 ? r[iUser] ?? "" : "";
    const password = iPass >= 0 ? r[iPass] ?? "" : "";
    const url = iUrl >= 0 ? r[iUrl] ?? "" : "";
    const rawTitle = iTitle >= 0 ? r[iTitle] ?? "" : "";
    if (!username && !password) continue;
    let title = rawTitle;
    if (!title) {
      title = url.replace(/^https?:\/\//i, "").replace(/^www\./i, "").split(/[/?:]/)[0] || "Imported Login";
    }
    const parsedTotp = iTotp >= 0 && r[iTotp] ? parseTotpUriOrSecret(r[iTotp]) : null;
    out.push({
      title,
      username,
      password,
      url,
      notes: iNotes >= 0 ? r[iNotes] ?? "" : "",
      totp: parsedTotp?.secretBase32 ?? null,
    });
  }
  return out;
}
