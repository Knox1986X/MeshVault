// Cryptographically-random generators: password, passphrase, PIN, unique login.

import { randomIndex } from './bytes.ts';
import { WORDLIST } from './wordlist.ts';

export interface PasswordOptions {
  length?: number;
  upper?: boolean;
  lower?: boolean;
  digits?: boolean;
  symbols?: boolean;
  /** Drop look-alike chars (0/O, 1/l/I) */
  excludeAmbiguous?: boolean;
  /** Guarantee at least one char from each enabled class */
  ensureClasses?: boolean;
}

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/';
const AMBIGUOUS = new Set('0O1lI|`\'"{}[]()/\\'.split(''));

function filterSet(s: string, excludeAmbiguous: boolean): string {
  return excludeAmbiguous ? [...s].filter((c) => !AMBIGUOUS.has(c)).join('') : s;
}

export function generatePassword(opts: PasswordOptions = {}): string {
  const length = opts.length ?? 20;
  if (length < 4 || length > 512) throw new Error('length must be 4..512');
  const useUpper = opts.upper ?? true;
  const useLower = opts.lower ?? true;
  const useDigits = opts.digits ?? true;
  const useSymbols = opts.symbols ?? true;
  const ex = opts.excludeAmbiguous ?? false;
  const ensure = opts.ensureClasses ?? true;

  const classes: string[] = [];
  if (useLower) classes.push(filterSet(LOWER, ex));
  if (useUpper) classes.push(filterSet(UPPER, ex));
  if (useDigits) classes.push(filterSet(DIGITS, ex));
  if (useSymbols) classes.push(filterSet(SYMBOLS, ex));
  const all = classes.join('');
  if (!all) throw new Error('no character classes enabled');
  if (length < classes.length) throw new Error('length too short for enabled classes');

  const chars: string[] = [];
  if (ensure) {
    for (const cls of classes) chars.push(cls[randomIndex(cls.length)]);
  }
  while (chars.length < length) chars.push(all[randomIndex(all.length)]);
  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export interface PassphraseOptions {
  words?: number;
  separator?: string;
  capitalize?: boolean;
  /** append a digit to each word occasionally to raise entropy predictably */
  includeNumber?: boolean;
}

export function generatePassphrase(opts: PassphraseOptions = {}): string {
  const n = opts.words ?? 6;
  if (n < 3 || n > 24) throw new Error('words must be 3..24');
  const sep = opts.separator ?? '-';
  const parts: string[] = [];
  for (let i = 0; i < n; i++) {
    let w = WORDLIST[randomIndex(WORDLIST.length)];
    if (opts.capitalize) w = w[0].toUpperCase() + w.slice(1);
    if (opts.includeNumber && randomIndex(4) === 0) w += String(randomIndex(10));
    parts.push(w);
  }
  return parts.join(sep);
}

export interface PinOptions {
  length?: number;
  /** avoid '1234'-style runs and immediate repeats (e.g. '1111') */
  avoidSequential?: boolean;
  avoidRepeats?: boolean;
}

export function generatePin(opts: PinOptions = {}): string {
  const length = opts.length ?? 6;
  if (length < 4 || length > 16) throw new Error('PIN length must be 4..16');
  const out: number[] = [];
  for (let i = 0; i < length; i++) {
    let d = randomIndex(10);
    if (opts.avoidRepeats && out.length && d === out[out.length - 1]) {
      d = (d + 1 + randomIndex(9)) % 10;
    }
    if (opts.avoidSequential && out.length >= 2) {
      const a = out[out.length - 2];
      const b = out[out.length - 1];
      // reject arithmetic progressions (123, 987, 246...)
      if (b - a === d - b) d = (d + 1 + randomIndex(9)) % 10;
    }
    out.push(d);
  }
  return out.join('');
}

/** Unique login: word + digits + optional symbol, e.g. "swift.falcon42_x". */
export function generateUsername(): string {
  const w1 = WORDLIST[randomIndex(WORDLIST.length)];
  const w2 = WORDLIST[randomIndex(WORDLIST.length)];
  const num = 100 + randomIndex(900);
  const sym = ['.', '_', '-'][randomIndex(3)];
  return `${w1}${sym}${w2}${num}`;
}
