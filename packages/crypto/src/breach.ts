// Breach checking with privacy preserved:
//  - remote: HIBP-style k-anonymity — only a 5-char SHA-1 prefix ever leaves the device,
//    requires EXPLICIT user consent per call (caller enforces consent; we log nothing).
//  - local: offline hash-range sets (user-imported dumps) — zero network.

import { sha1 } from './primitives.ts';
import { toHex, utf8 } from './bytes.ts';

export interface BreachResult {
  count: number;
  source: 'remote-k-anonymity' | 'local-set';
  /** first 5 chars of SHA-1, uppercase — the only thing sent remotely */
  prefix: string;
}

export type RangeFetcher = (prefix5: string) => Promise<string>;

/** Default fetcher: HIBP-compatible range API (network required; opt-in at call site). */
export const hibpRangeFetcher: RangeFetcher = async (prefix5: string) => {
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix5}`, {
    headers: { 'Add-Padding': 'true' },
  });
  if (!res.ok) throw new Error(`breach API error: HTTP ${res.status}`);
  return res.text();
};

/**
 * Check a password via k-anonymity. Sends ONLY sha1(password)[0..5].
 * The caller MUST have obtained user consent (UI gate) — we never auto-call.
 */
export async function checkBreachRemote(
  password: string,
  fetcher: RangeFetcher = hibpRangeFetcher,
): Promise<BreachResult> {
  const hex = toHex(await sha1(utf8(password)));
  const prefix = hex.slice(0, 5).toUpperCase();
  const suffix = hex.slice(5).toUpperCase();
  const body = await fetcher(prefix);
  let count = 0;
  for (const line of body.split('\n')) {
    const [h, c] = line.trim().split(':');
    if (h && h.toUpperCase() === suffix) {
      count = parseInt(c ?? '0', 10) || 0;
      break;
    }
  }
  return { count, source: 'remote-k-anonymity', prefix };
}

/**
 * Offline check against an imported set of SHA-1 range lines
 * (format "SUFFIX:count" grouped under prefixes, or flat "FULLHASH:count" lines).
 */
export async function checkBreachLocal(
  password: string,
  rangeLines: string[],
): Promise<BreachResult> {
  const hex = toHex(await sha1(utf8(password)));
  const prefix = hex.slice(0, 5).toUpperCase();
  const suffix = hex.slice(5).toUpperCase();
  let count = 0;
  for (const line of rangeLines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [h, c] = trimmed.split(':');
    if (!h) continue;
    const hu = h.toUpperCase();
    if (hu === suffix || hu === hex.toUpperCase()) {
      count = parseInt(c ?? '1', 10) || 1;
      break;
    }
  }
  return { count, source: 'local-set', prefix };
}
