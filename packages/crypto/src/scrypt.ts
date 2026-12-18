// scrypt (RFC 7914) — pure TypeScript so the browser needs no WASM supply chain.
// Validated in tests against RFC 7914 vectors and Node's native crypto.scryptSync.

import { pbkdf2Sha256 } from './primitives.ts';

const MASK = 0xffffffff;

function rotl(a: number, b: number): number {
  return ((a << b) | (a >>> (32 - b))) >>> 0;
}

/** Salsa20/8 core on 16 words (in place). */
function salsa20_8(B: Uint32Array): void {
  const x = new Uint32Array(16);
  x.set(B);
  for (let i = 8; i > 0; i -= 2) {
    x[4] ^= rotl((x[0] + x[12]) >>> 0, 7);
    x[8] ^= rotl((x[4] + x[0]) >>> 0, 9);
    x[12] ^= rotl((x[8] + x[4]) >>> 0, 13);
    x[0] ^= rotl((x[12] + x[8]) >>> 0, 18);
    x[9] ^= rotl((x[5] + x[1]) >>> 0, 7);
    x[13] ^= rotl((x[9] + x[5]) >>> 0, 9);
    x[1] ^= rotl((x[13] + x[9]) >>> 0, 13);
    x[5] ^= rotl((x[1] + x[13]) >>> 0, 18);
    x[14] ^= rotl((x[10] + x[6]) >>> 0, 7);
    x[2] ^= rotl((x[14] + x[10]) >>> 0, 9);
    x[6] ^= rotl((x[2] + x[14]) >>> 0, 13);
    x[10] ^= rotl((x[6] + x[2]) >>> 0, 18);
    x[3] ^= rotl((x[15] + x[11]) >>> 0, 7);
    x[7] ^= rotl((x[3] + x[15]) >>> 0, 9);
    x[11] ^= rotl((x[7] + x[3]) >>> 0, 13);
    x[15] ^= rotl((x[11] + x[7]) >>> 0, 18);
    x[1] ^= rotl((x[0] + x[3]) >>> 0, 7);
    x[2] ^= rotl((x[1] + x[0]) >>> 0, 9);
    x[3] ^= rotl((x[2] + x[1]) >>> 0, 13);
    x[0] ^= rotl((x[3] + x[2]) >>> 0, 18);
    x[6] ^= rotl((x[5] + x[4]) >>> 0, 7);
    x[7] ^= rotl((x[6] + x[5]) >>> 0, 9);
    x[4] ^= rotl((x[7] + x[6]) >>> 0, 13);
    x[5] ^= rotl((x[4] + x[7]) >>> 0, 18);
    x[11] ^= rotl((x[10] + x[9]) >>> 0, 7);
    x[8] ^= rotl((x[11] + x[10]) >>> 0, 9);
    x[9] ^= rotl((x[8] + x[11]) >>> 0, 13);
    x[10] ^= rotl((x[9] + x[8]) >>> 0, 18);
    x[12] ^= rotl((x[15] + x[14]) >>> 0, 7);
    x[13] ^= rotl((x[12] + x[15]) >>> 0, 9);
    x[14] ^= rotl((x[13] + x[12]) >>> 0, 13);
    x[15] ^= rotl((x[14] + x[13]) >>> 0, 18);
  }
  for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) >>> 0;
}

/** BlockMix over 2r 64-byte blocks; input/output as little-endian uint32 words. */
function blockMix(input: Uint32Array, output: Uint32Array, r: number, x: Uint32Array, tmp: Uint32Array): void {
  const blocks = 2 * r;
  // X = last block
  tmp.set(input.subarray((blocks - 1) * 16, blocks * 16));
  for (let i = 0; i < blocks; i++) {
    for (let w = 0; w < 16; w++) tmp[w] ^= input[i * 16 + w];
    x.set(tmp);
    salsa20_8(x);
    tmp.set(x);
    // Y_i = X  → store to even/odd ordering at the end; write directly:
    // standard: output[i] = X but reordered: even indices first half, odd second half
    const dest = i % 2 === 0 ? (i / 2) * 16 : (r + (i - 1) / 2) * 16;
    output.set(x, dest);
  }
}

/** Little-endian load of 16-word blocks. */
function loadLE(bytes: Uint8Array, words: Uint32Array, count: number): void {
  for (let i = 0; i < count; i++) {
    const o = i * 4;
    words[i] =
      (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
  }
}

function storeLE(words: Uint32Array, bytes: Uint8Array, count: number): void {
  for (let i = 0; i < count; i++) {
    const w = words[i];
    const o = i * 4;
    bytes[o] = w & 0xff;
    bytes[o + 1] = (w >>> 8) & 0xff;
    bytes[o + 2] = (w >>> 16) & 0xff;
    bytes[o + 3] = (w >>> 24) & 0xff;
  }
}

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  keyLen: number;
}

/**
 * scrypt(P, S, N, r, p, dkLen) per RFC 7914.
 * Async because the seeding PBKDF2 uses Web Crypto; the memory-hard core is pure JS.
 */
export async function scrypt(
  password: Uint8Array,
  salt: Uint8Array,
  params: ScryptParams,
): Promise<Uint8Array> {
  const { N, r, p, keyLen } = params;
  if (N < 2 || (N & (N - 1)) !== 0) throw new Error('scrypt: N must be a power of 2 >= 2');
  if (r < 1 || p < 1) throw new Error('scrypt: r and p must be >= 1');
  const blockWords = 32 * r; // 128*r bytes in words
  const bBytes = 128 * r * p;

  const B = await pbkdf2Sha256(password, salt, 1, bBytes);
  const words = new Uint32Array(bBytes / 4);
  loadLE(B, words, bBytes / 4);

  const vWords = new Uint32Array(32 * r * N);
  const xy = new Uint32Array(blockWords);
  const y = new Uint32Array(blockWords);
  const x = new Uint32Array(16);
  const tmp = new Uint32Array(16);

  for (let pi = 0; pi < p; pi++) {
    const off = pi * blockWords;
    xy.set(words.subarray(off, off + blockWords));

    // ROMix: fill V
    for (let i = 0; i < N; i++) {
      vWords.set(xy, i * blockWords);
      blockMix(xy, y, r, x, tmp);
      xy.set(y);
    }
    // ROMix: randomize
    for (let i = 0; i < N; i++) {
      // Integerify(xy) mod N = first word of last block
      const j = xy[blockWords - 16] & (N - 1);
      const vo = j * blockWords;
      for (let w = 0; w < blockWords; w++) xy[w] ^= vWords[vo + w];
      blockMix(xy, y, r, x, tmp);
      xy.set(y);
    }
    words.set(xy, off);
  }

  storeLE(words, B, bBytes / 4);
  // Final PBKDF2 over B
  const dk = await pbkdf2Sha256(password, B, 1, keyLen);
  B.fill(0);
  words.fill(0);
  vWords.fill(0);
  return dk;
}

export const MASK32 = MASK;
