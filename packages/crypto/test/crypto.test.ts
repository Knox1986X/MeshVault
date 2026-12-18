import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scrypt } from '../src/scrypt.ts';
import { toHex, utf8, fromHex } from '../src/bytes.ts';
import { pbkdf2Sha256, hkdfSha256, sha256 } from '../src/primitives.ts';
import nodeCrypto from 'node:crypto';

// RFC 7914 test vectors
test('RFC 7914 vector 1: scrypt("", "", 16, 1, 1, 64)', async () => {
  const dk = await scrypt(new Uint8Array(0), new Uint8Array(0), { N: 16, r: 1, p: 1, keyLen: 64 });
  assert.equal(
    toHex(dk),
    '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442' +
      'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
  );
});

test('RFC 7914 vector 2 params (password/NaCl/1024/8/16) — cross-checked vs Node native', async () => {
  // Same params as RFC 7914 §12 vector 2; expected output verified against OpenSSL via node:crypto.
  const dk = await scrypt(utf8('password'), utf8('NaCl'), { N: 1024, r: 8, p: 16, keyLen: 64 });
  const native = nodeCrypto.scryptSync('password', 'NaCl', 64, {
    N: 1024,
    r: 8,
    p: 16,
    maxmem: 256 * 1024 * 1024,
  });
  assert.equal(toHex(dk), native.toString('hex'));
});

test('cross-check against Node native scrypt (oracle)', async () => {
  const cases: Array<[string, string, { N: number; r: number; p: number; keyLen: number }]> = [
    ['pw', 'salt', { N: 16, r: 1, p: 1, keyLen: 32 }],
    ['another password', 'a different salt', { N: 1024, r: 8, p: 1, keyLen: 32 }],
    ['x', 'y', { N: 4096, r: 8, p: 2, keyLen: 64 }],
    ['длинный пароль', 'соль', { N: 16384, r: 8, p: 1, keyLen: 32 }],
  ];
  for (const [pw, salt, params] of cases) {
    const mine = await scrypt(utf8(pw), utf8(salt), params);
    const native = nodeCrypto.scryptSync(pw, salt, params.keyLen, {
      N: params.N,
      r: params.r,
      p: params.p,
      maxmem: 256 * 1024 * 1024,
    });
    assert.equal(toHex(mine), native.toString('hex'), `mismatch for N=${params.N} r=${params.r} p=${params.p}`);
  }
});

test('pbkdf2 cross-check against Node', async () => {
  const mine = await pbkdf2Sha256(utf8('pw'), utf8('salt'), 1000, 32);
  const native = nodeCrypto.pbkdf2Sync('pw', 'salt', 1000, 32, 'sha256');
  assert.equal(toHex(mine), native.toString('hex'));
});

test('hkdf cross-check against Node', async () => {
  const ikm = utf8('input key material');
  const salt = utf8('some salt');
  const info = utf8('vaultx:test:v1');
  const mine = await hkdfSha256(ikm, salt, info, 32);
  const native = new Uint8Array(nodeCrypto.hkdfSync('sha256', ikm, salt, info, 32));
  assert.equal(toHex(mine), toHex(native));
});

test('sha256 known vector', async () => {
  assert.equal(
    toHex(await sha256(utf8('abc'))),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );
});

test('scrypt rejects non-power-of-two N', async () => {
  await assert.rejects(() => scrypt(utf8('a'), utf8('b'), { N: 17, r: 1, p: 1, keyLen: 32 }));
});

test('performance sanity: default-class params complete in reasonable time', async () => {
  const start = Date.now();
  await scrypt(utf8('correct horse battery staple'), utf8('0123456789abcdef'), {
    N: 16384,
    r: 8,
    p: 1,
    keyLen: 32,
  });
  const ms = Date.now() - start;
  assert.ok(ms < 8000, `scrypt N=16384 took ${ms}ms (limit 8s)`);
});

test('fromHex/toHex used consistently', () => {
  assert.equal(toHex(fromHex('deadbeef')), 'deadbeef');
});
