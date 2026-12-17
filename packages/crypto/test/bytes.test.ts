import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toB64url, fromB64url, toHex, fromHex, utf8, concat, timingSafeEqual, randomBytes } from '../src/bytes.ts';

test('base64url roundtrip across sizes', () => {
  for (const n of [0, 1, 2, 3, 4, 5, 17, 255, 1024]) {
    const data = randomBytes(n);
    const s = toB64url(data);
    assert.equal(s.includes('='), false);
    assert.equal(s.includes('+'), false);
    assert.equal(s.includes('/'), false);
    assert.deepEqual(fromB64url(s), data);
  }
});

test('base64url known vector', () => {
  assert.equal(toB64url(utf8('f')), 'Zg');
  assert.equal(toB64url(utf8('fo')), 'Zm8');
  assert.equal(toB64url(utf8('foo')), 'Zm9v');
  assert.equal(toB64url(utf8('foob')), 'Zm9vYg');
  assert.equal(toB64url(utf8('fooba')), 'Zm9vYmE');
  assert.equal(toB64url(utf8('foobar')), 'Zm9vYmFy');
});

test('hex roundtrip', () => {
  const data = randomBytes(33);
  assert.deepEqual(fromHex(toHex(data)), data);
  assert.throws(() => fromHex('abc'));
});

test('concat', () => {
  const a = new Uint8Array([1, 2]);
  const b = new Uint8Array([3]);
  assert.deepEqual(concat(a, b), new Uint8Array([1, 2, 3]));
});

test('timingSafeEqual', () => {
  assert.ok(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])));
  assert.ok(!timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])));
  assert.ok(!timingSafeEqual(new Uint8Array([1]), new Uint8Array([1, 2])));
});
