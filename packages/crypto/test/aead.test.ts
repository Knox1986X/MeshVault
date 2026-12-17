import { test } from 'node:test';
import assert from 'node:assert/strict';
import { seal, open, makeAad, sealJson, openJson } from '../src/aead.ts';
import { randomBytes, utf8, toHex } from '../src/bytes.ts';

test('envelope roundtrip', async () => {
  const key = randomBytes(32);
  const aad = makeAad('item', 'vault1', 'obj1', 1);
  const env = await seal(key, utf8('secret payload'), aad);
  const pt = await open(key, env, aad);
  assert.equal(new TextDecoder().decode(pt), 'secret payload');
});

test('tampered ciphertext is rejected', async () => {
  const key = randomBytes(32);
  const aad = makeAad('item', 'v', 'o', 1);
  const env = await seal(key, utf8('data'), aad);
  const ct = Buffer.from(env.ct, 'base64url');
  ct[0] ^= 0xff;
  env.ct = ct.toString('base64url');
  await assert.rejects(() => open(key, env, aad));
});

test('AAD mismatch (relocation) is rejected', async () => {
  const key = randomBytes(32);
  const aad = makeAad('item', 'vault1', 'obj1', 1);
  const env = await seal(key, utf8('data'), aad);
  const wrongAad = makeAad('item', 'vault1', 'obj2', 1); // moved to another object
  await assert.rejects(() => open(key, env, wrongAad), /AAD/);
});

test('wrong key is rejected', async () => {
  const aad = makeAad('item', 'v', 'o', 1);
  const env = await seal(randomBytes(32), utf8('data'), aad);
  await assert.rejects(() => open(randomBytes(32), env, aad));
});

test('truncated ciphertext is rejected', async () => {
  const key = randomBytes(32);
  const aad = makeAad('item', 'v', 'o', 1);
  const env = await seal(key, utf8('longer payload here'), aad);
  const ct = Buffer.from(env.ct, 'base64url').subarray(0, 8);
  env.ct = ct.toString('base64url');
  await assert.rejects(() => open(key, env, aad));
});

test('sealJson/openJson roundtrip', async () => {
  const key = randomBytes(32);
  const aad = makeAad('doc', 'v', 'd', 3);
  const env = await sealJson(key, { hello: ['world', 42], nested: { a: true } }, aad);
  const back = await openJson<{ hello: string[]; nested: { a: boolean } }>(key, env, aad);
  assert.deepEqual(back, { hello: ['world', 42], nested: { a: true } });
});

test('nonces differ across seals of identical plaintext', async () => {
  const key = randomBytes(32);
  const aad = makeAad('item', 'v', 'o', 1);
  const e1 = await seal(key, utf8('same'), aad);
  const e2 = await seal(key, utf8('same'), aad);
  assert.notEqual(e1.iv, e2.iv);
  assert.notEqual(e1.ct, e2.ct);
  assert.equal(toHex(await open(key, e1, aad)), toHex(await open(key, e2, aad)));
});
