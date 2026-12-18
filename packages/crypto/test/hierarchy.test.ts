import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVault, unlockVault, changeMasterPassword } from '../src/hierarchy.ts';
import { defaultKdfParams, deriveKek, assertKdfAboveFloor } from '../src/kdf.ts';
import { randomBytes, toHex } from '../src/bytes.ts';

test('create + unlock roundtrip with default (scrypt) params', async () => {
  const { header, deviceKey, unlocked } = await createVault('correct horse battery staple');
  assert.equal(header.version, 1);
  assert.equal(header.kdf.alg, 'scrypt');
  assert.equal(header.hasDeviceKey, false);
  const dek1 = toHex(unlocked.dek);
  unlocked.lock();

  const u2 = await unlockVault('correct horse battery staple', header);
  assert.equal(toHex(u2.dek), dek1);
  // subkeys are domain-separated
  const k1 = await u2.subkey('items');
  const k2 = await u2.subkey('files');
  assert.notEqual(toHex(k1), toHex(k2));
  // deterministic across unlocks
  const u3 = await unlockVault('correct horse battery staple', header);
  assert.equal(toHex(await u3.subkey('items')), toHex(k1));
  u2.lock();
  u3.lock();
  void deviceKey;
});

test('wrong password rejected', async () => {
  const { header, unlocked } = await createVault('right password');
  unlocked.lock();
  await assert.rejects(() => unlockVault('wrong password', header), /incorrect master password/);
});

test('device key variant requires device key to unlock', async () => {
  const { header, deviceKey, unlocked } = await createVault('pw with device', { withDeviceKey: true });
  assert.ok(header.hasDeviceKey);
  assert.ok(deviceKey && deviceKey.length === 32);
  unlocked.lock();
  await assert.rejects(() => unlockVault('pw with device', header, null), /device key/);
  const u = await unlockVault('pw with device', header, deviceKey);
  u.lock();
  // wrong device key also fails
  await assert.rejects(() => unlockVault('pw with device', header, randomBytes(32)), /incorrect/);
});

test('change master password rewraps DEK (same vault key, new KDF salt)', async () => {
  const { header, unlocked } = await createVault('old password here');
  const dekBefore = toHex(unlocked.dek);
  unlocked.lock();

  const { header: h2, unlocked: u2 } = await changeMasterPassword(header, 'old password here', 'new password here');
  assert.notEqual(h2.kdf.salt, header.kdf.salt);
  assert.equal(toHex(u2.dek), dekBefore); // DEK preserved
  u2.lock();

  const u3 = await unlockVault('new password here', h2);
  assert.equal(toHex(u3.dek), dekBefore);
  u3.lock();
  await assert.rejects(() => unlockVault('old password here', h2));
});

test('KDF floor enforcement', async () => {
  const weakScrypt = { alg: 'scrypt' as const, salt: 'AAAA', N: 1024, r: 8, p: 1, keyLen: 32 };
  assert.throws(() => assertKdfAboveFloor(weakScrypt), /floor/);
  const weakPbkdf2 = { alg: 'pbkdf2-sha256' as const, salt: 'AAAA', iterations: 1000, keyLen: 32 };
  assert.throws(() => assertKdfAboveFloor(weakPbkdf2), /floor/);
  const good = defaultKdfParams('pbkdf2-sha256');
  assert.doesNotThrow(() => assertKdfAboveFloor(good));
  // deriveKek also refuses weak params
  await assert.rejects(() => deriveKek('pw', weakScrypt));
});

test('pbkdf2 KDF path works end-to-end', async () => {
  const params = defaultKdfParams('pbkdf2-sha256');
  const kek = await deriveKek('master password', params);
  assert.equal(kek.length, 32);
  const kek2 = await deriveKek('master password', params);
  assert.equal(toHex(kek), toHex(kek2));
});

test('short master password refused at creation', async () => {
  await assert.rejects(() => createVault('short'));
});
