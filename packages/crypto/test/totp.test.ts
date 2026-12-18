import { test } from 'node:test';
import assert from 'node:assert/strict';
import { totp, totpVerify, otpauthUri, generateTotpSecret, toBase32, fromBase32 } from '../src/totp.ts';
import { utf8 } from '../src/bytes.ts';

// RFC 6238 Appendix B test vectors (secret = ASCII "12345678901234567890")
const RFC_SECRET = utf8('12345678901234567890');

test('RFC 6238 SHA1 vectors', async () => {
  const cases: Array<[number, string]> = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ];
  for (const [t, expected] of cases) {
    const r = await totp(RFC_SECRET, { digits: 8, timestamp: t * 1000 });
    assert.equal(r.code, expected, `T=${t}`);
  }
});

test('6-digit default and remaining time', async () => {
  const r = await totp(RFC_SECRET, { timestamp: 59_000 });
  assert.equal(r.code.length, 6);
  assert.ok(r.remainingMs > 0 && r.remainingMs <= 30_000);
});

test('verify accepts current and adjacent windows, rejects others', async () => {
  const secret = generateTotpSecret();
  const now = 1_700_000_000_000;
  const current = await totp(secret, { timestamp: now });
  assert.ok(await totpVerify(secret, current.code, { timestamp: now }));
  assert.ok(await totpVerify(secret, current.code, { timestamp: now + 30_000 })); // next window
  assert.ok(!(await totpVerify(secret, '000000', { timestamp: now, window: 0 })));
});

test('otpauth URI format', () => {
  const uri = otpauthUri({ secret: 'JBSWY3DPEHPK3PXP', account: 'user@example.com', issuer: 'VaultX' });
  assert.ok(uri.startsWith('otpauth://totp/VaultX:user%40example.com?'));
  assert.ok(uri.includes('secret=JBSWY3DPEHPK3PXP'));
  assert.ok(uri.includes('issuer=VaultX'));
});

test('base32 roundtrip', () => {
  const secret = generateTotpSecret(20);
  const b32 = toBase32(secret);
  assert.match(b32, /^[A-Z2-7]+$/);
  assert.deepEqual(fromBase32(b32), secret);
});
