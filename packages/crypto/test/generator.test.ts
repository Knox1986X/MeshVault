import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generatePassword, generatePassphrase, generatePin, generateUsername } from '../src/generator.ts';
import { estimateStrength } from '../src/strength.ts';
import { checkBreachLocal, checkBreachRemote } from '../src/breach.ts';
import { WORDLIST } from '../src/wordlist.ts';
import { toHex, utf8 } from '../src/bytes.ts';
import { sha1 } from '../src/primitives.ts';

test('password: length, classes, uniqueness', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 50; i++) {
    const pw = generatePassword({ length: 20 });
    assert.equal(pw.length, 20);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[^a-zA-Z0-9]/);
    seen.add(pw);
  }
  assert.equal(seen.size, 50, 'passwords must be unique across draws');
});

test('password: excludeAmbiguous drops look-alikes', () => {
  for (let i = 0; i < 20; i++) {
    const pw = generatePassword({ length: 40, excludeAmbiguous: true, symbols: false });
    for (const c of '0O1lI') assert.ok(!pw.includes(c), `ambiguous char ${c} found in ${pw}`);
  }
});

test('password: no symbols / digits-only options respected', () => {
  const noSym = generatePassword({ length: 16, symbols: false });
  assert.ok(!/[^a-zA-Z0-9]/.test(noSym));
  assert.throws(() => generatePassword({ length: 10, upper: false, lower: false, digits: false, symbols: false }));
});

test('passphrase: word count and vocabulary', () => {
  const phrase = generatePassphrase({ words: 6 });
  const parts = phrase.split('-');
  assert.equal(parts.length, 6);
  for (const p of parts) assert.ok(WORDLIST.includes(p.toLowerCase().replace(/\d+$/, '')), `unknown word ${p}`);
  const strength = estimateStrength(phrase);
  assert.ok(strength.bits >= 50, `passphrase should be decent: ${strength.bits} bits`);
});

test('wordlist sanity: >=448 unique lowercase words', () => {
  assert.ok(WORDLIST.length >= 448, `only ${WORDLIST.length} words`);
  assert.equal(new Set(WORDLIST).size, WORDLIST.length, 'duplicate words in list');
  for (const w of WORDLIST) assert.match(w, /^[a-z]{3,10}$/);
});

test('pin: digits only, length, avoidRepeats', () => {
  for (let i = 0; i < 20; i++) {
    const pin = generatePin({ length: 6, avoidRepeats: true });
    assert.match(pin, /^\d{6}$/);
    for (let j = 1; j < pin.length; j++) assert.notEqual(pin[j], pin[j - 1]);
  }
});

test('username generator produces plausible handles', () => {
  const u = generateUsername();
  assert.match(u, /^[a-z]+[._-]\w+\d{3}$/);
});

test('strength: weak vs strong discrimination', () => {
  const weak = estimateStrength('password');
  assert.equal(weak.score, 0);
  assert.ok(weak.warnings.length > 0);
  assert.equal(estimateStrength('123456').score, 0);
  assert.equal(estimateStrength('qwerty').score, 0);
  const strong = estimateStrength(generatePassword({ length: 24 }));
  assert.ok(strong.score >= 3, `generated 24-char password scored ${strong.score} (${strong.bits} bits)`);
  const fair = estimateStrength('Sunflower23');
  assert.ok(fair.score <= 2);
  const seq = estimateStrength('AbcdEfgh1234');
  assert.ok(seq.warnings.some((w) => w.includes('sequence')));
});

test('breach: local set detects known hash', async () => {
  const pw = 'correct horse battery staple';
  const hex = toHex(await sha1(utf8(pw)));
  const lines = [`${hex.slice(0, 5)}:${hex.slice(5)}:42`]; // wait — local format is "HASH:count"
  // Use supported formats: flat "FULLHASH:count"
  const flat = [`${hex}:42`];
  const hit = await checkBreachLocal(pw, flat);
  assert.equal(hit.count, 42);
  assert.equal(hit.source, 'local-set');
  const miss = await checkBreachLocal('never seen this password 9x7', flat);
  assert.equal(miss.count, 0);
  void lines;
});

test('breach: remote k-anonymity sends only 5-char prefix', async () => {
  const pw = 'hunter22';
  const hex = toHex(await sha1(utf8(pw)));
  let requested: string | null = null;
  const result = await checkBreachRemote(pw, async (prefix) => {
    requested = prefix;
    return `${hex.slice(5).toUpperCase()}:7\r\n00000000000000000000000000000000000000:1\r\n`;
  });
  assert.equal(requested, hex.slice(0, 5).toUpperCase());
  assert.equal(result.count, 7);
  assert.equal(result.source, 'remote-k-anonymity');
  // full hash must never appear in what we send
  assert.notEqual(requested, hex.toUpperCase());
});
