import { test } from 'node:test';
import assert from 'node:assert/strict';
import { crc32, createZip } from '../src/zip.ts';

const enc = new TextEncoder();

test('crc32 matches the standard test vector', () => {
  // canonical check value for "123456789"
  assert.equal(crc32(enc.encode('123456789')), 0xcbf43926);
});

test('crc32 of empty input is 0', () => {
  assert.equal(crc32(new Uint8Array(0)), 0);
});

/** Minimal ZIP reader used only by tests (central directory walk). */
function parseZip(zip: Uint8Array): { name: string; data: Uint8Array; crc: number; flags: number }[] {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  let eocd = -1;
  for (let i = zip.length - 22; i >= 0; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  assert.notEqual(eocd, -1, 'EOCD record must exist');
  const count = dv.getUint16(eocd + 10, true);
  const cdOffset = dv.getUint32(eocd + 16, true);
  const entries: { name: string; data: Uint8Array; crc: number; flags: number }[] = [];
  let p = cdOffset;
  for (let n = 0; n < count; n++) {
    assert.equal(dv.getUint32(p, true), 0x02014b50, 'central header signature');
    const flags = dv.getUint16(p + 8, true);
    const crc = dv.getUint32(p + 16, true);
    const size = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const rel = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(zip.subarray(p + 46, p + 46 + nameLen));
    assert.equal(dv.getUint32(rel, true), 0x04034b50, 'local header signature');
    const lNameLen = dv.getUint16(rel + 26, true);
    const data = zip.subarray(rel + 30 + lNameLen, rel + 30 + lNameLen + size);
    entries.push({ name, data, crc, flags });
    p += 46 + nameLen;
  }
  return entries;
}

test('createZip round-trips names, bytes and CRCs (incl. unicode paths)', () => {
  const a = enc.encode('hello vault');
  const b = new Uint8Array([0, 1, 2, 255, 128]);
  const zip = createZip(
    [
      { name: 'readme.txt', data: a },
      { name: 'папка/фото.bin', data: b },
      { name: 'empty.dat', data: new Uint8Array(0) },
    ],
    new Date(2026, 0, 2, 3, 4, 6),
  );
  assert.equal(zip[0], 0x50); // 'P'
  assert.equal(zip[1], 0x4b); // 'K'
  const entries = parseZip(zip);
  assert.equal(entries.length, 3);
  assert.equal(entries[0].name, 'readme.txt');
  assert.deepEqual([...entries[0].data], [...a]);
  assert.equal(entries[1].name, 'папка/фото.bin');
  assert.deepEqual([...entries[1].data], [...b]);
  assert.equal(entries[2].name, 'empty.dat');
  assert.equal(entries[2].data.length, 0);
  // CRCs recorded in the archive match recomputed values
  assert.equal(entries[0].crc, crc32(a));
  assert.equal(entries[1].crc, crc32(b));
  // UTF-8 name flag (bit 11) set on every entry
  for (const e of entries) assert.equal(e.flags & 0x0800, 0x0800);
});

test('createZip of zero entries still yields a valid empty archive', () => {
  const zip = createZip([], new Date(2026, 5, 1));
  const entries = parseZip(zip);
  assert.equal(entries.length, 0);
});

test('entry count guard rejects >65535 entries (no ZIP64)', () => {
  assert.throws(
    () => createZip(Array.from({ length: 0x10000 }, (_, i) => ({ name: `f${i}`, data: new Uint8Array(0) }))),
    /65535/,
  );
});
