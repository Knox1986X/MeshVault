import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildIndex, search, pushHistory, tokenize } from '../src/search.ts';
import type { SearchDoc } from '../src/search.ts';
import { planEffects, starterRules, ruleMatches, matchCondition } from '../src/automation.ts';
import type { AutomationEvent } from '../src/automation.ts';
import { createBackup, restoreBackup, verifyBackupIntegrity } from '../src/backup.ts';
import { merge3, resolveConflict } from '../src/sync.ts';
import type { Syncable } from '../src/sync.ts';
import {
  encryptFileParts, decryptFileParts, findDuplicates, addFileMeta, trashFile, purgeExpired, restoreFile,
} from '../src/files.ts';
import { createDefaultVault, addItem, addNote } from '@vaultx/vault';

// ---------- search ----------

const docs: SearchDoc[] = [
  { id: 'i1', kind: 'item', title: 'GitHub', text: 'octocat octocat@example.com code hosting', tags: ['dev', 'work'], date: '2026-01-05' },
  { id: 'i2', kind: 'item', title: 'Netflix', text: 'family@example.com streaming', tags: ['media'], date: '2026-02-01' },
  { id: 'n1', kind: 'note', title: 'Architecture', text: 'zero knowledge envelope design notes', tags: ['work'], date: '2026-01-20' },
  { id: 'f1', kind: 'file', title: 'photo.jpg', text: 'image vacation', tags: ['photo'], date: '2026-03-01', size: 2048 },
  { id: 'f2', kind: 'file', title: 'report.pdf', text: 'quarterly report finance', tags: ['docs'], date: '2025-12-01', size: 10 * 1024 * 1024 },
];

test('search: title match ranks first, AND semantics', () => {
  const idx = buildIndex(docs);
  const r = search(idx, 'git');
  assert.ok(r.length >= 1);
  assert.equal(r[0].doc.id, 'i1');
  // AND: both tokens must match somewhere
  const r2 = search(idx, 'zero envelope');
  assert.deepEqual(r2.map((x) => x.doc.id), ['n1']);
  const r3 = search(idx, 'zero netflix');
  assert.equal(r3.length, 0);
});

test('search: prefix type-ahead and cyrillic tokenization', () => {
  const idx = buildIndex([...docs, { id: 'n2', kind: 'note', title: 'Пароли', text: 'заметки о ключах', tags: [] }]);
  const r = search(idx, 'arch');
  assert.equal(r[0]?.doc.id, 'n1');
  const ru = search(idx, 'заметки');
  assert.equal(ru[0]?.doc.id, 'n2');
  assert.deepEqual(tokenize('Привет, Мир 2026!'), ['привет', 'мир', '2026']);
});

test('search: filters by kind, tag, date, size', () => {
  const idx = buildIndex(docs);
  assert.equal(search(idx, '', { kind: 'note' }).length, 1);
  assert.equal(search(idx, '', { tag: 'work' }).length, 2);
  assert.equal(search(idx, '', { dateFrom: '2026-01-01' }).length, 4);
  assert.equal(search(idx, '', { sizeMin: 5 * 1024 * 1024 }).length, 1);
  assert.equal(search(idx, 'report', { kind: 'note' }).length, 0);
});

test('search history dedups and caps', () => {
  let h = pushHistory([], { query: 'a', at: 't1', resultCount: 1 });
  h = pushHistory(h, { query: 'b', at: 't2', resultCount: 2 });
  h = pushHistory(h, { query: 'a', at: 't3', resultCount: 3 });
  assert.equal(h.length, 2);
  assert.equal(h[0].query, 'a');
  assert.equal(h[0].at, 't3');
});

// ---------- automation ----------

test('automation: photo upload triggers Photos actions', () => {
  const rules = starterRules();
  const event: AutomationEvent = {
    trigger: 'file.uploaded',
    at: new Date().toISOString(),
    payload: { kind: 'file', mime: 'image/jpeg', size: 5000 },
  };
  const effects = planEffects(rules, event);
  const types = effects.map((e) => e.action.type);
  assert.ok(types.includes('addTag'));
  assert.ok(types.includes('suggestFolder'));
  assert.ok(!types.includes('requestCategory'), 'PDF rule must not fire for images');
});

test('automation: PDF, tag, strength, api_key triggers', () => {
  const rules = starterRules();
  const pdf = planEffects(rules, { trigger: 'file.uploaded', at: '', payload: { mime: 'application/pdf' } });
  assert.ok(pdf.some((e) => e.action.type === 'requestCategory'));

  const tagged = planEffects(rules, { trigger: 'tag.added', at: '', payload: { tags: ['backup'] } });
  assert.ok(tagged.some((e) => e.action.type === 'createBackup'));

  const weak = planEffects(rules, { trigger: 'item.created', at: '', payload: { type: 'login', strength: 22 } });
  assert.ok(weak.some((e) => e.action.type === 'runAudit'));

  const api = planEffects(rules, { trigger: 'item.created', at: '', payload: { type: 'api_key' } });
  assert.ok(api.some((e) => e.action.type === 'notify'));
});

test('automation: disabled rules and mismatched triggers never fire', () => {
  const rules = starterRules().map((r) => ({ ...r, enabled: false }));
  assert.equal(planEffects(rules, { trigger: 'file.uploaded', at: '', payload: { mime: 'image/png' } }).length, 0);
  const active = starterRules();
  const wrongTrigger = planEffects(active, { trigger: 'vault.unlocked', at: '', payload: { mime: 'image/png' } });
  assert.equal(wrongTrigger.length, 0);
});

test('automation: condition operators', () => {
  const payload = { title: 'Backup drive', tags: ['backup', 'disk'], size: 500, strength: 90 };
  assert.ok(matchCondition(payload, { field: 'tag', op: 'eq', value: 'backup' }));
  assert.ok(!matchCondition(payload, { field: 'tag', op: 'eq', value: 'photo' }));
  assert.ok(matchCondition(payload, { field: 'title', op: 'contains', value: 'drive' }));
  assert.ok(matchCondition(payload, { field: 'size', op: 'gt', value: '100' }));
  assert.ok(matchCondition(payload, { field: 'strength', op: 'lt', value: '100' }));
  assert.ok(matchCondition(payload, { field: 'title', op: 'neq', value: 'x' }));
});

test('automation: ruleMatches requires ALL conditions', () => {
  const rule = {
    id: 'r', name: 'r', enabled: true, trigger: 'item.created' as const,
    conditions: [
      { field: 'type' as const, op: 'eq' as const, value: 'login' },
      { field: 'title' as const, op: 'contains' as const, value: 'bank' },
    ],
    actions: [], createdAt: '',
  };
  assert.ok(ruleMatches(rule, { trigger: 'item.created', at: '', payload: { type: 'login', title: 'Bank portal' } }));
  assert.ok(!ruleMatches(rule, { trigger: 'item.created', at: '', payload: { type: 'login', title: 'Mail' } }));
  assert.ok(!ruleMatches(rule, { trigger: 'item.updated', at: '', payload: { type: 'login', title: 'Bank portal' } }));
});

// ---------- backup ----------

test('backup: full roundtrip with files', async () => {
  let doc = createDefaultVault();
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'Site', fields: [{ label: 'Password', type: 'password', value: 'p' }] }).doc;
  doc = addNote(doc, { title: 'N1', body: 'hello' }).doc;
  const files = [{ id: 'f1', name: 'photo.jpg', mime: 'image/jpeg', bytes: Buffer.from('JPEGDATA').toString('base64') }];

  const backup = await createBackup({ doc, files }, 'backup pw 12345');
  assert.equal(String.fromCharCode(...backup.subarray(0, 4)), 'VXB1');

  // structural verify without password
  const check = await verifyBackupIntegrity(backup);
  assert.ok(check.ok);
  assert.equal(check.header?.format, 'vxbackup');
  assert.equal(check.header?.chunking.count, 1);

  const restored = await restoreBackup(backup, 'backup pw 12345');
  assert.equal(restored.doc.items[0].title, 'Site');
  assert.equal(restored.doc.notes[0].body, 'hello');
  assert.equal(restored.files[0].name, 'photo.jpg');
  assert.equal(Buffer.from(restored.files[0].bytes, 'base64').toString(), 'JPEGDATA');

  // no plaintext leak in container
  const asText = Buffer.from(backup).toString('latin1');
  assert.ok(!asText.includes('JPEGDATA'));
  assert.ok(!asText.includes('backup pw'));

  await assert.rejects(() => restoreBackup(backup, 'wrong pw'), /wrong password|authentication/i);
});

test('backup: tampering and truncation detected', async () => {
  const doc = createDefaultVault();
  const backup = await createBackup({ doc }, 'pw');

  // flip a byte in the body
  const tampered = new Uint8Array(backup);
  tampered[tampered.length - 40] ^= 0xff;
  const c1 = await verifyBackupIntegrity(tampered);
  assert.equal(c1.ok, false);

  // truncation
  const truncated = backup.subarray(0, backup.length - 10);
  const c2 = await verifyBackupIntegrity(truncated);
  assert.equal(c2.ok, false);

  // not a backup at all
  const c3 = await verifyBackupIntegrity(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
  assert.equal(c3.ok, false);
});

test('backup: large payload chunking (>4MB)', async () => {
  const doc = createDefaultVault();
  const big = 'x'.repeat(4 * 1024 * 1024 + 1234);
  const files = [{ id: 'big', name: 'big.txt', mime: 'text/plain', bytes: Buffer.from(big).toString('base64') }];
  const backup = await createBackup({ doc, files }, 'pw');
  const check = await verifyBackupIntegrity(backup);
  assert.ok(check.ok);
  assert.equal(check.header?.chunking.count, 2);
  const restored = await restoreBackup(backup, 'pw');
  assert.equal(Buffer.from(restored.files[0].bytes, 'base64').toString(), big);
});

// ---------- sync merge ----------

interface Ent extends Syncable { title: string; tags?: string[] }

const base: Ent[] = [
  { id: 'a', rev: 1, updatedAt: '2026-01-01', title: 'A' },
  { id: 'b', rev: 1, updatedAt: '2026-01-01', title: 'B' },
  { id: 'c', rev: 1, updatedAt: '2026-01-01', title: 'C' },
];

test('sync: one-sided edits win cleanly', () => {
  const local = base.map((x) => (x.id === 'a' ? { ...x, title: 'A-local', rev: 2, updatedAt: '2026-01-02' } : x));
  const { merged, conflicts } = merge3(base, local, base);
  assert.equal(conflicts.length, 0);
  assert.equal(merged.find((x) => x.id === 'a')?.title, 'A-local');
});

test('sync: concurrent edits → newer primary + conflict copy', () => {
  const local = base.map((x) => (x.id === 'b' ? { ...x, title: 'B-local', rev: 2, updatedAt: '2026-01-05' } : x));
  const remote = base.map((x) => (x.id === 'b' ? { ...x, title: 'B-remote', rev: 2, updatedAt: '2026-01-03' } : x));
  const { merged, conflicts } = merge3(base, local, remote);
  assert.equal(conflicts.length, 1);
  assert.equal(merged.find((x) => x.id === 'b')?.title, 'B-local'); // newer wins
  assert.equal(conflicts[0].conflictCopy.title, 'B-remote'); // older preserved
  // resolve keeping copy
  const resolved = resolveConflict({ merged, conflicts }, 'b', 'copy');
  assert.equal(resolved.merged.find((x) => x.id === 'b')?.title, 'B-remote');
  assert.equal(resolved.conflicts.length, 0);
});

test('sync: tombstones propagate (deletion not resurrected)', () => {
  const local = base.map((x) => (x.id === 'c' ? { ...x, deletedAt: '2026-01-10' } : x));
  const { merged, conflicts } = merge3(base, local, base);
  assert.equal(conflicts.length, 0);
  assert.ok(merged.find((x) => x.id === 'c')?.deletedAt);
});

test('sync: edit vs delete → edit survives with flagged conflict', () => {
  const local = base.map((x) => (x.id === 'c' ? { ...x, deletedAt: '2026-01-10' } : x));
  const remote = base.map((x) => (x.id === 'c' ? { ...x, title: 'C-remote-edit', rev: 2, updatedAt: '2026-01-11' } : x));
  const { merged, conflicts } = merge3(base, local, remote);
  assert.equal(merged.find((x) => x.id === 'c')?.title, 'C-remote-edit');
  assert.equal(conflicts.length, 1);
  assert.match(conflicts[0].conflictCopy.title, /deleted locally/);
});

test('sync: additions on both sides with identical content dedup', () => {
  const add: Ent = { id: 'new', rev: 1, updatedAt: '2026-01-02', title: 'New' };
  const { merged, conflicts } = merge3(base, [...base, add], [...base, add]);
  assert.equal(conflicts.length, 0);
  assert.equal(merged.filter((x) => x.id === 'new').length, 1);
});

test('sync: addition on one side only is kept', () => {
  const add: Ent = { id: 'new', rev: 1, updatedAt: '2026-01-02', title: 'New' };
  const { merged } = merge3(base, [...base, add], base);
  assert.ok(merged.find((x) => x.id === 'new'));
});

// ---------- files ----------

function randBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) crypto.getRandomValues(out.subarray(off, Math.min(off + 65536, n)));
  return out;
}

test('files: multi-part encrypt/decrypt roundtrip', async () => {
  const key = randBytes(32);
  const data = randBytes(4 * 1024 * 1024 + 777); // 2 parts
  const enc = await encryptFileParts(key, 'file123', data);
  assert.equal(enc.parts.length, 2);
  assert.equal(enc.size, data.length);
  const dec = await decryptFileParts(key, 'file123', enc.parts, 2);
  assert.deepEqual(dec, data);
  // sha256 dedup hash differs from other content
  const enc2 = await encryptFileParts(key, 'file123', data.subarray(0, 100));
  assert.notEqual(enc.sha256, enc2.sha256);
});

test('files: tampered or reordered parts are rejected', async () => {
  const key = randBytes(32);
  const data = randBytes(4 * 1024 * 1024 * 2 + 10);
  const enc = await encryptFileParts(key, 'fid', data);

  // tamper
  const bad = enc.parts.map((p) => ({ ...p, ct: new Uint8Array(p.ct) }));
  bad[0].ct[5] ^= 0x01;
  await assert.rejects(() => decryptFileParts(key, 'fid', bad, 3), /part 0/);

  // reorder
  const swapped = [enc.parts[1], enc.parts[0], enc.parts[2]];
  await assert.rejects(() => decryptFileParts(key, 'fid', swapped, 3), /authentication/i);

  // wrong fileId (AAD binding)
  await assert.rejects(() => decryptFileParts(key, 'otherId', enc.parts, 3), /authentication/i);
});

test('files: dedup groups, trash, retention purge, restore', () => {
  let doc = createDefaultVault();
  const a = addFileMeta(doc, { name: 'a.jpg', mime: 'image/jpeg', size: 10, folderId: null, sha256: 'samehash', blobIds: ['b1'] });
  doc = a.doc;
  const b = addFileMeta(doc, { name: 'b.jpg', mime: 'image/jpeg', size: 10, folderId: null, sha256: 'samehash', blobIds: ['b2'] });
  doc = b.doc;
  const c = addFileMeta(doc, { name: 'c.pdf', mime: 'application/pdf', size: 5, folderId: null, sha256: 'other', blobIds: ['b3'] });
  doc = c.doc;

  const dups = findDuplicates(doc.files);
  assert.equal(dups.length, 1);
  assert.equal(dups[0].files.length, 2);

  doc = trashFile(doc, c.file.id, 30, '2026-01-01T00:00:00Z');
  assert.ok(doc.files.find((f) => f.id === c.file.id)?.deletedAt);
  // not yet expired
  let r = purgeExpired(doc, '2026-01-15T00:00:00Z');
  assert.equal(r.purged.length, 0);
  // expired
  r = purgeExpired(doc, '2026-03-01T00:00:00Z');
  assert.equal(r.purged.length, 1);
  assert.equal(r.doc.files.length, 2);

  // restore from trash before purge
  const doc2 = trashFile(doc, c.file.id, 30, '2026-01-01T00:00:00Z');
  const restored = restoreFile(doc2, c.file.id);
  assert.equal(restored.files.find((f) => f.id === c.file.id)?.deletedAt, undefined);
});
