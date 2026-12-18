import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createDefaultVault } from '../src/doc.ts';
import {
  addItem, updateItem, deleteItem, restoreItem, purgeItem, duplicateItem,
  toggleFavorite, addTagToItems, moveItems, addSafe, deleteSafe,
  addNote, updateNote, deleteNote, addFolder, deleteFolder,
} from '../src/items.ts';
import { auditVault } from '../src/audit.ts';
import {
  importBitwardenJson, importCsv, exportBitwardenJson, exportCsv,
  exportEncrypted, importEncrypted, parseCsv, CSV_EXPORT_WARNING,
} from '../src/importexport.ts';
import { extractWikilinks, computeBacklinks, graphEdges } from '../src/notes.ts';

test('default vault has 5 safes and schema version', () => {
  const doc = createDefaultVault();
  assert.equal(doc.schemaVersion, 1);
  assert.equal(doc.safes.length, 5);
  assert.ok(doc.safes.map((s) => s.name).includes('AI'));
  assert.equal(doc.folders[0].id, 'root');
});

test('add / update with history / delete / restore / purge lifecycle', () => {
  let doc = createDefaultVault();
  const { doc: d1, item } = addItem(doc, {
    safeId: 'safe_personal', type: 'login', title: 'GitHub',
    fields: [{ label: 'Username', type: 'username', value: 'octo' }, { label: 'Password', type: 'password', value: 'OldPass1!' }],
  });
  doc = d1;
  assert.equal(doc.items.length, 1);
  assert.equal(item.rev, 1);

  // update password → history snapshot
  const r2 = updateItem(doc, item.id, {
    fields: [{ id: item.fields[0].id, label: 'Username', type: 'username', value: 'octo' },
             { id: item.fields[1].id, label: 'Password', type: 'password', value: 'NewPass2!' }],
  });
  doc = r2.doc;
  assert.equal(r2.item.rev, 2);
  assert.equal(r2.item.history.length, 1);
  assert.equal(r2.item.history[0].fields.find((f) => f.type === 'password')?.value, 'OldPass1!');

  // trash
  doc = deleteItem(doc, item.id);
  assert.ok(doc.items[0].deletedAt);
  assert.equal(doc.items.filter((i) => !i.deletedAt).length, 0);
  doc = restoreItem(doc, item.id);
  assert.equal(doc.items[0].deletedAt, undefined);
  doc = purgeItem(doc, item.id);
  assert.equal(doc.items.length, 0);
});

test('duplicate, favorite, tags, move', () => {
  let doc = createDefaultVault();
  const { doc: d1, item } = addItem(doc, { safeId: 'safe_work', type: 'api_key', title: 'OpenAI', fields: [{ label: 'Key', type: 'secret', value: 'sk-test' }] });
  doc = d1;
  const dup = duplicateItem(doc, item.id);
  doc = dup.doc;
  assert.equal(doc.items.length, 2);
  assert.match(dup.item.title, /\(copy\)$/);

  doc = toggleFavorite(doc, item.id);
  assert.equal(doc.items.find((i) => i.id === item.id)?.favorite, true);

  doc = addTagToItems(doc, [item.id, dup.item.id], 'ai');
  assert.deepEqual(doc.items.find((i) => i.id === item.id)?.tags, ['ai']);

  doc = moveItems(doc, [item.id], 'safe_ai');
  assert.equal(doc.items.find((i) => i.id === item.id)?.safeId, 'safe_ai');
});

test('safe guards: non-empty and last-safe protection', () => {
  let doc = createDefaultVault();
  const { doc: d1 } = addItem(doc, { safeId: 'safe_work', type: 'note', title: 'x' });
  doc = d1;
  assert.throws(() => deleteSafe(doc, 'safe_work'), /not empty/);
  // delete empty safes until one remains
  for (const id of ['safe_personal', 'safe_ai', 'safe_finance', 'safe_projects']) {
    doc = deleteSafe(doc, id);
  }
  assert.equal(doc.safes.length, 1);
  assert.throws(() => deleteSafe(doc, doc.safes[0].id), /last safe/);
  const added = addSafe(doc, 'Custom');
  assert.equal(added.doc.safes.length, 2);
});

test('notes: update keeps history, trash works', () => {
  let doc = createDefaultVault();
  const { doc: d1, note } = addNote(doc, { title: 'Ideas', body: 'first' });
  doc = d1;
  const r = updateNote(doc, note.id, { body: 'second' });
  doc = r.doc;
  assert.equal(r.note.rev, 2);
  assert.equal(r.note.history?.[0].body, 'first');
  doc = deleteNote(doc, note.id);
  assert.ok(doc.notes[0].deletedAt);
});

test('folders: delete cascades to descendants and orphans files', () => {
  let doc = createDefaultVault();
  const a = addFolder(doc, 'A', 'root');
  doc = a.doc;
  const b = addFolder(doc, 'B', a.folder.id);
  doc = b.doc;
  doc = { ...doc, files: [{ id: 'f1', name: 'x.png', mime: 'image/png', size: 1, folderId: b.folder.id, tags: [], favorite: false, sha256: 'aa', versions: [], createdAt: '', updatedAt: '' }] };
  doc = deleteFolder(doc, a.folder.id);
  assert.equal(doc.folders.length, 1); // only root
  assert.equal(doc.files[0].folderId, null);
  assert.throws(() => deleteFolder(doc, 'root'), /root/);
});

test('audit: real weak/reused/old detection + score', async () => {
  let doc = createDefaultVault();
  const t = new Date('2024-01-01T00:00:00Z').toISOString();
  // weak password
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'WeakSite', fields: [{ label: 'Password', type: 'password', value: 'password' }] }, t).doc;
  // two items sharing one strong password → reused
  const strong = 'Xk9$mQp2vLz7RtW4';
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'SiteA', fields: [{ label: 'Password', type: 'password', value: strong }] }, t).doc;
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'SiteB', fields: [{ label: 'Password', type: 'password', value: strong }] }, t).doc;
  // empty secret
  doc = addItem(doc, { safeId: 'safe_work', type: 'api_key', title: 'NoKey' }, t).doc;

  const report = await auditVault(doc, { now: new Date('2026-01-01T00:00:00Z') });
  assert.ok(report.counts.weak >= 1, 'weak detected');
  assert.equal(report.counts.reused, 2, 'both reused items flagged');
  assert.ok(report.counts['empty-secret'] >= 1);
  assert.ok(report.counts.old >= 1, 'old password detected (updated 2024)');
  assert.ok(report.score < 100 && report.score >= 0);
  const weakIssue = report.issues.find((i) => i.kind === 'weak');
  assert.equal(weakIssue?.itemTitle, 'WeakSite');
});

test('audit: breach checker injection records real findings', async () => {
  let doc = createDefaultVault();
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'Leaked', fields: [{ label: 'Password', type: 'password', value: 'hunter22' }] }).doc;
  const report = await auditVault(doc, { breachCheck: async (pw) => (pw === 'hunter22' ? { count: 42 } : { count: 0 }) });
  assert.equal(report.counts.breached, 1);
  assert.match(report.issues.find((i) => i.kind === 'breached')?.detail ?? '', /42/);
  // failing checker must not fabricate results
  const report2 = await auditVault(doc, { breachCheck: async () => { throw new Error('offline'); } });
  assert.equal(report2.counts.breached, 0);
});

test('Bitwarden JSON import → export roundtrip preserves credentials', () => {
  const bw = JSON.stringify({
    encrypted: false,
    folders: [{ id: 'f1', name: 'Work' }],
    items: [
      { type: 0, name: 'Example', login: { username: 'u1', password: 'p1', uris: [{ uri: 'https://example.com' }] }, folderId: 'f1', favorite: true },
      { type: 1, name: 'Secret note', notes: 'hello world', fields: [{ name: 'pin', value: '1234', type: 0 }] },
    ],
  });
  const res = importBitwardenJson(bw);
  assert.equal(res.imported, 2);
  assert.equal(res.skipped, 0);
  const example = res.doc.items.find((i) => i.title === 'Example');
  assert.ok(example);
  assert.equal(example.fields.find((f) => f.type === 'username')?.value, 'u1');
  assert.equal(example.fields.find((f) => f.type === 'password')?.value, 'p1');
  assert.equal(example.safeId, 'safe_bw_f1');
  const note = res.doc.items.find((i) => i.title === 'Secret note');
  assert.equal(note?.note, 'hello world');

  // export to Bitwarden JSON and re-import
  const out = exportBitwardenJson(res.doc);
  const back = importBitwardenJson(out, createDefaultVault());
  assert.ok(back.imported >= 2);
  const again = back.doc.items.find((i) => i.title === 'Example');
  assert.equal(again.fields.find((f) => f.type === 'password')?.value, 'p1');
});

test('CSV import with folder column; export carries warning', () => {
  const csv = 'name,type,url,username,password,notes,folder\n"Acme, Inc.",login,https://acme.io,bob,s3cret,my note,Work\nPlain Note,note,,,,just text,\n';
  const res = importCsv(csv);
  assert.equal(res.imported, 2);
  const acme = res.doc.items.find((i) => i.title === 'Acme, Inc.');
  assert.equal(acme.fields.find((f) => f.type === 'password')?.value, 's3cret');
  assert.ok(res.doc.safes.some((s) => s.name === 'Work'));

  const { csv: out, warning } = exportBitwardenJson ? exportCsv(res.doc) : { csv: '', warning: '' };
  assert.equal(warning, CSV_EXPORT_WARNING);
  assert.ok(out.includes('Acme, Inc.'));
});

test('parseCsv handles quotes and embedded newlines', () => {
  const rows = parseCsv('a,b\n"x,1","line1\nline2"\n');
  assert.equal(rows.length, 2);
  assert.equal(rows[1][0], 'x,1');
  assert.equal(rows[1][1], 'line1\nline2');
});

test('encrypted .vxexport roundtrip + wrong password fails', async () => {
  let doc = createDefaultVault();
  doc = addItem(doc, { safeId: 'safe_personal', type: 'login', title: 'SecretSite', fields: [{ label: 'Password', type: 'password', value: 'TopSecret1!' }] }).doc;
  const out = await exportEncrypted(doc, 'backup password 123');
  assert.ok(out.includes('vxexport'));
  // no plaintext leak in the file
  assert.ok(!out.includes('SecretSite'));
  assert.ok(!out.includes('TopSecret1!'));
  const back = await importEncrypted(out, 'backup password 123');
  assert.equal(back.items[0].title, 'SecretSite');
  await assert.rejects(() => importEncrypted(out, 'wrong password'), /incorrect export password/);
});

test('wikilinks, backlinks, graph', () => {
  let doc = createDefaultVault();
  doc = addNote(doc, { title: 'Project Alpha', body: 'See [[Architecture]] and [[Architecture|the arch]].\nAlso [[Unknown note]].' }).doc;
  doc = addNote(doc, { title: 'Architecture', body: 'Links back to [[Project Alpha]]' }).doc;
  const arch = doc.notes.find((n) => n.title === 'Architecture')!;
  const alpha = doc.notes.find((n) => n.title === 'Project Alpha')!;

  assert.deepEqual(extractWikilinks(alpha.body).sort(), ['Architecture', 'Unknown note']);

  const backlinks = computeBacklinks(doc.notes);
  assert.equal(backlinks.get(arch.id)?.length, 1);
  assert.equal(backlinks.get(arch.id)?.[0].sourceTitle, 'Project Alpha');
  // Architecture links to Alpha too
  assert.equal(backlinks.get(alpha.id)?.length, 1);

  const edges = graphEdges(doc.notes);
  assert.equal(edges.length, 2);
  assert.ok(edges.some((e) => e.from === alpha.id && e.to === arch.id));
  assert.ok(edges.some((e) => e.from === arch.id && e.to === alpha.id));
});

// ---- schema versioning & update comparison ----

import { loadVaultDoc, SCHEMA_VERSION, VaultVersionError, VaultDataError } from '../src/migrate.ts';
import { compareVersions, isNewer, parseVersion } from '../src/version.ts';

test('loadVaultDoc accepts a current document unchanged', () => {
  const doc = createDefaultVault();
  const out = loadVaultDoc(JSON.parse(JSON.stringify(doc)));
  assert.equal(out.schemaVersion, SCHEMA_VERSION);
  assert.equal(out.items.length, doc.items.length);
  assert.equal(out.safes.length, doc.safes.length);
});

test('loadVaultDoc refuses data from a newer build (fail closed)', () => {
  const doc = { ...createDefaultVault(), schemaVersion: 99 };
  assert.throws(() => loadVaultDoc(doc), (e: unknown) => {
    assert.ok(e instanceof VaultVersionError);
    assert.match((e as Error).message, /newer version of VaultX/);
    return true;
  });
});

test('loadVaultDoc rejects non-documents', () => {
  assert.throws(() => loadVaultDoc(null), VaultDataError);
  assert.throws(() => loadVaultDoc('vault'), VaultDataError);
  assert.throws(() => loadVaultDoc([1, 2]), VaultDataError);
  assert.throws(() => loadVaultDoc({ rev: 1 }), VaultDataError);
  assert.throws(() => loadVaultDoc({ schemaVersion: 1.5 }), VaultDataError);
});

test('loadVaultDoc repairs damaged containers instead of crashing', () => {
  const broken = {
    schemaVersion: 1,
    rev: 'not-a-number',
    items: 'corrupted',
    notes: null,
    // safes / files / ai / … intentionally missing
  };
  const out = loadVaultDoc(broken);
  assert.equal(out.schemaVersion, 1);
  assert.equal(out.rev, 0);
  assert.ok(Array.isArray(out.items) && out.items.length === 0);
  assert.ok(Array.isArray(out.notes));
  assert.ok(Array.isArray(out.safes) && out.safes.length > 0); // restored from defaults
  assert.ok(out.ai && typeof out.ai === 'object');
  assert.equal(typeof out.updatedAt, 'string');
});

test('compareVersions / isNewer / parseVersion', () => {
  assert.equal(compareVersions('0.2.0', '0.1.0'), 1);
  assert.equal(compareVersions('v0.1.0', '0.1.0'), 0);
  assert.equal(compareVersions('0.1.9', '0.2.0'), -1);
  assert.equal(compareVersions('1.0.0', '1.0.1'), -1);
  assert.equal(compareVersions('garbage', '1.0.0'), null);
  assert.equal(compareVersions('1.0', '1.0.0'), null);
  assert.ok(isNewer('0.2.1', '0.2.0'));
  assert.ok(!isNewer('0.2.0', '0.2.0'));
  assert.ok(!isNewer('0.1.9', '0.2.0'));
  assert.ok(!isNewer('broken', '0.2.0'));
  assert.deepEqual(parseVersion('v1.2.3-beta.1'), [1, 2, 3]);
  assert.equal(parseVersion('latest'), null);
});
