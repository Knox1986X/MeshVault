// Import/Export: Bitwarden JSON, CSV (generic + 1Password style), encrypted .vxexport.
// Lossy formats emit explicit warnings (user rule §16 — no fake completeness).

import type { VaultDoc, VaultItem, ItemType } from './types.ts';
import { createDefaultVault, uid } from './doc.ts';
import { addItem } from './items.ts';
import { defaultKdfParams, deriveKek, seal, open, makeAad } from '@vaultx/crypto';

export interface ImportResult {
  doc: VaultDoc;
  imported: number;
  skipped: number;
  warnings: string[];
}

const BW_TYPE: Record<string, ItemType> = {
  login: 'login',
  note: 'note',
  card: 'card',
  identity: 'identity',
  login2: 'login',
};

interface BitwardenItem {
  type?: number | string;
  name?: string;
  login?: { username?: string; password?: string; uris?: { uri: string }[]; totp?: string };
  notes?: string;
  fields?: { name: string; value: string; type?: number }[];
  favorite?: boolean;
  folderId?: string;
  reprompt?: number;
}

/** Import Bitwarden unencrypted JSON export (folders → safes, fields → typed fields). */
export function importBitwardenJson(json: string, baseDoc: VaultDoc = createDefaultVault()): ImportResult {
  const data = JSON.parse(json) as { folders?: { id: string; name: string }[]; items?: BitwardenItem[] };
  let doc = baseDoc;
  let imported = 0;
  let skipped = 0;
  const warnings: string[] = [];

  // folders become safes
  const folderToSafe = new Map<string, string>();
  for (const f of data.folders ?? []) {
    const id = `safe_bw_${f.id}`;
    doc = { ...doc, safes: [...doc.safes, { id, name: f.name, color: '#6366f1', icon: '📁' }] };
    folderToSafe.set(f.id, id);
  }

  const defaultSafe = doc.safes[0]?.id ?? 'safe_personal';
  for (const it of data.items ?? []) {
    try {
      const type = typeof it.type === 'number' ? ['login', 'note', 'card', 'identity'][it.type] ?? 'login' : (it.type ?? 'login');
      const mapped: ItemType = BW_TYPE[type] ?? 'login';
      const fields: { label: string; type: 'text' | 'username' | 'password' | 'url' | 'note' | 'secret'; value: string }[] = [];
      if (it.login?.username) fields.push({ label: 'Username', type: 'username', value: it.login.username });
      if (it.login?.password) fields.push({ label: 'Password', type: 'password', value: it.login.password });
      if (it.login?.uris?.length) fields.push({ label: 'URL', type: 'url', value: it.login.uris[0].uri });
      if (it.login?.totp) fields.push({ label: 'TOTP', type: 'secret', value: it.login.totp });
      for (const f of it.fields ?? []) {
        if (f.value == null) continue;
        fields.push({ label: f.name || 'Field', type: f.type === 1 ? 'password' : 'text', value: f.value });
      }
      if (mapped === 'note' && !fields.length) fields.push({ label: 'Note', type: 'note', value: '' });
      const r = addItem(doc, {
        safeId: folderToSafe.get(it.folderId ?? '') ?? defaultSafe,
        type: mapped,
        title: it.name || 'Imported item',
        note: it.notes,
        favorite: it.favorite,
        fields,
      });
      doc = r.doc;
      imported++;
    } catch {
      skipped++;
    }
  }
  if (skipped) warnings.push(`${skipped} items could not be parsed and were skipped`);
  return { doc, imported, skipped, warnings };
}

const CSV_HEADERS_LOGIN = ['name', 'type', 'url', 'username', 'password', 'totp', 'notes', 'favorite'];

/** Minimal RFC4180-ish CSV parser (quotes, commas, newlines). */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
    else if (c === '\r') { /* skip */ }
    else field += c;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((c) => c.trim() !== ''));
}

/** Generic CSV import with header mapping (Bitwarden/1Password style columns). */
export function importCsv(csv: string, baseDoc: VaultDoc = createDefaultVault()): ImportResult {
  const rows = parseCsv(csv);
  if (!rows.length) return { doc: baseDoc, imported: 0, skipped: 0, warnings: ['empty file'] };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = (names: string[]) => header.findIndex((h) => names.includes(h));
  const iName = col(['name', 'title', 'item']);
  const iType = col(['type']);
  const iUrl = col(['url', 'urls', 'website']);
  const iUser = col(['username', 'user', 'login']);
  const iPass = col(['password', 'pass']);
  const iTotp = col(['totp', 'otp', '2fa']);
  const iNotes = col(['notes', 'note']);
  const iFav = col(['favorite', 'favourite']);
  const iSafe = col(['folder', 'safe', 'vault', 'collection']);
  const warnings: string[] = [];
  if (iName < 0) warnings.push('no "name" column found — import may be incorrect');
  let doc = baseDoc;
  let imported = 0;
  let skipped = 0;
  const safeCache = new Map<string, string>();
  for (const row of rows.slice(1)) {
    try {
      const get = (i: number) => (i >= 0 ? (row[i] ?? '').trim() : '');
      const title = get(iName) || 'Imported item';
      const typeRaw = get(iType).toLowerCase();
      const type: ItemType =
        typeRaw.includes('note') ? 'note' : typeRaw.includes('card') ? 'card' : typeRaw.includes('ident') ? 'identity' : 'login';
      const fields: { label: string; type: 'text' | 'username' | 'password' | 'url' | 'note' | 'secret'; value: string }[] = [];
      const u = get(iUser), p = get(iPass), url = get(iUrl), otp = get(iTotp);
      if (u) fields.push({ label: 'Username', type: 'username', value: u });
      if (p) fields.push({ label: 'Password', type: 'password', value: p });
      if (url) fields.push({ label: 'URL', type: 'url', value: url });
      if (otp) fields.push({ label: 'TOTP', type: 'secret', value: otp });
      const notes = get(iNotes);
      if (type === 'note' && !fields.length && notes) fields.push({ label: 'Note', type: 'note', value: '' });
      const favorite = ['true', '1', 'yes'].includes(get(iFav).toLowerCase());
      let safeId = doc.safes[0].id;
      const safeName = get(iSafe);
      if (safeName) {
        if (!safeCache.has(safeName)) {
          const existing = doc.safes.find((s) => s.name === safeName);
          if (existing) safeCache.set(safeName, existing.id);
          else {
            const id = uid('safe');
            doc = { ...doc, safes: [...doc.safes, { id, name: safeName, color: '#6366f1', icon: '📁' }] };
            safeCache.set(safeName, id);
          }
        }
        safeId = safeCache.get(safeName)!;
      }
      const r = addItem(doc, { safeId, type, title, note: notes || undefined, favorite, fields });
      doc = r.doc;
      imported++;
    } catch {
      skipped++;
    }
  }
  return { doc, imported, skipped, warnings };
}

/** 1Password CSV (title,url,username,password,notes,...) — handled by generic mapper; kept for clarity. */
export function import1PasswordCsv(csv: string, baseDoc?: VaultDoc): ImportResult {
  return importCsv(csv, baseDoc);
}

/** Bitwarden-compatible JSON export (interops with Bitwarden/Vaultwarden import). */
export function exportBitwardenJson(doc: VaultDoc): string {
  const safeToFolder = new Map<string, { id: string; name: string }>();
  const folders: { id: string; name: string }[] = [];
  for (const s of doc.safes) {
    const id = s.id.replace(/^safe_/, '');
    safeToFolder.set(s.id, { id, name: s.name });
    folders.push({ id, name: s.name });
  }
  const items = doc.items
    .filter((i) => !i.deletedAt)
    .map((i) => {
      const f = (label: string) => i.fields.find((x) => x.label.toLowerCase() === label.toLowerCase());
      const username = f('username')?.value;
      const password = i.fields.find((x) => x.type === 'password')?.value;
      const url = i.fields.find((x) => x.type === 'url')?.value;
      const totp = i.fields.find((x) => x.label.toUpperCase() === 'TOTP')?.value;
      const rest = i.fields.filter(
        (x) => x.type !== 'username' && x.type !== 'password' && x.type !== 'url' && x.label.toUpperCase() !== 'TOTP',
      );
      return {
        type: i.type === 'note' ? 1 : i.type === 'card' ? 2 : i.type === 'identity' ? 3 : 0,
        name: i.title,
        notes: [i.note, ...rest.map((x) => `${x.label}: ${x.value}`)].filter(Boolean).join('\n\n') || undefined,
        login:
          username || password || url || totp
            ? {
                username,
                password,
                totp,
                uris: url ? [{ uri: url, match: null }] : undefined,
              }
            : undefined,
        favorite: i.favorite,
        folderId: safeToFolder.get(i.safeId)?.id,
        fields: [],
        reprompt: 0,
        collectionIds: [],
      };
    });
  return JSON.stringify({ encrypted: false, folders, items }, null, 2);
}

export const CSV_EXPORT_WARNING =
  'CSV export is NOT encrypted and drops item structure (cards, identities, SSH keys, custom fields, history). Prefer .vxexport / .vxbackup. Delete the file immediately after use.';

/** Flat CSV export (logins only) with a loud warning constant. */
export function exportCsv(doc: VaultDoc): { csv: string; warning: typeof CSV_EXPORT_WARNING } {
  const esc = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const lines = [CSV_HEADERS_LOGIN.join(',')];
  for (const i of doc.items.filter((x) => !x.deletedAt)) {
    const f = (t: string) => i.fields.find((x) => x.type === t)?.value ?? '';
    const url = i.fields.find((x) => x.type === 'url')?.value ?? '';
    const totp = i.fields.find((x) => x.label.toUpperCase() === 'TOTP')?.value ?? '';
    lines.push(
      [
        esc(i.title),
        i.type,
        esc(url),
        esc(f('username')),
        esc(f('password')),
        esc(totp),
        esc(i.note ?? ''),
        i.favorite ? '1' : '0',
      ].join(','),
    );
  }
  return { csv: lines.join('\n'), warning: CSV_EXPORT_WARNING };
}

// ---- Encrypted .vxexport ----

/** Lossless encrypted export protected by its own password (independent of master password). */
export async function exportEncrypted(doc: VaultDoc, password: string): Promise<string> {
  const kdf = defaultKdfParams();
  const kek = await deriveKek(password, kdf);
  const aad = makeAad('vxexport', 'vxexport', 'doc', 1);
  const envelope = await seal(kek, new TextEncoder().encode(JSON.stringify(doc)), aad);
  kek.fill(0);
  return JSON.stringify({ format: 'vxexport', version: 1, createdAt: new Date().toISOString(), kdf, envelope }, null, 2);
}

export async function importEncrypted(json: string, password: string): Promise<VaultDoc> {
  const data = JSON.parse(json) as { format: string; version: number; kdf: ReturnType<typeof defaultKdfParams>; envelope: Parameters<typeof open>[1] };
  if (data.format !== 'vxexport' || data.version !== 1) throw new Error('not a VaultX export file');
  const kek = await deriveKek(password, data.kdf);
  const aad = makeAad('vxexport', 'vxexport', 'doc', 1);
  let bytes: Uint8Array;
  try {
    bytes = await open(kek, data.envelope, aad);
  } catch {
    throw new Error('incorrect export password or corrupted file');
  } finally {
    kek.fill(0);
  }
  return JSON.parse(new TextDecoder().decode(bytes)) as VaultDoc;
}
