// Item / safe / folder / note operations — pure functions returning updated docs.

import type { VaultDoc, VaultItem, VaultField, Safe, Note, Folder, ItemType } from './types.ts';
import { touch, uid } from './doc.ts';

const HISTORY_LIMIT = 25;

export interface ItemDraft {
  safeId: string;
  type: ItemType;
  title: string;
  note?: string;
  tags?: string[];
  favorite?: boolean;
  fields?: Partial<VaultField>[];
  customTypeId?: string;
}

export function makeFields(draft: Partial<VaultField>[]): VaultField[] {
  return draft.map((f, i) => ({
    id: f.id ?? `f_${i}_${uid('')}`,
    label: f.label ?? 'Field',
    type: f.type ?? 'text',
    value: f.value ?? '',
  }));
}

export function addItem(doc: VaultDoc, draft: ItemDraft, now = new Date().toISOString()): { doc: VaultDoc; item: VaultItem } {
  if (!doc.safes.some((s) => s.id === draft.safeId)) throw new Error('unknown safe');
  const item: VaultItem = {
    id: uid('itm'),
    safeId: draft.safeId,
    type: draft.type,
    title: draft.title || 'Untitled',
    note: draft.note,
    tags: [...new Set(draft.tags ?? [])],
    favorite: draft.favorite ?? false,
    fields: makeFields(draft.fields ?? []),
    history: [],
    rev: 1,
    createdAt: now,
    updatedAt: now,
    customTypeId: draft.customTypeId,
  };
  return { doc: touch({ ...doc, items: [...doc.items, item] }, now), item };
}

export function updateItem(
  doc: VaultDoc,
  id: string,
  patch: Partial<Pick<VaultItem, 'title' | 'note' | 'tags' | 'favorite' | 'fields' | 'safeId' | 'type'>>,
  now = new Date().toISOString(),
): { doc: VaultDoc; item: VaultItem } {
  const idx = doc.items.findIndex((i) => i.id === id && !i.deletedAt);
  if (idx < 0) throw new Error('item not found');
  const prev = doc.items[idx];
  const changedContent =
    (patch.title !== undefined && patch.title !== prev.title) ||
    (patch.note !== undefined && patch.note !== prev.note) ||
    (patch.fields !== undefined && JSON.stringify(patch.fields) !== JSON.stringify(prev.fields));
  const history = changedContent
    ? [{ at: prev.updatedAt, title: prev.title, fields: prev.fields, note: prev.note }, ...prev.history].slice(0, HISTORY_LIMIT)
    : prev.history;
  const item: VaultItem = {
    ...prev,
    ...patch,
    tags: patch.tags ? [...new Set(patch.tags)] : prev.tags,
    history,
    rev: prev.rev + 1,
    updatedAt: now,
  };
  const items = [...doc.items];
  items[idx] = item;
  return { doc: touch({ ...doc, items }, now), item };
}

export function deleteItem(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  const items = doc.items.map((i) => (i.id === id && !i.deletedAt ? { ...i, deletedAt: now, updatedAt: now } : i));
  return touch({ ...doc, items }, now);
}

export function restoreItem(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  const items = doc.items.map((i) => {
    if (i.id !== id) return i;
    const { deletedAt, ...rest } = i;
    void deletedAt;
    return { ...rest, updatedAt: now };
  });
  return touch({ ...doc, items }, now);
}

/** Permanent removal (also used by trash retention). */
export function purgeItem(doc: VaultDoc, id: string): VaultDoc {
  return touch({ ...doc, items: doc.items.filter((i) => i.id !== id) }, undefined);
}

export function duplicateItem(doc: VaultDoc, id: string, now = new Date().toISOString()): { doc: VaultDoc; item: VaultItem } {
  const src = doc.items.find((i) => i.id === id && !i.deletedAt);
  if (!src) throw new Error('item not found');
  return addItem(doc, {
    safeId: src.safeId,
    type: src.type,
    title: `${src.title} (copy)`,
    note: src.note,
    tags: src.tags,
    favorite: false,
    fields: src.fields.map((f) => ({ ...f })),
    customTypeId: src.customTypeId,
  }, now);
}

export function toggleFavorite(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  const items = doc.items.map((i) => (i.id === id ? { ...i, favorite: !i.favorite, updatedAt: now } : i));
  return touch({ ...doc, items }, now);
}

export function setItemTags(doc: VaultDoc, id: string, tags: string[], now = new Date().toISOString()): VaultDoc {
  const items = doc.items.map((i) => (i.id === id ? { ...i, tags: [...new Set(tags)], updatedAt: now } : i));
  return touch({ ...doc, items }, now);
}

export function addTagToItems(doc: VaultDoc, ids: string[], tag: string, now = new Date().toISOString()): VaultDoc {
  const set = new Set(ids);
  const items = doc.items.map((i) =>
    set.has(i.id) && !i.deletedAt ? { ...i, tags: [...new Set([...i.tags, tag])], updatedAt: now } : i,
  );
  return touch({ ...doc, items }, now);
}

export function removeTagFromItems(doc: VaultDoc, ids: string[], tag: string, now = new Date().toISOString()): VaultDoc {
  const set = new Set(ids);
  const items = doc.items.map((i) =>
    set.has(i.id) ? { ...i, tags: i.tags.filter((t) => t !== tag), updatedAt: now } : i,
  );
  return touch({ ...doc, items }, now);
}

export function moveItems(doc: VaultDoc, ids: string[], safeId: string, now = new Date().toISOString()): VaultDoc {
  if (!doc.safes.some((s) => s.id === safeId)) throw new Error('unknown safe');
  const set = new Set(ids);
  const items = doc.items.map((i) => (set.has(i.id) && !i.deletedAt ? { ...i, safeId, updatedAt: now } : i));
  return touch({ ...doc, items }, now);
}

// ---- safes ----

export function addSafe(doc: VaultDoc, name: string, color = '#6366f1', icon = '🔐', now = new Date().toISOString()): { doc: VaultDoc; safe: Safe } {
  const safe: Safe = { id: uid('safe'), name, color, icon };
  return { doc: touch({ ...doc, safes: [...doc.safes, safe] }, now), safe };
}

export function renameSafe(doc: VaultDoc, id: string, name: string, now = new Date().toISOString()): VaultDoc {
  return touch({ ...doc, safes: doc.safes.map((s) => (s.id === id ? { ...s, name } : s)) }, now);
}

export function deleteSafe(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  if (doc.safes.length <= 1) throw new Error('cannot delete the last safe');
  if (doc.items.some((i) => i.safeId === id && !i.deletedAt)) throw new Error('safe is not empty');
  return touch({ ...doc, safes: doc.safes.filter((s) => s.id !== id) }, now);
}

// ---- folders / files ----

export function addFolder(doc: VaultDoc, name: string, parentId: string | null, kind: 'folder' | 'album' = 'folder', now = new Date().toISOString()): { doc: VaultDoc; folder: Folder } {
  const folder: Folder = { id: uid('fld'), parentId, name, color: '#6366f1', kind };
  return { doc: touch({ ...doc, folders: [...doc.folders, folder] }, now), folder };
}

export function renameFolder(doc: VaultDoc, id: string, name: string, now = new Date().toISOString()): VaultDoc {
  return touch({ ...doc, folders: doc.folders.map((f) => (f.id === id ? { ...f, name } : f)) }, now);
}

export function deleteFolder(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  if (id === 'root') throw new Error('cannot delete root');
  const descendantIds = collectDescendants(doc, id);
  descendantIds.add(id);
  return touch(
    {
      ...doc,
      folders: doc.folders.filter((f) => !descendantIds.has(f.id)),
      files: doc.files.map((f) => (f.folderId && descendantIds.has(f.folderId) ? { ...f, folderId: null } : f)),
    },
    now,
  );
}

export function collectDescendants(doc: VaultDoc, id: string): Set<string> {
  const out = new Set<string>();
  let changed = true;
  while (changed) {
    changed = false;
    for (const f of doc.folders) {
      if (f.parentId && (f.parentId === id || out.has(f.parentId)) && !out.has(f.id)) {
        out.add(f.id);
        changed = true;
      }
    }
  }
  return out;
}

// ---- notes ----

export function addNote(
  doc: VaultDoc,
  draft: { title: string; body?: string; tags?: string[] },
  now = new Date().toISOString(),
): { doc: VaultDoc; note: Note } {
  const note: Note = {
    id: uid('note'),
    title: draft.title || 'Untitled note',
    body: draft.body ?? '',
    tags: [...new Set(draft.tags ?? [])],
    favorite: false,
    pinned: false,
    archived: false,
    rev: 1,
    createdAt: now,
    updatedAt: now,
    history: [],
  };
  return { doc: touch({ ...doc, notes: [...doc.notes, note] }, now), note };
}

export function updateNote(
  doc: VaultDoc,
  id: string,
  patch: Partial<Pick<Note, 'title' | 'body' | 'tags' | 'favorite' | 'pinned' | 'archived'>>,
  now = new Date().toISOString(),
): { doc: VaultDoc; note: Note } {
  const idx = doc.notes.findIndex((n) => n.id === id && !n.deletedAt);
  if (idx < 0) throw new Error('note not found');
  const prev = doc.notes[idx];
  const contentChanged =
    (patch.title !== undefined && patch.title !== prev.title) ||
    (patch.body !== undefined && patch.body !== prev.body);
  const history = contentChanged
    ? [{ at: prev.updatedAt, title: prev.title, body: prev.body }, ...(prev.history ?? [])].slice(0, HISTORY_LIMIT)
    : prev.history;
  const note: Note = { ...prev, ...patch, history, rev: prev.rev + 1, updatedAt: now };
  const notes = [...doc.notes];
  notes[idx] = note;
  return { doc: touch({ ...doc, notes }, now), note };
}

export function deleteNote(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  return touch({ ...doc, notes: doc.notes.map((n) => (n.id === id ? { ...n, deletedAt: now } : n)) }, now);
}

export function restoreNote(doc: VaultDoc, id: string, now = new Date().toISOString()): VaultDoc {
  const notes = doc.notes.map((n) => {
    if (n.id !== id) return n;
    const { deletedAt, ...rest } = n;
    void deletedAt;
    return { ...rest, updatedAt: now };
  });
  return touch({ ...doc, notes }, now);
}
