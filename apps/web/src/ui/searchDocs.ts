// Convert vault entities into SearchDocs for the services search index.

import type { VaultDoc } from '@vaultx/vault';
import type { SearchDoc } from '@vaultx/services';

export function buildSearchDocs(doc: VaultDoc): SearchDoc[] {
  const out: SearchDoc[] = [];

  for (const item of doc.items) {
    if (item.deletedAt) continue;
    out.push({
      id: item.id,
      kind: 'item',
      title: item.title,
      text: [
        ...item.fields.map((f) => `${f.label} ${f.type === 'password' || f.type === 'secret' ? '' : f.value}`),
        item.note ?? '',
        item.type,
      ].join(' '),
      tags: item.tags,
      date: item.updatedAt,
    });
  }

  for (const n of doc.notes) {
    if (n.deletedAt) continue;
    out.push({ id: n.id, kind: 'note', title: n.title, text: n.body, tags: n.tags, date: n.updatedAt });
  }

  for (const f of doc.files) {
    if (f.deletedAt) continue;
    out.push({ id: f.id, kind: 'file', title: f.name, text: `${f.mime} ${f.tags.join(' ')}`, tags: f.tags, date: f.createdAt, size: f.size });
  }

  for (const p of doc.ai.prompts) {
    if (p.deletedAt) continue;
    out.push({ id: `prompt_${p.id}`, kind: 'prompt', title: p.name, text: `${p.body} ${p.category}`, tags: p.tags, date: p.updatedAt });
  }

  for (const p of doc.ai.providers) {
    out.push({ id: `prov_${p.id}`, kind: 'provider', title: p.name, text: `${p.baseUrl} ${p.docs}`, tags: [], date: p.createdAt });
  }

  for (const fld of doc.folders) {
    out.push({ id: `folder_${fld.id}`, kind: 'folder', title: fld.name, text: fld.kind, tags: [], date: undefined });
  }

  for (const safe of doc.safes) {
    out.push({ id: `safe_${safe.id}`, kind: 'safe', title: safe.name, text: 'safe vault', tags: [], date: undefined });
  }

  return out;
}
