// Notes: wikilinks, backlinks, knowledge-graph edges.

import type { Note, VaultDoc } from './types.ts';

/** Extract [[Title]] and [[Title|alias]] link targets from markdown. */
export function extractWikilinks(body: string): string[] {
  const out: string[] = [];
  const re = /\[\[([^\[\]|#]+)(?:#[^\|\]]*)?(?:\|[^\]]+)?\]\]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const target = m[1].trim();
    if (target) out.push(target);
  }
  return [...new Set(out)];
}

export interface Backlink {
  sourceId: string;
  sourceTitle: string;
  /** surrounding line for context (Obsidian-style) */
  context: string;
}

/**
 * Compute backlinks: for each note, which other notes link to it.
 * Matching is by title (case-insensitive) — the same rule used for [[link]] resolution.
 */
export function computeBacklinks(notes: Note[]): Map<string, Backlink[]> {
  const byTitle = new Map<string, Note>();
  for (const n of notes) if (!n.deletedAt) byTitle.set(n.title.trim().toLowerCase(), n);

  const result = new Map<string, Backlink[]>();
  for (const n of notes) {
    if (n.deletedAt) continue;
    const lines = n.body.split('\n');
    for (const target of new Set(extractWikilinks(n.body))) {
      const t = byTitle.get(target.toLowerCase());
      if (!t || t.id === n.id) continue;
      const ctxLine = lines.find((l) => l.includes(`[[${target}`)) ?? '';
      const arr = result.get(t.id) ?? [];
      arr.push({ sourceId: n.id, sourceTitle: n.title, context: ctxLine.trim().slice(0, 160) });
      result.set(t.id, arr);
    }
  }
  return result;
}

export interface GraphEdge {
  from: string;
  to: string;
}

/** Knowledge graph edges (directed link A→B), for the graph view. */
export function graphEdges(notes: Note[]): GraphEdge[] {
  const byTitle = new Map<string, string>();
  for (const n of notes) if (!n.deletedAt) byTitle.set(n.title.trim().toLowerCase(), n.id);
  const edges: GraphEdge[] = [];
  const seen = new Set<string>();
  for (const n of notes) {
    if (n.deletedAt) continue;
    for (const target of extractWikilinks(n.body)) {
      const toId = byTitle.get(target.toLowerCase());
      if (!toId || toId === n.id) continue;
      const key = `${n.id}->${toId}`;
      if (seen.has(key)) continue;
      seen.add(key);
      edges.push({ from: n.id, to: toId });
    }
  }
  return edges;
}

/** Resolve a wikilink to a note id (first match by title). */
export function resolveLink(doc: VaultDoc, target: string): Note | undefined {
  const t = target.trim().toLowerCase();
  return doc.notes.find((n) => !n.deletedAt && n.title.trim().toLowerCase() === t);
}
