// Client-side global search: inverted index over decrypted-in-memory objects.
// Never persisted in plaintext (index lives only while unlocked).

export type SearchKind = 'item' | 'note' | 'file' | 'prompt' | 'provider' | 'folder' | 'safe';

export interface SearchDoc {
  id: string;
  kind: SearchKind;
  title: string;
  /** concatenated searchable body (field values, note text, …) */
  text: string;
  tags: string[];
  date?: string;
  size?: number;
}

export interface SearchIndex {
  /** sorted token list for prefix scans */
  tokens: string[];
  postings: Map<string, Set<string>>;
  docs: Map<string, SearchDoc>;
}

export interface SearchFilters {
  kind?: SearchKind;
  tag?: string;
  dateFrom?: string;
  dateTo?: string;
  sizeMin?: number;
  sizeMax?: number;
}

export interface SearchResult {
  doc: SearchDoc;
  score: number;
}

export function tokenize(s: string): string[] {
  return (s.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []);
}

export function buildIndex(docs: SearchDoc[]): SearchIndex {
  const postings = new Map<string, Set<string>>();
  const docMap = new Map<string, SearchDoc>();
  for (const d of docs) {
    docMap.set(d.id, d);
    const tokens = new Set<string>([...tokenize(d.title), ...tokenize(d.text), ...d.tags.flatMap(tokenize)]);
    for (const t of tokens) {
      let set = postings.get(t);
      if (!set) {
        set = new Set();
        postings.set(t, set);
      }
      set.add(d.id);
    }
  }
  return { tokens: [...postings.keys()].sort(), postings, docs: docMap };
}

function prefixIds(index: SearchIndex, prefix: string): Set<string> {
  // binary search lower bound, then scan while startsWith
  let lo = 0;
  let hi = index.tokens.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (index.tokens[mid] < prefix) lo = mid + 1;
    else hi = mid;
  }
  const out = new Set<string>();
  for (let i = lo; i < index.tokens.length && index.tokens[i].startsWith(prefix); i++) {
    for (const id of index.postings.get(index.tokens[i])!) out.add(id);
  }
  return out;
}

export function search(index: SearchIndex, query: string, filters: SearchFilters = {}): SearchResult[] {
  const qTokens = tokenize(query);
  const hasFilters =
    filters.kind !== undefined ||
    filters.tag !== undefined ||
    filters.dateFrom !== undefined ||
    filters.dateTo !== undefined ||
    filters.sizeMin !== undefined ||
    filters.sizeMax !== undefined;
  if (!qTokens.length && !hasFilters) return [];

  let candidateIds: Set<string> | null = null;
  for (const qt of qTokens) {
    const exact = index.postings.get(qt);
    const ids = new Set<string>(exact ?? []);
    // prefix match for the last token (type-ahead feel) and any token >= 3 chars
    if (qt.length >= 3) for (const id of prefixIds(index, qt)) ids.add(id);
    candidateIds = candidateIds === null ? ids : intersect(candidateIds, ids);
    if (candidateIds.size === 0) return [];
  }
  if (candidateIds === null) candidateIds = new Set(index.docs.keys());

  const results: SearchResult[] = [];
  for (const id of candidateIds) {
    const doc = index.docs.get(id)!;
    if (filters.kind && doc.kind !== filters.kind) continue;
    if (filters.tag && !doc.tags.includes(filters.tag)) continue;
    if (filters.dateFrom && (!doc.date || doc.date < filters.dateFrom)) continue;
    if (filters.dateTo && (!doc.date || doc.date > filters.dateTo)) continue;
    if (filters.sizeMin !== undefined && (doc.size ?? 0) < filters.sizeMin) continue;
    if (filters.sizeMax !== undefined && (doc.size ?? 0) > filters.sizeMax) continue;
    let score = 0;
    const titleLower = doc.title.toLowerCase();
    for (const qt of qTokens) {
      if (titleLower === qt) score += 10;
      else if (titleLower.startsWith(qt)) score += 6;
      else if (titleLower.includes(qt)) score += 4;
      if (doc.tags.some((t) => t.toLowerCase().includes(qt))) score += 3;
      if (doc.text.toLowerCase().includes(qt)) score += 1;
    }
    results.push({ doc, score });
  }
  results.sort((a, b) => b.score - a.score || a.doc.title.localeCompare(b.doc.title));
  return results;
}

function intersect(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>();
  const [small, large] = a.size <= b.size ? [a, b] : [b, a];
  for (const x of small) if (large.has(x)) out.add(x);
  return out;
}

// ---- saved queries & search history (host persists these) ----

export interface SavedQuery {
  id: string;
  name: string;
  query: string;
  filters: SearchFilters;
  createdAt: string;
}

export interface SearchHistoryEntry {
  query: string;
  at: string;
  resultCount: number;
}

export function pushHistory(history: SearchHistoryEntry[], entry: SearchHistoryEntry, limit = 50): SearchHistoryEntry[] {
  const filtered = history.filter((h) => h.query !== entry.query);
  return [entry, ...filtered].slice(0, limit);
}
