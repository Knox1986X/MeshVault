import { useMemo, useState, type ReactNode } from 'react';
import { useStore, setUi, pushLog, toast } from '../../state/store.ts';
import { commitDoc } from '../../state/session.ts';
import { buildIndex, search, pushHistory, type SearchFilters, type SearchKind } from '@vaultx/services';
import { buildSearchDocs } from '../searchDocs.ts';
import { Icon, Empty, TYPE_ICONS } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

const KINDS: (SearchKind | 'all')[] = ['all', 'item', 'note', 'file', 'prompt', 'provider', 'folder'];

export default function SearchView() {
  const s = useStore();
  const [q, setQ] = useState('');
  const [kind, setKind] = useState<SearchKind | 'all'>('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [tag, setTag] = useState('');

  const docs = useMemo(() => (s.doc ? buildSearchDocs(s.doc) : []), [s.doc]);
  const index = useMemo(() => buildIndex(docs), [docs]);

  const filters: SearchFilters = {
    kind: kind === 'all' ? undefined : kind,
    tag: tag || undefined,
    dateFrom: dateFrom || undefined,
    dateTo: dateTo ? `${dateTo}T23:59:59` : undefined,
  };

  const results = useMemo(() => {
    if (!q.trim() && kind === 'all' && !tag && !dateFrom && !dateTo) return [];
    const r = search(index, q, filters);
    if (q.trim()) pushLogQuiet(q, r.length);
    return r;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, index, kind, tag, dateFrom, dateTo]);

  const allTags = [...new Set(docs.flatMap((d) => d.tags))].sort();
  const history = s.log.filter((l) => l.event === 'search.query').slice(0, 12);
  const saved = s.doc?.savedSearches ?? [];

  function open(kindName: string, id: string) {
    if (kindName === 'item') setUi({ view: 'vault', selectedItemId: id });
    else if (kindName === 'note') setUi({ view: 'notes', selectedNoteId: id });
    else if (kindName === 'file') setUi({ view: 'files', selectedFileId: id });
    else if (kindName === 'folder') setUi({ view: 'files' });
    else setUi({ view: 'ai' });
  }

  return (
    <div style={{ maxWidth: 880 }}>
      <div className="toolbar">
        <input className="input" style={{ fontSize: 15, padding: '11px 14px' }} autoFocus
          placeholder="Search files, notes, logins, prompts, providers, folders…"
          value={q} onChange={(e) => setQ(e.target.value)} />
        <button className="btn sm" disabled={!q.trim()}
          onClick={() => {
            pushHistoryEntry(q, results.length);
            const name = q.slice(0, 24);
            pushLog('search.saved', name);
            commitDoc((d) => ({
              ...d,
              savedSearches: [...d.savedSearches, {
                id: `sq_${Date.now()}`, name, query: q,
                filters: { ...(kind !== 'all' ? { kind } : {}), ...(tag ? { tag } : {}) },
                createdAt: new Date().toISOString(),
              }],
            }));
            toast('Query saved', 'success');
          }}>
          <Icon name="star" size={13} /> Save query
        </button>
      </div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 14 }}>
        <div className="seg">
          {KINDS.map((k) => (
            <button key={k} className={kind === k ? 'on' : ''} onClick={() => setKind(k)}>{k}</button>
          ))}
        </div>
        <input className="input" style={{ maxWidth: 130 }} placeholder="tag" value={tag} onChange={(e) => setTag(e.target.value)} list="taglist" />
        <datalist id="taglist">{allTags.map((t) => <option key={t} value={t} />)}</datalist>
        <input className="input" style={{ maxWidth: 155 }} type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} title="From date" />
        <input className="input" style={{ maxWidth: 155 }} type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} title="To date" />
        {(kind !== 'all' || tag || dateFrom || dateTo) && (
          <button className="btn ghost sm" onClick={() => { setKind('all'); setTag(''); setDateFrom(''); setDateTo(''); }}>
            <Icon name="x" size={12} /> Clear filters
          </button>
        )}
      </div>

      {saved.length > 0 && (
        <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap', marginBottom: 16 }}>
          <span className="label" style={{ margin: 0 }}>Saved:</span>
          {saved.map((sq) => (
            <span key={sq.id} className="tag-chip" onClick={() => setQ(sq.query)} title={sq.query}>{sq.name}</span>
          ))}
        </div>
      )}

      <div className="section-title">Results {q ? `(${results.length})` : ''}</div>
      <div className="card">
        <div className="list" style={{ padding: 6 }}>
          {results.map(({ doc, score }) => (
            <div key={doc.id} className="row" onClick={() => open(doc.kind, doc.id)}>
              <div className="row-icon"><Icon name={TYPE_ICONS[doc.kind] ?? (doc.kind === 'prompt' ? 'wand' : doc.kind === 'provider' ? 'ai' : 'file')} /></div>
              <div className="row-main">
                <div className="row-title">{highlight(doc.title, q)}</div>
                <div className="row-sub">
                  {doc.kind}{doc.tags.length ? ` · ${doc.tags.map((t) => '#' + t).join(' ')}` : ''}
                  {doc.date ? ` · ${timeAgo(doc.date)}` : ''}
                  {` · score ${score}`}
                </div>
              </div>
              <span className="badge dim">{doc.kind}</span>
            </div>
          ))}
          {!q.trim() && !kind && (
            <Empty icon="search" title="Global search">
              Type to search across every module — instant results, client-side index over decrypted content only.
              Nothing is ever sent to a server. Try “password”, a tag, or part of a note title.
            </Empty>
          )}
          {q.trim() && !results.length && <Empty icon="search" title="No matches">Try fewer words or clear filters.</Empty>}
        </div>
      </div>

      {history.length > 0 && (
        <>
          <div className="section-title">Recent queries</div>
          <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap' }}>
            {history.map((l, i) => (
              <span key={i} className="tag-chip" onClick={() => setQ(l.detail?.split('→')[0] ?? '')}>{l.detail?.split('→')[0]}</span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

let lastLogged = '';
function pushLogQuiet(q: string, n: number): void {
  if (q === lastLogged) return;
  lastLogged = q;
  pushLog('search.query', `${q}→${n}`);
}
function pushHistoryEntry(q: string, n: number): void {
  pushLog('search.history', `${q} (${n} results)`);
}

function highlight(text: string, q: string): ReactNode {
  const tokens = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!tokens.length) return text;
  const lower = text.toLowerCase();
  let firstIdx = -1;
  let matchLen = 0;
  for (const t of tokens) {
    const idx = lower.indexOf(t);
    if (idx >= 0 && (firstIdx < 0 || idx < firstIdx)) { firstIdx = idx; matchLen = t.length; }
  }
  if (firstIdx < 0) return text;
  return (
    <>
      {text.slice(0, firstIdx)}
      <mark style={{ background: 'var(--accent-soft)', color: 'var(--accent-strong)', borderRadius: 3, padding: '0 2px' }}>
        {text.slice(firstIdx, firstIdx + matchLen)}
      </mark>
      {text.slice(firstIdx + matchLen)}
    </>
  );
}
