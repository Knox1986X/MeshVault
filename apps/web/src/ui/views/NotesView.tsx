import { useEffect, useMemo, useRef, useState } from 'react';
import { useStore, setUi, toast, pushLog } from '../../state/store.ts';
import { commitDoc } from '../../state/session.ts';
import { addNote, updateNote, deleteNote, restoreNote } from '@vaultx/vault';
import type { Note } from '@vaultx/vault';
import { computeBacklinks, graphEdges, extractWikilinks } from '@vaultx/vault';
import { Icon, Modal, Empty } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

export default function NotesView() {
  const s = useStore();
  const doc = s.doc!;
  const [q, setQ] = useState('');
  const [tab, setTab] = useState<'all' | 'favorites' | 'pinned' | 'archive'>('all');
  const [graphOpen, setGraphOpen] = useState(false);
  const [histOpen, setHistOpen] = useState(false);
  const selected = doc.notes.find((n) => n.id === s.ui.selectedNoteId) ?? null;

  useEffect(() => {
    if (s.ui.intent?.kind === 'new-note') {
      createNote();
      setUi({ intent: null });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [s.ui.intent]);

  function createNote() {
    let id = '';
    commitDoc((d) => {
      const r = addNote(d, { title: 'Untitled note', body: '' });
      id = r.note.id;
      return r.doc;
    });
    setUi({ selectedNoteId: id });
    pushLog('note.created');
  }

  const filtered = useMemo(() => {
    const lower = q.toLowerCase();
    return doc.notes
      .filter((n) => (tab === 'archive' ? n.archived : !n.archived && !n.deletedAt))
      .filter((n) => (tab === 'favorites' ? n.favorite : true))
      .filter((n) => (tab === 'pinned' ? n.pinned : true))
      .filter((n) => (!lower ? true : n.title.toLowerCase().includes(lower) || n.body.toLowerCase().includes(lower) || n.tags.some((t) => t.includes(lower))))
      .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updatedAt.localeCompare(a.updatedAt));
  }, [doc.notes, q, tab]);

  const backlinks = useMemo(() => (selected ? (computeBacklinks(doc.notes).get(selected.id) ?? []) : []), [doc.notes, selected]);
  const outLinks = useMemo(() => (selected ? extractWikilinks(selected.body) : []), [selected]);

  function update(patch: Partial<Note>) {
    if (!selected) return;
    commitDoc((d) => updateNote(d, selected.id, patch).doc);
  }

  return (
    <div>
      <div className="toolbar">
        <input className="input" style={{ maxWidth: 260 }} placeholder="Search notes…" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="seg">
          {(['all', 'pinned', 'favorites', 'archive'] as const).map((t) => (
            <button key={t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>{t}</button>
          ))}
        </div>
        <div className="spacer" />
        <button className="btn sm" onClick={() => setGraphOpen(true)}><Icon name="graph" size={13} /> Graph</button>
        <button className="btn primary sm" onClick={createNote}><Icon name="plus" size={13} /> New note</button>
      </div>

      <div className="split" style={{ gridTemplateColumns: '300px 1fr' }}>
        <div className="card" style={{ overflow: 'hidden' }}>
          <div className="list" style={{ maxHeight: 'calc(100vh - 230px)', overflowY: 'auto', padding: 6 }}>
            {filtered.map((n) => (
              <div key={n.id} className={`row${selected?.id === n.id ? ' selected' : ''}`} onClick={() => setUi({ selectedNoteId: n.id })}>
                <div className="row-icon" style={{ width: 30, height: 30 }}><Icon name="note" size={14} /></div>
                <div className="row-main">
                  <div className="row-title" style={{ fontSize: 13.2 }}>
                    {n.pinned && '📌 '}{n.title}
                  </div>
                  <div className="row-sub">{n.body.replace(/[#*[\]]/g, '').slice(0, 42) || 'empty'} · {timeAgo(n.updatedAt)}</div>
                </div>
                {n.favorite && <Icon name="star" size={12} style={{ color: 'var(--warn)' }} />}
              </div>
            ))}
            {!filtered.length && <Empty icon="note" title="No notes">Markdown notes with [[wikilinks]], backlinks and version history.</Empty>}
          </div>
        </div>

        <div>
          {selected ? (
            <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '12px 16px', borderBottom: '1px solid var(--border)' }}>
                <input className="input" style={{ border: 'none', background: 'transparent', fontSize: 17, fontWeight: 650, padding: '4px 0' }}
                  value={selected.title} onChange={(e) => update({ title: e.target.value })} />
                <button className="btn ghost icon sm" title="Pin" onClick={() => update({ pinned: !selected.pinned })}>📌</button>
                <button className="btn ghost icon sm" title="Favorite" onClick={() => update({ favorite: !selected.favorite })}>
                  <Icon name="star" size={14} style={{ color: selected.favorite ? 'var(--warn)' : undefined }} />
                </button>
                <button className="btn ghost icon sm" title="History" disabled={!selected.history?.length} onClick={() => setHistOpen(true)}>
                  <Icon name="history" size={14} />
                </button>
                <button className="btn ghost icon sm" title={selected.archived ? 'Unarchive' : 'Archive'} onClick={() => update({ archived: !selected.archived })}>
                  <Icon name="folder" size={14} />
                </button>
                <button className="btn ghost icon sm" title="Delete"
                  onClick={() => { commitDoc((d) => deleteNote(d, selected.id)); setUi({ selectedNoteId: null }); toast('Note moved to trash', 'info'); }}>
                  <Icon name="trash" size={14} />
                </button>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 240px', minHeight: 420 }}>
                <textarea
                  className="textarea" style={{ border: 'none', borderRadius: 0, minHeight: 420, padding: 16 }}
                  value={selected.body}
                  onChange={(e) => update({ body: e.target.value })}
                  placeholder={'Write in Markdown…\n\nLink with [[Note Title]] — backlinks appear on the right.'}
                />
                <aside style={{ borderLeft: '1px solid var(--border)', padding: 14, background: 'var(--bg-elev)' }}>
                  <div className="label">Tags</div>
                  <input className="input" style={{ marginBottom: 14 }} value={selected.tags.join(', ')}
                    onChange={(e) => update({ tags: e.target.value.split(',').map((t) => t.trim().replace(/^#/, '')).filter(Boolean) })} />

                  <div className="label">Links out ({outLinks.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 5, marginBottom: 14 }}>
                    {outLinks.map((t) => {
                      const target = doc.notes.find((n) => !n.deletedAt && n.title.toLowerCase() === t.toLowerCase());
                      return target ? (
                        <a key={t} href="#" onClick={(e) => { e.preventDefault(); setUi({ selectedNoteId: target.id }); }} style={{ fontSize: 13 }}>
                          → {t}
                        </a>
                      ) : <span key={t} className="faint small" style={{ textDecoration: 'line-through' }}>→ {t}</span>;
                    })}
                    {!outLinks.length && <span className="faint small">No outgoing links</span>}
                  </div>

                  <div className="label">Backlinks ({backlinks.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {backlinks.map((b) => (
                      <div key={b.sourceId} className="card" style={{ padding: 8, cursor: 'pointer', boxShadow: 'none' }}
                        onClick={() => setUi({ selectedNoteId: b.sourceId })}>
                        <div style={{ fontSize: 12.5, fontWeight: 600 }}>{b.sourceTitle}</div>
                        <div className="faint" style={{ fontSize: 11.5, marginTop: 3, lineHeight: 1.4 }}>{b.context}</div>
                      </div>
                    ))}
                    {!backlinks.length && <span className="faint small">Nothing links here yet</span>}
                  </div>
                </aside>
              </div>

              <div style={{ padding: '10px 16px', borderTop: '1px solid var(--border)', display: 'flex', gap: 12, fontSize: 12, color: 'var(--text-faint)' }}>
                <span>rev {selected.rev}</span>
                <span>{selected.body.length} chars</span>
                <span>{selected.body.split(/\s+/).filter(Boolean).length} words</span>
                <span style={{ marginLeft: 'auto' }}>saved {timeAgo(selected.updatedAt)}</span>
              </div>
            </div>
          ) : (
            <div className="card pad">
              <Empty icon="note" title="Knowledge base">
                Markdown notes with bidirectional links, backlinks with context, a filterable graph, templates and history.
                Use [[Title]] to link notes into your personal wiki.
              </Empty>
            </div>
          )}
        </div>
      </div>

      {graphOpen && <GraphModal doc={doc} onOpen={(id) => { setUi({ selectedNoteId: id }); setGraphOpen(false); }} onClose={() => setGraphOpen(false)} />}
      {histOpen && selected && (
        <Modal title={`History — ${selected.title}`} onClose={() => setHistOpen(false)}>
          <div className="list">
            {(selected.history ?? []).map((h, i) => (
              <div key={i} className="row" style={{ cursor: 'default' }}>
                <div className="row-icon"><Icon name="clock" size={14} /></div>
                <div className="row-main">
                  <div className="row-title" style={{ fontSize: 13 }}>{new Date(h.at).toLocaleString()}</div>
                  <div className="row-sub">{h.body.length} chars before this version</div>
                </div>
                <button className="btn sm" onClick={() => { update({ body: h.body, title: h.title }); setHistOpen(false); toast('Version restored', 'success'); }}>
                  Restore
                </button>
              </div>
            ))}
          </div>
        </Modal>
      )}
    </div>
  );
}

function GraphModal({ doc, onOpen, onClose }: { doc: ReturnType<typeof useStore>['doc'] & object; onOpen: (id: string) => void; onClose: () => void }) {
  const notes = doc.notes.filter((n) => !n.deletedAt);
  const edges = graphEdges(doc.notes);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [, force] = useState(0);

  // simple deterministic layout + light simulation
  const pos = useMemo(() => {
    const p = new Map<string, { x: number; y: number; vx: number; vy: number }>();
    notes.forEach((n, i) => {
      const angle = (i / Math.max(1, notes.length)) * Math.PI * 2;
      p.set(n.id, { x: 300 + Math.cos(angle) * 150, y: 190 + Math.sin(angle) * 130, vx: 0, vy: 0 });
    });
    return p;
  }, [notes]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    let raf = 0;
    let ticks = 0;

    const step = () => {
      ticks++;
      // forces: repulsion + spring along edges + centering
      const arr = notes.map((n) => ({ id: n.id, ...pos.get(n.id)! }));
      for (let i = 0; i < arr.length; i++) {
        for (let j = i + 1; j < arr.length; j++) {
          const a = arr[i], b = arr[j];
          let dx = a.x - b.x, dy = a.y - b.y;
          const d2 = Math.max(40, dx * dx + dy * dy);
          const f = 2400 / d2;
          const d = Math.sqrt(d2);
          dx /= d; dy /= d;
          a.vx += dx * f; a.vy += dy * f;
          b.vx -= dx * f; b.vy -= dy * f;
        }
      }
      for (const e of edges) {
        const a = arr.find((x) => x.id === e.from);
        const b = arr.find((x) => x.id === e.to);
        if (!a || !b) continue;
        const dx = b.x - a.x, dy = b.y - a.y;
        const d = Math.max(1, Math.hypot(dx, dy));
        const f = (d - 120) * 0.01;
        a.vx += (dx / d) * f * 10; a.vy += (dy / d) * f * 10;
        b.vx -= (dx / d) * f * 10; b.vy -= (dy / d) * f * 10;
      }
      for (const a of arr) {
        a.vx += (300 - a.x) * 0.002;
        a.vy += (190 - a.y) * 0.002;
        if (ticks > 120) { a.vx *= 0.85; a.vy *= 0.85; }
        a.x += a.vx * 0.5; a.y += a.vy * 0.5;
        pos.set(a.id, { ...a });
      }

      // draw
      const dpr = window.devicePixelRatio || 1;
      const w = canvas.clientWidth, h = canvas.clientHeight;
      if (canvas.width !== w * dpr) { canvas.width = w * dpr; canvas.height = h * dpr; }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const styles = getComputedStyle(document.documentElement);
      const accent = styles.getPropertyValue('--accent').trim();
      const dim = styles.getPropertyValue('--text-faint').trim();

      ctx.strokeStyle = 'rgba(148,163,184,.3)';
      ctx.lineWidth = 1;
      for (const e of edges) {
        const a = pos.get(e.from), b = pos.get(e.to);
        if (!a || !b) continue;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      for (const n of notes) {
        const p = pos.get(n.id);
        if (!p) continue;
        const r = 7 + Math.min(8, n.body.length / 400);
        ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
        ctx.fillStyle = accent; ctx.globalAlpha = 0.9; ctx.fill(); ctx.globalAlpha = 1;
        ctx.fillStyle = dim;
        ctx.font = '11px system-ui';
        ctx.textAlign = 'center';
        ctx.fillText(n.title.slice(0, 20), p.x, p.y + r + 13);
      }
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [notes, edges]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onClick = () => force((f) => f + 1);
    canvas.addEventListener('click', onClick);
    return () => canvas.removeEventListener('click', onClick);
  }, []);

  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal wide">
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12 }}>
          <div>
            <div className="modal-title">Knowledge graph</div>
            <div className="modal-sub">{notes.length} notes · {edges.length} links · click a node to open</div>
          </div>
          <button className="btn ghost icon" onClick={onClose} aria-label="Close graph"><Icon name="x" /></button>
        </div>
        <canvas ref={canvasRef} className="graph-canvas"
          onClick={(e) => {
            const rect = (e.target as HTMLCanvasElement).getBoundingClientRect();
            const x = e.clientX - rect.left, y = e.clientY - rect.top;
            for (const n of notes) {
              const p = pos.get(n.id);
              if (p && Math.hypot(p.x - x, p.y - y) < 16) { onOpen(n.id); return; }
            }
          }} />
        <div className="hint">Node size reflects note length. Edges come from [[wikilinks]].</div>
      </div>
    </div>
  );
}

export { restoreNote };
