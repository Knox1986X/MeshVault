import { useEffect, useMemo, useRef, useState } from 'react';
import { useStore, setUi, toast } from '../state/store.ts';
import { lock } from '../state/session.ts';
import { Icon, type IconName } from './common.tsx';
import { buildIndex, search, type SearchDoc } from '@vaultx/services';
import { buildSearchDocs } from './searchDocs.ts';

interface Cmd {
  id: string;
  label: string;
  kind: string;
  icon: IconName;
  run: () => void;
}

export default function CommandPalette() {
  const s = useStore();
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => { inputRef.current?.focus(); }, []);

  const cmds: Cmd[] = useMemo(() => {
    const out: Cmd[] = [
      { id: 'go-vault', label: 'Go to Vault', kind: 'nav', icon: 'key', run: () => setUi({ view: 'vault' }) },
      { id: 'go-notes', label: 'Go to Notes', kind: 'nav', icon: 'note', run: () => setUi({ view: 'notes' }) },
      { id: 'go-files', label: 'Go to Files & Photos', kind: 'nav', icon: 'folder', run: () => setUi({ view: 'files' }) },
      { id: 'go-ai', label: 'Go to AI Vault', kind: 'nav', icon: 'ai', run: () => setUi({ view: 'ai' }) },
      { id: 'go-auto', label: 'Go to Automation', kind: 'nav', icon: 'bolt', run: () => setUi({ view: 'automation' }) },
      { id: 'go-sec', label: 'Go to Security Center', kind: 'nav', icon: 'shield', run: () => setUi({ view: 'security' }) },
      { id: 'go-set', label: 'Go to Settings', kind: 'nav', icon: 'settings', run: () => setUi({ view: 'settings' }) },
      { id: 'lock', label: 'Lock vault now', kind: 'action', icon: 'lock', run: () => lock('palette') },
      { id: 'new-note', label: 'Create new note', kind: 'action', icon: 'plus', run: () => setUi({ view: 'notes', intent: { kind: 'new-note' } }) },
      { id: 'new-item', label: 'Create new login', kind: 'action', icon: 'plus', run: () => setUi({ view: 'vault', intent: { kind: 'new-item', itemType: 'login' } }) },
      { id: 'new-file', label: 'Upload files', kind: 'action', icon: 'upload', run: () => setUi({ view: 'files', intent: { kind: 'upload' } }) },
    ];
    if (s.doc) {
      for (const d of buildSearchDocs(s.doc)) {
        out.push({
          id: d.id, label: d.title, kind: d.kind, icon: d.kind === 'item' ? 'key' : d.kind === 'note' ? 'note' : d.kind === 'file' ? 'file' : 'ai',
          run: () => {
            if (d.kind === 'item') setUi({ view: 'vault', selectedItemId: d.id });
            else if (d.kind === 'note') setUi({ view: 'notes', selectedNoteId: d.id });
            else if (d.kind === 'file') setUi({ view: 'files', selectedFileId: d.id });
            else if (d.id.startsWith('prompt')) setUi({ view: 'ai' });
            else if (d.id.startsWith('prov')) setUi({ view: 'ai' });
          },
        });
      }
    }
    return out;
  }, [s.doc]);

  const results = useMemo(() => {
    if (!q.trim()) return cmds.slice(0, 12);
    const lower = q.toLowerCase();
    const matchedCmds = cmds.filter((c) => c.label.toLowerCase().includes(lower));
    if (s.doc) {
      const docs: SearchDoc[] = buildSearchDocs(s.doc);
      const idx = buildIndex(docs);
      const hits = search(idx, q).slice(0, 10).map((r) => {
        const d = r.doc;
        return {
          id: `res-${d.id}`, label: d.title, kind: d.kind,
          icon: (d.kind === 'item' ? 'key' : d.kind === 'note' ? 'note' : d.kind === 'file' ? 'file' : 'ai') as IconName,
          run: () => {
            if (d.kind === 'item') setUi({ view: 'vault', selectedItemId: d.id });
            else if (d.kind === 'note') setUi({ view: 'notes', selectedNoteId: d.id });
            else if (d.kind === 'file') setUi({ view: 'files', selectedFileId: d.id });
            else setUi({ view: 'ai' });
          },
        } satisfies Cmd;
      });
      return [...matchedCmds, ...hits].slice(0, 14);
    }
    return matchedCmds.slice(0, 14);
  }, [q, cmds, s.doc]);

  useEffect(() => { setActive(0); }, [q]);

  function runCmd(c: Cmd) {
    setUi({ paletteOpen: false });
    c.run();
  }

  return (
    <div className="palette-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) setUi({ paletteOpen: false }); }}>
      <div className="palette">
        <input
          ref={inputRef} className="palette-input" value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, results.length - 1)); }
            if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
            if (e.key === 'Enter' && results[active]) { e.preventDefault(); runCmd(results[active]); }
          }}
          placeholder="Search vault, notes, files, prompts — or type a command…"
        />
        <div className="palette-list">
          {results.length === 0 && <div className="palette-empty">No matches for “{q}”</div>}
          {results.map((c, i) => (
            <div key={c.id} className={`palette-item${i === active ? ' active' : ''}`}
              onMouseEnter={() => setActive(i)} onClick={() => runCmd(c)}>
              <Icon name={c.icon} />
              <span>{c.label}</span>
              <span className="kind">{c.kind}</span>
            </div>
          ))}
        </div>
        <div style={{ padding: '9px 14px', borderTop: '1px solid var(--border)', display: 'flex', gap: 14, fontSize: 11.5, color: 'var(--text-faint)' }}>
          <span><span className="kbd">↑↓</span> navigate</span>
          <span><span className="kbd">↵</span> open</span>
          <span><span className="kbd">esc</span> close</span>
          <span style={{ marginLeft: 'auto' }}>⌘L lock · ⌘1-4 modules</span>
        </div>
      </div>
    </div>
  );
}

export { toast };
