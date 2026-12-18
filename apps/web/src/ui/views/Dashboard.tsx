import { useEffect, useState } from 'react';
import { useStore, setUi } from '../../state/store.ts';
import { auditVault } from '@vaultx/vault';
import type { AuditReport } from '@vaultx/vault';
import { Icon } from '../common.tsx';

export default function Dashboard() {
  const s = useStore();
  const doc = s.doc!;
  const [report, setReport] = useState<AuditReport | null>(null);
  const [auditing, setAuditing] = useState(false);

  useEffect(() => {
    let alive = true;
    setAuditing(true);
    auditVault(doc).then((r) => { if (alive) { setReport(r); setAuditing(false); } });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doc.rev]);

  const items = doc.items.filter((i) => !i.deletedAt);
  const notes = doc.notes.filter((n) => !n.deletedAt);
  const files = doc.files.filter((f) => !f.deletedAt);
  const bytes = files.reduce((n, f) => n + f.size, 0);
  const favs = items.filter((i) => i.favorite).length;
  const weak = report?.counts.weak ?? 0;
  const reused = report?.counts.reused ?? 0;
  const recent = [...items].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 6);
  const recentNotes = [...notes].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 4);
  const activeRules = doc.automation.filter((r) => r.enabled).length;

  return (
    <div>
      <div className="grid cols-4 mb">
        <div className="card stat-card">
          <div className="stat-icon"><Icon name="key" /></div>
          <div className="stat-value">{items.length}</div>
          <div className="stat-label">Vault items</div>
          <div className="stat-sub">{doc.safes.length} safes · {favs} favorites · {new Set(items.flatMap((i) => i.tags)).size} tags</div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ background: 'rgba(16,185,129,.14)', color: 'var(--ok)' }}><Icon name="note" /></div>
          <div className="stat-value">{notes.length}</div>
          <div className="stat-label">Notes</div>
          <div className="stat-sub">{doc.noteTemplates.length} templates · wikilinks & backlinks</div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ background: 'rgba(6,182,212,.14)', color: '#22d3ee' }}><Icon name="folder" /></div>
          <div className="stat-value">{files.length}</div>
          <div className="stat-label">Files & photos</div>
          <div className="stat-sub">{formatBytes(bytes)} encrypted · SHA-256 dedup</div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ background: report && report.score >= 80 ? 'rgba(52,211,153,.14)' : 'rgba(251,191,36,.14)', color: report && report.score >= 80 ? 'var(--ok)' : 'var(--warn)' }}>
            <Icon name="shield" />
          </div>
          <div className="stat-value">{auditing ? '…' : report?.score ?? '—'}</div>
          <div className="stat-label">Security score</div>
          <div className="stat-sub">
            {auditing ? 'running real audit…' : report ? `${weak} weak · ${reused} reused · ${report.counts.breached} breached` : 'audit unavailable'}
          </div>
        </div>
      </div>

      <div className="grid" style={{ gridTemplateColumns: '1.4fr 1fr', gap: 16 }}>
        <div className="card pad">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
            <h3 style={{ fontSize: 14.5 }}>Recently updated</h3>
            <button className="btn ghost sm" onClick={() => setUi({ view: 'vault' })}>Open vault <Icon name="chevron-r" size={13} /></button>
          </div>
          <div className="list">
            {recent.map((i) => (
              <div key={i.id} className="row" onClick={() => setUi({ view: 'vault', selectedItemId: i.id })}>
                <div className="row-icon"><Icon name={i.type === 'login' ? 'key' : i.type === 'note' ? 'note' : 'file'} /></div>
                <div className="row-main">
                  <div className="row-title">{i.title}</div>
                  <div className="row-sub">{i.type} · {doc.safes.find((x) => x.id === i.safeId)?.name} · {timeAgo(i.updatedAt)}</div>
                </div>
                {i.favorite && <Icon name="star" size={14} style={{ color: 'var(--warn)' }} />}
              </div>
            ))}
            {!recent.length && <div className="empty"><p>No items yet — create your first login from the Vault tab.</p></div>}
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card pad">
            <h3 style={{ fontSize: 14.5, marginBottom: 12 }}>Quick actions</h3>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 9 }}>
              <button className="btn" onClick={() => setUi({ view: 'vault', intent: { kind: 'new-item', itemType: 'login' } })}>
                <Icon name="plus" size={14} /> New login
              </button>
              <button className="btn" onClick={() => setUi({ view: 'notes', intent: { kind: 'new-note' } })}>
                <Icon name="plus" size={14} /> New note
              </button>
              <button className="btn" onClick={() => setUi({ view: 'files', intent: { kind: 'upload' } })}>
                <Icon name="upload" size={14} /> Upload
              </button>
              <button className="btn" onClick={() => setUi({ view: 'security' })}>
                <Icon name="shield" size={14} /> Run audit
              </button>
            </div>
          </div>

          <div className="card pad">
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 10 }}>
              <h3 style={{ fontSize: 14.5 }}>Health</h3>
              <span className="badge dim">{activeRules} automations on</span>
            </div>
            <div className="list small">
              <div className="row" style={{ cursor: 'default' }}>
                <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name="clock" size={14} /></div>
                <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>Auto-lock</div>
                  <div className="row-sub">{s.settings.autoLockMinutes > 0 ? `${s.settings.autoLockMinutes} min idle` : 'disabled'}</div></div>
              </div>
              <div className="row" style={{ cursor: 'default' }}>
                <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name="copy" size={14} /></div>
                <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>Clipboard clear</div>
                  <div className="row-sub">{s.settings.clipboardClearSeconds > 0 ? `${s.settings.clipboardClearSeconds}s` : 'never'}</div></div>
              </div>
              <div className="row" style={{ cursor: 'default' }}>
                <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name="database" size={14} /></div>
                <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>Encryption</div>
                  <div className="row-sub">{s.header?.kdf.alg} · AES-256-GCM{s.header?.hasDeviceKey ? ' · device key' : ''}</div></div>
              </div>
            </div>
          </div>

          <div className="card pad">
            <h3 style={{ fontSize: 14.5, marginBottom: 10 }}>Recent notes</h3>
            <div className="list">
              {recentNotes.map((n) => (
                <div key={n.id} className="row" onClick={() => setUi({ view: 'notes', selectedNoteId: n.id })}>
                  <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name="note" size={14} /></div>
                  <div className="row-main">
                    <div className="row-title" style={{ fontSize: 13 }}>{n.title}</div>
                    <div className="row-sub">{timeAgo(n.updatedAt)}</div>
                  </div>
                </div>
              ))}
              {!recentNotes.length && <div className="hint">No notes yet.</div>}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

export function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d}d ago`;
  return new Date(iso).toLocaleDateString();
}
