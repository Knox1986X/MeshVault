import { useEffect, useState } from 'react';
import { useStore, setUi, toast, type ViewId } from '../state/store.ts';
import { lock, saveSettings } from '../state/session.ts';
import { Icon, type IconName } from './common.tsx';
import CommandPalette from './CommandPalette.tsx';
import Dashboard from './views/Dashboard.tsx';
import VaultView from './views/VaultView.tsx';
import NotesView from './views/NotesView.tsx';
import FilesView from './views/FilesView.tsx';
import AiView from './views/AiView.tsx';
import AutomationView from './views/AutomationView.tsx';
import SearchView from './views/SearchView.tsx';
import SecurityView from './views/SecurityView.tsx';
import SettingsView from './views/SettingsView.tsx';

const NAV: { id: ViewId; label: string; icon: IconName; kbd?: string }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: 'grid' },
  { id: 'vault', label: 'Vault', icon: 'key', kbd: '⌘1' },
  { id: 'notes', label: 'Notes', icon: 'note', kbd: '⌘2' },
  { id: 'files', label: 'Files & Photos', icon: 'folder', kbd: '⌘3' },
  { id: 'ai', label: 'AI Vault', icon: 'ai', kbd: '⌘4' },
  { id: 'automation', label: 'Automation', icon: 'bolt' },
  { id: 'sep' as never, label: '', icon: 'x' },
  { id: 'search', label: 'Search', icon: 'search', kbd: '⌘K' },
  { id: 'security', label: 'Security', icon: 'shield' },
  { id: 'settings', label: 'Settings', icon: 'settings' },
];

const TITLES: Record<ViewId, string> = {
  dashboard: 'Dashboard', vault: 'Vault', notes: 'Notes', files: 'Files & Photos',
  ai: 'AI Vault', automation: 'Automation', search: 'Search', security: 'Security Center', settings: 'Settings',
};

export default function Shell() {
  const s = useStore();
  const [mobileNav, setMobileNav] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const meta = e.metaKey || e.ctrlKey;
      if (meta && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setUi({ paletteOpen: !s.ui.paletteOpen });
      }
      if (meta && ['1', '2', '3', '4'].includes(e.key)) {
        e.preventDefault();
        const map: Record<string, ViewId> = { 1: 'vault', 2: 'notes', 3: 'files', 4: 'ai' };
        setUi({ view: map[e.key] });
      }
      if (meta && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        lock('shortcut');
      }
      if (e.key === 'Escape') setUi({ paletteOpen: false });
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [s.ui.paletteOpen]);

  const view = (() => {
    switch (s.ui.view) {
      case 'dashboard': return <Dashboard />;
      case 'vault': return <VaultView />;
      case 'notes': return <NotesView />;
      case 'files': return <FilesView />;
      case 'ai': return <AiView />;
      case 'automation': return <AutomationView />;
      case 'search': return <SearchView />;
      case 'security': return <SecurityView />;
      case 'settings': return <SettingsView />;
    }
  })();

  const saveBadge =
    s.saveState === 'saving' ? <span className="badge warn">saving…</span>
    : s.saveState === 'error' ? <span className="badge err">save failed</span>
    : s.lastSavedAt ? <span className="badge ok">encrypted</span> : null;

  return (
    <div className="shell">
      <aside className={`sidebar${s.settings.sidebarCollapsed ? ' collapsed' : ''}${mobileNav ? ' mobile-open' : ''}`}>
        <div className="brand">
          <div className="brand-logo">✕</div>
          <div>
            <div className="brand-name">VaultX</div>
            <div className="brand-sub">digital safe</div>
          </div>
        </div>
        <nav className="nav">
          {NAV.map((item) =>
            'sep' in item && (item as { id: string }).id === 'sep' ? (
              <div className="nav-sep" key="sep" />
            ) : (
              <button key={item.id} className={`nav-item${s.ui.view === item.id ? ' active' : ''}`}
                onClick={() => { setUi({ view: item.id as ViewId }); setMobileNav(false); }}>
                <Icon name={item.icon} />
                <span className="nav-label">{item.label}</span>
                {item.kbd && <span className="kbd nav-label">{item.kbd}</span>}
              </button>
            ),
          )}
        </nav>
        <div style={{ borderTop: '1px solid var(--border)', paddingTop: 10 }}>
          <button className="nav-item" style={{ width: '100%' }} onClick={() => lock('manual')}>
            <Icon name="lock" />
            <span className="nav-label">Lock vault</span>
            <span className="kbd nav-label">⌘L</span>
          </button>
          <div className="side-footer-text hint center" style={{ marginTop: 8 }}>
            rev {s.doc?.rev ?? 0} · {s.doc?.items.filter((i) => !i.deletedAt).length ?? 0} items
          </div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button className="btn ghost icon mobile-only" onClick={() => setMobileNav(!mobileNav)} aria-label="Menu">
            <Icon name="menu" />
          </button>
          <button className="btn ghost icon desktop-only" onClick={() => void saveSettings({ sidebarCollapsed: !s.settings.sidebarCollapsed })}
            title="Toggle sidebar" aria-label="Collapse sidebar">
            <Icon name="menu" />
          </button>
          <h2>{TITLES[s.ui.view]}</h2>
          <button className="search-trigger" onClick={() => setUi({ paletteOpen: true })}>
            <Icon name="search" size={14} />
            <span className="search-trigger-label">Search everything…</span>
            <span className="kbd search-trigger-kbd" style={{ marginLeft: 'auto' }}>⌘K</span>
          </button>
          {saveBadge}
          <button className="btn ghost icon" onClick={() => lock('manual')} title="Lock (⌘L)">
            <Icon name="lock" />
          </button>
        </header>
        <main className="content">{view}</main>
      </div>

      {s.ui.paletteOpen && <CommandPalette />}
      <div className="toasts">
        {s.ui.toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>{t.message}</div>
        ))}
      </div>
      {mobileNav && (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,.4)', zIndex: 30 }}
          onClick={() => setMobileNav(false)} />
      )}
    </div>
  );
}
