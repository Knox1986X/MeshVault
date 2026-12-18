// Shared UI primitives: icons, modal, toasts, small controls.

import type { ReactNode, CSSProperties } from 'react';

// ---------- icons (inline SVG, 16px grid) ----------

export type IconName =
  | 'lock' | 'key' | 'file' | 'image' | 'note' | 'shield' | 'search' | 'settings'
  | 'ai' | 'bolt' | 'plus' | 'copy' | 'eye' | 'eye-off' | 'trash' | 'star'
  | 'folder' | 'download' | 'upload' | 'refresh' | 'clock' | 'tag' | 'link'
  | 'grid' | 'list' | 'check' | 'x' | 'alert' | 'chevron-r' | 'chevron-d'
  | 'menu' | 'play' | 'edit' | 'save' | 'history' | 'graph' | 'palette'
  | 'log' | 'database' | 'wand' | 'external';

const PATHS: Record<IconName, string> = {
  lock: 'M6 10V7a4 4 0 0 1 8 0v3M5 10h10v7H5z',
  key: 'M14.5 6.5a3.5 3.5 0 1 1-4.9 3.2L4 15.3V18h2.7l1-1h2v-2h2l1.4-1.4A3.5 3.5 0 0 1 14.5 6.5z',
  file: 'M7 3h6l4 4v10H7zM13 3v4h4',
  image: 'M4 5h12v10H4zM4 11l3-3 3 3 2-2 4 4',
  note: 'M5 4h10v12H5zM8 8h4M8 11h4M8 14h2',
  shield: 'M10 3l6 2.5V10c0 3.5-2.5 6-6 7-3.5-1-6-3.5-6-7V5.5z',
  search: 'M9 4a5 5 0 1 0 0 10A5 5 0 0 0 9 4zM13 13l3.5 3.5',
  settings: 'M10 7.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM10 3v2M10 15v2M3 10h2M15 10h2M5 5l1.5 1.5M13.5 13.5 15 15M15 5l-1.5 1.5M6.5 13.5 5 15',
  ai: 'M10 3l1.8 4.2L16 9l-4.2 1.8L10 15l-1.8-4.2L4 9l4.2-1.8zM15 14l.8 1.7L17.5 16.5l-1.7.8L15 19l-.8-1.7-1.7-.8 1.7-.8z',
  bolt: 'M11 3 5 11h4l-1 6 6-8h-4z',
  plus: 'M10 4v12M4 10h12',
  copy: 'M7 7h8v10H7zM5 13H4V3h10v1',
  eye: 'M10 5c-4 0-6.5 3.2-7.5 5 .9 1.8 3.5 5 7.5 5s6.6-3.2 7.5-5c-1-1.8-3.5-5-7.5-5zM10 8a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
  'eye-off': 'M4 4l12 12M8.5 8.6A2 2 0 0 0 10 12c.6 0 1.1-.2 1.5-.6M6 6.3C4.2 7.5 3 9.3 2.5 10c1 1.8 3.5 5 7.5 5 1.2 0 2.3-.3 3.3-.7M9 5.2c.3 0 .7-.1 1-.1 4 0 6.5 3.2 7.5 5-.4.7-1 1.6-1.8 2.4',
  trash: 'M5 6h10M8 6V4h4v2M7 6l.7 10h4.6L13 6M9 9v4M11 9v4',
  star: 'M10 3.5l2 4 4.5.6-3.3 3.1.8 4.4L10 13.4 6 15.6l.8-4.4L3.5 8.1 8 7.5z',
  folder: 'M3 6h5l1.5 2H17v8H3z',
  download: 'M10 3v9M6.5 9 10 12.5 13.5 9M4 16h12',
  upload: 'M10 13V4M6.5 7.5 10 4l3.5 3.5M4 16h12',
  refresh: 'M16 6.5A6.5 6.5 0 1 0 16.5 12M16 3v4h-4',
  clock: 'M10 4a6 6 0 1 0 0 12A6 6 0 0 0 10 4zM10 7v3.5l2.5 1.5',
  tag: 'M4 4h5.5L16 10.5 10.5 16 4 9.5zM7 7h.01',
  link: 'M8.5 11.5 11.5 8.5M7 13l-1 1a2.8 2.8 0 0 1-4-4l2.5-2.5M13 7l1-1a2.8 2.8 0 0 1 4 4l-2.5 2.5',
  grid: 'M4 4h5v5H4zM11 4h5v5h-5zM4 11h5v5H4zM11 11h5v5h-5z',
  list: 'M4 6h12M4 10h12M4 14h12',
  check: 'M4.5 10.5 8 14l7.5-8',
  x: 'M5 5l10 10M15 5 5 15',
  alert: 'M10 4 3 16h14zM10 9v3.5M10 14h.01',
  'chevron-r': 'M8 5l5 5-5 5',
  'chevron-d': 'M5 8l5 5 5-5',
  menu: 'M4 6h12M4 10h12M4 14h12',
  play: 'M7 5l8 5-8 5z',
  edit: 'M4 16h3l9-9-3-3-9 9zM12 5l3 3',
  save: 'M5 4h9l2 2v10H5zM8 4v4h5V4M7 16v-4h6v4',
  history: 'M4 10a6 6 0 1 1 1.8 4.3M4 10V6.5M4 10h3.5M10 7v3.5l2.5 1.5',
  graph: 'M5 6.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM15 8.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM10 17.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM6.3 5.7l7.4 1.6M11.5 10.3 11.7 14',
  palette: 'M10 3a7 7 0 1 0 0 14c1.2 0 1.6-.8 1.2-1.6-.5-1 .2-2 1.3-2H14a3 3 0 0 0 3-3c0-3.9-3.1-7.4-7-7.4zM6.5 9h.01M8.5 6h.01M12 6h.01',
  log: 'M5 4h10v12H5zM7.5 8h5M7.5 11h5M7.5 14h3',
  database: 'M10 3c3.5 0 6 1.3 6 3s-2.5 3-6 3-6-1.3-6-3 2.5-3 6-3zM4 6v8c0 1.7 2.5 3 6 3s6-1.3 6-3V6',
  wand: 'M4 16 14 6M12 4l1 1M15 7l1 1M6 4l.7 1.4L8 6l-1.3.6L6 8l-.7-1.4L4 6l1.3-.6zM14 12l.7 1.4L16 14l-1.3.6L14 16l-.7-1.4L12 14l1.3-.6z',
  external: 'M9 4h7v7M16 4 8 12M12 9v6H4V7h6',
};

export function Icon({ name, size = 16, style, className }: { name: IconName; size?: number; style?: CSSProperties; className?: string }) {
  return (
    <svg
      width={size} height={size} viewBox="0 0 20 20" fill="none"
      stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round"
      style={style} className={className} aria-hidden
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

// ---------- modal ----------

export function Modal({ title, subtitle, onClose, children, wide }: {
  title: string; subtitle?: string; onClose: () => void; children: ReactNode; wide?: boolean;
}) {
  return (
    <div className="modal-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`modal${wide ? ' wide' : ''}`} role="dialog" aria-label={title}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
          <div>
            <div className="modal-title">{title}</div>
            {subtitle && <div className="modal-sub">{subtitle}</div>}
          </div>
          <button className="btn ghost icon" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        {children}
      </div>
    </div>
  );
}

// ---------- misc ----------

export function StrengthBar({ bits }: { bits: number }) {
  const pct = Math.min(100, (bits / 128) * 100);
  const color = bits < 40 ? 'var(--err)' : bits < 60 ? 'var(--warn)' : bits < 80 ? '#38bdf8' : 'var(--ok)';
  return <div className="strength-bar"><div className="strength-fill" style={{ width: `${pct}%`, background: color }} /></div>;
}

export function Switch({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="switch">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="slider" />
    </label>
  );
}

export function Empty({ icon, title, children }: { icon: IconName; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon"><Icon name={icon} size={34} /></div>
      <h3 style={{ marginBottom: 8, color: 'var(--text-dim)' }}>{title}</h3>
      <p>{children}</p>
    </div>
  );
}

export const TYPE_ICONS: Record<string, IconName> = {
  login: 'key', note: 'note', card: 'database', identity: 'log', totp: 'clock',
  api_key: 'ai', ssh_key: 'key', certificate: 'shield', backup_codes: 'grid',
  passkey: 'star', custom: 'file', folder: 'folder', album: 'image',
};

export const TYPE_LABELS: Record<string, string> = {
  login: 'Login', note: 'Secure note', card: 'Card', identity: 'Identity', totp: 'Authenticator',
  api_key: 'API key', ssh_key: 'SSH key', certificate: 'Certificate', backup_codes: 'Backup codes',
  passkey: 'Passkey', custom: 'Custom',
};
