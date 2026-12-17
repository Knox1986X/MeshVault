import { useState } from 'react';
import { useStore, toast, pushLog } from '../../state/store.ts';
import { saveSettings, replaceDoc, persistLog, commitDoc } from '../../state/session.ts';
import { exportEncrypted, importEncrypted, exportBitwardenJson, exportCsv, CSV_EXPORT_WARNING, importBitwardenJson, importCsv, SCHEMA_VERSION } from '@vaultx/vault';
import { checkForUpdates, checkNativeUpdate, openExternal, type UpdateInfo, type NativeUpdate } from '../../state/updates.ts';
import { restoreBackup, verifyBackupIntegrity } from '@vaultx/services';
import { Icon, Modal, Switch } from '../common.tsx';

export default function SettingsView() {
  const s = useStore();
  const doc = s.doc!;
  const [importModal, setImportModal] = useState<null | 'vxexport' | 'bitwarden' | 'csv' | 'backup'>(null);
  const [exportInfo, setExportInfo] = useState<string | null>(null);

  const accents: Array<typeof s.settings.accent> = ['indigo', 'violet', 'emerald', 'amber', 'rose', 'cyan'];

  return (
    <div style={{ maxWidth: 780 }}>
      <div className="card pad mb">
        <h3 style={{ fontSize: 14.5, marginBottom: 14 }}>Appearance</h3>
        <div className="field">
          <label className="label">Theme</label>
          <div className="seg">
            {(['dark', 'light', 'system'] as const).map((t) => (
              <button key={t} className={s.settings.theme === t ? 'on' : ''}
                onClick={() => void saveSettings({ theme: t })}>{t}</button>
            ))}
          </div>
        </div>
        <div className="field">
          <label className="label">Accent color</label>
          <div style={{ display: 'flex', gap: 9 }}>
            {accents.map((a) => (
              <button key={a} onClick={() => void saveSettings({ accent: a })} title={a}
                style={{
                  width: 30, height: 30, borderRadius: '50%', cursor: 'pointer',
                  border: s.settings.accent === a ? '2px solid var(--text)' : '2px solid transparent',
                  background: a === 'indigo' ? '#6366f1' : a === 'violet' ? '#8b5cf6' : a === 'emerald' ? '#10b981' : a === 'amber' ? '#f59e0b' : a === 'rose' ? '#f43f5e' : '#06b6d4',
                }} />
            ))}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 24, flexWrap: 'wrap' }}>
          <label className="checkbox-row"><input type="checkbox" checked={s.settings.sidebarCollapsed}
            onChange={(e) => void saveSettings({ sidebarCollapsed: e.target.checked })} /> Collapse sidebar</label>
          <label className="checkbox-row">
            <span>Compact density</span>
            <Switch checked={s.settings.density === 'compact'}
              onChange={(v) => void saveSettings({ density: v ? 'compact' : 'comfortable' })} />
          </label>
        </div>
      </div>

      <div className="card pad mb">
        <h3 style={{ fontSize: 14.5, marginBottom: 14 }}>Security behaviour</h3>
        <div className="field">
          <label className="label">Auto-lock after inactivity: {s.settings.autoLockMinutes > 0 ? `${s.settings.autoLockMinutes} min` : 'never'}</label>
          <input type="range" min={0} max={60} step={1} value={s.settings.autoLockMinutes}
            onChange={(e) => void saveSettings({ autoLockMinutes: +e.target.value })}
            style={{ width: '100%', accentColor: 'var(--accent)' }} />
        </div>
        <div className="field">
          <label className="label">Clear clipboard after: {s.settings.clipboardClearSeconds > 0 ? `${s.settings.clipboardClearSeconds} s` : 'never'}</label>
          <input type="range" min={0} max={120} step={5} value={s.settings.clipboardClearSeconds}
            onChange={(e) => void saveSettings({ clipboardClearSeconds: +e.target.value })}
            style={{ width: '100%', accentColor: 'var(--accent)' }} />
        </div>
        <label className="checkbox-row">
          <span>Lock vault when window loses focus</span>
          <span style={{ marginLeft: 'auto' }}>
            <Switch checked={s.settings.lockOnBlur} onChange={(v) => void saveSettings({ lockOnBlur: v })} />
          </span>
        </label>
      </div>

      <div className="card pad mb">
        <h3 style={{ fontSize: 14.5, marginBottom: 6 }}>Export</h3>
        <div className="small dim mb">Choose a format. Lossy formats carry explicit warnings — no fake completeness.</div>
        <div style={{ display: 'flex', gap: 9, flexWrap: 'wrap' }}>
          <button className="btn" onClick={async () => {
            const json = exportBitwardenJson(doc);
            downloadText(json, 'vaultx-bitwarden.json', 'application/json');
            pushLog('export.bitwarden', `${doc.items.filter((i) => !i.deletedAt).length} items`);
            toast('Exported — unencrypted JSON, store it safely', 'info');
          }}><Icon name="download" size={14} /> Bitwarden JSON (interop)</button>

          <button className="btn" onClick={() => setExportInfo(CSV_EXPORT_WARNING)}>
            <Icon name="download" size={14} /> CSV (logins)
          </button>

          <button className="btn primary" onClick={() => setImportModal('vxexport')}>
            <Icon name="shield" size={14} /> Encrypted .vxexport…
          </button>
        </div>
        {exportInfo && (
          <div className="warn-box" style={{ marginTop: 12 }}>
            {exportInfo}
            <div style={{ marginTop: 8, display: 'flex', gap: 8 }}>
              <button className="btn sm" onClick={() => {
                const { csv, warning } = exportCsv(doc);
                downloadText(csv, 'vaultx-logins.csv', 'text/csv');
                pushLog('export.csv', 'logins');
                void warning;
                toast('CSV downloaded — delete it after use', 'info');
                setExportInfo(null);
              }}>I understand, download CSV</button>
              <button className="btn ghost sm" onClick={() => setExportInfo(null)}>Cancel</button>
            </div>
          </div>
        )}
      </div>

      <div className="card pad mb">
        <h3 style={{ fontSize: 14.5, marginBottom: 6 }}>Import</h3>
        <div className="small dim mb">Imports are parsed and validated before anything touches your vault.</div>
        <div style={{ display: 'flex', gap: 9, flexWrap: 'wrap' }}>
          <button className="btn" onClick={() => setImportModal('bitwarden')}><Icon name="upload" size={14} /> Bitwarden JSON</button>
          <button className="btn" onClick={() => setImportModal('csv')}><Icon name="upload" size={14} /> CSV (1Password/Bitwarden)</button>
          <button className="btn" onClick={() => setImportModal('vxexport')}><Icon name="upload" size={14} /> .vxexport (encrypted)</button>
          <button className="btn" onClick={() => setImportModal('backup')}><Icon name="database" size={14} /> Restore .vxbackup</button>
        </div>
      </div>

      <div className="card pad mb">
        <h3 style={{ fontSize: 14.5, marginBottom: 6 }}>Updates</h3>
        <div className="small dim mb">
          VaultX {__APP_VERSION__} · build {__BUILD_ID__} · data schema v{SCHEMA_VERSION}
        </div>
        <UpdatesCard />
      </div>

      <div className="card pad">
        <h3 style={{ fontSize: 14.5, marginBottom: 12 }}>About</h3>
        <div className="small dim" style={{ lineHeight: 1.9 }}>
          Zero-knowledge local-first personal digital safe<br />
          Crypto: scrypt (RFC 7914) → KEK → DEK → HKDF subkeys · AES-256-GCM with AAD binding<br />
          Packages: @vaultx/crypto · @vaultx/vault · @vaultx/services — unit-tested in CI (see the Actions tab)<br />
          Docs: docs/01-research … 07-threat-model in the repository
        </div>
        <div className="hint" style={{ marginTop: 10 }}>
          Honest limits: web apps can be subverted by a compromised origin; breach checks need network; AI playground
          execution needs the desktop shell (CORS). See docs/07-threat-model.md.
        </div>
      </div>

      {importModal && <ImportModal kind={importModal} onClose={() => setImportModal(null)} />}
    </div>
  );
}

function downloadText(text: string, name: string, mime: string): void {
  const blob = new Blob([text], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

type UpdateState =
  | { kind: 'idle' }
  | { kind: 'checking' }
  | { kind: 'latest' }
  | { kind: 'available'; version: string; url: string; notes: string; native: NativeUpdate | null }
  | { kind: 'installing' }
  | { kind: 'installed' }
  | { kind: 'error'; message: string };

function UpdatesCard() {
  const [state, setState] = useState<UpdateState>({ kind: 'idle' });

  const run = async () => {
    setState({ kind: 'checking' });
    try {
      // signed native updater first (Tauri shell), GitHub releases as universal source
      const native = await checkNativeUpdate().catch(() => null);
      if (native) {
        setState({ kind: 'available', version: native.version, url: '', notes: native.notes, native });
        return;
      }
      const info: UpdateInfo | null = await checkForUpdates();
      setState(
        info
          ? { kind: 'available', version: info.version, url: info.url, notes: info.notes, native: null }
          : { kind: 'latest' },
      );
    } catch (e) {
      setState({ kind: 'error', message: e instanceof Error ? e.message : 'update check failed' });
    }
  };

  const install = async () => {
    if (state.kind !== 'available' || !state.native) return;
    setState({ kind: 'installing' });
    try {
      await state.native.install();
      setState({ kind: 'installed' });
    } catch (e) {
      setState({ kind: 'error', message: e instanceof Error ? e.message : 'update failed' });
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, alignItems: 'flex-start' }}>
      {state.kind === 'idle' && (
        <button className="btn" onClick={() => void run()}>
          <Icon name="refresh" size={14} /> Check for updates
        </button>
      )}
      {state.kind === 'checking' && <div className="small dim">Checking the latest release…</div>}
      {state.kind === 'latest' && (
        <div className="small" style={{ color: 'var(--ok, #34d399)' }}>
          ✓ You are on the latest release (v{__APP_VERSION__}).
        </div>
      )}
      {state.kind === 'available' && (
        <div style={{ display: 'flex', gap: 9, alignItems: 'center', flexWrap: 'wrap' }}>
          <span className="small">VaultX {state.version} is available.</span>
          {state.native ? (
            <button className="btn primary" onClick={() => void install()}>
              Install update
            </button>
          ) : (
            <button className="btn primary" onClick={() => void openExternal(state.url)}>
              Open download page
            </button>
          )}
        </div>
      )}
      {state.kind === 'installed' && (
        <div className="small" style={{ color: 'var(--ok, #34d399)' }}>
          ✓ Update installed — restart VaultX to finish applying it.
        </div>
      )}
      {state.kind === 'installing' && <div className="small dim">Downloading and verifying the signed update…</div>}
      {state.kind === 'error' && (
        <div style={{ display: 'flex', gap: 9, alignItems: 'center' }}>
          <span className="small" style={{ color: 'var(--danger, #f87171)' }}>Update check failed: {state.message}</span>
          <button className="btn ghost sm" onClick={() => void run()}>Retry</button>
        </div>
      )}
    </div>
  );
}

function ImportModal({ kind, onClose }: { kind: 'vxexport' | 'bitwarden' | 'csv' | 'backup'; onClose: () => void }) {
  const [password, setPassword] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<string | null>(null);
  const [mode, setMode] = useState<'merge' | 'replace'>('merge');

  const titles = {
    vxexport: 'Import encrypted .vxexport',
    bitwarden: 'Import Bitwarden JSON export',
    csv: 'Import CSV',
    backup: 'Restore .vxbackup container',
  };

  async function run() {
    if (!file) { toast('Choose a file first', 'error'); return; }
    setBusy(true);
    try {
      const text = await file.text();
      if (kind === 'vxexport') {
        const imported = await importEncrypted(text, password);
        await finish(imported, `Decrypted ${imported.items.length} items`);
      } else if (kind === 'bitwarden') {
        const res = importBitwardenJson(text);
        await finish(res.doc, `Imported ${res.imported} items${res.skipped ? `, skipped ${res.skipped}` : ''}`);
      } else if (kind === 'csv') {
        const res = importCsv(text);
        await finish(res.doc, `Imported ${res.imported} rows${res.skipped ? `, skipped ${res.skipped}` : ''}`);
      } else {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const check = await verifyBackupIntegrity(bytes);
        if (!check.ok) { toast(check.error ?? 'Backup failed verification', 'error'); setBusy(false); return; }
        if (!preview) {
          setPreview(`Valid VXB1 container · created ${check.header!.createdAt} · ${check.header!.chunking.count} chunk(s) · generator ${check.header!.generator}. Enter password to decrypt.`);
          setBusy(false);
          return;
        }
        const restored = await restoreBackup(bytes, password);
        await finish(restored.doc, `Restored backup from ${restored.header.createdAt} (${restored.files.length} file entries)`);
      }
    } catch (e) {
      toast(e instanceof Error ? e.message : 'Import failed', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function finish(importedDoc: Parameters<typeof replaceDoc>[0], message: string) {
    if (mode === 'replace') {
      await replaceDoc(importedDoc);
    } else {
      // merge: append entities not present by id
      commitDoc((d) => {
        const itemIds = new Set(d.items.map((i) => i.id));
        const noteIds = new Set(d.notes.map((n) => n.id));
        const fileIds = new Set(d.files.map((f) => f.id));
        return {
          ...d,
          items: [...d.items, ...importedDoc.items.filter((i) => !itemIds.has(i.id))],
          notes: [...d.notes, ...importedDoc.notes.filter((n) => !noteIds.has(n.id))],
          files: [...d.files, ...importedDoc.files.filter((f) => !fileIds.has(f.id))],
          safes: [...d.safes, ...importedDoc.safes.filter((sf) => !d.safes.some((x) => x.id === sf.id))],
          rev: d.rev + 1,
          updatedAt: new Date().toISOString(),
        };
      });
      await persistLog();
    }
    pushLog('import.completed', message);
    toast(message, 'success');
    onClose();
  }

  const needsPassword = kind === 'vxexport' || kind === 'backup';

  return (
    <Modal title={titles[kind]} subtitle={kind === 'backup' ? 'Structural verify first, then decrypt' : 'Preview & choose merge or replace'} onClose={onClose}>
      <div className="field">
        <label className="label">File</label>
        <input type="file" accept={kind === 'csv' ? '.csv,text/csv' : kind === 'bitwarden' ? '.json,application/json' : '*'}
          onChange={(e) => { setFile(e.target.files?.[0] ?? null); setPreview(null); }} />
      </div>
      {preview && <div className="info-box">{preview}</div>}
      {needsPassword && (
        <div className="field"><label className="label">{kind === 'backup' ? 'Backup password' : 'Export password'}</label>
          <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></div>
      )}
      <div className="field">
        <label className="label">Apply mode</label>
        <div className="seg">
          <button className={mode === 'merge' ? 'on' : ''} onClick={() => setMode('merge')}>Merge (keep existing)</button>
          <button className={mode === 'replace' ? 'on' : ''} onClick={() => setMode('replace')}>Replace entire vault</button>
        </div>
        {mode === 'replace' && <div className="warn-box">Replace overwrites your current vault (an automatic safety snapshot is recommended first).</div>}
      </div>
      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy || !file || (needsPassword && password.length < 8)}
          onClick={() => void run()}>
          {busy ? 'Working…' : kind === 'backup' && !preview ? 'Verify container' : 'Import'}
        </button>
      </div>
    </Modal>
  );
}

export { exportEncrypted, exportBitwardenJson, importBitwardenJson };
