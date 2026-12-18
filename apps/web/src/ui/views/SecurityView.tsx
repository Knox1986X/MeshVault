import { useEffect, useState } from 'react';
import { useStore, toast, pushLog } from '../../state/store.ts';
import { changePassword, persistLog, persistNow, lock } from '../../state/session.ts';
import { auditVault } from '@vaultx/vault';
import type { AuditReport } from '@vaultx/vault';
import { checkBreachRemote, hibpRangeFetcher, estimateStrength, changeMasterPassword } from '@vaultx/crypto';
import { Icon, Modal, Switch, Empty } from '../common.tsx';
import { timeAgo } from './Dashboard.tsx';

export default function SecurityView() {
  const s = useStore();
  const doc = s.doc!;
  const [report, setReport] = useState<AuditReport | null>(null);
  const [running, setRunning] = useState(false);
  const [consent, setConsent] = useState(false);
  const [breachBusy, setBreachBusy] = useState(false);
  const [pwModal, setPwModal] = useState(false);
  const [backupModal, setBackupModal] = useState(false);

  async function runAudit(withBreach: boolean) {
    setRunning(true);
    try {
      const r = await auditVault(doc, {
        breachCheck: withBreach
          ? async (pw) => {
              const res = await checkBreachRemote(pw, hibpRangeFetcher);
              return { count: res.count };
            }
          : undefined,
      });
      setReport(r);
      pushLog('security.audit', `score ${r.score}, ${r.issues.length} issues`);
      void persistLog();
    } finally {
      setRunning(false);
    }
  }

  useEffect(() => { void runAudit(false); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [doc.rev]);

  const kdf = s.header!.kdf;
  const live = doc.items.filter((i) => !i.deletedAt);

  return (
    <div style={{ maxWidth: 980 }}>
      <div className="grid cols-3 mb">
        <div className="card stat-card">
          <div className="stat-icon"><Icon name="shield" /></div>
          <div className="stat-value">{report ? report.score : '…'}</div>
          <div className="stat-label">Security score (real audit)</div>
          <div className="stat-sub">{report ? `checked ${timeAgo(report.checkedAt)} · ${report.issues.length} issues` : 'running…'}</div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ background: 'rgba(52,211,153,.14)', color: 'var(--ok)' }}><Icon name="lock" /></div>
          <div className="stat-value" style={{ fontSize: 20 }}>{kdf.alg === 'scrypt' ? `scrypt N=${kdf.N}` : `PBKDF2 ${kdf.iterations}`}</div>
          <div className="stat-label">Key derivation</div>
          <div className="stat-sub">AES-256-GCM · {s.header!.hasDeviceKey ? 'device key ON' : 'device key off'} · vault {s.header!.vaultId.slice(0, 8)}…</div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ background: 'rgba(6,182,212,.14)', color: '#22d3ee' }}><Icon name="database" /></div>
          <div className="stat-value" style={{ fontSize: 20 }}>Local only</div>
          <div className="stat-label">Storage encryption</div>
          <div className="stat-sub">Everything sealed in IndexedDB · zero server · CSPRNG nonces per write</div>
        </div>
      </div>

      <div className="card pad mb">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ fontSize: 15 }}>Password health audit</h3>
            <div className="small dim" style={{ marginTop: 4 }}>
              Weak (entropy+dictionaries) · Reused (exact match) · Old (365d+) · Empty secrets — computed over {live.length} items.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 9 }}>
            <button className="btn" disabled={running} onClick={() => void runAudit(false)}>
              <Icon name="refresh" size={14} /> {running ? 'Auditing…' : 'Run local audit'}
            </button>
            <button className="btn" disabled={running || breachBusy || !consent}
              title={consent ? 'Sends 5-char SHA-1 prefixes only' : 'Enable consent first'}>
              <Icon name="alert" size={14} />
              {breachBusy ? 'Checking…' : 'Breach check (k-anonymity)'}
            </button>
          </div>
        </div>

        <label className="checkbox-row" style={{ marginTop: 12 }}>
          <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
          <span>
            I consent to breach checking: only a <strong>5-character SHA-1 prefix</strong> of each password leaves this device
            (HIBP range API). Nothing else is transmitted. <em>Requires network access from your browser.</em>
          </span>
        </label>
        {consent && (
          <button className="btn primary sm" disabled={breachBusy}
            onClick={async () => {
              setBreachBusy(true);
              try {
                await runAudit(true);
                toast('Breach check complete', 'success');
              } catch {
                toast('Breach API unreachable (offline or blocked) — no results fabricated', 'error');
              } finally {
                setBreachBusy(false);
                setConsent(false);
              }
            }}>
            Run with breach check
          </button>
        )}
      </div>

      {report && report.issues.length > 0 && (
        <div className="card mb" style={{ overflow: 'hidden' }}>
          <div className="table-scroll"><table className="table">
            <thead><tr><th style={{ width: 90 }}>Kind</th><th>Item</th><th>Field</th><th>Detail</th></tr></thead>
            <tbody>
              {report.issues.slice(0, 50).map((issue, i) => (
                <tr key={i}>
                  <td>
                    <span className={`badge ${issue.kind === 'breached' || issue.kind === 'weak' ? 'err' : issue.kind === 'reused' ? 'warn' : 'dim'}`}>
                      {issue.kind}
                    </span>
                  </td>
                  <td style={{ fontWeight: 570 }}>{issue.itemTitle}</td>
                  <td className="dim small">{issue.fieldLabel ?? '—'}</td>
                  <td className="faint small">{issue.detail}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        </div>
      )}
      {report && !report.issues.length && (
        <div className="card pad mb center" style={{ color: 'var(--ok)', fontWeight: 600 }}>
          ✓ No issues found in local audit{consent ? '' : ' (breach check not run yet)'}
        </div>
      )}

      <div className="grid" style={{ gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <div className="card pad">
          <h3 style={{ fontSize: 14.5, marginBottom: 12 }}>Session & protection</h3>
          <div className="list small">
            <SettingRow icon="clock" label="Auto-lock" value={`${s.settings.autoLockMinutes > 0 ? s.settings.autoLockMinutes + ' min' : 'off'}`} />
            <SettingRow icon="copy" label="Clipboard clear" value={`${s.settings.clipboardClearSeconds}s`} />
            <SettingRow icon="eye" label="Lock on window blur" value={s.settings.lockOnBlur ? 'on' : 'off'} />
            <SettingRow icon="lock" label="Lock now" value="" action={<button className="btn sm" onClick={() => lock('manual')}>Lock (⌘L)</button>} />
          </div>
          <div className="hint" style={{ marginTop: 10 }}>
            Sessions: this browser profile only (local-first app — there are no server sessions to revoke).
            Locking wipes the DEK and subkeys from memory.
          </div>
        </div>

        <div className="card pad">
          <h3 style={{ fontSize: 14.5, marginBottom: 12 }}>Key management</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            <button className="btn" onClick={() => setPwModal(true)}><Icon name="key" size={14} /> Change master password</button>
            <button className="btn" onClick={() => { void persistNow().then(() => toast('Vault re-sealed & saved', 'success')); }}>
              <Icon name="save" size={14} /> Force save / re-seal now
            </button>
            <button className="btn" onClick={() => setBackupModal(true)}><Icon name="download" size={14} /> Create encrypted backup</button>
          </div>
          <div className="hint" style={{ marginTop: 10 }}>
            Changing the master password re-wraps only the 32-byte vault key (fast path) — items are not re-encrypted.
            The DEK never leaves this device unencrypted.
          </div>
        </div>
      </div>

      <div className="section-title">Security log</div>
      <div className="card" style={{ overflow: 'auto', maxHeight: 340 }}>
        <div className="table-scroll"><table className="table">
          <thead><tr><th style={{ width: 150 }}>Time</th><th style={{ width: 190 }}>Event</th><th>Detail</th></tr></thead>
          <tbody>
            {s.log.map((l, i) => (
              <tr key={i}>
                <td className="faint small nowrap">{new Date(l.at).toLocaleString()}</td>
                <td className="small">
                  {l.level === 'warn' && <span className="badge warn" style={{ marginRight: 6 }}>!</span>}
                  {l.level === 'error' && <span className="badge err" style={{ marginRight: 6 }}>×</span>}
                  {l.event}
                </td>
                <td className="faint small">{l.detail ?? ''}</td>
              </tr>
            ))}
            {!s.log.length && <tr><td colSpan={3} className="faint center" style={{ padding: 20 }}>Log is empty</td></tr>}
          </tbody>
        </table></div>
      </div>

      {pwModal && <ChangePasswordModal onClose={() => setPwModal(false)} />}
      {backupModal && <BackupModal onClose={() => setBackupModal(false)} />}
    </div>
  );
}

function SettingRow({ icon, label, value, action }: { icon: 'clock' | 'copy' | 'eye' | 'lock'; label: string; value: string; action?: React.ReactNode }) {
  return (
    <div className="row" style={{ cursor: 'default', padding: '9px 4px' }}>
      <div className="row-icon" style={{ width: 28, height: 28 }}><Icon name={icon} size={14} /></div>
      <div className="row-main"><div className="row-title" style={{ fontSize: 13 }}>{label}</div></div>
      <span className="faint small">{value}</span>
      {action}
    </div>
  );
}

function ChangePasswordModal({ onClose }: { onClose: () => void }) {
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const strength = estimateStrength(newPw);

  return (
    <Modal title="Change master password" subtitle="Old password required · DEK is re-wrapped, items untouched" onClose={onClose}>
      <div className="field"><label className="label">Current master password</label>
        <input className="input" type="password" value={oldPw} onChange={(e) => setOldPw(e.target.value)} autoFocus /></div>
      <div className="field"><label className="label">New master password</label>
        <input className="input" type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
        {newPw && <div className="hint">{strength.label} · {strength.bits} bits {strength.warnings[0] ? `· ${strength.warnings[0]}` : ''}</div>}
      </div>
      <div className="field"><label className="label">Confirm new</label>
        <input className="input" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} /></div>
      <div className="warn-box">Update your offline recovery notes — the old password stops working immediately.</div>
      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy || !oldPw || newPw.length < 8 || newPw !== confirm}
          onClick={async () => {
            setBusy(true);
            try {
              await changePassword(oldPw, newPw, Boolean(useDeviceKey()));
              toast('Master password changed', 'success');
              onClose();
            } catch (e) {
              toast(e instanceof Error ? e.message : 'Change failed', 'error');
            } finally { setBusy(false); }
          }}>
          {busy ? 'Re-wrapping…' : 'Change password'}
        </button>
      </div>
    </Modal>
  );
}

function useDeviceKey(): boolean {
  const s = useStore();
  return Boolean(s.header?.hasDeviceKey);
}

function BackupModal({ onClose }: { onClose: () => void }) {
  const [pw, setPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);

  return (
    <Modal title="Encrypted backup (.vxbackup)" subtitle="Independent password · decryptable without VaultX (docs/06-backup-format.md)" onClose={onClose}>
      <div className="field"><label className="label">Backup password (separate from master)</label>
        <input className="input" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus /></div>
      <div className="field"><label className="label">Confirm</label>
        <input className="input" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} /></div>
      <div className="hint">Includes the full vault document (items, notes, files metadata, automation rules, AI vault).
        File blobs are re-encrypted into the container on next full backup (metadata + doc included now).</div>
      <div className="modal-actions">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy || pw.length < 8 || pw !== confirm}
          onClick={async () => {
            setBusy(true);
            try {
              const { createBackup } = await import('@vaultx/services');
              const { getState: gs } = await import('../../state/store.ts');
              const state = gs();
              const backup = await createBackup({ doc: state.doc! }, pw);
              const blob = new Blob([backup as BlobPart], { type: 'application/octet-stream' });
              const a = document.createElement('a');
              a.href = URL.createObjectURL(blob);
              a.download = `vaultx-backup-${new Date().toISOString().slice(0, 10)}.vxbackup`;
              a.click();
              setTimeout(() => URL.revokeObjectURL(a.href), 5000);
              pushLog('backup.created', `${(backup.length / 1024).toFixed(0)} KB`);
              void persistLog();
              toast('Backup downloaded', 'success');
              onClose();
            } catch (e) {
              toast(e instanceof Error ? e.message : 'Backup failed', 'error');
            } finally { setBusy(false); }
          }}>
          {busy ? 'Encrypting…' : 'Create & download'}
        </button>
      </div>
    </Modal>
  );
}

export { auditVault, changeMasterPassword, Switch, Empty };
