import { useState, type FormEvent } from 'react';
import { useStore, toast, pushLog } from '../state/store.ts';
import { createNewVault, unlock, resetEverything } from '../state/session.ts';
import { estimateStrength, generatePassphrase } from '@vaultx/crypto';
import { Icon, StrengthBar, Modal } from './common.tsx';

export default function LockScreen() {
  const s = useStore();
  const setup = s.phase === 'setup';
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [deviceKey, setDeviceKey] = useState(true);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetText, setResetText] = useState('');

  const strength = estimateStrength(password);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    if (setup) {
      if (password.length < 8) return setErr('Master password must be at least 8 characters.');
      if (password !== confirm) return setErr('Passwords do not match.');
      if (strength.score < 2) return setErr('Choose a stronger master password — this is the only key to everything.');
      setBusy(true);
      try {
        await createNewVault(password, deviceKey);
      } catch (e2) {
        setErr(e2 instanceof Error ? e2.message : 'Failed to create vault');
      } finally {
        setBusy(false);
      }
    } else {
      setBusy(true);
      const ok = await unlock(password);
      setBusy(false);
      if (!ok) setErr('Incorrect master password.');
      else setPassword('');
    }
  }

  return (
    <div className="lock-wrap">
      <form className="lock-card card" onSubmit={submit}>
        <div className="lock-logo">✕</div>
        <div className="lock-title">{setup ? 'Create your VaultX' : 'Vault locked'}</div>
        <div className="lock-sub">
          {setup
            ? 'One encrypted safe for passwords, files, photos, notes and AI configs. Everything is encrypted on this device.'
            : 'Enter your master password to decrypt the vault on this device.'}
        </div>

        {setup && (
          <div style={{ textAlign: 'left' }}>
            <label className="label">Master password</label>
            <div style={{ position: 'relative' }}>
              <input
                className="input" type={show ? 'text' : 'password'} value={password} autoFocus
                onChange={(e) => setPassword(e.target.value)} placeholder="At least 8 characters"
                style={{ paddingRight: 42 }}
              />
              <button type="button" className="btn ghost icon" style={{ position: 'absolute', right: 4, top: 3 }}
                onClick={() => setShow(!show)} tabIndex={-1}>
                <Icon name={show ? 'eye-off' : 'eye'} />
              </button>
            </div>
            {password && (
              <>
                <StrengthBar bits={strength.bits} />
                <div className="hint" style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ color: strength.score >= 3 ? 'var(--ok)' : strength.score >= 2 ? 'var(--warn)' : 'var(--err)' }}>
                    {strength.label} · {strength.bits} bits
                  </span>
                  <button type="button" className="btn ghost sm" onClick={() => setPassword(generatePassphrase({ words: 6 }))}>
                    <Icon name="wand" size={13} /> Suggest passphrase
                  </button>
                </div>
              </>
            )}
            <label className="label" style={{ marginTop: 12 }}>Confirm</label>
            <input className="input" type={show ? 'text' : 'password'} value={confirm}
              onChange={(e) => setConfirm(e.target.value)} placeholder="Repeat master password" />
            <label className="checkbox-row" style={{ marginTop: 10 }}>
              <input type="checkbox" checked={deviceKey} onChange={(e) => setDeviceKey(e.target.checked)} />
              <span>Use device key (recommended) — extra 256-bit secret stored only on this device</span>
            </label>
            <div className="warn-box">
              <strong>No recovery.</strong> VaultX never sees your password. If you forget it and have no backup kit,
              your data is permanently unrecoverable. Write the password down and store it offline.
            </div>
          </div>
        )}

        {!setup && (
          <div style={{ textAlign: 'left' }}>
            <label className="label">Master password</label>
            <div style={{ position: 'relative' }}>
              <input
                className="input" type={show ? 'text' : 'password'} value={password} autoFocus
                onChange={(e) => setPassword(e.target.value)} placeholder="Master password"
                style={{ paddingRight: 42 }}
              />
              <button type="button" className="btn ghost icon" style={{ position: 'absolute', right: 4, top: 3 }}
                onClick={() => setShow(!show)} tabIndex={-1}>
                <Icon name={show ? 'eye-off' : 'eye'} />
              </button>
            </div>
            {err && <div className="err-text">{err}</div>}
          </div>
        )}

        {setup && err && <div className="err-text">{err}</div>}

        <button className="btn primary" style={{ width: '100%', justifyContent: 'center', marginTop: 18, padding: '11px 0' }}
          disabled={busy}>
          {busy ? 'Working…' : setup ? 'Create vault' : 'Unlock'}
        </button>

        {!setup && (
          <div style={{ marginTop: 14, display: 'flex', justifyContent: 'center', gap: 8 }}>
            <button type="button" className="btn ghost sm" onClick={() => setResetOpen(true)}>
              <Icon name="alert" size={13} /> Forgot password?
            </button>
          </div>
        )}
        <div className="hint center" style={{ marginTop: 16 }}>
          AES-256-GCM · memory-hard KDF · zero-knowledge · local-first
        </div>
      </form>

      {resetOpen && (
        <Modal title="Reset VaultX" subtitle="This deletes everything on this device — there is no recovery." onClose={() => setResetOpen(false)}>
          <div className="warn-box">
            All items, notes, files, settings and the security log will be permanently erased from this browser.
          </div>
          <label className="label">Type ERASE to confirm</label>
          <input className="input" value={resetText} onChange={(e) => setResetText(e.target.value)} placeholder="ERASE" />
          <div className="modal-actions">
            <button className="btn" onClick={() => setResetOpen(false)}>Cancel</button>
            <button className="btn danger" disabled={resetText !== 'ERASE'}
              onClick={async () => {
                await resetEverything();
                pushLog('vault.factory_reset', 'confirmed via lock screen', 'warn');
                toast('Vault erased', 'success');
                setResetOpen(false);
                setResetText('');
              }}>
              Erase everything
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
