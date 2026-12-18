// Session orchestration: boot, create/unlock/lock, encrypted persistence, timers.

import {
  createVault, unlockVault, changeMasterPassword,
  type VaultCryptoHeader, type UnlockedVault, makeAad, seal, open,
} from '@vaultx/crypto';
import { createDefaultVault, loadVaultDoc, type VaultDoc } from '@vaultx/vault';
import { getState, setState, pushLog, toast, type Settings } from './store.ts';
import { idbGet, idbSet, idbDelete, idbClear } from './idb.ts';

const KEY_HEADER = 'header';
const KEY_DEVICE = 'deviceKey';
const KEY_SETTINGS = 'settings';
const KEY_LOG = 'log';

let saveTimer: number | null = null;
let lockTimer: number | null = null;
let blurListener: (() => void) | null = null;

// ---------- boot ----------

export async function boot(): Promise<void> {
  try {
    const header = await idbGet<VaultCryptoHeader>('meta', KEY_HEADER);
    const deviceKeyB64 = await idbGet<string>('meta', KEY_DEVICE);
    const settings = await idbGet<Partial<Settings>>('meta', KEY_SETTINGS);
    const log = await idbGet<AppLog>('meta', KEY_LOG);
    setState({
      header: header ?? null,
      deviceKey: deviceKeyB64 ? b64ToBytes(deviceKeyB64) : null,
      settings: { ...getState().settings, ...(settings ?? {}) },
      log: log?.entries ?? [],
      phase: header ? 'locked' : 'setup',
    });
    applyTheme();
    if (log?.entries?.length) {
      // restore last log lines without re-notifying listeners per entry
      setState({ log: log.entries });
    }
  } catch (err) {
    console.error('boot failed', err);
    setState({ phase: 'setup' });
  }
}

interface AppLog {
  entries: ReturnType<typeof getState>['log'];
}

// ---------- vault lifecycle ----------

export async function createNewVault(password: string, withDeviceKey: boolean): Promise<void> {
  const { header, deviceKey, unlocked } = await createVault(password, { withDeviceKey });
  const doc = createDefaultVault();
  setState({ header, deviceKey, unlocked, doc, phase: 'unlocked', unlockError: null });
  await persistNow();
  if (deviceKey) await idbSet('meta', KEY_DEVICE, bytesToB64(deviceKey));
  pushLog('vault.created', withDeviceKey ? 'with device key' : 'password only');
  toast('Vault created — welcome to VaultX', 'success');
  resetAutoLock();
}

export async function unlock(password: string): Promise<boolean> {
  const { header, deviceKey } = getState();
  if (!header) return false;
  try {
    const unlocked = await unlockVault(password, header, deviceKey);
    const env = await idbGet<string>('vault', 'doc');
    let doc: VaultDoc;
    if (env) {
      doc = await openJsonEnvelope(unlocked, JSON.parse(env));
    } else {
      doc = createDefaultVault();
    }
    setState({ unlocked, doc, phase: 'unlocked', unlockError: null });
    pushLog('vault.unlocked');
    resetAutoLock();
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'unlock failed';
    setState({ unlockError: msg });
    pushLog('vault.unlock_failed', undefined, 'warn');
    return false;
  }
}

export function lock(reason = 'manual'): void {
  const { unlocked } = getState();
  if (unlocked) {
    void persistNow();
    unlocked.lock();
  }
  setState({ unlocked: null, doc: null, phase: 'locked' });
  pushLog('vault.locked', reason);
  if (lockTimer) window.clearTimeout(lockTimer);
}

export async function changePassword(oldPw: string, newPw: string, keepDeviceKey: boolean): Promise<void> {
  const { header, deviceKey } = getState();
  if (!header) throw new Error('no vault');
  const res = await changeMasterPassword(header, oldPw, newPw, {
    oldDeviceKey: deviceKey,
    withDeviceKey: keepDeviceKey,
  });
  setState({ header: res.header, deviceKey: res.deviceKey ?? deviceKey, unlocked: res.unlocked });
  if (res.deviceKey) await idbSet('meta', KEY_DEVICE, bytesToB64(res.deviceKey));
  await idbSet('meta', KEY_HEADER, res.header);
  pushLog('security.password_changed');
  toast('Master password changed', 'success');
}

/** Wipe everything (vault + settings + blobs). Requires typed confirmation in UI. */
export async function resetEverything(): Promise<void> {
  lock('reset');
  await idbClear('meta');
  await idbClear('vault');
  await idbClear('blobs');
  await idbClear('kv');
  setState({ header: null, deviceKey: null, doc: null, log: [], phase: 'setup' });
}

// ---------- persistence ----------

function aadForDoc(vaultId: string, rev: number): Uint8Array {
  return makeAad('vault-doc', vaultId, 'root', rev);
}

async function openJsonEnvelope(unlocked: UnlockedVault, env: unknown): Promise<VaultDoc> {
  const key = await unlocked.subkey('items');
  const bytes = await open(key, env as never, aadForDoc(unlocked.vaultId, (env as { aadNote?: number }).aadNote ?? 0));
  // validate + migrate: refuses data written by newer builds, repairs damaged containers
  return loadVaultDoc(JSON.parse(new TextDecoder().decode(bytes)));
}

/** Seal + write current doc (debounced by caller for keystroke-level edits). */
export async function persistNow(): Promise<void> {
  const { unlocked, doc, header } = getState();
  if (!unlocked || !doc || !header) return;
  setState({ saveState: 'saving' });
  try {
    const key = await unlocked.subkey('items');
    // AAD binds vault + rev: a rollback of the envelope fails authentication on mismatched rev
    const env = await seal(key, new TextEncoder().encode(JSON.stringify(doc)), aadForDoc(unlocked.vaultId, doc.rev));
    await idbSet('vault', 'doc', JSON.stringify({ ...env, aadNote: doc.rev }));
    setState({ saveState: 'idle', lastSavedAt: new Date().toISOString() });
  } catch (err) {
    console.error(err);
    setState({ saveState: 'error' });
    pushLog('vault.save_failed', err instanceof Error ? err.message : undefined, 'error');
  }
}

export function scheduleSave(): void {
  if (saveTimer) window.clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => {
    saveTimer = null;
    void persistNow();
  }, 400);
}

/** Replace the in-memory doc (after import/restore) and persist immediately. */
export async function replaceDoc(doc: VaultDoc): Promise<void> {
  setState({ doc });
  await persistNow();
  pushLog('vault.doc_replaced', `rev ${doc.rev}`);
}

// ---------- settings / log persistence ----------

export async function saveSettings(patch: Partial<Settings>): Promise<void> {
  const settings = { ...getState().settings, ...patch };
  setState({ settings });
  await idbSet('meta', KEY_SETTINGS, settings);
  applyTheme();
}

export async function persistLog(): Promise<void> {
  await idbSet('meta', KEY_LOG, { entries: getState().log } satisfies AppLog);
}

export function applyTheme(): void {
  const { theme, accent } = getState().settings;
  const root = document.documentElement;
  const resolved = theme === 'system'
    ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
    : theme;
  root.dataset.theme = resolved;
  root.dataset.accent = accent;
}

// ---------- auto lock / activity ----------

function resetAutoLock(): void {
  if (lockTimer) window.clearTimeout(lockTimer);
  const minutes = getState().settings.autoLockMinutes;
  if (minutes <= 0 || getState().phase !== 'unlocked') return;
  lockTimer = window.setTimeout(() => lock('auto-timeout'), minutes * 60_000);
}

export function noteActivity(): void {
  if (getState().phase === 'unlocked') resetAutoLock();
}

export function installActivityListeners(): void {
  const events: (keyof WindowEventMap)[] = ['pointerdown', 'keydown', 'wheel'];
  const handler = () => noteActivity();
  for (const e of events) window.addEventListener(e, handler, { passive: true });
  blurListener = () => {
    if (getState().settings.lockOnBlur && getState().phase === 'unlocked') lock('window-blur');
  };
  window.addEventListener('blur', blurListener);
}

// ---------- clipboard with auto-clear ----------

let clipTimer: number | null = null;
export async function copySecret(text: string, label = 'value'): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    pushLog('clipboard.copied', label);
    toast(`${label} copied — clipboard clears in ${getState().settings.clipboardClearSeconds}s`, 'info');
    if (clipTimer) window.clearTimeout(clipTimer);
    const secs = getState().settings.clipboardClearSeconds;
    if (secs > 0) {
      clipTimer = window.setTimeout(() => {
        void navigator.clipboard.writeText('').then(
          () => pushLog('clipboard.cleared'),
          () => pushLog('clipboard.clear_failed', undefined, 'warn'),
        );
      }, secs * 1000);
    }
  } catch {
    toast('Clipboard unavailable in this browser', 'error');
  }
}

// ---------- helpers ----------

function bytesToB64(b: Uint8Array): string {
  let s = '';
  for (const byte of b) s += String.fromCharCode(byte);
  return btoa(s);
}

function b64ToB64Url(s: string): string {
  return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export { b64ToBytes, bytesToB64, b64ToB64Url };

// re-exports used by views
export { createDefaultVault };
export type { VaultDoc, VaultCryptoHeader, UnlockedVault };

/** Apply a pure transformation to the vault doc and schedule encrypted persistence. */
export function commitDoc(fn: (doc: VaultDoc) => VaultDoc): void {
  const cur = getState().doc;
  if (!cur) return;
  setState({ doc: fn(cur) });
  scheduleSave();
}
