// Tiny external store (no state library needed).

import { useSyncExternalStore } from 'react';

export interface Settings {
  theme: 'dark' | 'light' | 'system';
  accent: 'indigo' | 'violet' | 'emerald' | 'amber' | 'rose' | 'cyan';
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  sidebarCollapsed: boolean;
  density: 'comfortable' | 'compact';
  lockOnBlur: boolean;
}

export interface LogEntry {
  at: string;
  event: string;
  detail?: string;
  level: 'info' | 'warn' | 'error';
}

export interface Toast {
  id: number;
  message: string;
  kind: 'info' | 'success' | 'error';
}

export type ViewId =
  | 'dashboard' | 'vault' | 'notes' | 'files' | 'ai' | 'automation'
  | 'search' | 'security' | 'settings';

export interface UiState {
  view: ViewId;
  paletteOpen: boolean;
  toasts: Toast[];
  selectedItemId: string | null;
  selectedNoteId: string | null;
  selectedFileId: string | null;
  vaultSearch: string;
  vaultSafeFilter: string | null;
  vaultTagFilter: string | null;
  vaultOnlyFavorites: boolean;
  /** cross-view intent queue (consumed by the target view on mount) */
  intent: { kind: 'new-item'; itemType: 'login' | 'note' | 'card' | 'api_key' | 'totp' | 'identity' | 'ssh_key' | 'certificate' | 'backup_codes' | 'passkey' | 'custom' } | { kind: 'new-note' } | { kind: 'upload' } | null;
}

import type { VaultCryptoHeader, UnlockedVault } from '@vaultx/crypto';
import type { VaultDoc } from '@vaultx/vault';

export interface AppState {
  phase: 'loading' | 'setup' | 'locked' | 'unlocked';
  header: VaultCryptoHeader | null;
  deviceKey: Uint8Array | null;
  doc: VaultDoc | null;
  unlocked: UnlockedVault | null;
  settings: Settings;
  log: LogEntry[];
  ui: UiState;
  saveState: 'idle' | 'saving' | 'error';
  lastSavedAt: string | null;
  unlockError: string | null;
}

const DEFAULT_SETTINGS: Settings = {
  theme: 'system',
  accent: 'indigo',
  autoLockMinutes: 15,
  clipboardClearSeconds: 20,
  sidebarCollapsed: false,
  density: 'comfortable',
  lockOnBlur: false,
};

let state: AppState = {
  phase: 'loading',
  header: null,
  deviceKey: null,
  doc: null,
  unlocked: null,
  settings: DEFAULT_SETTINGS,
  log: [],
  ui: {
    view: 'dashboard',
    paletteOpen: false,
    toasts: [],
    selectedItemId: null,
    selectedNoteId: null,
    selectedFileId: null,
    vaultSearch: '',
    vaultSafeFilter: null,
    vaultTagFilter: null,
    vaultOnlyFavorites: false,
    intent: null,
  },
  saveState: 'idle',
  lastSavedAt: null,
  unlockError: null,
};

const listeners = new Set<() => void>();
let toastId = 1;

export function getState(): AppState {
  return state;
}

export function setState(patch: Partial<AppState> | ((s: AppState) => Partial<AppState>)): void {
  const p = typeof patch === 'function' ? patch(state) : patch;
  state = { ...state, ...p };
  for (const l of listeners) l();
}

export function setUi(patch: Partial<UiState>): void {
  setState((s) => ({ ui: { ...s.ui, ...patch } }));
}

export function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function useStore(): AppState {
  return useSyncExternalStore(subscribe, getState, getState);
}

export function toast(message: string, kind: Toast['kind'] = 'info'): void {
  const id = toastId++;
  setState((s) => ({ ui: { ...s.ui, toasts: [...s.ui.toasts, { id, message, kind }] } }));
  setTimeout(() => {
    setState((s) => ({ ui: { ...s.ui, toasts: s.ui.toasts.filter((t) => t.id !== id) } }));
  }, 3200);
}

let logSaveTimer: ReturnType<typeof setTimeout> | null = null;
export function pushLog(event: string, detail?: string, level: LogEntry['level'] = 'info'): void {
  const entry: LogEntry = { at: new Date().toISOString(), event, detail, level };
  setState((s) => ({ log: [entry, ...s.log].slice(0, 500) }));
  // debounce persistence (idb module has no dependencies — no import cycle)
  if (logSaveTimer) clearTimeout(logSaveTimer);
  logSaveTimer = setTimeout(() => {
    logSaveTimer = null;
    void import('./idb.ts').then(({ idbSet }) =>
      idbSet('meta', 'log', { entries: getState().log }).catch(() => undefined),
    );
  }, 600);
}

export { DEFAULT_SETTINGS };
