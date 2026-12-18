// Update discovery: GitHub Releases as the single source of truth for every
// platform (web PWA, Android shell, desktop fallback). The Tauri shell adds a
// signed native updater on top — see checkNativeUpdate() below.
//
// Honesty rules: a failed network check surfaces as an error; "up to date" is
// only ever reported when a real release tag was fetched and compared.

import { isNewer } from '@vaultx/vault';

export interface UpdateInfo {
  version: string;
  url: string;
  notes: string;
  publishedAt: string;
}

const RELEASES_API = 'https://api.github.com/repos/Knox1986X/MeshVault/releases/latest';

/** Fetch the latest published release; null when it is not newer than this build. */
export async function checkForUpdates(): Promise<UpdateInfo | null> {
  const res = await fetch(RELEASES_API, {
    headers: { Accept: 'application/vnd.github+json' },
  });
  if (!res.ok) throw new Error(`update check failed (HTTP ${res.status})`);
  const data = (await res.json()) as {
    tag_name?: string;
    html_url?: string;
    body?: string;
    published_at?: string;
  };
  const tag = data.tag_name?.replace(/^v/, '');
  if (!tag || !data.html_url) throw new Error('update check returned unexpected data');
  if (!isNewer(tag, __APP_VERSION__)) return null;
  return { version: tag, url: data.html_url, notes: data.body ?? '', publishedAt: data.published_at ?? '' };
}

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** Open a URL outside the app shell (system browser on Android/desktop). */
export async function openExternal(url: string): Promise<void> {
  if (isTauri()) {
    const { openUrl } = await import('@tauri-apps/plugin-opener');
    await openUrl(url);
  } else {
    window.open(url, '_blank', 'noopener,noreferrer');
  }
}

export interface NativeUpdate {
  version: string;
  notes: string;
  install: () => Promise<void>;
}

/**
 * Signed native update via tauri-plugin-updater (AppImage self-update).
 * Returns null when not running under Tauri or no update exists.
 * Throws on network/verification failure — callers show the error verbatim.
 */
export async function checkNativeUpdate(): Promise<NativeUpdate | null> {
  if (!isTauri()) return null;
  const { check } = await import('@tauri-apps/plugin-updater');
  const update = await check();
  if (!update) return null;
  return {
    version: update.version,
    notes: update.body ?? '',
    install: async () => {
      await update.downloadAndInstall();
    },
  };
}
