import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';
import App from './App.tsx';
import { boot } from './state/session.ts';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App onBoot={() => void boot()} />
  </StrictMode>,
);

// PWA: register shell service worker in production builds only (never caches vault data).
// Update flow: new shell downloads → 'vx-update-ready' event → app shows banner →
// user clicks Update → SKIP_WAITING → controllerchange → single guarded reload.
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    void registerServiceWorker();
  });
}

async function registerServiceWorker(): Promise<void> {
  try {
    const reg = await navigator.serviceWorker.register('/sw.js');

    const watch = (worker: ServiceWorker): void => {
      worker.addEventListener('statechange', () => {
        if (worker.state === 'installed' && navigator.serviceWorker.controller) {
          window.dispatchEvent(new CustomEvent('vx-update-ready'));
        }
      });
    };
    if (reg.waiting) watch(reg.waiting);
    reg.addEventListener('updatefound', () => {
      if (reg.installing) watch(reg.installing);
    });

    // re-check hourly while the tab stays open (cheap: sw.js is a few KB)
    window.setInterval(() => void reg.update(), 60 * 60 * 1000);

    // reload exactly once when an accepted update takes control — never on
    // the very first install (claim() also fires controllerchange)
    let hadController = Boolean(navigator.serviceWorker.controller);
    let refreshing = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (hadController && !refreshing) {
        refreshing = true;
        window.location.reload();
      }
      hadController = true;
    });
  } catch {
    /* no SW support or offline first visit — non-fatal */
  }
}
