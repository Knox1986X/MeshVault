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

// PWA: register shell service worker in production builds only (never caches vault data)
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    void navigator.serviceWorker.register('/sw.js').catch(() => undefined);
  });
}
