import { useEffect, useState } from 'react';
import { useStore } from './state/store.ts';
import { installActivityListeners, applyTheme } from './state/session.ts';
import LockScreen from './ui/LockScreen.tsx';
import Shell from './ui/Shell.tsx';

export default function App({ onBoot }: { onBoot: () => void }) {
  const s = useStore();
  const [updateReady, setUpdateReady] = useState(false);

  useEffect(() => {
    onBoot();
    installActivityListeners();
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    mq.addEventListener('change', applyTheme);
    const onUpdate = () => setUpdateReady(true);
    window.addEventListener('vx-update-ready', onUpdate);
    return () => {
      mq.removeEventListener('change', applyTheme);
      window.removeEventListener('vx-update-ready', onUpdate);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyUpdate = async () => {
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg?.waiting) {
        reg.waiting.postMessage('SKIP_WAITING'); // reload happens on controllerchange
      } else {
        window.location.reload(); // edge: worker already activated
      }
    } catch {
      window.location.reload();
    }
  };

  const banner = updateReady ? (
    <div className="update-banner" role="status">
      <span>
        <strong>A new VaultX version</strong> has been downloaded and verified.
      </span>
      <button className="btn primary sm" onClick={() => void applyUpdate()}>
        Update now
      </button>
    </div>
  ) : null;

  if (s.phase === 'loading') {
    return (
      <>
        {banner}
        <div className="lock-wrap">
          <div className="lock-card card">
            <div className="skeleton" style={{ height: 62, width: 62, borderRadius: 18, margin: '0 auto 18px' }} />
            <div className="skeleton" style={{ height: 22, width: '60%', margin: '0 auto 10px' }} />
            <div className="skeleton" style={{ height: 14, width: '80%', margin: '0 auto' }} />
          </div>
        </div>
      </>
    );
  }

  if (s.phase === 'setup' || s.phase === 'locked') {
    return (
      <>
        {banner}
        <LockScreen />
      </>
    );
  }
  return (
    <>
      {banner}
      <Shell />
    </>
  );
}
