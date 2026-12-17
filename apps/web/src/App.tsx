import { useEffect } from 'react';
import { useStore } from './state/store.ts';
import { installActivityListeners, applyTheme } from './state/session.ts';
import LockScreen from './ui/LockScreen.tsx';
import Shell from './ui/Shell.tsx';

export default function App({ onBoot }: { onBoot: () => void }) {
  const s = useStore();

  useEffect(() => {
    onBoot();
    installActivityListeners();
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    mq.addEventListener('change', applyTheme);
    return () => mq.removeEventListener('change', applyTheme);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (s.phase === 'loading') {
    return (
      <div className="lock-wrap">
        <div className="lock-card card">
          <div className="skeleton" style={{ height: 62, width: 62, borderRadius: 18, margin: '0 auto 18px' }} />
          <div className="skeleton" style={{ height: 22, width: '60%', margin: '0 auto 10px' }} />
          <div className="skeleton" style={{ height: 14, width: '80%', margin: '0 auto' }} />
        </div>
      </div>
    );
  }

  if (s.phase === 'setup' || s.phase === 'locked') return <LockScreen />;
  return <Shell />;
}
