import React, { useEffect, useState } from 'react';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { finishSplash } from '@/core/ipc/client';
import { syncThemeDom, useUIStore } from '@/core/store/useUIStore';
import { isDarkTheme } from '@/core/theme/palette';

export const SplashScreenApp: React.FC = () => {
  const theme = useUIStore((s) => s.theme);
  const language = useUIStore((s) => s.language);
  const fontSize = useUIStore((s) => s.fontSize);
  const fontFamily = useUIStore((s) => s.fontFamily);
  const primaryColor = useUIStore((s) => s.primaryColor);
  const customColors = useUIStore((s) => s.customColors);
  const dark = isDarkTheme(theme, customColors.canvasBg);
  const [progress, setProgress] = useState(24);
  const [fading, setFading] = useState(false);

  useEffect(() => {
    syncThemeDom({
      theme,
      language,
      fontSize,
      fontFamily,
      primaryColor,
      customColors,
    });
    // Preserve transparent frameless canvas around the rounded splash card after theme sync.
    document.documentElement.style.background = 'transparent';
    document.documentElement.style.setProperty('--background', 'transparent');
    document.body.style.backgroundColor = 'transparent';
  }, [theme, language, fontSize, fontFamily, primaryColor, customColors]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'netlock-ui-preferences' || e.key === null) {
        void useUIStore.persist.rehydrate();
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  useEffect(() => {
    const raf = window.requestAnimationFrame(() => setProgress(100));
    const fadeTimer = window.setTimeout(() => setFading(true), 320);
    const closeTimer = window.setTimeout(() => {
      void finishSplash();
    }, 450);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(fadeTimer);
      window.clearTimeout(closeTimer);
    };
  }, []);

  return (
    <div
      className={`h-screen w-screen overflow-hidden bg-transparent p-2.5 flex items-center justify-center select-none transition-opacity duration-150 ${
        fading ? 'opacity-0' : 'opacity-100'
      }`}
    >
      <div
        className="relative w-full h-full rounded-3xl border shadow-2xl flex flex-col items-center justify-between px-7 py-6 overflow-hidden"
        style={{
          backgroundColor: dark ? '#0A1525' : '#FCFCFE',
          borderColor: dark ? 'rgba(68, 223, 151, 0.22)' : 'rgba(11, 159, 216, 0.22)',
        }}
      >
        {/* Subtle brand gradient halo */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-16 left-1/2 -translate-x-1/2 w-72 h-40 rounded-full blur-3xl opacity-25"
          style={{
            background: 'linear-gradient(135deg, #0B9FD8 0%, #19C4A3 50%, #44DF97 100%)',
          }}
        />

        <div className="relative z-10 flex-1 flex items-center justify-center">
          <NetLockLogo variant="full" size={88} isDark={dark} />
        </div>

        {/* Sleek fast progress track */}
        <div className="relative z-10 w-full max-w-[240px] space-y-1.5">
          <div
            className="h-1.5 w-full rounded-full overflow-hidden"
            style={{
              backgroundColor: dark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(15, 23, 42, 0.08)',
            }}
          >
            <div
              className="h-full rounded-full transition-all duration-300 ease-out"
              style={{
                width: `${progress}%`,
                background: 'linear-gradient(90deg, #0B9FD8 0%, #19C4A3 50%, #44DF97 100%)',
              }}
            />
          </div>
        </div>
      </div>
    </div>
  );
};
