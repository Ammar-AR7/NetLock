import React, { useId } from 'react';
import { useUIStore } from '@/core/store/useUIStore';
import { isDarkTheme } from '@/core/theme/palette';

interface NetLockLogoProps {
  variant?: 'icon' | 'full' | 'horizontal';
  size?: number;
  isDark?: boolean;
  className?: string;
}

export const NetLockLogo: React.FC<NetLockLogoProps> = ({
  variant = 'icon',
  size = 36,
  isDark,
  className = '',
}) => {
  const gradId = useId().replace(/:/g, '');
  const theme = useUIStore((s) => s.theme);
  const canvasBg = useUIStore((s) => s.customColors.canvasBg);
  const dark = isDark ?? isDarkTheme(theme, canvasBg);

  const wordColor = dark ? '#F8FAFC' : '#0A1931';
  const subtitleColor = dark ? '#94A3B8' : '#475569';

  const emblem = (px: number) => (
    <svg
      width={px}
      height={px}
      viewBox="0 0 1024 1024"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <defs>
        <linearGradient
          id={gradId}
          x1="160"
          y1="940"
          x2="864"
          y2="84"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#0B9FD8" />
          <stop offset="50%" stopColor="#19C4A3" />
          <stop offset="100%" stopColor="#44DF97" />
        </linearGradient>
      </defs>
      <path
        fill={`url(#${gradId})`}
        fillRule="evenodd"
        d="M284 344 V286 A228 228 0 0 1 740 286 V344 H656 V286 A144 144 0 0 0 368 286 V344 Z"
      />
      <path
        fill={`url(#${gradId})`}
        d="M176 392 H302 L710 782 V392 H848 V936 H722 L314 546 V936 H176 Z"
      />
    </svg>
  );

  if (variant === 'icon') {
    return <span className={`inline-flex items-center justify-center ${className}`}>{emblem(size)}</span>;
  }

  if (variant === 'horizontal') {
    return (
      <div dir="ltr" className={`inline-flex items-center gap-3 select-none ${className}`}>
        {emblem(size)}
        <div className="flex flex-col leading-none">
          <div className="text-xl tracking-tight" style={{ color: wordColor }}>
            <span className="font-medium">Net</span>
            <span className="font-extrabold">Lock</span>
          </div>
          <span
            className="text-[11px] font-normal tracking-wide mt-1"
            style={{ color: subtitleColor }}
          >
            Internet Access Control
          </span>
        </div>
      </div>
    );
  }

  return (
    <div dir="ltr" className={`flex flex-col items-center text-center select-none ${className}`}>
      {emblem(size)}
      <div className="text-[28px] leading-none tracking-tight mt-3" style={{ color: wordColor }}>
        <span className="font-medium">Net</span>
        <span className="font-extrabold">Lock</span>
      </div>
      <span
        className="text-xs font-normal tracking-wider mt-1.5"
        style={{ color: subtitleColor }}
      >
        Internet Access Control
      </span>
    </div>
  );
};
