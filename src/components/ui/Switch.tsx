import React from 'react';
import { cn } from './Card';

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
  activeColor?: string;
  size?: 'sm' | 'md';
}

export const Switch: React.FC<SwitchProps> = ({
  checked,
  onChange,
  disabled = false,
  ariaLabel,
  activeColor,
  size = 'md',
}) => {
  const trackSize = size === 'sm' ? 'w-9 h-5' : 'w-11 h-6';
  const thumbSize = size === 'sm' ? 'w-3.5 h-3.5' : 'w-4 h-4';
  const thumbShift = size === 'sm' ? 'translate-x-4' : 'translate-x-5';

  return (
    <button
      type="button"
      role="switch"
      dir="ltr"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        'relative inline-flex shrink-0 cursor-pointer items-center rounded-full border border-transparent p-0.5 transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-[var(--primary-color)]/45 disabled:cursor-not-allowed disabled:opacity-50',
        trackSize,
        checked ? 'bg-[var(--primary-color)]' : 'bg-slate-400/40 dark:bg-slate-700'
      )}
      style={checked && activeColor ? { backgroundColor: activeColor } : undefined}
    >
      <span
        className={cn(
          'pointer-events-none inline-block rounded-full bg-white shadow-sm transition-transform duration-200',
          thumbSize,
          checked ? thumbShift : 'translate-x-0.5'
        )}
      />
    </button>
  );
};
