import React from 'react';
import { HelpCircle } from 'lucide-react';

interface FeatureTooltipProps {
  text: string;
  align?: 'start' | 'end' | 'center';
}

/**
 * Lightweight pure-CSS hover/focus tooltip explaining a NetLock setting clearly
 * without cluttering the UI or triggering extra React renders.
 */
export const FeatureTooltip: React.FC<FeatureTooltipProps> = ({ text, align = 'center' }) => {
  const posClass =
    align === 'start'
      ? 'start-0'
      : align === 'end'
        ? 'end-0'
        : 'start-1/2 -translate-x-1/2 rtl:translate-x-1/2';

  return (
    <span className="relative inline-flex items-center group align-middle shrink-0">
      <button
        type="button"
        tabIndex={0}
        aria-label={text}
        className="inline-flex items-center justify-center rounded-full text-[var(--muted-text)] hover:text-[var(--primary-color)] focus:text-[var(--primary-color)] focus:outline-none transition-colors"
      >
        <HelpCircle className="w-3.5 h-3.5" />
      </button>
      <span
        role="tooltip"
        className={`pointer-events-none invisible opacity-0 group-hover:visible group-hover:opacity-100 group-focus-within:visible group-focus-within:opacity-100 transition-opacity duration-150 absolute bottom-full mb-2 z-50 w-56 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-2 text-[11px] font-medium leading-relaxed text-[var(--foreground)] shadow-xl ${posClass}`}
      >
        {text}
      </span>
    </span>
  );
};
