import React from 'react';
import { Info } from 'lucide-react';

interface PageIntroBannerProps {
  title: string;
  description: string;
  icon?: React.ComponentType<{ className?: string }>;
}

/**
 * Compact informational header explaining what each page manages and its practical benefit.
 */
export const PageIntroBanner: React.FC<PageIntroBannerProps> = ({
  title,
  description,
  icon: Icon = Info,
}) => {
  return (
    <div className="rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-4 py-3 flex items-start gap-3 shadow-sm min-w-0">
      <div className="w-8 h-8 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0 mt-0.5">
        <Icon className="w-4 h-4" />
      </div>
      <div className="min-w-0 flex-1">
        <h2 className="text-xs sm:text-sm font-bold text-[var(--foreground)]">{title}</h2>
        <p className="text-[11px] sm:text-xs text-[var(--muted-text)] leading-relaxed mt-0.5">
          {description}
        </p>
      </div>
    </div>
  );
};
