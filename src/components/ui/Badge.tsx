import React from 'react';
import { cn } from './Card';

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: 'primary' | 'success' | 'warning' | 'danger' | 'neutral' | 'info';
}

export const Badge: React.FC<BadgeProps> = ({
  children,
  className,
  variant = 'primary',
  ...props
}) => {
  const baseStyles =
    'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap';

  const variants: Record<NonNullable<BadgeProps['variant']>, string> = {
    primary:
      'bg-[var(--primary-soft)] text-[var(--primary-color)] border-[var(--primary-color)]/30',
    info: 'bg-sky-500/10 text-sky-600 dark:text-sky-300 border-sky-500/25',
    success:
      'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/25',
    warning: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25',
    danger: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25',
    neutral: 'bg-slate-500/10 text-[var(--muted-text)] border-[var(--surface-border)]',
  };

  return (
    <span className={cn(baseStyles, variants[variant], className)} {...props}>
      {children}
    </span>
  );
};
