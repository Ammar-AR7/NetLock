import React from 'react';
import { cn } from './Card';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger' | 'success';
  size?: 'xs' | 'sm' | 'md' | 'lg';
}

export const Button: React.FC<ButtonProps> = ({
  children,
  className,
  variant = 'primary',
  size = 'md',
  type = 'button',
  ...props
}) => {
  const baseStyles =
    'inline-flex items-center justify-center gap-1.5 font-semibold rounded-xl transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-[var(--primary-color)]/45 disabled:opacity-50 disabled:cursor-not-allowed active:scale-[0.98] whitespace-nowrap';

  const variants: Record<NonNullable<ButtonProps['variant']>, string> = {
    primary:
      'bg-[var(--primary-color,#0ea5e9)] text-[var(--color-primary-foreground,#ffffff)] hover:opacity-90 shadow-sm',
    secondary:
      'bg-slate-500/10 hover:bg-slate-500/20 text-[var(--foreground)] border border-[var(--surface-border)]',
    outline:
      'border border-[var(--surface-border)] text-[var(--foreground)] hover:bg-slate-500/10 bg-transparent',
    ghost:
      'text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 bg-transparent',
    danger: 'bg-rose-600 hover:bg-rose-500 text-white shadow-sm shadow-rose-600/20',
    success: 'bg-emerald-600 hover:bg-emerald-500 text-white shadow-sm shadow-emerald-600/20',
  };

  const sizes: Record<NonNullable<ButtonProps['size']>, string> = {
    xs: 'px-2.5 py-1 text-[11px] rounded-lg',
    sm: 'px-3 py-1.5 text-xs',
    md: 'px-4 py-2 text-sm',
    lg: 'px-5 py-2.5 text-base',
  };

  return (
    <button
      type={type}
      className={cn(baseStyles, variants[variant], sizes[size], className)}
      {...props}
    >
      {children}
    </button>
  );
};
