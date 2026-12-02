import type { Config } from 'tailwindcss';

export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        background: 'var(--background)',
        foreground: 'var(--foreground)',
        card: {
          DEFAULT: 'var(--surface-card, #ffffff)',
          foreground: 'var(--foreground, #0f172a)',
        },
        border: 'var(--surface-border, #e2e8f0)',
        muted: {
          DEFAULT: 'var(--surface-card, #f1f5f9)',
          foreground: 'var(--muted-text, #475569)',
        },
        primary: {
          50: '#eef2ff',
          100: '#e0e7ff',
          500: 'var(--primary-color, #0ea5e9)',
          600: 'var(--primary-hover, #0284c7)',
          700: '#0369a1',
        },
      },
      screens: {
        xs: '480px',
      },
      fontFamily: {
        sans: ['var(--font-family)', 'Cairo', 'Segoe UI', 'Tahoma', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
} satisfies Config;
