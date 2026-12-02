import React from 'react';
import { Calendar, Clock } from 'lucide-react';
import { useTranslation } from '@/core/i18n/useTranslation';
import { formatDurationSpan } from '@/core/utils/format';

export type TimePreset = 'live' | '30m' | '1h' | 'today' | '7d' | '30d' | '1y' | 'custom';

export interface TimeRangeSelection {
  preset: TimePreset;
  customFrom: string;
  customTo: string;
}

export interface ResolvedTimeWindow {
  isLive: boolean;
  startIso: string;
  endIso: string;
  durationMs: number;
  durationLabel: string;
}

export function toDatetimeLocalValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}`;
}

export function createDefaultTimeRange(): TimeRangeSelection {
  const now = new Date();
  const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
  return {
    preset: 'live',
    customFrom: toDatetimeLocalValue(oneHourAgo),
    customTo: toDatetimeLocalValue(now),
  };
}

export function resolveTimeRangeWindow(
  selection: TimeRangeSelection,
  locale: 'ar' | 'en',
  nowMs = Date.now()
): ResolvedTimeWindow {
  const endDate = new Date(nowMs);
  let startMs = nowMs - 30 * 60_000;
  let endMs = nowMs;

  switch (selection.preset) {
    case 'live':
      startMs = nowMs - 30 * 60_000;
      break;
    case '30m':
      startMs = nowMs - 30 * 60_000;
      break;
    case '1h':
      startMs = nowMs - 60 * 60_000;
      break;
    case 'today': {
      const startOfDay = new Date(endDate);
      startOfDay.setHours(0, 0, 0, 0);
      startMs = startOfDay.getTime();
      break;
    }
    case '7d':
      startMs = nowMs - 7 * 24 * 60 * 60_000;
      break;
    case '30d':
      startMs = nowMs - 30 * 24 * 60 * 60_000;
      break;
    case '1y':
      startMs = nowMs - 365 * 24 * 60 * 60_000;
      break;
    case 'custom': {
      const parsedFrom = Date.parse(selection.customFrom);
      const parsedTo = Date.parse(selection.customTo);
      const safeTo = Number.isFinite(parsedTo) ? parsedTo : nowMs;
      const safeFrom = Number.isFinite(parsedFrom) ? parsedFrom : safeTo - 60 * 60_000;
      startMs = Math.min(safeFrom, safeTo);
      endMs = Math.max(safeFrom, safeTo);
      break;
    }
  }

  const durationMs = Math.max(60_000, endMs - startMs);
  return {
    isLive: selection.preset === 'live',
    startIso: new Date(startMs).toISOString(),
    endIso: new Date(endMs).toISOString(),
    durationMs,
    durationLabel: formatDurationSpan(durationMs, locale),
  };
}

interface TimeRangeFilterBarProps {
  value: TimeRangeSelection;
  onChange: (next: TimeRangeSelection) => void;
  showLivePreset?: boolean;
}

export const TimeRangeFilterBar: React.FC<TimeRangeFilterBarProps> = ({
  value,
  onChange,
  showLivePreset = true,
}) => {
  const { t, language } = useTranslation();
  const resolved = resolveTimeRangeWindow(value, language);

  const presets: Array<{ id: TimePreset; label: string }> = [
    ...(showLivePreset ? [{ id: 'live' as const, label: t.timeRangeLive }] : []),
    { id: '30m', label: t.timeRange30m },
    { id: '1h', label: t.timeRange1h },
    { id: 'today', label: t.timeRangeToday },
    { id: '7d', label: t.timeRange7d },
    { id: '30d', label: t.timeRange30d },
    { id: '1y', label: t.timeRange1y },
    { id: 'custom', label: t.timeRangeCustom },
  ];

  return (
    <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-3 py-2.5 shadow-sm">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1 text-[11px] font-bold text-[var(--muted-text)] me-1">
          <Clock className="w-3.5 h-3.5 text-[var(--primary-color)]" />
          <span>{t.windowDurationLabel}:</span>
        </span>
        {presets.map((preset) => {
          const active = value.preset === preset.id;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onChange({ ...value, preset: preset.id })}
              className={`px-2.5 py-1 rounded-xl text-xs font-bold border transition-all ${
                active
                  ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent shadow-sm'
                  : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
              }`}
            >
              {preset.label}
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        {value.preset === 'custom' && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1 text-[11px] text-[var(--muted-text)]">
              <Calendar className="w-3.5 h-3.5" />
              <span>{t.fromLabel}</span>
              <input
                dir="ltr"
                type="datetime-local"
                value={value.customFrom}
                onChange={(e) => onChange({ ...value, customFrom: e.target.value })}
                className="h-8 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 text-[11px] font-mono text-[var(--foreground)]"
              />
            </label>
            <label className="inline-flex items-center gap-1 text-[11px] text-[var(--muted-text)]">
              <span>{t.toLabel}</span>
              <input
                dir="ltr"
                type="datetime-local"
                value={value.customTo}
                onChange={(e) => onChange({ ...value, customTo: e.target.value })}
                className="h-8 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 text-[11px] font-mono text-[var(--foreground)]"
              />
            </label>
          </div>
        )}
        <span className="inline-flex items-center gap-1 rounded-xl bg-slate-500/10 px-2.5 py-1 text-[11px] font-semibold text-[var(--muted-text)]">
          {resolved.isLive ? t.timeRangeLive : resolved.durationLabel}
        </span>
      </div>
    </div>
  );
};
