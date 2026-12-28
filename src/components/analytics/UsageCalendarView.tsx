import React, { useMemo, useState } from 'react';
import { CalendarDays, ChevronLeft, ChevronRight } from 'lucide-react';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useUsageSummaryQuery } from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import { Card } from '@/components/ui/Card';
import { formatBytes } from '@/core/utils/format';
import type { NetworkProfile } from '@/types/ipc';

interface UsageCalendarViewProps {
  connected: boolean;
  profiles: NetworkProfile[];
}

export const UsageCalendarView: React.FC<UsageCalendarViewProps> = ({ connected, profiles }) => {
  const { language, isRtl } = useTranslation();
  const isAr = language === 'ar';

  const [monthOffset, setMonthOffset] = useState(0);
  const [selectedProfile, setSelectedProfile] = useState<string>('all');
  const [selectedSource, setSelectedSource] = useState<string>('');

  const activeProfileId = useTelemetryStore((s) => {
    const net =
      s.activeNetworks.find((n) => n.is_connected && !n.is_vpn_or_warp && (n.kind === 'wifi' || n.kind === 'ethernet' || n.kind === 'mobile')) ??
      s.activeNetworks.find((n) => n.is_connected);
    return net?.assigned_profile_id ?? null;
  });

  const resolvedProfileId =
    selectedProfile === 'all'
      ? null
      : selectedProfile === 'auto'
        ? activeProfileId
        : selectedProfile;

  const { startIso, endIso, year, month, daysInMonth, monthLabel } = useMemo(() => {
    const now = new Date();
    const target = new Date(now.getFullYear(), now.getMonth() + monthOffset, 1);
    const y = target.getFullYear();
    const m = target.getMonth();
    const dim = new Date(y, m + 1, 0).getDate();
    const start = new Date(y, m, 1, 0, 0, 0, 0);
    const end = new Date(y, m, dim, 23, 59, 59, 999);
    return {
      startIso: start.toISOString(),
      endIso: end.toISOString(),
      year: y,
      month: m,
      daysInMonth: dim,
      monthLabel: target.toLocaleDateString(isAr ? 'ar' : 'en', {
        month: 'long',
        year: 'numeric',
      }),
    };
  }, [monthOffset, isAr]);

  // Independent full-month query so the calendar is never affected by the top TimeRangeFilterBar.
  const monthQuery = useUsageSummaryQuery(
    connected,
    startIso,
    endIso,
    resolvedProfileId,
    selectedSource || null
  );

  const { days, maxBytes, monthTotal } = useMemo(() => {
    const byDay = new Map<number, number>();
    for (const b of monthQuery.data?.buckets ?? []) {
      const d = new Date(b.bucket_start);
      if (d.getFullYear() === year && d.getMonth() === month) {
        const day = d.getDate();
        byDay.set(day, (byDay.get(day) ?? 0) + b.download_bytes + b.upload_bytes);
      }
    }
    let max = 0;
    let total = 0;
    const out: Array<{ day: number; bytes: number }> = [];
    for (let day = 1; day <= daysInMonth; day++) {
      const bytes = byDay.get(day) ?? 0;
      if (bytes > max) max = bytes;
      total += bytes;
      out.push({ day, bytes });
    }
    return { days: out, maxBytes: max, monthTotal: total };
  }, [monthQuery.data, year, month, daysInMonth]);

  const PrevIcon = isRtl ? ChevronRight : ChevronLeft;
  const NextIcon = isRtl ? ChevronLeft : ChevronRight;

  return (
    <Card data-tour="analytics-calendar" className="p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <CalendarDays className="w-4 h-4 text-[var(--primary-color)]" />
          <h3 className="text-sm font-black">
            {isAr ? `تقويم الاستهلاك الشهري — ${monthLabel}` : `Monthly Usage Calendar — ${monthLabel}`}
          </h3>
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              onClick={() => setMonthOffset((v) => v - 1)}
              aria-label={isAr ? 'الشهر السابق' : 'Previous month'}
              className="p-1 rounded-lg border border-[var(--surface-border)] hover:bg-slate-500/10 text-[var(--muted-text)] hover:text-[var(--foreground)] transition-colors"
            >
              <PrevIcon className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              disabled={monthOffset >= 0}
              onClick={() => setMonthOffset((v) => Math.min(0, v + 1))}
              aria-label={isAr ? 'الشهر التالي' : 'Next month'}
              className="p-1 rounded-lg border border-[var(--surface-border)] hover:bg-slate-500/10 text-[var(--muted-text)] hover:text-[var(--foreground)] disabled:opacity-40 transition-colors"
            >
              <NextIcon className="w-3.5 h-3.5" />
            </button>
          </div>
          <select
            value={selectedSource}
            onChange={(e) => setSelectedSource(e.target.value)}
            aria-label={isAr ? 'تصفية حسب نطاق الحركة' : 'Filter by traffic source'}
            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-1 text-xs font-semibold"
          >
            <option value="">{isAr ? 'كل الحركة' : 'All Traffic'}</option>
            <option value="__netlock_system_unattributed__">
              {isAr ? 'حركة النظام / VM / نقطة الاتصال' : 'System / VM / Hotspot'}
            </option>
          </select>
          <select
            value={selectedProfile}
            onChange={(e) => setSelectedProfile(e.target.value)}
            aria-label={isAr ? 'تصفية حسب ملف الشبكة' : 'Filter by network profile'}
            className="rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 py-1 text-xs font-semibold"
          >
            <option value="all">{isAr ? 'كل الشبكات' : 'All Networks'}</option>
            <option value="auto">{isAr ? 'تلقائي (الشبكة الحالية)' : 'Auto (Active Network)'}</option>
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono text-[var(--muted-text)]">
          <span>
            {isAr ? 'الإجمالي:' : 'Total:'}{' '}
            <strong className="text-[var(--foreground)]">{formatBytes(monthTotal)}</strong>
          </span>
          <span>
            {isAr ? 'الذروة:' : 'Peak:'}{' '}
            <strong className="text-[var(--foreground)]">{formatBytes(maxBytes)}</strong>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-7 gap-1.5 text-[11px]">
        {days.map(({ day, bytes }) => {
          const intensity = maxBytes > 0 ? bytes / maxBytes : 0;
          const bgClass =
            bytes === 0
              ? 'bg-slate-500/5 border-[var(--surface-border)]'
              : intensity > 0.66
                ? 'bg-emerald-500/35 border-emerald-500/50'
                : intensity > 0.33
                  ? 'bg-emerald-500/20 border-emerald-500/35'
                  : 'bg-emerald-500/10 border-emerald-500/25';
          return (
            <div
              key={day}
              title={`${year}-${String(month + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}: ${formatBytes(bytes)}`}
              className={`rounded-lg border p-1.5 text-center ${bgClass}`}
            >
              <div className="font-bold leading-none">{day}</div>
              <div dir="ltr" className="text-[9px] font-mono text-[var(--muted-text)] truncate mt-1">
                {bytes > 0 ? formatBytes(bytes) : '—'}
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
};
