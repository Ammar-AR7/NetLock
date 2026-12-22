import React, { useMemo } from 'react';
import { CalendarDays } from 'lucide-react';
import { Card } from '@/components/ui/Card';
import { useTranslation } from '@/core/i18n/useTranslation';
import { formatBytes } from '@/core/utils/format';
import type { TrafficHistoryBucket } from '@/types/ipc';

interface UsageCalendarViewProps {
  buckets: TrafficHistoryBucket[];
}

export const UsageCalendarView: React.FC<UsageCalendarViewProps> = ({ buckets }) => {
  const { language } = useTranslation();
  const isAr = language === 'ar';

  const { days, maxBytes, monthLabel } = useMemo(() => {
    const now = new Date();
    const year = now.getFullYear();
    const month = now.getMonth();
    const daysInMonth = new Date(year, month + 1, 0).getDate();
    const byDay = new Map<number, number>();
    for (const b of buckets) {
      const d = new Date(b.bucket_start);
      if (d.getFullYear() === year && d.getMonth() === month) {
        const day = d.getDate();
        byDay.set(day, (byDay.get(day) ?? 0) + b.download_bytes + b.upload_bytes);
      }
    }
    let max = 0;
    const out: Array<{ day: number; bytes: number }> = [];
    for (let day = 1; day <= daysInMonth; day++) {
      const bytes = byDay.get(day) ?? 0;
      if (bytes > max) max = bytes;
      out.push({ day, bytes });
    }
    const label = now.toLocaleDateString(isAr ? 'ar' : 'en', {
      month: 'long',
      year: 'numeric',
    });
    return { days: out, maxBytes: max, monthLabel: label };
  }, [buckets, isAr]);

  return (
    <Card data-tour="analytics-calendar" className="p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <CalendarDays className="w-4 h-4 text-[var(--primary-color)]" />
          <h3 className="text-sm font-black">
            {isAr ? `تقويم الاستهلاك الشهري — ${monthLabel}` : `Monthly Usage Calendar — ${monthLabel}`}
          </h3>
        </div>
        <span className="text-[11px] font-mono text-[var(--muted-text)]">
          {isAr ? 'الذروة:' : 'Peak:'} {formatBytes(maxBytes)}
        </span>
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
              title={`${day}: ${formatBytes(bytes)}`}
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
