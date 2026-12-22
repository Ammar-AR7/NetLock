import React, { useCallback, useEffect, useState } from 'react';
import { Ban, RefreshCw, Trash2 } from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { invokeIpc } from '@/core/ipc/client';
import { useTranslation } from '@/core/i18n/useTranslation';
import { formatDateTimeShort } from '@/core/utils/format';
import type { DroppedPacketEvent } from '@/types/ipc';

interface DroppedPacketsPanelProps {
  connected: boolean;
}

export const DroppedPacketsPanel: React.FC<DroppedPacketsPanelProps> = ({ connected }) => {
  const { language } = useTranslation();
  const isAr = language === 'ar';
  const [events, setEvents] = useState<DroppedPacketEvent[]>([]);
  const [excludeInbound, setExcludeInbound] = useState(true);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    try {
      const res = await invokeIpc(
        { method: 'get_dropped_packets', params: { exclude_inbound: excludeInbound, limit: 100 } },
        'dropped_packets'
      );
      setEvents(res.data);
    } catch {
      // ignore transient disconnect
    } finally {
      setLoading(false);
    }
  }, [connected, excludeInbound]);

  useEffect(() => {
    void load();
    if (!connected) return;
    const id = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(id);
  }, [connected, load]);

  const handleClear = async () => {
    if (!connected) return;
    try {
      await invokeIpc({ method: 'clear_dropped_packets' });
      setEvents([]);
    } catch {
      // ignore
    }
  };

  return (
    <Card data-tour="analytics-dropped" className="p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Ban className="w-4 h-4 text-rose-500" />
          <h3 className="text-sm font-black">
            {isAr ? 'مراقب الحزم المرفوضة المباشر' : 'Live Dropped-Packets Inspector'}
          </h3>
          <Badge variant="danger">{events.length}</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={excludeInbound}
              onChange={(e) => setExcludeInbound(e.target.checked)}
            />
            <span>{isAr ? 'استبعاد الوارد' : 'Exclude Inbound'}</span>
          </label>
          <Button size="xs" variant="ghost" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </Button>
          <Button size="xs" variant="ghost" onClick={() => void handleClear()} disabled={!events.length}>
            <Trash2 className="w-3.5 h-3.5 text-rose-500" />
          </Button>
        </div>
      </div>

      <div className="max-h-60 overflow-y-auto divide-y divide-[var(--surface-border)] rounded-xl border border-[var(--surface-border)]">
        {events.length === 0 ? (
          <p className="p-4 text-center text-xs text-[var(--muted-text)]">
            {isAr ? 'لا توجد حزم مرفوضة مسجلة حالياً.' : 'No dropped packets recorded yet.'}
          </p>
        ) : (
          events.map((ev) => (
            <div key={ev.key} className="p-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="font-bold truncate">{ev.app_name}</span>
                  <Badge variant="danger">{ev.protocol}</Badge>
                  <Badge variant="neutral">×{ev.count}</Badge>
                </div>
                <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] truncate select-text">
                  {ev.remote_addr}:{ev.remote_port} • {ev.direction} • {ev.exe_path}
                </p>
              </div>
              <span dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)] shrink-0">
                {formatDateTimeShort(ev.last_seen_at, language)}
              </span>
            </div>
          ))
        )}
      </div>
    </Card>
  );
};
