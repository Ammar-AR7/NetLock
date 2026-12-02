import React, { useState } from 'react';
import { Gauge, X } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { useTranslation } from '@/core/i18n/useTranslation';
import type { SpeedLimitRule, TrafficPriority } from '@/types/ipc';

interface SpeedLimitEditorModalProps {
  open: boolean;
  title: string;
  initialRule: SpeedLimitRule;
  busy?: boolean;
  onClose: () => void;
  onSave: (rule: SpeedLimitRule) => void;
}

export const SpeedLimitEditorModal: React.FC<SpeedLimitEditorModalProps> = ({
  open,
  title,
  initialRule,
  busy = false,
  onClose,
  onSave,
}) => {
  const { t } = useTranslation();
  const [dl, setDl] = useState<string>(initialRule.download_kbps ? String(initialRule.download_kbps) : '');
  const [ul, setUl] = useState<string>(initialRule.upload_kbps ? String(initialRule.upload_kbps) : '');
  const [priority, setPriority] = useState<TrafficPriority>(initialRule.priority);

  if (!open) return null;

  const parseCap = (val: string): number | null => {
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) return null;
    return Math.round(n);
  };

  const presets = [128, 512, 1024, 5120];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-5 shadow-2xl space-y-4"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Gauge className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold truncate">{t.colSpeedLimit}</h3>
              <p className="text-xs text-[var(--muted-text)] truncate">{title}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-3">
          <div>
            <label className="block text-xs font-semibold mb-1.5">{t.downloadLimitKbps}</label>
            <Input
              dir="ltr"
              type="number"
              min={0}
              placeholder={t.unlimited}
              value={dl}
              onChange={(e) => setDl(e.target.value)}
            />
            <input
              dir="ltr"
              type="range"
              min={0}
              max={20480}
              step={64}
              value={Number(dl) || 0}
              onChange={(e) => setDl(Number(e.target.value) > 0 ? e.target.value : '')}
              className="w-full mt-2 accent-[var(--primary-color)]"
            />
            <div className="flex flex-wrap gap-1.5 mt-1.5">
              {presets.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setDl(String(p))}
                  className="px-2 py-0.5 rounded-lg text-[11px] font-mono border border-[var(--surface-border)] hover:bg-slate-500/10"
                >
                  {p >= 1024 ? `${p / 1024} MB/s` : `${p} KB/s`}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold mb-1.5">{t.uploadLimitKbps}</label>
            <Input
              dir="ltr"
              type="number"
              min={0}
              placeholder={t.unlimited}
              value={ul}
              onChange={(e) => setUl(e.target.value)}
            />
            <input
              dir="ltr"
              type="range"
              min={0}
              max={20480}
              step={64}
              value={Number(ul) || 0}
              onChange={(e) => setUl(Number(e.target.value) > 0 ? e.target.value : '')}
              className="w-full mt-2 accent-[var(--primary-color)]"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold mb-1.5">{t.priorityLabel}</label>
            <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-1">
              {(
                [
                  ['high', t.priorityHigh],
                  ['normal', t.priorityNormal],
                  ['low', t.priorityLow],
                ] as const
              ).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setPriority(val)}
                  className={`py-1.5 rounded-lg text-xs font-bold transition-all ${
                    priority === val
                      ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)]'
                      : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-2">
          <Button
            variant="ghost"
            size="sm"
            disabled={busy}
            onClick={() =>
              onSave({
                download_kbps: null,
                upload_kbps: null,
                priority: 'normal',
              })
            }
          >
            {t.clearLimit}
          </Button>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() =>
                onSave({
                  download_kbps: parseCap(dl),
                  upload_kbps: parseCap(ul),
                  priority,
                })
              }
            >
              {t.applyLimit}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
