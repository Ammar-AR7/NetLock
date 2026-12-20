import React, { useEffect, useState } from 'react';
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
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setDl(initialRule.download_kbps ? String(initialRule.download_kbps) : '');
    setUl(initialRule.upload_kbps ? String(initialRule.upload_kbps) : '');
    setPriority(initialRule.priority);
    setValidationError(null);
  }, [open, initialRule.download_kbps, initialRule.upload_kbps, initialRule.priority]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onClose]);

  if (!open) return null;

  const parseCap = (val: string): { ok: true; value: number | null } | { ok: false } => {
    const trimmed = val.trim();
    if (!trimmed) return { ok: true, value: null };
    const n = Number(trimmed);
    if (!Number.isFinite(n) || n < 0) return { ok: false };
    return { ok: true, value: n === 0 ? null : Math.round(n) };
  };

  const handleApply = () => {
    const parsedDl = parseCap(dl);
    const parsedUl = parseCap(ul);
    if (!parsedDl.ok || !parsedUl.ok) {
      setValidationError(t.invalidSpeedLimitError);
      return;
    }
    setValidationError(null);
    onSave({
      download_kbps: parsedDl.value,
      upload_kbps: parsedUl.value,
      priority,
    });
  };

  const presets = [128, 512, 1024, 5120];
  const dlSliderVal = Number.isFinite(Number(dl)) ? Math.max(0, Math.min(20480, Number(dl))) : 0;
  const ulSliderVal = Number.isFinite(Number(ul)) ? Math.max(0, Math.min(20480, Number(ul))) : 0;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onClose();
        }
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
    >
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
            aria-label={t.closeLabel}
            disabled={busy}
            onClick={onClose}
            className="p-1.5 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 disabled:opacity-50"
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
              onChange={(e) => {
                setDl(e.target.value);
                setValidationError(null);
              }}
            />
            <input
              dir="ltr"
              type="range"
              min={0}
              max={20480}
              step={64}
              value={dlSliderVal}
              onChange={(e) => {
                setDl(Number(e.target.value) > 0 ? e.target.value : '');
                setValidationError(null);
              }}
              className="w-full mt-2 accent-[var(--primary-color)]"
            />
            <div className="flex flex-wrap gap-1.5 mt-1.5">
              {presets.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => {
                    setDl(String(p));
                    setValidationError(null);
                  }}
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
              onChange={(e) => {
                setUl(e.target.value);
                setValidationError(null);
              }}
            />
            <input
              dir="ltr"
              type="range"
              min={0}
              max={20480}
              step={64}
              value={ulSliderVal}
              onChange={(e) => {
                setUl(Number(e.target.value) > 0 ? e.target.value : '');
                setValidationError(null);
              }}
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

        {validationError && (
          <p className="text-xs font-semibold text-rose-500">{validationError}</p>
        )}

        <div className="flex items-center justify-between gap-2 pt-2">
          <Button
            variant="ghost"
            size="sm"
            disabled={busy}
            onClick={() => {
              setValidationError(null);
              onSave({
                download_kbps: null,
                upload_kbps: null,
                priority: 'normal',
              });
            }}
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
              onClick={handleApply}
            >
              {t.applyLimit}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
