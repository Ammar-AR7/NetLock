import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, X } from 'lucide-react';
import { useTranslation } from '@/core/i18n/useTranslation';
import { syncThemeDom, useUIStore } from '@/core/store/useUIStore';
import { getAccessibleTextOnBg, parseHexRgb } from '@/core/theme/palette';

interface HsvColor {
  h: number;
  s: number;
  v: number;
}

function rgbToHsv(r: number, g: number, b: number): HsvColor {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const delta = max - min;

  let h = 0;
  if (delta !== 0) {
    if (max === rn) h = ((gn - bn) / delta + (gn < bn ? 6 : 0)) * 60;
    else if (max === gn) h = ((bn - rn) / delta + 2) * 60;
    else h = ((rn - gn) / delta + 4) * 60;
  }

  return {
    h: ((h % 360) + 360) % 360,
    s: max === 0 ? 0 : delta / max,
    v: max,
  };
}

function hsvToHex(h: number, s: number, v: number): string {
  const hue = ((h % 360) + 360) % 360;
  const sat = Math.max(0, Math.min(1, s));
  const val = Math.max(0, Math.min(1, v));
  const c = val * sat;
  const x = c * (1 - Math.abs(((hue / 60) % 2) - 1));
  const m = val - c;

  let r = 0;
  let g = 0;
  let b = 0;
  if (hue < 60) {
    r = c;
    g = x;
  } else if (hue < 120) {
    r = x;
    g = c;
  } else if (hue < 180) {
    g = c;
    b = x;
  } else if (hue < 240) {
    g = x;
    b = c;
  } else if (hue < 300) {
    r = x;
    b = c;
  } else {
    r = c;
    b = x;
  }

  const toHex = (n: number) =>
    Math.round((n + m) * 255)
      .toString(16)
      .padStart(2, '0')
      .toUpperCase();
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function hexToHsv(hex: string): HsvColor {
  const { r, g, b } = parseHexRgb(hex);
  return rgbToHsv(r, g, b);
}

function applyCssPreview(cssVar: string | undefined, hex: string): void {
  if (!cssVar || typeof document === 'undefined') return;
  const root = document.documentElement;
  root.style.setProperty(cssVar, hex);
  if (cssVar === '--primary-color') {
    root.style.setProperty('--primary-hover', hex);
    root.style.setProperty('--primary-soft', `${hex}24`);
    root.style.setProperty('--color-primary', hex);
    root.style.setProperty('--color-primary-foreground', getAccessibleTextOnBg(hex));
  }
}

export interface ColorPickerPopoverProps {
  /** Committed hex color (#RRGGBB). */
  color: string;
  /** Called once when the user confirms or commits a color change. */
  onChangeComplete: (hex: string) => void;
  /** CSS custom property updated via rAF while dragging for zero-lag preview. */
  cssVarPreview?: '--primary-color' | '--background' | '--surface-card' | '--surface-border';
  /** Optional quick color swatches shown inside the popover. */
  swatches?: string[];
  /** Accessible label / header text inside the popover. */
  label?: string;
  /** Optional class override for the trigger swatch button. */
  triggerClassName?: string;
  /** Trigger sizing variant: standard button or compact tile swatch. */
  triggerSize?: 'md' | 'sm';
}

/**
 * Non-blocking React HSV color picker popover.
 * Replaces native `<input type="color">` to prevent WebView2 modal Win32 freezes
 * and uses requestAnimationFrame DOM preview during pointer drags before committing once.
 */
export const ColorPickerPopover: React.FC<ColorPickerPopoverProps> = ({
  color,
  onChangeComplete,
  cssVarPreview,
  swatches,
  label,
  triggerClassName,
  triggerSize = 'md',
}) => {
  const { t, language } = useTranslation();
  const [open, setOpen] = useState(false);
  const [hsv, setHsv] = useState<HsvColor>(() => hexToHsv(color));
  const [draftHex, setDraftHex] = useState(() => color.toUpperCase());
  const [hexDraftInput, setHexDraftInput] = useState(() => color.toUpperCase());
  const [isDirty, setIsDirty] = useState(false);
  const [position, setPosition] = useState<{ top: number; left: number }>({ top: 0, left: 0 });

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const svAreaRef = useRef<HTMLDivElement | null>(null);
  const hueBarRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const draggingTargetRef = useRef<'sv' | 'hue' | null>(null);

  useEffect(() => {
    if (!open) {
      const normalized = color.toUpperCase();
      setHsv(hexToHsv(normalized));
      setDraftHex(normalized);
      setHexDraftInput(normalized);
      setIsDirty(false);
    }
  }, [color, open]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
      }
    };
  }, []);

  const schedulePreview = useCallback(
    (nextHex: string) => {
      if (!cssVarPreview) return;
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
      }
      rafRef.current = window.requestAnimationFrame(() => {
        rafRef.current = null;
        applyCssPreview(cssVarPreview, nextHex);
      });
    },
    [cssVarPreview]
  );

  const restoreCommittedDom = useCallback(() => {
    if (rafRef.current !== null) {
      window.cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    syncThemeDom(useUIStore.getState());
  }, []);

  const updatePopoverPosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const popWidth = 264;
    const popHeight = swatches && swatches.length > 0 ? 330 : 276;
    const margin = 8;

    let left = language === 'ar' ? rect.right - popWidth : rect.left;
    left = Math.max(margin, Math.min(window.innerWidth - popWidth - margin, left));

    let top = rect.bottom + 8;
    if (top + popHeight + margin > window.innerHeight && rect.top - popHeight - 8 >= margin) {
      top = rect.top - popHeight - 8;
    } else {
      top = Math.max(margin, Math.min(window.innerHeight - popHeight - margin, top));
    }

    setPosition({ top, left });
  }, [language, swatches]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePopoverPosition();
    const handleReposition = () => updatePopoverPosition();
    window.addEventListener('resize', handleReposition);
    window.addEventListener('scroll', handleReposition, true);
    return () => {
      window.removeEventListener('resize', handleReposition);
      window.removeEventListener('scroll', handleReposition, true);
    };
  }, [open, updatePopoverPosition]);

  const handleCommit = useCallback(
    (finalHex: string) => {
      const normalized = finalHex.trim().startsWith('#')
        ? finalHex.trim().toUpperCase()
        : `#${finalHex.trim().toUpperCase()}`;
      if (!/^#[0-9A-F]{6}$/.test(normalized)) {
        restoreCommittedDom();
        setOpen(false);
        return;
      }
      setIsDirty(false);
      setOpen(false);
      onChangeComplete(normalized);
    },
    [onChangeComplete, restoreCommittedDom]
  );

  const handleCancel = useCallback(() => {
    restoreCommittedDom();
    setIsDirty(false);
    setOpen(false);
  }, [restoreCommittedDom]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleCancel();
      }
    };
    const onMouseDownOutside = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (popoverRef.current?.contains(target) || triggerRef.current?.contains(target)) {
        return;
      }
      if (isDirty) {
        handleCommit(draftHex);
      } else {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('pointerdown', onMouseDownOutside);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('pointerdown', onMouseDownOutside);
    };
  }, [open, isDirty, draftHex, handleCancel, handleCommit]);

  const applyHsvChange = (nextHsv: HsvColor) => {
    const nextHex = hsvToHex(nextHsv.h, nextHsv.s, nextHsv.v);
    setHsv(nextHsv);
    setDraftHex(nextHex);
    setHexDraftInput(nextHex);
    setIsDirty(true);
    schedulePreview(nextHex);
  };

  const updateSvFromPointer = (clientX: number, clientY: number) => {
    const el = svAreaRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const s = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const v = Math.max(0, Math.min(1, 1 - (clientY - rect.top) / rect.height));
    applyHsvChange({ ...hsv, s, v });
  };

  const updateHueFromPointer = (clientX: number) => {
    const el = hueBarRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    applyHsvChange({ ...hsv, h: ratio * 360 });
  };

  const pureHueHex = hsvToHex(hsv.h, 1, 1);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        aria-label={label || t.pickColorLabel}
        aria-expanded={open}
        onClick={() => {
          if (open) {
            handleCancel();
          } else {
            const normalized = color.toUpperCase();
            setHsv(hexToHsv(normalized));
            setDraftHex(normalized);
            setHexDraftInput(normalized);
            setIsDirty(false);
            setOpen(true);
          }
        }}
        className={
          triggerClassName ??
          `${
            triggerSize === 'sm' ? 'w-8 h-8 rounded-lg' : 'w-11 h-10 rounded-xl'
          } border border-[var(--surface-border)] shadow-sm shrink-0 transition-transform hover:scale-[1.04] focus:outline-none focus:ring-2 focus:ring-[var(--primary-color)]`
        }
        style={{ backgroundColor: open ? draftHex : color }}
      />

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={popoverRef}
            role="dialog"
            aria-label={label || t.pickColorLabel}
            style={{ top: position.top, left: position.left, width: 264 }}
            className="fixed z-50 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] text-[var(--foreground)] shadow-2xl p-3 space-y-3"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className="w-4 h-4 rounded-full border border-white/25 shrink-0"
                  style={{ backgroundColor: draftHex }}
                />
                <span className="text-xs font-bold truncate">
                  {label || t.pickColorLabel}
                </span>
              </div>
              <button
                type="button"
                aria-label={t.closeLabel}
                onClick={handleCancel}
                className="p-1 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* 2D Saturation / Value plane (LTR coordinate space for consistent pointer math) */}
            <div
              ref={svAreaRef}
              dir="ltr"
              onPointerDown={(e) => {
                draggingTargetRef.current = 'sv';
                e.currentTarget.setPointerCapture(e.pointerId);
                updateSvFromPointer(e.clientX, e.clientY);
              }}
              onPointerMove={(e) => {
                if (draggingTargetRef.current !== 'sv') return;
                updateSvFromPointer(e.clientX, e.clientY);
              }}
              onPointerUp={(e) => {
                if (draggingTargetRef.current === 'sv') {
                  draggingTargetRef.current = null;
                  if (e.currentTarget.hasPointerCapture(e.pointerId)) {
                    e.currentTarget.releasePointerCapture(e.pointerId);
                  }
                }
              }}
              onPointerCancel={() => {
                draggingTargetRef.current = null;
              }}
              style={{ backgroundColor: pureHueHex }}
              className="relative h-36 w-full rounded-xl overflow-hidden cursor-crosshair select-none touch-none border border-[var(--surface-border)]"
            >
              <div
                className="absolute inset-0"
                style={{ background: 'linear-gradient(to right, #FFFFFF, rgba(255,255,255,0))' }}
              />
              <div
                className="absolute inset-0"
                style={{ background: 'linear-gradient(to top, #000000, rgba(0,0,0,0))' }}
              />
              <span
                className="absolute w-3.5 h-3.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white shadow-[0_0_0_1px_rgba(0,0,0,0.65)] pointer-events-none"
                style={{
                  left: `${hsv.s * 100}%`,
                  top: `${(1 - hsv.v) * 100}%`,
                  backgroundColor: draftHex,
                }}
              />
            </div>

            {/* 1D Hue spectrum bar */}
            <div
              ref={hueBarRef}
              dir="ltr"
              onPointerDown={(e) => {
                draggingTargetRef.current = 'hue';
                e.currentTarget.setPointerCapture(e.pointerId);
                updateHueFromPointer(e.clientX);
              }}
              onPointerMove={(e) => {
                if (draggingTargetRef.current !== 'hue') return;
                updateHueFromPointer(e.clientX);
              }}
              onPointerUp={(e) => {
                if (draggingTargetRef.current === 'hue') {
                  draggingTargetRef.current = null;
                  if (e.currentTarget.hasPointerCapture(e.pointerId)) {
                    e.currentTarget.releasePointerCapture(e.pointerId);
                  }
                }
              }}
              onPointerCancel={() => {
                draggingTargetRef.current = null;
              }}
              style={{
                background:
                  'linear-gradient(to right, #FF0000 0%, #FFFF00 17%, #00FF00 33%, #00FFFF 50%, #0000FF 67%, #FF00FF 83%, #FF0000 100%)',
              }}
              className="relative h-3.5 w-full rounded-full cursor-pointer select-none touch-none border border-[var(--surface-border)]"
            >
              <span
                className="absolute top-1/2 w-4 h-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white shadow-[0_0_0_1px_rgba(0,0,0,0.65)] pointer-events-none"
                style={{
                  left: `${(hsv.h / 360) * 100}%`,
                  backgroundColor: pureHueHex,
                }}
              />
            </div>

            {/* Quick swatches strip (optional) */}
            {swatches && swatches.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {swatches.slice(0, 12).map((hex) => (
                  <button
                    key={hex}
                    type="button"
                    title={hex}
                    onClick={() => handleCommit(hex)}
                    className={`w-5 h-5 rounded-full border transition-transform hover:scale-110 ${
                      hex.toUpperCase() === draftHex
                        ? 'border-white ring-2 ring-[var(--primary-color)]'
                        : 'border-white/25'
                    }`}
                    style={{ backgroundColor: hex }}
                  />
                ))}
              </div>
            )}

            {/* Hex Input + Apply & Save */}
            <div className="flex items-center gap-2 pt-1">
              <input
                dir="ltr"
                type="text"
                value={hexDraftInput}
                onChange={(e) => {
                  const val = e.target.value;
                  setHexDraftInput(val);
                  const trimmed = val.trim().toUpperCase();
                  const normalized = trimmed.startsWith('#') ? trimmed : `#${trimmed}`;
                  if (/^#[0-9A-F]{6}$/.test(normalized)) {
                    setHsv(hexToHsv(normalized));
                    setDraftHex(normalized);
                    setIsDirty(true);
                    schedulePreview(normalized);
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleCommit(draftHex);
                  }
                }}
                maxLength={7}
                className="w-24 h-8 rounded-lg border border-[var(--surface-border)] bg-slate-500/5 px-2 text-xs font-mono uppercase text-[var(--foreground)] focus:outline-none focus:ring-2 focus:ring-[var(--primary-color)]"
                placeholder="#0EA5E9"
              />
              <button
                type="button"
                onClick={() => handleCommit(draftHex)}
                className="flex-1 h-8 rounded-lg px-2.5 text-xs font-bold bg-[var(--primary-color)] text-[var(--color-primary-foreground)] hover:opacity-90 transition-opacity inline-flex items-center justify-center gap-1.5"
              >
                <Check className="w-3.5 h-3.5" />
                <span>{t.applyAndSaveColor}</span>
              </button>
            </div>
          </div>,
          document.body
        )}
    </>
  );
};
