import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useRouter, useRouterState } from '@tanstack/react-router';
import { ChevronLeft, ChevronRight, Compass, Sparkles, X } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useTourStore } from '@/core/store/useTourStore';
import { TOUR_STEPS } from '@/core/tour/tourSteps';

interface HighlightRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

const PAD = 6;

export const SpotlightTourOverlay: React.FC = () => {
  const { language, isRtl } = useTranslation();
  const isAr = language === 'ar';
  const router = useRouter();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const maskId = useId().replace(/:/g, '_');

  const isOpen = useTourStore((s) => s.isOpen);
  const currentIndex = useTourStore((s) => s.currentIndex);
  const closeTour = useTourStore((s) => s.closeTour);
  const nextStep = useTourStore((s) => s.nextStep);
  const prevStep = useTourStore((s) => s.prevStep);

  const safeIndex = Math.min(Math.max(0, currentIndex), TOUR_STEPS.length - 1);
  const step = TOUR_STEPS[safeIndex];

  const [targetRect, setTargetRect] = useState<HighlightRect | null>(null);
  const [viewport, setViewport] = useState(() => ({
    w: typeof window !== 'undefined' ? window.innerWidth : 1280,
    h: typeof window !== 'undefined' ? window.innerHeight : 840,
  }));
  const [cardSize, setCardSize] = useState({ w: 370, h: 220 });
  const cardRef = useRef<HTMLDivElement | null>(null);
  const scrolledStepRef = useRef<string | null>(null);

  const measureTarget = useCallback(() => {
    if (!isOpen || !step) return;
    setViewport({ w: window.innerWidth, h: window.innerHeight });

    const el = document.querySelector<HTMLElement>(step.targetSelector);
    if (!el) {
      setTargetRect(null);
      return;
    }

    if (scrolledStepRef.current !== step.id) {
      scrolledStepRef.current = step.id;
      el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
    }

    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) {
      setTargetRect(null);
      return;
    }

    setTargetRect({
      left: Math.max(0, r.left - PAD),
      top: Math.max(0, r.top - PAD),
      width: Math.min(window.innerWidth, r.width + PAD * 2),
      height: Math.min(window.innerHeight, r.height + PAD * 2),
    });
  }, [isOpen, step]);

  // Navigate to the target route automatically whenever step changes
  useEffect(() => {
    if (!isOpen || !step) return;
    scrolledStepRef.current = null;
    if (pathname !== step.route) {
      setTargetRect(null);
      void router.navigate({ to: step.route });
    }
  }, [isOpen, pathname, router, step]);

  // Continuously track target element after route mount and across scroll/resize
  useEffect(() => {
    if (!isOpen || !step) return;

    let cancelled = false;
    let rafId = 0;
    let attempts = 0;
    let resizeObs: ResizeObserver | null = null;
    let mutObs: MutationObserver | null = null;

    const attachObservers = () => {
      const el = document.querySelector<HTMLElement>(step.targetSelector);
      if (!el) return false;
      measureTarget();
      if (typeof ResizeObserver !== 'undefined') {
        resizeObs?.disconnect();
        resizeObs = new ResizeObserver(() => measureTarget());
        resizeObs.observe(el);
      }
      return true;
    };

    const tickLocate = () => {
      if (cancelled) return;
      if (attachObservers()) {
        // Keep a few follow-up measurements while smooth scrolling finishes
        window.setTimeout(() => !cancelled && measureTarget(), 180);
        window.setTimeout(() => !cancelled && measureTarget(), 420);
        return;
      }
      attempts += 1;
      if (attempts < 45) {
        rafId = window.requestAnimationFrame(tickLocate);
      } else {
        setTargetRect(null);
      }
    };

    rafId = window.requestAnimationFrame(tickLocate);

    mutObs = new MutationObserver(() => {
      if (!cancelled) {
        measureTarget();
      }
    });
    mutObs.observe(document.body, { childList: true, subtree: true });

    const onViewportChange = () => measureTarget();
    window.addEventListener('resize', onViewportChange);
    window.addEventListener('scroll', onViewportChange, true);

    return () => {
      cancelled = true;
      window.cancelAnimationFrame(rafId);
      resizeObs?.disconnect();
      mutObs?.disconnect();
      window.removeEventListener('resize', onViewportChange);
      window.removeEventListener('scroll', onViewportChange, true);
    };
  }, [isOpen, pathname, step, measureTarget]);

  // Measure tooltip card dimensions to clamp cleanly inside viewport
  useLayoutEffect(() => {
    if (!isOpen || !cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      setCardSize({ w: rect.width, h: rect.height });
    }
  }, [isOpen, safeIndex, language, targetRect]);

  // Keyboard shortcuts while tour is active
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeTour();
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        if (isRtl) prevStep();
        else nextStep(TOUR_STEPS.length);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        if (isRtl) nextStep(TOUR_STEPS.length);
        else prevStep();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, isRtl, closeTour, nextStep, prevStep]);

  if (!isOpen || !step) return null;

  const isLast = safeIndex >= TOUR_STEPS.length - 1;
  const cardWidth = Math.min(380, Math.max(260, viewport.w - 24));
  const estimatedH = Math.min(cardSize.h || 230, viewport.h - 24);
  const gap = 14;

  let cardLeft = Math.round((viewport.w - cardWidth) / 2);
  let cardTop = Math.round((viewport.h - estimatedH) / 2);

  if (targetRect && targetRect.height < viewport.h - 140) {
    const spaceBelow = viewport.h - (targetRect.top + targetRect.height);
    const spaceAbove = targetRect.top;
    const preferTop = step.placement === 'top';

    if ((!preferTop && spaceBelow >= estimatedH + gap + 12) || spaceAbove < estimatedH + gap + 12) {
      cardTop = targetRect.top + targetRect.height + gap;
    } else {
      cardTop = targetRect.top - estimatedH - gap;
    }

    const centeredX = targetRect.left + targetRect.width / 2 - cardWidth / 2;
    cardLeft = centeredX;
  }

  // Always clamp inside viewport safe margins
  cardLeft = Math.max(12, Math.min(viewport.w - cardWidth - 12, cardLeft));
  cardTop = Math.max(12, Math.min(viewport.h - estimatedH - 12, cardTop));

  const routeLabels: Record<typeof step.route, string> = {
    '/': isAr ? 'التطبيقات والشبكة' : 'Apps & Network',
    '/discovery': isAr ? 'الاكتشاف العميق' : 'Deep Discovery',
    '/profiles': isAr ? 'ملفات الشبكة' : 'Network Profiles',
    '/analytics': isAr ? 'السجل والتحليلات' : 'Analytics',
    '/settings': isAr ? 'الإعدادات' : 'Settings',
  };

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      className="fixed inset-0 z-[100] pointer-events-auto"
      role="dialog"
      aria-modal="true"
      aria-label={isAr ? step.titleAr : step.titleEn}
    >
      {/* Dimmed Backdrop with crisp cutout */}
      <svg
        className="fixed inset-0 w-full h-full"
        onClick={closeTour}
        style={{ cursor: 'pointer' }}
      >
        <defs>
          <mask id={maskId}>
            <rect x="0" y="0" width="100%" height="100%" fill="white" />
            {targetRect && (
              <rect
                x={targetRect.left}
                y={targetRect.top}
                width={targetRect.width}
                height={targetRect.height}
                rx="14"
                ry="14"
                fill="black"
              />
            )}
          </mask>
        </defs>
        <rect
          x="0"
          y="0"
          width="100%"
          height="100%"
          fill="rgba(2, 6, 23, 0.72)"
          mask={`url(#${maskId})`}
        />
      </svg>

      {/* Spotlight Focus Ring */}
      {targetRect && (
        <div
          className="fixed pointer-events-none rounded-[14px] border-2 transition-all duration-200"
          style={{
            left: targetRect.left,
            top: targetRect.top,
            width: targetRect.width,
            height: targetRect.height,
            borderColor: 'var(--primary-color)',
            boxShadow:
              '0 0 0 4px color-mix(in srgb, var(--primary-color) 28%, transparent), 0 0 28px color-mix(in srgb, var(--primary-color) 35%, transparent)',
          }}
        />
      )}

      {/* Floating Explanation Card */}
      <div
        ref={cardRef}
        onClick={(e) => e.stopPropagation()}
        style={{
          left: cardLeft,
          top: cardTop,
          width: cardWidth,
        }}
        className="fixed z-[101] rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] text-[var(--foreground)] shadow-2xl p-4 space-y-3 transition-all duration-200"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-bold bg-[var(--primary-soft)] text-[var(--primary-color)] shrink-0">
              <Sparkles className="w-3 h-3" />
              <span>
                {safeIndex + 1} / {TOUR_STEPS.length}
              </span>
            </span>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-500/10 text-[var(--muted-text)] truncate">
              <Compass className="w-3 h-3 shrink-0" />
              <span className="truncate">{routeLabels[step.route]}</span>
            </span>
          </div>

          <button
            type="button"
            onClick={closeTour}
            title={isAr ? 'إغلاق الجولة' : 'Close tour'}
            className="w-7 h-7 rounded-lg flex items-center justify-center text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-1.5">
          <h3 className="text-sm font-black leading-snug">
            {isAr ? step.titleAr : step.titleEn}
          </h3>
          <p className="text-xs text-[var(--muted-text)] leading-relaxed">
            {isAr ? step.descAr : step.descEn}
          </p>
        </div>

        {/* Mini progress track */}
        <div className="h-1.5 rounded-full bg-slate-500/15 overflow-hidden">
          <div
            className="h-full rounded-full transition-all duration-200"
            style={{
              width: `${Math.round(((safeIndex + 1) / TOUR_STEPS.length) * 100)}%`,
              backgroundColor: 'var(--primary-color)',
            }}
          />
        </div>

        <div className="flex items-center justify-between gap-2 pt-0.5">
          <Button size="xs" variant="ghost" onClick={closeTour}>
            {isAr ? 'تخطي' : 'Skip'}
          </Button>

          <div className="flex items-center gap-1.5">
            <Button
              size="xs"
              variant="outline"
              disabled={safeIndex === 0}
              onClick={prevStep}
            >
              {isRtl ? (
                <ChevronRight className="w-3.5 h-3.5" />
              ) : (
                <ChevronLeft className="w-3.5 h-3.5" />
              )}
              <span>{isAr ? 'السابق' : 'Prev'}</span>
            </Button>
            <Button
              size="xs"
              variant="primary"
              onClick={() => nextStep(TOUR_STEPS.length)}
            >
              <span>
                {isLast ? (isAr ? 'إنهاء' : 'Finish') : isAr ? 'التالي' : 'Next'}
              </span>
              {!isLast &&
                (isRtl ? (
                  <ChevronLeft className="w-3.5 h-3.5" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" />
                ))}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};
