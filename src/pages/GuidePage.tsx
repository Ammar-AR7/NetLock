import React, { useMemo, useState } from 'react';
import {
  Activity,
  BookOpen,
  Compass,
  Layers,
  Play,
  Shield,
  Sparkles,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useHostStatusQuery, useSnapshotQuery } from '@/core/query/useNetLockData';
import { useTourStore } from '@/core/store/useTourStore';
import { TOUR_STEPS } from '@/core/tour/tourSteps';

export const GuidePage: React.FC = () => {
  const { language, t } = useTranslation();
  const isAr = language === 'ar';
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const engine = snapshotQuery.data?.engine_status;
  const firewallMode = snapshotQuery.data?.settings.firewall_mode;
  const isPaused = firewallMode === 'paused';
  const startTour = useTourStore((s) => s.startTour);

  const [selectedRoute, setSelectedRoute] = useState<'all' | (typeof TOUR_STEPS)[number]['route']>('all');

  const wfpCount = engine?.wfp_filter_count ?? 0;
  const wfpOk = Boolean(engine?.wfp_active && wfpCount > 0);
  const etwOk = Boolean(engine?.etw_active);
  const svcOk = Boolean(connected && hostStatus.data?.diagnostics.service_running);

  const routeMeta = useMemo(
    () => [
      { route: '/' as const, label: t.navDashboard, icon: Shield },
      { route: '/discovery' as const, label: t.navDiscovery, icon: Compass },
      { route: '/profiles' as const, label: t.navProfiles, icon: Layers },
      { route: '/analytics' as const, label: t.navAnalytics, icon: Activity },
      { route: '/settings' as const, label: t.navSettings, icon: Sparkles },
    ],
    [t]
  );

  const visibleSteps = useMemo(
    () =>
      TOUR_STEPS.map((step, idx) => ({ step, idx })).filter(
        ({ step }) => selectedRoute === 'all' || step.route === selectedRoute
      ),
    [selectedRoute]
  );

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={isAr ? 'الدليل الإرشادي التفاعلي المباشر' : 'Interactive Guided Walkthrough'}
        description={
          isAr
            ? 'بدلاً من النصوص الثابتة، شغّل الجولة التفاعلية ليقوم NetLock بتحديد العناصر الحقيقية وشرح كل واجهة خطوة بخطوة مع التنقل التلقائي.'
            : 'Launch the live Spotlight Guided Tour to highlight actual controls and walk smoothly across every screen step by step.'
        }
        icon={BookOpen}
      />

      {/* Primary Interactive Tour Launcher */}
      <Card className="p-4 sm:p-5 border-[var(--primary-color)]/35 bg-[var(--primary-soft)]/35 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3 min-w-0 flex-1">
          <div className="w-11 h-11 rounded-2xl bg-[var(--primary-color)] text-[var(--color-primary-foreground)] flex items-center justify-center shrink-0 shadow-sm">
            <Sparkles className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h1 className="text-base sm:text-lg font-black">
              {isAr
                ? 'جولة إرشادية بالتركيز الموضعي عبر جميع الواجهات'
                : 'Spotlight Guided Tour Across All Views'}
            </h1>
            <p className="text-xs text-[var(--muted-text)] mt-1 leading-relaxed">
              {isAr
                ? `تغطي ${TOUR_STEPS.length} نقطة رئيسية في (لوحة التطبيقات، الاكتشاف العميق، ملفات الشبكة، التحليلات، والإعدادات) مع تحديد مباشر لكل أداة وإمكانية الانتقال لأي خطوة مباشرة.`
                : `Covers ${TOUR_STEPS.length} live UI targets across Apps, Deep Discovery, Network Profiles, Analytics, and Settings—highlighting each element cleanly on screen.`}
            </p>
          </div>
        </div>

        <Button variant="primary" size="md" onClick={() => startTour(0)}>
          <Play className="w-4 h-4" />
          <span>{t.startInteractiveTourBtn}</span>
        </Button>
      </Card>

      {/* Live Protection Health Self-Check */}
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Activity className="w-4 h-4 text-[var(--primary-color)]" />
            <span>
              {isAr ? 'الحالة اللحظية لمحرك الحماية الآن' : 'Live Engine Protection Status'}
            </span>
          </h2>
          <Badge
            variant={
              svcOk && etwOk && (wfpOk || isPaused)
                ? isPaused
                  ? 'warning'
                  : 'success'
                : 'warning'
            }
          >
            {svcOk && isPaused
              ? t.guideBadgePaused
              : svcOk && wfpOk && etwOk
                ? t.guideBadgeFullActive
                : t.guideBadgeAttention}
          </Badge>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-xl border border-[var(--surface-border)] p-3 flex items-center justify-between gap-2">
            <span className="font-bold">{t.guideServiceName}</span>
            <Badge variant={svcOk ? 'success' : 'danger'}>
              {svcOk ? t.statusRunning : t.statusStopped}
            </Badge>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] p-3 flex items-center justify-between gap-2">
            <span className="font-bold">{t.guideWfpFiltersName}</span>
            <Badge variant={wfpOk ? 'success' : isPaused ? 'neutral' : 'danger'}>
              {isPaused ? t.modePaused : `${wfpCount} ${t.guideFilterUnit}`}
            </Badge>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] p-3 flex items-center justify-between gap-2">
            <span className="font-bold">{t.guideEtwMonitorName}</span>
            <Badge variant={etwOk ? 'success' : 'warning'}>
              {etwOk ? t.statusActive : t.statusStandby}
            </Badge>
          </div>
        </div>
      </Card>

      {/* Jump Directly to Any Screen or Step in the Interactive Tour */}
      <Card className="p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold">
            {isAr
              ? 'اختر أي قسم أو خطوة لمعاينة التحديد والشرح مباشرة'
              : 'Jump Straight to Any Screen or Highlight Step'}
          </h2>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSelectedRoute('all')}
              className={`px-2.5 py-1 rounded-full text-xs font-bold border transition-all ${
                selectedRoute === 'all'
                  ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                  : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
              }`}
            >
              {t.filterAll} ({TOUR_STEPS.length})
            </button>
            {routeMeta.map((rm) => {
              const Icon = rm.icon;
              return (
                <button
                  key={rm.route}
                  type="button"
                  onClick={() => setSelectedRoute(rm.route)}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-bold border transition-all ${
                    selectedRoute === rm.route
                      ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                      : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
                  }`}
                >
                  <Icon className="w-3 h-3 shrink-0" />
                  <span>{rm.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {visibleSteps.map(({ step, idx }) => {
            const pageLabel = routeMeta.find((r) => r.route === step.route)?.label ?? step.route;
            return (
              <button
                key={step.id}
                type="button"
                onClick={() => startTour(idx)}
                className="text-start rounded-xl border border-[var(--surface-border)] p-3.5 hover:border-[var(--primary-color)]/60 hover:bg-[var(--primary-soft)]/30 transition-all flex items-start gap-3 group"
              >
                <span className="w-7 h-7 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center text-xs font-black shrink-0 group-hover:bg-[var(--primary-color)] group-hover:text-[var(--color-primary-foreground)] transition-colors">
                  {idx + 1}
                </span>
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[var(--foreground)] truncate">
                      {isAr ? step.titleAr : step.titleEn}
                    </span>
                    <Badge variant="neutral" className="text-[10px] shrink-0">
                      {pageLabel}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-[var(--muted-text)] leading-relaxed line-clamp-2">
                    {isAr ? step.descAr : step.descEn}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </Card>

      {/* What's New Quick Reference (v2.1.0) */}
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[var(--primary-color)]" />
            <span>{isAr ? 'دليل مزايا التحديث الجديد v2.1.0' : 'What’s New in v2.1.0 — Quick Guide'}</span>
          </h2>
          <Badge variant="success">v2.1.0</Badge>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
          {(isAr
            ? [
                ['السماح المؤقت (5 د / 15 د / 1 س)', 'من نافذة Ask-to-Connect اختر المدة وسيعود التطبيق للحظر تلقائياً بعد انتهائها.'],
                ['مراقب الحزم المرفوضة وتقويم الشهر', 'في صفحة «السجل والتحليلات» راجع الحزم المحظورة مباشرة (IP/Port) وخريطة الاستهلاك اليومي.'],
                ['القواعد المخصصة والتلقائية وحظر التتبع', 'في «الإعدادات» أضف قواعد CIDR/Port، وقواعد الناشر الموثّق، وفعّل Telemetry Blocklist الاختيارية.'],
                ['النسخ الاحتياطي JSON مع معاينة', 'صدّر القواعد والإعدادات أو استوردها بعد معاينة عدد القواعد قبل التطبيق.'],
                ['ويدجت شريط المهام المتقدم', 'دعم KB/s أو Kb/s، وحدة وعرض ثابتان، CPU%/RAM% آمنة بدون WinRing0، شريط مصغّر، الشاشات المتعددة، الوضع العائم، وClick-Through.'],
                ['حماية Windows System والسرعة الفورية', 'حماية تلقائية لعائلة النظام الحيوية لمنع خطأ immutable_guardrail وتحديث Optimistic UI فوري عند السماح/الحظر.'],
              ]
            : [
                ['Timed Allow (5m / 15m / 1h)', 'Grant temporary access from Ask-to-Connect prompts; NetLock automatically reverts the app to Block on expiry.'],
                ['Dropped-Packets Inspector & Calendar', 'Open Analytics to inspect live blocked attempts (IP/Port/Protocol) and browse the monthly usage heatmap.'],
                ['Custom, Auto & Telemetry Rules', 'Open Settings to add IP/CIDR/Port/Protocol rules, signed-publisher/folder auto-rules, and opt-in telemetry blocking.'],
                ['JSON Backup Export / Import', 'Export rules and settings to JSON, preview diffs before applying, and restore across machines cleanly.'],
                ['Taskbar Widget Pro (User-Mode)', 'Switch KB/s vs Kb/s, fixed scale/width, horizontal/vertical layout, safe CPU%/RAM% (no WinRing0), sparkline, multi-monitor, floating mode, and click-through.'],
                ['Windows System Guard & Instant Toggle', 'Protected critical system families prevent immutable_guardrail errors, and Allow/Block toggles apply optimistically for instant UI feedback.'],
              ]
          ).map(([title, desc]) => (
            <div key={title} className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-3 space-y-1">
              <p className="font-bold text-[var(--foreground)]">{title}</p>
              <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
};
