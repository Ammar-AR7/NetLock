import React, { useState } from 'react';
import { Link } from '@tanstack/react-router';
import {
  Activity,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FolderTree,
  Gauge,
  Layers,
  Lock,
  PauseCircle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wifi,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Card } from '@/components/ui/Card';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useHostStatusQuery, useSnapshotQuery } from '@/core/query/useNetLockData';

export const GuidePage: React.FC = () => {
  const { language } = useTranslation();
  const isAr = language === 'ar';
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const engine = snapshotQuery.data?.engine_status;

  const [completedSteps, setCompletedSteps] = useState<Record<number, boolean>>({});
  const [openTopic, setOpenTopic] = useState<string>('families');

  const wfpCount = engine?.wfp_filter_count ?? 0;
  const wfpOk = Boolean(engine?.wfp_active && wfpCount > 0);
  const etwOk = Boolean(engine?.etw_active);
  const svcOk = Boolean(connected && hostStatus.data?.diagnostics.service_running);

  const toggleStep = (step: number) =>
    setCompletedSteps((prev) => ({ ...prev, [step]: !prev[step] }));

  const modes = [
    {
      id: 'whitelist',
      icon: ShieldCheck,
      badge: isAr ? 'الأكثر أماناً' : 'Most Secure',
      variant: 'success' as const,
      title: isAr ? 'الحظر الفوري (Whitelist Guard)' : 'Whitelist Guard (Default Block)',
      desc: isAr
        ? 'يمنع كل التطبيقات من الاتصال بالإنترنت تلقائياً ما لم تمنحها إذن "سماح" صريحاً. أي برنامج جديد أو خدمة صامتة لن تستهلك بياناتك دون علمك.'
        : 'Blocks every application by default unless explicitly Allowed. Newly installed apps or silent background updaters cannot go online without permission.',
    },
    {
      id: 'blacklist',
      icon: ShieldAlert,
      badge: isAr ? 'مرن / قائمة سوداء' : 'Blacklist Mode',
      variant: 'warning' as const,
      title: isAr ? 'حظر المحدد فقط (قائمة سوداء)' : 'Block Selected Only (Blacklist)',
      desc: isAr
        ? 'يسمح للتطبيقات بالاتصال افتراضياً، ويفرض حظر WFP الصارم فقط على البرامج التي تضع لها قرار "حظر" أو تقيّد سرعتها.'
        : 'Permits applications by default and applies strict WFP kernel blocking exclusively to programs you explicitly mark as Block.',
    },
    {
      id: 'paused',
      icon: PauseCircle,
      badge: isAr ? 'مراقبة فقط' : 'Monitoring Only',
      variant: 'danger' as const,
      title: isAr ? 'إيقاف الحظر (Paused)' : 'Paused (Unrestricted + Telemetry)',
      desc: isAr
        ? 'يعلّق قواعد الحظر مؤقتاً مع استمرار عدّادات ETW لحساب سرعة التنزيل والرفع والاستهلاك بدقة.'
        : 'Temporarily pauses application blocking while continuing real-time ETW speed and consumption tracking.',
    },
  ];

  const topics = [
    {
      id: 'families',
      icon: FolderTree,
      title: isAr ? 'العائلات والتوابع (App Families & Dependencies)' : 'App Families & Child Dependencies',
      body: isAr
        ? 'يربط NetLock تلقائياً البرنامج الرئيسي مع عملياته الفرعية (Child Processes) والملفات التنفيذية في نفس المجلد أو لنفس الناشر الموثق. عند السماح لعائلة واحدة، تعمل أدواتها المساعدة معها بسلاسة؛ ويمكنك ضبط أي ملف فرعي بشكل مستقل (توريث / سماح / حظر).'
        : 'NetLock automatically groups parent apps with child processes, same-install-folder binaries, and matching Authenticode publishers. Allowing a family authorizes its helpers cleanly, while each child binary can still be overridden (Inherit / Allow / Block).',
    },
    {
      id: 'profiles',
      icon: Layers,
      title: isAr ? 'ملفات الشبكات (الجديدة مقابل المعروفة)' : 'Network Profiles (New vs Known)',
      body: isAr
        ? 'يوجد ملف افتراضي للشبكات الجديدة أو المجهولة (__default_unknown__) يُطبق فوراً عند اتصالك بنقطة Wi-Fi جديدة، بالإضافة إلى ملفات مخصصة لكل شبكة محفوظة (وضع تلقائي، تنبيه Ask-to-Connect، وحظر تحديثات ويندوز).'
        : 'A built-in default policy applies automatically whenever you join an unfamiliar Wi-Fi or hotspot, alongside custom profiles per known network (auto guard mode, Ask-to-Connect prompts, and automatic Windows Update blocking).',
    },
    {
      id: 'quotas',
      icon: Gauge,
      title: isAr ? 'حصص البيانات وتنبيه (قطع / إكمال)' : 'Data Quotas & Interactive Cut / Continue',
      body: isAr
        ? 'حدد سقفاً يومياً أو شهرياً بالجيجابايت لكل ملف شبكة. عند بلوغ الحد، يظهر لك تنبيه فوري فوق شريط المهام يتيح إما "قطع (Cut)" لإيقاف الشبكة فوراً أو "إكمال (Continue)" لتمديد الاستهلاك مؤقتاً.'
        : 'Set a daily or monthly GB cap per network profile. Once reached, an instant floating popup offers "Cut" to block traffic immediately or "Continue" to grant a temporary extension.',
    },
    {
      id: 'warp',
      icon: Lock,
      title: isAr ? 'حظر تحديثات ويندوز وحماية WARP / DoH' : 'Windows Update Block & WARP / DoH Guard',
      body: isAr
        ? 'يعمل حظر التحديثات عبر طبقتين (فلاتر WFP + إيقاف خدمات التحديث بأمان مع حفظ لقطة استرجاع لزر Panic Reset). أما حماية WARP فتسمح بنفق Cloudflare WARP وDNS المشفر مع بقاء حظر كل تطبيق على حدة فعالاً قبل تغليف النفق.'
        : 'Update Block combines WFP filters with safe Windows Update service pausing (atomically restored on Panic Reset). WARP Guard keeps Cloudflare WARP & DoH/DoT reachable while enforcing per-app WFP rules pre-tunnel.',
    },
  ];

  const quickSteps = [
    {
      step: 1,
      title: isAr ? 'تأكد أن المحرك يعمل بنجاح' : 'Confirm Active Kernel Enforcement',
      detail: isAr
        ? 'تحقق من البطاقات أعلى هذه الصفحة أن الخدمة متصلة وأن عدد فلاتر WFP أكبر من 0 (WFP Filters > 0) وأن ETW نشط.'
        : 'Verify above that NetLockService is Running, WFP Filters > 0, and ETW Monitor is Active.',
    },
    {
      step: 2,
      title: isAr ? 'جرّب حظر متصفح أو أداة اختبار' : 'Test Instant Whitelist or Blacklist Blocking',
      detail: isAr
        ? 'في لوحة التطبيقات، فعّل "الحظر الفوري" أو "حظر المحدد فقط"، ثم بدّل مفتاح أحد البرامج إلى "حظر" وحاول فتح صفحة أو تحميل ملف؛ ستظهر محاولات الاتصال المرفوضة فوراً في السجل.'
        : 'On the Dashboard, activate Whitelist Guard or Block Selected Only, switch a test browser/tool to Block, and try connecting—blocked events appear immediately in Activity Log.',
    },
    {
      step: 3,
      title: isAr ? 'أعد السماح أو اختبر محدد السرعة' : 'Restore Access or Test Speed Limiting',
      detail: isAr
        ? 'أعد التطبيق إلى "سماح" أو اضغط زر تحديد السرعة (KB/s) لوضع حد تنزيل/رفع ومراقبة الرسم البياني الحي (الأخضر للتنزيل ↓ والبرتقالي للرفع ↑).'
        : 'Switch the app back to Allow or set a KB/s Download/Upload cap, then watch real-time Emerald (↓ DL) and Orange (↑ UL) throughput react immediately.',
    },
  ];

  return (
    <div className="space-y-4 min-w-0">
      {/* Page Header */}
      <Card className="p-4 sm:p-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0 flex-1">
          <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
            <BookOpen className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h1 className="text-base sm:text-lg font-black">
              {isAr ? 'دليل الاستخدام والتحقق من الحماية' : 'NetLock User Guide & Verification'}
            </h1>
            <p className="text-xs text-[var(--muted-text)] mt-0.5 leading-relaxed">
              {isAr
                ? 'مرجع عملي للتأكد من فاعلية الحظر في النواة (WFP) وفهم الأوضاع والحصص والتحليلات.'
                : 'Practical guide to verifying kernel WFP enforcement, firewall modes, quotas, and speed analytics.'}
            </p>
          </div>
        </div>
        <Link
          to="/"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[var(--primary-color)] text-[var(--color-primary-foreground)] text-xs font-bold shadow-sm hover:opacity-90 transition-opacity"
        >
          <Sparkles className="w-3.5 h-3.5" />
          <span>{isAr ? 'العودة للوحة التحكم' : 'Back to Dashboard'}</span>
        </Link>
      </Card>

      {/* Live Protection Self-Check */}
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-sm font-bold flex items-center gap-2">
            <Activity className="w-4 h-4 text-[var(--primary-color)]" />
            <span>
              {isAr
                ? 'فحص ذاتي مباشر: هل NetLock يفلتر الشبكة فعلياً الآن؟'
                : 'Live Self-Check: Is NetLock Actively Filtering Right Now?'}
            </span>
          </h2>
          <Badge variant={svcOk && wfpOk && etwOk ? 'success' : 'warning'}>
            {svcOk && wfpOk && etwOk
              ? isAr
                ? 'الحماية الكاملة نشطة'
                : 'Full Enforcement Active'
              : isAr
                ? 'يتطلب التحقق'
                : 'Attention Needed'}
          </Badge>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-xl border border-[var(--surface-border)] p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-bold">Service Running</span>
              <Badge variant={svcOk ? 'success' : 'danger'}>
                {svcOk ? (isAr ? 'تعمل' : 'Running') : isAr ? 'متوقفة' : 'Stopped'}
              </Badge>
            </div>
            <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">
              {isAr
                ? 'تعمل خدمة NetLockService بصلاحيات LocalSystem في الخلفية وتواصل التصفية حتى عند إغلاق الواجهة إلى صينية النظام.'
                : 'NetLockService runs under LocalSystem in the background and keeps enforcing rules even when the window is minimized to tray.'}
            </p>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-bold">WFP Filters &gt; 0</span>
              <Badge variant={wfpOk ? 'success' : 'danger'}>
                {wfpCount} {isAr ? 'فلتر' : 'filters'}
              </Badge>
            </div>
            <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">
              {isAr
                ? 'الرقم أكبر من 0 يعني أن فلاتر Windows Filtering Platform مثبتة فعلياً على مستوى النواة قبل أي نفق VPN.'
                : 'A count > 0 confirms kernel-level Windows Filtering Platform rules are live pre-tunnel.'}
            </p>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-bold">ETW Active</span>
              <Badge variant={etwOk ? 'success' : 'warning'}>
                {etwOk ? (isAr ? 'نشط' : 'Active') : isAr ? 'استعداد' : 'Standby'}
              </Badge>
            </div>
            <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">
              {isAr
                ? 'يلتقط حزم الشبكة الفعلية (مع استبعاد الاتصال المحلي Loopback) لحساب سرعة التنزيل والرفع لكل تطبيق بدقة.'
                : 'Captures real internet packets (excluding local loopback) for accurate per-app DL/UL speed and consumption stats.'}
            </p>
          </div>
        </div>
      </Card>

      {/* Firewall Modes Breakdown */}
      <Card className="p-4 sm:p-5 space-y-3">
        <h2 className="text-sm font-bold flex items-center gap-2">
          <RefreshCw className="w-4 h-4 text-[var(--primary-color)]" />
          <span>{isAr ? 'أوضاع جدار الحماية الثلاثة' : 'Firewall Protection Modes'}</span>
        </h2>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
          {modes.map((m) => {
            const Icon = m.icon;
            return (
              <div
                key={m.id}
                className="rounded-xl border border-[var(--surface-border)] bg-slate-500/[0.03] p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Icon className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
                    <span className="text-xs font-bold truncate">{m.title}</span>
                  </div>
                  <Badge variant={m.variant}>{m.badge}</Badge>
                </div>
                <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">{m.desc}</p>
              </div>
            );
          })}
        </div>
      </Card>

      {/* Core Concepts Interactive Accordion */}
      <Card className="p-4 sm:p-5 space-y-2.5">
        <h2 className="text-sm font-bold flex items-center gap-2 mb-1">
          <Wifi className="w-4 h-4 text-[var(--primary-color)]" />
          <span>{isAr ? 'المفاهيم الأساسية وإدارة التوابع والحصص' : 'Core Features Explained'}</span>
        </h2>
        {topics.map((topic) => {
          const Icon = topic.icon;
          const isOpen = openTopic === topic.id;
          return (
            <div
              key={topic.id}
              className="rounded-xl border border-[var(--surface-border)] overflow-hidden"
            >
              <button
                type="button"
                onClick={() => setOpenTopic(isOpen ? '' : topic.id)}
                className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-start hover:bg-slate-500/5 transition-colors"
              >
                <span className="inline-flex items-center gap-2 text-xs font-bold">
                  <Icon className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
                  <span>{topic.title}</span>
                </span>
                {isOpen ? (
                  <ChevronUp className="w-4 h-4 text-[var(--muted-text)] shrink-0" />
                ) : (
                  <ChevronDown className="w-4 h-4 text-[var(--muted-text)] shrink-0" />
                )}
              </button>
              {isOpen && (
                <div className="px-3.5 pb-3 pt-1 text-xs text-[var(--muted-text)] leading-relaxed border-t border-[var(--surface-border)] bg-slate-500/[0.02]">
                  {topic.body}
                </div>
              )}
            </div>
          );
        })}
      </Card>

      {/* 3-Step Quick Test Walkthrough */}
      <Card className="p-4 sm:p-5 space-y-3">
        <h2 className="text-sm font-bold">
          {isAr ? 'دليل التجربة السريع في 3 خطوات' : '3-Step Quick Verification Guide'}
        </h2>
        <div className="space-y-2">
          {quickSteps.map((item) => {
            const done = Boolean(completedSteps[item.step]);
            return (
              <button
                key={item.step}
                type="button"
                onClick={() => toggleStep(item.step)}
                className={`w-full text-start rounded-xl border p-3 flex items-start gap-3 transition-colors ${
                  done
                    ? 'border-emerald-500/40 bg-emerald-500/10'
                    : 'border-[var(--surface-border)] hover:bg-slate-500/5'
                }`}
              >
                <div
                  className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-black shrink-0 mt-0.5 ${
                    done
                      ? 'bg-emerald-500 text-white'
                      : 'bg-[var(--primary-soft)] text-[var(--primary-color)]'
                  }`}
                >
                  {done ? <CheckCircle2 className="w-4 h-4" /> : item.step}
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-bold text-[var(--foreground)]">{item.title}</p>
                  <p className="text-[11px] text-[var(--muted-text)] leading-relaxed mt-0.5">
                    {item.detail}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </Card>
    </div>
  );
};
