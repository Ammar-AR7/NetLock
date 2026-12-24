export interface TourStep {
  id: string;
  route: '/' | '/discovery' | '/profiles' | '/analytics' | '/settings';
  targetSelector: string;
  titleAr: string;
  titleEn: string;
  descAr: string;
  descEn: string;
  placement?: 'top' | 'bottom' | 'left' | 'right' | 'center';
}

export const TOUR_STEPS: TourStep[] = [
  {
    id: 'global-modes',
    route: '/',
    targetSelector: '[data-tour="global-modes"]',
    titleAr: 'أوضاع جدار الحماية الرئيسية',
    titleEn: 'Core Firewall Protection Modes',
    descAr:
      'بدّل بضغطة واحدة بين: "الحظر الفوري" (يمنع أي تطبيق غير مصرح به)، "حظر المحدد فقط" (قائمة سوداء)، أو "إيقاف الحظر" للمراقبة فقط. كما يمكنك التبديل عالمياً بالاختصار Ctrl+Alt+U.',
    descEn:
      'Switch instantly between Whitelist Guard (default block), Blacklist Mode, or Paused (monitoring only). You can also toggle unblocking anytime using Ctrl+Alt+U.',
    placement: 'bottom',
  },
  {
    id: 'global-toggles',
    route: '/',
    targetSelector: '[data-tour="global-toggles"]',
    titleAr: 'حظر تحديثات ويندوز، حماية WARP، واستعادة الافتراضي',
    titleEn: 'Windows Update Block, WARP Guard & Panic Reset',
    descAr:
      'أوقف تحديثات ويندوز التي تستهلك الباقة، أبقِ نفق WARP وDNS المشفر محميين مع سريان قواعد التطبيقات، أو اضغط "استعادة الوضع الافتراضي" لإعادة ضبط النظام بأمان تام.',
    descEn:
      'Stop background Windows Updates, protect WARP & Encrypted DNS while enforcing per-app rules, or use Panic Reset to atomically restore safe defaults.',
    placement: 'bottom',
  },
  {
    id: 'dashboard-kpis',
    route: '/',
    targetSelector: '[data-tour="dashboard-kpis"]',
    titleAr: 'مراقبة السرعة اللحظية والاستهلاك الفعلي',
    titleEn: 'Live Speed & Data Consumption KPIs',
    descAr:
      'يعرض عدد التطبيقات المسموحة والمحظورة، والسرعة اللحظية للتنزيل (بالأخضر) والرفع (بالبرتقالي)، وإجمالي بيانات الشبكة الحالية عبر الزمن المحدد أعلاه.',
    descEn:
      'Displays allowed and blocked app counts, real-time download (green) & upload (orange) rates, and network data totals over your selected time window.',
    placement: 'bottom',
  },
  {
    id: 'dashboard-filters',
    route: '/',
    targetSelector: '[data-tour="dashboard-filters"]',
    titleAr: 'الفلاتر الذكية والبحث السريع وإضافة تطبيق',
    titleEn: 'Smart Filters, Search & Manual App Entry',
    descAr:
      'استخدم فلتر "يعمل الآن" لرؤية البرامج النشطة حالياً، وبدّل بين "الأساسية والإنترنت" لإخفاء الأدوات الثانوية المزدحمة، أو أضف أي ملف .exe يدوياً.',
    descEn:
      'Use "Running Now" to isolate live processes, toggle Clean View ("Internet & Core Apps") to hide clutter, search by name/path, or add any custom .exe manually.',
    placement: 'bottom',
  },
  {
    id: 'dashboard-tree',
    route: '/',
    targetSelector: '[data-tour="dashboard-tree"]',
    titleAr: 'جدول التطبيقات والعائلات وتحديد السرعة والأولوية',
    titleEn: 'App Families Tree, Speed Caps & Priority',
    descAr:
      'افتح أي عائلة لمشاهدة ملفاتها الفرعية أو "نظام ويندوز" المجمّع، اسمح أو احظر بنقرة، واضغط زر السرعة لوضع حد تنزيل/رفع بالكيلوبايت أو ضبط الأولوية (عالية/عادية/منخفضة).',
    descEn:
      'Expand any app family or consolidated Windows System group, toggle Allow/Block, and set KB/s download/upload caps alongside High/Normal/Low traffic priority.',
    placement: 'top',
  },
  {
    id: 'discovery-header',
    route: '/discovery',
    targetSelector: '[data-tour="discovery-header"]',
    titleAr: 'الاكتشاف العميق للبرامج والخدمات',
    titleEn: 'Deep App & Service Discovery',
    descAr:
      'افحص قائمة ابدأ ومجلدات البرامج والخدمات والعمليات الجارية قبل اتصالها بالشبكة لتجميع كل ملفات البرنامج الواحد في عائلة منظمة.',
    descEn:
      'Scan Start Menu, Program Files, Registry, Services, and active processes so related executables are grouped before they go online.',
    placement: 'bottom',
  },
  {
    id: 'discovery-preview',
    route: '/discovery',
    targetSelector: '[data-tour="discovery-preview"]',
    titleAr: 'معاينة التبعية وقرارات العائلة',
    titleEn: 'Family Dependency Preview',
    descAr:
      'اختر أي برنامج من النتائج لمراجعة جميع الملفات التابعة له في نفس العائلة وتطبيق السماح أو الحظر على العائلة كاملة أو على ملف محدد فقط.',
    descEn:
      'Select any entry to inspect linked executables in its family and approve either the entire family or a single binary.',
    placement: 'top',
  },
  {
    id: 'profiles-default',
    route: '/profiles',
    targetSelector: '[data-tour="profiles-default"]',
    titleAr: 'السياسة الافتراضية للشبكات الجديدة والمجهولة',
    titleEn: 'Default Policy for New / Unknown Networks',
    descAr:
      'بمجرد اتصالك بأي نقطة Wi-Fi جديدة أو غير معروفة، يُفعّل NetLock هذه القواعد التلقائية مثل تنبيه Ask-to-Connect أو حظر تحديثات ويندوز فوراً.',
    descEn:
      'Whenever Windows connects to an unfamiliar Wi-Fi or hotspot, NetLock automatically applies this default policy, Ask-to-Connect prompts, and update blocking.',
    placement: 'bottom',
  },
  {
    id: 'profiles-header',
    route: '/profiles',
    targetSelector: '[data-tour="profiles-header"]',
    titleAr: 'ملفات الشبكة وحصص البيانات (قطع / إكمال)',
    titleEn: 'Saved Network Profiles & Data Quotas',
    descAr:
      'أنشئ ملفاً مخصصاً لكل Wi-Fi (المنزل، العمل، نقطة الهاتف) وحدد سقفاً يومياً أو شهرياً بالجيجابايت مع نافذة تنبيه تتيح لك القطع الفوري أو التمديد.',
    descEn:
      'Create custom profiles per Wi-Fi/hotspot with automatic mode switching and daily/monthly GB caps featuring Cut or Continue alerts.',
    placement: 'bottom',
  },
  {
    id: 'analytics-charts',
    route: '/analytics',
    targetSelector: '[data-tour="analytics-charts"]',
    titleAr: 'الرسوم البيانية الحية والتاريخية',
    titleEn: 'Live & Historical Traffic Charts',
    descAr:
      'راقب منحنى السرعة لحظة بلحظة مقارنة باستهلاك الساعات والأيام الماضية. مرّر المؤشر على الأعمدة لعرض تفاصيل كل فترة.',
    descEn:
      'Track real-time upload/download throughput alongside hourly or daily historical usage bars with interactive breakdown tooltips.',
    placement: 'bottom',
  },
  {
    id: 'analytics-top',
    route: '/analytics',
    targetSelector: '[data-tour="analytics-top"]',
    titleAr: 'أكثر التطبيقات استهلاكاً مع فلتر ملف الشبكة',
    titleEn: 'Top Consumers & Network Profile Filter',
    descAr:
      'تعرّف على أكثر البرامج سحباً للبيانات مع إمكانية الفلترة حسب ملف شبكة محفوظ محدد (مثلاً نقطة الهاتف فقط) أو على مستوى كل الشبكات.',
    descEn:
      'See the highest bandwidth consumers and filter them by any saved Network Profile or across all networks.',
    placement: 'top',
  },
  {
    id: 'analytics-feed',
    route: '/analytics',
    targetSelector: '[data-tour="analytics-feed"]',
    titleAr: 'سجل النشاط الفوري ومحاولات الحظر',
    titleEn: 'Live Activity Audit Feed',
    descAr:
      'تُعرض هنا كل محاولات الاتصال المسموحة والمحظورة وتنبيهات الحصة وتحديثات ويندوز أولاً بأول مع إمكانية التصفية حسب نوع الحدث.',
    descEn:
      'Every allowed connection, WFP block, Ask-to-Connect prompt, and quota event streams here live with event-kind filtering.',
    placement: 'top',
  },
  {
    id: 'analytics-calendar',
    route: '/analytics',
    targetSelector: '[data-tour="analytics-calendar"]',
    titleAr: 'تقويم الاستهلاك الشهري (Calendar View)',
    titleEn: 'Monthly Usage Calendar View',
    descAr:
      'يعرض استهلاك البيانات اليومي للشهر الحالي بألوان حرارية توضّح أيام الذروة مقارنة ببقية الأيام.',
    descEn:
      'Visualizes daily data consumption for the current month as a heatmap highlighting peak usage days.',
    placement: 'top',
  },
  {
    id: 'analytics-dropped',
    route: '/analytics',
    targetSelector: '[data-tour="analytics-dropped"]',
    titleAr: 'مراقب الحزم المرفوضة المباشر',
    titleEn: 'Live Dropped-Packets Inspector',
    descAr:
      'يكشف فوراً التطبيقات التي تحاول الاتصال بالخلفية وتُحظر عبر WFP مع عرض الـ IP والمنفذ والبروتوكول وعدد المحاولات وخيار استبعاد الوارد.',
    descEn:
      'Shows blocked outbound/inbound connection attempts in real time with remote IP, port, protocol, hit count, and an Exclude Inbound toggle.',
    placement: 'top',
  },
  {
    id: 'settings-advanced-rules',
    route: '/settings',
    targetSelector: '[data-tour="settings-advanced-rules"]',
    titleAr: 'القواعد المخصصة، القواعد التلقائية، التتبع، والنسخ الاحتياطي',
    titleEn: 'Custom Rules, Auto-Rules, Telemetry Blocklist & JSON Backup',
    descAr:
      'أضف قواعد دقيقة بـ IP/CIDR/Port/Protocol، أو قواعد تلقائية حسب الناشر الموثّق أو المجلد، أو فعّل قائمة حظر التتبع الاختيارية، أو صدّر واستورد إعداداتك بصيغة JSON مع معاينة.',
    descEn:
      'Configure fine-grained IP/CIDR/Port/Protocol rules, verified-publisher or folder auto-rules, optional Windows telemetry blocking, and JSON backup export/import with preview.',
    placement: 'top',
  },
  {
    id: 'settings-shortcuts',
    route: '/settings',
    targetSelector: '[data-tour="settings-shortcuts"]',
    titleAr: 'اختصارات لوحة المفاتيح العالمية',
    titleEn: 'Global Keyboard Shortcuts',
    descAr:
      'خصص اختصارات تعمل من أي مكان في ويندوز حتى لو كان البرنامج مصغّراً: لفتح النافذة (Ctrl+Alt+N)، أو فتح/إرجاع الحظر للكل (Ctrl+Alt+U)، أو تبديل حظر التحديثات.',
    descEn:
      'Customize system-wide Windows hotkeys that work even when minimized to tray: open dashboard (Ctrl+Alt+N), toggle unblocking all apps (Ctrl+Alt+U), and toggle update block.',
    placement: 'bottom',
  },
  {
    id: 'settings-updater',
    route: '/settings',
    targetSelector: '[data-tour="settings-updater"]',
    titleAr: 'التحديث التلقائي المباشر من GitHub',
    titleEn: 'Direct GitHub Auto-Updater',
    descAr:
      'تحقق من وجود إصدارات جديدة من NetLock تلقائياً أو بضغطة زر؛ عند توفر نسخة جديدة يتم تحميلها والتحقق منها وتثبيتها مباشرة مع الحفاظ على كل بياناتك.',
    descEn:
      'Automatically check GitHub Releases for newer versions, verify downloads cleanly, and apply seamless in-place upgrades preserving all rules and history.',
    placement: 'top',
  },
];
