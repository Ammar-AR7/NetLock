<div align="center">
  <img src="public/logo.png" alt="NetLock Logo" width="88" />
  <h1>NetLock</h1>
  <p><strong>Smart Windows WFP Firewall, Process Lineage Guard &amp; Real-Time Traffic Monitor</strong></p>
  <p>جدار حماية ذكي لويندوز، وحارس استهلاك الشبكة وإدارة التبعيات بالوقت الحقيقي</p>

  <p>
    <a href="https://github.com/Ammar-AR7/NetLock/releases/tag/v2.1.6"><img src="https://img.shields.io/badge/Release-v2.1.6-10B981?style=for-the-badge" alt="Release v2.1.6" /></a>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0EA5E9?style=for-the-badge" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Engine-Rust%20%2B%20WFP%20%2B%20ETW%20%2B%20WinDivert-F97316?style=for-the-badge" alt="Rust WFP ETW WinDivert" />
    <img src="https://img.shields.io/badge/UI-Tauri%20v2%20%2B%20React%20%2B%20TypeScript-6366F1?style=for-the-badge" alt="Tauri v2 React" />
    <img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-64748B?style=for-the-badge" alt="License" />
  </p>

  <p>
    <a href="#-download--quick-start">Download v2.1.6</a> •
    <a href="#-key-features">Features</a> •
    <a href="#-how-to-use">How to Use</a> •
    <a href="DOCUMENTATION.md">Full Docs</a> •
    <a href="AGENTS.md">AI Guide</a> •
    <a href="#-نظرة-عامة-بالعربية">العربية</a>
  </p>
</div>

---

<div align="center">
  <img src="docs/screenshots/netlock-dashboard.jpg" alt="NetLock Dashboard Screenshot" width="100%" />
</div>

---

## Why NetLock?

Most desktop firewalls either overwhelm you with raw socket tables, break when a system-wide VPN (`Cloudflare WARP`, WireGuard, OpenVPN) is enabled, or lose track of child tools (`language_server.exe`, `node.exe`, updaters, WebView hosts) spawned by modern apps.

**NetLock** combines a lightweight **Rust Windows Service** operating directly on the **Windows Filtering Platform (WFP)** with a crisp **Tauri v2 + React** desktop console — giving you instant visibility, pre-VPN enforcement, smart parent-child inheritance, and per-app bandwidth shaping with near-zero idle footprint.

---

## ✨ What's New in v2.1.6

- **Sleep / Hibernate Recovery Fix:**
  - Added a 15-second idle read timeout to the Named Pipe event subscriber (`ipc_client.rs`) so stalled pipes after Sleep/Hibernate reconnect automatically and re-sync the UI, tray, and taskbar widget.
  - Added hung-window recovery in `single_instance.rs` (`SendMessageTimeoutW` + `SMTO_ABORTIFHUNG`): if a previous `netlock.exe` GUI hangs after Sleep/Hibernate, re-launching NetLock automatically replaces only the stuck UI PID (never touching `netlock-service.exe`).
  - Added `WM_POWERBROADCAST` resume handling (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`) to `taskbar_widget.rs` to cleanly re-anchor and repaint after waking up.

## ✨ Highlights from v2.1.5

- **Exact ISP-Grade Accounting (VMware / Hyper-V / Hotspot / Kernel):** Any physical NIC traffic not attributed to a user-mode app by ETW (such as VMware Bridged/NAT, Hyper-V/WSL2, Windows Mobile Hotspot/ICS, `PID 4` kernel downloads, or burst drops) is now recorded into `traffic_history` under **System / VM / Hotspot** (`__netlock_system_unattributed__`).
- **Zero Drift, Zero Lost Bytes:** Totals (`Session` / `Today` / `Month`) and live speeds now equal `max(physical_nic, etw_apps)` in **both** the taskbar widget and `AnalyticsPage` / Monthly Calendar, while excluding virtual adapters (`VMnet`, `vEthernet`, VPN, loopback) from `accumulate_net_deltas` to avoid double-counting.

## ✨ Highlights from v2.1.4

- **Accurate Offline Auto-Hide + Settings Toggle:** Excluded virtual/hypervisor/APIPA Ethernet adapters (VMware/VMnet, Hyper-V `vEthernet`, VirtualBox, Bluetooth, `169.254.*`) from taskbar widget online detection so it truly hides when Wi-Fi/Ethernet are disconnected, and added an **Auto-hide when offline** toggle in Settings.
- **Tighter `AnalyticsPage` Sync:** Shortened `AnalyticsPage` window refresh (`nowTick`) from 30s to 5s and `useUsageSummaryQuery` polling from 10s to 5s to minimize lag behind the 1s taskbar widget.

## ✨ Highlights from v2.1.3

- **100% Unified Totals & Live Speeds:** Taskbar speed widget Session/Today/Month totals and live throughput now derive strictly from the same ETW per-app deltas (`app_delta` / `traffic_history`) used by `AnalyticsPage` and `UsageCalendarView`, eliminating the 30+ MB raw NIC header/overhead drift.
- **Offline Zero-Rate Parity:** `build_traffic_snapshot` and `useTelemetryStore` report `0` live speed when no physical Wi-Fi/Ethernet/Mobile adapter is connected.
- **Taskbar Widget Network Profile Selector:** Choose **All Networks**, **Auto (Active Network)**, or any saved network profile directly in Settings to scope the total shown in the taskbar widget.

## ✨ Highlights from v2.1.2

- **Taskbar Widget Offline Auto-Hide:** Automatically hides when Wi-Fi/Ethernet/Mobile are all disconnected and reappears immediately when back online.
- **Monthly Usage Calendar Profile Filter:** Decoupled from the top time-range bar and upgraded with month navigation (`<`/`>`) plus **All Networks / Auto (Active Network) / Saved Profile** filtering.
- **Inspector Modal & NSIS Upgrade Reliability:** Fixed the `useMemo` hook-order crash in `AppUsageInspectorModal.tsx` and hardened NSIS `/P /UPDATE /R` relaunch hooks (`ClearErrors`, `$R1`, `Sleep 500`, fallback `Exec`).

## ✨ Highlights from v2.1.1

- **Window Close & Tray Quit Reliability:** Fixed `CloseRequested` ignoring `IS_QUITTING` and dispatching `hide()` synchronously inside the close callback; tray `quit_app` now hides all windows immediately and includes a 2.5s exit watchdog so the UI never hangs open.
- **Tabbed Settings & Hover Tooltips:** Split `SettingsPage` into 5 organized tabs synced with the Spotlight Tour, and added concise AR/EN hover tooltips (`?`) explaining every widget, rule, telemetry, and backup feature.
- **Fixed-Frame Inspector Modal:** Kept the app title, time range bar, KPI summary cards, and historical chart pinned while the executable breakdown list scrolls & filters smoothly (even for 248-item `Windows System`).
- **One-Click Non-Critical `Windows System` Blocking:** Re-enabled the `Windows System` toggle using `skip_critical: true` to block non-critical system binaries while keeping critical OS auth binaries (`lsass.exe`) safely allowed.

## ✨ Highlights from v2.1.0

- **Critical Stability & Speed Fixes**
  - Fixed `Minified React error #185` when inspecting apps (`AppUsageInspectorModal.tsx`).
  - Guarded `Windows System` (`is_system_critical`) family toggles against raw `immutable_guardrail` errors while keeping individual non-critical controls accessible.
  - Added **Optimistic UI** updates for instant Allow/Block response and skipped redundant WFP filters for non-network-capable binaries in `WhitelistGuard`.
- **Power-User Firewall & Backup (Phases 1 & 2)**
  - **Timed Allow** (`5m / 15m / 1h` auto-revert), **Live Dropped-Packets Inspector**, **Custom IP / CIDR / Port / Protocol Rules**, **Signed Publisher / Folder Auto-Rules**, opt-in **Windows Telemetry Blocklist**, **Monthly Usage Calendar View**, and **JSON Backup Export/Import** with preview.
- **Taskbar Widget Pro (Phases 1 & 3)**
  - `KB/s` vs `Kb/s`, fixed unit scale, fixed numeric width, horizontal/vertical layout, safe User-Mode **CPU% / RAM%** (`GetSystemTimes` + `GlobalMemoryStatusEx`, zero `WinRing0`), inline **mini sparkline**, **multi-monitor** taskbar fallback (`Shell_SecondaryTrayWnd`), **floating desktop mode**, and **click-through (`WS_EX_TRANSPARENT`)**.

## ✨ Highlights from v2.0.2

- **Zero-Hang Responsiveness & Deadlock Fixes**
  - Fixed the **«Not Responding»** deadlocks triggered especially when toggling the taskbar speed widget or changing settings/hotkeys: tray handles are now updated strictly on the main thread with coalesced fire-and-forget diffs and async cached autostart; hotkey and widget shutdowns no longer wait on blocked UI calls; `wnd_proc` re-entrancy safety and lock ordering are hardened across the native Win32 widget and alert popup.
  - Eliminated redundant frontend tray/widget sync bursts and bounded background engine waits (`netsh.exe`, `WinDivert` shutdown, and offline-safe `WinVerifyTrust` revocation checks).

## ✨ Highlights from v2.0.1

- **Taskbar Widget Polish (Optional + Auto-Hide & Z-Order Fix)**
  - The Win32 taskbar traffic widget is now **optional (disabled by default)** — enable it anytime from **Settings** or the **System Tray**.
  - Properly hides when Windows 10/11 auto-hide taskbars slide off-screen (checking actual monitor overlap instead of `IsWindowVisible`), stays solidly pinned right above `Shell_TrayWnd` via scoped `WinEvent` hooks + lightweight watchdog, and never hides behind maximized windows unless a fullscreen app genuinely covers the taskbar.

## ✨ Highlights from v2.0.0

- **Lazy Loading & Lighter Engine**
  - Route-level code splitting, lightweight `get_snapshot_lite` startup, micro-batched on-demand icon loading, progressive row rendering (`IntersectionObserver`), and isolated per-row telemetry selectors keep startup instant and eliminate 1-second full-UI re-renders.
- **Native Win32 Taskbar Traffic Monitor Widget (Optional)**
  - Ultra-light pure Win32 taskbar overlay (**&lt;1 MB RAM, 0 WebView2 overhead**) docked next to the system tray clock, showing live `↑ / ↓` speeds and optional **Today / Session / Month** totals. Disabled by default; supports drag repositioning, right-click metric menu, double-click to open Analytics, Windows light/dark taskbar themes, auto-hide taskbar tracking, and fullscreen hide.
- **Instant New-App-Installed Notifications with Open Folder**
  - Fast, low-CPU background detection checks Registry Uninstall, Start Menu shortcuts, and WindowsApps after boot and pops up an instant **New App Installed** alert with the full executable path, **Copy Path**, and **Open Folder** buttons (also available on regular Ask-to-Connect alerts) so you can inspect and allow/block immediately.

---

## ✨ Key Features

- **Pre-VPN WFP Firewall Enforcement**
  - Evaluates `FWPM_CONDITION_ALE_APP_ID` at `ALE_AUTH_CONNECT` & `ALE_AUTH_RECV_ACCEPT` **before** VPN/WARP tunnel encapsulation, so blocked apps can never leak through a system-wide VPN.
  - Built-in immutable **Core Guardrails** keep Loopback, DHCP (`67/68/546/547`), System DNS (`53`), RDP (`3389`), and optional **Cloudflare WARP & Encrypted DNS (`DoH/DoT/DNSCrypt`)** working safely.
- **Process Lineage v2 & Two-Tier Scoped Runtimes**
  - Automatically groups desktop apps with their dedicated helpers (e.g., IDE + `language_server.exe` + updaters) while enforcing hard boundaries around OS launchers (`svchost.exe`, `services.exe`, `explorer.exe`) so unrelated apps never merge into a single Windows bucket.
  - Shared runtimes (`cmd.exe`, `powershell.exe`, `node.exe`, `msedgewebview2.exe`) keep their own standalone rule **and** appear dynamically under the parent app that spawned them with scoped session inheritance and conflict detection.
  - Native **Microsoft Store (UWP / MSIX)** discovery (`WindowsApps` & `AppModel`) so apps like Unigram, WhatsApp, or Store utilities appear cleanly by name and icon.
- **Accurate Real-Time ETW Traffic & Historical Analytics**
  - Consumes `Microsoft-Windows-Kernel-Network` ETW events in real time with filtering for loopback, link-local, multicast, and broadcast noise.
  - Separates blocked outbound send attempts from actual internet consumption, with per-app and per-network historical rollups (5-minute, hourly, daily) across custom date ranges.
- **Per-App Speed Limiting (`WinDivert`)**
  - Throttle download and upload speeds (`KB/s`) per application family or individual executable with High / Normal / Low packet priority.
- **Network Profiles & Data Quotas**
  - Matches Wi-Fi `SSID` first (then wired adapter GUID, then Default Policy), automatically switching firewall mode (`Whitelist Guard`, `Monitor Only`, `Paused`), Windows Update blocking, Ask-to-Connect prompts, and daily/monthly data caps with **Cut / Continue** alerts.
- **Reversible Windows Update Blocker & Panic Reset**
  - Atomically snapshots and suspends Windows Update services (`wuauserv`, `UsoSvc`, `BITS`, `DoSvc`, `WaaSMedicSvc`) and blocks updater binaries via WFP — with one-click **Restore Default** recovery.
- **Bilingual RTL/LTR Desktop Experience**
  - Full **Arabic (RTL)** and **English (LTR)** UI, Light/Dark/Custom themes, smart auto-expanding child search, single-instance guard (`Local\NetLockDesktopSingleInstanceMutex`), silent System Tray operation, customizable global Windows hotkeys (`Ctrl+Alt+N` / `Ctrl+Alt+U` / `Ctrl+Alt+W`), interactive multi-screen Spotlight Guided Tour, seamless in-place NSIS upgrades, and built-in GitHub auto-updater with SHA-256 verification.

---

## 📥 Download & Quick Start

1. Download **`NetLock_Setup.exe`** (`NetLock_2.1.6_x64-setup.exe`) from the [**v2.1.6 Release Page**](https://github.com/Ammar-AR7/NetLock/releases/tag/v2.1.6).
2. Run the installer (UAC Administrator prompt required once to register and start `NetLockService` + `WinDivert` driver cleanly).
3. Launch **NetLock** from the Start Menu or System Tray.

---

## 🧭 How to Use

### 1. Protection Modes
| Mode | Arabic | Behavior |
| :--- | :--- | :--- |
| **Whitelist Guard** | الحظر الفوري | Blocks all non-whitelisted apps by default while preserving Core Guardrails. |
| **Monitor Only** | حظر المحدد فقط | Permits general traffic and blocks only explicitly blocked apps while logging activity. |
| **Paused** | إيقاف الحظر | Removes all NetLock WFP filters, clears speed limits, and restores Windows Update services. |

### 2. Managing Apps, Child Helpers & Shared Runtimes
- Toggle any **Application Family** between **Allow** and **Block**; dedicated child executables inherit the parent decision automatically (`Inherit`), or can be overridden individually.
- Search any parent app, child helper (`language_server`), or runtime (`node`, `cmd`): matching families **auto-expand** and float matching child entries to the top.
- Use **Set Speed Limit** (`KB/s`) to cap download/upload speeds or click **Inspect** to view per-app historical charts and duration spans.

### 3. Per-Network Automation
- Open **Network Profiles & Quotas** to bind specific Wi-Fi SSIDs (e.g., Home vs Mobile Hotspot) to their own firewall mode, Windows Update block toggle, Ask-to-Connect setting, and daily/monthly data quota.

---

## 🏗 Architecture

```text
NetLock/
├── crates/
│   ├── netlock-domain/   # Pure domain models, ProcessRole, AppFamily, ScopedRuntimeUsage, ports
│   ├── netlock-ipc/      # Named-pipe IPC protocol & event contracts
│   ├── netlock-data/     # SQLite persistence, schema v2 migrations, traffic history rollups
│   ├── netlock-engine/   # WFP policy compiler, ETW network consumer, WinDivert pacer, UWP/PE discovery
│   └── netlock-service/  # Windows Service host (SCM), NetLockCoordinator runtime & pipe server
├── src-tauri/            # Tauri v2 desktop host, single-instance guard, tray, alert popup, NSIS hooks
├── src/                  # React 19 + TypeScript + TanStack Router/Query + Zustand + Tailwind UI
└── scripts/              # Service install/uninstall & WinDivert setup helpers
```

### Build from Source (Windows x64)

Prerequisites: **Rust (stable MSVC)**, **Node.js 20+**, **NSIS** (for Tauri installer bundling).

```powershell
# 1. Install frontend dependencies
npm install

# 2. Run all Rust & TypeScript checks
cargo test --workspace --offline
cargo test --manifest-path src-tauri\Cargo.toml --offline
npx tsc --noEmit
npm run build

# 3. Build Release service + Tauri NSIS installer
cargo build --release --package netlock-service --offline --target-dir target-stage
Copy-Item target-stage\release\netlock-service.exe src-tauri\resources\netlock-service.exe -Force
npx tauri build --ignore-version-mismatches -- --target-dir target-stage
```

---

## 🇸🇦 نظرة عامة بالعربية

**NetLock** هو جدار حماية ذكي ومتكامل لنظام ويندوز (10/11 64-bit) مبني بلغة **Rust** و **Tauri v2 + React**؛ يتيح لك التحكم الكامل في وصول التطبيقات للإنترنت، ومراقبة الاستهلاك اللحظي والتاريخي، وتحديد سرعة التحميل والرفع لكل برنامج بدقة عالية:

* **جديد الإصدار v2.1.6:**
  * **إصلاح تعليق الواجهة بعد السكون/السبات (Sleep / Hibernate):** إضافة مهلة 15 ثانية لاتصال الأنبوب (`ipc_client.rs`) لإعادة الاتصال تلقائياً بعد الاستيقاظ، واستبدال نافذة `netlock.exe` المعلّقة تلقائياً عند إعادة فتح التطبيق (دون المساس بخدمة `netlock-service.exe`)، ومعالجة `WM_POWERBROADCAST` لإعادة تثبيت ورسم ويدجت شريط المهام فور الاستيقاظ.
* **مزايا الإصدار v2.1.5:**
  * **دقة حسبة 100% (شاملة VMware وHyper-V ونقطة الاتصال والنظام):** تسجيل فرق المحوّل الفعلي غير المنسوب لتطبيق محدد في `traffic_history` تحت بند **«حركة النظام / VM / نقطة الاتصال»** (`__netlock_system_unattributed__`)، لتُحسب كل بيانات التحميل الفعلية (حتى 5+ GB داخل الآلات الوهمية أو PowerShell) مع بقاء تطابق تام بين ويدجت شريط المهام وصفحة التحليلات والتقويم الشهري.
  * **منع الازدواجية في الحساب:** استبعاد المحولات الافتراضية (`VMnet` / `vEthernet` / `VPN`) من `accumulate_net_deltas` واستخدام `max(physical_nic, etw_apps)` لكل من السرعة اللحظية والإجمالي.
* **مزايا الإصدار v2.1.4:**
  * **إصلاح إخفاء ويدجت شريط المهام عند انقطاع الإنترنت + خيار في الإعدادات:** تجاهل محولات VMware/Hyper-V/VirtualBox/APIPA الوهمية حتى يختفي المؤشر فعلياً عند فصل Wi-Fi/Ethernet، مع إضافة مفتاح **«إخفاء عند انقطاع الإنترنت»** لإبقائه ظاهراً أو إخفائه حسب رغبتك.
  * **مزامنة أسرع لصفحة التحليلات:** تقليص تحديث نافذة التحليلات من 30 ثانية إلى 5 ثوانٍ والاستعلام من 10 ثوانٍ إلى 5 ثوانٍ.
* **مزايا الإصدار v2.1.3:**
  * **توحيد تام لإجمالي اليوم والسرعة اللحظية:** أصبح ويدجت شريط المهام يعتمد على نفس بيانات التطبيقات (ETW `app_delta` / `traffic_history`) المعروضة في صفحة التحليلات والتقويم الشهري، ما يقضي نهائياً على فرق الـ 30+ ميجا الناتج عن ترويسات المحوّل الخام.
  * **تصفير السرعة عند انقطاع الإنترنت:** عند فصل جميع محولات Wi-Fi/Ethernet/Mobile يعرض النظام `0` مباشرة في كل من الواجهة والويدجت.
  * **اختيار ملف الشبكة لإجمالي الويدجت من الإعدادات:** إمكانية اختيار **كل الشبكات** أو **تلقائي (الشبكة الحالية)** أو أي **ملف شبكة محفوظ** ليظهر إجماليه في شريط المهام فوراً.
* **مزايا الإصدار v2.1.2:**
  * **إخفاء ويدجت شريط المهام تلقائياً عند انقطاع الإنترنت:** يختفي عند فصل الواي فاي والإيثرنت ويعود فور الاتصال.
  * **فلتر الشبكات في التقويم الشهري:** اختيار **كل الشبكات / تلقائي (الشبكة الحالية) / ملف شبكة مخصّص** مع أزرار التنقل بين الأشهر وفصله عن فلتر الوقت العلوي.
  * **إصلاح نافذة «تفاصيل / معاينة» والتحديث التلقائي (`NSIS`):** معالجة ترتيب `useMemo` وتحسين إعادة تشغيل البرنامج بعد التحديث التلقائي.
* **مزايا الإصدار v2.1.1:**
  * **إصلاح إغلاق الواجهة والخروج من أيقونة النظام:** جعل زر `X` يخفي النافذة بسلاسة بدون تعليق (مع السماح بالإغلاق الفعلي عند `IS_QUITTING`)، وإخفاء النوافذ فوراً عند «إغلاق الواجهة» مع حارس خروج (`2.5s`) لمنع بقاء العملية معلّقة.
  * **تبويبات الإعدادات + شرح عند التمرير (`?`):** تقسيم الإعدادات إلى 5 تبويبات منظّمة متزامنة مع الجولة الإرشادية، مع شرح مختصر عند التمرير على الميزات.
  * **نافذة «تفاصيل / معاينة» ثابتة:** تثبيت العنوان والبطاقات والرسم البياني وجعل قائمة الملفات قابلة للبحث والتمرير داخلياً.
  * **حظر العناصر غير الحيوية في `Windows System`:** إعادة تفعيل زر التبديل عبر `skip_critical: true` مع حماية `lsass.exe` وملفات الأمان الحيوية.
* **مزايا الإصدار v2.1.0:**
  * إصلاح **`Minified React error #185`** عند فتح «تفاصيل / معاينة»، وحماية عائلة **`Windows System`** من خطأ `immutable_guardrail`، وتسريع السماح/الحظر بـ **`Optimistic UI`** وتقليل فلاتر `WFP` المكررة.
  * **السماح المؤقت** (`5 د / 15 د / 1 س`)، **مراقب الحزم المرفوضة المباشر**، **القواعد المخصصة** (`IP/CIDR/Port/Protocol`)، **القواعد التلقائية للناشر الموثّق**، **قائمة حظر التتبع الاختيارية**، **تقويم الاستهلاك الشهري**، و**النسخ الاحتياطي JSON**.
  * ترقية ويدجت شريط المهام: `KB/s` أو `Kb/s`، وحدة وعرض ثابتان، **CPU% / RAM%** آمنة بدون `WinRing0`، **شريط بياني مصغّر**، **دعم الشاشات المتعددة**، **نافذة عائمة**، و**نقر شفاف (`Click-Through`)**.
* **مزايا الإصدار v2.0.2:**
  * **إصلاح جذري لتجمّد الواجهة (`Not Responding`):** معالجة أسباب التعليق والأقفال المتبادلة (خصوصاً عند تشغيل أو إيقاف مؤشر سرعة النت في شريط المهام)، وعزل تحديثات قائمة النظام والويدجت والاختصارات لتعمل بسلاسة دون حجب الواجهة، مع تقليل التحديثات المكرّرة وإضافة مهل أمان لأوامر المحرك بالخلفية.
* **مزايا الإصدار v2.0.1:**
  * **مراقب السرعة على شريط المهام أصبح اختيارياً وثابتاً 100%:** يُعطل افتراضياً (يمكن تفعيله من الإعدادات أو أيقونة النظام)، ويختفي فوراً مع الإخفاء التلقائي لشريط المهام في ويندوز 10/11، ويبقى ثابتاً فوق الشريط عند النقر أو تكبير النوافذ عبر خطافات `WinEvent` فورية.
* **مزايا الإصدار v2.0.0:**
  * **تحميل كسول ومحرك أخف بكثير:** تقسيم صفحات الواجهة برمجياً (`React.lazy`)، وجلب خفيف عند التشغيل (`get_snapshot_lite`)، وتحميل الأيقونات عند الظهور فقط، مع عزل تحديثات السرعة لمنع إعادة رسم الواجهة كل ثانية.
  * **مراقب السرعة الأصلي على شريط المهام (Win32):** مؤشر خفيف جداً (**أقل من 1 MB RAM**) بجانب الساعة يعرض سرعة الرفع والتنزيل مع إجمالي **اليوم / الجلسة / الشهر**، ويدعم السحب وتغيير المقياس بالزر الأيمن والنقر المزدوج لفتح التحليلات.
  * **تنبيه فوري عند تثبيت برنامج جديد مع زر فتح المجلد:** يرصد البرامج المثبتة حديثاً ويعرض مسارها الكامل مع أزرار **فتح المجلد** و**نسخ المسار** (متاح أيضاً في تنبيهات `Ask-to-Connect`) للتحقق والسماح أو الحظر فوراً.
* **حماية ما قبل الـ VPN:** يعمل مباشرة عبر **Windows Filtering Platform (WFP)** قبل تغليف النفق، ما يمنع أي تطبيق محظور من تسريب الاتصال حتى عند تشغيل VPN أو Cloudflare WARP.
* **فهم ذكي للأبناء والمشغلات المشتركة:** يعرض كل برنامج مع أدواته التابعة له ويرث لها الصلاحية تلقائياً، ويفصل تطبيقات المتجر (مثل Unigram) وخدمات النظام والشركات بوضوح دون تداخل.
* **أوضاع حماية مرنة لكل شبكة:** يمكنك ربط كل شبكة Wi-Fi (حسب اسم الشبكة `SSID`) بوضعها الخاص وحصة بيانات يومية أو شهرية مع تنبيه **(قطع / إكمال)**.
* **حظر تحديثات ويندوز بأمان:** إيقاف قابل للاستعادة الفورية مع زر **استعادة الوضع الافتراضي**.

---

## 📄 License

Dual-licensed under **MIT** or **Apache-2.0**.
