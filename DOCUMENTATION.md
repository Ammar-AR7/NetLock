# NetLock — Complete Technical & Contributor Documentation (`v2.1.6`)

> Master reference for **users, contributors, maintainers, and AI coding agents** working on NetLock.
> For a concise quick-start map tailored to AI agents, see [`AGENTS.md`](AGENTS.md).

---

## Table of Contents

1. [Project Overview (EN & AR)](#1-project-overview)
2. [System Architecture & Data Flow](#2-system-architecture--data-flow)
3. [Repository Layout & Module Map](#3-repository-layout--module-map)
4. [Domain Layer (`netlock-domain`)](#4-domain-layer-netlock-domain)
5. [IPC Protocol (`netlock-ipc`, `PROTOCOL_VERSION = 2`)](#5-ipc-protocol-netlock-ipc)
6. [Persistence Layer (`netlock-data`, SQLite / `winsqlite3.dll`)](#6-persistence-layer-netlock-data)
7. [Engine Subsystems (`netlock-engine`)](#7-engine-subsystems-netlock-engine)
   - 7.1 [WFP Firewall (`wfp.rs`)](#71-wfp-firewall-wfprs)
   - 7.2 [ETW Traffic Monitor (`etw_traffic.rs`)](#72-etw-traffic-monitor-etw_trafficrs)
   - 7.3 [WinDivert Speed Limiter (`speed_limiter.rs`)](#73-windivert-speed-limiter-speed_limiterrs)
   - 7.4 [Windows Update Blocker (`update_blocker.rs`)](#74-windows-update-blocker-update_blockerrs)
   - 7.5 [Network Profiles (`network_profiles.rs`)](#75-network-profiles-network_profilesrs)
   - 7.6 [App Discovery, Lineage v2 & Scoped Runtimes (`app_discovery.rs`)](#76-app-discovery-lineage-v2--scoped-runtimes-app_discoveryrs)
8. [Windows Service (`netlock-service`)](#8-windows-service-netlock-service)
9. [Tauri Desktop Host (`src-tauri`) & Native Win32 Taskbar Widget](#9-tauri-desktop-host-src-tauri)
10. [Frontend Architecture (`src/`)](#10-frontend-architecture-src)
11. [Security Model & Guardrail Invariants](#11-security-model--guardrail-invariants)
12. [Installer (`NSIS`) & PowerShell Scripts](#12-installer-nsis--powershell-scripts)
13. [Build, Test, Package & Release Runbook](#13-build-test-package--release-runbook)
14. [Version Bump Checklist](#14-version-bump-checklist)
15. [Known Non-Blocking Follow-Ups & Gotchas](#15-known-non-blocking-follow-ups--gotchas)
16. [Release History (`v1.0.0` → `v2.1.6`)](#16-release-history)

---

## 1. Project Overview

**NetLock** is a bilingual (**Arabic RTL / English LTR**) smart Windows 10/11 (x64) firewall, per-app traffic monitor, bandwidth shaper, and network-profile automation suite.

- **Core design goal:** Split privileged kernel/OS enforcement into a lightweight **Rust Windows Service** (`NetLockService`) running as `LocalSystem`, while keeping the desktop UI a responsive, lazy-loaded **Tauri v2 + React 19** app communicating over a hardened local Named Pipe (`\\.\pipe\NetLockService`).
- **Why not rely on Windows Firewall alone?**
  - Pre-VPN enforcement via **WFP `ALE_AUTH_CONNECT` / `ALE_AUTH_RECV_ACCEPT`** blocks apps **before** system-wide VPN/Cloudflare WARP tunnel encapsulation.
  - **Process Lineage v2** groups desktop apps with dedicated helper executables and tracks shared runtimes (`node.exe`, `cmd.exe`, `powershell.exe`, `msedgewebview2.exe`) with fail-closed conflict detection.
  - **Real-time ETW + WinDivert** provide accurate per-app historical analytics, blocked-attempt accounting, UDP/TCP outbound detection, and per-app KB/s throttling.
- **License:** Dual-licensed under `MIT OR Apache-2.0`.
- **Current Version:** `2.1.6` (`PROTOCOL_VERSION = 2`, SQLite `schema_migrations = 5`).

### نظرة عامة بالعربية
**NetLock** جدار حماية ذكي ومراقب استهلاك شبكة ومحدّد سرعة لنظام ويندوز 10/11 (64-bit)، مبني بـ **Rust** (خدمة ويندوز مستقلة + محرك WFP/ETW/WinDivert + SQLite) مع واجهة سطح مكتب خفيفة بتقنية **Tauri v2 + React 19**. هذا الملف هو المرجع الشامل لأي مطوّر أو مستخدم أو وكيل ذكاء اصطناعي يريد فهم المعمارية أو التعديل أو البناء أو إصدار نسخ جديدة.

---

## 2. System Architecture & Data Flow

```mermaid
flowchart TB
    subgraph UI["Desktop Frontend (WebView2 / React 19 + TS)"]
        Pages["Lazy Routes (Dashboard, Discovery, Profiles, Analytics, Settings, Guide)"]
        Popups["Secondary Windows (?view=splash, ?view=alert)"]
        Stores["Zustand Stores (UI, Telemetry appsById, Updater, Tour) + TanStack Query"]
        Pages --> Stores
    end

    subgraph Host["Tauri v2 Host (src-tauri)"]
        Cmds["19 Tauri Commands & Event Bridges"]
        Tray["System Tray & Global Shortcuts (Ctrl+Alt+N/U/W)"]
        Widget["Native Win32 Taskbar Widget (WinEvent Hooks, <1MB RAM)"]
        Updater["Fail-Closed GitHub Auto-Updater (SHA-256)"]
        IpcClient["Named Pipe Client (NDJSON, bounded frames)"]
    end

    subgraph Svc["Windows Service: NetLockService (LocalSystem)"]
        Pipe["Named Pipe Server (\\\\.\\pipe\\NetLockService, SDDL-hardened)"]
        Coord["NetLockCoordinator (1s tick loop, baseline install watcher)"]
        Store["SqliteStore (winsqlite3.dll, WAL mode, schema v4)"]
        WFP["WfpFirewallEngine (User-mode ALE, sublayer weight 65525)"]
        ETW["SystemTrafficMonitor (Microsoft-Windows-Kernel-Network)"]
        WD["WinDivertSpeedLimiter (TokenBucket + min-heap pacer)"]
        WU["WindowsUpdateBlocker (5 services + netsh + snapshots)"]
        Disc["WindowsAppDiscovery (PE/UWP/MSIX/LNK/Registry/Services)"]
        Net["network_profiles (WLAN SSID / IfTable2 / Adapter priority)"]
    end

    UI <--> Cmds
    Cmds <--> IpcClient
    Cmds --> Widget
    Tray --> Widget
    IpcClient <-->|"NDJSON (max 16 MiB)"| Pipe
    Pipe <--> Coord
    IpcClient -->|"TrafficTick (direct Rust path)"| Widget
    Coord --> Store
    Coord --> WFP
    Coord --> ETW
    Coord --> WD
    Coord --> WU
    Coord --> Disc
    Coord --> Net
```

### Key Runtime Separation
- **High-frequency telemetry (`1 Hz`)**:
  - Service emits `IpcEvent::TrafficTick(TrafficSnapshot)` containing live rates, per-app stats, and cumulative `session`/`today`/`month` byte totals.
  - `src-tauri/src/ipc_client.rs` feeds the **Native Win32 Taskbar Widget directly in Rust** (zero JS roundtrip) and forwards to WebView2 (`netlock://ipc-event`).
  - Frontend `useTelemetryStore` pre-indexes `appsById` and `appsByPath` once per tick so table rows subscribe with O(1) narrow selectors instead of re-rendering the entire tree.
- **Lazy startup & icon loading**:
  - Frontend connects and requests `get_snapshot_lite` (strips all `icon_base64`).
  - `AppTreeTable`, `DiscoveryPage`, and `AnalyticsPage` use a shared `IntersectionObserver` + `useLazyAppIcon` backed by a 50ms micro-batched `get_app_icons` queue (max 64 IDs/batch).
  - `IpcEvent::AppTreeUpdated` also strips `icon_base64` to keep IPC frames small.

---

## 3. Repository Layout & Module Map

```text
NetLock/
├── Cargo.toml                 # Workspace root (version = "2.0.2", release LTO/opt-level="z"/strip)
├── package.json               # Frontend & Tauri CLI (version = "2.0.2", @tauri-apps/cli 2.11.4)
├── vite.config.ts             # Vite 8 build with vendor chunk splitting (react, tanstack, icons)
├── index.html                 # Pre-paint locale/dir/theme bootstrap
├── AGENTS.md                  # Quick map & invariants for AI coding agents
├── DOCUMENTATION.md           # This comprehensive reference
├── README.md                  # Bilingual public landing page
├── crates/
│   ├── netlock-domain/        # Pure models, enums, CoreGuardrail, ports/traits, path/ID hashing
│   │   └── src/{lib,error,models,ports}.rs
│   ├── netlock-ipc/           # Named Pipe NDJSON contract (PROTOCOL_VERSION = 2)
│   │   └── src/lib.rs
│   ├── netlock-data/          # Direct winsqlite3.dll FFI, schema v4, rollovers, batched queries
│   │   └── src/{lib,schema,sqlite,store}.rs
│   ├── netlock-engine/        # OS engines (WFP, ETW, WinDivert, WU Blocker, Profiles, Discovery)
│   │   └── src/{lib,wfp,etw_traffic,speed_limiter,update_blocker,network_profiles,app_discovery,win_utils}.rs
│   └── netlock-service/       # Windows Service SCM host, NetLockCoordinator, Pipe server, logging
│       └── src/{main,controller,pipe_server,scm,logging}.rs
├── src-tauri/                 # Tauri v2 desktop host (excluded from root Cargo workspace)
│   ├── Cargo.toml             # version = "2.0.2", windows 0.62.2 features
│   ├── tauri.conf.json        # Product metadata, windows (main, splash), NSIS bundling
│   ├── capabilities/default.json
│   ├── nsis/{hooks.nsh,installer.nsi}
│   ├── resources/             # Bundled runtime binaries (netlock-service.exe, WinDivert.dll/64.sys)
│   └── src/{main,ipc_client,alerts,taskbar_widget,tray,shortcuts,single_instance,service_manager,updater}.rs
├── src/                       # React 19 + TypeScript + Tailwind frontend (44 files)
│   ├── main.tsx               # Multi-window entry (?view=splash | ?view=alert | main router)
│   ├── router.tsx             # Hash-history TanStack Router with React.lazy routes
│   ├── index.css              # CSS vars, dark/light tokens, high-contrast scrollbars, .select-text
│   ├── types/{ipc.ts,declarations.d.ts}
│   ├── core/
│   │   ├── i18n/{translations.ts,useTranslation.ts}
│   │   ├── ipc/client.ts      # Typed Tauri invoke/listen wrappers + browser preview fallbacks
│   │   ├── query/{queryClient.ts,useNetLockData.ts}
│   │   ├── store/{useTelemetryStore,useUIStore,useUpdaterStore,useTourStore}.ts
│   │   ├── theme/palette.ts   # Presets, HSV/HSL helpers, WCAG contrast calibration
│   │   ├── tour/tourSteps.ts  # 14 bilingual Spotlight Tour steps
│   │   └── utils/{format.ts,network.ts}
│   ├── components/
│   │   ├── brand/NetLockLogo.tsx
│   │   ├── charts/TrafficCharts.tsx
│   │   ├── dashboard/{AppTreeTable,AppUsageInspectorModal,SpeedLimitPopover}.tsx
│   │   ├── guide/SpotlightTourOverlay.tsx
│   │   ├── layout/{AppShell,GlobalControlBar,ServiceStatusBanner}.tsx
│   │   └── ui/{Badge,Button,Card,ColorPickerPopover,ConfirmModal,Input,PageIntroBanner,Switch,TimeRangeFilterBar}.tsx
│   └── pages/{DashboardPage,DiscoveryPage,ProfilesPage,AnalyticsPage,SettingsPage,GuidePage,AlertPopupApp,SplashScreenApp}.tsx
└── scripts/                   # Developer helpers (install-service.ps1, setup-windivert.ps1, uninstall-service.ps1)
```

> **Note:** `src-tauri` is intentionally **excluded** from the root `Cargo.toml` workspace and has its own `src-tauri/Cargo.lock`. Both inherit/reference `netlock-domain` and `netlock-ipc` via relative paths.

---

## 4. Domain Layer (`netlock-domain`)

Located in `crates/netlock-domain/src/`. Zero OS dependencies; pure domain contracts.

### Deterministic Identity Helpers (`models.rs`)
- `DEFAULT_UNKNOWN_NETWORK_PROFILE_ID = "__default_unknown__"`
- `normalize_windows_path(p)` — trims whitespace/`"`, strips `\\?\`, converts `/` → `\`, ASCII-lowercases.
- `stable_app_id(exe_path)` — `"app_" + sha256("netlock-app:" + norm)[..16]`
- `stable_family_id(publisher, install_root)` — `"fam_" + sha256("netlock-family:" + norm_pub_or_unsigned + "|" + norm_root)[..16]`

### Core Enums (`snake_case` JSON)
- `FirewallMode`: `whitelist_guard` (default), `monitor_only`, `paused`.
- `RuleAction`: `allow`, `block` (default), `inherit`.
- `TrafficPriority`: `high`, `normal` (default), `low`.
- `ProcessRole`: `application` (default), `helper`, `shared_runtime`, `os_infrastructure`, `service`.
- `DiscoverySource`: `running_process`, `start_menu`, `program_files`, `registry_uninstall`, `windows_service`, `manual`.
- `AppGroupingReason` (`tag = "kind"`): `root`, `child_process { parent_pid, child_pid }`, `same_install_folder`, `same_publisher`, `same_folder_and_publisher`.
- `NetworkAdapterKind`: `wifi`, `ethernet`, `vpn`, `mobile`, `loopback`, `other`.
- `QuotaPeriod`: `daily`, `monthly`. `QuotaAction`: `ask_cut_continue`, `auto_cut`.
- `HistoryGranularity`: `minute` (5-min buckets, ≤6h spans), `hourly` (≤14d), `daily` (>14d).
- `ActivityEventKind`: `connection_allowed`, `connection_blocked`, `update_blocked`, `ask_to_connect_prompt`, `ask_to_connect_decision`, `quota_warning`, `quota_cut`, `quota_continue`, `mode_changed`, `panic_reset`, `service_state_changed`, `new_app_installed`.
- `WinDivertStatus` (`tag = "state"`): `active { shaped_apps }`, `standby_no_rules`, `unavailable { reason }`.
- `AskToConnectDecision`: `allow_with_family`, `allow_once_session`, `block`.
- `QuotaDecision`: `cut`, `continue`.

### `AppSettings` Defaults (`#[serde(default)]` for backwards compatibility)
| Field | Default | Purpose |
| :--- | :--- | :--- |
| `locale` | `"ar"` | UI & tray language (`"ar"` \| `"en"`) |
| `theme_mode` | `"dark"` | `"dark"` \| `"light"` \| `"custom"` |
| `primary_color` | `"#0EA5E9"` | Accent hex color |
| `autostart_enabled` | `true` | Windows autostart (`--minimized`) |
| `warp_dns_guard_enabled` | `true` | Permit WARP + DoT/DNSCrypt/known DoH |
| `windows_update_block_enabled` | `false` | Reversible Windows Update block |
| `firewall_mode` | `whitelist_guard` | Global protection mode |
| `taskbar_widget_enabled` | **`false`** | **Optional** Win32 taskbar widget (off by default in `v2.0.1`) |
| `taskbar_widget_metric` | `"today"` | `"today"` \| `"session"` \| `"month"` |
| `taskbar_widget_show_total` | `true` | Show cumulative total column beside speeds |
| `taskbar_widget_offset_x` / `_y` | `0` / `0` | Manual drag nudge offsets |
| `notify_on_new_app_install` | `true` | Fast detection & alert popup on newly installed apps |

### `CoreGuardrail::baseline(warp_dns_guard_enabled)` — 7 Guardrails
1. `guard_loopback` (immutable) — Loopback traffic (`FWP_CONDITION_FLAG_IS_LOOPBACK`).
2. `guard_dhcp` (immutable) — `svchost.exe`, ports `[67, 68, 546, 547]`.
3. `guard_dns_client` (immutable) — `svchost.exe`, port `[53]`.
4. `guard_rdp` (immutable) — `svchost.exe` local `3389` + `mstsc.exe` remote `3389`.
5. `guard_netlock_self` (immutable) — NetLock service & desktop UI binaries.
6. `guard_cloudflare_warp` (toggleable) — `warp-svc.exe`, `Cloudflare WARP.exe`, ports `[2408, 500, 1701, 4500, 443]`.
7. `guard_encrypted_dns` (toggleable) — `svchost.exe`, `warp-svc.exe`, ports `[443, 853, 5443]` (DoH 443 known resolvers, DoT 853, DNSCrypt 5443).

### Repository & Engine Ports (`ports.rs`)
- `RuleRepository` (includes `load_icons_by_ids`)
- `TrafficRepository` (includes `load_persisted_app_usage`, `prune_activity_logs`)
- `SettingsRepository`, `UpdateSnapshotRepository`
- `FirewallEngine`, `TrafficMonitor`, `SpeedLimiter`, `AppDiscovery`, `UpdateBlocker`

---

## 5. IPC Protocol (`netlock-ipc`)

- **Pipe Name:** `\\.\pipe\NetLockService`
- **Framing:** UTF-8 NDJSON (one JSON object terminated by `\n`), max **`MAX_IPC_FRAME_BYTES = 16 MiB`** (off-by-one fixed: checks `line.len() + 1 > MAX_IPC_FRAME_BYTES` before appending `\n`).
- **Protocol Version:** `PROTOCOL_VERSION = 2`.
- **Client Envelope:** `{ "id": "<uuid>", "method": "<snake_case>", "params": { ... } }`.
- **Server Envelope (`tag = "kind"`):**
  - `response`: `{ "kind": "response", "id": "...", "ok": true|false, "payload"?: { "type": "...", "data": ... }, "error"?: { "code": "...", "message": "..." } }`
  - `event`: `{ "kind": "event", "event": { "type": "...", "data": ... } }`

### All 29 `IpcRequest` Variants
| Category | Requests |
| :--- | :--- |
| Session / Health | `ping`, `subscribe_events`, `get_snapshot`, **`get_snapshot_lite`**, **`get_app_icons { app_ids }`**, `get_service_status`, `get_guardrails` |
| Protection Modes | `set_firewall_mode { mode }`, `set_update_block { enabled }`, `set_warp_dns_guard { enabled }`, `panic_reset` |
| Rules & Discovery | `set_family_rule { family_id, action }`, `set_executable_rule { exe_id, action }`, `set_app_speed_limit { target, limit }`, `add_manual_app { exe_path, action }`, `scan_apps { include_icons }` |
| Traffic & History | `get_traffic_stats`, `get_traffic_history { app_id, network_profile_id, granularity, limit }`, `get_usage_summary { start_time, end_time, network_profile_id, app_id }` |
| Network Profiles | `list_network_profiles`, `upsert_network_profile { profile }`, `delete_network_profile { profile_id }` |
| Activity Logs | `list_activity_logs { limit, offset, event_kind }`, `clear_activity_logs` |
| Alerts | `respond_ask_to_connect { prompt_id, decision }`, **`dismiss_ask_to_connect { prompt_id }`**, `respond_quota_alert { alert_id, profile_id, decision }` |
| Settings | `get_settings`, `update_settings { settings }` |

### All 20 `IpcResponse` Variants
`pong`, `subscribed`, `ok`, `snapshot`, **`app_icons`** (`Vec<AppIconEntry>`), `firewall_state`, `update_block_result`, `panic_reset_result`, `app_family`, `optional_app_family`, `app_tree`, `traffic_stats`, `traffic_history`, `usage_summary`, `network_profiles`, `network_profile`, `activity_logs`, `settings`, `guardrails`, `engine_status`.

### All 9 Server-Push `IpcEvent` Variants
1. `traffic_tick(TrafficSnapshot)` — includes `total_{session,today,month}_{download,upload}_bytes`.
2. `ask_to_connect(AskToConnectPrompt)` — includes `install_dir`, `reason` (`"outbound_attempt"` | `"new_install"`), `is_new_install`, `network_capable`.
3. `quota_threshold_reached(QuotaAlertPayload)`
4. `quota_auto_cut_applied(QuotaAlertPayload)`
5. `network_changed { active_networks, applied_profile }`
6. `activity_logged(ActivityLogEntry)`
7. `engine_status_changed(EngineStatus)`
8. `app_tree_updated(Vec<AppFamily>)` — icons stripped to keep IPC frames small.
9. `settings_changed(AppSettings)`

---

## 6. Persistence Layer (`netlock-data`)

Directly links Windows built-in **`winsqlite3.dll`** (zero bundled C SQLite dependency).

- **DB Location:** `%ProgramData%\NetLock\netlock.db` when elevated (fallback `%LocalAppData%\NetLock\netlock.db` or `.netlock-data\netlock.db`).
- **PRAGMAs:** `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `temp_store = MEMORY`, `busy_timeout = 5000`.
- **Tables (9):**
  1. `schema_migrations` — tracks schema versions `1`, `2`, `3`, **`4`**.
  2. `app_families` — family metadata, icon (`icon_base64`), rule, speed limit, `is_system_group`.
  3. `app_executables` — executable metadata (`FK -> app_families ON DELETE CASCADE`), `exe_path UNIQUE`, `grouping_reason_json`, `parent_exe_id`, `process_role`, `partial_guardrail_note`, `network_capable` (sticky `MAX`).
  4. `preserved_rule_overrides` — preserves user rules across v3 migration (normalized via `normalize_windows_path` in v4 migration, non-destructive).
  5. `network_profiles` — SSID/adapter GUID rules, quota limits, `quota_day_key`, `quota_month_key`, `bytes_used_today`, `bytes_used_month`, `quota_cut_active`, `quota_continued_until`.
  6. `traffic_history` — `(bucket_start, granularity, scope_key, app_id, network_profile_id, upload_bytes, download_bytes)`.
  7. `activity_logs` — autoincrement audit trail (pruned hourly keeping latest `10,000` rows).
  8. `app_settings` — JSON blob under key `"global_settings"`.
  9. `wu_service_snapshots` — atomic backup of original Windows Update service start types & running states.
- **Key Fixes (v2.0.0+):**
  - Both daily **and monthly** `quota_cut_active` & `quota_continued_until` reset cleanly on rollover (even on read or when `bytes_delta == 0`).
  - `upsert_network_profile` preserves live byte counters & never regresses `quota_day_key`/`quota_month_key` while allowing explicit `quota_cut_active` resets.
  - `list_families` loads all executables in 1 query and groups in memory (fixes N+1).
  - `load_icons_by_ids` batches parameterized icon lookups across `app_families` & `app_executables`.
  - `prune_traffic_history` returns actual deleted row count (`sqlite3_changes()`).
  - `load_profile_period_totals(today_start_utc, month_start_utc)` seeds today/month totals cleanly on startup.
  - All sort comparators use `saturating_add`.

---

## 7. Engine Subsystems (`netlock-engine`)

### 7.1 WFP Firewall (`wfp.rs`)
- Pure user-mode WFP ALE filtering (`FWPM_SESSION_FLAG_DYNAMIC` session, sublayer weight `65525` — evaluates **before** VPN/WARP encapsulation).
- Layers: `ALE_AUTH_CONNECT_V4/V6` and (when inbound included) `ALE_AUTH_RECV_ACCEPT_V4/V6`.
- **Weight Precedence (higher wins):**
  - **15:** Immutable Core Guardrails (Loopback, DHCP, DNS 53, RDP 3389, NetLock self/companion).
  - **14:** Windows Update Blocker (8 updater binaries if present on disk).
  - **13:** Network Quota Cut (global block; skips dead weight-12 WARP filters when active).
  - **12:** WARP & Encrypted DNS Guard (`%ProgramFiles%\Cloudflare\Cloudflare WARP\*`, DoT 853, DNSCrypt 5443, DoH 443 to 8 known IPv4 resolvers).
  - **10:** Explicit `Block` rule (skipped if exe is in `session_allow_exes` or `scoped_allow_exes` and `!quota_cut_active`).
  - **9:** Temporary permits (`session_allow_exes` & `scoped_allow_exes` — strictly blocked from ever blanket-allowing `svchost.exe` or blocked WU binaries!).
  - **8:** Explicit `Allow` rule.
  - **1:** `WhitelistGuard` catch-all `Block`.
- **v2.0.1 Missing-Path Handling:** Stale/deleted/unmounted executable paths returning `ERROR_FILE_NOT_FOUND` (`0x2`), `ERROR_PATH_NOT_FOUND` (`0x3`), `ERROR_INVALID_DRIVE` (`0xF`), `ERROR_NOT_READY` (`0x15`), `ERROR_BAD_NETPATH` (`0x35`), or `ERROR_BAD_NET_NAME` (`0x43`) log at `debug!` instead of flooding `status().last_error`. Genuine unexpected errors are capped to 5 entries (`+N more`).
- Transactional apply preserves `active_filter_ids` until `FwpmTransactionCommit0` succeeds and safely aborts on error.

### 7.2 ETW Traffic Monitor (`etw_traffic.rs`)
- Real-time session `NetLockEtwNetworkSession` consuming `Microsoft-Windows-Kernel-Network` (`7dd42a49-5329-4832-8dfd-43d979153a88`).
- Event IDs/opcodes: `(10,10)`/`(11,11)` TCPv4 Send/Recv, `(26,10)`/`(27,11)` TCPv6 Send/Recv, `(42,42)`/`(43,43)` UDPv4 Send/Recv, `(58,42)`/`(59,43)` UDPv6 Send/Recv.
- Filters noise (loopback, link-local, multicast, broadcast, `pid <= 4`, `size == 0`, same src/dst).
- **Outbound attempt detection (`Ask-to-Connect`):**
  - TCP from `TCP_TABLE_OWNER_PID_ALL` (excluding `CLOSED`/`LISTEN`/`CLOSE_WAIT`/`TIME_WAIT`/`DELETE_TCB`).
  - **UDP** directly from ETW UDP Send events (`42/42`, `58/42`), filtering noise ports (`53, 5353, 67, 68, 137, 138, 1900, 546, 547`).
  - Bounded `seen_attempt_keys` TTL map (5 min, cap 2048); inserted **only after** `try_send` succeeds.
- Canonical lock ordering (`apps -> exe_to_family`) prevents AB-BA deadlock.
- Per-entry `pid_cache` TTL (30s positive, 5s negative, cap 4096), `ERROR_ALREADY_EXISTS` clean session restart, `Condvar` shutdown wakeups, aligned `Vec<u64>` Win32 buffers (`win_utils.rs`), and `catch_unwind` in the ETW callback.

### 7.3 WinDivert Speed Limiter (`speed_limiter.rs`)
- Dynamically loads `WinDivert.dll` (release builds only load from `exe_dir` and `exe_dir\resources`; `cwd`/`scripts` allowed only under `cfg!(debug_assertions)`).
- Refcounted `ActiveHandleSlot` calls `WinDivertShutdown` before waiting for `in_flight == 0` and performing a single `WinDivertClose` (eliminates use-after-close / double-close / `Drop::join` hangs).
- Non-blocking `PacerQueue` (`BinaryHeap` ordered by `(release_at, priority, seq)`, max 2048 packets) + `TokenBucket` with exact virtual-time deficit advancement and clamped burst (`2,048..=262,144` bytes).
- Handles IPv4 non-first fragments and IPv6 extension headers cleanly; prunes stale buckets on rule changes; preserves `WinDivertStatus::Unavailable` when rules empty.

### 7.4 Windows Update Blocker (`update_blocker.rs`)
- Manages 5 services: `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `BITS`, `DoSvc` + outbound `netsh` rules (`%SystemRoot%\System32\netsh.exe`).
- Preserves existing `blocked_by_netlock = true` snapshots on repeated enable; always deletes orphaned `NetLock_WU_Block_*` rules during restore; marks snapshots restored only when all outcomes succeed.

### 7.5 Network Profiles (`network_profiles.rs`)
- Queries WLAN SSIDs (`WlanQueryInterface`, with fixed `WlanFreeMemory`), adapter octets (`GetIfTable2`), and interfaces (`GetAdaptersAddresses` with aligned buffer + overflow retry loop).
- Scores physical Wi-Fi/Ethernet adapters above virtual/VPN/APIPA adapters (recognizes WARP, WinTun, WireGuard, Tailscale, ZeroTier, NordLynx, Docker, WSL, VMware, WAN Miniport).
- Match precedence: `(SSID + GUID)` → `SSID` → `GUID` (profiles with empty SSID only) → `__default_unknown__`.

### 7.6 App Discovery, Lineage v2 & Scoped Runtimes (`app_discovery.rs`)
- **Sources:** Running processes, UWP/MSIX (`AppxManifest.xml` capped at 1 MiB, `..`/rooted traversal rejected), Registry Uninstall (guarded `WalkDir`), Start Menu `.lnk` (capped at 256 KiB, `.exe` token boundary check), Program folders (`PER_ROOT_EXE_LIMIT = 2500`), Windows Services.
- **Authenticode & Icons:** Verified via `WinVerifyTrust` + `GetFileVersionInfoW` + `SHGetFileInfoW` PNG extraction; cached with `(file_size, mtime)` validation and 2048-entry cap.
- **Two-tier Scoped Runtimes:** Shared runtimes (`cmd.exe`, `powershell.exe`, `node.exe`, `msedgewebview2.exe`, etc.) keep standalone rules and attach dynamically under active parent families. **Fail-closed security fix:** when `pid_conflict_with_blocked_parent == true`, the runtime is **excluded** from `scoped_allow_exes` so blocked parents cannot leak through it.
- **Fast New-Install Scanner (`scan_newly_installed_candidates`):** Lightweight check of Registry Uninstall, Start Menu `.lnk`, and `WindowsApps` skipping deep `Program Files` crawls and already-known `exe_id`s.

---

## 8. Windows Service (`netlock-service`)

- **Service Name:** `NetLockService` (`LocalSystem`, `SERVICE_AUTO_START`).
- **CLI Flags:** `--db <path>`, `--status`, `--install [--start]`, `--uninstall`, `--console`.
- **SCM (`scm.rs`):** Opens SCM with `SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE` (fixes upgrade failure!), aligned `QUERY_SERVICE_CONFIGW` buffer, `ServiceStartupHandle` transitions to `SERVICE_RUNNING` **only after** bootstrap and pipe bind, sets service description via `ChangeServiceConfig2W`.
- **Named Pipe Server (`pipe_server.rs`):**
  - Hardened SDDL: `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)` (Interactive Users can read/write IPC without `FILE_CREATE_PIPE_INSTANCE`).
  - `.reject_remote_clients(true)`, max 16 concurrent clients (`Semaphore`), bounded `read_line_bounded` (`MAX_IPC_FRAME_BYTES + 1`), exponential backoff on transient errors, graceful `JoinSet` drain on shutdown.
- **Coordinator (`controller.rs`):**
  - 1-second tick loop emitting `TrafficTick` (with `session`/`today`/`month` totals), detecting profile transitions (without clobbering persisted `Paused`/WU settings on tick #1), checking quotas, recording 5-min/hourly/daily buckets, pruning `activity_logs` hourly (`10,000` cap), and checking `scan_newly_installed_candidates` every **20 ticks** (baseline captured after initial scan so existing apps never spam).
  - `DismissAskToConnect` removes prompts cleanly; `pending_prompts` enforces 10-min TTL & 64-entry cap.
  - `update_settings` executes atomically under `op_lock` with single WFP reapply.
  - Enforces `is_system_critical` across `set_family_rule`, `set_executable_rule` (including `Inherit` under a blocked family), and `add_manual_app`.
- **Logging (`logging.rs`):** `<data_dir>\logs\service.log` with 5 MiB size-based rotation (`service.log.1`).
- **Shutdown:** Requests shutdown, joins initial scan thread, flushes final usage deltas, clears `WinDivert` rules, and removes WFP filters.

---

## 9. Tauri Desktop Host (`src-tauri`)

### All 19 Tauri Commands (`src-tauri/src/main.rs`)
| Command | Purpose |
| :--- | :--- |
| `ipc_request` | Forwards `IpcRequest` over Named Pipe with method-tuned timeouts (6s/15s/20s) |
| `get_host_status` | Autostart + service binary/SCM diagnostics + pipe connection state |
| `trigger_service_action` | Elevated `start` / `install_and_start` / `console_dev` / `uninstall` / `full_uninstall_app` |
| `sync_ui_tray_preferences` | Syncs tray locale, mode, and WU block state |
| `set_windows_autostart` | Enables/disables `--minimized` autostart |
| `get_pending_alerts` | Returns queued Ask-to-Connect & Quota alert payloads |
| `resolve_ask_to_connect` | Sends decision to service & updates alert popup |
| `resolve_quota_alert` | Sends Cut/Continue decision to service & updates alert popup |
| `dismiss_alert_popup` | Clears popup AND sends `DismissAskToConnect` to service for each prompt |
| `preview_alert_popup` | Triggers synthetic Ask/Quota preview popup |
| `show_main_dashboard` | Closes splash, reveals & focuses `main` window |
| `finish_splash` | Marks splash finished and shows main window (unless `--minimized`) |
| `check_for_app_update` | Checks GitHub Releases API latest version & caches trusted metadata in Rust |
| `download_and_install_update` | Fail-closed download + SHA-256 check + elevated `/P /UPDATE /R` launch |
| `apply_global_shortcuts` | Registers global Windows hotkeys (`Ctrl+Alt+N` / `U` / `W`) |
| `get_global_shortcuts_status` | Returns active hotkey registration status |
| `get_app_version` | Returns `env!("CARGO_PKG_VERSION")` (`"2.0.2"`) |
| `open_path_in_explorer` | Validates canonical absolute existing path & launches `%SystemRoot%\explorer.exe` |
| `sync_taskbar_widget_settings` | Applies `TaskbarWidgetConfig` to the native Win32 widget & tray check |

### Native Win32 Taskbar Traffic Widget (`src-tauri/src/taskbar_widget.rs`)
- Pure Win32 layered, topmost, no-activate tool window (`WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE`, `WS_POPUP`) on its own thread — **<1 MB RAM, 0 WebView2 overhead**.
- **Optional (default `false` in `v2.0.1`):** when disabled, all `WinEvent` hooks and the watchdog timer are **completely torn down** (0% CPU).
- **Double-buffered per-pixel-alpha GDI (`Segoe UI`)**: DPI-scaled, crisp `↑:` / `↓:` speeds + optional `Today:`/`Session:`/`Month:` total (AR/EN), auto-adapts to `SystemUsesLightTheme`.
- **Auto-Hide & Z-Order Engine (`v2.0.1`):**
  - `is_taskbar_revealed(shell_rect, mon_rect)` checks actual monitor overlap (≥75% of taskbar thickness) — fixes Windows 10/11 keeping `IsWindowVisible(Shell_TrayWnd) == TRUE` while auto-hidden at a 2px edge sliver.
  - Scoped out-of-context `WinEvent` hooks (`EVENT_SYSTEM_FOREGROUND`, plus `EVENT_OBJECT_SHOW/HIDE` and `EVENT_OBJECT_LOCATIONCHANGE` strictly scoped to the taskbar's `pid`/`tid`) coalesced via `WM_APP_SHELL_EVENT`, backed by a lightweight `120ms` watchdog.
  - `ensure_widget_above_shell` places the widget strictly **right above `Shell_TrayWnd`** (using `GetWindow(shell_hwnd, GW_HWNDPREV)` when topmost so Start Menu / Tray Overflow / Action Center stay above it, with `HWND_TOPMOST` fallback).
  - `should_hide_for_fullscreen` checks Z-order against `Shell_TrayWnd` so maximized/frameless windows behind the taskbar never hide it, and bringing the taskbar up over fullscreen apps immediately shows it.
- **Interactions:** Left-click → open dashboard; double-click → open Analytics (`netlock://open-analytics`); drag (>5px) → adjust offset & emit `netlock://taskbar-widget-changed`; right-click → native popup menu (Open Dashboard, Today/Session/Month, Toggle Show Total, Reset Position, Hide Widget).

### Other Host Modules
- **`updater.rs`:** Strict allowlist (`github.com/Ammar-AR7/NetLock/` + 3 release asset CDN hosts), redirect re-validation (`WINHTTP_OPTION_URL`), Rust-side cached metadata validation, **fail-closed SHA-256 verification** before `runas`, `CARGO_PKG_VERSION` `User-Agent`, 4096-char URL extra buffer, 64-bit `Content-Length`, temp-file cleanup on errors.
- **`alerts.rs`:** 492×368 logical px popup positioned against `work_area()`, fresh snapshot on delayed emit.
- **`shortcuts.rs`:** `GetMessageW > 0` check, preserves `MonitorOnly` on pause toggle, 15s RPC timeout, joins worker thread on shutdown.
- **`tray.rs`:** Distinct `MonitorOnly` vs `Paused` labels, "Toggle Taskbar Widget" item (no redundant `tray-action` race emit).
- **`single_instance.rs`:** `Local\NetLockDesktopSingleInstanceMutex` + `\\.\pipe\NetLockUiActivate` with `reject_remote_clients(true)` and 2s read timeout.
- **`service_manager.rs`:** Release builds never search `cwd`/ancestor `target\` dirs before `runas`; full `%SystemRoot%\System32\sc.exe` path; fixes double-UAC race on `FullUninstallApp`.

---

## 10. Frontend Architecture (`src/`)

- **Stack:** React 19, TypeScript 5.9 (`strict: true`), Vite 8, Tailwind CSS 3, TanStack Router & Query v5, Zustand 5, `lucide-react`.
- **Multi-window single bundle (`src/main.tsx`):** `?view=splash`, `?view=alert`, or main hash router (`/` Dashboard, `/discovery`, `/profiles`, `/analytics`, `/settings`, `/guide`).
- **Performance & Lazy Loading (`v2.0.0`):**
  - All 6 routes use `React.lazy` + `<Suspense>` with intent preloading; `vite.config.ts` splits `vendor-react`, `vendor-tanstack`, and `vendor-icons`.
  - `useSnapshotQuery` fetches `get_snapshot_lite`; icons load lazily on scroll via `useLazyAppIcon` (shared `IntersectionObserver`, 50ms micro-batch queue).
  - `useTelemetryStore` pre-indexes `appsById` & `appsByPath` per tick; `AppTreeTable` (40 families/batch) and `DiscoveryPage` (50 items/batch) render progressively with `React.memo`.
  - `AnalyticsPage` isolates `LiveThroughputCard`, `TopConsumersCard`, and `ActiveInterfacesCard`; `GlobalControlBar` isolates live speed & network badge components.
- **Smart Search (`v2.0.1`):**
  - `scoreSearchMatch` ranks exact/stem matches (100) → prefix (85) → token prefix (70) → name substring (45) → path (25) → publisher (10) so e.g. searching `gh` puts `gh.exe` first ahead of `briGHtness` / `DialoGHost`.
  - Inside matching families, **only matching children** display by default (with `X / Y matching` badge and optional `Show other non-matching items` toggle).
  - Families remain **freely collapsible** (individually or via Expand/Collapse All) even while searching (`searchExpandOverrides`, reset on query change).
- **Dismissible Engine Error Banner (`v2.0.1`):** `ServiceStatusBanner` offers an `X` dismiss button (when WFP filters are active) and collapses technical error text inside a scrollable selectable box (`max-h-32 overflow-y-auto`).
- **New-App-Installed Alerts (`AlertPopupApp.tsx`):** Emerald/sky banner for `is_new_install || reason === 'new_install'`, selectable full path, **Open Folder** (`openPathInExplorer`), and **Copy Path**. Cross-window theme/language sync via `storage` event.
- **i18n (`src/core/i18n/translations.ts`):** Full AR/EN parity enforced by `en satisfies Record<keyof typeof ar, string>`.
- **Theming (`palette.ts`, `useUIStore.ts`):** 6 presets, custom HSV `ColorPickerPopover`, live WCAG contrast calibration, distinct `--primary-hover`.

---

## 11. Security Model & Guardrail Invariants

1. **Pre-VPN Enforcement:** WFP sublayer weight `65525` runs before tunnel encapsulation.
2. **Fail-Closed Shared Runtimes:** A shared runtime with `pid_conflict_with_blocked_parent == true` is **never** added to `scoped_allow_exes`.
3. **No Blanket System/WU Permits:** `wfp.rs` forbids weight-8/9 permits for `svchost.exe` or blocked Windows Update binaries; `controller.rs` protects `is_system_critical` across family rules, exe rules (including `Inherit` under a blocked family), and `add_manual_app`.
4. **Hardened IPC Pipe:** SDDL restricts non-elevated access to Interactive Users without `FILE_CREATE_PIPE_INSTANCE`, rejects remote clients, caps concurrency at 16, and bounds frame reads to `MAX_IPC_FRAME_BYTES + 1`.
5. **Fail-Closed Auto-Updater:** Strict repo/CDN allowlist, URL delimiter splitting (`/`, `?`, `#`, `\`), redirect target re-validation, Rust-side cached release check, and mandatory SHA-256 verification before `ShellExecuteW("runas")`.
6. **Privilege Hygiene:** Full `%SystemRoot%\System32\*.exe` paths for privileged spawns; release builds never load `WinDivert.dll` or `netlock-service.exe` from `cwd` or ancestor `target\` dirs; `AppxManifest.xml` rejects `..`/rooted paths and caps file reads.
7. **Explorer Path Safety:** `open_path_in_explorer` canonicalizes and validates absolute existing paths before invoking `%SystemRoot%\explorer.exe`.

---

## 12. Installer (`NSIS`) & PowerShell Scripts

- **`src-tauri/nsis/installer.nsi`:** Customized Tauri NSIS template supporting seamless in-place upgrades (`$UpdateMode = 1`, localized Arabic upgrade text), `/P /UPDATE /R /ARGS` flags used by the auto-updater.
  - **CRITICAL:** Must be saved **UTF-8 WITHOUT BOM** — Tauri's bundler prepends a UTF-8 BOM when generating `target/release/nsis/x64/installer.nsi`, so a BOM in the template creates a double BOM and breaks `makensis` with `Invalid command: "\uFEFFUnicode"`.
- **`src-tauri/nsis/hooks.nsh`:** Uses full `$SYSDIR\taskkill.exe` and `$SYSDIR\sc.exe` paths. On `$UpdateMode = 1`, stops services cleanly for in-place upgrade; on full uninstall, removes `NetLockService`, `WinDivert`, and `WinDivert1.4`. Surfaces non-zero `--install --start` exit codes.
- **`scripts/`:**
  - `install-service.ps1` — builds/copies service + WinDivert with `icacls` hardening (`SY`/`BA` Full, `IU`/`Users` Read & Execute).
  - `setup-windivert.ps1` — downloads WinDivert 2.2.2 with checksum & Authenticode verification.
  - `uninstall-service.ps1` — stops/deletes service and WinDivert drivers cleanly.

---

## 13. Build, Test, Package & Release Runbook

### Prerequisites (Windows x64)
- Rust stable MSVC (`cargo`, `rustc`)
- Node.js 20+ (`npm`, `npx`)
- `@tauri-apps/cli` (already installed in `node_modules\.bin\tauri.cmd`; automatically downloads `NSIS 3.11` & `nsis_tauri_utils.dll` on first release bundle)
- Git + GitHub CLI (`gh`) for PR/Release automation

### Everyday Verification Commands
```powershell
# Workspace unit & integration tests (domain, ipc, data, engine, service)
cargo test --workspace --offline

# Tauri desktop host tests
cargo test --manifest-path src-tauri\Cargo.toml --offline

# Frontend TypeScript check & production build
npx tsc --noEmit
npm run build
```

### Official Release Build
```powershell
# 1. Build optimized Windows Service binary (LTO, opt-level="z", stripped)
cargo build --release --package netlock-service --offline
Copy-Item target\release\netlock-service.exe src-tauri\resources\netlock-service.exe -Force

# 2. Build Tauri desktop app & NSIS installer
.\node_modules\.bin\tauri.cmd build --ignore-version-mismatches -- --offline

# 3. Copy installer to repo-root convenience path & compute SHA-256
Copy-Item target\release\bundle\nsis\NetLock_<VERSION>_x64-setup.exe NetLock_Setup.exe -Force
(Get-FileHash NetLock_Setup.exe -Algorithm SHA256).Hash.ToLower()
```

### GitHub Release Notes
- `main` branch protection requires a PR with `required_approving_review_count: 1` and `enforce_admins: true`.
- Always push a `release/vX.Y.Z` branch + annotated tag `vX.Y.Z`, open a PR with `gh pr create`, merge with `--merge` (preserving exact tag SHA), and publish **both** `NetLock_Setup.exe` **and** `NetLock_Setup.exe.sha256` to the GitHub Release (required by the v2.0.0+ fail-closed auto-updater).
- If NetLock's own `WhitelistGuard` is active after installing a new CLI (like `gh.exe`), allow `C:\Program Files\GitHub CLI\gh.exe` in NetLock first.

---

## 14. Version Bump Checklist

When bumping to `X.Y.Z`, update all 7 locations (every other crate inherits via `version.workspace = true`, and `installer.nsi`, `controller.rs`, and `updater.rs` read the version dynamically):

1. `Cargo.toml` — `[workspace.package].version`
2. `src-tauri/Cargo.toml` — `[package].version`
3. `src-tauri/tauri.conf.json` — `"version"`
4. `package.json` — `"version"`
5. `src/core/ipc/client.ts` — `fetchAppVersion()` browser-preview fallback
6. `src/pages/SettingsPage.tsx` — initial `appVersion` state fallback
7. `README.md` — release badge, download links, installer filename, changelog bullets

Also bump `PROTOCOL_VERSION` in `crates/netlock-ipc/src/lib.rs` only on breaking IPC changes, and add a non-destructive migration in `crates/netlock-data/src/schema.rs` when changing SQLite tables.

---

## 15. Known Non-Blocking Follow-Ups & Gotchas

- **Stale `NetBlock` build caches:** If a repo folder is ever moved/renamed from an older path, delete `E:\Projects\Desktop\NetLock\target` so `tauri` build scripts don't reference the old path.
- **`src-tauri/nsis/installer.nsi` BOM:** Keep UTF-8 **without** BOM (see §12).
- **Benign build notices:** `tauri-build` logs a deprecation notice for `STATIC_VCRUNTIME` (can migrate to `build.windows.staticVCRuntime` in `tauri.conf.json`), and `--ignore-version-mismatches` is used because `tauri 2.12.3` / `@tauri-apps/api 2.11.1` minor versions differ slightly.
- **Unused minor helpers:** `SystemTrafficMonitor::session_totals()` (`etw_traffic.rs`) is currently unused (`controller.rs` computes session totals directly from adapter deltas); `TaskbarWidgetConfig.theme` is carried through IPC while the native widget follows Windows' `SystemUsesLightTheme` automatically.
- **Webfonts:** `Cairo`/`Tajawal`/`Almarai`/`JetBrains Mono` are referenced in CSS/font picker; local font files are not bundled (falls back gracefully to installed system fonts / `Segoe UI`).
- **Large files to keep modular:** `app_discovery.rs` (~137 KB), `controller.rs` (~99 KB), `taskbar_widget.rs` (~81 KB), and `SettingsPage.tsx` are good candidates for splitting in future refactors.

---

## 16. Release History

| Version | Highlights |
| :--- | :--- |
| **`v2.1.6`** | Fixed GUI hang after Sleep/Hibernate: added 15s idle read timeout to `spawn_event_subscriber` (`ipc_client.rs`) to auto-reconnect stalled Named Pipes on resume; added `try_terminate_hung_existing_window` (`SendMessageTimeoutW` + `SMTO_ABORTIFHUNG`) in `single_instance.rs` so relaunching NetLock cleanly replaces a stuck UI PID without touching `netlock-service.exe`; handled `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`) in `taskbar_widget.rs` to re-anchor and repaint after resume. |
| **`v2.1.5`** | Added ISP-grade unattributed physical NIC accounting (`record_unattributed_history_delta` -> `__netlock_system_unattributed__` in `traffic_history`, rendered as `System / VM / Hotspot` in `AnalyticsPage.tsx`): captures VMware Bridged/NAT, Hyper-V, WSL2, Mobile Hotspot/ICS, `PID 4` kernel downloads, and ETW burst drops; excluded virtual adapters from `accumulate_net_deltas` to prevent double-counting; unified totals and live bps to `max(physical_nic, etw_apps)` with 100% parity between the taskbar widget, `AnalyticsPage`, and Monthly Calendar. |
| **`v2.1.4`** | Fixed taskbar widget offline auto-hide by excluding virtual/hypervisor/APIPA Ethernet adapters (VMware/VMnet, Hyper-V `vEthernet`, VirtualBox, Bluetooth, `169.254.*`) via `is_physical_online_adapter`; added `taskbar_widget_auto_hide_offline` toggle in Settings (default `true`); tightened `AnalyticsPage` `nowTick` (`30s` → `5s`) and `useUsageSummaryQuery` polling (`10s` → `5s`) to keep charts aligned with the 1s widget. |
| **`v2.1.3`** | Unified Session/Today/Month totals and live throughput across the taskbar speed widget, `AnalyticsPage`, and `UsageCalendarView`: `apply_usage_totals_delta` now accumulates strictly ETW per-app deltas (`app_delta`, matching `traffic_history`) instead of raw NIC bytes (eliminating 30+ MB overhead drift); `build_traffic_snapshot` and `useTelemetryStore` derive total live bps from ETW app rates gated on a connected physical Wi-Fi/Ethernet/Mobile adapter; added `taskbar_widget_network_profile_id` (`all` / `auto` / saved profile ID) selector in Settings to filter the taskbar widget total by network profile with instant SQLite reload. |
| **`v2.1.2`** | Auto-hid the taskbar speed widget when offline (no connected Wi-Fi/Ethernet/Mobile adapter) and restored it automatically on reconnect; added network profile filtering (`All Networks`, `Auto / Active Network`, and every saved profile) + month navigation to the independent Monthly Usage Calendar View; fixed `AppUsageInspectorModal` Rules-of-Hooks crash (`useMemo` moved above early return); hardened NSIS passive upgrade hooks and relaunch (`ClearErrors`, `$R1`, `Sleep 500`, fallback `Exec`, removed `/T` from `taskkill /IM netlock.exe`). |
| **`v2.1.1`** | Fixed UI close/quit reliability (`CloseRequested` honors `IS_QUITTING` and dispatches `hide()` cleanly on next event-loop tick; tray `quit_app` immediately hides windows with a 2.5s exit watchdog so the UI never stays stuck); split `SettingsPage.tsx` into 5 organized tabs with auto-tour sync; added hover `FeatureTooltip` explanations across Settings & Advanced Rules; fixed `AppUsageInspectorModal.tsx` to a fixed viewport frame with pinned header/KPIs/chart and searchable scrollable executable list; enabled blocking non-critical `Windows System` items via `skip_critical: true` while keeping `is_system_critical` OS auth binaries safely allowed. |
| **`v2.1.0`** | Fixed `Minified React error #185` in `AppUsageInspectorModal.tsx`; guarded `Windows System` (`is_system_critical`) family toggle against raw `immutable_guardrail` errors; added `Optimistic UI` updates for Allow/Block and reduced redundant `WhitelistGuard` WFP filters for non-network-capable executables. **Phase 1:** Timed Allow (`5m`/`15m`/`1h` auto-expiry), JSON Backup Export/Import with preview, Monthly Usage Calendar View, Taskbar Widget formatting (`KB/s`/`Kb/s`, fixed unit, fixed width, horizontal/vertical) + safe User-Mode CPU%/RAM% (`GetSystemTimes` + `GlobalMemoryStatusEx`). **Phase 2:** Live Dropped-Packets Inspector, Custom IP/CIDR/Port/Protocol rules (`wfp.rs` + SQLite v5), Signed Publisher/Folder Auto-Rules, Opt-in Windows Telemetry Blocklist. **Phase 3:** Inline mini sparkline bar, Multi-Monitor taskbar fallback (`Shell_SecondaryTrayWnd`), Floating Desktop Mode, and Click-Through (`WS_EX_TRANSPARENT`). |
| **`v2.0.2`** | Fixed **«Not Responding»** deadlocks and hangs (especially when toggling the taskbar speed widget): moved tray menu handles to main-thread-only `thread_local! MAIN_TRAY_HANDLES` with coalesced fire-and-forget updates, diffed labels/tooltips, and async cached autostart (`tray.rs`); eliminated `shortcuts.rs` hotkey `rx.recv()` deadlock with `shutdown()`; fixed `taskbar_widget.rs` `wnd_proc` re-entrancy UB/UAF (`Rc<RefCell<_>>` + refcount/destroy guards), dropped `SHARED` locks before cross-thread calls, and normalized `theme`; converted blocking Tauri commands and alert popup sync to async/`spawn_blocking` (`main.rs`, `alerts.rs`) with fresh snapshots under `POPUP_WINDOW_LOCK`; removed redundant frontend `syncTrayPreferences` cascade and deduplicated `syncTaskbarWidgetSettings` (`useNetLockData.ts`, `AppShell.tsx`, `SettingsPage.tsx`); bounded `netsh.exe` (`10s` + `Stdio::null()`), WinDivert `shutdown_and_close` (`3s`/`250ms` + deferred reap), and `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL`). |
| **`v2.0.1`** | Taskbar widget made **optional (default off)**; fixed Windows 10/11 auto-hide detection (`is_taskbar_revealed`), WinEvent + watchdog Z-order pinning above `Shell_TrayWnd`, and Z-order-aware fullscreen hide; suppressed stale missing-path WFP errors (`0x2`/`0x3`/etc.); made `ServiceStatusBanner` dismissible with collapsed scrollable technical details; upgraded Dashboard search (exact-match ranking, matching-children-only view, collapsible families while searching). |
| **`v2.0.0`** | Route & icon lazy loading (`React.lazy`, `get_snapshot_lite`, `get_app_icons`, `IntersectionObserver`), progressive lists, indexed telemetry (`appsById`), Native Win32 Taskbar Traffic Monitor Widget, instant New-App-Installed alerts + Open Folder + UDP outbound detection, fail-closed GitHub updater, hardened Named Pipe ACLs, fail-closed `SharedRuntime` conflict fix, `SC_MANAGER_CONNECT` upgrade fix, monthly quota rollover fix, schema v4 non-destructive path normalization, `PROTOCOL_VERSION = 2`. |
| **`v1.0.4`** | Seamless in-place NSIS upgrade, direct GitHub auto-updater, customizable global shortcuts, interactive 14-step Spotlight Tour. |
| **`v1.0.3`** | Zero-hang `ColorPickerPopover`, live running filter, `Windows System` consolidation, app dedup, PE network filter, Priority badges, Top Consumers profile filter. |
| **`v1.0.2`** | Persisted usage carryover across updates & Top Consumers icons/scroll. |
| **`v1.0.1`** | Instant `SettingsChanged` auto-switch sync & non-blocking WU restore. |
| **`v1.0.0`** | Initial release: WFP/ETW/WinDivert engine, Process Lineage v2, UWP discovery, scoped runtimes, bilingual AR/EN UI. |
