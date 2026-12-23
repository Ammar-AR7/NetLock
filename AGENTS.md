# AGENTS.md — NetLock AI & Contributor Quick Guide

Read this first before making any change in `E:\Projects\Desktop\NetLock`. For full architecture, IPC contracts, SQLite schema, and release details, see [`DOCUMENTATION.md`](DOCUMENTATION.md).

## 1. Project Snapshot
- **Product:** NetLock — bilingual (Arabic RTL / English LTR) Windows 10/11 x64 WFP firewall, ETW traffic monitor, WinDivert speed limiter, and network-profile automation console.
- **Current Version:** `2.1.2` (`PROTOCOL_VERSION = 2`, SQLite `schema_migrations = 5`).
- **Two Cargo graphs:** Root workspace (`crates/netlock-{domain,ipc,data,engine,service}`) + standalone `src-tauri/` (excluded from root workspace; has its own `Cargo.lock`).
- **Frontend:** React 19 + TypeScript (`strict: true`) + Vite 8 + Tailwind 3 + TanStack Router/Query + Zustand.

## 2. Hard Invariants (Never Break These)
1. **Security / Fail-Closed Rules:**
   - Never add a `SharedRuntime` to `scoped_allow_exes` when `pid_conflict_with_blocked_parent == true` (`crates/netlock-engine/src/app_discovery.rs`).
   - Never emit weight-8/9 WFP permits for `svchost.exe` or blocked Windows Update binaries (`crates/netlock-engine/src/wfp.rs`).
   - Keep `is_system_critical` guards across `set_family_rule`, `set_executable_rule` (including `Inherit` under a blocked family), and `add_manual_app` (`crates/netlock-service/src/controller.rs`).
   - Never weaken `PIPE_SDDL` (`D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)`), `.reject_remote_clients(true)`, or bounded frame reading (`pipe_server.rs`, `ipc_client.rs`).
   - Never bypass SHA-256 verification or URL/redirect allowlisting in `src-tauri/src/updater.rs`.
   - Use full `%SystemRoot%\System32\*.exe` paths for privileged spawns; never load `WinDivert.dll` or `netlock-service.exe` from `cwd` in release builds.
2. **UI & Performance:**
   - Keep all 6 pages lazy-loaded via `React.lazy` in `src/router.tsx`.
   - Keep `get_snapshot_lite` + `useLazyAppIcon` (`src/core/query/useNetLockData.ts`) — do not re-embed base64 icons in `AppTreeUpdated` or initial snapshot.
   - Do not subscribe to the full `useTelemetryStore((s) => s.apps)` array inside row/page roots — use `selectAppTrafficStats` / `appsById` + `React.memo`.
   - Keep `src/core/i18n/translations.ts` AR/EN parity (`en satisfies Record<keyof typeof ar, string>`).
   - Keep `taskbar_widget_enabled` default `false` (optional opt-in).
3. **NSIS / Build Gotchas:**
   - `src-tauri/nsis/installer.nsi` MUST stay **UTF-8 WITHOUT BOM** (Tauri adds a BOM during generation; a second BOM breaks `makensis`).
   - When adding fields to `AppSettings` or IPC payloads, always annotate with `#[serde(default)]` to preserve backwards compatibility.
   - Update `DOCUMENTATION.md` if you change IPC variants, DB schema, guardrails, or Tauri commands.

## 3. Where to Look for Common Tasks
| Task | Primary Files |
| :--- | :--- |
| Domain models, guardrails, defaults | `crates/netlock-domain/src/{models,ports,error}.rs` |
| Named Pipe IPC contract | `crates/netlock-ipc/src/lib.rs`, `src/types/ipc.ts`, `src/core/ipc/client.ts` |
| SQLite tables, migrations, rollovers | `crates/netlock-data/src/{schema,store,sqlite}.rs` |
| WFP filters & missing-path handling | `crates/netlock-engine/src/wfp.rs` |
| ETW capture, TCP/UDP outbound detection | `crates/netlock-engine/src/etw_traffic.rs` |
| WinDivert throttling & handle lifecycle | `crates/netlock-engine/src/speed_limiter.rs` |
| Windows Update service snapshots/restore | `crates/netlock-engine/src/update_blocker.rs` |
| Wi-Fi SSID / adapter scoring | `crates/netlock-engine/src/network_profiles.rs` |
| Discovery, Lineage v2, fast install scan | `crates/netlock-engine/src/app_discovery.rs` |
| Service runtime, quotas, new-install alerts | `crates/netlock-service/src/{main,controller,pipe_server,scm,logging}.rs` |
| Native Win32 taskbar widget (auto-hide/Z-order) | `src-tauri/src/taskbar_widget.rs` |
| Tauri commands, tray, shortcuts, alerts | `src-tauri/src/{main,tray,shortcuts,alerts,ipc_client,service_manager,single_instance,updater}.rs` |
| Dashboard search & tree table | `src/pages/DashboardPage.tsx`, `src/components/dashboard/AppTreeTable.tsx` |
| Engine error banner | `src/components/layout/ServiceStatusBanner.tsx` |
| Translations & theme palette | `src/core/i18n/translations.ts`, `src/core/theme/palette.ts`, `src/core/store/useUIStore.ts` |

## 4. Exact Verification & Release Commands (Windows PowerShell)
```powershell
# Tests & typecheck
cargo test --workspace --offline
cargo test --manifest-path src-tauri\Cargo.toml --offline
npx tsc --noEmit
npm run build

# Official release build
cargo build --release --package netlock-service --offline
Copy-Item target\release\netlock-service.exe src-tauri\resources\netlock-service.exe -Force
.\node_modules\.bin\tauri.cmd build --ignore-version-mismatches -- --offline
Copy-Item target\release\bundle\nsis\NetLock_<VERSION>_x64-setup.exe NetLock_Setup.exe -Force
```

## 5. Version Bump Locations
Update all 7 together: `Cargo.toml`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, `package.json`, `src/core/ipc/client.ts` (`fetchAppVersion` fallback), `src/pages/SettingsPage.tsx` (`appVersion` fallback), and `README.md`.

## 6. Repo Rules & Environment Notes
- Branch `main` is protected on GitHub (`required_approving_review_count: 1`, `enforce_admins: true`); ship via `release/vX.Y.Z` PR and merge commit matching tag `vX.Y.Z`.
- Always upload **both** `NetLock_Setup.exe` and `NetLock_Setup.exe.sha256` to GitHub Releases (required by the fail-closed auto-updater).
- If `E:\Projects\Desktop\NetLock\target` fails inside `tauri` build scripts referencing an old path, delete `E:\Projects\Desktop\NetLock\target` for a clean rebuild.
- Never modify files outside `E:\Projects\Desktop\NetLock` unless explicitly requested.
