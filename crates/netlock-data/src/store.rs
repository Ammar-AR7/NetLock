use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use netlock_domain::{
    ActivityEventKind, ActivityLogEntry, AppExecutable, AppFamily, AppGroupingReason,
    AppPeriodUsage, AppSettings, AppTrafficStats, AutoRuleMatchKind, CustomRule,
    CustomRuleDirection, CustomRuleProtocol, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID, DiscoverySource,
    DomainError, DomainResult, FirewallMode, HistoryGranularity, NetworkProfile, ProcessRole,
    PublisherAutoRule, QuotaPeriod, RuleAction, RuleRepository, SettingsRepository, SpeedLimitRule,
    TrafficHistoryBucket, TrafficPriority, TrafficRepository, UpdateSnapshotRepository,
    UsageSummaryPayload, WuServiceSnapshot, normalize_windows_path,
};
use parking_lot::Mutex;
use serde::Serialize;

use crate::schema;
use crate::sqlite::{SqlParam, SqliteDb};

const SETTINGS_KEY: &str = "global_settings";

/// Thread-safe SQLite repository backed by Windows built-in `winsqlite3.dll`.
pub struct SqliteStore {
    db: Mutex<SqliteDb>,
    needs_v2_rescan: AtomicBool,
}

impl SqliteStore {
    pub fn open_file(path: &Path) -> DomainResult<Self> {
        let db = SqliteDb::open_file(path)?;
        Self::init(db)
    }

    pub fn open_in_memory() -> DomainResult<Self> {
        let db = SqliteDb::open_in_memory()?;
        Self::init(db)
    }

    /// Initializes a `SqliteStore` on an already-opened handle (used by tests simulating legacy upgrades).
    pub fn from_db(db: SqliteDb) -> DomainResult<Self> {
        Self::init(db)
    }

    fn init(db: SqliteDb) -> DomainResult<Self> {
        let migrated_v2 = schema::migrate(&db)?;
        let store = Self {
            db: Mutex::new(db),
            needs_v2_rescan: AtomicBool::new(migrated_v2),
        };
        store.ensure_default_seeds()?;
        Ok(store)
    }

    pub fn take_v2_rescan_needed(&self) -> bool {
        self.needs_v2_rescan.swap(false, Ordering::AcqRel)
    }

    pub fn load_preserved_overrides(&self) -> DomainResult<HashMap<String, (RuleAction, SpeedLimitRule)>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT exe_path, action, download_kbps, upload_kbps, priority FROM preserved_rule_overrides",
        )?;
        let mut out = HashMap::new();
        while stmt.step_row()? {
            let exe_path = normalize_windows_path(&stmt.col_str(0)?);
            let action: RuleAction = from_enum_str(&stmt.col_str(1)?)?;
            let speed_limit = SpeedLimitRule {
                download_kbps: stmt.col_opt_i64(2)?.map(|v| v.max(0) as u64),
                upload_kbps: stmt.col_opt_i64(3)?.map(|v| v.max(0) as u64),
                priority: from_enum_str(&stmt.col_str(4)?)?,
            };
            out.insert(exe_path, (action, speed_limit));
        }
        Ok(out)
    }

    pub fn delete_preserved_overrides(&self, exe_paths: &[String]) -> DomainResult<()> {
        if exe_paths.is_empty() {
            return Ok(());
        }
        let db = self.db.lock();
        db.transaction(|conn| {
            for p in exe_paths {
                let norm = normalize_windows_path(p);
                conn.execute(
                    "DELETE FROM preserved_rule_overrides WHERE exe_path = ?1",
                    &[SqlParam::from(&norm)],
                )?;
            }
            Ok(())
        })
    }

    /// Removes empty `app_families` rows that no longer own any `app_executables`.
    pub fn prune_orphaned_families(&self) -> DomainResult<usize> {
        let db = self.db.lock();
        let mut count_stmt = db.prepare(
            "SELECT COUNT(*) FROM app_families f
             WHERE NOT EXISTS (SELECT 1 FROM app_executables e WHERE e.family_id = f.id)",
        )?;
        let stale_count = if count_stmt.step_row()? {
            count_stmt.col_i64(0)?.max(0) as usize
        } else {
            0
        };
        drop(count_stmt);
        if stale_count > 0 {
            db.execute(
                "DELETE FROM app_families
                 WHERE NOT EXISTS (SELECT 1 FROM app_executables e WHERE e.family_id = app_families.id)",
                &[],
            )?;
        }
        Ok(stale_count)
    }

    fn ensure_default_seeds(&self) -> DomainResult<()> {
        if self
            .get_network_profile(DEFAULT_UNKNOWN_NETWORK_PROFILE_ID)?
            .is_none()
        {
            self.upsert_network_profile(&NetworkProfile::default_unknown_policy())?;
        }
        let db = self.db.lock();
        let mut stmt = db.prepare("SELECT value_json FROM app_settings WHERE key = ?1")?;
        stmt.bind_all(&[SqlParam::from(SETTINGS_KEY)])?;
        if !stmt.step_row()? {
            drop(stmt);
            let defaults = AppSettings::default();
            let raw = serde_json::to_string(&defaults)
                .map_err(|e| DomainError::Repository(format!("serialize default settings: {e}")))?;
            db.execute(
                "INSERT INTO app_settings(key, value_json) VALUES (?1, ?2)",
                &[SqlParam::from(SETTINGS_KEY), SqlParam::from(&raw)],
            )?;
        }
        Ok(())
    }

    /// Adds transmitted bytes to a network profile's daily & monthly counters, rolling over keys automatically.
    /// When `bytes_delta == 0`, still evaluates day/month rollover and resets expired quota cuts/snoozes.
    pub fn record_network_bytes(
        &self,
        profile_id: &str,
        bytes_delta: u64,
        now: DateTime<Utc>,
    ) -> DomainResult<Option<NetworkProfile>> {
        let day_key = now.format("%Y-%m-%d").to_string();
        let month_key = now.format("%Y-%m").to_string();

        let db = self.db.lock();
        db.transaction(|conn| {
            let mut stmt = conn.prepare(
                "SELECT quota_period, quota_day_key, quota_month_key, bytes_used_today, bytes_used_month
                 FROM network_profiles WHERE id = ?1",
            )?;
            stmt.bind_all(&[SqlParam::from(profile_id)])?;
            if !stmt.step_row()? {
                return Ok(None);
            }
            let period: QuotaPeriod = from_enum_str(&stmt.col_str(0)?)?;
            let prev_day = stmt.col_str(1)?;
            let prev_month = stmt.col_str(2)?;
            let prev_today = stmt.col_i64(3)?.max(0) as u64;
            let prev_mon = stmt.col_i64(4)?.max(0) as u64;
            drop(stmt);

            let day_rolled = prev_day != day_key;
            let month_rolled = prev_month != month_key;

            if bytes_delta == 0 && !day_rolled && !month_rolled {
                return Self::read_network_profile_conn(conn, profile_id);
            }

            let new_today = if day_rolled {
                bytes_delta
            } else {
                prev_today.saturating_add(bytes_delta)
            };
            let new_month = if month_rolled {
                bytes_delta
            } else {
                prev_mon.saturating_add(bytes_delta)
            };
            let reset_quota_state = (day_rolled && period == QuotaPeriod::Daily)
                || (month_rolled && period == QuotaPeriod::Monthly);

            if reset_quota_state {
                conn.execute(
                    "UPDATE network_profiles
                     SET bytes_used_today = ?2, bytes_used_month = ?3,
                         quota_day_key = ?4, quota_month_key = ?5,
                         quota_cut_active = 0, quota_continued_until = NULL
                     WHERE id = ?1",
                    &[
                        SqlParam::from(profile_id),
                        SqlParam::from(new_today),
                        SqlParam::from(new_month),
                        SqlParam::from(&day_key),
                        SqlParam::from(&month_key),
                    ],
                )?;
            } else {
                conn.execute(
                    "UPDATE network_profiles
                     SET bytes_used_today = ?2, bytes_used_month = ?3,
                         quota_day_key = ?4, quota_month_key = ?5
                     WHERE id = ?1",
                    &[
                        SqlParam::from(profile_id),
                        SqlParam::from(new_today),
                        SqlParam::from(new_month),
                        SqlParam::from(&day_key),
                        SqlParam::from(&month_key),
                    ],
                )?;
            }
            Self::read_network_profile_conn(conn, profile_id)
        })
    }

    /// Reads a network profile after applying any forward day/month quota rollover relative to `now`.
    pub fn get_network_profile_at(
        &self,
        profile_id: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<Option<NetworkProfile>> {
        let db = self.db.lock();
        Self::apply_forward_quota_rollover_conn(&db, Some(profile_id), now)?;
        Self::read_network_profile_conn(&db, profile_id)
    }

    /// Sums daily `traffic_history` totals for today and the current month across all apps.
    /// Returns `(today_download_bytes, today_upload_bytes, month_download_bytes, month_upload_bytes)`.
    pub fn load_profile_period_totals(
        &self,
        today_start_utc: DateTime<Utc>,
        month_start_utc: DateTime<Utc>,
    ) -> DomainResult<(u64, u64, u64, u64)> {
        self.load_profile_period_totals_filtered(today_start_utc, month_start_utc, None)
    }

    pub fn load_profile_period_totals_filtered(
        &self,
        today_start_utc: DateTime<Utc>,
        month_start_utc: DateTime<Utc>,
        network_profile_id: Option<&str>,
    ) -> DomainResult<(u64, u64, u64, u64)> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT bucket_start, upload_bytes, download_bytes
             FROM traffic_history
             WHERE granularity = 'daily'
               AND app_id IS NOT NULL
               AND (?1 IS NULL OR network_profile_id = ?1)",
        )?;
        stmt.bind_all(&[SqlParam::from(network_profile_id)])?;
        let mut today_dl = 0u64;
        let mut today_ul = 0u64;
        let mut month_dl = 0u64;
        let mut month_ul = 0u64;
        while stmt.step_row()? {
            let bucket_start_raw = stmt.col_str(0)?;
            let ul = stmt.col_i64(1)?.max(0) as u64;
            let dl = stmt.col_i64(2)?.max(0) as u64;
            if ul == 0 && dl == 0 {
                continue;
            }
            if let Ok(ts) = parse_dt(&bucket_start_raw) {
                if ts >= month_start_utc {
                    month_dl = month_dl.saturating_add(dl);
                    month_ul = month_ul.saturating_add(ul);
                }
                if ts >= today_start_utc {
                    today_dl = today_dl.saturating_add(dl);
                    today_ul = today_ul.saturating_add(ul);
                }
            }
        }
        Ok((today_dl, today_ul, month_dl, month_ul))
    }

    fn apply_forward_quota_rollover_conn(
        conn: &SqliteDb,
        profile_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> DomainResult<()> {
        let day_key = now.format("%Y-%m-%d").to_string();
        let month_key = now.format("%Y-%m").to_string();
        let sql = if profile_id.is_some() {
            "SELECT id, quota_period, quota_day_key, quota_month_key, bytes_used_today, bytes_used_month
             FROM network_profiles WHERE id = ?1"
        } else {
            "SELECT id, quota_period, quota_day_key, quota_month_key, bytes_used_today, bytes_used_month
             FROM network_profiles"
        };
        let mut stmt = conn.prepare(sql)?;
        if let Some(pid) = profile_id {
            stmt.bind_all(&[SqlParam::from(pid)])?;
        }
        let mut pending_updates = Vec::new();
        while stmt.step_row()? {
            let id = stmt.col_str(0)?;
            let period: QuotaPeriod = from_enum_str(&stmt.col_str(1)?)?;
            let prev_day = stmt.col_str(2)?;
            let prev_month = stmt.col_str(3)?;
            let prev_today = stmt.col_i64(4)?.max(0) as u64;
            let prev_mon = stmt.col_i64(5)?.max(0) as u64;

            let day_rolled = !prev_day.is_empty() && day_key.as_str() > prev_day.as_str();
            let month_rolled = !prev_month.is_empty() && month_key.as_str() > prev_month.as_str();
            if !day_rolled && !month_rolled {
                continue;
            }
            let new_today = if day_rolled { 0 } else { prev_today };
            let new_month = if month_rolled { 0 } else { prev_mon };
            let new_day_key = if day_rolled { day_key.clone() } else { prev_day };
            let new_month_key = if month_rolled { month_key.clone() } else { prev_month };
            let reset_quota_state = (day_rolled && period == QuotaPeriod::Daily)
                || (month_rolled && period == QuotaPeriod::Monthly);
            pending_updates.push((
                id,
                new_today,
                new_month,
                new_day_key,
                new_month_key,
                reset_quota_state,
            ));
        }
        drop(stmt);

        for (id, new_today, new_month, new_day_key, new_month_key, reset_quota_state) in
            pending_updates
        {
            if reset_quota_state {
                conn.execute(
                    "UPDATE network_profiles
                     SET bytes_used_today = ?2, bytes_used_month = ?3,
                         quota_day_key = ?4, quota_month_key = ?5,
                         quota_cut_active = 0, quota_continued_until = NULL
                     WHERE id = ?1",
                    &[
                        SqlParam::from(&id),
                        SqlParam::from(new_today),
                        SqlParam::from(new_month),
                        SqlParam::from(&new_day_key),
                        SqlParam::from(&new_month_key),
                    ],
                )?;
            } else {
                conn.execute(
                    "UPDATE network_profiles
                     SET bytes_used_today = ?2, bytes_used_month = ?3,
                         quota_day_key = ?4, quota_month_key = ?5
                     WHERE id = ?1",
                    &[
                        SqlParam::from(&id),
                        SqlParam::from(new_today),
                        SqlParam::from(new_month),
                        SqlParam::from(&new_day_key),
                        SqlParam::from(&new_month_key),
                    ],
                )?;
            }
        }
        Ok(())
    }

    fn read_network_profile_conn(conn: &SqliteDb, profile_id: &str) -> DomainResult<Option<NetworkProfile>> {
        let mut stmt = conn.prepare(
            "SELECT id, name, is_default_unknown_policy, adapter_guid, ssid, adapter_kind,
                    auto_switch_mode, ask_to_connect_enabled, update_block_enabled,
                    quota_enabled, quota_period, quota_limit_bytes, quota_action,
                    quota_cut_active, quota_continued_until, bytes_used_today,
                    bytes_used_month, last_connected_at
             FROM network_profiles WHERE id = ?1",
        )?;
        stmt.bind_all(&[SqlParam::from(profile_id)])?;
        if !stmt.step_row()? {
            return Ok(None);
        }
        Ok(Some(Self::map_network_profile(&stmt)?))
    }

    fn map_network_profile(stmt: &crate::sqlite::Statement<'_>) -> DomainResult<NetworkProfile> {
        let auto_mode: Option<FirewallMode> = match stmt.col_opt_str(6)? {
            Some(s) => Some(from_enum_str(&s)?),
            None => None,
        };
        let continued_until = match stmt.col_opt_str(14)? {
            Some(s) => Some(parse_dt(&s)?),
            None => None,
        };
        let last_connected_at = match stmt.col_opt_str(17)? {
            Some(s) => Some(parse_dt(&s)?),
            None => None,
        };
        Ok(NetworkProfile {
            id: stmt.col_str(0)?,
            name: stmt.col_str(1)?,
            is_default_unknown_policy: stmt.col_bool(2)?,
            adapter_guid: stmt.col_opt_str(3)?,
            ssid: stmt.col_opt_str(4)?,
            adapter_kind: from_enum_str(&stmt.col_str(5)?)?,
            auto_switch_mode: auto_mode,
            ask_to_connect_enabled: stmt.col_bool(7)?,
            update_block_enabled: stmt.col_bool(8)?,
            quota_enabled: stmt.col_bool(9)?,
            quota_period: from_enum_str(&stmt.col_str(10)?)?,
            quota_limit_bytes: stmt.col_i64(11)?.max(0) as u64,
            quota_action: from_enum_str(&stmt.col_str(12)?)?,
            quota_cut_active: stmt.col_bool(13)?,
            quota_continued_until: continued_until,
            bytes_used_today: stmt.col_i64(15)?.max(0) as u64,
            bytes_used_month: stmt.col_i64(16)?.max(0) as u64,
            last_connected_at,
        })
    }

    fn upsert_family_conn(conn: &SqliteDb, family: &AppFamily) -> DomainResult<()> {
        let action_s = to_enum_str(&family.action)?;
        let prio_s = to_enum_str(&family.speed_limit.priority)?;
        conn.execute(
            "INSERT INTO app_families(
                id, name, publisher, publisher_verified, install_root,
                icon_base64, action, download_kbps, upload_kbps, priority, is_system_group
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                publisher = excluded.publisher,
                publisher_verified = excluded.publisher_verified,
                install_root = excluded.install_root,
                icon_base64 = COALESCE(excluded.icon_base64, app_families.icon_base64),
                action = excluded.action,
                download_kbps = excluded.download_kbps,
                upload_kbps = excluded.upload_kbps,
                priority = excluded.priority,
                is_system_group = excluded.is_system_group",
            &[
                SqlParam::from(&family.id),
                SqlParam::from(&family.name),
                SqlParam::from(family.publisher.as_ref()),
                SqlParam::from(family.publisher_verified),
                SqlParam::from(&family.install_root),
                SqlParam::from(family.icon_base64.as_ref()),
                SqlParam::from(&action_s),
                SqlParam::from(family.speed_limit.download_kbps),
                SqlParam::from(family.speed_limit.upload_kbps),
                SqlParam::from(&prio_s),
                SqlParam::from(family.is_system_group),
            ],
        )?;

        for exe in &family.executables {
            let exe_action = to_enum_str(&exe.action)?;
            let exe_prio = to_enum_str(&exe.speed_limit.priority)?;
            let reason_json = serde_json::to_string(&exe.grouping_reason)
                .map_err(|e| DomainError::Repository(format!("serialize grouping reason: {e}")))?;
            let source_s = to_enum_str(&exe.discovery_source)?;
            let role_s = to_enum_str(&exe.process_role)?;
            let first_seen = exe.first_seen_at.to_rfc3339();
            let last_seen = exe.last_seen_at.to_rfc3339();

            conn.execute(
                "INSERT INTO app_executables(
                    id, family_id, name, exe_path, install_dir, publisher,
                    publisher_verified, product_name, version, icon_base64,
                    action, download_kbps, upload_kbps, priority,
                    grouping_reason_json, parent_exe_id, is_system_critical,
                    is_windows_update_component, discovery_source, process_role,
                    partial_guardrail_note, network_capable, first_seen_at, last_seen_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17,
                    ?18, ?19, ?20,
                    ?21, ?22, ?23, ?24
                 )
                 ON CONFLICT(id) DO UPDATE SET
                    family_id = excluded.family_id,
                    name = excluded.name,
                    exe_path = excluded.exe_path,
                    install_dir = excluded.install_dir,
                    publisher = excluded.publisher,
                    publisher_verified = excluded.publisher_verified,
                    product_name = excluded.product_name,
                    version = excluded.version,
                    icon_base64 = COALESCE(excluded.icon_base64, app_executables.icon_base64),
                    action = excluded.action,
                    download_kbps = excluded.download_kbps,
                    upload_kbps = excluded.upload_kbps,
                    priority = excluded.priority,
                    grouping_reason_json = excluded.grouping_reason_json,
                    parent_exe_id = excluded.parent_exe_id,
                    is_system_critical = excluded.is_system_critical,
                    is_windows_update_component = excluded.is_windows_update_component,
                    discovery_source = excluded.discovery_source,
                    process_role = excluded.process_role,
                    partial_guardrail_note = excluded.partial_guardrail_note,
                    network_capable = MAX(app_executables.network_capable, excluded.network_capable),
                    last_seen_at = excluded.last_seen_at",
                &[
                    SqlParam::from(&exe.id),
                    SqlParam::from(&family.id),
                    SqlParam::from(&exe.name),
                    SqlParam::from(&exe.exe_path),
                    SqlParam::from(&exe.install_dir),
                    SqlParam::from(exe.publisher.as_ref()),
                    SqlParam::from(exe.publisher_verified),
                    SqlParam::from(exe.product_name.as_ref()),
                    SqlParam::from(exe.version.as_ref()),
                    SqlParam::from(exe.icon_base64.as_ref()),
                    SqlParam::from(&exe_action),
                    SqlParam::from(exe.speed_limit.download_kbps),
                    SqlParam::from(exe.speed_limit.upload_kbps),
                    SqlParam::from(&exe_prio),
                    SqlParam::from(&reason_json),
                    SqlParam::from(exe.parent_exe_id.as_ref()),
                    SqlParam::from(exe.is_system_critical),
                    SqlParam::from(exe.is_windows_update_component),
                    SqlParam::from(&source_s),
                    SqlParam::from(&role_s),
                    SqlParam::from(exe.partial_guardrail_note.as_ref()),
                    SqlParam::from(exe.network_capable),
                    SqlParam::from(&first_seen),
                    SqlParam::from(&last_seen),
                ],
            )?;
        }
        Ok(())
    }

    fn map_app_executable(stmt: &crate::sqlite::Statement<'_>) -> DomainResult<AppExecutable> {
        let reason_str = stmt.col_str(14)?;
        let grouping_reason: AppGroupingReason = serde_json::from_str(&reason_str)
            .map_err(|e| DomainError::Repository(format!("parse grouping_reason: {e}")))?;
        let action: RuleAction = from_enum_str(&stmt.col_str(10)?)?;
        let priority: TrafficPriority = from_enum_str(&stmt.col_str(13)?)?;
        let discovery_source: DiscoverySource = from_enum_str(&stmt.col_str(18)?)?;
        let process_role: ProcessRole = from_enum_str(&stmt.col_str(19)?)?;
        Ok(AppExecutable {
            id: stmt.col_str(0)?,
            family_id: stmt.col_str(1)?,
            name: stmt.col_str(2)?,
            exe_path: stmt.col_str(3)?,
            install_dir: stmt.col_str(4)?,
            publisher: stmt.col_opt_str(5)?,
            publisher_verified: stmt.col_bool(6)?,
            product_name: stmt.col_opt_str(7)?,
            version: stmt.col_opt_str(8)?,
            icon_base64: stmt.col_opt_str(9)?,
            action,
            speed_limit: SpeedLimitRule {
                download_kbps: stmt.col_opt_i64(11)?.map(|v| v.max(0) as u64),
                upload_kbps: stmt.col_opt_i64(12)?.map(|v| v.max(0) as u64),
                priority,
            },
            grouping_reason,
            parent_exe_id: stmt.col_opt_str(15)?,
            active_pids: Vec::new(),
            is_running: false,
            is_system_critical: stmt.col_bool(16)?,
            is_windows_update_component: stmt.col_bool(17)?,
            discovery_source,
            process_role,
            partial_guardrail_note: stmt.col_opt_str(20)?,
            network_capable: stmt.col_bool(21)?,
            first_seen_at: parse_dt(&stmt.col_str(22)?)?,
            last_seen_at: parse_dt(&stmt.col_str(23)?)?,
        })
    }

    fn load_executables_for_family(conn: &SqliteDb, family_id: &str) -> DomainResult<Vec<AppExecutable>> {
        let mut stmt = conn.prepare(
            "SELECT id, family_id, name, exe_path, install_dir, publisher,
                    publisher_verified, product_name, version, icon_base64,
                    action, download_kbps, upload_kbps, priority,
                    grouping_reason_json, parent_exe_id, is_system_critical,
                    is_windows_update_component, discovery_source, process_role,
                    partial_guardrail_note, network_capable, first_seen_at, last_seen_at
             FROM app_executables
             WHERE family_id = ?1
             ORDER BY name COLLATE NOCASE ASC",
        )?;
        stmt.bind_all(&[SqlParam::from(family_id)])?;
        let mut exes = Vec::new();
        while stmt.step_row()? {
            exes.push(Self::map_app_executable(&stmt)?);
        }
        Ok(exes)
    }

    /// Marks `network_capable = 1` for an executable after runtime traffic/socket activity is observed.
    /// Returns `true` if a row transitioned from `0` -> `1`.
    pub fn promote_executable_network_capable(&self, app_id: &str) -> DomainResult<bool> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT 1 FROM app_executables WHERE id = ?1 AND network_capable = 0 LIMIT 1",
        )?;
        stmt.bind_all(&[SqlParam::from(app_id)])?;
        let needs_promote = stmt.step_row()?;
        drop(stmt);
        if needs_promote {
            db.execute(
                "UPDATE app_executables SET network_capable = 1 WHERE id = ?1",
                &[SqlParam::from(app_id)],
            )?;
        }
        Ok(needs_promote)
    }
}

impl RuleRepository for SqliteStore {
    fn list_families(&self) -> DomainResult<Vec<AppFamily>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT id, name, publisher, publisher_verified, install_root,
                    icon_base64, action, download_kbps, upload_kbps, priority, is_system_group
             FROM app_families
             ORDER BY is_system_group DESC, name COLLATE NOCASE ASC",
        )?;
        let mut raw_families = Vec::new();
        while stmt.step_row()? {
            raw_families.push(AppFamily {
                id: stmt.col_str(0)?,
                name: stmt.col_str(1)?,
                publisher: stmt.col_opt_str(2)?,
                publisher_verified: stmt.col_bool(3)?,
                install_root: stmt.col_str(4)?,
                icon_base64: stmt.col_opt_str(5)?,
                action: from_enum_str(&stmt.col_str(6)?)?,
                speed_limit: SpeedLimitRule {
                    download_kbps: stmt.col_opt_i64(7)?.map(|v| v.max(0) as u64),
                    upload_kbps: stmt.col_opt_i64(8)?.map(|v| v.max(0) as u64),
                    priority: from_enum_str(&stmt.col_str(9)?)?,
                },
                executables: Vec::new(),
                scoped_runtimes: Vec::new(),
                is_system_group: stmt.col_bool(10)?,
            });
        }
        drop(stmt);

        let mut exe_stmt = db.prepare(
            "SELECT id, family_id, name, exe_path, install_dir, publisher,
                    publisher_verified, product_name, version, icon_base64,
                    action, download_kbps, upload_kbps, priority,
                    grouping_reason_json, parent_exe_id, is_system_critical,
                    is_windows_update_component, discovery_source, process_role,
                    partial_guardrail_note, network_capable, first_seen_at, last_seen_at
             FROM app_executables
             ORDER BY family_id ASC, name COLLATE NOCASE ASC",
        )?;
        let mut by_family: HashMap<String, Vec<AppExecutable>> = HashMap::new();
        while exe_stmt.step_row()? {
            let exe = Self::map_app_executable(&exe_stmt)?;
            by_family.entry(exe.family_id.clone()).or_default().push(exe);
        }
        drop(exe_stmt);

        for fam in &mut raw_families {
            fam.executables = by_family.remove(&fam.id).unwrap_or_default();
        }
        Ok(raw_families)
    }

    fn get_family(&self, family_id: &str) -> DomainResult<Option<AppFamily>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT id, name, publisher, publisher_verified, install_root,
                    icon_base64, action, download_kbps, upload_kbps, priority, is_system_group
             FROM app_families WHERE id = ?1",
        )?;
        stmt.bind_all(&[SqlParam::from(family_id)])?;
        if !stmt.step_row()? {
            return Ok(None);
        }
        let mut fam = AppFamily {
            id: stmt.col_str(0)?,
            name: stmt.col_str(1)?,
            publisher: stmt.col_opt_str(2)?,
            publisher_verified: stmt.col_bool(3)?,
            install_root: stmt.col_str(4)?,
            icon_base64: stmt.col_opt_str(5)?,
            action: from_enum_str(&stmt.col_str(6)?)?,
            speed_limit: SpeedLimitRule {
                download_kbps: stmt.col_opt_i64(7)?.map(|v| v.max(0) as u64),
                upload_kbps: stmt.col_opt_i64(8)?.map(|v| v.max(0) as u64),
                priority: from_enum_str(&stmt.col_str(9)?)?,
            },
            executables: Vec::new(),
            scoped_runtimes: Vec::new(),
            is_system_group: stmt.col_bool(10)?,
        };
        drop(stmt);
        fam.executables = Self::load_executables_for_family(&db, &fam.id)?;
        Ok(Some(fam))
    }

    fn upsert_family(&self, family: &AppFamily) -> DomainResult<()> {
        let db = self.db.lock();
        db.transaction(|conn| Self::upsert_family_conn(conn, family))
    }

    fn upsert_families(&self, families: &[AppFamily]) -> DomainResult<()> {
        {
            let db = self.db.lock();
            db.transaction(|conn| {
                for family in families {
                    Self::upsert_family_conn(conn, family)?;
                }
                Ok(())
            })?;
        }
        let _ = self.prune_orphaned_families()?;
        Ok(())
    }

    fn clear_non_pinned_rules(&self) -> DomainResult<()> {
        let db = self.db.lock();
        db.transaction(|conn| {
            conn.execute(
                "UPDATE app_families SET action = 'block', download_kbps = NULL, upload_kbps = NULL, priority = 'normal'",
                &[],
            )?;
            conn.execute(
                "UPDATE app_executables SET action = 'inherit', download_kbps = NULL, upload_kbps = NULL, priority = 'normal'
                 WHERE is_system_critical = 0",
                &[],
            )?;
            Ok(())
        })
    }

    fn load_icons_by_ids(&self, ids: &[String]) -> DomainResult<Vec<(String, String)>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut unique_ids = Vec::with_capacity(ids.len());
        let mut seen_req = HashSet::with_capacity(ids.len());
        for id in ids {
            if !id.is_empty() && seen_req.insert(id.as_str()) {
                unique_ids.push(id.as_str());
            }
        }
        if unique_ids.is_empty() {
            return Ok(Vec::new());
        }

        let db = self.db.lock();
        let mut out = Vec::new();
        let mut seen_out = HashSet::new();
        const CHUNK_SIZE: usize = 200;

        for chunk in unique_ids.chunks(CHUNK_SIZE) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let params: Vec<SqlParam<'_>> = chunk.iter().copied().map(SqlParam::from).collect();

            for table in ["app_families", "app_executables"] {
                let sql = format!(
                    "SELECT id, icon_base64 FROM {table}
                     WHERE id IN ({placeholders})
                       AND icon_base64 IS NOT NULL
                       AND icon_base64 != ''"
                );
                let mut stmt = db.prepare(&sql)?;
                stmt.bind_all(&params)?;
                while stmt.step_row()? {
                    let id = stmt.col_str(0)?;
                    let icon = stmt.col_str(1)?;
                    if seen_out.insert(id.clone()) {
                        out.push((id, icon));
                    }
                }
            }
        }
        Ok(out)
    }
}

impl TrafficRepository for SqliteStore {
    fn list_network_profiles(&self) -> DomainResult<Vec<NetworkProfile>> {
        let db = self.db.lock();
        Self::apply_forward_quota_rollover_conn(&db, None, Utc::now())?;
        let mut stmt = db.prepare(
            "SELECT id, name, is_default_unknown_policy, adapter_guid, ssid, adapter_kind,
                    auto_switch_mode, ask_to_connect_enabled, update_block_enabled,
                    quota_enabled, quota_period, quota_limit_bytes, quota_action,
                    quota_cut_active, quota_continued_until, bytes_used_today,
                    bytes_used_month, last_connected_at
             FROM network_profiles
             ORDER BY is_default_unknown_policy DESC, name COLLATE NOCASE ASC",
        )?;
        let mut profiles = Vec::new();
        while stmt.step_row()? {
            profiles.push(Self::map_network_profile(&stmt)?);
        }
        Ok(profiles)
    }

    fn get_network_profile(&self, profile_id: &str) -> DomainResult<Option<NetworkProfile>> {
        let db = self.db.lock();
        Self::apply_forward_quota_rollover_conn(&db, Some(profile_id), Utc::now())?;
        Self::read_network_profile_conn(&db, profile_id)
    }

    fn upsert_network_profile(&self, profile: &NetworkProfile) -> DomainResult<()> {
        let db = self.db.lock();
        let kind_s = to_enum_str(&profile.adapter_kind)?;
        let auto_mode_s = match profile.auto_switch_mode {
            Some(m) => Some(to_enum_str(&m)?),
            None => None,
        };
        let period_s = to_enum_str(&profile.quota_period)?;
        let action_s = to_enum_str(&profile.quota_action)?;
        let continued_s = profile.quota_continued_until.map(|d| d.to_rfc3339());
        let last_conn_s = profile.last_connected_at.map(|d| d.to_rfc3339());
        let now = Utc::now();
        let day_key = now.format("%Y-%m-%d").to_string();
        let month_key = now.format("%Y-%m").to_string();

        db.execute(
            "INSERT INTO network_profiles(
                id, name, is_default_unknown_policy, adapter_guid, ssid, adapter_kind,
                auto_switch_mode, ask_to_connect_enabled, update_block_enabled,
                quota_enabled, quota_period, quota_limit_bytes, quota_action,
                quota_cut_active, quota_continued_until, bytes_used_today,
                bytes_used_month, last_connected_at, quota_day_key, quota_month_key
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16,
                ?17, ?18, ?19, ?20
             )
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                is_default_unknown_policy = excluded.is_default_unknown_policy,
                adapter_guid = excluded.adapter_guid,
                ssid = excluded.ssid,
                adapter_kind = excluded.adapter_kind,
                auto_switch_mode = excluded.auto_switch_mode,
                ask_to_connect_enabled = excluded.ask_to_connect_enabled,
                update_block_enabled = excluded.update_block_enabled,
                quota_enabled = excluded.quota_enabled,
                quota_period = excluded.quota_period,
                quota_limit_bytes = excluded.quota_limit_bytes,
                quota_action = excluded.quota_action,
                quota_cut_active = excluded.quota_cut_active,
                quota_continued_until = excluded.quota_continued_until,
                bytes_used_today = CASE
                    WHEN network_profiles.quota_day_key > excluded.quota_day_key THEN network_profiles.bytes_used_today
                    WHEN network_profiles.quota_day_key = excluded.quota_day_key THEN MAX(network_profiles.bytes_used_today, excluded.bytes_used_today)
                    ELSE excluded.bytes_used_today
                END,
                bytes_used_month = CASE
                    WHEN network_profiles.quota_month_key > excluded.quota_month_key THEN network_profiles.bytes_used_month
                    WHEN network_profiles.quota_month_key = excluded.quota_month_key THEN MAX(network_profiles.bytes_used_month, excluded.bytes_used_month)
                    ELSE excluded.bytes_used_month
                END,
                quota_day_key = CASE
                    WHEN network_profiles.quota_day_key >= excluded.quota_day_key THEN network_profiles.quota_day_key
                    ELSE excluded.quota_day_key
                END,
                quota_month_key = CASE
                    WHEN network_profiles.quota_month_key >= excluded.quota_month_key THEN network_profiles.quota_month_key
                    ELSE excluded.quota_month_key
                END,
                last_connected_at = COALESCE(excluded.last_connected_at, network_profiles.last_connected_at)",
            &[
                SqlParam::from(&profile.id),
                SqlParam::from(&profile.name),
                SqlParam::from(profile.is_default_unknown_policy),
                SqlParam::from(profile.adapter_guid.as_ref()),
                SqlParam::from(profile.ssid.as_ref()),
                SqlParam::from(&kind_s),
                SqlParam::from(auto_mode_s.as_ref()),
                SqlParam::from(profile.ask_to_connect_enabled),
                SqlParam::from(profile.update_block_enabled),
                SqlParam::from(profile.quota_enabled),
                SqlParam::from(&period_s),
                SqlParam::from(profile.quota_limit_bytes),
                SqlParam::from(&action_s),
                SqlParam::from(profile.quota_cut_active),
                SqlParam::from(continued_s.as_ref()),
                SqlParam::from(profile.bytes_used_today),
                SqlParam::from(profile.bytes_used_month),
                SqlParam::from(last_conn_s.as_ref()),
                SqlParam::from(&day_key),
                SqlParam::from(&month_key),
            ],
        )
    }

    fn delete_network_profile(&self, profile_id: &str) -> DomainResult<()> {
        if profile_id == DEFAULT_UNKNOWN_NETWORK_PROFILE_ID {
            return Err(DomainError::Validation(
                "cannot delete default unknown network policy".into(),
            ));
        }
        let db = self.db.lock();
        db.execute(
            "DELETE FROM network_profiles WHERE id = ?1",
            &[SqlParam::from(profile_id)],
        )
    }

    fn record_traffic_bucket(&self, bucket: &TrafficHistoryBucket) -> DomainResult<()> {
        let db = self.db.lock();
        let bucket_s = bucket.bucket_start.to_rfc3339();
        let gran_s = to_enum_str(&bucket.granularity)?;
        let scope_key = format!(
            "{}|{}",
            bucket.app_id.as_deref().unwrap_or("*"),
            bucket.network_profile_id.as_deref().unwrap_or("*")
        );
        db.execute(
            "INSERT INTO traffic_history(
                bucket_start, granularity, scope_key, app_id, network_profile_id, upload_bytes, download_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(bucket_start, granularity, scope_key) DO UPDATE SET
                upload_bytes = traffic_history.upload_bytes + excluded.upload_bytes,
                download_bytes = traffic_history.download_bytes + excluded.download_bytes",
            &[
                SqlParam::from(&bucket_s),
                SqlParam::from(&gran_s),
                SqlParam::from(&scope_key),
                SqlParam::from(bucket.app_id.as_deref()),
                SqlParam::from(bucket.network_profile_id.as_deref()),
                SqlParam::from(bucket.upload_bytes),
                SqlParam::from(bucket.download_bytes),
            ],
        )
    }

    fn query_traffic_history(
        &self,
        app_id: Option<&str>,
        network_profile_id: Option<&str>,
        granularity: HistoryGranularity,
        limit: usize,
    ) -> DomainResult<Vec<TrafficHistoryBucket>> {
        let db = self.db.lock();
        let gran_s = to_enum_str(&granularity)?;
        let capped_limit = limit.clamp(1, 2000) as i64;
        let mut stmt = db.prepare(
            "SELECT bucket_start, granularity, app_id, network_profile_id, upload_bytes, download_bytes
             FROM traffic_history
             WHERE granularity = ?1
               AND (?2 IS NULL OR app_id = ?2)
               AND (?3 IS NULL OR network_profile_id = ?3)
             ORDER BY bucket_start DESC
             LIMIT ?4",
        )?;
        stmt.bind_all(&[
            SqlParam::from(&gran_s),
            SqlParam::from(app_id),
            SqlParam::from(network_profile_id),
            SqlParam::from(capped_limit),
        ])?;
        let mut out = Vec::new();
        while stmt.step_row()? {
            out.push(TrafficHistoryBucket {
                bucket_start: parse_dt(&stmt.col_str(0)?)?,
                granularity: from_enum_str(&stmt.col_str(1)?)?,
                app_id: stmt.col_opt_str(2)?,
                network_profile_id: stmt.col_opt_str(3)?,
                upload_bytes: stmt.col_i64(4)?.max(0) as u64,
                download_bytes: stmt.col_i64(5)?.max(0) as u64,
            });
        }
        out.reverse();
        Ok(out)
    }

    fn query_usage_summary(
        &self,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        network_profile_id: Option<&str>,
        app_id: Option<&str>,
    ) -> DomainResult<UsageSummaryPayload> {
        let gran = HistoryGranularity::for_time_span(start_time, end_time);
        let gran_s = to_enum_str(&gran)?;
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT bucket_start, app_id, upload_bytes, download_bytes
             FROM traffic_history
             WHERE granularity = ?1
               AND (?2 IS NULL OR app_id = ?2)
               AND (?3 IS NULL OR network_profile_id = ?3)
             ORDER BY bucket_start ASC",
        )?;
        stmt.bind_all(&[
            SqlParam::from(&gran_s),
            SqlParam::from(app_id),
            SqlParam::from(network_profile_id),
        ])?;

        let mut total_upload_bytes = 0u64;
        let mut total_download_bytes = 0u64;
        let mut by_app: HashMap<String, AppPeriodUsage> = HashMap::new();
        let mut by_bucket: BTreeMap<DateTime<Utc>, (u64, u64)> = BTreeMap::new();

        while stmt.step_row()? {
            let ts = parse_dt(&stmt.col_str(0)?)?;
            if ts < start_time || ts > end_time {
                continue;
            }
            let row_app = stmt.col_opt_str(1)?;
            let ul = stmt.col_i64(2)?.max(0) as u64;
            let dl = stmt.col_i64(3)?.max(0) as u64;

            total_upload_bytes = total_upload_bytes.saturating_add(ul);
            total_download_bytes = total_download_bytes.saturating_add(dl);

            let b_entry = by_bucket.entry(ts).or_insert((0, 0));
            b_entry.0 = b_entry.0.saturating_add(ul);
            b_entry.1 = b_entry.1.saturating_add(dl);

            if let Some(aid) = row_app {
                let app_entry = by_app.entry(aid.clone()).or_insert_with(|| AppPeriodUsage {
                    app_id: aid,
                    upload_bytes: 0,
                    download_bytes: 0,
                    first_bucket_at: Some(ts),
                    last_bucket_at: Some(ts),
                });
                app_entry.upload_bytes = app_entry.upload_bytes.saturating_add(ul);
                app_entry.download_bytes = app_entry.download_bytes.saturating_add(dl);
                app_entry.first_bucket_at = Some(
                    app_entry
                        .first_bucket_at
                        .map_or(ts, |prev| prev.min(ts)),
                );
                app_entry.last_bucket_at = Some(
                    app_entry
                        .last_bucket_at
                        .map_or(ts, |prev| prev.max(ts)),
                );
            }
        }

        let mut per_app: Vec<AppPeriodUsage> = by_app.into_values().collect();
        per_app.sort_by(|a, b| {
            b.upload_bytes
                .saturating_add(b.download_bytes)
                .cmp(&a.upload_bytes.saturating_add(a.download_bytes))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });

        let net_filter = network_profile_id.map(str::to_string);
        let app_filter = app_id.map(str::to_string);
        let buckets = by_bucket
            .into_iter()
            .map(|(bucket_start, (upload_bytes, download_bytes))| TrafficHistoryBucket {
                bucket_start,
                granularity: gran,
                app_id: app_filter.clone(),
                network_profile_id: net_filter.clone(),
                upload_bytes,
                download_bytes,
            })
            .collect();

        Ok(UsageSummaryPayload {
            start_time,
            end_time,
            granularity_used: gran,
            total_upload_bytes,
            total_download_bytes,
            per_app,
            buckets,
        })
    }

    fn load_persisted_app_usage(
        &self,
        active_network_profile_id: Option<&str>,
        today_start_utc: DateTime<Utc>,
    ) -> DomainResult<Vec<AppTrafficStats>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT t.app_id,
                    COALESCE(e.exe_path, ''),
                    COALESCE(e.family_id, ''),
                    t.network_profile_id,
                    t.bucket_start,
                    t.upload_bytes,
                    t.download_bytes
             FROM traffic_history t
             LEFT JOIN app_executables e ON e.id = t.app_id
             WHERE t.granularity = 'daily'
               AND t.app_id IS NOT NULL",
        )?;

        let mut by_app: HashMap<String, AppTrafficStats> = HashMap::new();
        while stmt.step_row()? {
            let app_id = stmt.col_str(0)?;
            if app_id.is_empty() {
                continue;
            }
            let exe_path = stmt.col_str(1)?;
            let family_id = stmt.col_str(2)?;
            let net_profile_id = stmt.col_opt_str(3)?;
            let bucket_start_raw = stmt.col_str(4)?;
            let ul = stmt.col_i64(5)?.max(0) as u64;
            let dl = stmt.col_i64(6)?.max(0) as u64;
            if ul == 0 && dl == 0 {
                continue;
            }

            let entry = by_app.entry(app_id.clone()).or_insert_with(|| AppTrafficStats {
                app_id,
                exe_path: exe_path.clone(),
                family_id: family_id.clone(),
                upload_bps: 0,
                download_bps: 0,
                upload_bytes_active_network: 0,
                download_bytes_active_network: 0,
                upload_bytes_total: 0,
                download_bytes_total: 0,
                active_connections: 0,
                blocked_attempt_bytes: 0,
            });
            if entry.exe_path.is_empty() && !exe_path.is_empty() {
                entry.exe_path = exe_path;
            }
            if entry.family_id.is_empty() && !family_id.is_empty() {
                entry.family_id = family_id;
            }
            entry.upload_bytes_total = entry.upload_bytes_total.saturating_add(ul);
            entry.download_bytes_total = entry.download_bytes_total.saturating_add(dl);

            if let Some(active_id) = active_network_profile_id {
                if net_profile_id.as_deref() == Some(active_id) {
                    if let Ok(ts) = parse_dt(&bucket_start_raw) {
                        if ts >= today_start_utc {
                            entry.upload_bytes_active_network =
                                entry.upload_bytes_active_network.saturating_add(ul);
                            entry.download_bytes_active_network =
                                entry.download_bytes_active_network.saturating_add(dl);
                        }
                    }
                }
            }
        }

        let mut out: Vec<AppTrafficStats> = by_app
            .into_values()
            .filter(|s| s.upload_bytes_total > 0 || s.download_bytes_total > 0)
            .collect();
        out.sort_by(|a, b| {
            b.upload_bytes_total
                .saturating_add(b.download_bytes_total)
                .cmp(&a.upload_bytes_total.saturating_add(a.download_bytes_total))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });
        Ok(out)
    }

    fn prune_traffic_history(
        &self,
        granularity: HistoryGranularity,
        older_than: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let gran_s = to_enum_str(&granularity)?;
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT DISTINCT bucket_start FROM traffic_history WHERE granularity = ?1",
        )?;
        stmt.bind_all(&[SqlParam::from(&gran_s)])?;
        let mut expired_keys = Vec::new();
        while stmt.step_row()? {
            let raw = stmt.col_str(0)?;
            if parse_dt(&raw)? < older_than {
                expired_keys.push(raw);
            }
        }
        drop(stmt);

        if expired_keys.is_empty() {
            return Ok(0);
        }
        db.transaction(|conn| {
            let mut deleted = 0usize;
            for raw in &expired_keys {
                conn.execute(
                    "DELETE FROM traffic_history WHERE granularity = ?1 AND bucket_start = ?2",
                    &[SqlParam::from(&gran_s), SqlParam::from(raw)],
                )?;
                deleted = deleted.saturating_add(conn.changes());
            }
            Ok(deleted)
        })
    }

    fn append_activity(&self, entry: &ActivityLogEntry) -> DomainResult<i64> {
        let db = self.db.lock();
        let ts = entry.timestamp.to_rfc3339();
        let kind_s = to_enum_str(&entry.event_kind)?;
        db.execute(
            "INSERT INTO activity_logs(
                timestamp, event_kind, app_id, app_name, exe_path,
                network_profile_id, remote_addr, remote_port, protocol, details
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[
                SqlParam::from(&ts),
                SqlParam::from(&kind_s),
                SqlParam::from(entry.app_id.as_ref()),
                SqlParam::from(entry.app_name.as_ref()),
                SqlParam::from(entry.exe_path.as_ref()),
                SqlParam::from(entry.network_profile_id.as_ref()),
                SqlParam::from(entry.remote_addr.as_ref()),
                SqlParam::from(entry.remote_port),
                SqlParam::from(entry.protocol.as_ref()),
                SqlParam::from(&entry.details),
            ],
        )?;
        Ok(db.last_insert_rowid())
    }

    fn list_activities(
        &self,
        limit: usize,
        offset: usize,
        kind: Option<ActivityEventKind>,
    ) -> DomainResult<Vec<ActivityLogEntry>> {
        let db = self.db.lock();
        let capped_limit = limit.clamp(1, 2000) as i64;
        let offset_i = offset as i64;
        let kind_s = match kind {
            Some(k) => Some(to_enum_str(&k)?),
            None => None,
        };
        let mut stmt = db.prepare(
            "SELECT id, timestamp, event_kind, app_id, app_name, exe_path,
                    network_profile_id, remote_addr, remote_port, protocol, details
             FROM activity_logs
             WHERE (?1 IS NULL OR event_kind = ?1)
             ORDER BY id DESC
             LIMIT ?2 OFFSET ?3",
        )?;
        stmt.bind_all(&[
            SqlParam::from(kind_s.as_ref()),
            SqlParam::from(capped_limit),
            SqlParam::from(offset_i),
        ])?;
        let mut rows = Vec::new();
        while stmt.step_row()? {
            rows.push(ActivityLogEntry {
                id: stmt.col_i64(0)?,
                timestamp: parse_dt(&stmt.col_str(1)?)?,
                event_kind: from_enum_str(&stmt.col_str(2)?)?,
                app_id: stmt.col_opt_str(3)?,
                app_name: stmt.col_opt_str(4)?,
                exe_path: stmt.col_opt_str(5)?,
                network_profile_id: stmt.col_opt_str(6)?,
                remote_addr: stmt.col_opt_str(7)?,
                remote_port: stmt.col_opt_i64(8)?.map(|v| v.clamp(0, u16::MAX as i64) as u16),
                protocol: stmt.col_opt_str(9)?,
                details: stmt.col_str(10)?,
            });
        }
        Ok(rows)
    }

    fn clear_activities(&self) -> DomainResult<()> {
        let db = self.db.lock();
        db.execute("DELETE FROM activity_logs", &[])
    }

    fn prune_activity_logs(&self, keep_latest: usize) -> DomainResult<usize> {
        let db = self.db.lock();
        if keep_latest == 0 {
            db.execute("DELETE FROM activity_logs", &[])?;
            return Ok(db.changes());
        }
        let keep_i = i64::try_from(keep_latest).unwrap_or(i64::MAX);
        db.execute(
            "DELETE FROM activity_logs
             WHERE id NOT IN (
                 SELECT id FROM activity_logs
                 ORDER BY id DESC
                 LIMIT ?1
             )",
            &[SqlParam::from(keep_i)],
        )?;
        Ok(db.changes())
    }
}

impl SettingsRepository for SqliteStore {
    fn load_settings(&self) -> DomainResult<AppSettings> {
        let db = self.db.lock();
        let mut stmt = db.prepare("SELECT value_json FROM app_settings WHERE key = ?1")?;
        stmt.bind_all(&[SqlParam::from(SETTINGS_KEY)])?;
        if !stmt.step_row()? {
            return Ok(AppSettings::default());
        }
        let raw = stmt.col_str(0)?;
        serde_json::from_str(&raw)
            .map_err(|e| DomainError::Repository(format!("deserialize app_settings: {e}")))
    }

    fn save_settings(&self, settings: &AppSettings) -> DomainResult<()> {
        let db = self.db.lock();
        let raw = serde_json::to_string(settings)
            .map_err(|e| DomainError::Repository(format!("serialize app_settings: {e}")))?;
        db.execute(
            "INSERT INTO app_settings(key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            &[SqlParam::from(SETTINGS_KEY), SqlParam::from(&raw)],
        )
    }
}

impl UpdateSnapshotRepository for SqliteStore {
    fn save_wu_snapshots(&self, snapshots: &[WuServiceSnapshot]) -> DomainResult<()> {
        let db = self.db.lock();
        db.transaction(|conn| {
            for snap in snapshots {
                let ts = snap.snapshot_taken_at.to_rfc3339();
                conn.execute(
                    "INSERT INTO wu_service_snapshots(
                        service_name, original_start_type, was_running, snapshot_taken_at, blocked_by_netlock
                     ) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(service_name) DO UPDATE SET
                        original_start_type = CASE
                            WHEN wu_service_snapshots.blocked_by_netlock = 0
                            THEN excluded.original_start_type
                            ELSE wu_service_snapshots.original_start_type
                        END,
                        was_running = CASE
                            WHEN wu_service_snapshots.blocked_by_netlock = 0
                            THEN excluded.was_running
                            ELSE wu_service_snapshots.was_running
                        END,
                        snapshot_taken_at = excluded.snapshot_taken_at,
                        blocked_by_netlock = excluded.blocked_by_netlock",
                    &[
                        SqlParam::from(&snap.service_name),
                        SqlParam::from(snap.original_start_type),
                        SqlParam::from(snap.was_running),
                        SqlParam::from(&ts),
                        SqlParam::from(snap.blocked_by_netlock),
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn load_wu_snapshots(&self) -> DomainResult<Vec<WuServiceSnapshot>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT service_name, original_start_type, was_running, snapshot_taken_at, blocked_by_netlock
             FROM wu_service_snapshots
             ORDER BY service_name ASC",
        )?;
        let mut out = Vec::new();
        while stmt.step_row()? {
            out.push(WuServiceSnapshot {
                service_name: stmt.col_str(0)?,
                original_start_type: stmt.col_i64(1)?.max(0) as u32,
                was_running: stmt.col_bool(2)?,
                snapshot_taken_at: parse_dt(&stmt.col_str(3)?)?,
                blocked_by_netlock: stmt.col_bool(4)?,
            });
        }
        Ok(out)
    }

    fn mark_wu_snapshots_restored(&self) -> DomainResult<()> {
        let db = self.db.lock();
        db.execute(
            "UPDATE wu_service_snapshots SET blocked_by_netlock = 0",
            &[],
        )
    }
}

impl SqliteStore {
    pub fn list_custom_rules(&self) -> DomainResult<Vec<CustomRule>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT id, name, enabled, action, app_exe_path, remote_cidr, remote_port_range, protocol, direction, note
             FROM custom_rules
             ORDER BY name ASC, id ASC",
        )?;
        let mut out = Vec::new();
        while stmt.step_row()? {
            out.push(CustomRule {
                id: stmt.col_str(0)?,
                name: stmt.col_str(1)?,
                enabled: stmt.col_bool(2)?,
                action: from_enum_str::<RuleAction>(&stmt.col_str(3)?)?,
                app_exe_path: stmt.col_opt_str(4)?,
                remote_cidr: stmt.col_opt_str(5)?,
                remote_port_range: stmt.col_opt_str(6)?,
                protocol: from_enum_str::<CustomRuleProtocol>(&stmt.col_str(7)?)?,
                direction: from_enum_str::<CustomRuleDirection>(&stmt.col_str(8)?)?,
                note: stmt.col_opt_str(9)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_custom_rule(&self, rule: &CustomRule) -> DomainResult<CustomRule> {
        let db = self.db.lock();
        let action_s = to_enum_str(&rule.action)?;
        let proto_s = to_enum_str(&rule.protocol)?;
        let dir_s = to_enum_str(&rule.direction)?;
        let app_path_norm = rule
            .app_exe_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_windows_path);
        let cidr = rule
            .remote_cidr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let port_range = rule
            .remote_port_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        db.execute(
            "INSERT INTO custom_rules(id, name, enabled, action, app_exe_path, remote_cidr, remote_port_range, protocol, direction, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                action = excluded.action,
                app_exe_path = excluded.app_exe_path,
                remote_cidr = excluded.remote_cidr,
                remote_port_range = excluded.remote_port_range,
                protocol = excluded.protocol,
                direction = excluded.direction,
                note = excluded.note",
            &[
                SqlParam::from(&rule.id),
                SqlParam::from(&rule.name),
                SqlParam::from(rule.enabled),
                SqlParam::from(&action_s),
                match app_path_norm.as_deref() {
                    Some(v) => SqlParam::from(v),
                    None => SqlParam::Null,
                },
                match cidr {
                    Some(v) => SqlParam::from(v),
                    None => SqlParam::Null,
                },
                match port_range {
                    Some(v) => SqlParam::from(v),
                    None => SqlParam::Null,
                },
                SqlParam::from(&proto_s),
                SqlParam::from(&dir_s),
                match rule.note.as_deref() {
                    Some(v) => SqlParam::from(v),
                    None => SqlParam::Null,
                },
            ],
        )?;
        Ok(rule.clone())
    }

    pub fn delete_custom_rule(&self, rule_id: &str) -> DomainResult<()> {
        let db = self.db.lock();
        db.execute("DELETE FROM custom_rules WHERE id = ?1", &[SqlParam::from(rule_id)])
    }

    pub fn list_auto_rules(&self) -> DomainResult<Vec<PublisherAutoRule>> {
        let db = self.db.lock();
        let mut stmt = db.prepare(
            "SELECT id, pattern, match_kind, action, enabled, note
             FROM auto_rules
             ORDER BY pattern ASC, id ASC",
        )?;
        let mut out = Vec::new();
        while stmt.step_row()? {
            out.push(PublisherAutoRule {
                id: stmt.col_str(0)?,
                pattern: stmt.col_str(1)?,
                match_kind: from_enum_str::<AutoRuleMatchKind>(&stmt.col_str(2)?)?,
                action: from_enum_str::<RuleAction>(&stmt.col_str(3)?)?,
                enabled: stmt.col_bool(4)?,
                note: stmt.col_opt_str(5)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_auto_rule(&self, rule: &PublisherAutoRule) -> DomainResult<PublisherAutoRule> {
        let db = self.db.lock();
        let kind_s = to_enum_str(&rule.match_kind)?;
        let action_s = to_enum_str(&rule.action)?;
        db.execute(
            "INSERT INTO auto_rules(id, pattern, match_kind, action, enabled, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                pattern = excluded.pattern,
                match_kind = excluded.match_kind,
                action = excluded.action,
                enabled = excluded.enabled,
                note = excluded.note",
            &[
                SqlParam::from(&rule.id),
                SqlParam::from(&rule.pattern),
                SqlParam::from(&kind_s),
                SqlParam::from(&action_s),
                SqlParam::from(rule.enabled),
                match rule.note.as_deref() {
                    Some(v) => SqlParam::from(v),
                    None => SqlParam::Null,
                },
            ],
        )?;
        Ok(rule.clone())
    }

    pub fn delete_auto_rule(&self, rule_id: &str) -> DomainResult<()> {
        let db = self.db.lock();
        db.execute("DELETE FROM auto_rules WHERE id = ?1", &[SqlParam::from(rule_id)])
    }
}

fn to_enum_str<T: Serialize>(value: &T) -> DomainResult<String> {
    let v = serde_json::to_value(value)
        .map_err(|e| DomainError::Repository(format!("serialize enum: {e}")))?;
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| DomainError::Repository("expected string enum".into()))
}

fn from_enum_str<T: serde::de::DeserializeOwned>(s: &str) -> DomainResult<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string()))
        .map_err(|e| DomainError::Repository(format!("deserialize enum '{s}': {e}")))
}

fn parse_dt(s: &str) -> DomainResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| DomainError::Repository(format!("invalid rfc3339 datetime '{s}': {e}")))
}
