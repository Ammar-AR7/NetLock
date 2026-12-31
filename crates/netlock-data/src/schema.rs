use netlock_domain::{DomainResult, normalize_windows_path};

use crate::sqlite::{SqlParam, SqliteDb};

pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_families (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    publisher TEXT,
    publisher_verified INTEGER NOT NULL DEFAULT 0,
    install_root TEXT NOT NULL,
    icon_base64 TEXT,
    action TEXT NOT NULL,
    download_kbps INTEGER,
    upload_kbps INTEGER,
    priority TEXT NOT NULL DEFAULT 'normal',
    is_system_group INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS app_executables (
    id TEXT PRIMARY KEY,
    family_id TEXT NOT NULL REFERENCES app_families(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    exe_path TEXT NOT NULL UNIQUE,
    install_dir TEXT NOT NULL,
    publisher TEXT,
    publisher_verified INTEGER NOT NULL DEFAULT 0,
    product_name TEXT,
    version TEXT,
    icon_base64 TEXT,
    action TEXT NOT NULL,
    download_kbps INTEGER,
    upload_kbps INTEGER,
    priority TEXT NOT NULL DEFAULT 'normal',
    grouping_reason_json TEXT NOT NULL,
    parent_exe_id TEXT,
    is_system_critical INTEGER NOT NULL DEFAULT 0,
    is_windows_update_component INTEGER NOT NULL DEFAULT 0,
    discovery_source TEXT NOT NULL,
    process_role TEXT NOT NULL DEFAULT 'application',
    partial_guardrail_note TEXT,
    network_capable INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS preserved_rule_overrides (
    exe_path TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    download_kbps INTEGER,
    upload_kbps INTEGER,
    priority TEXT NOT NULL DEFAULT 'normal'
);

CREATE INDEX IF NOT EXISTS idx_app_executables_family ON app_executables(family_id);

CREATE TABLE IF NOT EXISTS network_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    is_default_unknown_policy INTEGER NOT NULL DEFAULT 0,
    adapter_guid TEXT,
    ssid TEXT,
    adapter_kind TEXT NOT NULL,
    auto_switch_mode TEXT,
    ask_to_connect_enabled INTEGER NOT NULL DEFAULT 1,
    update_block_enabled INTEGER NOT NULL DEFAULT 0,
    quota_enabled INTEGER NOT NULL DEFAULT 0,
    quota_period TEXT NOT NULL DEFAULT 'daily',
    quota_limit_bytes INTEGER NOT NULL DEFAULT 0,
    quota_action TEXT NOT NULL DEFAULT 'ask_cut_continue',
    quota_cut_active INTEGER NOT NULL DEFAULT 0,
    quota_continued_until TEXT,
    bytes_used_today INTEGER NOT NULL DEFAULT 0,
    bytes_used_month INTEGER NOT NULL DEFAULT 0,
    last_connected_at TEXT,
    quota_day_key TEXT NOT NULL DEFAULT '',
    quota_month_key TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS traffic_history (
    bucket_start TEXT NOT NULL,
    granularity TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    app_id TEXT,
    network_profile_id TEXT,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_start, granularity, scope_key)
);

CREATE INDEX IF NOT EXISTS idx_traffic_history_lookup
    ON traffic_history(granularity, bucket_start DESC, app_id, network_profile_id);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    app_id TEXT,
    app_name TEXT,
    exe_path TEXT,
    network_profile_id TEXT,
    remote_addr TEXT,
    remote_port INTEGER,
    protocol TEXT,
    details TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_logs_time ON activity_logs(timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_activity_logs_kind ON activity_logs(event_kind, id DESC);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wu_service_snapshots (
    service_name TEXT PRIMARY KEY,
    original_start_type INTEGER NOT NULL,
    was_running INTEGER NOT NULL,
    snapshot_taken_at TEXT NOT NULL,
    blocked_by_netlock INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS custom_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    action TEXT NOT NULL,
    app_exe_path TEXT,
    remote_cidr TEXT,
    remote_port_range TEXT,
    protocol TEXT NOT NULL DEFAULT 'any',
    direction TEXT NOT NULL DEFAULT 'both',
    note TEXT
);

CREATE TABLE IF NOT EXISTS auto_rules (
    id TEXT PRIMARY KEY,
    pattern TEXT NOT NULL,
    match_kind TEXT NOT NULL DEFAULT 'publisher',
    action TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT
);
"#;

fn has_column(db: &SqliteDb, table: &str, column: &str) -> DomainResult<bool> {
    let mut stmt = db.prepare(&format!("PRAGMA table_info({table})"))?;
    while stmt.step_row()? {
        if stmt.col_str(1)?.eq_ignore_ascii_case(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Applies idempotent schema creation + v2/v3/v4 migrations.
/// - Pre-v3 databases preserve user rules (with full `normalize_windows_path` parity) while
///   consolidating legacy fragmented families into clean v3 buckets.
/// - Existing v3 databases upgrade non-destructively to v4 (normalizing any legacy
///   `preserved_rule_overrides` keys without wiping user rules).
/// Returns `true` when migration wiped legacy buckets and requires a clean app rescan.
pub fn migrate(db: &SqliteDb) -> DomainResult<bool> {
    db.execute_batch(SCHEMA_SQL)?;

    if !has_column(db, "app_families", "is_system_group")? {
        db.execute(
            "ALTER TABLE app_families ADD COLUMN is_system_group INTEGER NOT NULL DEFAULT 0",
            &[],
        )?;
    }
    if !has_column(db, "app_executables", "process_role")? {
        db.execute(
            "ALTER TABLE app_executables ADD COLUMN process_role TEXT NOT NULL DEFAULT 'application'",
            &[],
        )?;
    }
    if !has_column(db, "app_executables", "partial_guardrail_note")? {
        db.execute(
            "ALTER TABLE app_executables ADD COLUMN partial_guardrail_note TEXT",
            &[],
        )?;
    }
    if !has_column(db, "app_executables", "network_capable")? {
        db.execute(
            "ALTER TABLE app_executables ADD COLUMN network_capable INTEGER NOT NULL DEFAULT 1",
            &[],
        )?;
    }

    let has_migration = |version: i64| -> DomainResult<bool> {
        let mut stmt = db.prepare("SELECT 1 FROM schema_migrations WHERE version = ?1 LIMIT 1")?;
        stmt.bind_all(&[SqlParam::from(version)])?;
        stmt.step_row()
    };

    let v3_exists = has_migration(3)?;
    let v4_exists = has_migration(4)?;

    if v3_exists && v4_exists {
        for v in [1i64, 2i64, 5i64] {
            db.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, datetime('now'))",
                &[SqlParam::from(v)],
            )?;
        }
        return Ok(false);
    }

    if v3_exists {
        // Non-destructive v4 upgrade: normalize preserved override keys without touching user rules.
        db.transaction(|conn| {
            let mut stmt = conn.prepare(
                "SELECT exe_path, action, download_kbps, upload_kbps, priority
                 FROM preserved_rule_overrides",
            )?;
            let mut rekey_rows = Vec::new();
            while stmt.step_row()? {
                let raw_path = stmt.col_str(0)?;
                let norm_path = normalize_windows_path(&raw_path);
                if norm_path != raw_path {
                    rekey_rows.push((
                        raw_path,
                        norm_path,
                        stmt.col_str(1)?,
                        stmt.col_opt_i64(2)?,
                        stmt.col_opt_i64(3)?,
                        stmt.col_str(4)?,
                    ));
                }
            }
            drop(stmt);

            for (raw_path, norm_path, action, dl, ul, prio) in rekey_rows {
                conn.execute(
                    "DELETE FROM preserved_rule_overrides WHERE exe_path = ?1",
                    &[SqlParam::from(&raw_path)],
                )?;
                conn.execute(
                    "INSERT OR IGNORE INTO preserved_rule_overrides(exe_path, action, download_kbps, upload_kbps, priority)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    &[
                        SqlParam::from(&norm_path),
                        SqlParam::from(&action),
                        match dl {
                            Some(v) => SqlParam::from(v),
                            None => SqlParam::Null,
                        },
                        match ul {
                            Some(v) => SqlParam::from(v),
                            None => SqlParam::Null,
                        },
                        SqlParam::from(&prio),
                    ],
                )?;
            }

            for v in [1i64, 2i64, 3i64, 4i64, 5i64] {
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, datetime('now'))",
                    &[SqlParam::from(v)],
                )?;
            }
            Ok(())
        })?;
        return Ok(false);
    }

    let mut has_legacy_stmt = db.prepare("SELECT 1 FROM app_families LIMIT 1")?;
    let had_legacy_families = has_legacy_stmt.step_row()?;
    drop(has_legacy_stmt);

    db.transaction(|conn| {
        let mut stmt = conn.prepare(
            "SELECT e.exe_path, e.action, e.download_kbps, e.upload_kbps, e.priority,
                    e.grouping_reason_json, f.action, f.download_kbps, f.upload_kbps, f.priority
             FROM app_executables e
             LEFT JOIN app_families f ON f.id = e.family_id",
        )?;
        let mut preserved_rows = Vec::new();
        while stmt.step_row()? {
            let raw_path = stmt.col_str(0)?;
            let norm_path = normalize_windows_path(&raw_path);
            if norm_path.contains("build-script-")
                || norm_path.contains(r"\target-stage\")
                || norm_path.contains(r"\target\debug\")
                || norm_path.contains(r"\target\release\build\")
            {
                continue;
            }
            let e_action = stmt.col_str(1)?;
            let e_dl = stmt.col_opt_i64(2)?;
            let e_ul = stmt.col_opt_i64(3)?;
            let e_prio = stmt.col_str(4)?;
            let reason_json = stmt.col_str(5)?;
            let f_action = stmt.col_opt_str(6)?;
            let f_dl = stmt.col_opt_i64(7)?;
            let f_ul = stmt.col_opt_i64(8)?;
            let f_prio = stmt.col_opt_str(9)?;

            let is_root = reason_json.contains("\"root\"");
            let qualifies = matches!(e_action.as_str(), "allow" | "block")
                || e_dl.is_some()
                || e_ul.is_some()
                || e_prio != "normal"
                || (is_root
                    && (f_action.as_deref() == Some("allow")
                        || f_dl.is_some()
                        || f_ul.is_some()
                        || f_prio.as_deref().is_some_and(|p| p != "normal")));
            if !qualifies {
                continue;
            }

            let action = if matches!(e_action.as_str(), "allow" | "block") {
                e_action
            } else if is_root && matches!(f_action.as_deref(), Some("allow" | "block")) {
                f_action.unwrap_or(e_action)
            } else {
                e_action
            };
            let dl = e_dl.or(if is_root { f_dl } else { None });
            let ul = e_ul.or(if is_root { f_ul } else { None });
            let prio = if e_prio != "normal" {
                e_prio
            } else if is_root && f_prio.as_deref().is_some_and(|p| p != "normal") {
                f_prio.unwrap_or(e_prio)
            } else {
                e_prio
            };
            preserved_rows.push((norm_path, action, dl, ul, prio));
        }
        drop(stmt);

        for (norm_path, action, dl, ul, prio) in preserved_rows {
            conn.execute(
                "INSERT OR REPLACE INTO preserved_rule_overrides(exe_path, action, download_kbps, upload_kbps, priority)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    SqlParam::from(&norm_path),
                    SqlParam::from(&action),
                    match dl {
                        Some(v) => SqlParam::from(v),
                        None => SqlParam::Null,
                    },
                    match ul {
                        Some(v) => SqlParam::from(v),
                        None => SqlParam::Null,
                    },
                    SqlParam::from(&prio),
                ],
            )?;
        }

        conn.execute("DELETE FROM app_executables", &[])?;
        conn.execute("DELETE FROM app_families", &[])?;
        for v in [1i64, 2i64, 3i64, 4i64] {
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, datetime('now'))",
                &[SqlParam::from(v)],
            )?;
        }
        Ok(())
    })?;

    Ok(had_legacy_families)
}
