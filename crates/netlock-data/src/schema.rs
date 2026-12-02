use netlock_domain::DomainResult;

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

/// Applies idempotent schema creation + v2/v3 migrations (preserving user rules while
/// consolidating legacy fragmented families into clean v3 buckets).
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

    let mut v3_stmt = db.prepare("SELECT 1 FROM schema_migrations WHERE version = ?1 LIMIT 1")?;
    v3_stmt.bind_all(&[SqlParam::from(3i64)])?;
    let v3_exists = v3_stmt.step_row()?;
    drop(v3_stmt);

    if v3_exists {
        for v in [1i64, 2i64] {
            db.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, datetime('now'))",
                &[SqlParam::from(v)],
            )?;
        }
        return Ok(false);
    }

    let mut has_legacy_stmt = db.prepare("SELECT 1 FROM app_families LIMIT 1")?;
    let had_legacy_families = has_legacy_stmt.step_row()?;
    drop(has_legacy_stmt);

    db.transaction(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO preserved_rule_overrides(exe_path, action, download_kbps, upload_kbps, priority)
             SELECT LOWER(TRIM(e.exe_path)),
                    CASE
                        WHEN e.action IN ('allow', 'block') THEN e.action
                        WHEN e.grouping_reason_json LIKE '%\"root\"%' AND f.action IN ('allow', 'block') THEN f.action
                        ELSE e.action
                    END,
                    COALESCE(e.download_kbps, CASE WHEN e.grouping_reason_json LIKE '%\"root\"%' THEN f.download_kbps ELSE NULL END),
                    COALESCE(e.upload_kbps, CASE WHEN e.grouping_reason_json LIKE '%\"root\"%' THEN f.upload_kbps ELSE NULL END),
                    CASE
                        WHEN e.priority != 'normal' THEN e.priority
                        WHEN e.grouping_reason_json LIKE '%\"root\"%' AND f.priority IS NOT NULL AND f.priority != 'normal' THEN f.priority
                        ELSE e.priority
                    END
             FROM app_executables e
             LEFT JOIN app_families f ON f.id = e.family_id
             WHERE (
                 e.action IN ('allow', 'block')
                 OR e.download_kbps IS NOT NULL
                 OR e.upload_kbps IS NOT NULL
                 OR e.priority != 'normal'
                 OR (
                     e.grouping_reason_json LIKE '%\"root\"%'
                     AND (
                         f.action = 'allow'
                         OR f.download_kbps IS NOT NULL
                         OR f.upload_kbps IS NOT NULL
                         OR (f.priority IS NOT NULL AND f.priority != 'normal')
                     )
                 )
             )
             AND LOWER(e.exe_path) NOT LIKE '%build-script-%'
             AND LOWER(e.exe_path) NOT LIKE '%\\target-stage\\%'
             AND LOWER(e.exe_path) NOT LIKE '%\\target\\debug\\%'
             AND LOWER(e.exe_path) NOT LIKE '%\\target\\release\\build\\%'",
            &[],
        )?;
        conn.execute("DELETE FROM app_executables", &[])?;
        conn.execute("DELETE FROM app_families", &[])?;
        for v in [1i64, 2i64, 3i64] {
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, datetime('now'))",
                &[SqlParam::from(v)],
            )?;
        }
        Ok(())
    })?;

    Ok(had_legacy_families)
}
