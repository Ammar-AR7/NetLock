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
    priority TEXT NOT NULL DEFAULT 'normal'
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

/// Applies idempotent schema creation + v2 migration (preserving user per-exe rules and wiping corrupted pre-v2 buckets).
/// Returns `true` when v2 migration wiped legacy buckets and requires a clean initial app scan.
pub fn migrate(db: &SqliteDb) -> DomainResult<bool> {
    db.execute_batch(SCHEMA_SQL)?;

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

    let mut v2_stmt = db.prepare("SELECT 1 FROM schema_migrations WHERE version = ?1 LIMIT 1")?;
    v2_stmt.bind_all(&[SqlParam::from(2i64)])?;
    let v2_exists = v2_stmt.step_row()?;
    drop(v2_stmt);

    if v2_exists {
        db.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, datetime('now'))",
            &[],
        )?;
        return Ok(false);
    }

    let mut has_legacy_stmt = db.prepare("SELECT 1 FROM app_families LIMIT 1")?;
    let had_legacy_families = has_legacy_stmt.step_row()?;
    drop(has_legacy_stmt);

    db.transaction(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO preserved_rule_overrides(exe_path, action, download_kbps, upload_kbps, priority)
             SELECT LOWER(TRIM(exe_path)), action, download_kbps, upload_kbps, priority
             FROM app_executables
             WHERE action IN ('allow', 'block')
                OR download_kbps IS NOT NULL
                OR upload_kbps IS NOT NULL
                OR priority != 'normal'",
            &[],
        )?;
        conn.execute("DELETE FROM app_executables", &[])?;
        conn.execute("DELETE FROM app_families", &[])?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, datetime('now'))",
            &[],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, datetime('now'))",
            &[],
        )?;
        Ok(())
    })?;

    Ok(had_legacy_families)
}
