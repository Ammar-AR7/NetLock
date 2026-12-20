pub mod error;
pub mod models;
pub mod ports;

pub use error::{DomainError, DomainResult};
pub use models::*;
pub use ports::*;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_exe(id: &str, path: &str, action: RuleAction, parent_exe_id: Option<&str>) -> AppExecutable {
        let now = Utc::now();
        AppExecutable {
            id: id.to_string(),
            family_id: "fam_test".to_string(),
            name: id.to_string(),
            exe_path: path.to_string(),
            install_dir: parent_folder(path),
            publisher: Some("Acme Corp".to_string()),
            publisher_verified: true,
            product_name: Some("Acme Suite".to_string()),
            version: Some("1.0.0".to_string()),
            icon_base64: None,
            action,
            speed_limit: SpeedLimitRule::default(),
            grouping_reason: AppGroupingReason::Root,
            parent_exe_id: parent_exe_id.map(str::to_string),
            active_pids: vec![],
            is_running: false,
            is_system_critical: false,
            is_windows_update_component: false,
            discovery_source: DiscoverySource::ProgramFiles,
            process_role: ProcessRole::default(),
            partial_guardrail_note: None,
            network_capable: true,
            first_seen_at: now,
            last_seen_at: now,
        }
    }

    #[test]
    fn default_firewall_mode_is_whitelist_guard() {
        assert_eq!(FirewallMode::default(), FirewallMode::WhitelistGuard);
        assert_eq!(AppSettings::default().firewall_mode, FirewallMode::WhitelistGuard);
    }

    #[test]
    fn family_inheritance_and_child_override_work() {
        let family = AppFamily {
            id: "fam_test".to_string(),
            name: "Acme Suite".to_string(),
            publisher: Some("Acme Corp".to_string()),
            publisher_verified: true,
            install_root: r"c:\program files\acme".to_string(),
            icon_base64: None,
            action: RuleAction::Allow,
            speed_limit: SpeedLimitRule {
                download_kbps: Some(500),
                upload_kbps: None,
                priority: TrafficPriority::High,
            },
            executables: vec![
                make_exe("parent", r"C:\Program Files\Acme\app.exe", RuleAction::Allow, None),
                make_exe("child_inherit", r"C:\Program Files\Acme\helper.exe", RuleAction::Inherit, Some("parent")),
                make_exe("child_blocked", r"C:\Program Files\Acme\updater.exe", RuleAction::Block, Some("parent")),
                make_exe("grandchild_from_blocked", r"C:\Program Files\Acme\sub.exe", RuleAction::Inherit, Some("child_blocked")),
            ],
            scoped_runtimes: vec![],
            is_system_group: false,
        };

        assert_eq!(family.effective_action_for("parent"), RuleAction::Allow);
        assert_eq!(family.effective_action_for("child_inherit"), RuleAction::Allow);
        assert_eq!(family.effective_action_for("child_blocked"), RuleAction::Block);
        assert_eq!(family.effective_action_for("grandchild_from_blocked"), RuleAction::Block);
        assert_eq!(family.effective_speed_limit_for("child_inherit").download_kbps, Some(500));
    }

    #[test]
    fn stable_ids_are_case_and_slash_insensitive() {
        let a = stable_app_id(r#"  "\\?\C:/Program Files/Foo/App.exe"  "#);
        let b = stable_app_id(r"c:\program files\foo\app.exe");
        assert_eq!(a, b);
    }

    #[test]
    fn core_guardrails_keep_critical_os_rules_immutable() {
        let off = CoreGuardrail::baseline(false);
        assert!(off.iter().any(|g| g.category == GuardrailCategory::Loopback && g.immutable && g.active));
        assert!(off.iter().any(|g| g.category == GuardrailCategory::Dhcp && g.immutable && g.active));
        assert!(off.iter().any(|g| g.category == GuardrailCategory::DnsClient && g.immutable && g.active));
        assert!(off.iter().any(|g| g.category == GuardrailCategory::Rdp && g.immutable && g.active));
        assert!(off.iter().any(|g| g.category == GuardrailCategory::CloudflareWarp && !g.active));

        let on = CoreGuardrail::baseline(true);
        assert!(on.iter().any(|g| g.category == GuardrailCategory::CloudflareWarp && g.active));
        assert!(on.iter().any(|g| g.category == GuardrailCategory::EncryptedDns && g.active));
    }

    #[test]
    fn quota_trigger_respects_continue_snooze_and_cut() {
        let now = Utc::now();
        let mut profile = NetworkProfile::default_unknown_policy();
        profile.quota_enabled = true;
        profile.quota_limit_bytes = 1000;
        profile.bytes_used_today = 1200;

        assert!(profile.should_trigger_quota(now));

        profile.quota_continued_until = Some(now + chrono::Duration::minutes(30));
        assert!(!profile.should_trigger_quota(now));

        profile.quota_continued_until = None;
        profile.quota_cut_active = true;
        assert!(!profile.should_trigger_quota(now));
    }

    #[test]
    fn app_settings_serde_default_backwards_compat() {
        let v1_json = r##"{
            "locale": "en",
            "theme_mode": "light",
            "primary_color": "#10B981",
            "autostart_enabled": false,
            "warp_dns_guard_enabled": true,
            "windows_update_block_enabled": true,
            "firewall_mode": "monitor_only"
        }"##;
        let parsed: AppSettings = serde_json::from_str(v1_json).expect("deserialize v1 settings");
        assert_eq!(parsed.locale, "en");
        assert_eq!(parsed.theme_mode, "light");
        assert_eq!(parsed.primary_color, "#10B981");
        assert!(!parsed.autostart_enabled);
        assert!(parsed.warp_dns_guard_enabled);
        assert!(parsed.windows_update_block_enabled);
        assert_eq!(parsed.firewall_mode, FirewallMode::MonitorOnly);
        assert!(!parsed.taskbar_widget_enabled);
        assert_eq!(parsed.taskbar_widget_metric, "today");
        assert!(parsed.taskbar_widget_show_total);
        assert_eq!(parsed.taskbar_widget_offset_x, 0);
        assert_eq!(parsed.taskbar_widget_offset_y, 0);
        assert!(parsed.notify_on_new_app_install);

        let empty: AppSettings = serde_json::from_str("{}").expect("deserialize empty settings");
        assert_eq!(empty, AppSettings::default());
    }

    #[test]
    fn activity_event_kind_new_app_installed_serde() {
        let encoded = serde_json::to_string(&ActivityEventKind::NewAppInstalled)
            .expect("serialize new_app_installed");
        assert_eq!(encoded, r#""new_app_installed""#);
        let decoded: ActivityEventKind =
            serde_json::from_str(&encoded).expect("deserialize new_app_installed");
        assert_eq!(decoded, ActivityEventKind::NewAppInstalled);
    }

    #[test]
    fn core_guardrails_ports_match_descriptions() {
        let guardrails = CoreGuardrail::baseline(true);
        let enc_dns = guardrails
            .iter()
            .find(|g| g.id == "guard_encrypted_dns")
            .expect("encrypted dns guardrail");
        assert_eq!(enc_dns.ports, vec![443, 853, 5443]);
        assert!(enc_dns.description.contains("443"));
        assert!(enc_dns.description.contains("853"));
        assert!(enc_dns.description.contains("5443"));

        let warp = guardrails
            .iter()
            .find(|g| g.id == "guard_cloudflare_warp")
            .expect("warp guardrail");
        assert!(warp.ports.contains(&1701));
        assert!(warp.description.contains("1701"));
    }
}
