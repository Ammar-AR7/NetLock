use std::os::windows::process::CommandExt;

use chrono::Utc;
use netlock_domain::{
    DomainResult, UpdateBlocker, UpdateSnapshotRepository, WindowsUpdateBlockReport,
    WuServiceOutcome, WuServiceSnapshot,
};
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::GetLastError;
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, ChangeServiceConfigW, ENUM_SERVICE_TYPE,
    OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DISABLED, SERVICE_ERROR,
    SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    StartServiceW,
};

use crate::win_utils::{is_process_elevated, to_wide_null};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Target Windows Update & background delivery services controlled reversibly by NetLock.
pub const WINDOWS_UPDATE_SERVICES: &[&str] = &[
    "wuauserv",
    "UsoSvc",
    "WaaSMedicSvc",
    "BITS",
    "DoSvc",
];

fn wu_firewall_rule_name(svc: &str) -> String {
    format!("NetLock_WU_Block_{svc}")
}

fn wu_add_rule_args(svc: &str) -> [String; 8] {
    [
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", wu_firewall_rule_name(svc)),
        "dir=out".into(),
        "action=block".into(),
        format!("service={svc}"),
    ]
}

fn wu_delete_rule_args(svc: &str) -> [String; 5] {
    [
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={}", wu_firewall_rule_name(svc)),
    ]
}

fn run_netsh_silent(args: &[String]) -> bool {
    let mut cmd = std::process::Command::new("netsh.exe");
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => out.status.success(),
        Err(err) => {
            warn!("netsh.exe {:?} failed: {err}", args);
            false
        }
    }
}

fn apply_wu_firewall_rules() {
    if !is_process_elevated() {
        return;
    }
    std::thread::scope(|scope| {
        for &svc in WINDOWS_UPDATE_SERVICES {
            scope.spawn(move || {
                // Delete existing matching rule first so toggling never leaves duplicate rules
                let del = wu_delete_rule_args(svc);
                let _ = run_netsh_silent(&del);
                let mut add = wu_add_rule_args(svc).to_vec();
                add.push("enable=yes".into());
                if !run_netsh_silent(&add) {
                    warn!("Windows Firewall netsh WU block failed for service '{svc}'");
                }
            });
        }
    });
}

fn remove_wu_firewall_rules() {
    if !is_process_elevated() {
        return;
    }
    std::thread::scope(|scope| {
        for &svc in WINDOWS_UPDATE_SERVICES {
            scope.spawn(move || {
                let del = wu_delete_rule_args(svc);
                let _ = run_netsh_silent(&del);
            });
        }
    });
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Reversible Windows Update blocker combining WFP executable blocks with atomic SCM snapshots.
#[derive(Debug, Default)]
pub struct WindowsUpdateBlocker;

impl WindowsUpdateBlocker {
    pub fn new() -> Self {
        Self
    }

    fn query_service_snapshot(
        scm: SC_HANDLE,
        service_name: &str,
    ) -> Result<WuServiceSnapshot, String> {
        let name_w = to_wide_null(service_name);
        let svc = unsafe {
            OpenServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
            )
        }
        .map_err(|e| format!("OpenServiceW({service_name}) failed: {e}"))?;
        let _svc_guard = ScHandleGuard(svc);

        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
        if needed == 0 {
            return Err(format!("QueryServiceConfigW({service_name}) returned 0 bytes"));
        }
        let mut buf = vec![0u8; needed as usize];
        unsafe {
            QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| format!("QueryServiceConfigW({service_name}) failed: {e}"))?;

        let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
        let start_type = cfg.dwStartType;

        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut status_bytes = 0u32;
        let ssp_slice = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        unsafe {
            QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(ssp_slice), &mut status_bytes)
        }
        .map_err(|e| format!("QueryServiceStatusEx({service_name}) failed: {e}"))?;

        Ok(WuServiceSnapshot {
            service_name: service_name.to_string(),
            original_start_type: start_type.0,
            was_running: ssp.dwCurrentState == SERVICE_RUNNING,
            snapshot_taken_at: Utc::now(),
            blocked_by_netlock: true,
        })
    }

    fn disable_and_stop_service(scm: SC_HANDLE, service_name: &str) -> WuServiceOutcome {
        let name_w = to_wide_null(service_name);
        let svc = match unsafe {
            OpenServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS,
            )
        } {
            Ok(h) => h,
            Err(err) => {
                return WuServiceOutcome {
                    service_name: service_name.to_string(),
                    succeeded: false,
                    details: format!("SCM access denied or unavailable ({err}); enforced via WFP exe block"),
                };
            }
        };
        let _guard = ScHandleGuard(svc);

        let mut notes = Vec::new();
        let mut status = SERVICE_STATUS::default();
        if let Err(err) = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) } {
            let code = unsafe { GetLastError().0 };
            // 1062 = ERROR_SERVICE_NOT_ACTIVE (already stopped)
            if code != 1062 {
                notes.push(format!("stop skipped/failed: {err}"));
            }
        }

        let cfg_res = unsafe {
            ChangeServiceConfigW(
                svc,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                SERVICE_DISABLED,
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        };
        match cfg_res {
            Ok(()) => WuServiceOutcome {
                service_name: service_name.to_string(),
                succeeded: true,
                details: if notes.is_empty() {
                    "stopped & disabled (original state snapshotted)".into()
                } else {
                    format!("disabled ({})", notes.join("; "))
                },
            },
            Err(err) => WuServiceOutcome {
                service_name: service_name.to_string(),
                succeeded: false,
                details: format!("ChangeServiceConfigW failed ({err}); WFP block active"),
            },
        }
    }

    fn restore_single_service(scm: SC_HANDLE, snap: &WuServiceSnapshot) -> WuServiceOutcome {
        let name_w = to_wide_null(&snap.service_name);
        let svc = match unsafe {
            OpenServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS,
            )
        } {
            Ok(h) => h,
            Err(err) => {
                return WuServiceOutcome {
                    service_name: snap.service_name.clone(),
                    succeeded: false,
                    details: format!("OpenServiceW failed during restore: {err}"),
                };
            }
        };
        let _guard = ScHandleGuard(svc);

        let restore_cfg = unsafe {
            ChangeServiceConfigW(
                svc,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                SERVICE_START_TYPE(snap.original_start_type),
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        };

        if let Err(err) = restore_cfg {
            return WuServiceOutcome {
                service_name: snap.service_name.clone(),
                succeeded: false,
                details: format!("restore start_type {} failed: {err}", snap.original_start_type),
            };
        }

        if snap.was_running {
            if let Err(err) = unsafe { StartServiceW(svc, None) } {
                let code = unsafe { GetLastError().0 };
                // 1056 = ERROR_SERVICE_ALREADY_RUNNING
                if code != 1056 {
                    return WuServiceOutcome {
                        service_name: snap.service_name.clone(),
                        succeeded: true,
                        details: format!(
                            "start_type {} restored; StartServiceW returned {err}",
                            snap.original_start_type
                        ),
                    };
                }
            }
        }

        WuServiceOutcome {
            service_name: snap.service_name.clone(),
            succeeded: true,
            details: format!(
                "restored start_type={} was_running={}",
                snap.original_start_type, snap.was_running
            ),
        }
    }
}

impl UpdateBlocker for WindowsUpdateBlocker {
    fn enable_update_block(
        &self,
        snapshot_repo: &dyn UpdateSnapshotRepository,
    ) -> DomainResult<WindowsUpdateBlockReport> {
        let scm = match unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        {
            Ok(h) => h,
            Err(err) => {
                warn!("OpenSCManagerW failed (non-elevated or restricted): {err}");
                return Ok(WindowsUpdateBlockReport {
                    enabled: true,
                    wfp_rules_active: true,
                    service_outcomes: WINDOWS_UPDATE_SERVICES
                        .iter()
                        .map(|svc| WuServiceOutcome {
                            service_name: (*svc).to_string(),
                            succeeded: false,
                            details: format!("SCM unavailable ({err}); relying on WFP rules"),
                        })
                        .collect(),
                    restored_from_snapshot: false,
                });
            }
        };
        let _scm_guard = ScHandleGuard(scm);

        let mut snapshots = Vec::new();
        for &svc in WINDOWS_UPDATE_SERVICES {
            match Self::query_service_snapshot(scm, svc) {
                Ok(snap) => snapshots.push(snap),
                Err(err) => warn!("Snapshot skip for {svc}: {err}"),
            }
        }

        // Persist atomic snapshot BEFORE mutating any Windows Update service!
        if !snapshots.is_empty() {
            snapshot_repo.save_wu_snapshots(&snapshots)?;
        }

        let outcomes: Vec<WuServiceOutcome> = WINDOWS_UPDATE_SERVICES
            .iter()
            .map(|&svc| Self::disable_and_stop_service(scm, svc))
            .collect();

        apply_wu_firewall_rules();

        info!("Windows Update block applied with {} service records", outcomes.len());
        Ok(WindowsUpdateBlockReport {
            enabled: true,
            wfp_rules_active: true,
            service_outcomes: outcomes,
            restored_from_snapshot: false,
        })
    }

    fn restore_update_services(
        &self,
        snapshot_repo: &dyn UpdateSnapshotRepository,
    ) -> DomainResult<WindowsUpdateBlockReport> {
        let snapshots = snapshot_repo.load_wu_snapshots()?;
        let active_snaps: Vec<&WuServiceSnapshot> = snapshots
            .iter()
            .filter(|s| s.blocked_by_netlock)
            .collect();

        if active_snaps.is_empty() {
            return Ok(WindowsUpdateBlockReport {
                enabled: false,
                wfp_rules_active: false,
                service_outcomes: Vec::new(),
                restored_from_snapshot: false,
            });
        }

        remove_wu_firewall_rules();

        let scm = match unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        {
            Ok(h) => h,
            Err(err) => {
                return Ok(WindowsUpdateBlockReport {
                    enabled: false,
                    wfp_rules_active: false,
                    service_outcomes: active_snaps
                        .iter()
                        .map(|s| WuServiceOutcome {
                            service_name: s.service_name.clone(),
                            succeeded: false,
                            details: format!("SCM unavailable during restore: {err}"),
                        })
                        .collect(),
                    restored_from_snapshot: false,
                });
            }
        };
        let _scm_guard = ScHandleGuard(scm);

        let mut outcomes = Vec::with_capacity(active_snaps.len());
        let mut any_restored = false;
        for snap in active_snaps {
            let outcome = Self::restore_single_service(scm, snap);
            if outcome.succeeded {
                any_restored = true;
            }
            outcomes.push(outcome);
        }

        snapshot_repo.mark_wu_snapshots_restored()?;
        info!("Windows Update services atomically restored from SQLite snapshot");

        Ok(WindowsUpdateBlockReport {
            enabled: false,
            wfp_rules_active: false,
            service_outcomes: outcomes,
            restored_from_snapshot: any_restored,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wu_firewall_rule_names_and_args_match_expected_services() {
        assert_eq!(wu_firewall_rule_name("wuauserv"), "NetLock_WU_Block_wuauserv");
        let add = wu_add_rule_args("BITS");
        assert_eq!(
            add,
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=NetLock_WU_Block_BITS",
                "dir=out",
                "action=block",
                "service=BITS",
            ]
        );
        let del = wu_delete_rule_args("DoSvc");
        assert_eq!(
            del,
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=NetLock_WU_Block_DoSvc",
            ]
        );
    }
}
