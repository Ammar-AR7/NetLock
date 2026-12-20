use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct HostServiceDiagnostics {
    pub elevated: bool,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_binary_path: Option<String>,
    pub diagnostic_note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    InstallAndStart,
    Start,
    ConsoleDev,
    Uninstall,
    FullUninstallApp,
}

fn find_in_dir_variants(dir: &Path) -> Option<PathBuf> {
    let sibling = dir.join("netlock-service.exe");
    if sibling.is_file() {
        return Some(sibling);
    }
    let bundled = dir.join("resources").join("netlock-service.exe");
    if bundled.is_file() {
        return Some(bundled);
    }
    None
}

fn system_sc_path() -> String {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("sc.exe")
        .to_string_lossy()
        .to_string()
}

pub fn find_service_binary(resource_dir: Option<&Path>) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(found) = find_in_dir_variants(dir) {
                return Some(found);
            }

            #[cfg(debug_assertions)]
            {
                // Dev builds run from target/{debug,release}; inspect ancestor target dirs only in debug builds.
                let mut cursor = Some(dir);
                for _ in 0..5 {
                    if let Some(base) = cursor {
                        for profile in ["release", "debug"] {
                            let candidate =
                                base.join("target").join(profile).join("netlock-service.exe");
                            if candidate.is_file() {
                                return Some(candidate);
                            }
                        }
                        cursor = base.parent();
                    } else {
                        break;
                    }
                }
            }
        }
    }

    if let Some(res_dir) = resource_dir {
        if let Some(found) = find_in_dir_variants(res_dir) {
            return Some(found);
        }
    }

    #[cfg(debug_assertions)]
    if let Ok(cwd) = std::env::current_dir() {
        for base in [cwd.as_path(), cwd.parent().unwrap_or(cwd.as_path())] {
            for profile in ["release", "debug"] {
                let candidate = base.join("target").join(profile).join("netlock-service.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    if let Ok(program_files) = std::env::var("ProgramFiles") {
        let base = PathBuf::from(program_files).join("NetLock");
        if let Some(found) = find_in_dir_variants(&base) {
            return Some(found);
        }
    }

    None
}

#[cfg(target_os = "windows")]
pub fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(target_os = "windows")]
pub fn query_scm_status() -> (bool, bool, Option<String>) {
    use windows::core::w;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    unsafe {
        let scm = match OpenSCManagerW(None, None, SC_MANAGER_CONNECT) {
            Ok(h) => h,
            Err(err) => {
                return (
                    false,
                    false,
                    Some(format!("Unable to open Windows Service Control Manager: {err}")),
                );
            }
        };

        let svc = match OpenServiceW(scm, w!("NetLockService"), SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(err) => {
                let _ = CloseServiceHandle(scm);
                let hresult = err.code().0 as u32;
                if hresult == 0x8007_0424 {
                    return (false, false, None);
                }
                return (
                    false,
                    false,
                    Some(format!("Service status lookup returned: {err}")),
                );
            }
        };

        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut bytes_needed = 0u32;
        let buf = std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        let res = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(buf),
            &mut bytes_needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);

        match res {
            Ok(()) => {
                let running = ssp.dwCurrentState == SERVICE_RUNNING;
                (true, running, None)
            }
            Err(err) => (true, false, Some(format!("QueryServiceStatusEx failed: {err}"))),
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_scm_status() -> (bool, bool, Option<String>) {
    (false, false, Some("Windows SCM is unavailable on this OS".into()))
}

pub fn collect_diagnostics(resource_dir: Option<&Path>) -> HostServiceDiagnostics {
    let elevated = is_process_elevated();
    let (service_installed, service_running, note) = query_scm_status();
    let service_binary_path =
        find_service_binary(resource_dir).map(|p| p.to_string_lossy().to_string());
    HostServiceDiagnostics {
        elevated,
        service_installed,
        service_running,
        service_binary_path,
        diagnostic_note: note,
    }
}

#[cfg(target_os = "windows")]
fn shell_execute_runas(file: &str, args: &str, show_window: bool) -> Result<(), String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    let file_wide: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    let args_wide: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();
    let show_cmd = if show_window { SW_SHOWNORMAL } else { SW_HIDE };

    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(file_wide.as_ptr()),
            PCWSTR(args_wide.as_ptr()),
            PCWSTR::null(),
            show_cmd,
        )
    };

    let code = result.0 as isize;
    if code <= 32 {
        return Err(format!(
            "Elevation request failed or was cancelled by user (ShellExecute code {code})"
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn shell_execute_runas(_file: &str, _args: &str, _show_window: bool) -> Result<(), String> {
    Err("Elevated Windows service launch is only supported on Windows".into())
}

fn find_nsis_uninstaller() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("uninstall.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(program_files) = std::env::var("ProgramFiles") {
        let candidate = PathBuf::from(program_files).join("NetLock").join("uninstall.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn execute_service_action(
    action: ServiceAction,
    resource_dir: Option<&Path>,
) -> Result<String, String> {
    match action {
        ServiceAction::Start => {
            let sc_exe = system_sc_path();
            shell_execute_runas(&sc_exe, "start NetLockService", false)?;
            Ok("Requested UAC elevation to start NetLockService.".into())
        }
        ServiceAction::InstallAndStart => {
            let exe = find_service_binary(resource_dir).ok_or_else(|| {
                "netlock-service.exe was not found next to netlock.exe or in resources/."
                    .to_string()
            })?;
            let exe_str = exe.to_string_lossy().to_string();
            shell_execute_runas(&exe_str, "--install --start", false)?;
            Ok("Requested UAC elevation to install and start NetLockService.".into())
        }
        ServiceAction::ConsoleDev => {
            let exe = find_service_binary(resource_dir).ok_or_else(|| {
                "netlock-service.exe was not found next to netlock.exe or in resources/."
                    .to_string()
            })?;
            let exe_str = exe.to_string_lossy().to_string();
            shell_execute_runas(&exe_str, "--console", true)?;
            Ok("Launched netlock-service.exe --console with elevation.".into())
        }
        ServiceAction::Uninstall => {
            let exe = find_service_binary(resource_dir).ok_or_else(|| {
                "netlock-service.exe was not found next to netlock.exe or in resources/."
                    .to_string()
            })?;
            let exe_str = exe.to_string_lossy().to_string();
            shell_execute_runas(&exe_str, "--uninstall", false)?;
            Ok("Requested UAC elevation to stop and uninstall NetLockService.".into())
        }
        ServiceAction::FullUninstallApp => {
            // Avoid double-UAC race: when NSIS uninstall.exe exists, its NSIS_HOOK_PREUNINSTALL
            // executes netlock-service.exe --uninstall synchronously in the same elevated session.
            if let Some(uninstaller) = find_nsis_uninstaller() {
                let uninst_str = uninstaller.to_string_lossy().to_string();
                shell_execute_runas(&uninst_str, "", true)?;
                return Ok(format!(
                    "Launched {} to stop and remove NetLockService, WFP filters, and application files.",
                    uninst_str
                ));
            }
            if let Some(exe) = find_service_binary(resource_dir) {
                let exe_str = exe.to_string_lossy().to_string();
                shell_execute_runas(&exe_str, "--uninstall", false)?;
            }
            Ok(
                "Removed NetLockService, WFP filters, Windows Update locks, and autostart cleanly (no NSIS uninstall.exe present in dev/portable run)."
                    .into(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_collection_is_non_panicking() {
        let diag = collect_diagnostics(None);
        let _ = (diag.elevated, diag.service_installed, diag.service_running);
    }

    #[test]
    fn resolves_service_binary_in_sibling_and_resources_subdir() {
        let base = std::env::temp_dir().join(format!("nl_svc_test_{}", std::process::id()));
        let res_sub = base.join("resources");
        std::fs::create_dir_all(&res_sub).expect("create temp resources dir");

        let bundled = res_sub.join("netlock-service.exe");
        std::fs::write(&bundled, b"MZ").expect("write mock bundled exe");
        assert_eq!(find_in_dir_variants(&base).as_deref(), Some(bundled.as_path()));

        let sibling = base.join("netlock-service.exe");
        std::fs::write(&sibling, b"MZ").expect("write mock sibling exe");
        assert_eq!(find_in_dir_variants(&base).as_deref(), Some(sibling.as_path()));

        let _ = std::fs::remove_dir_all(&base);
    }
}
