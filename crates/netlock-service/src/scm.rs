use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::sync::watch;
use tracing::{error, info, warn};
use windows::Win32::Foundation::{
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_DOES_NOT_EXIST, NO_ERROR,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};
use windows::core::{PCWSTR, PWSTR};

pub const SERVICE_NAME: &str = "NetLockService";
pub const SERVICE_DISPLAY_NAME: &str = "NetLock Firewall & Traffic Service";
const SERVICE_DESCRIPTION_TEXT: &str =
    "Enforces NetLock per-application WFP firewall rules, real-time traffic monitoring, data quotas, and taskbar speed metrics.";
const SERVICE_DELETE_ACCESS: u32 = 0x0001_0000;

struct ScGuard(SC_HANDLE);
impl Drop for ScGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceScmStatus {
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    pub state_code: u32,
    pub start_type: Option<u32>,
    pub elevated: bool,
}

/// Handle allowing the service runtime to report `SERVICE_START_PENDING` checkpoints
/// and transition to `SERVICE_RUNNING` only after critical initialization finishes.
#[derive(Clone)]
pub struct ServiceStartupHandle {
    active: bool,
    checkpoint: Arc<AtomicU32>,
    running_reported: Arc<AtomicBool>,
}

impl ServiceStartupHandle {
    pub fn noop() -> Self {
        Self {
            active: false,
            checkpoint: Arc::new(AtomicU32::new(1)),
            running_reported: Arc::new(AtomicBool::new(false)),
        }
    }

    fn scm_active() -> Self {
        Self {
            active: true,
            checkpoint: Arc::new(AtomicU32::new(1)),
            running_reported: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn report_pending(&self, wait_hint_ms: u32) {
        if !self.active || self.running_reported.load(Ordering::Acquire) {
            return;
        }
        let cp = self.checkpoint.fetch_add(1, Ordering::Relaxed) + 1;
        update_status(SERVICE_START_PENDING, false, 0, cp, wait_hint_ms);
    }

    pub fn mark_running(&self) {
        if !self.active {
            return;
        }
        if self
            .running_reported
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            update_status(SERVICE_RUNNING, true, 0, 0, 0);
            info!("NetLockService entered SERVICE_RUNNING state");
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn set_service_description(svc: SC_HANDLE) {
    let mut desc_w = wide_null(SERVICE_DESCRIPTION_TEXT);
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(desc_w.as_mut_ptr()),
    };
    if let Err(err) = unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&desc as *const SERVICE_DESCRIPTIONW).cast()),
        )
    } {
        warn!("ChangeServiceConfig2W description warning: {err}");
    }
}

pub fn query_service_status() -> ServiceScmStatus {
    let elevated = netlock_engine::is_process_elevated();
    let mut out = ServiceScmStatus {
        service_name: SERVICE_NAME.to_string(),
        installed: false,
        running: false,
        state_code: 0,
        start_type: None,
        elevated,
    };

    let Ok(scm) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }) else {
        return out;
    };
    let _scm_g = ScGuard(scm);

    let name_w = wide_null(SERVICE_NAME);
    let Ok(svc) = (unsafe {
        OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    }) else {
        return out;
    };
    let _svc_g = ScGuard(svc);
    out.installed = true;

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes = 0u32;
    let slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    if unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(slice), &mut bytes) }.is_ok() {
        out.state_code = ssp.dwCurrentState.0;
        out.running = ssp.dwCurrentState == SERVICE_RUNNING;
    }

    let mut cfg_needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut cfg_needed) };
    if cfg_needed > 0 {
        let words = (cfg_needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
        if unsafe {
            QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                buf_bytes,
                &mut cfg_needed,
            )
        }
        .is_ok()
        {
            let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
            out.start_type = Some(cfg.dwStartType.0);
        }
    }

    out
}

pub fn install_service(auto_start_now: bool) -> Result<()> {
    let exe_path = std::env::current_exe().context("resolve current exe path")?;
    let bin_cmd = format!("\"{}\"", exe_path.display());

    let scm = unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        )
    }
    .context("OpenSCManagerW failed (Administrator elevation required)")?;
    let _scm_g = ScGuard(scm);

    let name_w = wide_null(SERVICE_NAME);
    let display_w = wide_null(SERVICE_DISPLAY_NAME);
    let bin_w = wide_null(&bin_cmd);

    let svc = match unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) } {
        Ok(existing) => {
            unsafe {
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(display_w.as_ptr()),
                )
            }
            .context("ChangeServiceConfigW failed updating binary path")?;
            existing
        }
        Err(err) if err.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => unsafe {
            CreateServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                PCWSTR(display_w.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(bin_w.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(), // LocalSystem
                PCWSTR::null(),
            )
        }
        .context("CreateServiceW failed")?,
        Err(err) => {
            return Err(anyhow::anyhow!("OpenServiceW failed: {err}"));
        }
    };
    let _svc_g = ScGuard(svc);
    set_service_description(svc);

    if auto_start_now {
        let _ = unsafe { StartServiceW(svc, None) };
    }
    Ok(())
}

pub fn uninstall_service() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .context("OpenSCManagerW failed (Administrator elevation required)")?;
    let _scm_g = ScGuard(scm);

    let name_w = wide_null(SERVICE_NAME);
    let svc = unsafe {
        OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_DELETE_ACCESS,
        )
    }
    .context("OpenServiceW failed")?;
    let _svc_g = ScGuard(svc);

    let mut st = SERVICE_STATUS::default();
    let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) };
    for _ in 0..40 {
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        let slice = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        if unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(slice), &mut needed) }.is_ok()
            && ssp.dwCurrentState == SERVICE_STOPPED
        {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    unsafe { DeleteService(svc) }.context("DeleteService failed")?;
    Ok(())
}

struct ServiceDispatchCtx {
    shutdown_tx: watch::Sender<bool>,
    runner: Arc<dyn Fn(watch::Receiver<bool>, ServiceStartupHandle) -> Result<()> + Send + Sync>,
}

static DISPATCH_CTX: OnceLock<ServiceDispatchCtx> = OnceLock::new();
static STATUS_HANDLE: OnceLock<isize> = OnceLock::new();

pub enum DispatchOutcome {
    ExecutedAsService,
    NotStartedByScm,
}

pub fn try_run_as_service<F>(runner: F) -> Result<DispatchOutcome>
where
    F: Fn(watch::Receiver<bool>, ServiceStartupHandle) -> Result<()> + Send + Sync + 'static,
{
    let (shutdown_tx, _rx) = watch::channel(false);
    let _ = DISPATCH_CTX.set(ServiceDispatchCtx {
        shutdown_tx,
        runner: Arc::new(runner),
    });

    let mut svc_name_w = wide_null(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(svc_name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        Ok(()) => Ok(DispatchOutcome::ExecutedAsService),
        Err(err) => {
            if err.code() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.to_hresult() {
                Ok(DispatchOutcome::NotStartedByScm)
            } else {
                Err(anyhow::anyhow!("StartServiceCtrlDispatcherW failed: {err}"))
            }
        }
    }
}

fn update_status(
    state: SERVICE_STATUS_CURRENT_STATE,
    accept_controls: bool,
    exit_code: u32,
    checkpoint: u32,
    wait_hint_ms: u32,
) {
    let Some(&raw_h) = STATUS_HANDLE.get() else {
        return;
    };
    let handle = SERVICE_STATUS_HANDLE(raw_h as *mut core::ffi::c_void);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if accept_controls {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            update_status(SERVICE_STOP_PENDING, false, 0, 1, 10_000);
            if let Some(ctx) = DISPATCH_CTX.get() {
                let _ = ctx.shutdown_tx.send(true);
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w = wide_null(SERVICE_NAME);
    let handle = match RegisterServiceCtrlHandlerExW(
        PCWSTR(name_w.as_ptr()),
        Some(service_ctrl_handler),
        None,
    ) {
        Ok(h) => h,
        Err(err) => {
            error!("RegisterServiceCtrlHandlerExW failed: {err}");
            return;
        }
    };
    let _ = STATUS_HANDLE.set(handle.0 as isize);
    update_status(SERVICE_START_PENDING, false, 0, 1, 10_000);

    let Some(ctx) = DISPATCH_CTX.get() else {
        update_status(SERVICE_STOPPED, false, 1, 0, 0);
        return;
    };

    let startup = ServiceStartupHandle::scm_active();
    let rx = ctx.shutdown_tx.subscribe();
    let res = (ctx.runner)(rx, startup);
    let exit_code = if let Err(err) = res {
        error!("Service runner terminated with error: {err}");
        1
    } else {
        0
    };
    update_status(SERVICE_STOPPED, false, exit_code, 0, 0);
}
