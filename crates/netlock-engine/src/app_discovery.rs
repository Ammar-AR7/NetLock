use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use netlock_domain::{
    AppDiscovery, AppExecutable, AppFamily, AppGroupingReason, DiscoverySource, DomainResult,
    ProcessRole, RuleAction, ScopedRuntimeUsage, SpeedLimitRule, normalize_windows_path,
    parent_folder, stable_app_id, stable_family_id,
};
use parking_lot::Mutex;
use tracing::debug;
use walkdir::WalkDir;
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDIBits, GetObjectW,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptMsgGetParam, CryptQueryObject, HCERTSTORE, X509_ASN_ENCODING,
    PKCS_7_ASN_ENCODING, CERT_FIND_SUBJECT_CERT, CERT_INFO,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
use windows::core::PCWSTR;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS};

use crate::etw_traffic::{active_socket_pids, lookup_pid_exe_path};
use crate::win_utils::{
    OwnedHandle, aligned_buffer_capacity_bytes, aligned_byte_buffer, from_wide_slice,
    to_wide_null, windows_root,
};

const METADATA_CACHE_CAP: usize = 2048;
const APPX_MANIFEST_MAX_BYTES: u64 = 1024 * 1024;
const LNK_FILE_MAX_BYTES: u64 = 256 * 1024;
const MSIX_LOGO_MAX_BYTES: u64 = 512 * 1024;

pub const WINDOWS_SYSTEM_FAMILY_ID: &str = "fam_windows_system";

#[derive(Debug, Clone)]
pub struct DiscoveredCandidate {
    pub exe_path: String,
    pub display_name: String,
    pub install_dir: String,
    pub publisher: Option<String>,
    pub publisher_verified: bool,
    pub product_name: Option<String>,
    pub version: Option<String>,
    pub icon_base64: Option<String>,
    pub active_pids: Vec<u32>,
    pub parent_pids: Vec<u32>,
    pub discovery_source: DiscoverySource,
}

const OS_INFRASTRUCTURE_EXES: &[&str] = &[
    "services.exe",
    "svchost.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "wininit.exe",
    "winlogon.exe",
    "userinit.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "backgroundtaskhost.exe",
    "ctfmon.exe",
    "searchindexer.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "widgetservice.exe",
    "dashost.exe",
    "fontdrvhost.exe",
    "audiodg.exe",
    "sppsvc.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
];

const SHARED_RUNTIME_EXES: &[&str] = &[
    "cmd.exe",
    "conhost.exe",
    "openconsole.exe",
    "windowsterminal.exe",
    "powershell.exe",
    "pwsh.exe",
    "msedgewebview2.exe",
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "wscript.exe",
    "cscript.exe",
];

fn exe_file_name_lower(exe_path: &str) -> String {
    let norm = normalize_windows_path(exe_path);
    norm.rsplit('\\').next().unwrap_or(&norm).to_string()
}

pub fn is_windows_os_dir(dir: &str) -> bool {
    let norm = normalize_windows_path(dir);
    let win = normalize_windows_path(&windows_root());
    norm == win
        || norm == format!("{win}\\system32")
        || norm == format!("{win}\\syswow64")
        || norm.starts_with(&format!("{win}\\system32\\"))
        || norm.starts_with(&format!("{win}\\syswow64\\"))
        || norm == format!("{win}\\winsxs")
        || norm.starts_with(&format!("{win}\\winsxs\\"))
        || norm == format!("{win}\\immersivecontrolpanel")
        || norm.starts_with(&format!("{win}\\immersivecontrolpanel\\"))
        || norm == format!("{win}\\systemresources")
        || norm.starts_with(&format!("{win}\\systemresources\\"))
        || norm == format!("{win}\\servicing")
        || norm.starts_with(&format!("{win}\\servicing\\"))
        || norm == format!("{win}\\diagnostics")
        || norm.starts_with(&format!("{win}\\diagnostics\\"))
}

pub fn is_transient_artifact_path(exe_path: &str) -> bool {
    let norm = normalize_windows_path(exe_path);
    let fname = norm.rsplit('\\').next().unwrap_or(&norm);
    norm.contains(r"\target-stage\")
        || norm.contains(r"\target\debug\")
        || norm.contains(r"\target\release\build\")
        || norm.contains(r"\appdata\local\temp\")
        || fname.starts_with("build-script-")
}

fn is_standalone_user_windows_app(norm_path: &str) -> bool {
    let win = normalize_windows_path(&windows_root());
    if norm_path.contains(r"\program files\windowsapps\") {
        return true;
    }
    let sys_apps_prefix = format!("{win}\\systemapps\\");
    if let Some(rest) = norm_path.strip_prefix(&sys_apps_prefix) {
        let pkg = rest.split('\\').next().unwrap_or("");
        return pkg.starts_with("microsoft.microsoftedge")
            || pkg.starts_with("microsoft.windows.photos")
            || pkg.starts_with("microsoft.windowscalculator")
            || pkg.starts_with("microsoft.windowsterminal")
            || pkg.starts_with("microsoft.windowsstore")
            || pkg.starts_with("microsoft.screensketch");
    }
    false
}

fn is_windows_system_exe(
    exe_path: &str,
    publisher: Option<&str>,
    publisher_verified: bool,
    role: ProcessRole,
) -> bool {
    if role == ProcessRole::SharedRuntime {
        return false;
    }
    let norm = normalize_windows_path(exe_path);
    if is_standalone_user_windows_app(&norm) {
        return false;
    }
    let win = normalize_windows_path(&windows_root());
    let win_prefix = format!("{win}\\");
    if !norm.starts_with(&win_prefix) {
        return false;
    }
    let parent = parent_folder(&norm);
    if parent != win && is_windows_os_dir(&parent) {
        return true;
    }
    if norm.starts_with(&format!("{win}\\systemapps\\")) {
        return true;
    }
    if matches!(
        exe_file_name_lower(&norm).as_str(),
        "explorer.exe" | "regedit.exe" | "helppane.exe" | "splwow64.exe" | "hh.exe" | "write.exe"
    ) {
        return true;
    }
    publisher_verified
        && publisher.is_some_and(|p| p.to_ascii_lowercase().contains("microsoft"))
}

fn is_generic_drop_dir(root: &str) -> bool {
    let norm = normalize_windows_path(root);
    let last = norm.rsplit('\\').next().unwrap_or(&norm);
    norm.len() <= 2
        || matches!(last, "temp" | "tmp" | "downloads" | "desktop" | "system32" | "syswow64" | "windows")
        || norm.ends_with("\\windows\\temp")
        || norm.ends_with("\\appdata\\local\\temp")
}

fn is_dedicated_app_root(install_root: &str) -> bool {
    let norm = normalize_windows_path(install_root);
    if is_windows_os_dir(&norm) || is_generic_drop_dir(&norm) {
        return false;
    }
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 4 && parts[1] == "program files" && parts[2] == "windowsapps" {
        return true;
    }
    if parts.len() >= 4 && parts[1] == "windows" && parts[2] == "systemapps" {
        return true;
    }
    if parts.len() >= 3 && (parts[1] == "program files" || parts[1] == "program files (x86)") {
        return parts[2] != "windowsapps";
    }
    if parts
        .windows(4)
        .any(|w| w[0] == "appdata" && w[1] == "local" && w[2] == "programs" && !w[3].is_empty())
    {
        return true;
    }
    // Dedicated third-party directory not directly inside generic folders
    parts.len() >= 2 && !norm.ends_with("\\appdata\\local") && !norm.ends_with("\\appdata\\roaming")
}

pub fn is_os_infrastructure_exe(exe_path: &str) -> bool {
    let fname = exe_file_name_lower(exe_path);
    OS_INFRASTRUCTURE_EXES.contains(&fname.as_str())
}

pub fn is_shared_runtime_exe(exe_path: &str) -> bool {
    let norm = normalize_windows_path(exe_path);
    let fname = norm.rsplit('\\').next().unwrap_or(&norm);
    if SHARED_RUNTIME_EXES.contains(&fname) {
        return true;
    }
    if fname == "elevate.exe" {
        let dir = parent_folder(&norm);
        let root = canonical_install_root(&dir);
        return is_windows_os_dir(&dir) || !is_dedicated_app_root(&root);
    }
    false
}

pub fn classify_process_role(exe_path: &str, source: DiscoverySource) -> ProcessRole {
    if is_os_infrastructure_exe(exe_path) {
        return ProcessRole::OsInfrastructure;
    }
    if is_shared_runtime_exe(exe_path) {
        return ProcessRole::SharedRuntime;
    }
    if source == DiscoverySource::WindowsService {
        return ProcessRole::Service;
    }
    ProcessRole::Application
}

fn is_generic_windows_product_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.contains("windows® operating system") || lower.contains("windows operating system")
}

fn is_helper_exe_name(lower_exe_path: &str) -> bool {
    let fname = lower_exe_path.rsplit('\\').next().unwrap_or(lower_exe_path);
    fname.contains("helper")
        || fname.contains("crash")
        || fname.contains("update")
        || fname.contains("worker")
        || fname.contains("service")
        || fname.contains("svc")
        || fname.contains("unins")
        || fname.contains("elevate")
        || fname.contains("language_server")
        || fname == "rg.exe"
        || fname.contains("broker")
        || fname.contains("notifier")
}

fn msix_package_family_key(folder: &str) -> String {
    let lower = folder.trim().to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('_').collect();
    if segs.len() >= 5 {
        let pub_id = segs[segs.len() - 1];
        let ver = segs[segs.len() - 4];
        if !pub_id.is_empty()
            && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
            && ver.contains('.')
        {
            let name = segs[..segs.len() - 4].join("_");
            if !name.is_empty() {
                return format!("{name}_{pub_id}");
            }
        }
    } else if segs.len() == 4 {
        let pub_id = segs[3];
        let ver = segs[1];
        if !pub_id.is_empty()
            && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
            && ver.contains('.')
        {
            return format!("{}_{}", segs[0], pub_id);
        }
    }
    lower
}

fn normalize_publisher_token(pub_name: &str) -> String {
    let mut s = pub_name.trim().to_ascii_lowercase();
    for suffix in [
        ", incorporated",
        ", inc.",
        ", inc",
        " incorporated",
        " inc.",
        " inc",
        ", llc",
        " llc",
        ", ltd.",
        ", ltd",
        " ltd.",
        " ltd",
        " corporation",
        " corp.",
        " corp",
        " gmbh",
        " co.",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.trim_end_matches(&[',', '.', ' '][..]).to_string();
        }
    }
    s.trim().to_string()
}

fn clean_app_token(raw: &str) -> Option<String> {
    let mut token = raw.trim().to_ascii_lowercase();
    if token.is_empty() {
        return None;
    }
    if let Some((head, _)) = token.split_once('(') {
        token = head.trim().to_string();
    }
    if token.contains('_') && token.contains('.') {
        // Handle MSIX keys such as `microsoft.powertoys_8wekyb3d8bbwe` -> `powertoys`
        let base = token.split('_').next().unwrap_or(&token);
        if let Some((_, app_part)) = base.rsplit_once('.') {
            token = app_part.to_string();
        }
    }
    let cleaned: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    let trimmed = cleaned.trim_matches('.').to_string();
    if trimmed.len() < 4
        || matches!(
            trimmed.as_str(),
            "app"
                | "apps"
                | "application"
                | "bin"
                | "client"
                | "agent"
                | "launcher"
                | "windows"
                | "microsoft"
                | "google"
                | "adobe"
                | "programs"
                | "programfiles"
                | "programfilesx86"
                | "programdata"
                | "appdata"
                | "local"
                | "roaming"
                | "commonfiles"
                | "update"
                | "updater"
                | "helper"
                | "setup"
                | "installer"
                | "uninstall"
                | "tools"
                | "service"
                | "services"
                | "runtime"
                | "system"
                | "temp"
                | "winui3apps"
                | "microsoftcorporation"
                | "microsoftwindows"
                | "windowsoperatingsystem"
        )
    {
        return None;
    }
    Some(trimmed)
}

fn app_unification_token(c: &DiscoveredCandidate, install_root: &str) -> Option<String> {
    let leaf = install_root.rsplit('\\').next().unwrap_or("");
    if let Some(tok) = clean_app_token(leaf) {
        return Some(tok);
    }
    if let Some(prod) = c.product_name.as_deref() {
        if !is_generic_windows_product_name(prod) {
            if let Some(tok) = clean_app_token(prod) {
                return Some(tok);
            }
        }
    }
    None
}

fn base_family_key_for_candidate(c: &DiscoveredCandidate, role: ProcessRole) -> String {
    if is_windows_system_exe(
        &c.exe_path,
        c.publisher.as_deref(),
        c.publisher_verified,
        role,
    ) {
        return WINDOWS_SYSTEM_FAMILY_ID.to_string();
    }
    if matches!(role, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime)
        || is_windows_os_dir(&c.install_dir)
    {
        return stable_family_id(None, &c.exe_path);
    }
    let install_root = canonical_install_root(&c.install_dir);
    if is_generic_drop_dir(&install_root) {
        return stable_family_id(None, &c.exe_path);
    }
    if is_dedicated_app_root(&install_root) {
        return stable_family_id(None, &install_root);
    }
    if c.publisher_verified {
        stable_family_id(c.publisher.as_deref(), &install_root)
    } else {
        stable_family_id(None, &install_root)
    }
}

/// Pure grouping algorithm uniting executables by:
/// 1) Dedicated install root (`Program Files\<App>`, `AppData\Local\Programs\<App>`, `WindowsApps\<PkgFamily>`),
/// 2) Live non-OS ancestor PID tree (`pid -> ppid`, skipping `SharedRuntime` console/shell hosts and stopping hard at `OsInfrastructure`),
/// 3) Verified Publisher + install root for custom folders.
///
/// Keeps every `OsInfrastructure` and `SharedRuntime` executable in its own standalone family.
pub fn group_executables_into_families(
    candidates: Vec<DiscoveredCandidate>,
) -> Vec<AppFamily> {
    let now = Utc::now();
    let roles: Vec<ProcessRole> = candidates
        .iter()
        .map(|c| classify_process_role(&c.exe_path, c.discovery_source))
        .collect();
    let base_keys: Vec<String> = candidates
        .iter()
        .zip(roles.iter())
        .map(|(c, &role)| base_family_key_for_candidate(c, role))
        .collect();

    // Map each individual live PID -> (candidate_idx, ppid, role) cleanly so multi-PID hosts keep per-PID parents!
    let mut pid_records: HashMap<u32, (usize, u32, ProcessRole)> = HashMap::new();
    for (idx, c) in candidates.iter().enumerate() {
        let role = roles[idx];
        for (i, &pid) in c.active_pids.iter().enumerate() {
            let ppid = c.parent_pids.get(i).copied().unwrap_or(0);
            pid_records.insert(pid, (idx, ppid, role));
        }
    }

    let find_owning_app_ancestor = |start_ppid: u32, child_idx: usize| -> Option<(usize, u32)> {
        let mut cur_pid = start_ppid;
        let mut visited = HashSet::new();
        for _ in 0..16 {
            if cur_pid <= 4 || !visited.insert(cur_pid) {
                break;
            }
            let &(cand_idx, next_ppid, role) = pid_records.get(&cur_pid)?;
            if role == ProcessRole::OsInfrastructure {
                // HARD BOUNDARY: never cross into services.exe, svchost.exe, explorer.exe, etc.
                return None;
            }
            if role == ProcessRole::SharedRuntime {
                // Transparently walk past console/shell/runtime hosts (cmd/conhost/powershell/etc.)
                cur_pid = next_ppid;
                continue;
            }
            if cand_idx == child_idx {
                cur_pid = next_ppid;
                continue;
            }
            return Some((cand_idx, cur_pid));
        }
        None
    };

    let mut fam_buckets: HashMap<String, Vec<(DiscoveredCandidate, ProcessRole)>> = HashMap::new();
    let mut child_parent_override: HashMap<String, (String, u32, u32)> = HashMap::new();

    for (idx, c) in candidates.iter().cloned().enumerate() {
        let role = roles[idx];
        let exe_id = stable_app_id(&c.exe_path);
        let install_root = canonical_install_root(&c.install_dir);
        let mut chosen_fam_key = base_keys[idx].clone();

        if !matches!(role, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime)
            && !is_windows_system_exe(
                &c.exe_path,
                c.publisher.as_deref(),
                c.publisher_verified,
                role,
            )
            && !is_windows_os_dir(&c.install_dir)
        {
            for (&cpid, &ppid) in c.active_pids.iter().zip(c.parent_pids.iter()) {
                if let Some((owner_idx, owner_pid)) = find_owning_app_ancestor(ppid, idx) {
                    let owner_fam = &base_keys[owner_idx];
                    let owner_exe_id = stable_app_id(&candidates[owner_idx].exe_path);
                    let same_root = owner_fam == &chosen_fam_key;
                    let can_reattach_cross_folder = !is_dedicated_app_root(&install_root);
                    if same_root || can_reattach_cross_folder {
                        chosen_fam_key = owner_fam.clone();
                        if owner_exe_id != exe_id {
                            child_parent_override.insert(exe_id.clone(), (owner_exe_id, owner_pid, cpid));
                        }
                        break;
                    }
                }
            }
        }

        fam_buckets
            .entry(chosen_fam_key)
            .or_default()
            .push((c, role));
    }

    // Pass 2: Unify multi-folder installations sharing a verified publisher + non-generic app token
    // while keeping any unsigned sibling helpers inside each folder attached to the parent family.
    let mut bucket_merge_target: HashMap<String, String> = HashMap::new();
    let mut token_groups: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (bucket_id, members) in &fam_buckets {
        if bucket_id == WINDOWS_SYSTEM_FAMILY_ID {
            continue;
        }
        let Some((c, _)) = members.iter().find(|(m, r)| {
            m.publisher_verified
                && !matches!(r, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime)
                && !is_windows_os_dir(&m.install_dir)
        }) else {
            continue;
        };
        let Some(pub_norm) = c
            .publisher
            .as_deref()
            .map(normalize_publisher_token)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let install_root = canonical_install_root(&c.install_dir);
        if let Some(app_tok) = app_unification_token(c, &install_root) {
            token_groups
                .entry((pub_norm, app_tok))
                .or_default()
                .push(bucket_id.clone());
        }
    }
    for ((pub_norm, app_tok), keys) in token_groups {
        if keys.len() >= 2 {
            let unified_id = stable_family_id(Some(&format!("unified:{pub_norm}")), &app_tok);
            for k in keys {
                bucket_merge_target.insert(k, unified_id.clone());
            }
        }
    }
    if !bucket_merge_target.is_empty() {
        let mut merged_buckets: HashMap<String, Vec<(DiscoveredCandidate, ProcessRole)>> =
            HashMap::with_capacity(fam_buckets.len());
        for (bucket_id, members) in fam_buckets {
            let target_id = bucket_merge_target.get(&bucket_id).cloned().unwrap_or(bucket_id);
            merged_buckets.entry(target_id).or_default().extend(members);
        }
        fam_buckets = merged_buckets;
    }

    let mut families = Vec::with_capacity(fam_buckets.len());
    for (fam_id, members) in fam_buckets {
        if members.is_empty() {
            continue;
        }

        let is_system_group = fam_id == WINDOWS_SYSTEM_FAMILY_ID;
        let candidate_fam_root = if is_system_group {
            normalize_windows_path(&format!("{}\\system32", windows_root()))
        } else {
            canonical_install_root(&members[0].0.install_dir)
        };

        let mut sorted = members;
        sorted.sort_by_key(|(a, role)| {
            let norm = normalize_windows_path(&a.exe_path);
            let is_os_or_rt = matches!(
                role,
                ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime
            ) || is_windows_os_dir(&a.install_dir);
            let role_rank = match role {
                ProcessRole::Application => 0u8,
                ProcessRole::Service => 1,
                ProcessRole::Helper => 2,
                ProcessRole::SharedRuntime => 3,
                ProcessRole::OsInfrastructure => 4,
            };
            let is_helper = is_helper_exe_name(&norm);
            let is_secondary_store = norm.contains(r"\programdata\") || norm.contains(r"\appdata\");
            let member_root = canonical_install_root(&parent_folder(&norm));
            let at_app_root = parent_folder(&norm) == member_root;
            let member_stem = member_root.rsplit('\\').next().unwrap_or("");
            let stem = norm
                .rsplit('\\')
                .next()
                .unwrap_or(&norm)
                .trim_end_matches(".exe");
            let matches_folder = !member_stem.is_empty()
                && (member_stem == stem || member_stem.contains(stem));
            let depth = norm.matches('\\').count();
            (
                if is_system_group { false } else { is_os_or_rt },
                if is_system_group { 0u8 } else { role_rank },
                is_helper,
                is_secondary_store,
                !at_app_root,
                !matches_folder,
                depth,
                a.exe_path.len(),
                norm,
            )
        });

        let root = &sorted[0].0;
        let (fam_name, fam_icon, fam_publisher, fam_verified, fam_root) = if is_system_group {
            let explorer_icon = sorted
                .iter()
                .find(|(m, _)| normalize_windows_path(&m.exe_path).ends_with(r"\explorer.exe"))
                .and_then(|(m, _)| m.icon_base64.clone())
                .or_else(|| sorted.iter().find_map(|(m, _)| m.icon_base64.clone()));
            (
                "Windows System".to_string(),
                explorer_icon,
                Some("Microsoft Windows".to_string()),
                true,
                candidate_fam_root.clone(),
            )
        } else {
            let n = root
                .product_name
                .clone()
                .filter(|s| !s.trim().is_empty() && !is_generic_windows_product_name(s))
                .unwrap_or_else(|| root.display_name.clone());
            let i = sorted.iter().find_map(|(m, _)| m.icon_base64.clone());
            let p = sorted.iter().find_map(|(m, _)| m.publisher.clone());
            let v = sorted.iter().any(|(m, _)| m.publisher_verified);
            let r = canonical_install_root(&root.install_dir);
            (n, i, p, v, r)
        };

        let executables: Vec<AppExecutable> = sorted
            .into_iter()
            .enumerate()
            .map(|(idx, (m, base_role))| {
                let exe_id = stable_app_id(&m.exe_path);
                let mut parent_exe_id = None;
                let mut reason = if idx == 0 {
                    AppGroupingReason::Root
                } else if fam_verified
                    && m.publisher_verified
                    && normalize_windows_path(&m.install_dir) == normalize_windows_path(&fam_root)
                {
                    AppGroupingReason::SameFolderAndPublisher
                } else if m.publisher_verified && fam_verified && m.publisher == fam_publisher {
                    AppGroupingReason::SamePublisher
                } else {
                    AppGroupingReason::SameInstallFolder
                };

                if let Some((owner_exe_id, ppid, cpid)) = child_parent_override.get(&exe_id) {
                    if owner_exe_id != &exe_id {
                        parent_exe_id = Some(owner_exe_id.clone());
                        reason = AppGroupingReason::ChildProcess {
                            parent_pid: *ppid,
                            child_pid: *cpid,
                        };
                    }
                }

                let lower_name = normalize_windows_path(&m.exe_path);
                let is_wu = lower_name.ends_with(r"\usoclient.exe")
                    || lower_name.ends_with(r"\mousocoreworker.exe")
                    || lower_name.ends_with(r"\wuauclt.exe")
                    || lower_name.ends_with(r"\waasmedicagent.exe")
                    || lower_name.ends_with(r"\bitsadmin.exe")
                    || lower_name.ends_with(r"\sihclient.exe")
                    || lower_name.ends_with(r"\uhssvc.exe");
                let is_critical = lower_name.ends_with(r"\svchost.exe")
                    || lower_name.ends_with(r"\lsass.exe")
                    || lower_name.ends_with(r"\warp-svc.exe");
                let partial_guardrail_note = if lower_name.ends_with(r"\svchost.exe") {
                    Some("DNS/DHCP/DoH Guardrail ports active even when other System32 traffic is blocked".to_string())
                } else {
                    None
                };
                let process_role = if base_role == ProcessRole::Application
                    && idx > 0
                    && (is_helper_exe_name(&lower_name) || parent_exe_id.is_some())
                {
                    ProcessRole::Helper
                } else {
                    base_role
                };
                let network_capable =
                    detect_pe_network_capability(&m.exe_path, m.discovery_source, process_role);

                AppExecutable {
                    id: exe_id,
                    family_id: fam_id.clone(),
                    name: m.display_name,
                    exe_path: m.exe_path,
                    install_dir: m.install_dir,
                    publisher: m.publisher,
                    publisher_verified: m.publisher_verified,
                    product_name: m.product_name,
                    version: m.version,
                    icon_base64: m.icon_base64,
                    action: if idx == 0 {
                        RuleAction::Block
                    } else {
                        RuleAction::Inherit
                    },
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: reason,
                    parent_exe_id,
                    is_running: !m.active_pids.is_empty(),
                    active_pids: m.active_pids,
                    is_system_critical: is_critical,
                    is_windows_update_component: is_wu,
                    discovery_source: m.discovery_source,
                    process_role,
                    partial_guardrail_note,
                    network_capable,
                    first_seen_at: now,
                    last_seen_at: now,
                }
            })
            .collect();

        families.push(AppFamily {
            id: fam_id,
            name: fam_name,
            publisher: fam_publisher,
            publisher_verified: fam_verified,
            install_root: fam_root,
            icon_base64: fam_icon,
            action: RuleAction::Block,
            speed_limit: SpeedLimitRule::default(),
            executables,
            scoped_runtimes: Vec::new(),
            is_system_group,
        });
    }

    let mut live_procs = Vec::new();
    for c in &candidates {
        for (i, &pid) in c.active_pids.iter().enumerate() {
            let ppid = c.parent_pids.get(i).copied().unwrap_or(0);
            live_procs.push((pid, ppid, c.exe_path.clone()));
        }
    }
    let _ = compute_scoped_runtimes_for_families(&mut families, &live_procs);

    families.sort_by_key(|a| a.name.to_ascii_lowercase());
    families
}

/// Populates live `active_pids`/`is_running` states AND two-tier `AppFamily.scoped_runtimes` links
/// for running processes, returning normalized `.exe` paths temporarily allowed via `Allow` parent families.
pub fn compute_scoped_runtimes_for_families(
    families: &mut [AppFamily],
    running_procs: &[(u32, u32, String)],
) -> Vec<String> {
    let mut pids_by_app_id: HashMap<String, Vec<u32>> = HashMap::new();
    for (pid, _ppid, exe_path) in running_procs {
        if *pid <= 4 {
            continue;
        }
        let norm = normalize_windows_path(exe_path);
        pids_by_app_id
            .entry(stable_app_id(&norm))
            .or_default()
            .push(*pid);
    }
    for pids in pids_by_app_id.values_mut() {
        pids.sort_unstable();
        pids.dedup();
    }

    for fam in families.iter_mut() {
        fam.scoped_runtimes.clear();
        for exe in &mut fam.executables {
            let live_pids = pids_by_app_id
                .get(&exe.id)
                .or_else(|| pids_by_app_id.get(&stable_app_id(&exe.exe_path)))
                .cloned()
                .unwrap_or_default();
            exe.active_pids = live_pids;
            exe.is_running = !exe.active_pids.is_empty();
        }
    }

    let mut exe_id_to_family_idx: HashMap<String, usize> = HashMap::new();
    let mut exe_id_to_meta: HashMap<String, (String, String, String, RuleAction)> = HashMap::new();
    for (idx, fam) in families.iter().enumerate() {
        for exe in &fam.executables {
            let role = if matches!(exe.process_role, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime) {
                exe.process_role
            } else {
                classify_process_role(&exe.exe_path, exe.discovery_source)
            };
            let eff = fam.effective_action_for(&exe.id);
            exe_id_to_meta.insert(
                exe.id.clone(),
                (fam.id.clone(), exe.name.clone(), exe.exe_path.clone(), eff),
            );
            if !fam.is_system_group
                && !is_windows_os_dir(&exe.exe_path)
                && !matches!(role, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime)
            {
                exe_id_to_family_idx.insert(exe.id.clone(), idx);
            }
        }
    }

    let mut pid_map: HashMap<u32, (u32, String, String, ProcessRole)> = HashMap::new();
    for (pid, ppid, exe_path) in running_procs {
        let norm = normalize_windows_path(exe_path);
        let role = classify_process_role(&norm, DiscoverySource::RunningProcess);
        pid_map.insert(*pid, (*ppid, norm.clone(), stable_app_id(&norm), role));
    }

    struct RawRuntimeLink {
        runtime_exe_id: String,
        runtime_family_id: String,
        name: String,
        exe_path: String,
        pid: u32,
        ppid: u32,
        standalone_action: RuleAction,
        parent_effective_action: RuleAction,
    }

    let mut links_by_owner: HashMap<usize, Vec<RawRuntimeLink>> = HashMap::new();
    let mut blocked_parent_runtimes: HashSet<String> = HashSet::new();

    for (pid, ppid, exe_path) in running_procs {
        let norm = normalize_windows_path(exe_path);
        if classify_process_role(&norm, DiscoverySource::RunningProcess) != ProcessRole::SharedRuntime {
            continue;
        }
        let rt_exe_id = stable_app_id(&norm);

        let mut cur_pid = *ppid;
        let mut visited = HashSet::new();
        let mut owner: Option<(usize, String)> = None;
        for _ in 0..16 {
            if cur_pid <= 4 || !visited.insert(cur_pid) {
                break;
            }
            let Some((next_ppid, _pnorm, p_exe_id, p_role)) = pid_map.get(&cur_pid) else {
                break;
            };
            if *p_role == ProcessRole::OsInfrastructure {
                break;
            }
            if *p_role == ProcessRole::SharedRuntime {
                cur_pid = *next_ppid;
                continue;
            }
            if let Some(&fam_idx) = exe_id_to_family_idx.get(p_exe_id) {
                owner = Some((fam_idx, p_exe_id.clone()));
                break;
            }
            cur_pid = *next_ppid;
        }

        let Some((owner_idx, owner_exe_id)) = owner else {
            continue;
        };

        let parent_eff = families[owner_idx].effective_action_for(&owner_exe_id);
        if parent_eff == RuleAction::Block {
            blocked_parent_runtimes.insert(rt_exe_id.clone());
        }

        let (rt_fam_id, rt_name, rt_path, standalone_act) = exe_id_to_meta
            .get(&rt_exe_id)
            .cloned()
            .unwrap_or_else(|| {
                let fallback_name = Path::new(&norm)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| norm.clone());
                (
                    stable_family_id(None, &norm),
                    fallback_name,
                    norm.clone(),
                    RuleAction::Block,
                )
            });

        links_by_owner.entry(owner_idx).or_default().push(RawRuntimeLink {
            runtime_exe_id: rt_exe_id,
            runtime_family_id: rt_fam_id,
            name: rt_name,
            exe_path: rt_path,
            pid: *pid,
            ppid: *ppid,
            standalone_action: standalone_act,
            parent_effective_action: parent_eff,
        });
    }

    let mut scoped_allow_exes = HashSet::new();
    for (owner_idx, links) in links_by_owner {
        let mut grouped: HashMap<String, ScopedRuntimeUsage> = HashMap::new();
        for link in links {
            let has_conflict = blocked_parent_runtimes.contains(&link.runtime_exe_id);
            let inherited = link.parent_effective_action == RuleAction::Allow;
            // Fail closed: never emit a scoped runtime permit when a blocked parent also uses this runtime exe.
            if inherited && !has_conflict {
                scoped_allow_exes.insert(normalize_windows_path(&link.exe_path));
            }
            let entry = grouped
                .entry(link.runtime_exe_id.clone())
                .or_insert_with(|| ScopedRuntimeUsage {
                    runtime_exe_id: link.runtime_exe_id,
                    runtime_family_id: link.runtime_family_id,
                    name: link.name,
                    exe_path: link.exe_path,
                    active_pids: Vec::new(),
                    parent_pids: Vec::new(),
                    standalone_action: link.standalone_action,
                    inherited_from_parent: inherited,
                    pid_conflict_with_blocked_parent: has_conflict,
                });
            entry.active_pids.push(link.pid);
            entry.parent_pids.push(link.ppid);
            entry.inherited_from_parent |= inherited;
            entry.pid_conflict_with_blocked_parent |= has_conflict;
        }
        let mut list: Vec<ScopedRuntimeUsage> = grouped.into_values().collect();
        list.sort_by_key(|r| r.name.to_ascii_lowercase());
        families[owner_idx].scoped_runtimes = list;
    }

    let mut allow_list: Vec<String> = scoped_allow_exes.into_iter().collect();
    allow_list.sort();
    allow_list
}

/// Collapses deep `Program Files\<App>`, `WindowsApps\<PkgFamily>`, `SystemApps\<Pkg>`, `AppData\Local\Programs\<App>`,
/// and arch subfolders to the canonical install root without merging System32 or MSIX Store apps together.
pub fn canonical_install_root(dir: &str) -> String {
    let norm = normalize_windows_path(dir);
    if is_windows_os_dir(&norm) {
        return norm;
    }
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 4 && parts[1] == "program files" && parts[2] == "windowsapps" {
        let pkg_key = msix_package_family_key(parts[3]);
        return format!("{}\\{}\\{}\\{}", parts[0], parts[1], parts[2], pkg_key);
    }
    if parts.len() >= 4 && parts[1] == "windows" && parts[2] == "systemapps" {
        return format!("{}\\{}\\{}\\{}", parts[0], parts[1], parts[2], parts[3]);
    }
    // Collapse `.../Program Files/<App>/...` up to `<App>` (never collapsing `WindowsApps`!)
    if parts.len() >= 3 && (parts[1] == "program files" || parts[1] == "program files (x86)") {
        if parts[2] == "windowsapps" {
            return norm;
        }
        return format!("{}\\{}\\{}", parts[0], parts[1], parts[2]);
    }
    // Collapse `...\AppData\Local\<App>\...` while preserving distinct sub-products under
    // `Programs`, `Google`, `Microsoft`, and `Packages`.
    if let Some(pos) = parts
        .windows(2)
        .position(|w| w[0] == "appdata" && w[1] == "local")
    {
        if let Some(&third) = parts.get(pos + 2) {
            if matches!(third, "programs" | "google" | "microsoft" | "packages") {
                if parts.len() > pos + 3 {
                    return parts[..=pos + 3].join("\\");
                }
            } else if third != "temp" {
                return parts[..=pos + 2].join("\\");
            }
        }
    }
    // Collapse `...\AppData\Roaming\<App>\...` (and `Microsoft\<Product>`)
    if let Some(pos) = parts
        .windows(2)
        .position(|w| w[0] == "appdata" && w[1] == "roaming")
    {
        if let Some(&third) = parts.get(pos + 2) {
            if third == "microsoft" && parts.len() > pos + 3 {
                return parts[..=pos + 3].join("\\");
            }
            return parts[..=pos + 2].join("\\");
        }
    }
    // Collapse `C:\ProgramData\<Vendor>\...` (and `ProgramData\Microsoft\<Product>`)
    if parts.len() >= 3 && parts[1] == "programdata" {
        if parts[2] == "microsoft" && parts.len() >= 4 {
            return parts[..4].join("\\");
        }
        return parts[..3].join("\\");
    }
    if parts.len() >= 2 && matches!(parts.last().copied(), Some("bin" | "win64" | "x64" | "amd64")) {
        return parts[..parts.len() - 1].join("\\");
    }
    norm
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    size: u64,
    mtime: Option<SystemTime>,
}

fn file_fingerprint(path: &str) -> Option<FileFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileFingerprint {
        size: meta.len(),
        mtime: meta.modified().ok(),
    })
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_file_capped(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    Some(buf)
}

/// Deep Windows Application Discovery scanning processes, Start Menu, Program Files, per-user AppData, Registry Uninstall, and Services.
pub struct WindowsAppDiscovery {
    icon_cache: Mutex<HashMap<String, (FileFingerprint, Option<String>)>>,
    publisher_cache: Mutex<HashMap<String, (FileFingerprint, (Option<String>, bool))>>,
}

impl Default for WindowsAppDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsAppDiscovery {
    pub fn new() -> Self {
        Self {
            icon_cache: Mutex::new(HashMap::new()),
            publisher_cache: Mutex::new(HashMap::new()),
        }
    }

    fn insert_bounded<V>(cache: &mut HashMap<String, V>, key: String, value: V) {
        if cache.len() >= METADATA_CACHE_CAP && !cache.contains_key(&key) {
            let evict_count = METADATA_CACHE_CAP / 4;
            let keys: Vec<String> = cache.keys().take(evict_count).cloned().collect();
            for k in keys {
                cache.remove(&k);
            }
        }
        cache.insert(key, value);
    }

    fn extract_icon_cached(&self, exe_path: &str) -> Option<String> {
        let norm = normalize_windows_path(exe_path);
        let fp = file_fingerprint(exe_path);
        if let Some(cur_fp) = fp {
            if let Some((cached_fp, cached_icon)) = self.icon_cache.lock().get(&norm) {
                if *cached_fp == cur_fp {
                    return cached_icon.clone();
                }
            }
        }
        let icon = extract_exe_icon_png_base64(exe_path);
        if let Some(cur_fp) = fp {
            Self::insert_bounded(&mut self.icon_cache.lock(), norm, (cur_fp, icon.clone()));
        }
        icon
    }

    fn read_publisher_cached(&self, exe_path: &str) -> (Option<String>, bool) {
        let norm = normalize_windows_path(exe_path);
        let fp = file_fingerprint(exe_path);
        if let Some(cur_fp) = fp {
            if let Some((cached_fp, cached_pub)) = self.publisher_cache.lock().get(&norm) {
                if *cached_fp == cur_fp {
                    return cached_pub.clone();
                }
            }
        }
        let pub_info = read_authenticode_publisher(exe_path);
        if let Some(cur_fp) = fp {
            Self::insert_bounded(
                &mut self.publisher_cache.lock(),
                norm,
                (cur_fp, pub_info.clone()),
            );
        }
        pub_info
    }

    /// Lightweight fast scan for newly installed apps (Registry Uninstall + Start Menu `.lnk` + WindowsApps),
    /// skipping the expensive deep `Program Files` walk so periodic polling stays very low overhead.
    pub fn scan_newly_installed_candidates(
        &self,
        known_exe_ids: &HashSet<String>,
        include_icons: bool,
    ) -> Vec<AppFamily> {
        let mut by_path: HashMap<String, ScannedEntry> = HashMap::new();

        for store_app in scan_store_packages_filtered(Some(known_exe_ids), include_icons) {
            let norm = normalize_windows_path(&store_app.exe_path);
            if known_exe_ids.contains(&stable_app_id(&norm)) || is_transient_artifact_path(&norm) {
                continue;
            }
            let entry = by_path.entry(norm).or_insert_with(|| ScannedEntry {
                source: DiscoverySource::ProgramFiles,
                pids: Vec::new(),
                ppids: Vec::new(),
                reg_name: None,
                store_display_name: None,
                store_publisher: None,
                store_icon_base64: None,
            });
            if entry.store_display_name.is_none() {
                entry.store_display_name = store_app.display_name;
            }
            if entry.store_publisher.is_none() {
                entry.store_publisher = store_app.publisher;
            }
            if entry.store_icon_base64.is_none() {
                entry.store_icon_base64 = store_app.icon_base64;
            }
        }

        for (exe_path, reg_name) in scan_registry_uninstall() {
            let norm = normalize_windows_path(&exe_path);
            if known_exe_ids.contains(&stable_app_id(&norm)) || is_transient_artifact_path(&norm) {
                continue;
            }
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::RegistryUninstall, reg_name);
        }

        for exe_path in scan_start_menu_exes() {
            let norm = normalize_windows_path(&exe_path);
            if known_exe_ids.contains(&stable_app_id(&norm)) || is_transient_artifact_path(&norm) {
                continue;
            }
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::StartMenu, None);
        }

        if by_path.is_empty() {
            return Vec::new();
        }
        self.build_candidates_and_group(by_path, include_icons)
    }

    fn build_candidates_and_group(
        &self,
        by_path: HashMap<String, ScannedEntry>,
        include_icons: bool,
    ) -> Vec<AppFamily> {
        let mut entries: Vec<(String, ScannedEntry)> = by_path.into_iter().collect();
        entries.sort_by_key(|(path, e)| (source_priority(e.source), path.clone()));

        let mut candidates = Vec::with_capacity(entries.len());
        for (norm_path, entry) in entries {
            if !Path::new(&norm_path).exists() {
                continue;
            }
            let pe = read_pe_version_info(&norm_path);
            let (signer, verified) = self.read_publisher_cached(&norm_path);
            let publisher = non_empty_trimmed(signer.as_deref())
                .or_else(|| non_empty_trimmed(pe.company_name.as_deref()));

            let file_stem = Path::new(&norm_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| norm_path.clone());
            let display_name = non_empty_trimmed(entry.store_display_name.as_deref())
                .or_else(|| non_empty_trimmed(pe.file_description.as_deref()))
                .or_else(|| non_empty_trimmed(entry.reg_name.as_deref()))
                .unwrap_or(file_stem);

            let icon_base64 = if include_icons {
                self.extract_icon_cached(&norm_path).or(entry.store_icon_base64)
            } else {
                None
            };

            let publisher = publisher.or_else(|| non_empty_trimmed(entry.store_publisher.as_deref()));

            candidates.push(DiscoveredCandidate {
                install_dir: parent_folder(&norm_path),
                exe_path: norm_path,
                display_name,
                publisher,
                publisher_verified: verified,
                product_name: non_empty_trimmed(pe.product_name.as_deref())
                    .or_else(|| non_empty_trimmed(entry.store_display_name.as_deref())),
                version: pe.file_version,
                icon_base64,
                active_pids: entry.pids,
                parent_pids: entry.ppids,
                discovery_source: entry.source,
            });
        }

        debug!("AppDiscovery processed {} candidate executables", candidates.len());
        group_executables_into_families(candidates)
    }
}

const NETWORK_IMPORT_TOKENS: &[&str] = &[
    "ws2_32",
    "wsock32",
    "winhttp",
    "wininet",
    "mswsock",
    "dnsapi",
    "iphlpapi",
    "secur32",
    "schannel",
    "crypt32",
    "libssl",
    "curl",
    "chromium",
    "electron",
    "node",
    "mscoree",
];

fn is_network_dll_name(lower_name: &str) -> bool {
    NETWORK_IMPORT_TOKENS
        .iter()
        .any(|tok| lower_name.contains(tok))
}

#[derive(Clone, Copy)]
struct PeSectionRange {
    virt_addr: u32,
    virt_span: u32,
    raw_offset: u32,
}

fn rva_to_file_offset(sections: &[PeSectionRange], rva: u32) -> Option<u64> {
    for sec in sections {
        let end = sec.virt_addr.saturating_add(sec.virt_span);
        if rva >= sec.virt_addr && rva < end {
            return Some(u64::from(sec.raw_offset) + u64::from(rva - sec.virt_addr));
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_ascii_cstring_at_rva(
    file: &mut std::fs::File,
    sections: &[PeSectionRange],
    rva: u32,
) -> Option<String> {
    let offset = rva_to_file_offset(sections, rva)?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = [0u8; 96];
    let n = file.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
    let raw = std::str::from_utf8(&buf[..end]).ok()?;
    Some(raw.to_ascii_lowercase())
}

fn scan_pe_descriptor_dll_names(
    file: &mut std::fs::File,
    sections: &[PeSectionRange],
    dir_rva: u32,
    entry_size: usize,
    name_rva_offset: usize,
) -> Option<bool> {
    if dir_rva == 0 {
        return Some(false);
    }
    let file_off = rva_to_file_offset(sections, dir_rva)?;
    file.seek(SeekFrom::Start(file_off)).ok()?;
    let max_entries = 256usize;
    let mut buf = vec![0u8; entry_size * max_entries];
    let bytes_read = file.read(&mut buf).ok()?;
    if bytes_read < entry_size {
        return Some(false);
    }
    let count = bytes_read / entry_size;
    for idx in 0..count {
        let base = idx * entry_size;
        let Some(name_rva) = read_u32_le(&buf, base + name_rva_offset) else {
            break;
        };
        if name_rva == 0 {
            break;
        }
        if let Some(dll_lower) = read_ascii_cstring_at_rva(file, sections, name_rva) {
            if is_network_dll_name(&dll_lower) {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn pe_references_network_libs(path: &Path) -> Option<bool> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32_le(&dos, 0x3C)? as u64;
    file.seek(SeekFrom::Start(e_lfanew)).ok()?;

    // Read NT headers + up to 64 sections in one bounded 4 KiB read
    let mut nt_buf = [0u8; 4096];
    let n = file.read(&mut nt_buf).ok()?;
    let hdr = &nt_buf[..n];
    if hdr.get(0..4) != Some(b"PE\0\0") {
        return None;
    }
    let num_sections = read_u16_le(hdr, 6)? as usize;
    let opt_size = read_u16_le(hdr, 20)? as usize;
    let opt_off = 24usize;
    let opt_magic = read_u16_le(hdr, opt_off)?;
    let (data_dir_off, num_dirs_off) = match opt_magic {
        0x10B => (opt_off + 96, opt_off + 92),  // PE32
        0x20B => (opt_off + 112, opt_off + 108), // PE32+
        _ => return None,
    };
    let num_dirs = read_u32_le(hdr, num_dirs_off).unwrap_or(0) as usize;
    let sec_off = opt_off + opt_size;
    let clamped_sections = num_sections.min(64);
    let mut sections = Vec::with_capacity(clamped_sections);
    for i in 0..clamped_sections {
        let base = sec_off + i * 40;
        if base + 40 > hdr.len() {
            break;
        }
        let virt_size = read_u32_le(hdr, base + 8)?;
        let virt_addr = read_u32_le(hdr, base + 12)?;
        let raw_size = read_u32_le(hdr, base + 16)?;
        let raw_offset = read_u32_le(hdr, base + 20)?;
        sections.push(PeSectionRange {
            virt_addr,
            virt_span: virt_size.max(raw_size),
            raw_offset,
        });
    }

    // Managed .NET CLR descriptor (DataDirectory[14]) always indicates CLR/network runtime
    if num_dirs > 14 && read_u32_le(hdr, data_dir_off + 14 * 8).unwrap_or(0) != 0 {
        return Some(true);
    }

    // DataDirectory[1] = Standard Import Table (20-byte IMAGE_IMPORT_DESCRIPTOR, Name at +12)
    if num_dirs > 1 {
        let imp_rva = read_u32_le(hdr, data_dir_off + 8).unwrap_or(0);
        if scan_pe_descriptor_dll_names(&mut file, &sections, imp_rva, 20, 12) == Some(true) {
            return Some(true);
        }
    }

    // DataDirectory[13] = Delay-Load Import Table (32-byte ImgDelayDescr, rvaDLLName at +4)
    if num_dirs > 13 {
        let delay_rva = read_u32_le(hdr, data_dir_off + 13 * 8).unwrap_or(0);
        if scan_pe_descriptor_dll_names(&mut file, &sections, delay_rva, 32, 4) == Some(true) {
            return Some(true);
        }
    }

    Some(false)
}

/// Detects whether an executable can perform network I/O via discovery role/source or fast PE import inspection.
/// Fail-safe returns `true` when an unreadable/unopened binary cannot be inspected so user visibility is never lost.
pub fn detect_pe_network_capability(
    exe_path: &str,
    source: DiscoverySource,
    role: ProcessRole,
) -> bool {
    if matches!(role, ProcessRole::SharedRuntime | ProcessRole::Service)
        || matches!(source, DiscoverySource::WindowsService | DiscoverySource::StartMenu)
    {
        return true;
    }
    let norm = normalize_windows_path(exe_path);
    if norm.contains(r"\windowsapps\") {
        return true;
    }
    pe_references_network_libs(Path::new(exe_path)).unwrap_or(true)
}

fn retain_non_transient_entries(by_path: &mut HashMap<String, ScannedEntry>) {
    if !by_path.keys().any(|p| is_transient_artifact_path(p)) {
        return;
    }
    let sock_pids = active_socket_pids();
    by_path.retain(|norm_path, entry| {
        !is_transient_artifact_path(norm_path)
            || entry.pids.iter().any(|pid| sock_pids.contains(pid))
    });
}

fn source_priority(source: DiscoverySource) -> u8 {
    match source {
        DiscoverySource::RunningProcess => 0,
        DiscoverySource::RegistryUninstall => 1,
        DiscoverySource::StartMenu => 2,
        DiscoverySource::WindowsService => 3,
        DiscoverySource::ProgramFiles => 4,
        DiscoverySource::Manual => 5,
    }
}

struct ScannedEntry {
    source: DiscoverySource,
    pids: Vec<u32>,
    ppids: Vec<u32>,
    reg_name: Option<String>,
    store_display_name: Option<String>,
    store_publisher: Option<String>,
    store_icon_base64: Option<String>,
}

fn insert_scanned_entry(
    by_path: &mut HashMap<String, ScannedEntry>,
    norm: String,
    source: DiscoverySource,
    reg_name: Option<String>,
) {
    let entry = by_path.entry(norm).or_insert_with(|| ScannedEntry {
        source,
        pids: Vec::new(),
        ppids: Vec::new(),
        reg_name: None,
        store_display_name: None,
        store_publisher: None,
        store_icon_base64: None,
    });
    if entry.reg_name.is_none() && reg_name.is_some() {
        entry.reg_name = reg_name;
    }
}

impl AppDiscovery for WindowsAppDiscovery {
    fn scan(&self, include_icons: bool) -> DomainResult<Vec<AppFamily>> {
        let mut by_path: HashMap<String, ScannedEntry> = HashMap::new();

        // 1. Running processes + ParentPID -> ChildPID tree
        for (pid, ppid, exe_path) in snapshot_running_processes() {
            let norm = normalize_windows_path(&exe_path);
            let entry = by_path.entry(norm).or_insert_with(|| ScannedEntry {
                source: DiscoverySource::RunningProcess,
                pids: Vec::new(),
                ppids: Vec::new(),
                reg_name: None,
                store_display_name: None,
                store_publisher: None,
                store_icon_base64: None,
            });
            entry.pids.push(pid);
            entry.ppids.push(ppid);
        }

        // 2. UWP / MSIX Store Apps (`WindowsApps` & AppModel Packages)
        for store_app in scan_store_packages_filtered(None, include_icons) {
            let norm = normalize_windows_path(&store_app.exe_path);
            let entry = by_path.entry(norm).or_insert_with(|| ScannedEntry {
                source: DiscoverySource::ProgramFiles,
                pids: Vec::new(),
                ppids: Vec::new(),
                reg_name: None,
                store_display_name: None,
                store_publisher: None,
                store_icon_base64: None,
            });
            if entry.store_display_name.is_none() {
                entry.store_display_name = store_app.display_name;
            }
            if entry.store_publisher.is_none() {
                entry.store_publisher = store_app.publisher;
            }
            if entry.store_icon_base64.is_none() {
                entry.store_icon_base64 = store_app.icon_base64;
            }
        }

        // 3. Registry Uninstall entries (HKLM + HKCU + all real user HKEY_USERS SIDs)
        for (exe_path, reg_name) in scan_registry_uninstall() {
            let norm = normalize_windows_path(&exe_path);
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::RegistryUninstall, reg_name);
        }

        // 4. Start Menu shortcuts (ProgramData + current AppData + all real user C:\Users\*\AppData)
        for exe_path in scan_start_menu_exes() {
            let norm = normalize_windows_path(&exe_path);
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::StartMenu, None);
        }

        // 5. Program Files (excluding WindowsApps handled above) & all real user LocalAppData\Programs
        for exe_path in scan_program_folders() {
            let norm = normalize_windows_path(&exe_path);
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::ProgramFiles, None);
        }

        // 6. Windows Services ImagePath
        for exe_path in scan_windows_services_exes() {
            let norm = normalize_windows_path(&exe_path);
            insert_scanned_entry(&mut by_path, norm, DiscoverySource::WindowsService, None);
        }

        retain_non_transient_entries(&mut by_path);
        Ok(self.build_candidates_and_group(by_path, include_icons))
    }

    fn scan_running_missing(
        &self,
        known_exe_ids: &HashSet<String>,
        include_icons: bool,
    ) -> DomainResult<Vec<AppFamily>> {
        let procs = snapshot_running_processes();
        let mut missing_roots = HashSet::new();
        let mut ancestor_pids = HashSet::new();
        let mut pid_to_ppid = HashMap::new();
        let mut cached_sock_pids: Option<HashSet<u32>> = None;

        for (pid, ppid, _exe_path) in &procs {
            pid_to_ppid.insert(*pid, *ppid);
        }

        let mut has_missing = false;
        for (pid, ppid, exe_path) in &procs {
            let norm = normalize_windows_path(exe_path);
            if known_exe_ids.contains(&stable_app_id(&norm)) {
                continue;
            }
            if is_transient_artifact_path(&norm) {
                let socks = cached_sock_pids.get_or_insert_with(active_socket_pids);
                if !socks.contains(pid) {
                    continue;
                }
            }
            has_missing = true;
            missing_roots.insert(canonical_install_root(&parent_folder(&norm)));
            ancestor_pids.insert(*pid);
            let mut cur = *ppid;
            for _ in 0..16 {
                if cur <= 4 || !ancestor_pids.insert(cur) {
                    break;
                }
                let Some(&next) = pid_to_ppid.get(&cur) else {
                    break;
                };
                cur = next;
            }
        }

        if !has_missing {
            return Ok(Vec::new());
        }

        let mut by_path: HashMap<String, ScannedEntry> = HashMap::new();
        for (pid, ppid, exe_path) in procs {
            let norm = normalize_windows_path(&exe_path);
            let root = canonical_install_root(&parent_folder(&norm));
            let is_missing = !known_exe_ids.contains(&stable_app_id(&norm));
            let is_related = missing_roots.contains(&root) || ancestor_pids.contains(&pid);
            if !is_missing && !is_related {
                continue;
            }
            let entry = by_path.entry(norm).or_insert_with(|| ScannedEntry {
                source: DiscoverySource::RunningProcess,
                pids: Vec::new(),
                ppids: Vec::new(),
                reg_name: None,
                store_display_name: None,
                store_publisher: None,
                store_icon_base64: None,
            });
            entry.pids.push(pid);
            entry.ppids.push(ppid);
        }

        retain_non_transient_entries(&mut by_path);
        Ok(self.build_candidates_and_group(by_path, include_icons))
    }
}

/// Captures `(pid, parent_pid, exe_path)` for active Windows user-space processes.
pub fn snapshot_running_processes() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => return out,
        };
        let _guard = OwnedHandle(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                if let Some(path) = lookup_pid_exe_path(pid) {
                    out.push((pid, ppid, path));
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
    }
    out
}

fn find_exe_end_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut last_valid = None;
    while i + 4 <= bytes.len() {
        if bytes[i..i + 4].eq_ignore_ascii_case(b".exe") {
            let after = bytes.get(i + 4).copied();
            if after.is_none()
                || after.is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'"' | b'\''))
            {
                last_valid = Some(i + 4);
                break;
            }
        }
        i += 1;
    }
    last_valid
}

fn clean_exe_command_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(trimmed);
    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some(end) = find_exe_end_boundary(&expanded) {
        &expanded[..end]
    } else {
        expanded.split_whitespace().next().unwrap_or("")
    };
    let candidate = candidate.trim().trim_matches('"');
    if candidate.to_ascii_lowercase().ends_with(".exe") && Path::new(candidate).exists() {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn replace_ascii_ci(input: &str, needle: &str, replacement: &str) -> String {
    let in_bytes = input.as_bytes();
    let n_bytes = needle.as_bytes();
    if n_bytes.is_empty() || in_bytes.len() < n_bytes.len() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < in_bytes.len() {
        if i + n_bytes.len() <= in_bytes.len()
            && in_bytes[i..i + n_bytes.len()].eq_ignore_ascii_case(n_bytes)
        {
            out.push_str(replacement);
            i += n_bytes.len();
            changed = true;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    if changed { out } else { input.to_string() }
}

fn expand_env_vars(input: &str) -> String {
    let win_root = windows_root();
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| {
        if win_root.len() >= 2 && win_root.as_bytes()[1] == b':' {
            win_root[..2].to_string()
        } else {
            "C:".to_string()
        }
    });
    let mut out = input.to_string();
    if out.len() >= 12 && out[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        out = format!(r"{win_root}\{}", &out[12..]);
    } else if out.len() >= 9 && out[..9].eq_ignore_ascii_case("System32\\") {
        out = format!(r"{win_root}\{out}");
    }
    for (var, val) in [
        ("%SYSTEMROOT%", win_root.clone()),
        ("%WINDIR%", win_root),
        ("%PROGRAMFILES%", std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())),
        ("%PROGRAMFILES(X86)%", std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into())),
        ("%ProgramW6432%", std::env::var("ProgramW6432").unwrap_or_default()),
        ("%ProgramData%", std::env::var("ProgramData").unwrap_or_default()),
        ("%AppData%", std::env::var("AppData").unwrap_or_default()),
        ("%LocalAppData%", std::env::var("LocalAppData").unwrap_or_default()),
        ("%USERPROFILE%", std::env::var("USERPROFILE").unwrap_or_default()),
        ("%SystemDrive%", sys_drive),
    ] {
        if !val.is_empty() {
            out = replace_ascii_ci(&out, var, &val);
        }
    }
    out
}

fn is_real_user_profile_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && !lower.starts_with('.')
        && !matches!(
            lower.as_str(),
            "public" | "default" | "default user" | "all users" | "defaultapppool"
        )
}

fn is_real_user_sid(sid: &str) -> bool {
    let lower = sid.trim().to_ascii_lowercase();
    !lower.is_empty()
        && lower != ".default"
        && !lower.ends_with("_classes")
        && !matches!(lower.as_str(), "s-1-5-18" | "s-1-5-19" | "s-1-5-20")
}

/// Enumerates real user profile directories under `<SystemDrive>\Users\*` even when running as `LocalSystem`.
fn user_profile_dirs() -> Vec<PathBuf> {
    let win_root = windows_root();
    let users_root = Path::new(&win_root)
        .parent()
        .map(|p| p.join("Users"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Users"));
    let Ok(entries) = std::fs::read_dir(users_root) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if is_real_user_profile_name(&name.to_string_lossy()) {
            dirs.push(p);
        }
    }
    dirs
}

fn is_safe_install_location_dir(path: &Path) -> bool {
    let norm = normalize_windows_path(&path.to_string_lossy());
    if norm.len() <= 3 || is_windows_os_dir(&norm) {
        return false;
    }
    let win = normalize_windows_path(&windows_root());
    if norm == win || norm.starts_with(&format!("{win}\\")) {
        return false;
    }
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return false;
    }
    if parts.len() == 2
        && matches!(
            parts[1],
            "program files" | "program files (x86)" | "programdata" | "users" | "windows"
        )
    {
        return false;
    }
    if parts.len() == 3 && parts[1] == "program files" && parts[2] == "windowsapps" {
        return false;
    }
    if parts.len() == 3 && parts[1] == "users" {
        return false;
    }
    !matches!(
        parts.last().copied(),
        Some("appdata" | "local" | "roaming" | "programs" | "temp" | "downloads" | "desktop")
    )
}

fn collect_uninstall_from_key(key: &RegKey, out: &mut Vec<(String, Option<String>)>) {
    for name in key.enum_keys().flatten() {
        let Ok(sub) = key.open_subkey(&name) else {
            continue;
        };
        let display_name: Option<String> = sub.get_value("DisplayName").ok();
        let display_icon: Option<String> = sub.get_value("DisplayIcon").ok();
        let install_loc: Option<String> = sub.get_value("InstallLocation").ok();

        if let Some(icon_raw) = display_icon {
            let icon_clean = icon_raw.split(',').next().unwrap_or(&icon_raw);
            if let Some(exe) = clean_exe_command_line(icon_clean) {
                out.push((exe, display_name));
                continue;
            }
        }
        if let Some(loc) = install_loc {
            let expanded = expand_env_vars(loc.trim().trim_matches('"'));
            let p = Path::new(&expanded);
            if p.is_dir() && is_safe_install_location_dir(p) {
                for entry in WalkDir::new(p).max_depth(2).into_iter().flatten() {
                    if entry.file_type().is_file() {
                        let s = entry.path().to_string_lossy();
                        if s.to_ascii_lowercase().ends_with(".exe")
                            && !s.to_ascii_lowercase().contains("unins")
                        {
                            out.push((s.into_owned(), display_name.clone()));
                        }
                    }
                }
            }
        }
    }
}

fn scan_registry_uninstall() -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let roots = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for (hive, subkey) in roots {
        if let Ok(key) = RegKey::predef(hive).open_subkey(subkey) {
            collect_uninstall_from_key(&key, &mut out);
        }
    }

    // When running as LocalSystem, HKCU resolves to systemprofile; scan real user SID hives under HKEY_USERS.
    let hku = RegKey::predef(HKEY_USERS);
    for sid in hku.enum_keys().flatten() {
        if !is_real_user_sid(&sid) {
            continue;
        }
        let path = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        if let Ok(key) = hku.open_subkey(&path) {
            collect_uninstall_from_key(&key, &mut out);
        }
    }
    out
}

fn scan_start_menu_exes() -> Vec<String> {
    let mut dirs = Vec::new();
    if let Ok(pd) = std::env::var("ProgramData") {
        dirs.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(ad) = std::env::var("AppData") {
        dirs.push(PathBuf::from(ad).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    for profile in user_profile_dirs() {
        dirs.push(profile.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"));
    }

    let mut seen_dirs = HashSet::new();
    let mut exes = Vec::new();
    for root in dirs {
        let norm = normalize_windows_path(&root.to_string_lossy());
        if !seen_dirs.insert(norm) || !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
            if entry.file_type().is_file() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("lnk")).unwrap_or(false) {
                    if let Some(bytes) = read_file_capped(p, LNK_FILE_MAX_BYTES) {
                        if let Some(target) = extract_lnk_exe_target(&bytes) {
                            if Path::new(&target).exists() {
                                exes.push(target);
                            }
                        }
                    }
                }
            }
        }
    }
    exes
}

fn is_exe_boundary_ascii(after: Option<u8>) -> bool {
    after.is_none()
        || after.is_some_and(|b| {
            b == 0
                || !(b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'/' | b'.' | b'_' | b'-'))
        })
}

fn is_exe_boundary_u16(after: Option<u16>) -> bool {
    after.is_none()
        || after.is_some_and(|c| {
            c == 0
                || (c <= 0x7f
                    && !((c as u8).is_ascii_alphanumeric()
                        || matches!(c as u8, b'\\' | b'/' | b'.' | b'_' | b'-')))
        })
}

/// Extracts an `.exe` filesystem path embedded in a Windows `.lnk` Shell Link file without COM apartment overhead.
/// Operates directly on raw ASCII byte slices and UTF-16LE code unit slices so arbitrary `.lnk` binary data can never panic on UTF-8 char boundaries.
fn extract_lnk_exe_target(bytes: &[u8]) -> Option<String> {
    // 1. Scan raw ASCII bytes for `<drive>:\...\.exe` at a true token boundary (avoids matching `.exe` inside dir names)
    let lower_ascii: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    for (exe_pos, win) in lower_ascii.windows(4).enumerate() {
        if win == b".exe" && is_exe_boundary_ascii(bytes.get(exe_pos + 4).copied()) {
            let prefix = &bytes[..exe_pos + 4];
            if let Some(colon_rel) = prefix.windows(2).rposition(|w| w == b":\\") {
                if colon_rel >= 1 && prefix[colon_rel - 1].is_ascii_alphabetic() {
                    let slice = &prefix[colon_rel - 1..];
                    if slice.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                        return Some(String::from_utf8_lossy(slice).into_owned());
                    }
                }
            }
        }
    }

    // 2. Scan raw UTF-16LE code units for `<drive>:\...\.exe`
    if bytes.len() >= 16 {
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let exe_u16 = [b'.' as u16, b'e' as u16, b'x' as u16, b'e' as u16];
        let colon_u16 = [b':' as u16, b'\\' as u16];
        for (exe_pos, win) in u16s.windows(4).enumerate() {
            let matches_exe = win
                .iter()
                .zip(exe_u16.iter())
                .all(|(&a, &b)| a <= 0x7f && (a as u8).to_ascii_lowercase() == b as u8);
            if matches_exe && is_exe_boundary_u16(u16s.get(exe_pos + 4).copied()) {
                let prefix = &u16s[..exe_pos + 4];
                if let Some(colon_rel) = prefix.windows(2).rposition(|w| w == colon_u16) {
                    if colon_rel >= 1 {
                        let drive = prefix[colon_rel - 1];
                        if drive <= 0x7f && (drive as u8).is_ascii_alphabetic() {
                            let cand = &prefix[colon_rel - 1..];
                            if cand.iter().all(|&c| c >= 0x20 && c != 0xFFFF) {
                                return Some(String::from_utf16_lossy(cand));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn scan_program_folders() -> Vec<String> {
    let mut roots: Vec<(PathBuf, usize)> = Vec::new();
    // Scan per-user AppData\Local\Programs across all real users first (not LocalSystem's systemprofile)
    for profile in user_profile_dirs() {
        roots.push((profile.join(r"AppData\Local\Programs"), 4));
    }
    if let Ok(local) = std::env::var("LocalAppData") {
        roots.push((PathBuf::from(local).join("Programs"), 4));
    }
    for env_var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(env_var) {
            roots.push((PathBuf::from(val), 6));
        }
    }

    const PER_ROOT_EXE_LIMIT: usize = 2500;
    let mut exes = Vec::new();
    let mut seen_dirs = HashSet::new();
    for (root, depth) in roots {
        let norm = normalize_windows_path(&root.to_string_lossy());
        if !seen_dirs.insert(norm) || !root.exists() {
            continue;
        }
        let mut root_count = 0usize;
        for entry in WalkDir::new(root)
            .max_depth(depth)
            .into_iter()
            .filter_entry(|e| {
                !e.file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("windowsapps")
            })
            .flatten()
        {
            if entry.file_type().is_file() {
                let p = entry.path();
                if p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
                {
                    exes.push(p.to_string_lossy().into_owned());
                    root_count += 1;
                    if root_count >= PER_ROOT_EXE_LIMIT {
                        break;
                    }
                }
            }
        }
    }
    exes
}

struct StoreAppDiscoveryEntry {
    exe_path: String,
    display_name: Option<String>,
    publisher: Option<String>,
    icon_base64: Option<String>,
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end_rel = xml[start..].find(&close)?;
    let val = xml[start..start + end_rel].trim();
    if val.is_empty() || val.starts_with("ms-resource:") {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_xml_attr(snippet: &str, attr: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{attr}={quote}");
        if let Some(pos) = snippet.find(&needle) {
            let start = pos + needle.len();
            if let Some(end) = snippet[start..].find(quote) {
                let val = snippet[start..start + end].trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn is_safe_relative_package_path(rel: &str) -> bool {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('\\')
        || trimmed.starts_with('/')
        || trimmed.contains(':')
    {
        return false;
    }
    let norm = trimmed.replace('/', "\\");
    Path::new(&norm).components().all(|c| match c {
        Component::Normal(_) | Component::CurDir => true,
        Component::ParentDir | Component::RootDir | Component::Prefix(_) => false,
    })
}

fn resolve_msix_logo_png_base64(pkg_root: &Path, logo_rel: &str) -> Option<String> {
    if !is_safe_relative_package_path(logo_rel) {
        return None;
    }
    let rel_norm = logo_rel.replace('/', "\\");
    let direct = pkg_root.join(&rel_norm);
    let mut chosen = if direct.is_file() { Some(direct) } else { None };
    if chosen.is_none() {
        let rel_path = Path::new(&rel_norm);
        let dir = rel_path
            .parent()
            .map(|p| pkg_root.join(p))
            .unwrap_or_else(|| pkg_root.to_path_buf());
        let stem = rel_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !stem.is_empty() && dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                let mut best: Option<(i32, PathBuf)> = None;
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if !fname.ends_with(".png") || !fname.starts_with(&stem) {
                        continue;
                    }
                    let score = if fname.contains("targetsize-48") || fname.contains("scale-200") {
                        3
                    } else if fname.contains("scale-150") || fname.contains("scale-100") {
                        2
                    } else {
                        1
                    };
                    if best.as_ref().is_none_or(|(b, _)| score > *b) {
                        best = Some((score, p));
                    }
                }
                chosen = best.map(|(_, p)| p);
            }
        }
    }
    let path = chosen?;
    let bytes = read_file_capped(&path, MSIX_LOGO_MAX_BYTES)?;
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some(format!("data:image/png;base64,{}", BASE64.encode(bytes)))
    } else {
        None
    }
}

fn parse_appx_manifest_str(
    xml: &str,
    pkg_root: &Path,
    include_icons: bool,
) -> Vec<StoreAppDiscoveryEntry> {
    let display_name = extract_xml_tag_text(xml, "DisplayName")
        .or_else(|| {
            xml.find("<VisualElements")
                .or_else(|| xml.find("<uap:VisualElements"))
                .and_then(|idx| extract_xml_attr(&xml[idx..], "DisplayName"))
                .filter(|s| !s.starts_with("ms-resource:"))
        })
        .or_else(|| {
            xml.find("<Identity")
                .and_then(|idx| extract_xml_attr(&xml[idx..], "Name"))
                .map(|raw| raw.split('.').next_back().unwrap_or(&raw).to_string())
        });
    let publisher = extract_xml_tag_text(xml, "PublisherDisplayName");
    let logo_base64 = if include_icons {
        let logo_rel = extract_xml_tag_text(xml, "Logo").or_else(|| {
            xml.find("VisualElements").and_then(|idx| {
                let slice = &xml[idx..];
                extract_xml_attr(slice, "Square44x44Logo")
                    .or_else(|| extract_xml_attr(slice, "Square150x150Logo"))
            })
        });
        logo_rel.and_then(|rel| resolve_msix_logo_png_base64(pkg_root, &rel))
    } else {
        None
    };

    let mut exes = Vec::new();
    let mut cursor = xml;
    while let Some(pos) = cursor.find("<Application") {
        let rest = &cursor[pos..];
        let tag_end = rest.find('>').unwrap_or(rest.len());
        let tag = &rest[..tag_end];
        if let Some(exe_rel) = extract_xml_attr(tag, "Executable") {
            if exe_rel.to_ascii_lowercase().ends_with(".exe")
                && is_safe_relative_package_path(&exe_rel)
            {
                let full = pkg_root.join(exe_rel.replace('/', "\\"));
                exes.push(StoreAppDiscoveryEntry {
                    exe_path: full.to_string_lossy().into_owned(),
                    display_name: display_name.clone(),
                    publisher: publisher.clone(),
                    icon_base64: logo_base64.clone(),
                });
            }
        }
        cursor = &rest[tag_end.min(rest.len())..];
    }
    exes
}

fn scan_store_packages_filtered(
    known_exe_ids: Option<&HashSet<String>>,
    include_icons: bool,
) -> Vec<StoreAppDiscoveryEntry> {
    let mut pkg_roots: Vec<(PathBuf, Option<String>)> = Vec::new();
    const APPMODEL_SUBKEY: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    if let Ok(hkcu_pkgs) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(APPMODEL_SUBKEY) {
        for sub_name in hkcu_pkgs.enum_keys().flatten() {
            if let Ok(sub) = hkcu_pkgs.open_subkey(&sub_name) {
                if let Ok(folder) = sub.get_value::<String, _>("PackageRootFolder") {
                    let disp: Option<String> = sub.get_value("DisplayName").ok();
                    pkg_roots.push((PathBuf::from(folder), disp));
                }
            }
        }
    }

    let hku = RegKey::predef(HKEY_USERS);
    for sid in hku.enum_keys().flatten() {
        let lower_sid = sid.to_ascii_lowercase();
        let classes_subkey = if lower_sid.ends_with("_classes") && lower_sid != ".default_classes" {
            Some(format!(
                r"{sid}\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
            ))
        } else if is_real_user_sid(&sid) {
            Some(format!(r"{sid}\{APPMODEL_SUBKEY}"))
        } else {
            None
        };
        if let Some(path) = classes_subkey {
            if let Ok(pkgs) = hku.open_subkey(&path) {
                for sub_name in pkgs.enum_keys().flatten() {
                    if let Ok(sub) = pkgs.open_subkey(&sub_name) {
                        if let Ok(folder) = sub.get_value::<String, _>("PackageRootFolder") {
                            let disp: Option<String> = sub.get_value("DisplayName").ok();
                            pkg_roots.push((PathBuf::from(folder), disp));
                        }
                    }
                }
            }
        }
    }

    if let Ok(pf) = std::env::var("ProgramFiles") {
        let windows_apps = PathBuf::from(pf).join("WindowsApps");
        if windows_apps.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&windows_apps) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        pkg_roots.push((p, None));
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_pkgs = HashSet::new();
    for (root, reg_disp) in pkg_roots {
        let norm_root = normalize_windows_path(&root.to_string_lossy());
        if !seen_pkgs.insert(norm_root.clone()) || !root.is_dir() {
            continue;
        }
        // Only treat real WindowsApps or SystemApps Store folders (skip framework/resource-only dirs without AppxManifest)
        let manifest_path = root.join("AppxManifest.xml");
        let Some(xml_bytes) = read_file_capped(&manifest_path, APPX_MANIFEST_MAX_BYTES) else {
            continue;
        };
        let Ok(xml) = String::from_utf8(xml_bytes) else {
            continue;
        };
        let mut parsed = parse_appx_manifest_str(&xml, &root, false);
        if let Some(known) = known_exe_ids {
            parsed.retain(|e| !known.contains(&stable_app_id(&normalize_windows_path(&e.exe_path))));
        }
        if parsed.is_empty() {
            continue;
        }
        let icon_b64 = if include_icons {
            let logo_rel = extract_xml_tag_text(&xml, "Logo").or_else(|| {
                xml.find("VisualElements").and_then(|idx| {
                    let slice = &xml[idx..];
                    extract_xml_attr(slice, "Square44x44Logo")
                        .or_else(|| extract_xml_attr(slice, "Square150x150Logo"))
                })
            });
            logo_rel.and_then(|rel| resolve_msix_logo_png_base64(&root, &rel))
        } else {
            None
        };
        for mut entry in parsed {
            if !Path::new(&entry.exe_path).is_file() {
                continue;
            }
            if entry.icon_base64.is_none() {
                entry.icon_base64 = icon_b64.clone();
            }
            if entry.display_name.is_none() {
                entry.display_name = reg_disp
                    .clone()
                    .filter(|s| !s.trim().is_empty() && !s.starts_with("ms-resource:") && !s.starts_with("@{"));
            }
            out.push(entry);
        }
    }
    out
}

fn scan_windows_services_exes() -> Vec<String> {
    let mut exes = Vec::new();
    let Ok(services) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services")
    else {
        return exes;
    };
    for name in services.enum_keys().flatten() {
        let Ok(sub) = services.open_subkey(&name) else {
            continue;
        };
        if let Ok(img) = sub.get_value::<String, _>("ImagePath") {
            if let Some(exe) = clean_exe_command_line(&img) {
                exes.push(exe);
            }
        }
    }
    exes
}

#[derive(Default)]
struct PeMetadata {
    company_name: Option<String>,
    product_name: Option<String>,
    file_description: Option<String>,
    file_version: Option<String>,
}

fn read_pe_version_info(exe_path: &str) -> PeMetadata {
    let mut meta = PeMetadata::default();
    let wide_path = to_wide_null(exe_path);
    unsafe {
        let mut dummy = 0u32;
        let size = GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), Some(&mut dummy));
        if size == 0 {
            return meta;
        }
        let mut buf = aligned_byte_buffer(size as usize);
        let buf_cap = aligned_buffer_capacity_bytes(&buf);
        if GetFileVersionInfoW(
            PCWSTR(wide_path.as_ptr()),
            None,
            buf_cap as u32,
            buf.as_mut_ptr().cast(),
        )
        .is_err()
        {
            return meta;
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf_cap;

        let mut trans_ptr: *mut c_void = std::ptr::null_mut();
        let mut trans_len = 0u32;
        let trans_q = to_wide_null(r"\VarFileInfo\Translation");
        let (lang, cp) = if VerQueryValueW(
            buf.as_ptr().cast(),
            PCWSTR(trans_q.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
            && !trans_ptr.is_null()
            && trans_len >= 4
            && (trans_ptr as usize) >= buf_start
            && (trans_ptr as usize).saturating_add(4) <= buf_end
        {
            let pair = std::ptr::read_unaligned(trans_ptr.cast::<[u16; 2]>());
            (pair[0], pair[1])
        } else {
            (0x0409, 0x04B0)
        };

        let query_field = |field: &str| -> Option<String> {
            for (l, c) in [(lang, cp), (0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)] {
                let sub = to_wide_null(&format!(r"\StringFileInfo\{l:04x}{c:04x}\{field}"));
                let mut val_ptr: *mut c_void = std::ptr::null_mut();
                let mut val_len = 0u32;
                if VerQueryValueW(
                    buf.as_ptr().cast(),
                    PCWSTR(sub.as_ptr()),
                    &mut val_ptr,
                    &mut val_len,
                )
                .as_bool()
                    && !val_ptr.is_null()
                    && val_len > 1
                {
                    let byte_len = (val_len as usize).saturating_mul(2);
                    let addr = val_ptr as usize;
                    if addr >= buf_start && addr.saturating_add(byte_len) <= buf_end {
                        let raw_bytes = std::slice::from_raw_parts(val_ptr.cast::<u8>(), byte_len);
                        let wide: Vec<u16> = raw_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .collect();
                        let s = from_wide_slice(&wide).trim().to_string();
                        if !s.is_empty() {
                            return Some(s);
                        }
                    }
                }
            }
            None
        };

        meta.company_name = query_field("CompanyName");
        meta.product_name = query_field("ProductName");
        meta.file_description = query_field("FileDescription");
        meta.file_version = query_field("FileVersion");
    }
    meta
}

fn read_authenticode_publisher(exe_path: &str) -> (Option<String>, bool) {
    let wide = to_wide_null(exe_path);
    unsafe {
        // 1. Extract signer CN first; skip slow WinVerifyTrust catalog lookups on unsigned binaries.
        let mut store = HCERTSTORE::default();
        let mut msg: *mut c_void = std::ptr::null_mut();
        let q_ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        );
        if q_ok.is_err() || msg.is_null() {
            if !store.is_invalid() {
                let _ = CertCloseStore(Some(store), 0);
            }
            return (None, false);
        }

        let mut signer_len = 0u32;
        let _ = CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_len);
        let mut publisher = None;
        if signer_len as usize >= std::mem::size_of::<CMSG_SIGNER_INFO>() {
            let mut signer_buf = aligned_byte_buffer(signer_len as usize);
            let mut signer_cap = aligned_buffer_capacity_bytes(&signer_buf) as u32;
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(signer_buf.as_mut_ptr().cast()),
                &mut signer_cap,
            )
            .is_ok()
                && (signer_cap as usize) >= std::mem::size_of::<CMSG_SIGNER_INFO>()
            {
                let signer = &*(signer_buf.as_ptr().cast::<CMSG_SIGNER_INFO>());
                let search_info = CERT_INFO {
                    Issuer: signer.Issuer,
                    SerialNumber: signer.SerialNumber,
                    ..Default::default()
                };
                let cert_ctx: *const CERT_CONTEXT = CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    Some((&search_info as *const CERT_INFO).cast()),
                    None,
                );
                if !cert_ctx.is_null() {
                    let mut name_buf = vec![0u16; 256];
                    let chars = CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        None,
                        Some(&mut name_buf),
                    );
                    if chars > 1 {
                        let cn = from_wide_slice(&name_buf[..(chars - 1) as usize]);
                        if !cn.trim().is_empty() {
                            publisher = Some(cn);
                        }
                    }
                    let _ = CertFreeCertificateContext(Some(cert_ctx));
                }
            }
        }

        let _ = CryptMsgClose(Some(msg));
        if !store.is_invalid() {
            let _ = CertCloseStore(Some(store), 0);
        }

        if publisher.is_none() {
            return (None, false);
        }

        // 2. Verify embedded signature trust status via WinVerifyTrust
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut wtd = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let trust_rc = WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        );
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        );

        (publisher, trust_rc == 0)
    }
}

/// Extracts the primary shell icon of an `.exe` and encodes it as a PNG data URI.
pub fn extract_exe_icon_png_base64(exe_path: &str) -> Option<String> {
    let wide = to_wide_null(exe_path);
    unsafe {
        let mut sfi = SHFILEINFOW::default();
        let res = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if res == 0 || sfi.hIcon.is_invalid() {
            return None;
        }
        let hicon = sfi.hIcon;

        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        let mut bmp = BITMAP::default();
        let got_obj = !icon_info.hbmColor.is_invalid()
            && GetObjectW(
                icon_info.hbmColor.into(),
                std::mem::size_of::<BITMAP>() as i32,
                Some((&mut bmp as *mut BITMAP).cast()),
            ) > 0;

        let encoded = if got_obj && bmp.bmWidth > 0 && bmp.bmHeight > 0 && bmp.bmWidth <= 256 && bmp.bmHeight <= 256 {
            let w = bmp.bmWidth as u32;
            let h = bmp.bmHeight as u32;
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = bmp.bmWidth;
            bi.bmiHeader.biHeight = -bmp.bmHeight; // top-down DIB
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB.0;

            let mut pixels = vec![0u8; (w * h * 4) as usize];
            let dc = CreateCompatibleDC(None);
            let lines = if !dc.is_invalid() {
                let n = GetDIBits(
                    dc,
                    icon_info.hbmColor,
                    0,
                    h,
                    Some(pixels.as_mut_ptr().cast()),
                    &mut bi,
                    DIB_RGB_COLORS,
                );
                let _ = DeleteDC(dc);
                n
            } else {
                0
            };

            if lines > 0 {
                // Convert BGRA -> RGBA
                for chunk in pixels.as_chunks_mut::<4>().0 {
                    chunk.swap(0, 2);
                }
                let mut png_bytes = Vec::new();
                let write_ok = {
                    let mut encoder = png::Encoder::new(&mut png_bytes, w, h);
                    encoder.set_color(png::ColorType::Rgba);
                    encoder.set_depth(png::BitDepth::Eight);
                    encoder
                        .write_header()
                        .and_then(|mut writer| writer.write_image_data(&pixels))
                        .is_ok()
                };
                if write_ok {
                    Some(format!("data:image/png;base64,{}", BASE64.encode(&png_bytes)))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor.into());
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
        let _ = DestroyIcon(hicon);
        encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_same_folder_same_publisher_and_child_process_tree() {
        let candidates = vec![
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\AcmeApp\acme.exe".into(),
                display_name: "Acme Main".into(),
                install_dir: r"c:\program files\acmeapp".into(),
                publisher: Some("Acme Software LLC".into()),
                publisher_verified: true,
                product_name: Some("Acme Suite".into()),
                version: Some("2.0".into()),
                icon_base64: None,
                active_pids: vec![1000],
                parent_pids: vec![500],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Temp\acme_worker.exe".into(),
                display_name: "Acme Worker".into(),
                install_dir: r"c:\users\user\appdata\local\temp".into(),
                publisher: None,
                publisher_verified: false,
                product_name: None,
                version: None,
                icon_base64: None,
                active_pids: vec![2000],
                parent_pids: vec![1000],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\AcmeApp\bin\acme_cli.exe".into(),
                display_name: "Acme CLI".into(),
                install_dir: r"c:\program files\acmeapp\bin".into(),
                publisher: Some("Acme Software LLC".into()),
                publisher_verified: true,
                product_name: Some("Acme Suite".into()),
                version: Some("2.0".into()),
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
        ];

        let families = group_executables_into_families(candidates);
        assert_eq!(families.len(), 1);
        assert_eq!(families[0].executables.len(), 3);
        let worker = families[0]
            .executables
            .iter()
            .find(|e| e.name == "Acme Worker")
            .expect("child process attached to parent family");
        assert!(matches!(
            worker.grouping_reason,
            AppGroupingReason::ChildProcess {
                parent_pid: 1000,
                child_pid: 2000
            }
        ));
    }

    #[test]
    fn extracts_lnk_target_from_utf16_bytes_and_handles_binary_bytes_without_panic() {
        let mut blob = Vec::new();
        for ch in "C:\\Program Files\\Test\\app.exe".encode_utf16() {
            blob.extend_from_slice(&ch.to_le_bytes());
        }
        assert_eq!(
            extract_lnk_exe_target(&blob).as_deref(),
            Some(r"C:\Program Files\Test\app.exe")
        );

        // Adversarial non-UTF8 bytes right before `:\` + `.exe` must never panic
        let garbage = [0xFFu8, 0xFE, 0x80, b':', b'\\', b'a', b'.', b'e', b'x', b'e'];
        assert!(extract_lnk_exe_target(&garbage).is_none());

        // `.exe` appearing inside a directory name must not truncate the real executable path
        let nested = br"C:\Tools.exe.dir\real.exe";
        assert_eq!(
            extract_lnk_exe_target(nested).as_deref(),
            Some(r"C:\Tools.exe.dir\real.exe")
        );
        assert_eq!(
            find_exe_end_boundary(r"C:\Tools.exe.dir\real.exe --flag"),
            Some(r"C:\Tools.exe.dir\real.exe".len())
        );

        // AppxManifest path traversal rejection & case-insensitive env var expansion
        assert!(is_safe_relative_package_path(r"Assets\Square44x44Logo.png"));
        assert!(!is_safe_relative_package_path(r"..\secret.png"));
        assert!(!is_safe_relative_package_path(r"C:\Windows\System32\cmd.exe"));
        assert!(!is_safe_install_location_dir(Path::new(r"C:\")));
        assert!(!is_safe_install_location_dir(Path::new(r"C:\Program Files")));
        assert!(!is_safe_install_location_dir(Path::new(r"C:\Windows")));
        assert!(is_safe_install_location_dir(Path::new(r"C:\Program Files\DemoApp")));
        let expanded = expand_env_vars(r"%SYSTEMROOT%\System32\cmd.exe");
        assert!(expanded.to_ascii_lowercase().ends_with(r"\system32\cmd.exe"));
    }

    #[test]
    fn root_assignment_stays_deterministic_regardless_of_running_pids() {
        let mk = |helper_running: bool| {
            vec![
                DiscoveredCandidate {
                    exe_path: r"C:\Program Files\Demo\demo.exe".into(),
                    display_name: "Demo".into(),
                    install_dir: r"c:\program files\demo".into(),
                    publisher: Some("Demo Corp".into()),
                    publisher_verified: true,
                    product_name: Some("Demo".into()),
                    version: None,
                    icon_base64: None,
                    active_pids: vec![],
                    parent_pids: vec![],
                    discovery_source: DiscoverySource::ProgramFiles,
                },
                DiscoveredCandidate {
                    exe_path: r"C:\Program Files\Demo\demo_helper.exe".into(),
                    display_name: "Demo Helper".into(),
                    install_dir: r"c:\program files\demo".into(),
                    publisher: Some("Demo Corp".into()),
                    publisher_verified: true,
                    product_name: Some("Demo".into()),
                    version: None,
                    icon_base64: None,
                    active_pids: if helper_running { vec![777] } else { vec![] },
                    parent_pids: vec![],
                    discovery_source: DiscoverySource::ProgramFiles,
                },
            ]
        };

        let f_idle = group_executables_into_families(mk(false));
        let f_busy = group_executables_into_families(mk(true));
        assert_eq!(f_idle[0].executables[0].exe_path, r"C:\Program Files\Demo\demo.exe");
        assert_eq!(f_busy[0].executables[0].exe_path, r"C:\Program Files\Demo\demo.exe");
        assert_eq!(f_busy[0].executables[0].grouping_reason, AppGroupingReason::Root);
    }

    #[test]
    fn canonical_root_and_user_profile_filters_work_for_per_user_apps() {
        assert_eq!(
            canonical_install_root(r"C:\Users\User\AppData\Local\Programs\Antigravity\resources\app\bin"),
            r"c:\users\user\appdata\local\programs\antigravity"
        );
        assert_eq!(
            canonical_install_root(r"C:\Users\User\AppData\Local\Programs\Microsoft VS Code\bin"),
            r"c:\users\user\appdata\local\programs\microsoft vs code"
        );
        assert!(is_real_user_profile_name("User"));
        assert!(!is_real_user_profile_name("Public"));
        assert!(!is_real_user_profile_name("Default User"));
        assert!(!is_real_user_profile_name("All Users"));
        assert!(is_real_user_sid("S-1-5-21-12345-67890-1001"));
        assert!(!is_real_user_sid(".DEFAULT"));
        assert!(!is_real_user_sid("S-1-5-21-12345-67890-1001_Classes"));
        assert_eq!(
            canonical_install_root(r"C:\Program Files\WindowsApps\38833FF26BA1D.UnigramPreview_4.8.1.0_x64__g9c9v27vpyspw"),
            r"c:\program files\windowsapps\38833ff26ba1d.unigrampreview_g9c9v27vpyspw"
        );
        assert_eq!(
            canonical_install_root(r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe\Calc"),
            r"c:\program files\windowsapps\microsoft.windowscalculator_8wekyb3d8bbwe"
        );
        assert_eq!(
            canonical_install_root(r"C:\Windows\System32"),
            r"c:\windows\system32"
        );
    }

    #[test]
    fn hard_os_boundary_prevents_swallowing_vendor_services_and_store_apps() {
        let candidates = vec![
            DiscoveredCandidate {
                exe_path: r"C:\Windows\System32\services.exe".into(),
                display_name: "Services and Controller app".into(),
                install_dir: r"c:\windows\system32".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: Some("Microsoft® Windows® Operating System".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![700],
                parent_pids: vec![4],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Windows\System32\svchost.exe".into(),
                display_name: "Host Process for Windows Services".into(),
                install_dir: r"c:\windows\system32".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: Some("Microsoft® Windows® Operating System".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![800],
                parent_pids: vec![700],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\Avast Software\Avast\AvastSvc.exe".into(),
                display_name: "Avast Antivirus".into(),
                install_dir: r"c:\program files\avast software\avast".into(),
                publisher: Some("Gen Digital Inc.".into()),
                publisher_verified: true,
                product_name: Some("Avast Antivirus".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![2100],
                parent_pids: vec![700],
                discovery_source: DiscoverySource::WindowsService,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\NetLock\netlock-service.exe".into(),
                display_name: "NetLock Service".into(),
                install_dir: r"c:\program files\netlock".into(),
                publisher: None,
                publisher_verified: false,
                product_name: Some("NetLock".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![2200],
                parent_pids: vec![700],
                discovery_source: DiscoverySource::WindowsService,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\WindowsApps\38833FF26BA1D.UnigramPreview_4.8.1.0_x64__g9c9v27vpyspw\Unigram.exe".into(),
                display_name: "Unigram".into(),
                install_dir: r"c:\program files\windowsapps\38833ff26ba1d.unigrampreview_4.8.1.0_x64__g9c9v27vpyspw".into(),
                publisher: Some("Unigram Team".into()),
                publisher_verified: true,
                product_name: Some("Unigram".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![2300],
                parent_pids: vec![800],
                discovery_source: DiscoverySource::RunningProcess,
            },
        ];

        let families = group_executables_into_families(candidates);
        assert_eq!(families.len(), 4);
        for fam in &families {
            assert_ne!(fam.name, "Microsoft® Windows® Operating System");
        }
        let sys_fam = families
            .iter()
            .find(|f| f.id == WINDOWS_SYSTEM_FAMILY_ID)
            .expect("consolidated Windows System group");
        assert!(sys_fam.is_system_group);
        assert_eq!(sys_fam.name, "Windows System");
        assert_eq!(sys_fam.executables.len(), 2);

        let svchost_exe = sys_fam
            .executables
            .iter()
            .find(|e| e.exe_path.ends_with("svchost.exe"))
            .expect("svchost inside Windows System");
        assert!(svchost_exe.partial_guardrail_note.is_some());
        assert_eq!(svchost_exe.process_role, ProcessRole::OsInfrastructure);

        for independent in ["Avast Antivirus", "NetLock", "Unigram"] {
            assert!(
                families.iter().any(|f| f.name == independent && !f.is_system_group && f.executables.len() == 1),
                "expected standalone non-system family '{independent}'"
            );
        }
    }

    #[test]
    fn shared_runtimes_never_swallow_antigravity_and_attach_as_scoped_runtimes() {
        let candidates = vec![
            DiscoveredCandidate {
                exe_path: r"C:\Windows\System32\cmd.exe".into(),
                display_name: "Windows Command Processor".into(),
                install_dir: r"c:\windows\system32".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: Some("Microsoft® Windows® Operating System".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![3560],
                parent_pids: vec![3500],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
                display_name: "Antigravity IDE".into(),
                install_dir: r"c:\users\user\appdata\local\programs\antigravity".into(),
                publisher: Some("Google LLC".into()),
                publisher_verified: true,
                product_name: Some("Antigravity".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![3500],
                parent_pids: vec![400],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe".into(),
                display_name: "language_server.exe".into(),
                install_dir: r"c:\users\user\appdata\local\programs\antigravity\resources\bin".into(),
                publisher: None,
                publisher_verified: false,
                product_name: None,
                version: None,
                icon_base64: None,
                active_pids: vec![9096],
                parent_pids: vec![3560],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Programs\Antigravity\Elevate.exe".into(),
                display_name: "Elevate".into(),
                install_dir: r"c:\users\user\appdata\local\programs\antigravity".into(),
                publisher: None,
                publisher_verified: false,
                product_name: None,
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\nodejs\node.exe".into(),
                display_name: "Node.js JavaScript Runtime".into(),
                install_dir: r"c:\program files\nodejs".into(),
                publisher: Some("OpenJS Foundation".into()),
                publisher_verified: true,
                product_name: Some("Node.js".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![25416],
                parent_pids: vec![3560],
                discovery_source: DiscoverySource::RunningProcess,
            },
        ];

        let mut families = group_executables_into_families(candidates);
        assert_eq!(families.len(), 3); // Antigravity, Windows Command Processor (cmd.exe), Node.js
        let ag = families
            .iter()
            .find(|f| f.name == "Antigravity")
            .expect("unified Antigravity family");
        assert_eq!(ag.executables.len(), 3);
        assert_eq!(ag.executables[0].exe_path, r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe");
        assert_eq!(ag.executables[0].process_role, ProcessRole::Application);
        assert_eq!(ag.scoped_runtimes.len(), 2); // cmd.exe + node.exe linked under Antigravity!

        // When Antigravity is Allowed, node.exe & cmd.exe receive scoped temporary allows cleanly!
        {
            let ag_mut = families.iter_mut().find(|f| f.name == "Antigravity").unwrap();
            ag_mut.action = RuleAction::Allow;
            ag_mut.executables[0].action = RuleAction::Allow;
            assert!(ag_mut.executables.iter().any(|e| e.exe_path.ends_with("Elevate.exe") && e.process_role == ProcessRole::Helper));
        }
        let procs = vec![
            (3500, 400, r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string()),
            (3560, 3500, r"C:\Windows\System32\cmd.exe".to_string()),
            (25416, 3560, r"C:\Program Files\nodejs\node.exe".to_string()),
        ];
        let scoped_allows = compute_scoped_runtimes_for_families(&mut families, &procs);
        assert!(scoped_allows.contains(&r"c:\program files\nodejs\node.exe".to_string()));
        assert!(scoped_allows.contains(&r"c:\windows\system32\cmd.exe".to_string()));
        let ag_after = families.iter().find(|f| f.name == "Antigravity").unwrap();
        assert!(ag_after.scoped_runtimes.iter().all(|rt| rt.inherited_from_parent && !rt.pid_conflict_with_blocked_parent));

        // If a Blocked app also spawns node.exe simultaneously, conflict flag turns true!
        let now = Utc::now();
        let blocked_app_path = r"C:\Program Files\BlockedTool\tool.exe";
        let blocked_fam_id = stable_family_id(None, r"c:\program files\blockedtool");
        families.push(AppFamily {
            id: blocked_fam_id.clone(),
            name: "BlockedTool".into(),
            publisher: None,
            publisher_verified: false,
            install_root: r"c:\program files\blockedtool".into(),
            icon_base64: None,
            action: RuleAction::Block,
            speed_limit: SpeedLimitRule::default(),
            executables: vec![AppExecutable {
                id: stable_app_id(blocked_app_path),
                family_id: blocked_fam_id,
                name: "tool.exe".into(),
                exe_path: blocked_app_path.into(),
                install_dir: r"c:\program files\blockedtool".into(),
                publisher: None,
                publisher_verified: false,
                product_name: None,
                version: None,
                icon_base64: None,
                action: RuleAction::Block,
                speed_limit: SpeedLimitRule::default(),
                grouping_reason: AppGroupingReason::Root,
                parent_exe_id: None,
                active_pids: vec![7700],
                is_running: true,
                is_system_critical: false,
                is_windows_update_component: false,
                discovery_source: DiscoverySource::RunningProcess,
                process_role: ProcessRole::Application,
                partial_guardrail_note: None,
                network_capable: true,
                first_seen_at: now,
                last_seen_at: now,
            }],
            scoped_runtimes: vec![],
            is_system_group: false,
        });
        let conflict_procs = vec![
            (3500, 400, r"C:\Users\User\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string()),
            (25416, 3500, r"C:\Program Files\nodejs\node.exe".to_string()),
            (7700, 400, blocked_app_path.to_string()),
            (25499, 7700, r"C:\Program Files\nodejs\node.exe".to_string()),
        ];
        let conflict_scoped_allows = compute_scoped_runtimes_for_families(&mut families, &conflict_procs);
        assert!(
            !conflict_scoped_allows.contains(&r"c:\program files\nodejs\node.exe".to_string()),
            "conflicting shared runtime must fail closed and NOT be added to scoped_allow_exes"
        );
        let ag_conflict = families.iter().find(|f| f.name == "Antigravity").unwrap();
        let node_rt = ag_conflict
            .scoped_runtimes
            .iter()
            .find(|r| r.exe_path.to_ascii_lowercase().ends_with("node.exe"))
            .expect("node scoped runtime");
        assert!(node_rt.pid_conflict_with_blocked_parent);
    }

    #[test]
    fn parses_appx_manifest_for_uwp_store_apps() {
        let xml = r#"
<Package>
  <Identity Name="38833FF26BA1D.UnigramPreview" Publisher="CN=Telegram" Version="4.8.1.0" />
  <Properties>
    <DisplayName>Unigram</DisplayName>
    <PublisherDisplayName>Unigram Team</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Applications>
    <Application Id="App" Executable="Unigram.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="Unigram" Square44x44Logo="Assets\Square44x44Logo.png" />
    </Application>
  </Applications>
</Package>"#;
        let parsed = parse_appx_manifest_str(xml, Path::new(r"C:\Program Files\WindowsApps\38833FF26BA1D.UnigramPreview_4.8.1.0_x64__g9c9v27vpyspw"), false);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].exe_path.ends_with("Unigram.exe"));
        assert_eq!(parsed[0].display_name.as_deref(), Some("Unigram"));
        assert_eq!(parsed[0].publisher.as_deref(), Some("Unigram Team"));
    }

    #[test]
    fn compute_scoped_runtimes_populates_and_clears_live_pids_and_is_running() {
        let now = Utc::now();
        let active_exe = r"C:\Apps\Live\live.exe";
        let idle_exe = r"C:\Apps\Live\helper.exe";
        let fam_id = stable_family_id(None, r"c:\apps\live");

        let mut families = vec![AppFamily {
            id: fam_id.clone(),
            name: "Live App".into(),
            publisher: None,
            publisher_verified: false,
            install_root: r"c:\apps\live".into(),
            icon_base64: None,
            action: RuleAction::Block,
            speed_limit: SpeedLimitRule::default(),
            executables: vec![
                AppExecutable {
                    id: stable_app_id(active_exe),
                    family_id: fam_id.clone(),
                    name: "live.exe".into(),
                    exe_path: active_exe.into(),
                    install_dir: r"c:\apps\live".into(),
                    publisher: None,
                    publisher_verified: false,
                    product_name: None,
                    version: None,
                    icon_base64: None,
                    action: RuleAction::Block,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::Root,
                    parent_exe_id: None,
                    is_running: false,
                    active_pids: vec![],
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::ProgramFiles,
                    process_role: ProcessRole::Application,
                    partial_guardrail_note: None,
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
                AppExecutable {
                    id: stable_app_id(idle_exe),
                    family_id: fam_id,
                    name: "helper.exe".into(),
                    exe_path: idle_exe.into(),
                    install_dir: r"c:\apps\live".into(),
                    publisher: None,
                    publisher_verified: false,
                    product_name: None,
                    version: None,
                    icon_base64: None,
                    action: RuleAction::Inherit,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::SameInstallFolder,
                    parent_exe_id: None,
                    is_running: true,
                    active_pids: vec![99999],
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::ProgramFiles,
                    process_role: ProcessRole::Helper,
                    partial_guardrail_note: None,
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
            ],
            scoped_runtimes: vec![],
            is_system_group: false,
        }];

        let procs = vec![
            (4200, 100, r"C:\Apps\Live\live.exe".to_string()),
            (4100, 100, r"c:/apps/live/LIVE.EXE".to_string()),
            (4200, 100, r"C:\Apps\Live\live.exe".to_string()),
        ];
        let _ = compute_scoped_runtimes_for_families(&mut families, &procs);
        assert!(families[0].executables[0].is_running);
        assert_eq!(families[0].executables[0].active_pids, vec![4100, 4200]);
        assert!(!families[0].executables[1].is_running);
        assert!(families[0].executables[1].active_pids.is_empty());

        let _ = compute_scoped_runtimes_for_families(&mut families, &[]);
        assert!(!families[0].executables[0].is_running);
        assert!(families[0].executables[0].active_pids.is_empty());
    }

    #[test]
    fn windows_system_consolidates_internals_and_keeps_user_apps_and_shells_standalone() {
        let candidates = vec![
            DiscoveredCandidate {
                exe_path: r"C:\Windows\explorer.exe".into(),
                display_name: "Windows Explorer".into(),
                install_dir: r"c:\windows".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: Some("Microsoft® Windows® Operating System".into()),
                version: None,
                icon_base64: Some("data:image/png;base64,EXP".into()),
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::RunningProcess,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Windows\System32\DriverStore\FileRepository\igfx\igfxCUIService.exe".into(),
                display_name: "igfxCUIService Module".into(),
                install_dir: r"c:\windows\system32\driverstore\filerepository\igfx".into(),
                publisher: Some("Intel Corporation".into()),
                publisher_verified: true,
                product_name: Some("Intel Common User Interface".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::WindowsService,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe".into(),
                display_name: "Windows Shell Experience Host".into(),
                install_dir: r"c:\windows\systemapps\shellexperiencehost_cw5n1h2txyewy".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: None,
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Windows\System32\cmd.exe".into(),
                display_name: "Windows Command Processor".into(),
                install_dir: r"c:\windows\system32".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
                product_name: None,
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".into(),
                display_name: "Microsoft Edge".into(),
                install_dir: r"c:\program files (x86)\microsoft\edge\application".into(),
                publisher: Some("Microsoft Corporation".into()),
                publisher_verified: true,
                product_name: Some("Microsoft Edge".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\WindowsApps\38833FF26BA1D.UnigramPreview_4.8.1.0_x64__g9c9v27vpyspw\Unigram.exe".into(),
                display_name: "Unigram".into(),
                install_dir: r"c:\program files\windowsapps\38833ff26ba1d.unigrampreview_4.8.1.0_x64__g9c9v27vpyspw".into(),
                publisher: Some("Unigram Team".into()),
                publisher_verified: true,
                product_name: Some("Unigram".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
        ];

        let families = group_executables_into_families(candidates);
        assert_eq!(families.len(), 4); // Windows System, cmd.exe, Microsoft Edge, Unigram
        let sys = families
            .iter()
            .find(|f| f.id == WINDOWS_SYSTEM_FAMILY_ID)
            .expect("Windows System family");
        assert!(sys.is_system_group);
        assert_eq!(sys.name, "Windows System");
        assert_eq!(sys.executables.len(), 3);
        assert_eq!(sys.icon_base64.as_deref(), Some("data:image/png;base64,EXP"));
        assert!(families.iter().any(|f| !f.is_system_group && f.executables[0].name == "Windows Command Processor"));
        assert!(families.iter().any(|f| !f.is_system_group && f.name == "Microsoft Edge"));
        assert!(families.iter().any(|f| !f.is_system_group && f.name == "Unigram"));
    }

    #[test]
    fn deduplicates_multi_path_apps_and_skips_transient_build_artifacts() {
        assert_eq!(
            canonical_install_root(r"C:\Users\User\AppData\Local\PowerToys\WinUI3Apps"),
            r"c:\users\user\appdata\local\powertoys"
        );
        assert_eq!(
            canonical_install_root(r"C:\ProgramData\Battle.net\Agent\Agent.8919"),
            r"c:\programdata\battle.net"
        );
        assert_eq!(
            canonical_install_root(r"C:\Users\User\AppData\Local\Google\Chrome\Application"),
            r"c:\users\user\appdata\local\google\chrome"
        );

        let candidates = vec![
            DiscoveredCandidate {
                exe_path: r"C:\Program Files\PowerToys\PowerToys.exe".into(),
                display_name: "PowerToys".into(),
                install_dir: r"c:\program files\powertoys".into(),
                publisher: Some("Microsoft Corporation".into()),
                publisher_verified: true,
                product_name: Some("PowerToys".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\PowerToys\WinUI3Apps\PowerToys.Settings.exe".into(),
                display_name: "PowerToys Settings".into(),
                install_dir: r"c:\users\user\appdata\local\powertoys\winui3apps".into(),
                publisher: Some("Microsoft Corporation".into()),
                publisher_verified: true,
                product_name: Some("PowerToys".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Program Files (x86)\Battle.net\Battle.net.exe".into(),
                display_name: "Battle.net".into(),
                install_dir: r"c:\program files (x86)\battle.net".into(),
                publisher: Some("Blizzard Entertainment, Inc.".into()),
                publisher_verified: true,
                product_name: Some("Battle.net".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\ProgramData\Battle.net\Agent\Agent.8919\Agent.exe".into(),
                display_name: "Battle.net Update Agent".into(),
                install_dir: r"c:\programdata\battle.net\agent\agent.8919".into(),
                publisher: Some("Blizzard Entertainment, LLC".into()),
                publisher_verified: true,
                product_name: Some("Battle.net Update Agent".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Programs\Gemini\Gemini.exe".into(),
                display_name: "Gemini".into(),
                install_dir: r"c:\users\user\appdata\local\programs\gemini".into(),
                publisher: Some("Google LLC".into()),
                publisher_verified: true,
                product_name: Some("Gemini".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
            DiscoveredCandidate {
                exe_path: r"C:\Users\User\AppData\Local\Gemini\app-1.0\helper.exe".into(),
                display_name: "Gemini Helper".into(),
                install_dir: r"c:\users\user\appdata\local\gemini\app-1.0".into(),
                publisher: Some("Google LLC".into()),
                publisher_verified: true,
                product_name: Some("Gemini".into()),
                version: None,
                icon_base64: None,
                active_pids: vec![],
                parent_pids: vec![],
                discovery_source: DiscoverySource::ProgramFiles,
            },
        ];

        let families = group_executables_into_families(candidates);
        assert_eq!(families.len(), 3);
        let pt = families.iter().find(|f| f.name == "PowerToys").expect("1 PowerToys family");
        assert_eq!(pt.executables.len(), 2);
        let bnet = families.iter().find(|f| f.name == "Battle.net").expect("1 Battle.net family");
        assert_eq!(bnet.executables.len(), 2);
        assert_eq!(bnet.executables[0].name, "Battle.net");
        let gem = families.iter().find(|f| f.name == "Gemini").expect("1 Gemini family");
        assert_eq!(gem.executables.len(), 2);

        assert!(is_transient_artifact_path(r"E:\Projects\DeskTop\NetLock\target-stage\release\build\foo\build-script-build.exe"));
        assert!(is_transient_artifact_path(r"E:\Proj\target\debug\deps\foo.exe"));
        assert!(is_transient_artifact_path(r"C:\Users\User\AppData\Local\Temp\inst123.exe"));
        assert!(!is_transient_artifact_path(r"C:\Program Files\PowerToys\PowerToys.exe"));
    }

    #[test]
    fn detects_pe_network_capability_from_import_table() {
        let make_minimal_pe64 = |dll_name: &[u8]| -> Vec<u8> {
            let mut buf = vec![0u8; 0x600];
            buf[0..2].copy_from_slice(b"MZ");
            buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

            // PE Header at 0x80
            buf[0x80..0x84].copy_from_slice(b"PE\0\0");
            buf[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
            buf[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes()); // OptHeader size
            let opt = 0x80 + 24;
            buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
            buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
            buf[opt + 120..opt + 124].copy_from_slice(&0x1000u32.to_le_bytes()); // Import RVA
            buf[opt + 124..opt + 128].copy_from_slice(&40u32.to_le_bytes()); // Import Size

            // Section 0 at opt + 240: RVA 0x1000, size 0x400, PointerToRawData 0x200
            let sec = opt + 240;
            buf[sec + 8..sec + 12].copy_from_slice(&0x400u32.to_le_bytes());
            buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes());
            buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());

            // Import descriptor at file 0x200 -> Name RVA 0x1040 (file 0x240)
            buf[0x200 + 12..0x200 + 16].copy_from_slice(&0x1040u32.to_le_bytes());
            buf[0x240..0x240 + dll_name.len()].copy_from_slice(dll_name);
            buf
        };

        let offline_path = std::env::temp_dir().join(format!("netlock_pe_offline_{}.exe", std::process::id()));
        let net_path = std::env::temp_dir().join(format!("netlock_pe_net_{}.exe", std::process::id()));
        std::fs::write(&offline_path, make_minimal_pe64(b"KERNEL32.dll\0")).expect("write offline PE");
        std::fs::write(&net_path, make_minimal_pe64(b"WS2_32.dll\0")).expect("write net PE");

        assert!(!detect_pe_network_capability(
            &offline_path.to_string_lossy(),
            DiscoverySource::ProgramFiles,
            ProcessRole::Application,
        ));
        assert!(detect_pe_network_capability(
            &net_path.to_string_lossy(),
            DiscoverySource::ProgramFiles,
            ProcessRole::Application,
        ));

        let _ = std::fs::remove_file(&offline_path);
        let _ = std::fs::remove_file(&net_path);
    }
}
