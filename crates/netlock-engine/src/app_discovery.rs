use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};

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
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, MAX_PATH};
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
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WinVerifyTrust,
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

use crate::etw_traffic::lookup_pid_exe_path;
use crate::win_utils::{OwnedHandle, from_wide_slice, to_wide_null, windows_root};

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

fn base_family_key_for_candidate(c: &DiscoveredCandidate, role: ProcessRole) -> String {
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

    let mut families = Vec::with_capacity(fam_buckets.len());
    for (fam_id, members) in fam_buckets {
        if members.is_empty() {
            continue;
        }

        let candidate_fam_root = canonical_install_root(&members[0].0.install_dir);
        let folder_stem = candidate_fam_root
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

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
            let at_app_root = parent_folder(&norm) == candidate_fam_root;
            let stem = norm
                .rsplit('\\')
                .next()
                .unwrap_or(&norm)
                .trim_end_matches(".exe");
            let matches_folder = !folder_stem.is_empty()
                && (folder_stem == stem || folder_stem.contains(stem));
            let depth = norm.matches('\\').count();
            (
                is_os_or_rt,
                role_rank,
                is_helper,
                !at_app_root,
                !matches_folder,
                depth,
                a.exe_path.len(),
                norm,
            )
        });

        let root = &sorted[0].0;
        let fam_name = root
            .product_name
            .clone()
            .filter(|s| !s.trim().is_empty() && !is_generic_windows_product_name(s))
            .unwrap_or_else(|| root.display_name.clone());
        let fam_icon = sorted.iter().find_map(|(m, _)| m.icon_base64.clone());
        let fam_publisher = sorted.iter().find_map(|(m, _)| m.publisher.clone());
        let fam_verified = sorted.iter().any(|(m, _)| m.publisher_verified);
        let fam_root = canonical_install_root(&root.install_dir);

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

/// Populates two-tier `AppFamily.scoped_runtimes` links for live `SharedRuntime` PIDs spawned by user apps,
/// and returns normalized `.exe` paths temporarily allowed via `Allow` parent families.
pub fn compute_scoped_runtimes_for_families(
    families: &mut [AppFamily],
    running_procs: &[(u32, u32, String)],
) -> Vec<String> {
    for fam in families.iter_mut() {
        fam.scoped_runtimes.clear();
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
            if !matches!(role, ProcessRole::OsInfrastructure | ProcessRole::SharedRuntime) {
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
            if inherited {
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
    // Collapse `...\AppData\Local\Programs\<AppName>\...` up to `<AppName>`
    if let Some(pos) = parts
        .windows(3)
        .position(|w| w[0] == "appdata" && w[1] == "local" && w[2] == "programs")
    {
        if parts.len() > pos + 3 {
            return parts[..=pos + 3].join("\\");
        }
    }
    if parts.len() >= 2 && matches!(parts.last().copied(), Some("bin" | "win64" | "x64" | "amd64")) {
        return parts[..parts.len() - 1].join("\\");
    }
    norm
}

/// Deep Windows Application Discovery scanning processes, Start Menu, Program Files, per-user AppData, Registry Uninstall, and Services.
pub struct WindowsAppDiscovery {
    icon_cache: Mutex<HashMap<String, Option<String>>>,
    publisher_cache: Mutex<HashMap<String, (Option<String>, bool)>>,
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

    fn extract_icon_cached(&self, exe_path: &str) -> Option<String> {
        let norm = normalize_windows_path(exe_path);
        if let Some(cached) = self.icon_cache.lock().get(&norm) {
            return cached.clone();
        }
        let icon = extract_exe_icon_png_base64(exe_path);
        self.icon_cache.lock().insert(norm, icon.clone());
        icon
    }

    fn read_publisher_cached(&self, exe_path: &str) -> (Option<String>, bool) {
        let norm = normalize_windows_path(exe_path);
        if let Some(cached) = self.publisher_cache.lock().get(&norm) {
            return cached.clone();
        }
        let pub_info = read_authenticode_publisher(exe_path);
        self.publisher_cache.lock().insert(norm, pub_info.clone());
        pub_info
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
            let publisher = signer.or(pe.company_name);

            let file_stem = Path::new(&norm_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| norm_path.clone());
            let display_name = entry
                .store_display_name
                .clone()
                .or_else(|| pe.file_description.clone())
                .or(entry.reg_name)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(file_stem);

            let icon_base64 = if include_icons {
                self.extract_icon_cached(&norm_path).or(entry.store_icon_base64)
            } else {
                None
            };

            let publisher = publisher.or(entry.store_publisher);

            candidates.push(DiscoveredCandidate {
                install_dir: parent_folder(&norm_path),
                exe_path: norm_path,
                display_name,
                publisher,
                publisher_verified: verified,
                product_name: pe.product_name.or(entry.store_display_name),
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
        for store_app in scan_store_packages(include_icons) {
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

        for (pid, ppid, _exe_path) in &procs {
            pid_to_ppid.insert(*pid, *ppid);
        }

        let mut has_missing = false;
        for (pid, ppid, exe_path) in &procs {
            let norm = normalize_windows_path(exe_path);
            if !known_exe_ids.contains(&stable_app_id(&norm)) {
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

fn clean_exe_command_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(trimmed);
    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some(idx) = expanded.to_ascii_lowercase().find(".exe") {
        &expanded[..idx + 4]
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

fn expand_env_vars(input: &str) -> String {
    let win_root = windows_root();
    let mut out = input.to_string();
    if out.len() >= 12 && out[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        out = format!(r"{win_root}\{}", &out[12..]);
    } else if out.len() >= 9 && out[..9].eq_ignore_ascii_case("System32\\") {
        out = format!(r"{win_root}\{out}");
    }
    for (var, fallback) in [
        ("%SystemRoot%", win_root.clone()),
        ("%windir%", win_root),
        ("%ProgramFiles%", std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())),
        ("%ProgramFiles(x86)%", std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into())),
        ("%LocalAppData%", std::env::var("LocalAppData").unwrap_or_default()),
    ] {
        if !fallback.is_empty() {
            out = out.replace(var, &fallback);
            out = out.replace(&var.to_ascii_lowercase(), &fallback);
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
            let p = Path::new(loc.trim().trim_matches('"'));
            if p.is_dir() {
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
                    if let Ok(bytes) = std::fs::read(p) {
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

/// Extracts an `.exe` filesystem path embedded in a Windows `.lnk` Shell Link file without COM apartment overhead.
/// Operates directly on raw ASCII byte slices and UTF-16LE code unit slices so arbitrary `.lnk` binary data can never panic on UTF-8 char boundaries.
fn extract_lnk_exe_target(bytes: &[u8]) -> Option<String> {
    // 1. Scan raw ASCII bytes for `<drive>:\...\.exe`
    let lower_ascii: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    if let Some(exe_pos) = lower_ascii.windows(4).position(|w| w == b".exe") {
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
        if let Some(exe_pos) = u16s.windows(4).position(|w| {
            w.iter()
                .zip(exe_u16.iter())
                .all(|(&a, &b)| a <= 0x7f && (a as u8).to_ascii_lowercase() == b as u8)
        }) {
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

fn resolve_msix_logo_png_base64(pkg_root: &Path, logo_rel: &str) -> Option<String> {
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
    let bytes = std::fs::read(path).ok()?;
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) && bytes.len() <= 512 * 1024 {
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
            if exe_rel.to_ascii_lowercase().ends_with(".exe") {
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

fn scan_store_packages(include_icons: bool) -> Vec<StoreAppDiscoveryEntry> {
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
        let Ok(xml) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        for mut entry in parse_appx_manifest_str(&xml, &root, include_icons) {
            if !Path::new(&entry.exe_path).is_file() {
                continue;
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
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(PCWSTR(wide_path.as_ptr()), None, size, buf.as_mut_ptr().cast()).is_err() {
            return meta;
        }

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
        {
            let pair = std::slice::from_raw_parts(trans_ptr.cast::<u16>(), 2);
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
                    let slice = std::slice::from_raw_parts(val_ptr.cast::<u16>(), val_len as usize);
                    let s = from_wide_slice(slice).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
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
        if signer_len > 0 {
            let mut signer_buf = vec![0u8; signer_len as usize];
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(signer_buf.as_mut_ptr().cast()),
                &mut signer_len,
            )
            .is_ok()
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
        let _ = MAX_PATH;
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
            canonical_install_root(r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\resources\app\bin"),
            r"c:\users\ammar\appdata\local\programs\antigravity"
        );
        assert_eq!(
            canonical_install_root(r"C:\Users\AMMAR\AppData\Local\Programs\Microsoft VS Code\bin"),
            r"c:\users\ammar\appdata\local\programs\microsoft vs code"
        );
        assert!(is_real_user_profile_name("AMMAR"));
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
        assert_eq!(families.len(), 5);
        for fam in &families {
            assert_ne!(fam.name, "Microsoft® Windows® Operating System");
            assert_eq!(fam.executables.len(), 1);
        }
        let svchost_fam = families
            .iter()
            .find(|f| f.executables[0].exe_path.ends_with("svchost.exe"))
            .expect("svchost standalone");
        assert!(svchost_fam.executables[0].partial_guardrail_note.is_some());
        assert_eq!(svchost_fam.executables[0].process_role, ProcessRole::OsInfrastructure);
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
                exe_path: r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
                display_name: "Antigravity IDE".into(),
                install_dir: r"c:\users\ammar\appdata\local\programs\antigravity".into(),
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
                exe_path: r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe".into(),
                display_name: "language_server.exe".into(),
                install_dir: r"c:\users\ammar\appdata\local\programs\antigravity\resources\bin".into(),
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
                exe_path: r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Elevate.exe".into(),
                display_name: "Elevate".into(),
                install_dir: r"c:\users\ammar\appdata\local\programs\antigravity".into(),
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
        assert_eq!(ag.executables[0].exe_path, r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Antigravity.exe");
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
            (3500, 400, r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string()),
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
                first_seen_at: now,
                last_seen_at: now,
            }],
            scoped_runtimes: vec![],
        });
        let conflict_procs = vec![
            (3500, 400, r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string()),
            (25416, 3500, r"C:\Program Files\nodejs\node.exe".to_string()),
            (7700, 400, blocked_app_path.to_string()),
            (25499, 7700, r"C:\Program Files\nodejs\node.exe".to_string()),
        ];
        let _ = compute_scoped_runtimes_for_families(&mut families, &conflict_procs);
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
}
