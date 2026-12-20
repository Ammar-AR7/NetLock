use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Ammar-AR7/NetLock/releases/latest";
const TRUSTED_RELEASE_PAGE_FALLBACK: &str =
    "https://github.com/Ammar-AR7/NetLock/releases/latest";

static CACHED_RELEASE: OnceLock<Mutex<Option<UpdateCheckResult>>> = OnceLock::new();

fn cached_release_slot() -> &'static Mutex<Option<UpdateCheckResult>> {
    CACHED_RELEASE.get_or_init(|| Mutex::new(None))
}

fn store_cached_release(result: Option<UpdateCheckResult>) {
    match cached_release_slot().lock() {
        Ok(mut g) => *g = result,
        Err(p) => *p.into_inner() = result,
    }
}

fn load_cached_release() -> Option<UpdateCheckResult> {
    match cached_release_slot().lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_title: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressPayload {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver(latest), parse_semver(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

fn split_https_url(url: &str) -> Option<(String, &str)> {
    if url.contains('\\') || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_raw = if let Some((h, port)) = authority.rsplit_once(':') {
        if port != "443" {
            return None;
        }
        h
    } else {
        authority
    };
    if host_raw.is_empty() {
        return None;
    }
    let tail = &rest[authority_end..];
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let path = &tail[..path_end];
    if path.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some((host_raw.to_ascii_lowercase(), path))
}

fn is_trusted_github_api_url(url: &str) -> bool {
    let Some((host, path)) = split_https_url(url) else {
        return false;
    };
    host == "api.github.com"
        && path.eq_ignore_ascii_case("/repos/Ammar-AR7/NetLock/releases/latest")
}

fn is_trusted_github_https_url(url: &str) -> bool {
    let Some((host, path)) = split_https_url(url) else {
        return false;
    };
    match host.as_str() {
        "github.com" => {
            let lower_path = path.to_ascii_lowercase();
            lower_path.starts_with("/ammar-ar7/netlock/")
        }
        "objects.githubusercontent.com"
        | "release-assets.githubusercontent.com"
        | "github-releases.githubusercontent.com" => true,
        _ => false,
    }
}

fn resolve_verified_download<'a>(
    cached: Option<&'a UpdateCheckResult>,
    requested_url: &str,
    caller_sha256: Option<&str>,
) -> Result<String, String> {
    if !is_trusted_github_https_url(requested_url) {
        return Err(
            "Untrusted download host or repository path: only official NetLock GitHub HTTPS releases are permitted"
                .into(),
        );
    }

    let cached_release = cached.ok_or_else(|| {
        "No verified release check cached. Run check for updates before downloading.".to_string()
    })?;

    let cached_url = cached_release
        .download_url
        .as_deref()
        .ok_or_else(|| "Cached release metadata does not contain a download URL.".to_string())?;

    if cached_url != requested_url {
        return Err(
            "Requested update URL does not match the latest verified release metadata.".into(),
        );
    }

    let trusted_sha = cached_release
        .expected_sha256
        .as_deref()
        .and_then(normalize_sha256_digest)
        .ok_or_else(|| {
            "Update aborted: SHA-256 checksum is missing or invalid in the release metadata."
                .to_string()
        })?;

    if let Some(provided_raw) = caller_sha256 {
        let provided = normalize_sha256_digest(provided_raw).ok_or_else(|| {
            "Update aborted: provided SHA-256 checksum format is invalid.".to_string()
        })?;
        if provided != trusted_sha {
            return Err(
                "Update aborted: provided SHA-256 checksum does not match verified release metadata."
                    .into(),
            );
        }
    }

    Ok(trusted_sha)
}

fn normalize_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches("sha256:").trim();
    let token = trimmed.split_whitespace().next().unwrap_or("");
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn pick_installer_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("NetLock_Setup.exe"))
        .or_else(|| {
            assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower.ends_with(".exe") && lower.contains("setup")
            })
        })
        .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".exe")))
}

fn pick_checksum_asset<'a>(assets: &'a [GitHubAsset], exe_name: &str) -> Option<&'a GitHubAsset> {
    let expected = format!("{exe_name}.sha256").to_ascii_lowercase();
    assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase() == expected)
        .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".sha256")))
}

fn emit_progress(
    app: &AppHandle,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: u64,
    message: Option<String>,
) {
    let percent = downloaded_bytes
        .saturating_mul(100)
        .checked_div(total_bytes)
        .map(|v| v.min(100) as u8)
        .unwrap_or(0);
    let _ = app.emit(
        "netlock://update-progress",
        UpdateProgressPayload {
            stage: stage.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
            message,
        },
    );
}

#[cfg(target_os = "windows")]
mod winhttp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use sha2::{Digest, Sha256};
    use windows::core::{w, PCWSTR};
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts, URL_COMPONENTS,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_INTERNET_SCHEME,
        WINHTTP_OPTION_URL, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_FLAG_NUMBER64, WINHTTP_QUERY_STATUS_CODE,
    };

    const INTERNET_SCHEME_HTTPS: WINHTTP_INTERNET_SCHEME = WINHTTP_INTERNET_SCHEME(2);

    struct WinHttpHandle(*mut c_void);
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    struct TempFileGuard {
        path: PathBuf,
        disarmed: bool,
    }
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if !self.disarmed {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct CrackedUrl {
        host: String,
        path_and_query: String,
        port: u16,
    }

    fn crack_https_url(url: &str) -> Result<CrackedUrl, String> {
        let wide = to_wide(url);
        let mut host_buf = vec![0u16; 512];
        let mut path_buf = vec![0u16; 4096];
        let mut extra_buf = vec![0u16; 4096];

        let mut uc = URL_COMPONENTS {
            dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
            lpszHostName: windows::core::PWSTR(host_buf.as_mut_ptr()),
            dwHostNameLength: host_buf.len() as u32,
            lpszUrlPath: windows::core::PWSTR(path_buf.as_mut_ptr()),
            dwUrlPathLength: path_buf.len() as u32,
            lpszExtraInfo: windows::core::PWSTR(extra_buf.as_mut_ptr()),
            dwExtraInfoLength: extra_buf.len() as u32,
            ..Default::default()
        };

        unsafe {
            WinHttpCrackUrl(&wide[..wide.len() - 1], 0, &mut uc)
                .map_err(|e| format!("Invalid update URL: {e}"))?;
        }

        if uc.nScheme != INTERNET_SCHEME_HTTPS {
            return Err("Only HTTPS URLs are allowed for updates".into());
        }

        let host = String::from_utf16_lossy(&host_buf[..uc.dwHostNameLength as usize]);
        let path = String::from_utf16_lossy(&path_buf[..uc.dwUrlPathLength as usize]);
        let extra = String::from_utf16_lossy(&extra_buf[..uc.dwExtraInfoLength as usize]);
        let full_path = if path.is_empty() {
            format!("/{extra}")
        } else {
            format!("{path}{extra}")
        };
        let port = if uc.nPort == 0 { 443 } else { uc.nPort };

        Ok(CrackedUrl {
            host,
            path_and_query: full_path,
            port,
        })
    }

    fn query_effective_url(req: *mut c_void) -> Result<String, String> {
        let mut byte_len: u32 = 0;
        let _ = unsafe { WinHttpQueryOption(req, WINHTTP_OPTION_URL, None, &mut byte_len) };
        let cap_bytes = (byte_len as usize).max(8192).min(65_536);
        let u16_len = (cap_bytes + 1) / 2;
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        unsafe {
            WinHttpQueryOption(
                req,
                WINHTTP_OPTION_URL,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut actual_bytes,
            )
            .map_err(|e| format!("Failed verifying redirect URL: {e}"))?;
        }
        let chars = (actual_bytes as usize) / 2;
        let slice = &buf[..chars.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Ok(String::from_utf16_lossy(&slice[..end]))
    }

    fn open_request(
        url: &str,
        accept_header: &str,
        timeout_ms: i32,
        validate_url: fn(&str) -> bool,
    ) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle), String> {
        if !validate_url(url) {
            return Err("Blocked untrusted update request URL".into());
        }
        let parsed = crack_https_url(url)?;
        let ua = to_wide(concat!(
            "NetLock-Desktop/",
            env!("CARGO_PKG_VERSION"),
            " (Windows; +https://github.com/Ammar-AR7/NetLock)"
        ));
        let session = unsafe {
            WinHttpOpen(
                PCWSTR(ua.as_ptr()),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let session_g = WinHttpHandle(session);
        unsafe {
            let _ = WinHttpSetTimeouts(session_g.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
        }

        let host_w = to_wide(&parsed.host);
        let connect = unsafe { WinHttpConnect(session_g.0, PCWSTR(host_w.as_ptr()), parsed.port, 0) };
        if connect.is_null() {
            return Err(format!("Failed to connect to {}", parsed.host));
        }
        let connect_g = WinHttpHandle(connect);

        let path_w = to_wide(&parsed.path_and_query);
        let req = unsafe {
            WinHttpOpenRequest(
                connect_g.0,
                w!("GET"),
                PCWSTR(path_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if req.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }
        let req_g = WinHttpHandle(req);

        let headers_str = format!("Accept: {accept_header}\r\nX-GitHub-Api-Version: 2022-11-28\r\n");
        let headers_w = to_wide(&headers_str);

        unsafe {
            WinHttpSendRequest(
                req_g.0,
                Some(&headers_w[..headers_w.len() - 1]),
                None,
                0,
                0,
                0,
            )
            .map_err(|e| format!("Network request failed: {e}"))?;

            WinHttpReceiveResponse(req_g.0, std::ptr::null_mut())
                .map_err(|e| format!("No HTTP response received: {e}"))?;
        }

        // Re-validate final URL after any WinHTTP HTTP redirects before reading the body.
        let effective_url = query_effective_url(req_g.0)?;
        if !validate_url(&effective_url) {
            return Err("Blocked untrusted redirect target during update request".into());
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        unsafe {
            WinHttpQueryHeaders(
                req_g.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status_code as *mut u32).cast::<c_void>()),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .map_err(|e| format!("Failed reading HTTP status code: {e}"))?;
        }

        if !(200..300).contains(&status_code) {
            return Err(format!("GitHub returned HTTP {status_code}"));
        }

        Ok((session_g, connect_g, req_g))
    }

    pub fn get_text(url: &str, validate_url: fn(&str) -> bool) -> Result<String, String> {
        let (_s, _c, req) =
            open_request(url, "application/vnd.github+json", 15_000, validate_url)?;
        let mut out = Vec::with_capacity(16 * 1024);

        loop {
            let mut avail: u32 = 0;
            unsafe {
                WinHttpQueryDataAvailable(req.0, &mut avail)
                    .map_err(|e| format!("WinHttpQueryDataAvailable failed: {e}"))?;
            }
            if avail == 0 {
                break;
            }
            let chunk_len = (avail as usize).min(64 * 1024);
            let mut buf = vec![0u8; chunk_len];
            let mut read: u32 = 0;
            unsafe {
                WinHttpReadData(
                    req.0,
                    buf.as_mut_ptr().cast::<c_void>(),
                    chunk_len as u32,
                    &mut read,
                )
                .map_err(|e| format!("WinHttpReadData failed: {e}"))?;
            }
            if read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read as usize]);
            if out.len() > 4 * 1024 * 1024 {
                return Err("Response exceeded maximum allowed metadata size".into());
            }
        }

        String::from_utf8(out).map_err(|e| format!("Invalid UTF-8 response: {e}"))
    }

    pub fn download_file_sha256<F>(
        url: &str,
        dest: &Path,
        hint_total_bytes: u64,
        validate_url: fn(&str) -> bool,
        mut on_progress: F,
    ) -> Result<(u64, String), String>
    where
        F: FnMut(u64, u64),
    {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create temp update dir: {e}"))?;
        }
        let (_s, _c, req) =
            open_request(url, "application/octet-stream", 45_000, validate_url)?;

        let mut content_len: u64 = 0;
        let mut len_size: u32 = std::mem::size_of::<u64>() as u32;
        let queried = unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64,
                PCWSTR::null(),
                Some((&mut content_len as *mut u64).cast::<c_void>()),
                &mut len_size,
                std::ptr::null_mut(),
            )
            .is_ok()
        };
        let total_bytes = if queried && content_len > 0 {
            content_len
        } else {
            hint_total_bytes
        };

        let mut file =
            File::create(dest).map_err(|e| format!("Failed creating installer file: {e}"))?;
        let mut guard = TempFileGuard {
            path: dest.to_path_buf(),
            disarmed: false,
        };
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;
        let mut mz_buf = [0u8; 2];
        let mut mz_len = 0usize;
        let mut buf = vec![0u8; 32 * 1024];

        on_progress(0, total_bytes);

        loop {
            let mut avail: u32 = 0;
            unsafe {
                WinHttpQueryDataAvailable(req.0, &mut avail)
                    .map_err(|e| format!("Download interrupted: {e}"))?;
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len());
            let mut read: u32 = 0;
            unsafe {
                WinHttpReadData(
                    req.0,
                    buf.as_mut_ptr().cast::<c_void>(),
                    want as u32,
                    &mut read,
                )
                .map_err(|e| format!("Download read error: {e}"))?;
            }
            if read == 0 {
                break;
            }
            let slice = &buf[..read as usize];
            if mz_len < 2 {
                let take = (2 - mz_len).min(slice.len());
                mz_buf[mz_len..mz_len + take].copy_from_slice(&slice[..take]);
                mz_len += take;
                if mz_len == 2 && &mz_buf != b"MZ" {
                    return Err("Downloaded payload is not a valid Windows executable".into());
                }
            }
            file.write_all(slice)
                .map_err(|e| format!("Disk write error: {e}"))?;
            hasher.update(slice);
            downloaded = downloaded.saturating_add(slice.len() as u64);

            if downloaded.saturating_sub(last_reported) >= 128 * 1024 || downloaded == total_bytes {
                last_reported = downloaded;
                on_progress(downloaded, total_bytes);
            }
        }

        if mz_len < 2 || &mz_buf != b"MZ" {
            return Err("Downloaded payload is not a valid Windows executable".into());
        }

        file.flush().map_err(|e| format!("Disk flush error: {e}"))?;
        drop(file);

        if downloaded < 512 * 1024 {
            return Err("Downloaded installer looks truncated or invalid".into());
        }

        guard.disarmed = true;
        on_progress(downloaded, total_bytes.max(downloaded));
        let digest_hex = hex::encode(hasher.finalize());
        Ok((downloaded, digest_hex))
    }

    pub fn shell_execute_installer(installer_path: &Path) -> Result<(), String> {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let path_str = installer_path.to_string_lossy().to_string();
        let file_w = to_wide(&path_str);
        // Passive progress bar + in-place update mode + auto-relaunch as standard user
        let args_w = to_wide("/P /UPDATE /R");

        let res = unsafe {
            ShellExecuteW(
                None,
                w!("runas"),
                PCWSTR(file_w.as_ptr()),
                PCWSTR(args_w.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = res.0 as isize;
        if code <= 32 {
            return Err(format!(
                "UAC elevation cancelled or installer failed to start (code {code})"
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub fn check_latest_release_sync() -> Result<UpdateCheckResult, String> {
    let body = winhttp::get_text(GITHUB_LATEST_RELEASE_URL, is_trusted_github_api_url)?;
    let release: GitHubRelease =
        serde_json::from_str(&body).map_err(|e| format!("Failed parsing GitHub release JSON: {e}"))?;

    let safe_html_url = if is_trusted_github_https_url(&release.html_url) {
        release.html_url
    } else {
        TRUSTED_RELEASE_PAGE_FALLBACK.to_string()
    };

    if release.draft || release.prerelease {
        store_cached_release(None);
        return Ok(UpdateCheckResult {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: env!("CARGO_PKG_VERSION").to_string(),
            update_available: false,
            release_title: release.name.unwrap_or_else(|| release.tag_name.clone()),
            release_notes: release.body.unwrap_or_default(),
            published_at: release.published_at,
            html_url: safe_html_url,
            asset_name: None,
            download_url: None,
            asset_size_bytes: None,
            expected_sha256: None,
        });
    }

    let current = env!("CARGO_PKG_VERSION");
    let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_version(&latest_clean, current);
    let exe_asset =
        pick_installer_asset(&release.assets).filter(|a| is_trusted_github_https_url(&a.browser_download_url));

    let mut expected_sha256 = exe_asset
        .and_then(|a| a.digest.as_deref())
        .and_then(normalize_sha256_digest);

    if expected_sha256.is_none() {
        if let Some(asset) = exe_asset {
            if let Some(sum_asset) = pick_checksum_asset(&release.assets, &asset.name) {
                if is_trusted_github_https_url(&sum_asset.browser_download_url) {
                    if let Ok(sum_text) =
                        winhttp::get_text(&sum_asset.browser_download_url, is_trusted_github_https_url)
                    {
                        expected_sha256 = normalize_sha256_digest(&sum_text);
                    }
                }
            }
        }
    }

    let result = UpdateCheckResult {
        current_version: current.to_string(),
        latest_version: latest_clean,
        update_available,
        release_title: release.name.unwrap_or_else(|| release.tag_name.clone()),
        release_notes: release.body.unwrap_or_default(),
        published_at: release.published_at,
        html_url: safe_html_url,
        asset_name: exe_asset.map(|a| a.name.clone()),
        download_url: exe_asset.map(|a| a.browser_download_url.clone()),
        asset_size_bytes: exe_asset.map(|a| a.size),
        expected_sha256,
    };

    if result.download_url.is_some() {
        store_cached_release(Some(result.clone()));
    } else {
        store_cached_release(None);
    }

    Ok(result)
}

#[cfg(not(target_os = "windows"))]
pub fn check_latest_release_sync() -> Result<UpdateCheckResult, String> {
    Err("Self-updater is only supported on Windows".into())
}

#[cfg(target_os = "windows")]
pub fn download_and_launch_update_sync(
    app: &AppHandle,
    download_url: &str,
    version: &str,
    expected_sha256: Option<&str>,
    hint_size: u64,
) -> Result<PathBuf, String> {
    let cached = load_cached_release();
    let trusted_sha256 = resolve_verified_download(cached.as_ref(), download_url, expected_sha256)
        .inspect_err(|err| {
            emit_progress(app, "error", 0, 0, Some(err.clone()));
        })?;

    let safe_ver: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    let file_name = format!(
        "NetLock_{}_Setup.exe",
        if safe_ver.is_empty() { "update" } else { &safe_ver }
    );
    let dest = std::env::temp_dir()
        .join("NetLock")
        .join("updates")
        .join(file_name);

    let effective_hint = cached
        .as_ref()
        .and_then(|c| c.asset_size_bytes)
        .filter(|&s| s > 0)
        .unwrap_or(hint_size);

    emit_progress(app, "downloading", 0, effective_hint, None);

    let (bytes_written, actual_sha256) = winhttp::download_file_sha256(
        download_url,
        &dest,
        effective_hint,
        is_trusted_github_https_url,
        |done, total| {
            emit_progress(app, "downloading", done, total, None);
        },
    )
    .inspect_err(|err| {
        let _ = std::fs::remove_file(&dest);
        emit_progress(app, "error", 0, 0, Some(err.clone()));
    })?;

    emit_progress(app, "verifying", bytes_written, bytes_written, None);

    if actual_sha256 != trusted_sha256 {
        let _ = std::fs::remove_file(&dest);
        let msg = format!(
            "SHA-256 verification failed (expected {}, got {})",
            trusted_sha256, actual_sha256
        );
        emit_progress(app, "error", 0, 0, Some(msg.clone()));
        return Err(msg);
    }

    emit_progress(app, "launching", bytes_written, bytes_written, None);
    winhttp::shell_execute_installer(&dest).inspect_err(|err| {
        let _ = std::fs::remove_file(&dest);
        emit_progress(app, "error", 0, 0, Some(err.clone()));
    })?;

    Ok(dest)
}

#[cfg(not(target_os = "windows"))]
pub fn download_and_launch_update_sync(
    _app: &AppHandle,
    _download_url: &str,
    _version: &str,
    _expected_sha256: Option<&str>,
    _hint_size: u64,
) -> Result<PathBuf, String> {
    Err("Self-updater is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver_cleanly() {
        assert_eq!(parse_semver("v2.0.0"), Some((2, 0, 0)));
        assert_eq!(parse_semver("2.1.10-beta.1"), Some((2, 1, 10)));
        assert!(is_newer_version("v2.0.0", "1.0.4"));
        assert!(is_newer_version("2.1.0", "2.0.9"));
        assert!(!is_newer_version("2.0.0", "2.0.0"));
        assert!(!is_newer_version("1.9.9", "2.0.0"));
    }

    #[test]
    fn validates_strict_github_allowlist_and_sha256() {
        assert!(is_trusted_github_api_url(GITHUB_LATEST_RELEASE_URL));
        assert!(!is_trusted_github_api_url(
            "https://api.github.com/repos/other/repo/releases/latest"
        ));

        assert!(is_trusted_github_https_url(
            "https://github.com/Ammar-AR7/NetLock/releases/download/v2.0.0/NetLock_Setup.exe"
        ));
        assert!(is_trusted_github_https_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(is_trusted_github_https_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/456"
        ));
        assert!(is_trusted_github_https_url(
            "https://github-releases.githubusercontent.com/789/NetLock_Setup.exe"
        ));

        assert!(!is_trusted_github_https_url("http://github.com/Ammar-AR7/NetLock/releases/download/v2.0.0/a.exe"));
        assert!(!is_trusted_github_https_url("https://github.com/evil/repo/releases/download/v2.0.0/a.exe"));
        assert!(!is_trusted_github_https_url("https://github.com@evil.com/Ammar-AR7/NetLock/a.exe"));
        assert!(!is_trusted_github_https_url("https://github.com\\evil.com/Ammar-AR7/NetLock/a.exe"));
        assert!(!is_trusted_github_https_url("https://github.com?evil=1"));
        assert!(!is_trusted_github_https_url("https://github.com#evil"));
        assert!(!is_trusted_github_https_url("https://github.com:8443/Ammar-AR7/NetLock/a.exe"));
        assert!(!is_trusted_github_https_url("https://github.com/Ammar-AR7/NetLock/../other/a.exe"));
        assert!(!is_trusted_github_https_url("https://evil.githubusercontent.com/a.exe"));
        assert!(!is_trusted_github_https_url("https://evil-example.com/NetLock.exe"));

        let hash = "sha256:3D832EAC6ADC0277789BF74DC7B79FF373659D67AFD07456625D728FD05EBCB5";
        assert_eq!(
            normalize_sha256_digest(hash).as_deref(),
            Some("3d832eac6adc0277789bf74dc7b79ff373659d67afd07456625d728fd05ebcb5")
        );
        assert_eq!(normalize_sha256_digest("short"), None);
    }

    #[test]
    fn fails_closed_when_cached_release_or_sha256_missing_or_mismatched() {
        let valid_url =
            "https://github.com/Ammar-AR7/NetLock/releases/download/v2.0.0/NetLock_Setup.exe";
        let valid_sha = "3d832eac6adc0277789bf74dc7b79ff373659d67afd07456625d728fd05ebcb5";

        // No cached release
        assert!(resolve_verified_download(None, valid_url, Some(valid_sha)).is_err());

        // Cached release missing SHA-256 -> fail closed
        let no_sha = UpdateCheckResult {
            current_version: "1.0.4".into(),
            latest_version: "2.0.0".into(),
            update_available: true,
            release_title: "v2.0.0".into(),
            release_notes: String::new(),
            published_at: None,
            html_url: TRUSTED_RELEASE_PAGE_FALLBACK.into(),
            asset_name: Some("NetLock_Setup.exe".into()),
            download_url: Some(valid_url.into()),
            asset_size_bytes: Some(1_000_000),
            expected_sha256: None,
        };
        assert!(resolve_verified_download(Some(&no_sha), valid_url, Some(valid_sha)).is_err());

        // Valid cached release matches URL and hash
        let with_sha = UpdateCheckResult {
            expected_sha256: Some(valid_sha.into()),
            ..no_sha
        };
        assert_eq!(
            resolve_verified_download(Some(&with_sha), valid_url, None).ok().as_deref(),
            Some(valid_sha)
        );
        assert_eq!(
            resolve_verified_download(Some(&with_sha), valid_url, Some(valid_sha))
                .ok()
                .as_deref(),
            Some(valid_sha)
        );

        // Mismatched hash or URL rejected
        assert!(resolve_verified_download(
            Some(&with_sha),
            valid_url,
            Some("0000000000000000000000000000000000000000000000000000000000000000")
        )
        .is_err());
        assert!(resolve_verified_download(
            Some(&with_sha),
            "https://github.com/Ammar-AR7/NetLock/releases/download/v2.0.0/other.exe",
            Some(valid_sha)
        )
        .is_err());
    }
}
