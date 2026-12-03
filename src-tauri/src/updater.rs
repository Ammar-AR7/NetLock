use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Ammar-AR7/NetLock/releases/latest";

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

fn is_trusted_github_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("").to_ascii_lowercase();
    host == "github.com"
        || host == "api.github.com"
        || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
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
    use std::path::Path;
    use sha2::{Digest, Sha256};
    use windows::core::{w, PCWSTR};
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetTimeouts, URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_INTERNET_SCHEME, WINHTTP_QUERY_CONTENT_LENGTH,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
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
        let mut host_buf = vec![0u16; 256];
        let mut path_buf = vec![0u16; 2048];
        let mut extra_buf = vec![0u16; 512];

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

    fn open_request(url: &str, accept_header: &str, timeout_ms: i32) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle), String> {
        let parsed = crack_https_url(url)?;
        let ua = to_wide("NetLock-Desktop/1.0 (Windows; +https://github.com/Ammar-AR7/NetLock)");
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

    pub fn get_text(url: &str) -> Result<String, String> {
        let (_s, _c, req) = open_request(url, "application/vnd.github+json", 15_000)?;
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
        mut on_progress: F,
    ) -> Result<(u64, String), String>
    where
        F: FnMut(u64, u64),
    {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create temp update dir: {e}"))?;
        }
        let (_s, _c, req) = open_request(url, "application/octet-stream", 45_000)?;

        let mut content_len: u32 = 0;
        let mut len_size: u32 = std::mem::size_of::<u32>() as u32;
        let queried = unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut content_len as *mut u32).cast::<c_void>()),
                &mut len_size,
                std::ptr::null_mut(),
            )
            .is_ok()
        };
        let total_bytes = if queried && content_len > 0 {
            u64::from(content_len)
        } else {
            hint_total_bytes
        };

        let mut file = File::create(dest).map_err(|e| format!("Failed creating installer file: {e}"))?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;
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
            if downloaded == 0 && (slice.len() < 2 || &slice[..2] != b"MZ") {
                return Err("Downloaded payload is not a valid Windows executable".into());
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

        file.flush().map_err(|e| format!("Disk flush error: {e}"))?;
        drop(file);

        if downloaded < 512 * 1024 {
            let _ = std::fs::remove_file(dest);
            return Err("Downloaded installer looks truncated or invalid".into());
        }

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
    let body = winhttp::get_text(GITHUB_LATEST_RELEASE_URL)?;
    let release: GitHubRelease =
        serde_json::from_str(&body).map_err(|e| format!("Failed parsing GitHub release JSON: {e}"))?;

    if release.draft || release.prerelease {
        return Ok(UpdateCheckResult {
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: env!("CARGO_PKG_VERSION").to_string(),
            update_available: false,
            release_title: release.name.unwrap_or_else(|| release.tag_name.clone()),
            release_notes: release.body.unwrap_or_default(),
            published_at: release.published_at,
            html_url: release.html_url,
            asset_name: None,
            download_url: None,
            asset_size_bytes: None,
            expected_sha256: None,
        });
    }

    let current = env!("CARGO_PKG_VERSION");
    let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_version(&latest_clean, current);
    let exe_asset = pick_installer_asset(&release.assets);

    let mut expected_sha256 = exe_asset
        .and_then(|a| a.digest.as_deref())
        .and_then(normalize_sha256_digest);

    if expected_sha256.is_none() {
        if let Some(asset) = exe_asset {
            if let Some(sum_asset) = pick_checksum_asset(&release.assets, &asset.name) {
                if is_trusted_github_https_url(&sum_asset.browser_download_url) {
                    if let Ok(sum_text) = winhttp::get_text(&sum_asset.browser_download_url) {
                        expected_sha256 = normalize_sha256_digest(&sum_text);
                    }
                }
            }
        }
    }

    Ok(UpdateCheckResult {
        current_version: current.to_string(),
        latest_version: latest_clean,
        update_available,
        release_title: release.name.unwrap_or_else(|| release.tag_name.clone()),
        release_notes: release.body.unwrap_or_default(),
        published_at: release.published_at,
        html_url: release.html_url,
        asset_name: exe_asset.map(|a| a.name.clone()),
        download_url: exe_asset.map(|a| a.browser_download_url.clone()),
        asset_size_bytes: exe_asset.map(|a| a.size),
        expected_sha256,
    })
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
    if !is_trusted_github_https_url(download_url) {
        return Err("Untrusted download host: only official GitHub HTTPS release URLs are permitted".into());
    }

    let safe_ver: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    let file_name = format!(
        "NetLock_{}_Setup.exe",
        if safe_ver.is_empty() { "update" } else { &safe_ver }
    );
    let dest = std::env::temp_dir().join("NetLock").join("updates").join(file_name);

    emit_progress(app, "downloading", 0, hint_size, None);

    let (bytes_written, actual_sha256) =
        winhttp::download_file_sha256(download_url, &dest, hint_size, |done, total| {
            emit_progress(app, "downloading", done, total, None);
        })
        .inspect_err(|err| {
            emit_progress(app, "error", 0, 0, Some(err.clone()));
        })?;

    emit_progress(app, "verifying", bytes_written, bytes_written, None);

    if let Some(expected_raw) = expected_sha256 {
        if let Some(expected_hex) = normalize_sha256_digest(expected_raw) {
            if actual_sha256 != expected_hex {
                let _ = std::fs::remove_file(&dest);
                let msg = format!(
                    "SHA-256 verification failed (expected {}, got {})",
                    expected_hex, actual_sha256
                );
                emit_progress(app, "error", 0, 0, Some(msg.clone()));
                return Err(msg);
            }
        }
    }

    emit_progress(app, "launching", bytes_written, bytes_written, None);
    winhttp::shell_execute_installer(&dest).inspect_err(|err| {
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
        assert_eq!(parse_semver("v1.0.4"), Some((1, 0, 4)));
        assert_eq!(parse_semver("1.2.10-beta.1"), Some((1, 2, 10)));
        assert!(is_newer_version("v1.0.4", "1.0.3"));
        assert!(is_newer_version("1.1.0", "1.0.9"));
        assert!(!is_newer_version("1.0.3", "1.0.3"));
        assert!(!is_newer_version("1.0.2", "1.0.3"));
    }

    #[test]
    fn validates_trusted_github_urls_and_sha256() {
        assert!(is_trusted_github_https_url(
            "https://github.com/Ammar-AR7/NetLock/releases/download/v1.0.4/NetLock_Setup.exe"
        ));
        assert!(is_trusted_github_https_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_trusted_github_https_url("http://github.com/Ammar-AR7/NetLock"));
        assert!(!is_trusted_github_https_url("https://evil-example.com/NetLock.exe"));

        let hash = "sha256:3D832EAC6ADC0277789BF74DC7B79FF373659D67AFD07456625D728FD05EBCB5";
        assert_eq!(
            normalize_sha256_digest(hash).as_deref(),
            Some("3d832eac6adc0277789bf74dc7b79ff373659d67afd07456625d728fd05ebcb5")
        );
        assert_eq!(normalize_sha256_digest("short"), None);
    }
}
