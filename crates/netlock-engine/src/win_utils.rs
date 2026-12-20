use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Converts a Rust `&str` into a NUL-terminated UTF-16 buffer.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Converts a NUL-terminated or fixed UTF-16 slice into a trimmed Rust `String`.
pub fn from_wide_slice(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Safely reads a `PWSTR` into an owned `String` if non-null.
///
/// # Safety
/// `ptr` must be either null or point to a valid NUL-terminated UTF-16 buffer.
pub unsafe fn from_pwstr(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 32_768 && *ptr.0.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr.0, len);
    let s = String::from_utf16_lossy(slice).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Safely reads a `PCWSTR` into an owned `String` if non-null.
///
/// # Safety
/// `ptr` must be either null or point to a valid NUL-terminated UTF-16 buffer.
pub unsafe fn from_pcwstr(ptr: PCWSTR) -> Option<String> {
    from_pwstr(PWSTR(ptr.0 as *mut u16))
}

/// RAII guard for Win32 `HANDLE`.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Returns `true` if the current process has an elevated Administrator / LocalSystem token.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let _guard = OwnedHandle(token);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// Resolves `%SystemRoot%` cleanly without assuming `C:\Windows`.
pub fn windows_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())
}

/// Allocates an 8-byte-aligned zeroed buffer holding at least `min_bytes` bytes.
pub(crate) fn aligned_byte_buffer(min_bytes: usize) -> Vec<u64> {
    let words = min_bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
    vec![0u64; words]
}

/// Grows an 8-byte-aligned buffer so it holds at least `min_bytes` bytes.
pub(crate) fn aligned_buffer_resize(buf: &mut Vec<u64>, min_bytes: usize) {
    let words = min_bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
    if buf.len() < words {
        buf.resize(words, 0);
    }
}

/// Returns the total byte capacity of a `Vec<u64>`-backed aligned buffer.
pub(crate) fn aligned_buffer_capacity_bytes(buf: &[u64]) -> usize {
    buf.len() * std::mem::size_of::<u64>()
}
