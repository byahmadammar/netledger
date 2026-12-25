//! Strictly read-only Windows process metadata inspector.
//!
//! Uses `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` and `QueryFullProcessImageNameW`
//! with a read-only `CreateToolhelp32Snapshot` fallback so protected system processes still
//! resolve a human-readable process name even without administrator elevation.

use crate::model::{ProcessInfo, SignatureInfo, SignatureStatus};
use crate::platform::windows_sig::WindowsSignatureVerifier;
use crate::platform::{compute_file_sha256, FileCacheKey, ProcessInspector, SignatureVerifier};
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

const TOOLHELP_REFRESH_INTERVAL: Duration = Duration::from_secs(3);

/// RAII wrapper ensuring Win32 `HANDLE`s are always closed on drop.
struct ScopedHandle(HANDLE);

impl Drop for ScopedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Handle was returned by a Win32 API and is owned solely by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Read-only Windows process inspector with cached SHA-256 hashing and Authenticode checks.
#[derive(Debug)]
pub struct WindowsProcessInspector {
    verifier: WindowsSignatureVerifier,
    hash_cache: HashMap<FileCacheKey, String>,
    toolhelp_names: HashMap<u32, String>,
    toolhelp_updated: Option<Instant>,
}

impl Default for WindowsProcessInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsProcessInspector {
    pub fn new() -> Self {
        Self {
            verifier: WindowsSignatureVerifier::new(),
            hash_cache: HashMap::new(),
            toolhelp_names: HashMap::new(),
            toolhelp_updated: None,
        }
    }

    fn lookup_toolhelp_name(&mut self, pid: u32) -> Option<String> {
        let stale = self
            .toolhelp_updated
            .is_none_or(|t| t.elapsed() >= TOOLHELP_REFRESH_INTERVAL);
        if stale || !self.toolhelp_names.contains_key(&pid) {
            self.refresh_toolhelp_names();
        }
        self.toolhelp_names.get(&pid).cloned()
    }

    fn refresh_toolhelp_names(&mut self) {
        self.toolhelp_updated = Some(Instant::now());
        // SAFETY: Read-only snapshot of running process PIDs and exe names.
        let raw_snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw_snap == INVALID_HANDLE_VALUE || raw_snap.is_null() {
            return;
        }
        let _guard = ScopedHandle(raw_snap);

        let mut map = HashMap::new();
        // SAFETY: `PROCESSENTRY32W` is a plain C struct; `dwSize` is initialized before use.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        // SAFETY: `raw_snap` is valid and `entry.dwSize` is set.
        let mut ok = unsafe { Process32FirstW(raw_snap, &raw mut entry) };
        while ok != 0 {
            let nul_pos = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = OsString::from_wide(&entry.szExeFile[..nul_pos])
                .to_string_lossy()
                .into_owned();
            if !name.is_empty() {
                map.insert(entry.th32ProcessID, name);
            }
            // SAFETY: Continues iteration over valid ToolHelp snapshot.
            ok = unsafe { Process32NextW(raw_snap, &raw mut entry) };
        }
        self.toolhelp_names = map;
    }

    fn cached_sha256(&mut self, path: &Path) -> Option<String> {
        let key = FileCacheKey::from_path(path).ok()?;
        if let Some(existing) = self.hash_cache.get(&key) {
            return Some(existing.clone());
        }
        let hash = compute_file_sha256(path).ok()?;
        if self.hash_cache.len() > 2048 {
            self.hash_cache.clear();
        }
        self.hash_cache.insert(key, hash.clone());
        Some(hash)
    }
}

impl ProcessInspector for WindowsProcessInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        if pid == 0 {
            return ProcessInfo {
                pid,
                name: "System Idle Process".to_string(),
                exe_path: None,
                sha256: None,
                signature: SignatureInfo {
                    status: SignatureStatus::AccessDenied,
                    signer: Some("Microsoft Windows".to_string()),
                    is_catalog_signed: false,
                    detail: Some("Kernel pseudo-process (PID 0)".to_string()),
                },
            };
        }
        if pid == 4 {
            return ProcessInfo {
                pid,
                name: "System".to_string(),
                exe_path: None,
                sha256: None,
                signature: SignatureInfo {
                    status: SignatureStatus::AccessDenied,
                    signer: Some("Microsoft Windows".to_string()),
                    is_catalog_signed: false,
                    detail: Some("Windows Kernel System process (PID 4)".to_string()),
                },
            };
        }

        // SAFETY: Strictly read-only handle request (`PROCESS_QUERY_LIMITED_INFORMATION`).
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            // SAFETY: Reading thread-local Win32 error code immediately after failed API call.
            let err = unsafe { GetLastError() };
            let fallback_name = self
                .lookup_toolhelp_name(pid)
                .unwrap_or_else(|| format!("pid:{pid}"));
            let (status, detail) = if err == ERROR_ACCESS_DENIED {
                (
                    SignatureStatus::AccessDenied,
                    Some("OpenProcess denied (protected/elevated process)".to_string()),
                )
            } else {
                (
                    SignatureStatus::Unknown,
                    Some(format!("Process unavailable (Win32 error {err:#x})")),
                )
            };
            return ProcessInfo {
                pid,
                name: fallback_name,
                exe_path: None,
                sha256: None,
                signature: SignatureInfo {
                    status,
                    signer: None,
                    is_catalog_signed: false,
                    detail,
                },
            };
        }

        let _guard = ScopedHandle(handle);
        let exe_path = query_full_process_image_name(handle);

        let name = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| self.lookup_toolhelp_name(pid))
            .unwrap_or_else(|| format!("pid:{pid}"));

        let (sha256, signature) = if let Some(ref p) = exe_path {
            let path = Path::new(p);
            let hash = self.cached_sha256(path);
            let sig = self.verifier.verify(path);
            (hash, sig)
        } else {
            (
                None,
                SignatureInfo {
                    status: SignatureStatus::Unknown,
                    signer: None,
                    is_catalog_signed: false,
                    detail: Some("Executable path unavailable".to_string()),
                },
            )
        };

        ProcessInfo {
            pid,
            name,
            exe_path,
            sha256,
            signature,
        }
    }
}

fn query_full_process_image_name(handle: HANDLE) -> Option<String> {
    let mut cap = 512usize;
    while cap <= 32_768 {
        let mut buf = vec![0u16; cap];
        let mut len = buf.len() as u32;
        // SAFETY: `handle` is valid and `buf` has length `len`.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len) };
        if ok != 0 {
            let used = (len as usize).min(buf.len());
            let path = OsString::from_wide(&buf[..used])
                .to_string_lossy()
                .into_owned();
            return if path.is_empty() { None } else { Some(path) };
        }
        // SAFETY: Reading thread-local Win32 error code immediately after failed API call.
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER {
            cap *= 2;
        } else {
            return None;
        }
    }
    None
}
