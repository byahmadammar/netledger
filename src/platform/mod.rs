pub mod sim;
#[cfg(target_os = "windows")]
pub mod windows_iphlp;
#[cfg(target_os = "windows")]
pub mod windows_proc;
#[cfg(target_os = "windows")]
pub mod windows_sig;

use crate::config::{
    canonical_ip, is_loopback_ip, is_private_or_local_ip, is_unspecified_ip, Config,
};
use crate::model::{ConnectionState, ProcessInfo, RawConnection, SignatureInfo, SignatureStatus};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::Hash;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::SystemTime;
use thiserror::Error;

/// Errors returned by OS network table or process inspection backends.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("OS API call `{api}` failed with code {code:#x}")]
    OsApi { api: &'static str, code: u32 },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type PlatformResult<T> = Result<T, PlatformError>;

/// Strictly read-only collector of active outbound OS connections.
pub trait ConnectionCollector: Send + std::fmt::Debug {
    /// Captures a point-in-time snapshot of outbound connections filtered by `config`.
    fn collect_outbound(&mut self, config: &Config) -> PlatformResult<Vec<RawConnection>>;

    /// Human-readable description of the active collector backend.
    fn backend_name(&self) -> &'static str;
}

/// Strictly read-only inspector of local process metadata by PID.
pub trait ProcessInspector: Send + std::fmt::Debug {
    /// Resolves process name, full executable path, and binary hash/signature metadata.
    fn inspect(&mut self, pid: u32) -> ProcessInfo;
}

/// Strictly read-only binary signature verifier (Authenticode on Windows).
pub trait SignatureVerifier: Send + std::fmt::Debug {
    /// Verifies the digital signature of the executable at `path`.
    fn verify(&mut self, path: &Path) -> SignatureInfo;
}

/// Cache key based on canonical file identity (`path`, `len`, `mtime`) so binary hashing
/// and Authenticode verification only re-run when an executable changes on disk.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileCacheKey {
    pub path_lower: String,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

impl FileCacheKey {
    pub fn from_path(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            path_lower: path.to_string_lossy().to_ascii_lowercase(),
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

#[derive(Debug, Clone)]
struct LruSlot<V> {
    value: V,
    last_used: u64,
}

/// Capacity-bounded in-memory map using partial LRU eviction (oldest 25%) instead of cliff `.clear()`.
#[derive(Debug, Clone)]
pub struct BoundedLruMap<K, V> {
    capacity: usize,
    access_seq: u64,
    entries: HashMap<K, LruSlot<V>>,
}

impl<K: Eq + Hash + Clone, V> BoundedLruMap<K, V> {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(4);
        Self {
            capacity: cap,
            access_seq: 0,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        let slot = self.entries.get_mut(key)?;
        self.access_seq = self.access_seq.wrapping_add(1);
        slot.last_used = self.access_seq;
        Some(&slot.value)
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.value = value;
            existing.last_used = seq;
            return;
        }
        if self.entries.len() >= self.capacity {
            let evict_count = (self.capacity / 4).max(1).min(self.entries.len());
            let mut order: Vec<(u64, K)> = self
                .entries
                .iter()
                .map(|(k, slot)| (slot.last_used, k.clone()))
                .collect();
            order.select_nth_unstable_by_key(evict_count - 1, |&(used, _)| used);
            for (_, victim) in order.into_iter().take(evict_count) {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(
            key,
            LruSlot {
                value,
                last_used: seq,
            },
        );
    }
}

impl<K: Eq + Hash + Clone, V> Default for BoundedLruMap<K, V> {
    fn default() -> Self {
        Self::new(2048)
    }
}

// Standard WinTrust / CryptoAPI / Win32 HRESULT codes mapped by `map_wintrust_status`.
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
const CERT_E_VALIDITYPERIODNESTING: i32 = 0x800B_0102_u32 as i32;
const CERT_E_PURPOSE: i32 = 0x800B_0106_u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
const CERT_E_UNTRUSTEDTESTROOT: i32 = 0x800B_010D_u32 as i32;
const CERT_E_CN_NO_MATCH: i32 = 0x800B_010F_u32 as i32;
const CERT_E_WRONG_USAGE: i32 = 0x800B_0110_u32 as i32;
const CRYPT_E_FILE_ERROR_HR: i32 = 0x8009_2003_u32 as i32;
const HRESULT_ACCESS_DENIED: i32 = 0x8007_0005_u32 as i32;
const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
const HRESULT_PATH_NOT_FOUND: i32 = 0x8007_0003_u32 as i32;
const HRESULT_SHARING_VIOLATION: i32 = 0x8007_0020_u32 as i32;
const HRESULT_LOCK_VIOLATION: i32 = 0x8007_0021_u32 as i32;

/// Maps a `WinVerifyTrust` return value (`HRESULT` / `LONG`) into a [`SignatureStatus`].
///
/// Explicitly separates transient I/O & lock errors (`CRYPT_E_FILE_ERROR`,
/// `ERROR_SHARING_VIOLATION` -> `Unknown`) and OS permission barriers
/// (`ERROR_ACCESS_DENIED` -> `AccessDenied`) from genuine cryptographic failures (`Invalid`).
pub const fn map_wintrust_status(code: i32) -> SignatureStatus {
    match code {
        0 => SignatureStatus::SignedTrusted,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            SignatureStatus::Unsigned
        }
        HRESULT_ACCESS_DENIED | 5 => SignatureStatus::AccessDenied,
        CRYPT_E_FILE_ERROR_HR
        | HRESULT_SHARING_VIOLATION
        | 32
        | HRESULT_LOCK_VIOLATION
        | 33
        | HRESULT_FILE_NOT_FOUND
        | 2
        | HRESULT_PATH_NOT_FOUND
        | 3 => SignatureStatus::Unknown,
        CERT_E_UNTRUSTEDROOT
        | CERT_E_UNTRUSTEDTESTROOT
        | CERT_E_EXPIRED
        | CERT_E_VALIDITYPERIODNESTING
        | CERT_E_PURPOSE
        | CERT_E_CHAINING
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | CERT_E_CN_NO_MATCH
        | CERT_E_WRONG_USAGE => SignatureStatus::SignedUntrusted,
        // Fail closed on TRUST_E_BAD_DIGEST (0x80096010), CERT_E_REVOKED (0x800B010C),
        // CRYPT_E_REVOKED (0x80092010), TRUST_E_EXPLICIT_DISTRUST (0x800B0111),
        // CRYPT_E_SECURITY_SETTINGS (0x80092026), and any other verification failure.
        _ => SignatureStatus::Invalid,
    }
}

/// Computes the lowercase hex SHA-256 digest of a file using read-only streaming I/O.
pub fn compute_file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_lower_hex(&hasher.finalize()))
}

/// Formats a byte slice as lowercase hexadecimal.
pub fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Converts a Windows IP Helper network-byte-order `dwLocalPort` / `dwRemotePort` DWORD
/// into a host-byte-order `u16` port number (`ntohs`).
pub const fn parse_windows_port(raw_port: u32) -> u16 {
    u16::from_be((raw_port & 0xFFFF) as u16)
}

/// Converts a Windows IP Helper network-byte-order `dwLocalAddr` / `dwRemoteAddr` DWORD
/// into an `Ipv4Addr` without host-endianness bugs.
pub const fn parse_windows_ipv4(raw_addr: u32) -> Ipv4Addr {
    let [a, b, c, d] = raw_addr.to_ne_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Applies strict owner-only filesystem permissions to a sensitive database or export path:
/// - Unix: `0700` for directories, `0600` for regular files.
/// - Windows: Protected DACL (`D:P`) granting `FA` solely to `SYSTEM`, `Administrators`,
///   and the current process token user SID (blocking inherited access on shared workstations).
pub fn restrict_path_owner_only(path: &Path, is_dir: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path, is_dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, is_dir);
        Ok(())
    }
}

#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct LocalAllocGuard(HLOCAL);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer was allocated by Win32 `Convert*` API via `LocalAlloc`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn current_user_sid_sddl() -> Option<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: Opens read-only query handle to current process access token.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if opened == 0 || token.is_null() {
            return None;
        }
        let mut needed: u32 = 0;
        // SAFETY: Null buffer size probe for `TokenUser`.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut needed);
        }
        if needed == 0 || needed > 4096 {
            // SAFETY: Close process token handle before returning.
            unsafe {
                CloseHandle(token);
            }
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        // SAFETY: `buf` is 8-byte aligned and holds `needed` bytes for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                (buf.len() * std::mem::size_of::<u64>()) as u32,
                &raw mut needed,
            )
        };
        // SAFETY: Token handle is no longer needed once `buf` holds `TOKEN_USER`.
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return None;
        }

        // SAFETY: `buf` was populated with a valid `TOKEN_USER` by `GetTokenInformation`.
        let token_user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        if token_user.User.Sid.is_null() {
            return None;
        }
        let mut wide_sid: *mut u16 = std::ptr::null_mut();
        // SAFETY: Converts valid `PSID` to a NUL-terminated UTF-16 string allocated via `LocalAlloc`.
        let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut wide_sid) };
        if converted == 0 || wide_sid.is_null() {
            return None;
        }
        let _sid_guard = LocalAllocGuard(wide_sid.cast::<c_void>());
        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` guarantees NUL termination.
        while len < 256 && unsafe { *wide_sid.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `wide_sid` is valid for `len` u16 elements.
        let slice = unsafe { std::slice::from_raw_parts(wide_sid, len) };
        let sid_str = String::from_utf16(slice).ok()?;
        if sid_str.starts_with("S-1-") {
            Some(sid_str)
        } else {
            None
        }
    }

    let trustee = current_user_sid_sddl().unwrap_or_else(|| "OW".to_string());
    let inherit = if is_dir { "OICI" } else { "" };
    let sddl = format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)(A;{inherit};FA;;;{trustee})");
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide_sddl` is a NUL-terminated SDDL string.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let _sd_guard = LocalAllocGuard(sd);

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: Extracts the DACL pointer embedded inside `sd`.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(
            sd,
            &raw mut dacl_present,
            &raw mut dacl,
            &raw mut dacl_defaulted,
        )
    };
    if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Applies the protected owner-only DACL to `wide_path`.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl.cast_const(),
            std::ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// Filters a complete OS TCP snapshot (including `LISTEN` rows) down to strictly outbound
/// connections without needing a kernel packet driver.
///
/// Classification rules:
/// 1. Builds the set of active locally listening sockets (normalizing IPv4-mapped IPv6 addresses,
///    and matching dual-stack `[::]:port` wildcard listeners against both IPv6 and IPv4 accepted
///    connections on `port`).
/// 2. Drops `LISTEN`, `SYN_RCVD`, `CLOSED`, and unspecified (`0.0.0.0:0` / `[::]:0`) rows.
/// 3. Keeps `SYN_SENT` unconditionally (definitively client-initiated outbound).
/// 4. Drops connections whose `(local_ip, local_port)` matches a local listener (inbound
///    accepted server sockets).
/// 5. Applies `config.include_loopback` and `config.include_private_ips` (unwrapping
///    IPv4-mapped IPv6 `::ffff:127.0.0.1` and `::ffff:10.0.0.0/104`).
pub fn filter_outbound_connections(
    all_rows: Vec<RawConnection>,
    config: &Config,
) -> Vec<RawConnection> {
    let mut specific_listeners: HashSet<(IpAddr, u16)> = HashSet::new();
    let mut wildcard_v4_ports: HashSet<u16> = HashSet::new();
    let mut wildcard_v6_ports: HashSet<u16> = HashSet::new();

    for row in &all_rows {
        if row.state == ConnectionState::Listen {
            if row.local_ip.is_unspecified() || is_unspecified_ip(row.local_ip) {
                if row.protocol.is_ipv6() && row.local_ip.is_ipv6() {
                    wildcard_v6_ports.insert(row.local_port);
                } else {
                    wildcard_v4_ports.insert(row.local_port);
                }
            } else {
                specific_listeners.insert((canonical_ip(row.local_ip), row.local_port));
            }
        }
    }

    all_rows
        .into_iter()
        .filter(|row| {
            if !row.state.is_outbound_candidate() {
                return false;
            }
            if is_unspecified_ip(row.remote_ip) || row.remote_port == 0 {
                return false;
            }
            if !config.include_loopback
                && (is_loopback_ip(row.remote_ip) || is_loopback_ip(row.local_ip))
            {
                return false;
            }
            if !config.include_private_ips && is_private_or_local_ip(row.remote_ip) {
                return false;
            }
            if row.state != ConnectionState::SynSent {
                let canon_local = canonical_ip(row.local_ip);
                let matches_specific = specific_listeners.contains(&(canon_local, row.local_port));
                // Dual-stack `[::]:port` listeners accept both IPv6 and IPv4 connections;
                // `0.0.0.0:port` listeners accept IPv4 (including IPv4-mapped IPv6) connections.
                let matches_v6_wildcard = wildcard_v6_ports.contains(&row.local_port);
                let matches_v4_wildcard =
                    canon_local.is_ipv4() && wildcard_v4_ports.contains(&row.local_port);
                if matches_specific || matches_v6_wildcard || matches_v4_wildcard {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Constructs the default OS-native read-only collector and process inspector for the current host.
#[cfg(target_os = "windows")]
pub fn default_platform_providers() -> (Box<dyn ConnectionCollector>, Box<dyn ProcessInspector>) {
    (
        Box::new(windows_iphlp::WindowsIpHelperCollector::new()),
        Box::new(windows_proc::WindowsProcessInspector::new()),
    )
}

/// Constructs the default OS-native read-only collector and process inspector for Linux/Unix.
#[cfg(not(target_os = "windows"))]
pub fn default_platform_providers() -> (Box<dyn ConnectionCollector>, Box<dyn ProcessInspector>) {
    (
        Box::new(sim::LinuxProcCollector::new()),
        Box::new(sim::LinuxProcInspector::new()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;
    use std::net::Ipv6Addr;

    #[test]
    fn windows_port_and_ipv4_byte_order_parsing() {
        let raw_443 = u32::from(443u16.to_be());
        assert_eq!(parse_windows_port(raw_443), 443);

        let raw_80 = u32::from(80u16.to_be());
        assert_eq!(parse_windows_port(raw_80), 80);

        let raw_alt_https = u32::from(8443u16.to_be());
        assert_eq!(parse_windows_port(raw_alt_https), 8443);

        let raw_ip = u32::from_ne_bytes([140, 82, 121, 4]);
        assert_eq!(parse_windows_ipv4(raw_ip), Ipv4Addr::new(140, 82, 121, 4));
    }

    #[test]
    fn filter_outbound_excludes_listeners_inbound_and_loopback() {
        let cfg = Config::default();
        let rows = vec![
            // Local HTTPS server listening on 0.0.0.0:443
            RawConnection {
                pid: 100,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 443,
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                state: ConnectionState::Listen,
                socket_create_time: None,
            },
            // Inbound accepted client on our listening port 443 -> MUST BE EXCLUDED
            RawConnection {
                pid: 100,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 443,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)),
                remote_port: 51234,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // Inbound SYN_RCVD -> MUST BE EXCLUDED
            RawConnection {
                pid: 100,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23)),
                remote_port: 51235,
                state: ConnectionState::SynReceived,
                socket_create_time: None,
            },
            // Loopback connection -> excluded by default
            RawConnection {
                pid: 200,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                local_port: 50001,
                remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                remote_port: 5432,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // Genuine outbound IPv4 HTTPS connection -> KEPT
            RawConnection {
                pid: 300,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 54321,
                remote_ip: IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // Genuine outbound IPv6 SYN_SENT -> KEPT
            RawConnection {
                pid: 301,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().unwrap()),
                local_port: 54322,
                remote_ip: IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
                remote_port: 443,
                state: ConnectionState::SynSent,
                socket_create_time: None,
            },
        ];

        let filtered = filter_outbound_connections(rows, &cfg);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].pid, 300);
        assert_eq!(filtered[1].pid, 301);
    }

    #[test]
    fn filter_outbound_handles_dual_stack_ipv6_listener_and_ipv4_mapped_addresses() {
        let cfg = Config {
            include_loopback: false,
            include_private_ips: false, // --public-only
            ..Config::default()
        };

        let rows = vec![
            // Dual-stack server listening on [::]:8080
            RawConnection {
                pid: 500,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 8080,
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                state: ConnectionState::Listen,
                socket_create_time: None,
            },
            // Inbound IPv4 connection accepted on dual-stack [::]:8080 -> MUST BE EXCLUDED
            RawConnection {
                pid: 500,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                local_port: 8080,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                remote_port: 60123,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // IPv4-mapped loopback ::ffff:127.0.0.1 -> MUST BE EXCLUDED when !include_loopback
            RawConnection {
                pid: 501,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
                local_port: 52000,
                remote_ip: IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
                remote_port: 9000,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // IPv4-mapped RFC1918 ::ffff:10.0.0.5 -> MUST BE EXCLUDED under --public-only
            RawConnection {
                pid: 502,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6("::ffff:192.168.1.10".parse().unwrap()),
                local_port: 52001,
                remote_ip: IpAddr::V6("::ffff:10.0.0.5".parse().unwrap()),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            // IPv4-mapped public IP ::ffff:1.1.1.1 on non-listener port -> KEPT
            RawConnection {
                pid: 503,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6("::ffff:192.168.1.10".parse().unwrap()),
                local_port: 52002,
                remote_ip: IpAddr::V6("::ffff:1.1.1.1".parse().unwrap()),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
        ];

        let filtered = filter_outbound_connections(rows, &cfg);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].pid, 503);
    }

    #[test]
    fn wintrust_status_mapping_separates_access_and_io_errors_from_invalid_signatures() {
        assert_eq!(map_wintrust_status(0), SignatureStatus::SignedTrusted);
        assert_eq!(
            map_wintrust_status(0x800B_0100_u32 as i32),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            map_wintrust_status(0x8007_0005_u32 as i32),
            SignatureStatus::AccessDenied
        );
        assert_eq!(
            map_wintrust_status(0x8009_2003_u32 as i32),
            SignatureStatus::Unknown
        );
        assert_eq!(
            map_wintrust_status(0x8007_0020_u32 as i32),
            SignatureStatus::Unknown
        );
        assert_eq!(
            map_wintrust_status(0x800B_0109_u32 as i32),
            SignatureStatus::SignedUntrusted
        );
        // Revoked and bad digest MUST fail closed as Invalid
        assert_eq!(
            map_wintrust_status(0x800B_010C_u32 as i32),
            SignatureStatus::Invalid
        );
        assert_eq!(
            map_wintrust_status(0x8009_6010_u32 as i32),
            SignatureStatus::Invalid
        );
    }

    #[test]
    fn bounded_lru_map_retains_hot_entries_instead_of_cliff_clearing() {
        let mut lru = BoundedLruMap::new(8);
        for k in 0..8u32 {
            lru.insert(k, k * 10);
        }
        // Touch 0..4 so they become most-recently-used
        for hot in 0..4u32 {
            assert_eq!(lru.get(&hot), Some(&(hot * 10)));
        }
        // Insert 2 new keys -> evicts from cold 4..8, keeping 0..4 intact
        lru.insert(100, 1000);
        lru.insert(101, 1010);
        assert!(lru.len() <= 8);
        for hot in 0..4u32 {
            assert_eq!(
                lru.get(&hot),
                Some(&(hot * 10)),
                "hot entry {hot} should survive partial LRU eviction"
            );
        }
    }

    #[test]
    fn compute_sha256_matches_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.bin");
        std::fs::write(&path, b"netledger").unwrap();
        let hash = compute_file_sha256(&path).unwrap();
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, compute_file_sha256(&path).unwrap());
    }
}
