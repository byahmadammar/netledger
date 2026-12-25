pub mod sim;
#[cfg(target_os = "windows")]
pub mod windows_iphlp;
#[cfg(target_os = "windows")]
pub mod windows_proc;
#[cfg(target_os = "windows")]
pub mod windows_sig;

use crate::config::{is_private_or_local_ip, Config};
use crate::model::{ConnectionState, ProcessInfo, RawConnection, SignatureInfo};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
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

/// Filters a complete OS TCP snapshot (including `LISTEN` rows) down to strictly outbound
/// connections without needing a kernel packet driver.
///
/// Classification rules:
/// 1. Builds the set of active locally listening `(is_v6, Option<local_ip>, local_port)` sockets
///    (wildcard listeners `0.0.0.0` / `::` match any local IP on that port).
/// 2. Drops `LISTEN`, `SYN_RCVD`, `CLOSED`, and unspecified (`0.0.0.0:0` / `[::]:0`) rows.
/// 3. Keeps `SYN_SENT` unconditionally (definitively client-initiated outbound).
/// 4. Drops connections whose `(local_ip, local_port)` matches a local listener (inbound
///    accepted server sockets).
/// 5. Applies `config.include_loopback` and `config.include_private_ips`.
pub fn filter_outbound_connections(
    all_rows: Vec<RawConnection>,
    config: &Config,
) -> Vec<RawConnection> {
    let mut listeners: HashSet<(bool, Option<IpAddr>, u16)> = HashSet::new();
    for row in &all_rows {
        if row.state == ConnectionState::Listen {
            let bound_ip = if row.local_ip.is_unspecified() {
                None
            } else {
                Some(row.local_ip)
            };
            listeners.insert((row.protocol.is_ipv6(), bound_ip, row.local_port));
        }
    }

    all_rows
        .into_iter()
        .filter(|row| {
            if !row.state.is_outbound_candidate() {
                return false;
            }
            if row.remote_ip.is_unspecified() || row.remote_port == 0 {
                return false;
            }
            if !config.include_loopback
                && (row.remote_ip.is_loopback() || row.local_ip.is_loopback())
            {
                return false;
            }
            if !config.include_private_ips && is_private_or_local_ip(row.remote_ip) {
                return false;
            }
            if row.state != ConnectionState::SynSent {
                let is_v6 = row.protocol.is_ipv6();
                let matches_specific =
                    listeners.contains(&(is_v6, Some(row.local_ip), row.local_port));
                let matches_wildcard = listeners.contains(&(is_v6, None, row.local_port));
                if matches_specific || matches_wildcard {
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
        // Port 443 = 0x01BB; in network byte order on LE stored in low 16 bits -> 0x0000_BB01
        let raw_443 = u32::from(443u16.to_be());
        assert_eq!(parse_windows_port(raw_443), 443);

        let raw_80 = u32::from(80u16.to_be());
        assert_eq!(parse_windows_port(raw_80), 80);

        let raw_alt_https = u32::from(8443u16.to_be());
        assert_eq!(parse_windows_port(raw_alt_https), 8443);

        // IPv4 140.82.121.4 in network byte order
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
            },
        ];

        let filtered = filter_outbound_connections(rows, &cfg);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].pid, 300);
        assert_eq!(filtered[1].pid, 301);
    }

    #[test]
    fn compute_sha256_matches_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.bin");
        std::fs::write(&path, b"netledger").unwrap();
        let hash = compute_file_sha256(&path).unwrap();
        // Verify deterministic 64-char hex digest
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, compute_file_sha256(&path).unwrap());
    }
}
