//! Cross-platform collectors:
//! - `DemoCollector` + `DemoProcessInspector`: realistic Windows workstation telemetry scenario
//!   for `--demo` mode, offline inspection, and deterministic testing on any OS.
//! - `LinuxProcCollector` + `LinuxProcInspector`: strictly read-only `/proc/net/tcp{,6}` observer
//!   for running NetLedger natively on Linux hosts during development.

use crate::config::Config;
use crate::model::{
    ConnectionState, ProcessInfo, Protocol, RawConnection, SignatureInfo, SignatureStatus,
};
use crate::platform::{
    compute_file_sha256, filter_outbound_connections, BoundedLruMap, ConnectionCollector,
    FileCacheKey, PlatformResult, ProcessInspector,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Realistic deterministic Windows workstation simulator for `--demo` mode.
///
/// Over successive poll ticks it emits baseline traffic (Chrome, VS Code, OneDrive, svchost),
/// then introduces unfamiliar outbound destinations, an unsigned helper binary, and a new port
/// so users can evaluate baseline learning, anomaly alerting, and TUI triage immediately.
#[derive(Debug)]
pub struct DemoCollector {
    tick: u64,
}

impl Default for DemoCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoCollector {
    pub const fn new() -> Self {
        Self { tick: 0 }
    }
}

impl ConnectionCollector for DemoCollector {
    fn collect_outbound(&mut self, config: &Config) -> PlatformResult<Vec<RawConnection>> {
        self.tick = self.tick.saturating_add(1);
        let local4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let local6 = IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().expect("valid ipv6"));

        let mut rows = vec![
            // Baseline Windows services & signed desktop apps
            RawConnection {
                pid: 4120,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 51204,
                remote_ip: IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            RawConnection {
                pid: 5832,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 52310,
                remote_ip: IpAddr::V4(Ipv4Addr::new(142, 250, 185, 206)),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            RawConnection {
                pid: 1140,
                protocol: Protocol::Tcp6,
                local_ip: local6,
                local_port: 50112,
                remote_ip: IpAddr::V6("2620:1ec:c11::200".parse::<Ipv6Addr>().expect("valid ipv6")),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            RawConnection {
                pid: 6204,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 53401,
                remote_ip: IpAddr::V4(Ipv4Addr::new(13, 107, 42, 16)),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
        ];

        // Introduce unfamiliar destinations / suspicious processes after initial polls.
        if self.tick >= 3 {
            // Known process (Code.exe) connecting to an unfamiliar port on GitHub IP
            rows.push(RawConnection {
                pid: 4120,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 54901,
                remote_ip: IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
                remote_port: 22,
                state: ConnectionState::Established,
                socket_create_time: None,
            });
        }

        if self.tick >= 4 {
            // Unsigned binary making an outbound connection to an unfamiliar IP & non-standard port
            rows.push(RawConnection {
                pid: 9012,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 55102,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                remote_port: 8443,
                state: ConnectionState::SynSent,
                socket_create_time: None,
            });
        }

        if self.tick >= 5 {
            // PowerShell connecting to an unfamiliar remote host
            rows.push(RawConnection {
                pid: 7744,
                protocol: Protocol::Tcp4,
                local_ip: local4,
                local_port: 56088,
                remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 45)),
                remote_port: 4444,
                state: ConnectionState::Established,
                socket_create_time: None,
            });
        }

        Ok(filter_outbound_connections(rows, config))
    }

    fn backend_name(&self) -> &'static str {
        "Simulated Windows Workstation (Demo Mode, read-only)"
    }
}

/// Companion process inspector for `DemoCollector`.
#[derive(Debug, Default)]
pub struct DemoProcessInspector;

impl DemoProcessInspector {
    pub const fn new() -> Self {
        Self
    }
}

impl ProcessInspector for DemoProcessInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        match pid {
            1140 => ProcessInfo {
                pid,
                name: "svchost.exe".to_string(),
                exe_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
                sha256: Some(
                    "9e22f82b0c9df7ab4a17e76c01f0c5d3a7f5d24e8a7f0e6c0d394b5f1e2c8a11".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Microsoft Windows".to_string()),
                    is_catalog_signed: true,
                    detail: Some("Verified via Windows Catalog (SHA256)".to_string()),
                },
                create_time: None,
            },
            4120 => ProcessInfo {
                pid,
                name: "Code.exe".to_string(),
                exe_path: Some(
                    r"C:\Users\analyst\AppData\Local\Programs\Microsoft VS Code\Code.exe"
                        .to_string(),
                ),
                sha256: Some(
                    "4b8e72a01b9a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Microsoft Corporation".to_string()),
                    is_catalog_signed: false,
                    detail: None,
                },
                create_time: None,
            },
            5832 => ProcessInfo {
                pid,
                name: "chrome.exe".to_string(),
                exe_path: Some(
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
                ),
                sha256: Some(
                    "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Google LLC".to_string()),
                    is_catalog_signed: false,
                    detail: None,
                },
                create_time: None,
            },
            6204 => ProcessInfo {
                pid,
                name: "OneDrive.exe".to_string(),
                exe_path: Some(
                    r"C:\Users\analyst\AppData\Local\Microsoft\OneDrive\OneDrive.exe".to_string(),
                ),
                sha256: Some(
                    "1f2e3d4c5b6a79887766554433221100ffeeddccbbaa99887766554433221100".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Microsoft Corporation".to_string()),
                    is_catalog_signed: false,
                    detail: None,
                },
                create_time: None,
            },
            7744 => ProcessInfo {
                pid,
                name: "powershell.exe".to_string(),
                exe_path: Some(
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                ),
                sha256: Some(
                    "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Microsoft Windows".to_string()),
                    is_catalog_signed: true,
                    detail: Some("Verified via Windows Catalog (SHA256)".to_string()),
                },
                create_time: None,
            },
            9012 => ProcessInfo {
                pid,
                name: "updater_tmp.exe".to_string(),
                exe_path: Some(r"C:\Users\analyst\AppData\Local\Temp\updater_tmp.exe".to_string()),
                sha256: Some(
                    "777777778888888899999999aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee".to_string(),
                ),
                signature: SignatureInfo {
                    status: SignatureStatus::Unsigned,
                    signer: None,
                    is_catalog_signed: false,
                    detail: Some(
                        "WinVerifyTrust status 0x800b0100 (TRUST_E_NOSIGNATURE)".to_string(),
                    ),
                },
                create_time: None,
            },
            _ => ProcessInfo {
                pid,
                name: format!("process_{pid}.exe"),
                exe_path: None,
                sha256: None,
                signature: SignatureInfo::default(),
                create_time: None,
            },
        }
    }
}

/// Strictly read-only Linux `/proc/net/tcp{,6}` collector for non-Windows development hosts.
#[derive(Debug, Default)]
pub struct LinuxProcCollector;

impl LinuxProcCollector {
    pub const fn new() -> Self {
        Self
    }
}

impl ConnectionCollector for LinuxProcCollector {
    fn collect_outbound(&mut self, config: &Config) -> PlatformResult<Vec<RawConnection>> {
        let inode_to_pid = map_socket_inodes_to_pids();
        let mut all = Vec::new();
        if let Ok(text) = std::fs::read_to_string("/proc/net/tcp") {
            all.extend(parse_proc_net_tcp(&text, false, &inode_to_pid));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/tcp6") {
            all.extend(parse_proc_net_tcp(&text, true, &inode_to_pid));
        }
        Ok(filter_outbound_connections(all, config))
    }

    fn backend_name(&self) -> &'static str {
        "Linux /proc/net/tcp fallback (read-only; Authenticode requires Windows)"
    }
}

/// Read-only Linux `/proc/<pid>` inspector used alongside `LinuxProcCollector`.
#[derive(Debug, Default)]
pub struct LinuxProcInspector {
    hash_cache: BoundedLruMap<FileCacheKey, String>,
}

impl LinuxProcInspector {
    pub fn new() -> Self {
        Self {
            hash_cache: BoundedLruMap::new(1024),
        }
    }

    fn cached_sha256(&mut self, path: &Path) -> Option<String> {
        let key = FileCacheKey::from_path(path).ok()?;
        if let Some(h) = self.hash_cache.get(&key) {
            return Some(h.clone());
        }
        let h = compute_file_sha256(path).ok()?;
        self.hash_cache.insert(key, h.clone());
        Some(h)
    }
}

impl ProcessInspector for LinuxProcInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        if pid == 0 {
            return ProcessInfo {
                pid,
                name: "unknown".to_string(),
                exe_path: None,
                sha256: None,
                signature: SignatureInfo {
                    status: SignatureStatus::AccessDenied,
                    signer: None,
                    is_catalog_signed: false,
                    detail: Some("Owning PID unavailable without root on Linux".to_string()),
                },
                create_time: None,
            };
        }

        let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let name = comm
            .or_else(|| {
                exe_path
                    .as_deref()
                    .and_then(|p| Path::new(p).file_name())
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| format!("pid:{pid}"));

        let sha256 = exe_path
            .as_deref()
            .and_then(|p| self.cached_sha256(Path::new(p)));

        ProcessInfo {
            pid,
            name,
            exe_path,
            sha256,
            signature: SignatureInfo {
                status: SignatureStatus::Unknown,
                signer: None,
                is_catalog_signed: false,
                detail: Some("Authenticode verification is Windows-only".to_string()),
            },
            create_time: None,
        }
    }
}

fn map_socket_inodes_to_pids() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in proc_entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let s = target.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                if let Ok(inode) = rest.parse::<u64>() {
                    map.insert(inode, pid);
                }
            }
        }
    }
    map
}

/// Parses Linux `/proc/net/tcp` or `/proc/net/tcp6` text into `RawConnection` entries.
pub fn parse_proc_net_tcp<S: std::hash::BuildHasher>(
    content: &str,
    is_v6: bool,
    inode_to_pid: &HashMap<u64, u32, S>,
) -> Vec<RawConnection> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_proc_endpoint(cols[2], is_v6) else {
            continue;
        };
        let Ok(state_byte) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let pid = inode_to_pid.get(&inode).copied().unwrap_or(0);

        out.push(RawConnection {
            pid,
            protocol: if is_v6 {
                Protocol::Tcp6
            } else {
                Protocol::Tcp4
            },
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: ConnectionState::from_linux_tcp_state(state_byte),
            socket_create_time: None,
        });
    }
    out
}

fn parse_proc_endpoint(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        // `/proc/net/tcp` prints `in_addr.s_addr` (`__be32`) as a host-endian hex integer (%08X).
        let bytes = raw.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(bytes)), port))
    } else if ip_hex.len() == 32 && ip_hex.is_ascii() {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = ip_hex.get(i * 8..(i + 1) * 8)?;
            let word = u32::from_str_radix(chunk, 16).ok()?;
            // `/proc/net/tcp6` prints each `s6_addr32[i]` (`__be32`) as a host-endian hex word (%08X).
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn parses_proc_net_tcp_ipv4_and_ipv6_lines_with_host_native_endianness() {
        let local_word = u32::from_ne_bytes([192, 168, 1, 10]);
        let remote_word = u32::from_ne_bytes([140, 82, 121, 4]);
        let sample = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: {local_word:08X}:D431 {remote_word:08X}:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0 0\n"
        );
        let mut inodes = HashMap::new();
        inodes.insert(424_242, 1337);
        let parsed = parse_proc_net_tcp(&sample, false, &inodes);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].pid, 1337);
        assert_eq!(
            parsed[0].local_ip,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(parsed[0].local_port, 54321);
        assert_eq!(
            parsed[0].remote_ip,
            IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))
        );
        assert_eq!(parsed[0].remote_port, 443);
        assert_eq!(parsed[0].state, ConnectionState::Established);

        let v6_target: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let oct = v6_target.octets();
        let mut hex6 = String::new();
        for chunk in oct.as_chunks::<4>().0 {
            let w = u32::from_ne_bytes(*chunk);
            let _ = write!(&mut hex6, "{w:08X}");
        }
        let sample6 = format!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: {hex6}:D431 {hex6}:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0 0\n"
        );
        let parsed6 = parse_proc_net_tcp(&sample6, true, &inodes);
        assert_eq!(parsed6.len(), 1);
        assert_eq!(parsed6[0].remote_ip, IpAddr::V6(v6_target));
        assert_eq!(parsed6[0].remote_port, 443);

        // Malformed 32-byte non-ASCII UTF-8 token (e.g. 16 x 2-byte 'é' = 32 bytes, or mixed offset)
        // must be cleanly skipped without panicking on UTF-8 char boundaries.
        let malformed_utf8_32 = "a".repeat(7) + &"é".repeat(12) + "b";
        assert_eq!(malformed_utf8_32.len(), 32);
        let bad_sample6 = format!(
            "  sl local remote st tx rx tr tm retrnsmt uid timeout inode\n   0: {malformed_utf8_32}:D431 {malformed_utf8_32}:01BB 01 00:00 00:00 00 1000 0 424242\n"
        );
        assert_eq!(parse_proc_net_tcp(&bad_sample6, true, &inodes), Vec::new());
    }

    #[test]
    fn demo_collector_progressively_emits_baseline_and_anomalies() {
        let mut demo = DemoCollector::new();
        let cfg = Config::default();
        let first = demo.collect_outbound(&cfg).unwrap();
        assert_eq!(first.len(), 4);
        let _ = demo.collect_outbound(&cfg).unwrap();
        let third = demo.collect_outbound(&cfg).unwrap();
        assert_eq!(third.len(), 5);
        let fourth = demo.collect_outbound(&cfg).unwrap();
        assert_eq!(fourth.len(), 6);
        let fifth = demo.collect_outbound(&cfg).unwrap();
        assert_eq!(fifth.len(), 7);
    }
}
