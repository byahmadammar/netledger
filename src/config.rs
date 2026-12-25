use crate::model::BaselineScope;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// Runtime configuration for NetLedger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Path to the local SQLite database file.
    pub db_path: PathBuf,
    /// Directory used for quick exports from the TUI.
    pub export_dir: PathBuf,
    /// Polling interval for reading OS socket tables.
    pub poll_interval: Duration,
    /// Initial learning window duration when creating a fresh database.
    pub learning_duration: Duration,
    /// Whether to perform local reverse-DNS lookups (`getnameinfo`) with caching.
    pub enable_dns: bool,
    /// TTL for positive reverse-DNS cache entries.
    pub dns_cache_ttl: Duration,
    /// TTL for negative reverse-DNS cache entries.
    pub dns_negative_ttl: Duration,
    /// Maximum entries kept in the in-memory DNS cache.
    pub dns_cache_capacity: usize,
    /// Whether to include loopback (`127.0.0.0/8`, `::1`) connections.
    pub include_loopback: bool,
    /// Whether to include RFC 1918 / link-local / ULA private-network destinations.
    pub include_private_ips: bool,
    /// Matching granularity for baseline rules.
    pub baseline_scope: BaselineScope,
    /// Whether unsigned binaries generate an alert during monitoring mode.
    pub alert_on_unsigned: bool,
    /// Whether invalid/untrusted signatures generate alerts even during learning mode.
    pub alert_on_invalid_sig_during_learning: bool,
    /// Minimum cooldown between duplicate alerts for the same `(process, remote_ip, port, kind)`.
    pub alert_cooldown: Duration,
    /// Optional retention period in days for raw connection events (`None` = keep forever).
    pub retention_days: Option<u32>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
            export_dir: default_export_dir(),
            poll_interval: Duration::from_millis(1000),
            learning_duration: Duration::from_secs(24 * 60 * 60),
            enable_dns: true,
            dns_cache_ttl: Duration::from_secs(30 * 60),
            dns_negative_ttl: Duration::from_secs(5 * 60),
            dns_cache_capacity: 4096,
            include_loopback: false,
            include_private_ips: true,
            baseline_scope: BaselineScope::DomainOrIpPort,
            alert_on_unsigned: true,
            alert_on_invalid_sig_during_learning: true,
            alert_cooldown: Duration::from_secs(15 * 60),
            retention_days: Some(90),
        }
    }
}

/// Returns the default platform-appropriate local SQLite database path:
/// - Windows: `%LOCALAPPDATA%\NetLedger\netledger.db`
/// - Linux/macOS: `~/.local/share/netledger/netledger.db` (or fallback `./netledger.db`)
pub fn default_db_path() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("", "NetLedger", "NetLedger") {
        dirs.data_local_dir().join("netledger.db")
    } else {
        PathBuf::from("netledger.db")
    }
}

/// Returns the default directory for exported CSV/JSON reports.
pub fn default_export_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("", "NetLedger", "NetLedger") {
        dirs.data_local_dir().join("exports")
    } else {
        PathBuf::from("exports")
    }
}

/// Checks if an IP address is considered private / local / non-globally-routable.
pub fn is_private_or_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || is_ipv4_cgnat(v4)
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                // Unique Local Address fc00::/7
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

const fn is_ipv4_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn default_config_is_sane() {
        let cfg = Config::default();
        assert_eq!(cfg.poll_interval, Duration::from_secs(1));
        assert!(!cfg.include_loopback);
        assert!(cfg.enable_dns);
        assert_eq!(cfg.baseline_scope, BaselineScope::DomainOrIpPort);
    }

    #[test]
    fn classifies_private_and_public_ips() {
        assert!(is_private_or_local_ip(
            "127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_or_local_ip(
            "10.0.0.5".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_or_local_ip(
            "192.168.1.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_or_local_ip(
            "100.64.1.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_or_local_ip("fe80::1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_local_ip(
            "fd12:3456::1".parse::<IpAddr>().unwrap()
        ));

        assert!(!is_private_or_local_ip(
            "1.1.1.1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_private_or_local_ip(
            "8.8.8.8".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_private_or_local_ip(
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        ));
    }
}
