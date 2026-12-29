//! Local-first reverse DNS resolver with bounded in-memory positive & negative TTL caching.
//!
//! Uses only OS-native `getnameinfo` (`ws2_32` on Windows, `libc` on Unix) and can be
//! completely disabled (`--no-dns`) for zero-network air-gapped operation.

use crate::config::{canonical_ip, is_private_or_local_ip, is_unspecified_ip};
use crate::model::extract_registrable_domain;
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Tag appended to display-only PTR hostnames that failed Forward-Confirmed Reverse DNS (`FCrDNS`).
pub const UNVERIFIED_PTR_SUFFIX: &str = " (unverified ptr)";

/// Returns `true` if `hostname` is a clean, `FCrDNS`-verified DNS hostname eligible for baseline
/// rule learning or domain/hostname matching (rejecting empty strings, IP literals, whitespace,
/// and `(unverified ptr)` display strings).
pub fn is_verified_dns_hostname(hostname: &str) -> bool {
    let trimmed = hostname.trim().trim_end_matches('.');
    !trimmed.is_empty()
        && !trimmed.ends_with(UNVERIFIED_PTR_SUFFIX)
        && !trimmed.contains(char::is_whitespace)
        && !crate::sanitize::has_unsafe_display_chars(trimmed)
        && !trimmed.contains(['[', ']', '/', '\\', ':'])
        && crate::sanitize::parse_ip_allow_brackets(trimmed).is_none()
}

/// Resolved hostname and derived registrable domain for a remote IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedHost {
    /// Display hostname: exact `FCrDNS`-verified hostname when forward lookup confirmed `ip`,
    /// or `"{ptr} (unverified ptr)"` when forward confirmation failed.
    pub hostname: Option<String>,
    /// Registrable domain derived ONLY when `fcrdns_verified` is `true`.
    pub domain: Option<String>,
    /// `true` iff forward DNS resolution (`A`/`AAAA`) of the PTR hostname included `ip`.
    pub fcrdns_verified: bool,
}

/// Pluggable reverse + forward DNS backend so tests and demo mode run deterministically offline.
pub trait ReverseDnsBackend: Send + Sync + std::fmt::Debug {
    /// Performs a reverse-DNS (`PTR`) lookup for `ip`.
    fn lookup_ptr(&self, ip: IpAddr) -> Option<String>;

    /// Performs a forward-DNS (`A`/`AAAA`) lookup for `hostname` to confirm `FCrDNS` ownership.
    ///
    /// Defaults to an empty set (fail-closed: treats PTR as unverified unless confirmed).
    fn lookup_forward(&self, _hostname: &str) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// No-op reverse DNS backend used when `--no-dns` is enabled.
#[derive(Debug, Default)]
pub struct DisabledDnsBackend;

impl ReverseDnsBackend for DisabledDnsBackend {
    fn lookup_ptr(&self, _ip: IpAddr) -> Option<String> {
        None
    }
}

/// Deterministic map-backed DNS backend for unit tests and `--demo` mode.
#[derive(Debug, Default)]
pub struct StaticDnsBackend {
    records: HashMap<IpAddr, String>,
    forward: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsBackend {
    /// Constructs a symmetric static DNS backend where each `ip -> hostname` entry also
    /// forward-resolves `hostname -> ip` unless overridden via [`Self::set_forward`].
    pub fn new(records: HashMap<IpAddr, String>) -> Self {
        let mut forward: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (&ip, host) in &records {
            let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                let list = forward.entry(norm).or_default();
                if !list.contains(&ip) {
                    list.push(ip);
                }
            }
        }
        // Keep forward lists deterministic regardless of HashMap iteration order.
        for ips in forward.values_mut() {
            ips.sort_by_key(ToString::to_string);
        }
        Self { records, forward }
    }

    /// Constructs a static DNS backend with explicit, independent PTR and forward `A`/`AAAA` maps
    /// (ideal for testing spoofed PTR records and dangling NXDOMAIN PTRs).
    pub fn with_forward_records(
        records: HashMap<IpAddr, String>,
        forward_records: HashMap<String, Vec<IpAddr>>,
    ) -> Self {
        let forward = forward_records
            .into_iter()
            .map(|(k, v)| (k.trim().trim_end_matches('.').to_ascii_lowercase(), v))
            .collect();
        Self { records, forward }
    }

    /// Overrides the forward `A`/`AAAA` address set for `hostname` (pass `Vec::new()` for NXDOMAIN).
    pub fn set_forward(&mut self, hostname: impl AsRef<str>, ips: Vec<IpAddr>) {
        let norm = hostname
            .as_ref()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.forward.insert(norm, ips);
    }

    /// Pre-populated realistic hostnames matching `DemoCollector`.
    pub fn demo() -> Self {
        let mut records = HashMap::new();
        let pairs = [
            ("140.82.121.4", "lb-140-82-121-4-fra.github.com"),
            ("142.250.185.206", "fra16s52-in-f14.1e100.net"),
            ("2620:1ec:c11::200", "settings-win.data.microsoft.com"),
            ("13.107.42.16", "onedrive.live.com"),
            ("198.51.100.77", "cdn-drop.suspicious-example.net"),
            ("203.0.113.45", "relay-45.unknown-c2.example"),
        ];
        for (ip, host) in pairs {
            if let Ok(parsed) = ip.parse::<IpAddr>() {
                records.insert(parsed, host.to_string());
            }
        }
        Self::new(records)
    }
}

impl ReverseDnsBackend for StaticDnsBackend {
    fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
        self.records.get(&ip).cloned()
    }

    fn lookup_forward(&self, hostname: &str) -> Vec<IpAddr> {
        let norm = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.forward.get(&norm).cloned().unwrap_or_default()
    }
}

/// Native OS DNS backend backed by `getnameinfo(..., NI_NAMEREQD)` + forward `getaddrinfo`
/// (`ToSocketAddrs`) for Forward-Confirmed Reverse DNS (`FCrDNS`).
///
/// By default, private/RFC1918/link-local/loopback addresses are skipped to prevent
/// leaking internal IPs to upstream resolvers or emitting LAN LLMNR/mDNS broadcasts.
#[derive(Debug, Default)]
pub struct SystemDnsBackend {
    allow_private_ptr: bool,
}

impl SystemDnsBackend {
    pub const fn new() -> Self {
        Self {
            allow_private_ptr: false,
        }
    }

    pub const fn with_private_ptr(allow_private_ptr: bool) -> Self {
        Self { allow_private_ptr }
    }
}

impl ReverseDnsBackend for SystemDnsBackend {
    fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
        if !self.allow_private_ptr && is_private_or_local_ip(ip) {
            return None;
        }
        os_reverse_lookup(ip)
    }

    fn lookup_forward(&self, hostname: &str) -> Vec<IpAddr> {
        let cleaned = hostname.trim().trim_end_matches('.');
        if cleaned.is_empty()
            || cleaned.contains(char::is_whitespace)
            || cleaned.parse::<IpAddr>().is_ok()
        {
            return Vec::new();
        }
        (cleaned, 0u16)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|sa| sa.ip()).collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    resolved: ResolvedHost,
    expires_at: Instant,
    last_used: u64,
}

/// Local TTL-cached `FCrDNS` resolver wrapping any `ReverseDnsBackend`.
#[derive(Debug)]
pub struct CachedDnsResolver {
    backend: Box<dyn ReverseDnsBackend>,
    enabled: bool,
    positive_ttl: Duration,
    negative_ttl: Duration,
    capacity: usize,
    access_seq: u64,
    cache: HashMap<IpAddr, CacheEntry>,
}

impl CachedDnsResolver {
    pub fn new(
        backend: Box<dyn ReverseDnsBackend>,
        enabled: bool,
        positive_ttl: Duration,
        negative_ttl: Duration,
        capacity: usize,
    ) -> Self {
        Self {
            backend,
            enabled,
            positive_ttl,
            negative_ttl,
            capacity: capacity.max(16),
            access_seq: 0,
            cache: HashMap::new(),
        }
    }

    pub fn system(
        enabled: bool,
        positive_ttl: Duration,
        negative_ttl: Duration,
        capacity: usize,
    ) -> Self {
        let backend: Box<dyn ReverseDnsBackend> = if enabled {
            Box::new(SystemDnsBackend::new())
        } else {
            Box::new(DisabledDnsBackend)
        };
        Self::new(backend, enabled, positive_ttl, negative_ttl, capacity)
    }

    /// Resolves `ip` via PTR + Forward-Confirmed Reverse DNS (`FCrDNS`) using the local TTL cache.
    ///
    /// Only `FCrDNS`-confirmed hostnames derive a baseline-eligible `domain` and clean `hostname`;
    /// unconfirmed PTR records are tagged with [`UNVERIFIED_PTR_SUFFIX`] for display only and
    /// excluded from domain/hostname baseline suppression.
    pub fn resolve(&mut self, ip: IpAddr) -> ResolvedHost {
        if !self.enabled || is_unspecified_ip(ip) {
            return ResolvedHost::default();
        }
        let now = Instant::now();
        if let Some(entry) = self.cache.get_mut(&ip) {
            if entry.expires_at > now {
                self.access_seq = self.access_seq.wrapping_add(1);
                entry.last_used = self.access_seq;
                return entry.resolved.clone();
            }
        }

        let raw_ptr = self
            .backend
            .lookup_ptr(ip)
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| {
                !h.is_empty()
                    && !h.contains(char::is_whitespace)
                    && !h.ends_with(UNVERIFIED_PTR_SUFFIX)
                    && h.parse::<IpAddr>().is_err()
            });

        let target_ip = canonical_ip(ip);
        let (hostname, domain, fcrdns_verified) = match raw_ptr {
            Some(ptr_host) => {
                let confirmed = self
                    .backend
                    .lookup_forward(&ptr_host)
                    .into_iter()
                    .any(|fwd| canonical_ip(fwd) == target_ip);
                if confirmed {
                    let dom = extract_registrable_domain(&ptr_host);
                    (Some(ptr_host), dom, true)
                } else {
                    (
                        Some(format!("{ptr_host}{UNVERIFIED_PTR_SUFFIX}")),
                        None,
                        false,
                    )
                }
            }
            None => (None, None, false),
        };

        let ttl = if fcrdns_verified {
            self.positive_ttl
        } else {
            self.negative_ttl
        };

        let resolved = ResolvedHost {
            hostname,
            domain,
            fcrdns_verified,
        };
        self.evict_if_full(now);
        self.access_seq = self.access_seq.wrapping_add(1);
        self.cache.insert(
            ip,
            CacheEntry {
                resolved: resolved.clone(),
                expires_at: now + ttl,
                last_used: self.access_seq,
            },
        );
        resolved
    }

    /// Returns the number of entries currently held in the local cache.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    fn evict_if_full(&mut self, now: Instant) {
        if self.cache.len() < self.capacity {
            return;
        }
        self.cache.retain(|_, entry| entry.expires_at > now);
        if self.cache.len() >= self.capacity {
            let evict_count = (self.capacity / 4).max(1).min(self.cache.len());
            let mut order: Vec<(u64, IpAddr)> = self
                .cache
                .iter()
                .map(|(&ip, entry)| (entry.last_used, ip))
                .collect();
            order.select_nth_unstable_by_key(evict_count - 1, |&(seq, _)| seq);
            for &(_, ip) in &order[..evict_count] {
                self.cache.remove(&ip);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn os_reverse_lookup(ip: IpAddr) -> Option<String> {
    use std::ffi::CStr;
    use std::sync::OnceLock;
    use windows_sys::Win32::Networking::WinSock::{
        getnameinfo, WSAStartup, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
        NI_MAXHOST, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, WSADATA,
    };

    static WSA_INIT: OnceLock<bool> = OnceLock::new();
    let initialized = *WSA_INIT.get_or_init(|| {
        // SAFETY: `WSADATA` is an out-parameter struct initialized by `WSAStartup`.
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: Request Winsock 2.2 once for the lifetime of the process.
        unsafe { WSAStartup(0x0202, &raw mut data) == 0 }
    });
    if !initialized {
        return None;
    }

    let mut host_buf = vec![0u8; NI_MAXHOST as usize];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let sin = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sin` is a properly initialized `SOCKADDR_IN` and `host_buf` has `NI_MAXHOST` bytes.
            unsafe {
                getnameinfo(
                    (&raw const sin).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sin6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            // SAFETY: `sin6` is a properly initialized `SOCKADDR_IN6` and `host_buf` has `NI_MAXHOST` bytes.
            unsafe {
                getnameinfo(
                    (&raw const sin6).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };

    if rc != 0 {
        return None;
    }

    let nul = host_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(host_buf.len());
    CStr::from_bytes_with_nul(&host_buf[..=nul.min(host_buf.len() - 1)])
        .ok()
        .and_then(|c| c.to_str().ok())
        .map(str::to_string)
}

#[cfg(unix)]
fn os_reverse_lookup(ip: IpAddr) -> Option<String> {
    use std::ffi::CStr;

    let mut host_buf = vec![0i8; libc::NI_MAXHOST as usize];
    let rc = match ip {
        IpAddr::V4(v4) => {
            // SAFETY: `sockaddr_in` is a plain C struct zero-initialized before populating fields.
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            // SAFETY: Valid `sockaddr_in` and writable `host_buf`.
            unsafe {
                libc::getnameinfo(
                    (&raw const sin).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            // SAFETY: `sockaddr_in6` is a plain C struct zero-initialized before populating fields.
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            // SAFETY: Valid `sockaddr_in6` and writable `host_buf`.
            unsafe {
                libc::getnameinfo(
                    (&raw const sin6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };

    if rc != 0 {
        return None;
    }

    // SAFETY: `getnameinfo` succeeded and NUL-terminated `host_buf`.
    unsafe { CStr::from_ptr(host_buf.as_ptr()) }
        .to_str()
        .ok()
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Debug)]
    struct CountingDns {
        calls: Arc<AtomicUsize>,
        inner: StaticDnsBackend,
    }

    impl ReverseDnsBackend for CountingDns {
        fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.lookup_ptr(ip)
        }

        fn lookup_forward(&self, hostname: &str) -> Vec<IpAddr> {
            self.inner.lookup_forward(hostname)
        }
    }

    #[test]
    fn caches_positive_and_negative_dns_lookups() {
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = CountingDns {
            calls: Arc::clone(&calls),
            inner: StaticDnsBackend::demo(),
        };
        let mut resolver = CachedDnsResolver::new(
            Box::new(backend),
            true,
            Duration::from_secs(60),
            Duration::from_secs(30),
            64,
        );

        let gh: IpAddr = "140.82.121.4".parse().unwrap();
        let r1 = resolver.resolve(gh);
        let r2 = resolver.resolve(gh);
        assert!(r1.fcrdns_verified);
        assert_eq!(
            r1.hostname.as_deref(),
            Some("lb-140-82-121-4-fra.github.com")
        );
        assert_eq!(r1.domain.as_deref(), Some("github.com"));
        assert_eq!(r1, r2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let unknown: IpAddr = "198.18.0.1".parse().unwrap();
        let u1 = resolver.resolve(unknown);
        let u2 = resolver.resolve(unknown);
        assert!(!u1.fcrdns_verified);
        assert_eq!(u1.hostname, None);
        assert_eq!(u1, u2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn fcrdns_rejects_spoofed_and_dangling_ptr_records() {
        let legit_ip: IpAddr = "140.82.121.4".parse().unwrap();
        let attacker_ip: IpAddr = "203.0.113.66".parse().unwrap();
        let dangling_ip: IpAddr = "198.51.100.88".parse().unwrap();

        let mut ptr_map = HashMap::new();
        ptr_map.insert(legit_ip, "api.github.com".to_string());
        // Attacker C2 sets PTR to spoof api.github.com
        ptr_map.insert(attacker_ip, "api.github.com.".to_string());
        // Host with dangling PTR whose A record returns NXDOMAIN
        ptr_map.insert(dangling_ip, "stale-ptr.example.org".to_string());

        let mut fwd_map = HashMap::new();
        fwd_map.insert("api.github.com".to_string(), vec![legit_ip]);

        let backend = StaticDnsBackend::with_forward_records(ptr_map, fwd_map);
        let mut resolver = CachedDnsResolver::new(
            Box::new(backend),
            true,
            Duration::from_secs(60),
            Duration::from_secs(30),
            64,
        );

        let ok = resolver.resolve(legit_ip);
        assert!(ok.fcrdns_verified);
        assert_eq!(ok.hostname.as_deref(), Some("api.github.com"));
        assert_eq!(ok.domain.as_deref(), Some("github.com"));
        assert!(is_verified_dns_hostname(ok.hostname.as_deref().unwrap()));

        let spoofed = resolver.resolve(attacker_ip);
        assert!(!spoofed.fcrdns_verified);
        assert_eq!(
            spoofed.hostname.as_deref(),
            Some("api.github.com (unverified ptr)")
        );
        assert_eq!(
            spoofed.domain, None,
            "spoofed PTR must never produce a baseline-eligible domain"
        );
        assert!(!is_verified_dns_hostname(
            spoofed.hostname.as_deref().unwrap()
        ));

        let dangling = resolver.resolve(dangling_ip);
        assert!(!dangling.fcrdns_verified);
        assert_eq!(
            dangling.hostname.as_deref(),
            Some("stale-ptr.example.org (unverified ptr)")
        );
        assert_eq!(dangling.domain, None);
    }

    #[test]
    fn disabled_resolver_never_queries_backend() {
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = CountingDns {
            calls: Arc::clone(&calls),
            inner: StaticDnsBackend::demo(),
        };
        let mut resolver = CachedDnsResolver::new(
            Box::new(backend),
            false,
            Duration::from_secs(60),
            Duration::from_secs(30),
            64,
        );
        let gh: IpAddr = "140.82.121.4".parse().unwrap();
        let r = resolver.resolve(gh);
        assert_eq!(r.hostname, None);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn system_dns_skips_private_and_local_ips_by_default() {
        let backend = SystemDnsBackend::new();
        for addr in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.10",
            "172.16.0.4",
            "169.254.1.2",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert_eq!(
                backend.lookup_ptr(ip),
                None,
                "private/local IP {addr} must not trigger OS PTR lookup by default"
            );
        }
    }
}
