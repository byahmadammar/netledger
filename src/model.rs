use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Transport & IP family of a tracked connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp4 => "tcp4",
            Self::Tcp6 => "tcp6",
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
        }
    }

    pub const fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp4 | Self::Tcp6)
    }

    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Udp6)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp4" | "tcp" => Ok(Self::Tcp4),
            "tcp6" => Ok(Self::Tcp6),
            "udp4" | "udp" => Ok(Self::Udp4),
            "udp6" => Ok(Self::Udp6),
            other => Err(format!("unknown protocol: {other}")),
        }
    }
}

/// TCP/UDP socket state mapped from Windows IP Helper API (`MIB_TCP_STATE_*`) or OS tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectionState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Bound,
    Unknown,
}

impl ConnectionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Listen => "LISTEN",
            Self::SynSent => "SYN_SENT",
            Self::SynReceived => "SYN_RCVD",
            Self::Established => "ESTABLISHED",
            Self::FinWait1 => "FIN_WAIT1",
            Self::FinWait2 => "FIN_WAIT2",
            Self::CloseWait => "CLOSE_WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST_ACK",
            Self::TimeWait => "TIME_WAIT",
            Self::DeleteTcb => "DELETE_TCB",
            Self::Bound => "BOUND",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Maps Windows `MIB_TCP_STATE` numeric constants (1..=12) to `ConnectionState`.
    pub const fn from_windows_tcp_state(state: u32) -> Self {
        match state {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => Self::Unknown,
        }
    }

    /// Maps Linux `/proc/net/tcp` state byte (`0x01..=0x0B`) to `ConnectionState`.
    pub const fn from_linux_tcp_state(state: u8) -> Self {
        match state {
            0x01 => Self::Established,
            0x02 => Self::SynSent,
            0x03 => Self::SynReceived,
            0x04 => Self::FinWait1,
            0x05 => Self::FinWait2,
            0x06 => Self::TimeWait,
            0x07 => Self::Closed,
            0x08 => Self::CloseWait,
            0x09 => Self::LastAck,
            0x0A => Self::Listen,
            0x0B => Self::Closing,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` if this state represents an active or initiating connection eligible
    /// for outbound tracking (i.e. excludes listeners and strictly inbound `SYN_RCVD`).
    pub const fn is_outbound_candidate(self) -> bool {
        matches!(
            self,
            Self::Established
                | Self::SynSent
                | Self::FinWait1
                | Self::FinWait2
                | Self::CloseWait
                | Self::Closing
                | Self::LastAck
                | Self::TimeWait
        )
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for ConnectionState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CLOSED" => Ok(Self::Closed),
            "LISTEN" => Ok(Self::Listen),
            "SYN_SENT" => Ok(Self::SynSent),
            "SYN_RCVD" | "SYN_RECEIVED" => Ok(Self::SynReceived),
            "ESTABLISHED" => Ok(Self::Established),
            "FIN_WAIT1" => Ok(Self::FinWait1),
            "FIN_WAIT2" => Ok(Self::FinWait2),
            "CLOSE_WAIT" => Ok(Self::CloseWait),
            "CLOSING" => Ok(Self::Closing),
            "LAST_ACK" => Ok(Self::LastAck),
            "TIME_WAIT" => Ok(Self::TimeWait),
            "DELETE_TCB" => Ok(Self::DeleteTcb),
            "BOUND" => Ok(Self::Bound),
            "UNKNOWN" => Ok(Self::Unknown),
            other => Err(format!("unknown connection state: {other}")),
        }
    }
}

/// Authenticode / catalog binary signature verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Embedded Authenticode or Windows Catalog signature verified cleanly against OS trust store.
    SignedTrusted,
    /// Binary carries a signature, but the chain is untrusted, self-signed, or expired.
    SignedUntrusted,
    /// No embedded or catalog signature is present on the binary.
    Unsigned,
    /// Signature digest mismatch, corrupted signature, or revoked certificate.
    Invalid,
    /// Process image could not be opened or read due to OS access controls (e.g., PPL/System).
    AccessDenied,
    /// Process exited before verification or platform lacks Authenticode verification.
    Unknown,
}

impl SignatureStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignedTrusted => "signed_trusted",
            Self::SignedUntrusted => "signed_untrusted",
            Self::Unsigned => "unsigned",
            Self::Invalid => "invalid",
            Self::AccessDenied => "access_denied",
            Self::Unknown => "unknown",
        }
    }

    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::SignedTrusted => "TRUSTED",
            Self::SignedUntrusted => "UNTRUSTED",
            Self::Unsigned => "UNSIGNED",
            Self::Invalid => "INVALID",
            Self::AccessDenied => "DENIED",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::SignedTrusted)
    }

    /// True when the signature status is actively anomalous (`Invalid` or `SignedUntrusted`).
    pub const fn is_invalid_or_untrusted(self) -> bool {
        matches!(self, Self::Invalid | Self::SignedUntrusted)
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for SignatureStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "signed_trusted" | "trusted" => Ok(Self::SignedTrusted),
            "signed_untrusted" | "untrusted" => Ok(Self::SignedUntrusted),
            "unsigned" => Ok(Self::Unsigned),
            "invalid" => Ok(Self::Invalid),
            "access_denied" | "denied" => Ok(Self::AccessDenied),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!("unknown signature status: {other}")),
        }
    }
}

/// Detailed Authenticode verification outcome for an executable binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub is_catalog_signed: bool,
    pub detail: Option<String>,
}

impl Default for SignatureInfo {
    fn default() -> Self {
        Self {
            status: SignatureStatus::Unknown,
            signer: None,
            is_catalog_signed: false,
            detail: None,
        }
    }
}

/// Inspected metadata for a running local process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub sha256: Option<String>,
    pub signature: SignatureInfo,
    /// Optional OS process creation timestamp (100-ns Windows `FILETIME` ticks) used to detect PID reuse.
    #[serde(default)]
    pub create_time: Option<u64>,
}

impl ProcessInfo {
    /// Returns a normalized, stable identity key for storing and baselining this process.
    ///
    /// Uses the lowercase full executable path when available (normalizing path separators),
    /// otherwise falls back to `name:<lowercase_name>`.
    pub fn process_key(&self) -> String {
        canonical_process_key(self.exe_path.as_deref(), &self.name)
    }
}

/// Computes a stable canonical key for a process from its optional full path and name.
pub fn canonical_process_key(exe_path: Option<&str>, name: &str) -> String {
    if let Some(path) = exe_path {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return trimmed.replace('/', "\\").to_ascii_lowercase();
        }
    }
    format!("name:{}", name.trim().to_ascii_lowercase())
}

/// Extracts the executable basename from a Windows (`\`) or Unix (`/`) path cross-platform.
pub fn extract_process_basename(path_or_name: &str) -> &str {
    let trimmed = path_or_name.trim().trim_end_matches(['\\', '/']);
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path_or_name.trim())
}

/// Raw socket record returned by the OS network table collector before enrichment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RawConnection {
    pub pid: u32,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub state: ConnectionState,
    /// Optional OS socket creation timestamp (100-ns Windows `FILETIME` ticks from `MIB_TCP*ROW_OWNER_MODULE`).
    #[serde(default)]
    pub socket_create_time: Option<u64>,
}

/// Socket tuple uniquely identifying an active connection instance for diffing across polls.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocketTuple {
    pub pid: u32,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

impl From<&RawConnection> for SocketTuple {
    fn from(conn: &RawConnection) -> Self {
        Self {
            pid: conn.pid,
            protocol: conn.protocol,
            local_ip: conn.local_ip,
            local_port: conn.local_port,
            remote_ip: conn.remote_ip,
            remote_port: conn.remote_port,
        }
    }
}

/// Fully enriched outbound connection observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedConnection {
    pub observed_at: DateTime<Utc>,
    pub pid: u32,
    pub process_key: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub is_catalog_signed: bool,
    pub signature_detail: Option<String>,
    pub protocol: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_hostname: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: u16,
    pub state: ConnectionState,
}

/// Operating mode of the baseline engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    /// Observes outbound traffic and automatically builds the process/destination baseline.
    Learning,
    /// Evaluates outbound traffic against the learned + manual baseline and raises alerts.
    Monitoring,
}

impl OperatingMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Learning => "learning",
            Self::Monitoring => "monitoring",
        }
    }
}

impl fmt::Display for OperatingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for OperatingMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "learning" | "learn" => Ok(Self::Learning),
            "monitoring" | "monitor" | "locked" => Ok(Self::Monitoring),
            other => Err(format!("unknown operating mode: {other}")),
        }
    }
}

/// Matching granularity used when comparing an observed destination against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineScope {
    /// Requires matching `(process, remote_ip, remote_port)`.
    ExactIpPort,
    /// Matches exact IP+port OR exact resolved hostname+port.
    HostOrIpPort,
    /// Matches exact IP+port OR hostname+port OR registrable domain+port (reduces CDN IP churn).
    DomainOrIpPort,
}

impl BaselineScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactIpPort => "exact_ip_port",
            Self::HostOrIpPort => "host_or_ip_port",
            Self::DomainOrIpPort => "domain_or_ip_port",
        }
    }
}

impl fmt::Display for BaselineScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for BaselineScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exact_ip_port" | "ip" => Ok(Self::ExactIpPort),
            "host_or_ip_port" | "host" => Ok(Self::HostOrIpPort),
            "domain_or_ip_port" | "domain" => Ok(Self::DomainOrIpPort),
            other => Err(format!("unknown baseline scope: {other}")),
        }
    }
}

/// Provenance of a baseline rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineSource {
    Learned,
    Manual,
    PromotedFromAlert,
}

impl BaselineSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Learned => "learned",
            Self::Manual => "manual",
            Self::PromotedFromAlert => "promoted_from_alert",
        }
    }
}

impl fmt::Display for BaselineSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for BaselineSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "learned" => Ok(Self::Learned),
            "manual" => Ok(Self::Manual),
            "promoted_from_alert" | "promoted" => Ok(Self::PromotedFromAlert),
            other => Err(format!("unknown baseline source: {other}")),
        }
    }
}

/// Persisted baseline state stored in SQLite metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineState {
    pub mode: OperatingMode,
    pub learning_started_at: DateTime<Utc>,
    pub learning_ends_at: Option<DateTime<Utc>>,
    pub locked_at: Option<DateTime<Utc>>,
}

/// A single baseline allow-rule in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineRule {
    pub id: i64,
    pub process_key: String,
    pub process_name: String,
    pub protocol: Protocol,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub source: BaselineSource,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_matched_at: Option<DateTime<Utc>>,
    pub match_count: u64,
}

/// Classification of an anomaly alert generated by NetLedger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// A known baselined process connected to an unfamiliar IP/domain.
    NewDestination,
    /// A known process connected to a known IP/domain on an unfamiliar remote port.
    NewPort,
    /// A previously unseen process made an outbound connection during monitoring mode.
    NewProcess,
    /// An unsigned binary made an outbound connection during monitoring mode.
    UnsignedBinary,
    /// A binary with an invalid, tampered, revoked, or untrusted signature made an outbound connection.
    InvalidSignature,
    /// A previously baselined executable path now has a different SHA-256 hash or degraded signature.
    BinaryChanged,
}

impl AlertKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewDestination => "new_destination",
            Self::NewPort => "new_port",
            Self::NewProcess => "new_process",
            Self::UnsignedBinary => "unsigned_binary",
            Self::InvalidSignature => "invalid_signature",
            Self::BinaryChanged => "binary_changed",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::NewDestination => "NEW DEST",
            Self::NewPort => "NEW PORT",
            Self::NewProcess => "NEW PROC",
            Self::UnsignedBinary => "UNSIGNED",
            Self::InvalidSignature => "BAD SIG",
            Self::BinaryChanged => "BIN CHANGED",
        }
    }
}

impl fmt::Display for AlertKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for AlertKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new_destination" => Ok(Self::NewDestination),
            "new_port" => Ok(Self::NewPort),
            "new_process" => Ok(Self::NewProcess),
            "unsigned_binary" => Ok(Self::UnsignedBinary),
            "invalid_signature" => Ok(Self::InvalidSignature),
            "binary_changed" => Ok(Self::BinaryChanged),
            other => Err(format!("unknown alert kind: {other}")),
        }
    }
}

/// Severity level assigned to an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MED",
            Self::High => "HIGH",
            Self::Critical => "CRIT",
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for AlertSeverity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(format!("unknown alert severity: {other}")),
        }
    }
}

/// Workflow state of a persisted alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    Open,
    Acknowledged,
    Trusted,
    Dismissed,
}

impl AlertStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Trusted => "trusted",
            Self::Dismissed => "dismissed",
        }
    }
}

impl fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for AlertStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "acknowledged" | "ack" => Ok(Self::Acknowledged),
            "trusted" => Ok(Self::Trusted),
            "dismissed" => Ok(Self::Dismissed),
            other => Err(format!("unknown alert status: {other}")),
        }
    }
}

/// Persisted security / anomaly alert record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub id: i64,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    pub status: AlertStatus,
    pub process_key: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub protocol: Protocol,
    pub remote_ip: String,
    pub remote_hostname: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: u16,
    pub reason: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub occurrence_count: u64,
}

/// Persisted process summary row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub process_key: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub is_catalog_signed: bool,
    pub signature_detail: Option<String>,
    pub baselined: bool,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub total_connections: u64,
    pub unique_destinations: u64,
    pub open_alerts: u64,
}

/// Aggregated destination row per `(process_key, protocol, remote_ip, remote_port)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationRecord {
    pub id: i64,
    pub process_key: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub protocol: Protocol,
    pub remote_ip: String,
    pub remote_hostname: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: u16,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub hit_count: u64,
    pub last_state: ConnectionState,
    pub is_baselined: bool,
}

/// Individual logged connection event persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub id: i64,
    pub observed_at: DateTime<Utc>,
    pub pid: u32,
    pub process_key: String,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub protocol: Protocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_hostname: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: u16,
    pub state: ConnectionState,
    pub is_baselined: bool,
}

/// High-level ledger statistics displayed in CLI status and TUI header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerStats {
    pub mode: OperatingMode,
    pub learning_ends_at: Option<DateTime<Utc>>,
    pub total_processes: u64,
    pub total_destinations: u64,
    pub total_events: u64,
    pub total_baseline_rules: u64,
    pub open_alerts: u64,
    pub high_or_critical_open_alerts: u64,
    pub unsigned_processes: u64,
}

/// Filtering options shared by SQLite queries and CSV/JSON exporters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryFilter {
    pub process: Option<String>,
    pub remote: Option<String>,
    pub port: Option<u16>,
    pub signature_status: Option<SignatureStatus>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub open_alerts_only: bool,
    pub limit: Option<usize>,
}

/// Multi-tenant cloud, CDN, tunnel, and dynamic-DNS suffixes that must NEVER collapse
/// to a shared regional or provider suffix (e.g. `compute-1.amazonaws.com`,
/// `bc.googleusercontent.com`, `a.run.app`, `akamaitechnologies.com`).
///
/// Hostnames under any of these suffixes retain their full normalized FQDN (and bare
/// apex matches return `None`), preventing one learned cloud IP from whitelisting an
/// entire cloud provider or region.
const DENY_COLLAPSE_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "googleusercontent.com",
    "akamaitechnologies.com",
    "akamaiedge.net",
    "akamaihd.net",
    "1e100.net",
    "cloudapp.azure.com",
    "cloudapp.net",
    "azurewebsites.net",
    "azurefd.net",
    "azurecontainer.io",
    "ngrok-free.app",
    "ngrok.app",
    "ngrok.io",
    "trycloudflare.com",
    "run.app",
    "fly.dev",
    "onrender.com",
    "duckdns.org",
    "ddns.net",
    "workers.dev",
    "pages.dev",
    "herokuapp.com",
];

/// Common multi-label public and shared-hosting suffixes where the registrable domain
/// requires `<tenant>.<suffix>` (`suffix_labels + 1`) instead of 2 labels.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    // Country-code second-level domains
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "gov.au",
    "com.eg",
    "net.eg",
    "org.eg",
    "gov.eg",
    "edu.eg",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "net.br",
    "org.br",
    "co.in",
    "net.in",
    "org.in",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.sg",
    "co.za",
    "co.nz",
    "com.mx",
    "com.tr",
    "com.sa",
    "com.ae",
    "co.kr",
    "com.tw",
    "com.hk",
    // Tenant-scoped shared hosting / CDN suffixes (`<tenant>.<suffix>`)
    "cloudfront.net",
    "blob.core.windows.net",
    "appspot.com",
    "storage.googleapis.com",
    "github.io",
    "githubusercontent.com",
    "netlify.app",
    "vercel.app",
    "fastly.net",
];

/// Extracts a normalized registrable domain from a verified reverse-DNS hostname.
///
/// - Returns `None` for empty strings, whitespace-containing strings, single-label
///   hostnames, raw IP literals, or bare multi-tenant cloud suffixes.
/// - Preserves the full normalized FQDN for multi-tenant cloud/CDN/tunnel/DDNS suffixes
///   in `DENY_COLLAPSE_SUFFIXES` so learning one cloud VM never trusts neighboring tenants.
pub fn extract_registrable_domain(hostname: &str) -> Option<String> {
    let cleaned = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.contains(char::is_whitespace)
        || cleaned.parse::<IpAddr>().is_ok()
    {
        return None;
    }

    let labels: Vec<&str> = cleaned.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }

    // Never collapse multi-tenant cloud, CDN, tunnel, or dynamic-DNS hostnames.
    for suffix in DENY_COLLAPSE_SUFFIXES {
        let suffix_labels: Vec<&str> = suffix.split('.').collect();
        if labels.len() >= suffix_labels.len()
            && labels[labels.len() - suffix_labels.len()..] == suffix_labels[..]
        {
            if labels.len() == suffix_labels.len() {
                return None;
            }
            return Some(labels.join("."));
        }
    }

    // Check longest matching multi-label suffix next.
    let mut best_suffix_labels = 1usize;
    for suffix in MULTI_LABEL_SUFFIXES {
        let suffix_labels: Vec<&str> = suffix.split('.').collect();
        if labels.len() >= suffix_labels.len()
            && labels[labels.len() - suffix_labels.len()..] == suffix_labels[..]
        {
            if labels.len() == suffix_labels.len() {
                return None;
            }
            if suffix_labels.len() > best_suffix_labels {
                best_suffix_labels = suffix_labels.len();
            }
        }
    }

    let keep = (best_suffix_labels + 1).min(labels.len());
    Some(labels[labels.len() - keep..].join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_process_key_and_basename_normalize_cross_platform() {
        let k1 = canonical_process_key(Some("C:/Program Files/App/Tool.EXE"), "Tool.EXE");
        let k2 = canonical_process_key(Some(r"c:\program files\app\tool.exe"), "tool.exe");
        assert_eq!(k1, k2);
        assert_eq!(k1, r"c:\program files\app\tool.exe");

        let k3 = canonical_process_key(None, "System");
        assert_eq!(k3, "name:system");

        assert_eq!(extract_process_basename(r"C:\Tools\git.exe"), "git.exe");
        assert_eq!(
            extract_process_basename(r"C:\Program Files\App\agent.exe\"),
            "agent.exe"
        );
        assert_eq!(extract_process_basename("/usr/local/bin/curl"), "curl");
        assert_eq!(extract_process_basename("svchost.exe"), "svchost.exe");
    }

    #[test]
    fn extract_registrable_domain_handles_standard_cctld_and_shared_cloud() {
        assert_eq!(
            extract_registrable_domain("api.github.com."),
            Some("github.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("mail.bbc.co.uk"),
            Some("bbc.co.uk".to_string())
        );
        assert_eq!(
            extract_registrable_domain("portal.bank.com.eg"),
            Some("bank.com.eg".to_string())
        );
        // Shared cloud hosting should preserve tenant label rather than collapsing to apex
        assert_eq!(
            extract_registrable_domain("d123abc.cloudfront.net"),
            Some("d123abc.cloudfront.net".to_string())
        );
        assert_eq!(
            extract_registrable_domain("a.b.mybucket.blob.core.windows.net"),
            Some("mybucket.blob.core.windows.net".to_string())
        );
        // Raw IP literals or single labels return None
        assert_eq!(extract_registrable_domain("1.1.1.1"), None);
        assert_eq!(extract_registrable_domain("2001:4860:4860::8888"), None);
        assert_eq!(extract_registrable_domain("localhost"), None);
    }

    #[test]
    fn extract_registrable_domain_denies_multi_tenant_cloud_and_tunnel_collapse() {
        let must_keep_full_fqdn = [
            "ec2-54-12-34-56.compute-1.amazonaws.com",
            "ec2-3-120-1-2.eu-central-1.compute.amazonaws.com",
            "my-bucket.s3.us-east-1.amazonaws.com",
            "12.34.56.78.bc.googleusercontent.com",
            "a23-45-67-89.deploy.static.akamaitechnologies.com",
            "fra16s52-in-f14.1e100.net",
            "vm1.eastus.cloudapp.azure.com",
            "app.scm.azurewebsites.net",
            "ep.z01.azurefd.net",
            "c1.eastus.azurecontainer.io",
            "abc-123.ngrok-free.app",
            "tunnel-xyz.trycloudflare.com",
            "svc-hash-uc.a.run.app",
            "c2-app.fly.dev",
            "c2-app.onrender.com",
            "attacker.duckdns.org",
            "attacker.ddns.net",
            "worker.acct.workers.dev",
            "preview.proj.pages.dev",
            "stage.myapp.herokuapp.com",
        ];
        for host in must_keep_full_fqdn {
            assert_eq!(
                extract_registrable_domain(host).as_deref(),
                Some(host),
                "cloud/tunnel host {host} must never collapse to a shared regional/provider domain"
            );
        }

        // Bare multi-tenant suffixes must never be accepted as a tenant domain.
        for bare in [
            "amazonaws.com",
            "googleusercontent.com",
            "akamaitechnologies.com",
            "1e100.net",
            "cloudapp.azure.com",
            "run.app",
            "co.uk",
        ] {
            assert_eq!(
                extract_registrable_domain(bare),
                None,
                "bare public/cloud suffix {bare} must return None"
            );
        }
    }

    #[test]
    fn connection_state_mapping_windows_and_linux() {
        assert_eq!(
            ConnectionState::from_windows_tcp_state(2),
            ConnectionState::Listen
        );
        assert_eq!(
            ConnectionState::from_windows_tcp_state(3),
            ConnectionState::SynSent
        );
        assert_eq!(
            ConnectionState::from_windows_tcp_state(5),
            ConnectionState::Established
        );
        assert!(!ConnectionState::Listen.is_outbound_candidate());
        assert!(!ConnectionState::SynReceived.is_outbound_candidate());
        assert!(ConnectionState::SynSent.is_outbound_candidate());
        assert!(ConnectionState::Established.is_outbound_candidate());

        assert_eq!(
            ConnectionState::from_linux_tcp_state(0x01),
            ConnectionState::Established
        );
        assert_eq!(
            ConnectionState::from_linux_tcp_state(0x0A),
            ConnectionState::Listen
        );
    }

    #[test]
    fn enum_roundtrip_parsing() {
        for p in [
            Protocol::Tcp4,
            Protocol::Tcp6,
            Protocol::Udp4,
            Protocol::Udp6,
        ] {
            assert_eq!(Protocol::from_str(p.as_str()).unwrap(), p);
        }
        for s in [
            SignatureStatus::SignedTrusted,
            SignatureStatus::SignedUntrusted,
            SignatureStatus::Unsigned,
            SignatureStatus::Invalid,
            SignatureStatus::AccessDenied,
            SignatureStatus::Unknown,
        ] {
            assert_eq!(SignatureStatus::from_str(s.as_str()).unwrap(), s);
        }
        for k in [
            AlertKind::NewDestination,
            AlertKind::NewPort,
            AlertKind::NewProcess,
            AlertKind::UnsignedBinary,
            AlertKind::InvalidSignature,
            AlertKind::BinaryChanged,
        ] {
            assert_eq!(AlertKind::from_str(k.as_str()).unwrap(), k);
        }
    }
}
