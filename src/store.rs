use crate::model::{
    Alert, AlertKind, AlertSeverity, AlertStatus, BaselineRule, BaselineScope, BaselineSource,
    BaselineState, ConnectionEvent, ConnectionState, DestinationRecord, LedgerStats,
    ObservedConnection, OperatingMode, ProcessRecord, Protocol, QueryFilter, SignatureStatus,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

const CURRENT_SCHEMA_VERSION: i64 = 1;
static SAVEPOINT_SEQ: AtomicU64 = AtomicU64::new(0);

const SCHEMA_V1: &str = r"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_meta (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS processes (
    process_key         TEXT PRIMARY KEY,
    process_name        TEXT NOT NULL,
    exe_path            TEXT,
    sha256              TEXT,
    signature_status    TEXT NOT NULL,
    signer              TEXT,
    is_catalog_signed   INTEGER NOT NULL DEFAULT 0,
    signature_detail    TEXT,
    baselined           INTEGER NOT NULL DEFAULT 0,
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    total_connections   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS destinations (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    process_key         TEXT NOT NULL,
    process_name        TEXT NOT NULL,
    exe_path            TEXT,
    signature_status    TEXT NOT NULL,
    signer              TEXT,
    protocol            TEXT NOT NULL,
    remote_ip           TEXT NOT NULL,
    remote_hostname     TEXT,
    remote_domain       TEXT,
    remote_port         INTEGER NOT NULL,
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    hit_count           INTEGER NOT NULL DEFAULT 1,
    last_state          TEXT NOT NULL,
    is_baselined        INTEGER NOT NULL DEFAULT 0,
    UNIQUE(process_key, protocol, remote_ip, remote_port)
);

CREATE TABLE IF NOT EXISTS connection_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at         TEXT NOT NULL,
    pid                 INTEGER NOT NULL,
    process_key         TEXT NOT NULL,
    process_name        TEXT NOT NULL,
    exe_path            TEXT,
    sha256              TEXT,
    signature_status    TEXT NOT NULL,
    signer              TEXT,
    protocol            TEXT NOT NULL,
    local_ip            TEXT NOT NULL,
    local_port          INTEGER NOT NULL,
    remote_ip           TEXT NOT NULL,
    remote_hostname     TEXT,
    remote_domain       TEXT,
    remote_port         INTEGER NOT NULL,
    state               TEXT NOT NULL,
    is_baselined        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS baseline_rules (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    process_key         TEXT NOT NULL,
    process_name        TEXT NOT NULL,
    protocol            TEXT NOT NULL,
    remote_ip           TEXT,
    remote_domain       TEXT,
    remote_port         INTEGER,
    source              TEXT NOT NULL,
    notes               TEXT,
    created_at          TEXT NOT NULL,
    last_matched_at     TEXT,
    match_count         INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_baseline_unique
    ON baseline_rules (
        process_key,
        protocol,
        COALESCE(remote_ip, ''),
        COALESCE(remote_domain, ''),
        COALESCE(remote_port, -1)
    );

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    kind                TEXT NOT NULL,
    severity            TEXT NOT NULL,
    status              TEXT NOT NULL,
    process_key         TEXT NOT NULL,
    process_name        TEXT NOT NULL,
    exe_path            TEXT,
    signature_status    TEXT NOT NULL,
    signer              TEXT,
    protocol            TEXT NOT NULL,
    remote_ip           TEXT NOT NULL,
    remote_hostname     TEXT,
    remote_domain       TEXT,
    remote_port         INTEGER NOT NULL,
    reason              TEXT NOT NULL,
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    occurrence_count    INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_events_observed_at ON connection_events(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_process_key ON connection_events(process_key);
CREATE INDEX IF NOT EXISTS idx_events_remote_ip ON connection_events(remote_ip);
CREATE INDEX IF NOT EXISTS idx_destinations_last_seen ON destinations(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_destinations_process ON destinations(process_key);
CREATE INDEX IF NOT EXISTS idx_baseline_process ON baseline_rules(process_key);
CREATE INDEX IF NOT EXISTS idx_baseline_ip_lookup ON baseline_rules(process_key, protocol, remote_ip);
CREATE INDEX IF NOT EXISTS idx_baseline_domain_lookup ON baseline_rules(process_key, protocol, remote_domain);
CREATE INDEX IF NOT EXISTS idx_alerts_status_last_seen ON alerts(status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(kind, process_key, protocol, remote_ip, remote_port, status);
";

/// Errors produced by the SQLite storage layer.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupted timestamp in database: {0}")]
    Timestamp(#[from] chrono::ParseError),
    #[error("invalid enum value in database: {0}")]
    ParseEnum(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Input payload for creating or deduplicating an alert.
#[derive(Debug, Clone)]
pub struct NewAlert {
    pub kind: AlertKind,
    pub severity: AlertSeverity,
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
    pub observed_at: DateTime<Utc>,
}

/// Outcome of recording an alert with deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertOutcome {
    Created(i64),
    UpdatedExisting(i64),
}

/// Input payload for adding a baseline allow-rule.
#[derive(Debug, Clone)]
pub struct NewBaselineRule {
    pub process_key: String,
    pub process_name: String,
    pub protocol: Protocol,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub source: BaselineSource,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Local SQLite storage engine for NetLedger.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens (or creates) a local SQLite database at `path` and runs schema migrations.
    pub fn open(path: &Path, default_learning_duration: Duration) -> StoreResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let existed = parent.exists();
                std::fs::create_dir_all(parent)?;
                if !existed {
                    let _ = crate::platform::restrict_path_owner_only(parent, true);
                }
            }
        }
        let conn = Connection::open(path)?;
        let _ = crate::platform::restrict_path_owner_only(path, false);
        let mut store = Self { conn };
        store.configure_pragmas(false)?;
        store.migrate(default_learning_duration, Utc::now())?;
        restrict_db_permissions(path)?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database (ideal for unit & integration tests).
    pub fn open_in_memory(default_learning_duration: Duration) -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn };
        store.configure_pragmas(true)?;
        store.migrate(default_learning_duration, Utc::now())?;
        Ok(store)
    }

    fn configure_pragmas(&self, in_memory: bool) -> StoreResult<()> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.pragma_update(None, "secure_delete", "ON")?;
        if !in_memory {
            // Configure incremental auto-vacuum before creating tables so pages freed by
            // automatic 6-hour retention can be reclaimed incrementally without full VACUUM stalls.
            self.conn
                .pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            self.conn.pragma_update(None, "journal_mode", "WAL")?;
            self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(())
    }

    /// Executes `f` inside a nested SQLite `SAVEPOINT`, releasing on `Ok` and rolling back on `Err`.
    ///
    /// Safe to compose across nested store operations and outer engine poll-tick transactions.
    pub fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        let id = SAVEPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
        let sp = format!("nl_sp_{id}");
        self.conn
            .execute_batch(&format!("SAVEPOINT {sp}"))
            .map_err(StoreError::from)?;
        match f(self) {
            Ok(val) => {
                self.conn
                    .execute_batch(&format!("RELEASE SAVEPOINT {sp}"))
                    .map_err(StoreError::from)?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp}"
                ));
                Err(err)
            }
        }
    }

    fn migrate(
        &mut self,
        default_learning_duration: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        self.conn.execute_batch(SCHEMA_V1)?;
        self.with_savepoint(|store| {
            let current: Option<i64> = store
                .conn
                .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                    r.get(0)
                })
                .optional()?
                .flatten();

            if current.unwrap_or(0) < CURRENT_SCHEMA_VERSION {
                store.conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    params![CURRENT_SCHEMA_VERSION, now.to_rfc3339()],
                )?;
            }

            // Ensure any pre-existing `remote_domain` values are canonicalized to lowercase
            // without trailing dots so direct indexed `remote_domain = ?` lookups always match.
            // Use `UPDATE OR IGNORE` + cleanup `DELETE` so legacy DBs with case-duplicate rules
            // never trip `idx_baseline_unique`.
            store.conn.execute(
                "UPDATE OR IGNORE baseline_rules
                 SET remote_domain = RTRIM(LOWER(TRIM(remote_domain)), '.')
                 WHERE remote_domain IS NOT NULL
                   AND remote_domain != RTRIM(LOWER(TRIM(remote_domain)), '.')",
                [],
            )?;
            store.conn.execute(
                "DELETE FROM baseline_rules
                 WHERE remote_domain IS NOT NULL
                   AND remote_domain != RTRIM(LOWER(TRIM(remote_domain)), '.')",
                [],
            )?;

            // Initialize baseline metadata on brand-new databases.
            let has_mode: Option<String> = store
                .conn
                .query_row("SELECT value FROM app_meta WHERE key = 'mode'", [], |r| {
                    r.get(0)
                })
                .optional()?;
            if has_mode.is_none() {
                let ends_at = if default_learning_duration.is_zero() {
                    None
                } else {
                    Some(
                        now + chrono::Duration::from_std(default_learning_duration)
                            .unwrap_or_else(|_| chrono::Duration::hours(24)),
                    )
                };
                let initial_mode = if default_learning_duration.is_zero() {
                    OperatingMode::Monitoring
                } else {
                    OperatingMode::Learning
                };
                let initial_state = BaselineState {
                    mode: initial_mode,
                    learning_started_at: now,
                    learning_ends_at: ends_at,
                    locked_at: if initial_mode == OperatingMode::Monitoring {
                        Some(now)
                    } else {
                        None
                    },
                };
                store.set_baseline_state(&initial_state)?;
            }
            Ok(())
        })
    }

    /// Reads the current persisted baseline operating mode and window timestamps.
    pub fn baseline_state(&self) -> StoreResult<BaselineState> {
        let mode_str = self
            .get_meta("mode")?
            .unwrap_or_else(|| OperatingMode::Learning.as_str().to_string());
        let mode = OperatingMode::from_str(&mode_str).map_err(StoreError::ParseEnum)?;
        let learning_started_at = match self.get_meta("learning_started_at")? {
            Some(s) => parse_ts(&s)?,
            None => Utc::now(),
        };
        let learning_ends_at = match self.get_meta("learning_ends_at")? {
            Some(s) if !s.is_empty() => Some(parse_ts(&s)?),
            _ => None,
        };
        let locked_at = match self.get_meta("locked_at")? {
            Some(s) if !s.is_empty() => Some(parse_ts(&s)?),
            _ => None,
        };
        Ok(BaselineState {
            mode,
            learning_started_at,
            learning_ends_at,
            locked_at,
        })
    }

    /// Persists the baseline operating mode and timestamps atomically.
    pub fn set_baseline_state(&self, state: &BaselineState) -> StoreResult<()> {
        self.with_savepoint(|store| {
            store.set_meta("mode", state.mode.as_str())?;
            store.set_meta(
                "learning_started_at",
                &state.learning_started_at.to_rfc3339(),
            )?;
            store.set_meta(
                "learning_ends_at",
                &state
                    .learning_ends_at
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_default(),
            )?;
            store.set_meta(
                "locked_at",
                &state.locked_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            )?;
            Ok(())
        })
    }

    fn get_meta(&self, key: &str) -> StoreResult<Option<String>> {
        self.conn
            .query_row("SELECT value FROM app_meta WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(StoreError::from)
    }

    fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO app_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Looks up a persisted process record by its canonical key.
    pub fn get_process(&self, process_key: &str) -> StoreResult<Option<ProcessRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT
                p.process_key, p.process_name, p.exe_path, p.sha256,
                p.signature_status, p.signer, p.is_catalog_signed, p.signature_detail,
                p.baselined, p.first_seen_at, p.last_seen_at, p.total_connections,
                (SELECT COUNT(*) FROM destinations d WHERE d.process_key = p.process_key) AS unique_dests,
                (SELECT COUNT(*) FROM alerts a WHERE a.process_key = p.process_key AND a.status = 'open') AS open_alerts
             FROM processes p
             WHERE p.process_key = ?1",
        )?;
        let row = stmt.query_row([process_key], map_process_row).optional()?;
        match row {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    }

    /// Inserts or updates a process record from an observed connection.
    ///
    /// When `mark_baselined` is `false` (Monitoring mode) and the existing process row is already
    /// baselined, the stored baseline `sha256` and verified signature fields are preserved so a
    /// tampered binary cannot silently overwrite its own baseline reference.
    pub fn upsert_process(
        &self,
        obs: &ObservedConnection,
        mark_baselined: bool,
        increment_connections: bool,
    ) -> StoreResult<()> {
        let ts = obs.observed_at.to_rfc3339();
        let inc: i64 = i64::from(increment_connections);
        let baselined_flag: i64 = i64::from(mark_baselined);
        self.conn.execute(
            "INSERT INTO processes (
                process_key, process_name, exe_path, sha256,
                signature_status, signer, is_catalog_signed, signature_detail,
                baselined, first_seen_at, last_seen_at, total_connections
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11)
             ON CONFLICT(process_key) DO UPDATE SET
                process_name = excluded.process_name,
                exe_path = COALESCE(excluded.exe_path, processes.exe_path),
                sha256 = CASE
                    WHEN processes.baselined = 1 AND excluded.baselined = 0 AND processes.sha256 IS NOT NULL
                        THEN processes.sha256
                    ELSE COALESCE(excluded.sha256, processes.sha256)
                END,
                signature_status = CASE
                    WHEN processes.baselined = 1 AND excluded.baselined = 0 AND processes.signature_status != 'unknown'
                        THEN processes.signature_status
                    WHEN excluded.signature_status != 'unknown' THEN excluded.signature_status
                    ELSE processes.signature_status
                END,
                signer = CASE
                    WHEN processes.baselined = 1 AND excluded.baselined = 0 AND processes.signer IS NOT NULL
                        THEN processes.signer
                    ELSE COALESCE(excluded.signer, processes.signer)
                END,
                is_catalog_signed = CASE
                    WHEN processes.baselined = 1 AND excluded.baselined = 0 AND processes.signature_status != 'unknown'
                        THEN processes.is_catalog_signed
                    WHEN excluded.signature_status != 'unknown' THEN excluded.is_catalog_signed
                    ELSE processes.is_catalog_signed
                END,
                signature_detail = CASE
                    WHEN processes.baselined = 1 AND excluded.baselined = 0 AND processes.signature_detail IS NOT NULL
                        THEN processes.signature_detail
                    ELSE COALESCE(excluded.signature_detail, processes.signature_detail)
                END,
                baselined = MAX(processes.baselined, excluded.baselined),
                last_seen_at = excluded.last_seen_at,
                total_connections = processes.total_connections + ?11",
            params![
                obs.process_key,
                obs.process_name,
                obs.exe_path,
                obs.sha256,
                obs.signature_status.as_str(),
                obs.signer,
                i64::from(obs.is_catalog_signed),
                obs.signature_detail,
                baselined_flag,
                ts,
                inc,
            ],
        )?;
        Ok(())
    }

    /// Inserts or updates the aggregated destination record for `(process_key, protocol, remote_ip, remote_port)`.
    pub fn upsert_destination(
        &self,
        obs: &ObservedConnection,
        is_baselined: bool,
        increment_hits: bool,
    ) -> StoreResult<i64> {
        let ts = obs.observed_at.to_rfc3339();
        let remote_ip = obs.remote_ip.to_string();
        let inc: i64 = i64::from(increment_hits);
        let initial_hits: i64 = i64::from(increment_hits);
        self.conn.execute(
            "INSERT INTO destinations (
                process_key, process_name, exe_path, signature_status, signer,
                protocol, remote_ip, remote_hostname, remote_domain, remote_port,
                first_seen_at, last_seen_at, hit_count, last_state, is_baselined
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12, ?13, ?14)
             ON CONFLICT(process_key, protocol, remote_ip, remote_port) DO UPDATE SET
                process_name = excluded.process_name,
                exe_path = COALESCE(excluded.exe_path, destinations.exe_path),
                signature_status = CASE
                    WHEN excluded.signature_status != 'unknown' THEN excluded.signature_status
                    ELSE destinations.signature_status
                END,
                signer = COALESCE(excluded.signer, destinations.signer),
                remote_hostname = COALESCE(excluded.remote_hostname, destinations.remote_hostname),
                remote_domain = COALESCE(excluded.remote_domain, destinations.remote_domain),
                last_seen_at = excluded.last_seen_at,
                hit_count = destinations.hit_count + ?15,
                last_state = excluded.last_state,
                is_baselined = MAX(destinations.is_baselined, excluded.is_baselined)",
            params![
                obs.process_key,
                obs.process_name,
                obs.exe_path,
                obs.signature_status.as_str(),
                obs.signer,
                obs.protocol.as_str(),
                remote_ip,
                obs.remote_hostname,
                obs.remote_domain,
                i64::from(obs.remote_port),
                ts,
                initial_hits,
                obs.state.as_str(),
                i64::from(is_baselined),
                inc,
            ],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM destinations
             WHERE process_key = ?1 AND protocol = ?2 AND remote_ip = ?3 AND remote_port = ?4",
            params![
                obs.process_key,
                obs.protocol.as_str(),
                remote_ip,
                i64::from(obs.remote_port),
            ],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Appends an individual connection event row to the audit ledger.
    pub fn insert_connection_event(
        &self,
        obs: &ObservedConnection,
        is_baselined: bool,
    ) -> StoreResult<i64> {
        self.conn.execute(
            "INSERT INTO connection_events (
                observed_at, pid, process_key, process_name, exe_path, sha256,
                signature_status, signer, protocol, local_ip, local_port,
                remote_ip, remote_hostname, remote_domain, remote_port, state, is_baselined
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                obs.observed_at.to_rfc3339(),
                i64::from(obs.pid),
                obs.process_key,
                obs.process_name,
                obs.exe_path,
                obs.sha256,
                obs.signature_status.as_str(),
                obs.signer,
                obs.protocol.as_str(),
                obs.local_ip.to_string(),
                i64::from(obs.local_port),
                obs.remote_ip.to_string(),
                obs.remote_hostname,
                obs.remote_domain,
                i64::from(obs.remote_port),
                obs.state.as_str(),
                i64::from(is_baselined),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Inserts a baseline rule idempotently and atomically, returning its rule ID.
    pub fn add_baseline_rule(&self, rule: &NewBaselineRule) -> StoreResult<i64> {
        self.with_savepoint(|store| store.add_baseline_rule_inner(rule))
    }

    fn add_baseline_rule_inner(&self, rule: &NewBaselineRule) -> StoreResult<i64> {
        let ts = rule.created_at.to_rfc3339();
        let port_val = rule.remote_port.map(i64::from);
        let norm_domain = rule
            .remote_domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| crate::dns::is_verified_dns_hostname(d));

        self.with_savepoint(|store| {
            store.conn.execute(
                "INSERT OR IGNORE INTO baseline_rules (
                    process_key, process_name, protocol, remote_ip, remote_domain,
                    remote_port, source, notes, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    rule.process_key,
                    rule.process_name,
                    rule.protocol.as_str(),
                    rule.remote_ip,
                    norm_domain,
                    port_val,
                    rule.source.as_str(),
                    rule.notes,
                    ts,
                ],
            )?;

            let id: i64 = store.conn.query_row(
                "SELECT id FROM baseline_rules
                 WHERE process_key = ?1
                   AND protocol = ?2
                   AND COALESCE(remote_ip, '') = COALESCE(?3, '')
                   AND COALESCE(remote_domain, '') = COALESCE(?4, '')
                   AND COALESCE(remote_port, -1) = COALESCE(?5, -1)",
                params![
                    rule.process_key,
                    rule.protocol.as_str(),
                    rule.remote_ip,
                    norm_domain,
                    port_val,
                ],
                |r| r.get(0),
            )?;

            // Keep process and destination flags in sync.
            store.conn.execute(
                "UPDATE processes SET baselined = 1 WHERE process_key = ?1",
                [&rule.process_key],
            )?;
            if let Some(ref ip) = rule.remote_ip {
                match port_val {
                    Some(p) => {
                        store.conn.execute(
                            "UPDATE destinations SET is_baselined = 1
                             WHERE process_key = ?1 AND protocol = ?2 AND remote_ip = ?3 AND remote_port = ?4",
                            params![rule.process_key, rule.protocol.as_str(), ip, p],
                        )?;
                    }
                    None => {
                        store.conn.execute(
                            "UPDATE destinations SET is_baselined = 1
                             WHERE process_key = ?1 AND protocol = ?2 AND remote_ip = ?3",
                            params![rule.process_key, rule.protocol.as_str(), ip],
                        )?;
                    }
                }
            }
            if let Some(ref dom) = norm_domain {
                match port_val {
                    Some(p) => {
                        store.conn.execute(
                            "UPDATE destinations SET is_baselined = 1
                             WHERE process_key = ?1 AND protocol = ?2
                               AND (LOWER(remote_domain) = ?3 OR LOWER(remote_hostname) = ?3)
                               AND remote_port = ?4",
                            params![rule.process_key, rule.protocol.as_str(), dom, p],
                        )?;
                    }
                    None => {
                        store.conn.execute(
                            "UPDATE destinations SET is_baselined = 1
                             WHERE process_key = ?1 AND protocol = ?2
                               AND (LOWER(remote_domain) = ?3 OR LOWER(remote_hostname) = ?3)",
                            params![rule.process_key, rule.protocol.as_str(), dom],
                        )?;
                    }
                }
            }
            Ok(id)
        })
    }

    /// Checks whether an observed connection matches an existing baseline rule under `scope`.
    ///
    /// Unverified PTR hostnames (those that failed `FCrDNS`) are never permitted to match
    /// hostname or registrable-domain baseline rules.
    pub fn find_matching_baseline_rule(
        &self,
        obs: &ObservedConnection,
        scope: BaselineScope,
    ) -> StoreResult<Option<i64>> {
        let remote_ip = obs.remote_ip.to_string();
        let port = i64::from(obs.remote_port);
        let host_lc = obs
            .remote_hostname
            .as_deref()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| crate::dns::is_verified_dns_hostname(h));
        let domain_lc = obs
            .remote_domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| crate::dns::is_verified_dns_hostname(d));

        // 1. Exact IP (+ port or wildcard port) always matches in every scope.
        if let Some(id) = self
            .conn
            .query_row(
                "SELECT id FROM baseline_rules
                 WHERE process_key = ?1
                   AND protocol = ?2
                   AND remote_ip = ?3
                   AND (remote_port IS NULL OR remote_port = ?4)
                 LIMIT 1",
                params![obs.process_key, obs.protocol.as_str(), remote_ip, port],
                |r| r.get(0),
            )
            .optional()?
        {
            return Ok(Some(id));
        }

        // 2. Verified hostname match (HostOrIpPort and DomainOrIpPort).
        // `baseline_rules.remote_domain` is always normalized to lowercase on write/migration,
        // allowing indexed `remote_domain = ?3` lookup without `LOWER(...)`.
        if matches!(
            scope,
            BaselineScope::HostOrIpPort | BaselineScope::DomainOrIpPort
        ) {
            if let Some(ref host) = host_lc {
                if let Some(id) = self
                    .conn
                    .query_row(
                        "SELECT id FROM baseline_rules
                         WHERE process_key = ?1
                           AND protocol = ?2
                           AND remote_domain = ?3
                           AND (remote_port IS NULL OR remote_port = ?4)
                         LIMIT 1",
                        params![obs.process_key, obs.protocol.as_str(), host, port],
                        |r| r.get(0),
                    )
                    .optional()?
                {
                    return Ok(Some(id));
                }
            }
        }

        // 3. Verified registrable domain match (DomainOrIpPort only).
        if scope == BaselineScope::DomainOrIpPort {
            if let Some(ref domain) = domain_lc {
                if let Some(id) = self
                    .conn
                    .query_row(
                        "SELECT id FROM baseline_rules
                         WHERE process_key = ?1
                           AND protocol = ?2
                           AND remote_domain = ?3
                           AND (remote_port IS NULL OR remote_port = ?4)
                         LIMIT 1",
                        params![obs.process_key, obs.protocol.as_str(), domain, port],
                        |r| r.get(0),
                    )
                    .optional()?
                {
                    return Ok(Some(id));
                }
            }
        }

        Ok(None)
    }

    /// Returns `true` if `process_key` already has any baseline rule for the same destination
    /// host/IP/domain (ignoring port), used to classify unfamiliar ports as `AlertKind::NewPort`.
    pub fn has_baselined_destination_any_port(
        &self,
        obs: &ObservedConnection,
        scope: BaselineScope,
    ) -> StoreResult<bool> {
        let remote_ip = obs.remote_ip.to_string();
        let ip_hit: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM baseline_rules
                 WHERE process_key = ?1 AND protocol = ?2 AND remote_ip = ?3
                 LIMIT 1",
                params![obs.process_key, obs.protocol.as_str(), remote_ip],
                |r| r.get(0),
            )
            .optional()?;
        if ip_hit.is_some() {
            return Ok(true);
        }

        if matches!(
            scope,
            BaselineScope::HostOrIpPort | BaselineScope::DomainOrIpPort
        ) {
            if let Some(host_lc) = obs
                .remote_hostname
                .as_deref()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|h| crate::dns::is_verified_dns_hostname(h))
            {
                let hit: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT id FROM baseline_rules
                         WHERE process_key = ?1 AND protocol = ?2 AND remote_domain = ?3
                         LIMIT 1",
                        params![obs.process_key, obs.protocol.as_str(), host_lc],
                        |r| r.get(0),
                    )
                    .optional()?;
                if hit.is_some() {
                    return Ok(true);
                }
            }
        }

        if scope == BaselineScope::DomainOrIpPort {
            if let Some(dom_lc) = obs
                .remote_domain
                .as_deref()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| crate::dns::is_verified_dns_hostname(d))
            {
                let hit: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT id FROM baseline_rules
                         WHERE process_key = ?1 AND protocol = ?2 AND remote_domain = ?3
                         LIMIT 1",
                        params![obs.process_key, obs.protocol.as_str(), dom_lc],
                        |r| r.get(0),
                    )
                    .optional()?;
                if hit.is_some() {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// Updates match counters on a matched baseline rule.
    pub fn touch_baseline_rule(&self, id: i64, now: DateTime<Utc>) -> StoreResult<()> {
        self.conn.execute(
            "UPDATE baseline_rules
             SET last_matched_at = ?1, match_count = match_count + 1
             WHERE id = ?2",
            params![now.to_rfc3339(), id],
        )?;
        Ok(())
    }

    /// Deletes a baseline rule by ID and atomically recomputes `processes.baselined` and
    /// `destinations.is_baselined` for the affected process. Returns `true` if a row was removed.
    pub fn remove_baseline_rule(&self, id: i64) -> StoreResult<bool> {
        self.with_savepoint(|store| {
            let process_key: Option<String> = store
                .conn
                .query_row(
                    "SELECT process_key FROM baseline_rules WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(process_key) = process_key else {
                return Ok(false);
            };

            let changed = store
                .conn
                .execute("DELETE FROM baseline_rules WHERE id = ?1", [id])?;
            if changed == 0 {
                return Ok(false);
            }

            store.conn.execute(
                "UPDATE processes
                 SET baselined = CASE
                     WHEN EXISTS (SELECT 1 FROM baseline_rules WHERE process_key = ?1) THEN 1
                     ELSE 0
                 END
                 WHERE process_key = ?1",
                [&process_key],
            )?;
            store.conn.execute(
                "UPDATE destinations
                 SET is_baselined = CASE
                     WHEN EXISTS (
                         SELECT 1 FROM baseline_rules r
                         WHERE r.process_key = destinations.process_key
                           AND r.protocol = destinations.protocol
                           AND (r.remote_port IS NULL OR r.remote_port = destinations.remote_port)
                           AND (
                               (r.remote_ip IS NOT NULL AND r.remote_ip = destinations.remote_ip)
                               OR (r.remote_domain IS NOT NULL AND (
                                   LOWER(destinations.remote_domain) = r.remote_domain
                                   OR LOWER(destinations.remote_hostname) = r.remote_domain
                               ))
                           )
                     ) THEN 1
                     ELSE 0
                 END
                 WHERE process_key = ?1",
                [&process_key],
            )?;

            Ok(true)
        })
    }

    /// Clears all baseline rules and restarts learning mode for `learning_duration` atomically.
    pub fn reset_baseline(
        &mut self,
        now: DateTime<Utc>,
        learning_duration: Duration,
    ) -> StoreResult<()> {
        let ends_at = if learning_duration.is_zero() {
            None
        } else {
            Some(
                now + chrono::Duration::from_std(learning_duration)
                    .unwrap_or_else(|_| chrono::Duration::hours(24)),
            )
        };
        let state = BaselineState {
            mode: if learning_duration.is_zero() {
                OperatingMode::Monitoring
            } else {
                OperatingMode::Learning
            },
            learning_started_at: now,
            learning_ends_at: ends_at,
            locked_at: None,
        };

        self.with_savepoint(|store| {
            store.conn.execute("DELETE FROM baseline_rules", [])?;
            store
                .conn
                .execute("UPDATE processes SET baselined = 0", [])?;
            store
                .conn
                .execute("UPDATE destinations SET is_baselined = 0", [])?;
            store.set_baseline_state(&state)?;
            Ok(())
        })
    }

    /// Records an alert, deduplicating against an existing open alert (or any recent alert
    /// within `cooldown`) for the same `(kind, process_key, protocol, remote_ip, remote_port)`.
    pub fn record_or_bump_alert(
        &self,
        alert: &NewAlert,
        cooldown: Duration,
    ) -> StoreResult<AlertOutcome> {
        let port = i64::from(alert.remote_port);
        let ts = alert.observed_at.to_rfc3339();

        // First check if an Open alert for the exact signature already exists.
        let existing_open: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM alerts
                 WHERE kind = ?1
                   AND process_key = ?2
                   AND protocol = ?3
                   AND remote_ip = ?4
                   AND remote_port = ?5
                   AND status = 'open'
                 ORDER BY id DESC
                 LIMIT 1",
                params![
                    alert.kind.as_str(),
                    alert.process_key,
                    alert.protocol.as_str(),
                    alert.remote_ip,
                    port,
                ],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(id) = existing_open {
            self.conn.execute(
                "UPDATE alerts
                 SET last_seen_at = ?1,
                     occurrence_count = occurrence_count + 1,
                     remote_hostname = COALESCE(?2, remote_hostname),
                     remote_domain = COALESCE(?3, remote_domain)
                 WHERE id = ?4",
                params![ts, alert.remote_hostname, alert.remote_domain, id],
            )?;
            return Ok(AlertOutcome::UpdatedExisting(id));
        }

        // Next, check if an acknowledged/dismissed alert occurred within the cooldown window.
        if !cooldown.is_zero() {
            let latest: Option<(i64, String)> = self
                .conn
                .query_row(
                    "SELECT id, last_seen_at FROM alerts
                     WHERE kind = ?1
                       AND process_key = ?2
                       AND protocol = ?3
                       AND remote_ip = ?4
                       AND remote_port = ?5
                       AND status IN ('acknowledged', 'dismissed')
                     ORDER BY id DESC
                     LIMIT 1",
                    params![
                        alert.kind.as_str(),
                        alert.process_key,
                        alert.protocol.as_str(),
                        alert.remote_ip,
                        port,
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            if let Some((id, last_seen_str)) = latest {
                if let Ok(last_seen) = parse_ts(&last_seen_str) {
                    let elapsed = alert.observed_at.signed_duration_since(last_seen);
                    let cd = chrono::Duration::from_std(cooldown)
                        .unwrap_or_else(|_| chrono::Duration::minutes(15));
                    if elapsed >= chrono::Duration::zero() && elapsed < cd {
                        self.conn.execute(
                            "UPDATE alerts
                             SET last_seen_at = ?1,
                                 occurrence_count = occurrence_count + 1
                             WHERE id = ?2",
                            params![ts, id],
                        )?;
                        return Ok(AlertOutcome::UpdatedExisting(id));
                    }
                }
            }
        }

        self.conn.execute(
            "INSERT INTO alerts (
                kind, severity, status, process_key, process_name, exe_path,
                signature_status, signer, protocol, remote_ip, remote_hostname,
                remote_domain, remote_port, reason, first_seen_at, last_seen_at, occurrence_count
             ) VALUES (?1, ?2, 'open', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14, 1)",
            params![
                alert.kind.as_str(),
                alert.severity.as_str(),
                alert.process_key,
                alert.process_name,
                alert.exe_path,
                alert.signature_status.as_str(),
                alert.signer,
                alert.protocol.as_str(),
                alert.remote_ip,
                alert.remote_hostname,
                alert.remote_domain,
                port,
                alert.reason,
                ts,
            ],
        )?;
        Ok(AlertOutcome::Created(self.conn.last_insert_rowid()))
    }

    /// Fetches a single alert by ID.
    pub fn get_alert(&self, id: i64) -> StoreResult<Option<Alert>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, kind, severity, status, process_key, process_name, exe_path,
                        signature_status, signer, protocol, remote_ip, remote_hostname,
                        remote_domain, remote_port, reason, first_seen_at, last_seen_at,
                        occurrence_count
                 FROM alerts WHERE id = ?1",
                [id],
                map_alert_row,
            )
            .optional()?;
        match row {
            Some(r) => Ok(Some(r?)),
            None => Ok(None),
        }
    }

    /// Updates an alert's workflow status (`Open`, `Acknowledged`, `Trusted`, `Dismissed`).
    pub fn update_alert_status(&self, id: i64, status: AlertStatus) -> StoreResult<bool> {
        let changed = self.conn.execute(
            "UPDATE alerts SET status = ?1 WHERE id = ?2",
            params![status.as_str(), id],
        )?;
        Ok(changed > 0)
    }

    /// Marks an alert as `Trusted` and adds a corresponding `PromotedFromAlert` baseline rule
    /// honoring `scope` atomically within a single transaction.
    pub fn promote_alert_to_baseline(
        &self,
        alert_id: i64,
        scope: BaselineScope,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<i64>> {
        self.with_savepoint(|store| {
            let Some(alert) = store.get_alert(alert_id)? else {
                return Ok(None);
            };
            store.update_alert_status(alert_id, AlertStatus::Trusted)?;
            let remote_domain = crate::baseline::domain_for_host_and_domain(
                alert.remote_hostname.as_deref(),
                alert.remote_domain.as_deref(),
                scope,
            );
            let rule = NewBaselineRule {
                process_key: alert.process_key.clone(),
                process_name: alert.process_name.clone(),
                protocol: alert.protocol,
                remote_ip: Some(alert.remote_ip.clone()),
                remote_domain,
                remote_port: Some(alert.remote_port),
                source: BaselineSource::PromotedFromAlert,
                notes: Some(format!("Promoted from alert #{alert_id}")),
                created_at: now,
            };
            let rule_id = store.add_baseline_rule(&rule)?;
            Ok(Some(rule_id))
        })
    }

    /// Queries individual logged connection events matching `filter` (newest first).
    pub fn query_connection_events(
        &self,
        filter: &QueryFilter,
    ) -> StoreResult<Vec<ConnectionEvent>> {
        let mut sql = String::from(
            "SELECT id, observed_at, pid, process_key, process_name, exe_path, sha256,
                    signature_status, signer, protocol, local_ip, local_port,
                    remote_ip, remote_hostname, remote_domain, remote_port, state, is_baselined
             FROM connection_events WHERE 1=1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ref proc_q) = filter.process {
            let pat = format!("%{}%", proc_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(process_name) LIKE ? OR LOWER(COALESCE(exe_path, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(ref rem_q) = filter.remote {
            let pat = format!("%{}%", rem_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(remote_ip) LIKE ? OR LOWER(COALESCE(remote_hostname, '')) LIKE ? OR LOWER(COALESCE(remote_domain, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(port) = filter.port {
            sql.push_str(" AND remote_port = ?");
            values.push(i64::from(port).into());
        }
        if let Some(sig) = filter.signature_status {
            sql.push_str(" AND signature_status = ?");
            values.push(sig.as_str().to_string().into());
        }
        if let Some(since) = filter.since {
            sql.push_str(" AND observed_at >= ?");
            values.push(since.to_rfc3339().into());
        }
        if let Some(until) = filter.until {
            sql.push_str(" AND observed_at <= ?");
            values.push(until.to_rfc3339().into());
        }

        sql.push_str(" ORDER BY observed_at DESC, id DESC");
        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push((limit as i64).into());
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Queries aggregated per-process destinations matching `filter` (most recently seen first).
    pub fn query_destinations(&self, filter: &QueryFilter) -> StoreResult<Vec<DestinationRecord>> {
        let mut sql = String::from(
            "SELECT id, process_key, process_name, exe_path, signature_status, signer,
                    protocol, remote_ip, remote_hostname, remote_domain, remote_port,
                    first_seen_at, last_seen_at, hit_count, last_state, is_baselined
             FROM destinations WHERE 1=1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ref proc_q) = filter.process {
            let pat = format!("%{}%", proc_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(process_name) LIKE ? OR LOWER(COALESCE(exe_path, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(ref rem_q) = filter.remote {
            let pat = format!("%{}%", rem_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(remote_ip) LIKE ? OR LOWER(COALESCE(remote_hostname, '')) LIKE ? OR LOWER(COALESCE(remote_domain, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(port) = filter.port {
            sql.push_str(" AND remote_port = ?");
            values.push(i64::from(port).into());
        }
        if let Some(sig) = filter.signature_status {
            sql.push_str(" AND signature_status = ?");
            values.push(sig.as_str().to_string().into());
        }
        if let Some(since) = filter.since {
            sql.push_str(" AND last_seen_at >= ?");
            values.push(since.to_rfc3339().into());
        }
        if let Some(until) = filter.until {
            sql.push_str(" AND last_seen_at <= ?");
            values.push(until.to_rfc3339().into());
        }

        sql.push_str(" ORDER BY last_seen_at DESC, id DESC");
        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push((limit as i64).into());
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_destination_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Queries alerts matching `filter` (open alerts & newest first).
    pub fn query_alerts(&self, filter: &QueryFilter) -> StoreResult<Vec<Alert>> {
        let mut sql = String::from(
            "SELECT id, kind, severity, status, process_key, process_name, exe_path,
                    signature_status, signer, protocol, remote_ip, remote_hostname,
                    remote_domain, remote_port, reason, first_seen_at, last_seen_at,
                    occurrence_count
             FROM alerts WHERE 1=1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if filter.open_alerts_only {
            sql.push_str(" AND status = 'open'");
        }
        if let Some(ref proc_q) = filter.process {
            let pat = format!("%{}%", proc_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(process_name) LIKE ? OR LOWER(COALESCE(exe_path, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(ref rem_q) = filter.remote {
            let pat = format!("%{}%", rem_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(remote_ip) LIKE ? OR LOWER(COALESCE(remote_hostname, '')) LIKE ? OR LOWER(COALESCE(remote_domain, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(port) = filter.port {
            sql.push_str(" AND remote_port = ?");
            values.push(i64::from(port).into());
        }
        if let Some(sig) = filter.signature_status {
            sql.push_str(" AND signature_status = ?");
            values.push(sig.as_str().to_string().into());
        }
        if let Some(since) = filter.since {
            sql.push_str(" AND last_seen_at >= ?");
            values.push(since.to_rfc3339().into());
        }
        if let Some(until) = filter.until {
            sql.push_str(" AND last_seen_at <= ?");
            values.push(until.to_rfc3339().into());
        }

        sql.push_str(
            " ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, last_seen_at DESC, id DESC",
        );
        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push((limit as i64).into());
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_alert_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Queries baseline rules matching `filter`.
    pub fn query_baseline_rules(&self, filter: &QueryFilter) -> StoreResult<Vec<BaselineRule>> {
        let mut sql = String::from(
            "SELECT id, process_key, process_name, protocol, remote_ip, remote_domain,
                    remote_port, source, notes, created_at, last_matched_at, match_count
             FROM baseline_rules WHERE 1=1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ref proc_q) = filter.process {
            let pat = format!("%{}%", proc_q.to_ascii_lowercase());
            sql.push_str(" AND (LOWER(process_name) LIKE ? OR LOWER(process_key) LIKE ?)");
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(ref rem_q) = filter.remote {
            let pat = format!("%{}%", rem_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(COALESCE(remote_ip, '')) LIKE ? OR LOWER(COALESCE(remote_domain, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(port) = filter.port {
            sql.push_str(" AND remote_port = ?");
            values.push(i64::from(port).into());
        }

        sql.push_str(
            " ORDER BY process_name ASC, COALESCE(remote_domain, remote_ip, '') ASC, id ASC",
        );
        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push((limit as i64).into());
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_baseline_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Queries tracked processes matching `filter`.
    pub fn query_processes(&self, filter: &QueryFilter) -> StoreResult<Vec<ProcessRecord>> {
        let mut sql = String::from(
            "SELECT
                p.process_key, p.process_name, p.exe_path, p.sha256,
                p.signature_status, p.signer, p.is_catalog_signed, p.signature_detail,
                p.baselined, p.first_seen_at, p.last_seen_at, p.total_connections,
                (SELECT COUNT(*) FROM destinations d WHERE d.process_key = p.process_key) AS unique_dests,
                (SELECT COUNT(*) FROM alerts a WHERE a.process_key = p.process_key AND a.status = 'open') AS open_alerts
             FROM processes p WHERE 1=1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ref proc_q) = filter.process {
            let pat = format!("%{}%", proc_q.to_ascii_lowercase());
            sql.push_str(
                " AND (LOWER(p.process_name) LIKE ? OR LOWER(COALESCE(p.exe_path, '')) LIKE ?)",
            );
            values.push(pat.clone().into());
            values.push(pat.into());
        }
        if let Some(sig) = filter.signature_status {
            sql.push_str(" AND p.signature_status = ?");
            values.push(sig.as_str().to_string().into());
        }
        if let Some(since) = filter.since {
            sql.push_str(" AND p.last_seen_at >= ?");
            values.push(since.to_rfc3339().into());
        }
        if let Some(until) = filter.until {
            sql.push_str(" AND p.last_seen_at <= ?");
            values.push(until.to_rfc3339().into());
        }

        sql.push_str(" ORDER BY open_alerts DESC, p.last_seen_at DESC");
        if let Some(limit) = filter.limit {
            sql.push_str(" LIMIT ?");
            values.push((limit as i64).into());
        }

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), map_process_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Computes summary statistics across the SQLite ledger.
    pub fn stats(&self) -> StoreResult<LedgerStats> {
        let state = self.baseline_state()?;
        let total_processes: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM processes", [], |r| r.get(0))?;
        let total_destinations: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM destinations", [], |r| r.get(0))?;
        let total_events: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM connection_events", [], |r| r.get(0))?;
        let total_baseline_rules: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM baseline_rules", [], |r| r.get(0))?;
        let open_alerts: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE status = 'open'",
            [],
            |r| r.get(0),
        )?;
        let high_or_critical_open_alerts: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE status = 'open' AND severity IN ('high', 'critical')",
            [],
            |r| r.get(0),
        )?;
        let unsigned_processes: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM processes WHERE signature_status IN ('unsigned', 'invalid', 'signed_untrusted')",
            [],
            |r| r.get(0),
        )?;

        Ok(LedgerStats {
            mode: state.mode,
            learning_ends_at: state.learning_ends_at,
            total_processes: total_processes as u64,
            total_destinations: total_destinations as u64,
            total_events: total_events as u64,
            total_baseline_rules: total_baseline_rules as u64,
            open_alerts: open_alerts as u64,
            high_or_critical_open_alerts: high_or_critical_open_alerts as u64,
            unsigned_processes: unsigned_processes as u64,
        })
    }

    /// Deletes raw `connection_events` older than `cutoff` to keep local storage compact.
    pub fn prune_events_before(&self, cutoff: DateTime<Utc>) -> StoreResult<usize> {
        let deleted = self.conn.execute(
            "DELETE FROM connection_events WHERE observed_at < ?1",
            [cutoff.to_rfc3339()],
        )?;
        Ok(deleted)
    }

    /// Automatic periodic retention pass: atomically prunes raw `connection_events`, resolved
    /// `alerts` (`status != 'open'`), unbaselined `destinations`, and inactive unbaselined
    /// `processes` older than `cutoff` without ever deleting open alerts or baselined process hashes.
    pub fn prune_stale_history(&self, cutoff: DateTime<Utc>) -> StoreResult<PurgeSummary> {
        let cutoff_str = cutoff.to_rfc3339();
        self.with_savepoint(|store| {
            let events_deleted = store.conn.execute(
                "DELETE FROM connection_events WHERE observed_at < ?1",
                [&cutoff_str],
            )?;
            let alerts_deleted = store.conn.execute(
                "DELETE FROM alerts WHERE status != 'open' AND last_seen_at < ?1",
                [&cutoff_str],
            )?;
            let destinations_deleted = store.conn.execute(
                "DELETE FROM destinations WHERE is_baselined = 0 AND last_seen_at < ?1",
                [&cutoff_str],
            )?;
            let processes_deleted = store.conn.execute(
                "DELETE FROM processes
                 WHERE baselined = 0
                   AND last_seen_at < ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM baseline_rules r WHERE r.process_key = processes.process_key
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM alerts a
                       WHERE a.process_key = processes.process_key AND a.status = 'open'
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM destinations d WHERE d.process_key = processes.process_key
                   )",
                [&cutoff_str],
            )?;
            Ok(PurgeSummary {
                events_deleted,
                alerts_deleted,
                destinations_deleted,
                processes_deleted,
            })
        })
    }

    /// Reclaims up to `max_pages` freed pages via `PRAGMA incremental_vacuum` and checkpoints the WAL
    /// passively (`PRAGMA wal_checkpoint(PASSIVE)`). Must be invoked outside an active write savepoint.
    pub fn incremental_reclaim(&self, max_pages: u32) -> StoreResult<()> {
        self.conn.execute_batch(&format!(
            "PRAGMA incremental_vacuum({max_pages}); PRAGMA wal_checkpoint(PASSIVE);"
        ))?;
        Ok(())
    }

    /// Securely purges historical connection events, stale destinations, resolved alerts
    /// (`status != 'open'`, preserving unreviewed open alerts), and inactive unbaselined processes
    /// older than `cutoff` atomically, then truncates the WAL and runs `VACUUM` with `secure_delete=ON`.
    pub fn purge_older_than(&self, cutoff: DateTime<Utc>) -> StoreResult<PurgeSummary> {
        let cutoff_str = cutoff.to_rfc3339();
        let summary = self.with_savepoint(|store| -> StoreResult<PurgeSummary> {
            let events_deleted = store.conn.execute(
                "DELETE FROM connection_events WHERE observed_at < ?1",
                [&cutoff_str],
            )?;
            let alerts_deleted = store.conn.execute(
                "DELETE FROM alerts WHERE status != 'open' AND last_seen_at < ?1",
                [&cutoff_str],
            )?;
            let destinations_deleted = store.conn.execute(
                "DELETE FROM destinations WHERE last_seen_at < ?1",
                [&cutoff_str],
            )?;
            let processes_deleted = store.conn.execute(
                "DELETE FROM processes
                 WHERE baselined = 0
                   AND last_seen_at < ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM baseline_rules r WHERE r.process_key = processes.process_key
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM alerts a
                       WHERE a.process_key = processes.process_key AND a.status = 'open'
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM destinations d WHERE d.process_key = processes.process_key
                   )",
                [&cutoff_str],
            )?;
            Ok(PurgeSummary {
                events_deleted,
                alerts_deleted,
                destinations_deleted,
                processes_deleted,
            })
        })?;
        self.reclaim_deleted_pages()?;
        Ok(summary)
    }

    /// Securely wipes all connection events, alerts, destinations, and unbaselined processes
    /// (preserving baseline rules and baselined process hashes) atomically and reclaims free pages
    /// via WAL truncate + `VACUUM`.
    pub fn purge_all_history(&self) -> StoreResult<PurgeSummary> {
        let summary = self.with_savepoint(|store| -> StoreResult<PurgeSummary> {
            let events_deleted = store.conn.execute("DELETE FROM connection_events", [])?;
            let alerts_deleted = store.conn.execute("DELETE FROM alerts", [])?;
            let destinations_deleted = store.conn.execute("DELETE FROM destinations", [])?;
            let processes_deleted = store.conn.execute(
                "DELETE FROM processes
                 WHERE baselined = 0
                   AND NOT EXISTS (
                       SELECT 1 FROM baseline_rules r WHERE r.process_key = processes.process_key
                   )",
                [],
            )?;
            Ok(PurgeSummary {
                events_deleted,
                alerts_deleted,
                destinations_deleted,
                processes_deleted,
            })
        })?;
        self.reclaim_deleted_pages()?;
        Ok(summary)
    }

    fn reclaim_deleted_pages(&self) -> StoreResult<()> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }
}

/// Counts of historical ledger rows removed by a secure purge or retention operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeSummary {
    pub events_deleted: usize,
    pub alerts_deleted: usize,
    pub destinations_deleted: usize,
    pub processes_deleted: usize,
}

fn parse_ts(s: &str) -> StoreResult<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc))
}

fn map_process_row(row: &Row<'_>) -> rusqlite::Result<StoreResult<ProcessRecord>> {
    let process_key: String = row.get(0)?;
    let process_name: String = row.get(1)?;
    let exe_path: Option<String> = row.get(2)?;
    let sha256: Option<String> = row.get(3)?;
    let sig_str: String = row.get(4)?;
    let signer: Option<String> = row.get(5)?;
    let is_catalog: i64 = row.get(6)?;
    let signature_detail: Option<String> = row.get(7)?;
    let baselined: i64 = row.get(8)?;
    let first_str: String = row.get(9)?;
    let last_str: String = row.get(10)?;
    let total_connections: i64 = row.get(11)?;
    let unique_destinations: i64 = row.get(12)?;
    let open_alerts: i64 = row.get(13)?;

    Ok((|| {
        Ok(ProcessRecord {
            process_key,
            process_name,
            exe_path,
            sha256,
            signature_status: SignatureStatus::from_str(&sig_str).map_err(StoreError::ParseEnum)?,
            signer,
            is_catalog_signed: is_catalog != 0,
            signature_detail,
            baselined: baselined != 0,
            first_seen_at: parse_ts(&first_str)?,
            last_seen_at: parse_ts(&last_str)?,
            total_connections: total_connections as u64,
            unique_destinations: unique_destinations as u64,
            open_alerts: open_alerts as u64,
        })
    })())
}

fn map_destination_row(row: &Row<'_>) -> rusqlite::Result<StoreResult<DestinationRecord>> {
    let id: i64 = row.get(0)?;
    let process_key: String = row.get(1)?;
    let process_name: String = row.get(2)?;
    let exe_path: Option<String> = row.get(3)?;
    let sig_str: String = row.get(4)?;
    let signer: Option<String> = row.get(5)?;
    let proto_str: String = row.get(6)?;
    let remote_ip: String = row.get(7)?;
    let remote_hostname: Option<String> = row.get(8)?;
    let remote_domain: Option<String> = row.get(9)?;
    let remote_port: i64 = row.get(10)?;
    let first_str: String = row.get(11)?;
    let last_str: String = row.get(12)?;
    let hit_count: i64 = row.get(13)?;
    let state_str: String = row.get(14)?;
    let is_baselined: i64 = row.get(15)?;

    Ok((|| {
        Ok(DestinationRecord {
            id,
            process_key,
            process_name,
            exe_path,
            signature_status: SignatureStatus::from_str(&sig_str).map_err(StoreError::ParseEnum)?,
            signer,
            protocol: Protocol::from_str(&proto_str).map_err(StoreError::ParseEnum)?,
            remote_ip,
            remote_hostname,
            remote_domain,
            remote_port: remote_port as u16,
            first_seen_at: parse_ts(&first_str)?,
            last_seen_at: parse_ts(&last_str)?,
            hit_count: hit_count as u64,
            last_state: ConnectionState::from_str(&state_str).map_err(StoreError::ParseEnum)?,
            is_baselined: is_baselined != 0,
        })
    })())
}

fn map_event_row(row: &Row<'_>) -> rusqlite::Result<StoreResult<ConnectionEvent>> {
    let id: i64 = row.get(0)?;
    let obs_str: String = row.get(1)?;
    let pid: i64 = row.get(2)?;
    let process_key: String = row.get(3)?;
    let process_name: String = row.get(4)?;
    let exe_path: Option<String> = row.get(5)?;
    let sha256: Option<String> = row.get(6)?;
    let sig_str: String = row.get(7)?;
    let signer: Option<String> = row.get(8)?;
    let proto_str: String = row.get(9)?;
    let local_ip: String = row.get(10)?;
    let local_port: i64 = row.get(11)?;
    let remote_ip: String = row.get(12)?;
    let remote_hostname: Option<String> = row.get(13)?;
    let remote_domain: Option<String> = row.get(14)?;
    let remote_port: i64 = row.get(15)?;
    let state_str: String = row.get(16)?;
    let is_baselined: i64 = row.get(17)?;

    Ok((|| {
        Ok(ConnectionEvent {
            id,
            observed_at: parse_ts(&obs_str)?,
            pid: pid as u32,
            process_key,
            process_name,
            exe_path,
            sha256,
            signature_status: SignatureStatus::from_str(&sig_str).map_err(StoreError::ParseEnum)?,
            signer,
            protocol: Protocol::from_str(&proto_str).map_err(StoreError::ParseEnum)?,
            local_ip,
            local_port: local_port as u16,
            remote_ip,
            remote_hostname,
            remote_domain,
            remote_port: remote_port as u16,
            state: ConnectionState::from_str(&state_str).map_err(StoreError::ParseEnum)?,
            is_baselined: is_baselined != 0,
        })
    })())
}

fn map_baseline_row(row: &Row<'_>) -> rusqlite::Result<StoreResult<BaselineRule>> {
    let id: i64 = row.get(0)?;
    let process_key: String = row.get(1)?;
    let process_name: String = row.get(2)?;
    let proto_str: String = row.get(3)?;
    let remote_ip: Option<String> = row.get(4)?;
    let remote_domain: Option<String> = row.get(5)?;
    let remote_port: Option<i64> = row.get(6)?;
    let source_str: String = row.get(7)?;
    let notes: Option<String> = row.get(8)?;
    let created_str: String = row.get(9)?;
    let matched_str: Option<String> = row.get(10)?;
    let match_count: i64 = row.get(11)?;

    Ok((|| {
        let last_matched_at = match matched_str {
            Some(s) if !s.is_empty() => Some(parse_ts(&s)?),
            _ => None,
        };
        Ok(BaselineRule {
            id,
            process_key,
            process_name,
            protocol: Protocol::from_str(&proto_str).map_err(StoreError::ParseEnum)?,
            remote_ip,
            remote_domain,
            remote_port: remote_port.map(|p| p as u16),
            source: BaselineSource::from_str(&source_str).map_err(StoreError::ParseEnum)?,
            notes,
            created_at: parse_ts(&created_str)?,
            last_matched_at,
            match_count: match_count as u64,
        })
    })())
}

fn map_alert_row(row: &Row<'_>) -> rusqlite::Result<StoreResult<Alert>> {
    let id: i64 = row.get(0)?;
    let kind_str: String = row.get(1)?;
    let sev_str: String = row.get(2)?;
    let status_str: String = row.get(3)?;
    let process_key: String = row.get(4)?;
    let process_name: String = row.get(5)?;
    let exe_path: Option<String> = row.get(6)?;
    let sig_str: String = row.get(7)?;
    let signer: Option<String> = row.get(8)?;
    let proto_str: String = row.get(9)?;
    let remote_ip: String = row.get(10)?;
    let remote_hostname: Option<String> = row.get(11)?;
    let remote_domain: Option<String> = row.get(12)?;
    let remote_port: i64 = row.get(13)?;
    let reason: String = row.get(14)?;
    let first_str: String = row.get(15)?;
    let last_str: String = row.get(16)?;
    let occurrence_count: i64 = row.get(17)?;

    Ok((|| {
        Ok(Alert {
            id,
            kind: AlertKind::from_str(&kind_str).map_err(StoreError::ParseEnum)?,
            severity: AlertSeverity::from_str(&sev_str).map_err(StoreError::ParseEnum)?,
            status: AlertStatus::from_str(&status_str).map_err(StoreError::ParseEnum)?,
            process_key,
            process_name,
            exe_path,
            signature_status: SignatureStatus::from_str(&sig_str).map_err(StoreError::ParseEnum)?,
            signer,
            protocol: Protocol::from_str(&proto_str).map_err(StoreError::ParseEnum)?,
            remote_ip,
            remote_hostname,
            remote_domain,
            remote_port: remote_port as u16,
            reason,
            first_seen_at: parse_ts(&first_str)?,
            last_seen_at: parse_ts(&last_str)?,
            occurrence_count: occurrence_count as u64,
        })
    })())
}

fn restrict_db_permissions(path: &Path) -> StoreResult<()> {
    if path.exists() {
        crate::platform::restrict_path_owner_only(path, false)?;
    }
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() {
            crate::platform::restrict_path_owner_only(&sidecar_path, false)?;
        }
    }
    Ok(())
}
