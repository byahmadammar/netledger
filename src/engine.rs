//! Polling & active-session diffing orchestrator.
//!
//! Coordinates the read-only `ConnectionCollector`, `ProcessInspector`, `CachedDnsResolver`,
//! `Store`, and baseline engine while tracking live socket lifecycles so long-lived TCP
//! connections are logged cleanly without duplicating event rows on every poll tick.

use crate::baseline::{evaluate_and_record, lock_baseline, start_learning};
use crate::config::Config;
use crate::dns::CachedDnsResolver;
use crate::model::{
    ConnectionState, ObservedConnection, OperatingMode, SignatureStatus, SocketTuple,
};
use crate::platform::{ConnectionCollector, PlatformError, ProcessInspector};
use crate::store::{AlertOutcome, Store, StoreError};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use thiserror::Error;

/// Errors emitted by the NetLedger polling engine.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("platform collector error: {0}")]
    Platform(#[from] PlatformError),
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
}

pub type EngineResult<T> = Result<T, EngineError>;

/// Live connection snapshot entry displayed in the TUI Live Connections tab.
#[derive(Debug, Clone)]
pub struct LiveConnection {
    pub observation: ObservedConnection,
    pub is_baselined: bool,
    pub has_alert: bool,
    pub first_seen_in_session: DateTime<Utc>,
    pub poll_hits: u64,
}

/// Summary returned after each `poll_once` cycle.
#[derive(Debug, Clone)]
pub struct PollReport {
    pub observed_at: DateTime<Utc>,
    pub mode: OperatingMode,
    pub active_connections: Vec<LiveConnection>,
    pub new_sessions: usize,
    pub closed_sessions: usize,
    pub new_alert_ids: Vec<i64>,
    pub auto_locked_baseline: bool,
}

#[derive(Debug, Clone)]
struct TrackedSession {
    last_state: ConnectionState,
    first_seen_at: DateTime<Utc>,
    last_persisted_at: DateTime<Utc>,
    poll_hits: u64,
    is_baselined: bool,
    has_alert: bool,
}

/// Core NetLedger polling and ingestion engine.
#[derive(Debug)]
pub struct Engine {
    config: Config,
    store: Store,
    collector: Box<dyn ConnectionCollector>,
    inspector: Box<dyn ProcessInspector>,
    dns: CachedDnsResolver,
    active_sessions: HashMap<SocketTuple, TrackedSession>,
    last_prune_at: Option<DateTime<Utc>>,
}

impl Engine {
    pub fn new(
        config: Config,
        store: Store,
        collector: Box<dyn ConnectionCollector>,
        inspector: Box<dyn ProcessInspector>,
        dns: CachedDnsResolver,
    ) -> Self {
        Self {
            config,
            store,
            collector,
            inspector,
            dns,
            active_sessions: HashMap::new(),
            last_prune_at: None,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn backend_name(&self) -> &'static str {
        self.collector.backend_name()
    }

    /// Locks the baseline immediately (switches to `Monitoring` mode).
    pub fn lock_baseline_now(&self) -> EngineResult<()> {
        lock_baseline(&self.store, Utc::now())?;
        Ok(())
    }

    /// Re-enters `Learning` mode for `duration`.
    pub fn start_learning_for(&self, duration: Duration) -> EngineResult<()> {
        start_learning(&self.store, Utc::now(), duration)?;
        Ok(())
    }

    /// Runs a single read-only poll cycle using `Utc::now()` as the timestamp.
    pub fn poll_once(&mut self) -> EngineResult<PollReport> {
        self.poll_at(Utc::now())
    }

    /// Runs a single read-only poll cycle at an explicit timestamp `now` (ideal for tests).
    pub fn poll_at(&mut self, now: DateTime<Utc>) -> EngineResult<PollReport> {
        let raw_conns = self.collector.collect_outbound(&self.config)?;

        // Inspect each unique PID and resolve DNS before opening a SQLite write transaction
        // so slow OS/network calls never hold database locks.
        let mut pid_cache = HashMap::new();
        for raw in &raw_conns {
            pid_cache
                .entry(raw.pid)
                .or_insert_with(|| self.inspector.inspect(raw.pid));
        }

        let mut prepared: Vec<(SocketTuple, ObservedConnection)> =
            Vec::with_capacity(raw_conns.len());
        for raw in raw_conns {
            let tuple = SocketTuple::from(&raw);
            let proc_info = pid_cache
                .get(&raw.pid)
                .cloned()
                .unwrap_or_else(|| self.inspector.inspect(raw.pid));
            let resolved = self.dns.resolve(raw.remote_ip);

            let obs = ObservedConnection {
                observed_at: now,
                pid: raw.pid,
                process_key: proc_info.process_key(),
                process_name: proc_info.name,
                exe_path: proc_info.exe_path,
                sha256: proc_info.sha256,
                signature_status: proc_info.signature.status,
                signer: proc_info.signature.signer,
                is_catalog_signed: proc_info.signature.is_catalog_signed,
                signature_detail: proc_info.signature.detail,
                protocol: raw.protocol,
                local_ip: raw.local_ip,
                local_port: raw.local_port,
                remote_ip: raw.remote_ip,
                remote_hostname: resolved.hostname,
                remote_domain: resolved.domain,
                remote_port: raw.remote_port,
                state: raw.state,
            };
            prepared.push((tuple, obs));
        }

        // Stage session mutations and execute all DB writes for this poll tick atomically so a
        // mid-tick DB error or crash cannot leave partial rows or desynchronized RAM state.
        let mut staged_sessions = self.active_sessions.clone();
        let mut staged_last_prune_at = self.last_prune_at;
        let config = &self.config;

        let (
            mut active_connections,
            new_sessions,
            closed_sessions,
            new_alert_ids,
            auto_locked_baseline,
            mode,
        ) = self.store.with_savepoint(|store| -> EngineResult<_> {
            let mut seen_tuples: HashSet<SocketTuple> = HashSet::with_capacity(prepared.len());
            let mut active_connections = Vec::with_capacity(prepared.len());
            let mut new_sessions = 0usize;
            let mut new_alert_ids = Vec::new();
            let mut auto_locked_baseline = false;

            for (tuple, obs) in prepared {
                seen_tuples.insert(tuple.clone());

                let (should_eval, record_event, first_seen, poll_hits) =
                    if let Some(session) = staged_sessions.get_mut(&tuple) {
                        session.poll_hits = session.poll_hits.saturating_add(1);
                        let state_changed = session.last_state != obs.state;
                        let stale_refresh = now
                            .signed_duration_since(session.last_persisted_at)
                            .num_seconds()
                            >= 30;
                        session.last_state = obs.state;
                        if state_changed || stale_refresh {
                            session.last_persisted_at = now;
                            (
                                true,
                                state_changed,
                                session.first_seen_at,
                                session.poll_hits,
                            )
                        } else {
                            (false, false, session.first_seen_at, session.poll_hits)
                        }
                    } else {
                        new_sessions += 1;
                        staged_sessions.insert(
                            tuple.clone(),
                            TrackedSession {
                                last_state: obs.state,
                                first_seen_at: now,
                                last_persisted_at: now,
                                poll_hits: 1,
                                is_baselined: false,
                                has_alert: false,
                            },
                        );
                        (true, true, now, 1)
                    };

                let (is_baselined, has_alert) = if should_eval {
                    let outcome = evaluate_and_record(store, config, &obs, record_event)?;
                    if outcome.auto_locked {
                        auto_locked_baseline = true;
                    }
                    let mut raised_any = false;
                    for alert_out in outcome.alerts {
                        raised_any = true;
                        if let AlertOutcome::Created(id) = alert_out {
                            new_alert_ids.push(id);
                        }
                    }
                    if let Some(session) = staged_sessions.get_mut(&tuple) {
                        session.is_baselined = outcome.is_baselined;
                        session.has_alert = raised_any || !outcome.is_baselined;
                    }
                    (outcome.is_baselined, raised_any || !outcome.is_baselined)
                } else if let Some(session) = staged_sessions.get(&tuple) {
                    (session.is_baselined, session.has_alert)
                } else {
                    (false, false)
                };

                active_connections.push(LiveConnection {
                    observation: obs,
                    is_baselined,
                    has_alert,
                    first_seen_in_session: first_seen,
                    poll_hits,
                });
            }

            // Remove sockets that disappeared since the previous snapshot.
            let before = staged_sessions.len();
            staged_sessions.retain(|k, _| seen_tuples.contains(k));
            let closed_sessions = before.saturating_sub(staged_sessions.len());

            if let Some(days) = config.retention_days {
                let due = staged_last_prune_at
                    .is_none_or(|prev| now.signed_duration_since(prev).num_hours() >= 6);
                if due {
                    let cutoff = now - chrono::Duration::days(i64::from(days));
                    let _ = store.prune_events_before(cutoff)?;
                    staged_last_prune_at = Some(now);
                }
            }

            let mode = store.baseline_state()?.mode;
            Ok((
                active_connections,
                new_sessions,
                closed_sessions,
                new_alert_ids,
                auto_locked_baseline,
                mode,
            ))
        })?;

        self.active_sessions = staged_sessions;
        self.last_prune_at = staged_last_prune_at;

        // Sort live connections: unbaselined/alerted first, then suspicious signatures, then name.
        active_connections.sort_by(|a, b| {
            b.has_alert
                .cmp(&a.has_alert)
                .then_with(|| a.is_baselined.cmp(&b.is_baselined))
                .then_with(|| {
                    sig_sort_priority(a.observation.signature_status)
                        .cmp(&sig_sort_priority(b.observation.signature_status))
                })
                .then_with(|| a.observation.process_name.cmp(&b.observation.process_name))
                .then_with(|| a.observation.remote_ip.cmp(&b.observation.remote_ip))
                .then_with(|| a.observation.remote_port.cmp(&b.observation.remote_port))
        });

        Ok(PollReport {
            observed_at: now,
            mode,
            active_connections,
            new_sessions,
            closed_sessions,
            new_alert_ids,
            auto_locked_baseline,
        })
    }
}

const fn sig_sort_priority(status: SignatureStatus) -> u8 {
    match status {
        SignatureStatus::Invalid => 0,
        SignatureStatus::SignedUntrusted => 1,
        SignatureStatus::Unsigned => 2,
        SignatureStatus::Unknown => 3,
        SignatureStatus::AccessDenied => 4,
        SignatureStatus::SignedTrusted => 5,
    }
}
