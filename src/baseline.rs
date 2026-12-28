//! Baseline learning and anomaly detection engine.
//!
//! Responsibilities:
//! - Manages `Learning` -> `Monitoring` lifecycle (automatic expiry or manual lock/resume).
//! - Automatically teaches per-process destination rules during learning mode.
//! - Evaluates outbound connections in monitoring mode and emits deduplicated alerts for:
//!   - Unfamiliar destination IP/domain (`NewDestination`)
//!   - Unfamiliar port on an otherwise known destination (`NewPort`)
//!   - Previously unseen process (`NewProcess`)
//!   - Unsigned binaries (`UnsignedBinary`)
//!   - Tampered / revoked / untrusted Authenticode signatures (`InvalidSignature`)
//!   - Executable SHA-256 hash change or signature degradation (`BinaryChanged`)

use crate::config::Config;
use crate::model::{
    AlertKind, AlertSeverity, BaselineScope, BaselineSource, BaselineState, ObservedConnection,
    OperatingMode, Protocol, SignatureStatus,
};
use crate::store::{AlertOutcome, NewAlert, NewBaselineRule, Store, StoreResult};
use chrono::{DateTime, Utc};
use std::time::Duration;

/// Outcome of evaluating one outbound connection observation against the baseline.
#[derive(Debug, Clone)]
pub struct EvaluationOutcome {
    pub mode: OperatingMode,
    pub is_baselined: bool,
    pub matched_rule_id: Option<i64>,
    pub alerts: Vec<AlertOutcome>,
    pub auto_locked: bool,
}

/// Evaluates `obs` against the persisted baseline in `store`, records/updates process,
/// destination, and audit event tables, and emits deduplicated alerts when anomalies occur.
pub fn evaluate_and_record(
    store: &Store,
    config: &Config,
    obs: &ObservedConnection,
    record_event: bool,
) -> StoreResult<EvaluationOutcome> {
    store.with_savepoint(|store| evaluate_and_record_inner(store, config, obs, record_event))
}

/// Prefix used for synthetic process keys when OS socket/process timestamps indicate PID reuse.
pub const RECYCLED_PID_KEY_PREFIX: &str = "name:exited-pid:";

fn evaluate_and_record_inner(
    store: &Store,
    config: &Config,
    obs: &ObservedConnection,
    record_event: bool,
) -> StoreResult<EvaluationOutcome> {
    let mut state = store.baseline_state()?;
    let mut auto_locked = false;

    // Automatically transition from Learning -> Monitoring once the learning window elapses.
    if state.mode == OperatingMode::Learning {
        if let Some(ends_at) = state.learning_ends_at {
            if obs.observed_at >= ends_at {
                state.mode = OperatingMode::Monitoring;
                state.locked_at = Some(obs.observed_at);
                store.set_baseline_state(&state)?;
                auto_locked = true;
            }
        }
    }

    let is_recycled_pid = obs.process_key.starts_with(RECYCLED_PID_KEY_PREFIX);
    let prior_process = store.get_process(&obs.process_key)?;
    let process_was_baselined = prior_process.as_ref().is_some_and(|p| p.baselined);
    let mut alerts = Vec::new();

    // 1. Detect binary tampering / hash drift / signature regression for baselined processes.
    if let Some(ref prior) = prior_process {
        if prior.baselined {
            let hash_changed = match (&prior.sha256, &obs.sha256) {
                (Some(prev), Some(curr)) => prev != curr,
                _ => false,
            };
            let sig_degraded = prior.signature_status.is_trusted()
                && !obs.signature_status.is_trusted()
                && obs.signature_status != SignatureStatus::Unknown
                && obs.signature_status != SignatureStatus::AccessDenied;

            if hash_changed || sig_degraded {
                let severity = if sig_degraded || obs.signature_status.is_invalid_or_untrusted() {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::High
                };
                let reason = if hash_changed && sig_degraded {
                    format!(
                        "Executable SHA-256 changed and signature degraded from {} to {}",
                        prior.signature_status.short_badge(),
                        obs.signature_status.short_badge()
                    )
                } else if sig_degraded {
                    format!(
                        "Binary signature degraded from {} to {}",
                        prior.signature_status.short_badge(),
                        obs.signature_status.short_badge()
                    )
                } else {
                    "Executable SHA-256 changed compared to baselined binary".to_string()
                };
                let outcome = store.record_or_bump_alert(
                    &build_alert(obs, AlertKind::BinaryChanged, severity, reason),
                    config.alert_cooldown,
                )?;
                alerts.push(outcome);
            }
        }
    }

    // 2. Always alert on invalid/revoked/untrusted Authenticode signatures when configured.
    if obs.signature_status.is_invalid_or_untrusted()
        && (state.mode == OperatingMode::Monitoring || config.alert_on_invalid_sig_during_learning)
    {
        let severity = if obs.signature_status == SignatureStatus::Invalid {
            AlertSeverity::Critical
        } else {
            AlertSeverity::High
        };
        let detail = obs
            .signature_detail
            .as_deref()
            .unwrap_or("Authenticode verification failed");
        let reason = format!(
            "Process {} has {} signature ({detail})",
            obs.process_name,
            obs.signature_status.short_badge()
        );
        let outcome = store.record_or_bump_alert(
            &build_alert(obs, AlertKind::InvalidSignature, severity, reason),
            config.alert_cooldown,
        )?;
        alerts.push(outcome);
    }

    // 3. Mode-specific learning vs monitoring evaluation.
    let (is_baselined, matched_rule_id) = match state.mode {
        OperatingMode::Learning => {
            if is_recycled_pid {
                // Never auto-baseline a socket whose owning PID exited and was recycled before inspection.
                (false, None)
            } else {
                let domain_for_rule = domain_for_scope(obs, config.baseline_scope);
                let rule = NewBaselineRule {
                    process_key: obs.process_key.clone(),
                    process_name: obs.process_name.clone(),
                    protocol: obs.protocol,
                    remote_ip: Some(obs.remote_ip.to_string()),
                    remote_domain: domain_for_rule,
                    remote_port: Some(obs.remote_port),
                    source: BaselineSource::Learned,
                    notes: None,
                    created_at: obs.observed_at,
                };
                let rule_id = store.add_baseline_rule(&rule)?;
                store.touch_baseline_rule(rule_id, obs.observed_at)?;
                (true, Some(rule_id))
            }
        }
        OperatingMode::Monitoring => {
            if let Some(rule_id) = store.find_matching_baseline_rule(obs, config.baseline_scope)? {
                store.touch_baseline_rule(rule_id, obs.observed_at)?;
                (true, Some(rule_id))
            } else {
                // Destination is unfamiliar — determine exact anomaly class & severity.
                let dest_label = format_dest(obs);
                if !process_was_baselined {
                    let severity = if obs.signature_status == SignatureStatus::Unsigned
                        || obs.signature_status.is_invalid_or_untrusted()
                    {
                        AlertSeverity::High
                    } else {
                        AlertSeverity::Medium
                    };
                    let reason = format!(
                        "Unbaselined process {} ({}) initiated outbound connection to {dest_label}",
                        obs.process_name,
                        obs.signature_status.short_badge()
                    );
                    alerts.push(store.record_or_bump_alert(
                        &build_alert(obs, AlertKind::NewProcess, severity, reason),
                        config.alert_cooldown,
                    )?);
                } else if store.has_baselined_destination_any_port(obs, config.baseline_scope)? {
                    let severity = if obs.signature_status == SignatureStatus::Unsigned
                        || !is_common_web_port(obs.remote_port)
                    {
                        AlertSeverity::High
                    } else {
                        AlertSeverity::Medium
                    };
                    let reason = format!(
                        "Process {} connected to known destination on unfamiliar port :{}",
                        obs.process_name, obs.remote_port
                    );
                    alerts.push(store.record_or_bump_alert(
                        &build_alert(obs, AlertKind::NewPort, severity, reason),
                        config.alert_cooldown,
                    )?);
                } else {
                    let severity = if obs.signature_status == SignatureStatus::Unsigned
                        || !is_common_web_port(obs.remote_port)
                    {
                        AlertSeverity::High
                    } else {
                        AlertSeverity::Medium
                    };
                    let reason = format!(
                        "Process {} connected to unfamiliar outbound destination {dest_label}",
                        obs.process_name
                    );
                    alerts.push(store.record_or_bump_alert(
                        &build_alert(obs, AlertKind::NewDestination, severity, reason),
                        config.alert_cooldown,
                    )?);
                }

                // Additionally flag unsigned binaries initiating unfamiliar connections.
                if config.alert_on_unsigned && obs.signature_status == SignatureStatus::Unsigned {
                    let reason = format!(
                        "Unsigned binary {} initiated outbound connection to {dest_label}",
                        obs.process_name
                    );
                    alerts.push(store.record_or_bump_alert(
                        &build_alert(obs, AlertKind::UnsignedBinary, AlertSeverity::High, reason),
                        config.alert_cooldown,
                    )?);
                }

                (false, None)
            }
        }
    };

    // 4. Persist process, aggregated destination, and (for new sessions) connection event.
    let mark_proc_baselined = state.mode == OperatingMode::Learning && !is_recycled_pid;
    store.upsert_process(obs, mark_proc_baselined, record_event)?;
    store.upsert_destination(obs, is_baselined, record_event)?;
    if record_event {
        store.insert_connection_event(obs, is_baselined)?;
    }

    Ok(EvaluationOutcome {
        mode: state.mode,
        is_baselined,
        matched_rule_id,
        alerts,
        auto_locked,
    })
}

/// Explicitly locks the baseline and transitions into `Monitoring` mode immediately.
pub fn lock_baseline(store: &Store, now: DateTime<Utc>) -> StoreResult<BaselineState> {
    let mut state = store.baseline_state()?;
    state.mode = OperatingMode::Monitoring;
    state.locked_at = Some(now);
    state.learning_ends_at = None;
    store.set_baseline_state(&state)?;
    Ok(state)
}

/// Switches into `Learning` mode for `duration` (preserving all existing baseline rules).
pub fn start_learning(
    store: &Store,
    now: DateTime<Utc>,
    duration: Duration,
) -> StoreResult<BaselineState> {
    let ends_at = if duration.is_zero() {
        None
    } else {
        Some(
            now + chrono::Duration::from_std(duration)
                .unwrap_or_else(|_| chrono::Duration::hours(24)),
        )
    };
    let state = BaselineState {
        mode: OperatingMode::Learning,
        learning_started_at: now,
        learning_ends_at: ends_at,
        locked_at: None,
    };
    store.set_baseline_state(&state)?;
    Ok(state)
}

/// Manually adds a trusted baseline rule for a process and remote IP or domain.
#[allow(clippy::too_many_arguments)]
pub fn trust_manual_destination(
    store: &Store,
    process_key: String,
    process_name: String,
    protocol: Protocol,
    remote_ip: Option<String>,
    remote_domain: Option<String>,
    remote_port: Option<u16>,
    notes: Option<String>,
    now: DateTime<Utc>,
) -> StoreResult<i64> {
    let rule = NewBaselineRule {
        process_key,
        process_name,
        protocol,
        remote_ip,
        remote_domain,
        remote_port,
        source: BaselineSource::Manual,
        notes,
        created_at: now,
    };
    store.add_baseline_rule(&rule)
}

/// Computes the `remote_domain` value to store in a baseline rule for `(remote_hostname, remote_domain)`
/// under `scope`, rejecting any unverified PTR hostnames and enforcing multi-tenant cloud deny-collapse rules.
pub fn domain_for_host_and_domain(
    remote_hostname: Option<&str>,
    remote_domain: Option<&str>,
    scope: BaselineScope,
) -> Option<String> {
    let verified_host = remote_hostname
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| crate::dns::is_verified_dns_hostname(h));
    let verified_domain = remote_domain
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| crate::dns::is_verified_dns_hostname(d))
        .and_then(|d| crate::model::extract_registrable_domain(&d));

    match scope {
        BaselineScope::ExactIpPort => None,
        BaselineScope::HostOrIpPort => verified_host,
        BaselineScope::DomainOrIpPort => verified_host
            .as_deref()
            .and_then(crate::model::extract_registrable_domain)
            .or(verified_domain)
            .or(verified_host),
    }
}

/// Computes the `remote_domain` value to store in a baseline rule for `obs` under `scope`.
pub fn domain_for_scope(obs: &ObservedConnection, scope: BaselineScope) -> Option<String> {
    domain_for_host_and_domain(
        obs.remote_hostname.as_deref(),
        obs.remote_domain.as_deref(),
        scope,
    )
}

fn format_dest(obs: &ObservedConnection) -> String {
    match obs.remote_hostname.as_deref() {
        Some(host) => format!("{host} ({}:{})", obs.remote_ip, obs.remote_port),
        None => format!("{}:{}", obs.remote_ip, obs.remote_port),
    }
}

const fn is_common_web_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 53 | 123 | 993 | 587)
}

fn build_alert(
    obs: &ObservedConnection,
    kind: AlertKind,
    severity: AlertSeverity,
    reason: String,
) -> NewAlert {
    NewAlert {
        kind,
        severity,
        process_key: obs.process_key.clone(),
        process_name: obs.process_name.clone(),
        exe_path: obs.exe_path.clone(),
        signature_status: obs.signature_status,
        signer: obs.signer.clone(),
        protocol: obs.protocol,
        remote_ip: obs.remote_ip.to_string(),
        remote_hostname: obs.remote_hostname.clone(),
        remote_domain: obs.remote_domain.clone(),
        remote_port: obs.remote_port,
        reason,
        observed_at: obs.observed_at,
    }
}
