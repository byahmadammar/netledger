use chrono::{Duration as ChronoDuration, Utc};
use netledger::model::{
    AlertKind, AlertSeverity, AlertStatus, BaselineScope, BaselineSource, ConnectionState,
    ObservedConnection, OperatingMode, Protocol, QueryFilter, SignatureStatus,
};
use netledger::store::{AlertOutcome, NewAlert, NewBaselineRule, Store};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

fn sample_obs(
    proc_name: &str,
    exe_path: &str,
    remote_ip: [u8; 4],
    hostname: Option<&str>,
    domain: Option<&str>,
    port: u16,
    sig: SignatureStatus,
) -> ObservedConnection {
    ObservedConnection {
        observed_at: Utc::now(),
        pid: 4242,
        process_key: exe_path.to_ascii_lowercase(),
        process_name: proc_name.to_string(),
        exe_path: Some(exe_path.to_string()),
        sha256: Some("aa".repeat(32)),
        signature_status: sig,
        signer: Some("Example Corp".to_string()),
        is_catalog_signed: false,
        signature_detail: None,
        protocol: Protocol::Tcp4,
        local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        local_port: 54000,
        remote_ip: IpAddr::V4(Ipv4Addr::from(remote_ip)),
        remote_hostname: hostname.map(str::to_string),
        remote_domain: domain.map(str::to_string),
        remote_port: port,
        state: ConnectionState::Established,
    }
}

#[test]
fn sqlite_persists_across_reopen_and_filters_accurately() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("nested/netledger.db");

    {
        let store = Store::open(&db_path, Duration::from_secs(3600)).unwrap();
        assert_eq!(
            store.baseline_state().unwrap().mode,
            OperatingMode::Learning
        );

        let obs1 = sample_obs(
            "Code.exe",
            r"C:\Apps\VSCode\Code.exe",
            [140, 82, 121, 4],
            Some("api.github.com"),
            Some("github.com"),
            443,
            SignatureStatus::SignedTrusted,
        );
        let obs2 = sample_obs(
            "sketchy.exe",
            r"C:\Temp\sketchy.exe",
            [198, 51, 100, 9],
            None,
            None,
            8443,
            SignatureStatus::Unsigned,
        );

        store.upsert_process(&obs1, true, true).unwrap();
        store.upsert_destination(&obs1, true, true).unwrap();
        store.insert_connection_event(&obs1, true).unwrap();

        store.upsert_process(&obs2, false, true).unwrap();
        store.upsert_destination(&obs2, false, true).unwrap();
        store.insert_connection_event(&obs2, false).unwrap();
    }

    // Reopen database and verify WAL persistence and filtered queries.
    let store = Store::open(&db_path, Duration::from_secs(3600)).unwrap();
    let stats = store.stats().unwrap();
    assert_eq!(stats.total_processes, 2);
    assert_eq!(stats.total_destinations, 2);
    assert_eq!(stats.total_events, 2);
    assert_eq!(stats.unsigned_processes, 1);

    let unsigned_only = store
        .query_connection_events(&QueryFilter {
            signature_status: Some(SignatureStatus::Unsigned),
            ..QueryFilter::default()
        })
        .unwrap();
    assert_eq!(unsigned_only.len(), 1);
    assert_eq!(unsigned_only[0].process_name, "sketchy.exe");

    let by_domain = store
        .query_destinations(&QueryFilter {
            remote: Some("github.com".to_string()),
            port: Some(443),
            ..QueryFilter::default()
        })
        .unwrap();
    assert_eq!(by_domain.len(), 1);
    assert_eq!(by_domain[0].process_name, "Code.exe");
}

#[test]
fn baseline_matching_respects_scopes_and_idempotency() {
    let mut store = Store::open_in_memory(Duration::from_secs(3600)).unwrap();
    let now = Utc::now();

    let rule = NewBaselineRule {
        process_key: r"c:\apps\code.exe".to_string(),
        process_name: "Code.exe".to_string(),
        protocol: Protocol::Tcp4,
        remote_ip: Some("140.82.121.4".to_string()),
        remote_domain: Some("github.com".to_string()),
        remote_port: Some(443),
        source: BaselineSource::Learned,
        notes: None,
        created_at: now,
    };

    let id1 = store.add_baseline_rule(&rule).unwrap();
    let id2 = store.add_baseline_rule(&rule).unwrap();
    assert_eq!(id1, id2, "duplicate baseline rules must be idempotent");

    // Different CDN IP resolving to same registrable domain `github.com`
    let rotated = sample_obs(
        "Code.exe",
        r"C:\Apps\Code.exe",
        [140, 82, 121, 99],
        Some("edge-99.github.com"),
        Some("github.com"),
        443,
        SignatureStatus::SignedTrusted,
    );

    assert_eq!(
        store
            .find_matching_baseline_rule(&rotated, BaselineScope::ExactIpPort)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .find_matching_baseline_rule(&rotated, BaselineScope::HostOrIpPort)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .find_matching_baseline_rule(&rotated, BaselineScope::DomainOrIpPort)
            .unwrap(),
        Some(id1)
    );

    // Same IP/domain but different port does not match port-specific rule,
    // yet `has_baselined_destination_any_port` returns true.
    let diff_port = sample_obs(
        "Code.exe",
        r"C:\Apps\Code.exe",
        [140, 82, 121, 4],
        Some("api.github.com"),
        Some("github.com"),
        22,
        SignatureStatus::SignedTrusted,
    );
    assert_eq!(
        store
            .find_matching_baseline_rule(&diff_port, BaselineScope::DomainOrIpPort)
            .unwrap(),
        None
    );
    assert!(store
        .has_baselined_destination_any_port(&diff_port, BaselineScope::DomainOrIpPort)
        .unwrap());

    // Reset clears all baseline rules
    store
        .reset_baseline(now, Duration::from_secs(7200))
        .unwrap();
    assert_eq!(
        store
            .query_baseline_rules(&QueryFilter::default())
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn alert_dedup_cooldown_promotion_and_event_pruning() {
    let store = Store::open_in_memory(Duration::ZERO).unwrap();
    let t0 = Utc::now();

    let alert = NewAlert {
        kind: AlertKind::NewDestination,
        severity: AlertSeverity::High,
        process_key: r"c:\apps\tool.exe".to_string(),
        process_name: "tool.exe".to_string(),
        exe_path: Some(r"C:\Apps\tool.exe".to_string()),
        signature_status: SignatureStatus::Unsigned,
        signer: None,
        protocol: Protocol::Tcp4,
        remote_ip: "203.0.113.7".to_string(),
        remote_hostname: Some("drop.example.net".to_string()),
        remote_domain: Some("example.net".to_string()),
        remote_port: 8443,
        reason: "Unfamiliar destination".to_string(),
        observed_at: t0,
    };

    let cooldown = Duration::from_secs(600);
    let first = store.record_or_bump_alert(&alert, cooldown).unwrap();
    let AlertOutcome::Created(alert_id) = first else {
        panic!("expected newly created alert");
    };

    // Repeating while open bumps occurrence count instead of duplicating.
    let mut second_alert = alert.clone();
    second_alert.observed_at = t0 + ChronoDuration::seconds(30);
    let second = store.record_or_bump_alert(&second_alert, cooldown).unwrap();
    assert_eq!(second, AlertOutcome::UpdatedExisting(alert_id));
    assert_eq!(
        store.get_alert(alert_id).unwrap().unwrap().occurrence_count,
        2
    );

    // Acknowledge, then re-observe within cooldown -> still deduplicated.
    store
        .update_alert_status(alert_id, AlertStatus::Acknowledged)
        .unwrap();
    let mut within_cd = alert.clone();
    within_cd.observed_at = t0 + ChronoDuration::seconds(120);
    assert_eq!(
        store.record_or_bump_alert(&within_cd, cooldown).unwrap(),
        AlertOutcome::UpdatedExisting(alert_id)
    );

    // Re-observe AFTER cooldown -> creates a brand-new Open alert.
    let mut after_cd = alert;
    after_cd.observed_at = t0 + ChronoDuration::seconds(900);
    let created_again = store.record_or_bump_alert(&after_cd, cooldown).unwrap();
    let AlertOutcome::Created(alert_id_2) = created_again else {
        panic!("expected new alert after cooldown");
    };
    assert_ne!(alert_id, alert_id_2);

    // Promote alert_id_2 into baseline
    let rule_id = store
        .promote_alert_to_baseline(alert_id_2, t0 + ChronoDuration::seconds(905))
        .unwrap()
        .expect("alert should exist");
    assert!(rule_id > 0);
    assert_eq!(
        store.get_alert(alert_id_2).unwrap().unwrap().status,
        AlertStatus::Trusted
    );
    let rules = store.query_baseline_rules(&QueryFilter::default()).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].source, BaselineSource::PromotedFromAlert);

    // Event pruning removes older rows while preserving newer rows.
    let mut old_obs = sample_obs(
        "tool.exe",
        r"C:\Apps\tool.exe",
        [203, 0, 113, 7],
        None,
        None,
        8443,
        SignatureStatus::Unsigned,
    );
    old_obs.observed_at = t0 - ChronoDuration::days(100);
    store.insert_connection_event(&old_obs, false).unwrap();

    let mut recent_obs = old_obs;
    recent_obs.observed_at = t0;
    store.insert_connection_event(&recent_obs, true).unwrap();

    let pruned = store
        .prune_events_before(t0 - ChronoDuration::days(30))
        .unwrap();
    assert_eq!(pruned, 1);
    assert_eq!(
        store
            .query_connection_events(&QueryFilter::default())
            .unwrap()
            .len(),
        1
    );
}
