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
        .promote_alert_to_baseline(
            alert_id_2,
            BaselineScope::DomainOrIpPort,
            t0 + ChronoDuration::seconds(905),
        )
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

#[test]
fn remove_baseline_rule_clears_stale_process_and_destination_flags() {
    use netledger::baseline::{evaluate_and_record, lock_baseline};
    use netledger::config::Config;

    let store = Store::open_in_memory(Duration::from_secs(3600)).unwrap();
    let cfg = Config::default();
    let t0 = Utc::now();

    let mut obs = sample_obs(
        "tool.exe",
        r"C:\Apps\tool.exe",
        [198, 51, 100, 10],
        Some("api.example.com"),
        Some("example.com"),
        443,
        SignatureStatus::SignedTrusted,
    );
    obs.observed_at = t0;
    let learned = evaluate_and_record(&store, &cfg, &obs, true).unwrap();
    let rule_id = learned.matched_rule_id.expect("learned rule id");
    lock_baseline(&store, t0 + ChronoDuration::seconds(10)).unwrap();

    assert!(
        store
            .get_process(&obs.process_key)
            .unwrap()
            .unwrap()
            .baselined
    );
    assert!(store
        .query_destinations(&QueryFilter::default())
        .unwrap()
        .iter()
        .all(|d| d.is_baselined));

    assert!(store.remove_baseline_rule(rule_id).unwrap());

    assert!(
        !store
            .get_process(&obs.process_key)
            .unwrap()
            .unwrap()
            .baselined,
        "processes.baselined must be cleared when last rule is removed"
    );
    assert!(
        store
            .query_destinations(&QueryFilter::default())
            .unwrap()
            .iter()
            .all(|d| !d.is_baselined),
        "destinations.is_baselined must be cleared when covering rule is removed"
    );

    // Subsequent monitoring-mode connection must raise NewProcess (not NewDestination).
    let mut later = obs;
    later.observed_at = t0 + ChronoDuration::seconds(20);
    let outcome = evaluate_and_record(&store, &cfg, &later, true).unwrap();
    assert!(!outcome.is_baselined);
    let alerts = store.query_alerts(&QueryFilter::default()).unwrap();
    assert!(
        alerts.iter().any(|a| a.kind == AlertKind::NewProcess),
        "expected NewProcess alert after removing process's only baseline rule, got: {alerts:?}"
    );
}

#[test]
fn monitoring_mode_preserves_baselined_sha256_and_signature_against_tampered_binary() {
    use netledger::baseline::{evaluate_and_record, lock_baseline};
    use netledger::config::Config;

    let store = Store::open_in_memory(Duration::from_secs(3600)).unwrap();
    let cfg = Config::default();
    let t0 = Utc::now();

    let good_hash = "11".repeat(32);
    let bad_hash = "99".repeat(32);

    let mut good = sample_obs(
        "Code.exe",
        r"C:\Apps\Code.exe",
        [198, 51, 100, 20],
        Some("update.code.example"),
        Some("code.example"),
        443,
        SignatureStatus::SignedTrusted,
    );
    good.sha256 = Some(good_hash.clone());
    good.observed_at = t0;
    evaluate_and_record(&store, &cfg, &good, true).unwrap();
    lock_baseline(&store, t0 + ChronoDuration::seconds(5)).unwrap();

    // First tampered observation emits BinaryChanged alert.
    let mut tampered = good.clone();
    tampered.sha256 = Some(bad_hash.clone());
    tampered.signature_status = SignatureStatus::Unsigned;
    tampered.signer = None;
    tampered.observed_at = t0 + ChronoDuration::seconds(10);
    let first = evaluate_and_record(&store, &cfg, &tampered, true).unwrap();
    let first_alert_id = match first.alerts[0] {
        AlertOutcome::Created(id) | AlertOutcome::UpdatedExisting(id) => id,
    };
    store
        .update_alert_status(first_alert_id, AlertStatus::Acknowledged)
        .unwrap();

    // Stored baseline reference must remain the original trusted hash and signature.
    let proc_rec = store.get_process(&good.process_key).unwrap().unwrap();
    assert_eq!(proc_rec.sha256.as_deref(), Some(good_hash.as_str()));
    assert_eq!(proc_rec.signature_status, SignatureStatus::SignedTrusted);

    // After cooldown expires, tampered binary MUST still trigger a fresh BinaryChanged alert.
    let mut after_cd = tampered;
    after_cd.observed_at = t0
        + ChronoDuration::seconds(10)
        + ChronoDuration::from_std(cfg.alert_cooldown).unwrap()
        + ChronoDuration::seconds(15);
    let second = evaluate_and_record(&store, &cfg, &after_cd, true).unwrap();
    assert!(
        second
            .alerts
            .iter()
            .any(|a| matches!(a, AlertOutcome::Created(_))),
        "tampered binary must continue raising BinaryChanged after cooldown"
    );
}

#[test]
fn sqlite_mutations_roll_back_atomically_and_export_preserves_existing_file_on_error() {
    use netledger::baseline::{evaluate_and_record, lock_baseline};
    use netledger::config::Config;
    use netledger::export::{export_to_path, ExportDataset, ExportFormat};

    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("atomic.db");
    let mut store = Store::open(&db_path, Duration::from_secs(3600)).unwrap();
    let cfg = Config::default();
    let t0 = Utc::now();

    // Seed baseline + lock + create an open alert.
    let mut base_obs = sample_obs(
        "app.exe",
        r"C:\Apps\app.exe",
        [198, 51, 100, 30],
        None,
        None,
        443,
        SignatureStatus::SignedTrusted,
    );
    base_obs.observed_at = t0;
    evaluate_and_record(&store, &cfg, &base_obs, true).unwrap();
    lock_baseline(&store, t0 + ChronoDuration::seconds(5)).unwrap();

    let mut anom = base_obs.clone();
    anom.remote_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    anom.observed_at = t0 + ChronoDuration::seconds(10);
    let anom_out = evaluate_and_record(&store, &cfg, &anom, true).unwrap();
    let AlertOutcome::Created(alert_id) = anom_out.alerts[0] else {
        panic!("expected Created alert");
    };

    let raw_conn = rusqlite::Connection::open(&db_path).unwrap();

    // 1. Inject failure into baseline_rules insert -> promote_alert_to_baseline must roll back alert status.
    raw_conn
        .execute_batch(
            "CREATE TRIGGER fail_br BEFORE INSERT ON baseline_rules
             BEGIN SELECT RAISE(ABORT, 'injected_br_fail'); END;",
        )
        .unwrap();
    assert!(store
        .promote_alert_to_baseline(
            alert_id,
            BaselineScope::DomainOrIpPort,
            t0 + ChronoDuration::seconds(15),
        )
        .is_err());
    raw_conn.execute_batch("DROP TRIGGER fail_br;").unwrap();
    assert_eq!(
        store.get_alert(alert_id).unwrap().unwrap().status,
        AlertStatus::Open,
        "alert status must roll back to Open when baseline_rules insert fails"
    );

    // 2. Inject failure into app_meta learning_ends_at -> reset_baseline must roll back rule deletion.
    raw_conn
        .execute_batch(
            "CREATE TRIGGER fail_meta BEFORE UPDATE ON app_meta
             WHEN NEW.key = 'learning_ends_at'
             BEGIN SELECT RAISE(ABORT, 'injected_meta_fail'); END;",
        )
        .unwrap();
    assert!(store
        .reset_baseline(t0 + ChronoDuration::seconds(20), Duration::from_secs(600))
        .is_err());
    raw_conn.execute_batch("DROP TRIGGER fail_meta;").unwrap();
    assert_eq!(
        store
            .query_baseline_rules(&QueryFilter::default())
            .unwrap()
            .len(),
        1,
        "baseline rules must roll back when reset_baseline fails mid-way"
    );
    assert_eq!(
        store.baseline_state().unwrap().mode,
        OperatingMode::Monitoring
    );

    // 3. Inject failure into connection_events insert -> evaluate_and_record must roll back all tables.
    let before_alerts = store.query_alerts(&QueryFilter::default()).unwrap().len();
    let before_dests = store
        .query_destinations(&QueryFilter::default())
        .unwrap()
        .len();
    raw_conn
        .execute_batch(
            "CREATE TRIGGER fail_ev BEFORE INSERT ON connection_events
             BEGIN SELECT RAISE(ABORT, 'injected_ev_fail'); END;",
        )
        .unwrap();
    let mut third = base_obs;
    third.remote_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    third.observed_at = t0 + ChronoDuration::seconds(30);
    assert!(evaluate_and_record(&store, &cfg, &third, true).is_err());
    raw_conn.execute_batch("DROP TRIGGER fail_ev;").unwrap();
    assert_eq!(
        store.query_alerts(&QueryFilter::default()).unwrap().len(),
        before_alerts,
        "alerts must roll back when connection_events insert fails"
    );
    assert_eq!(
        store
            .query_destinations(&QueryFilter::default())
            .unwrap()
            .len(),
        before_dests,
        "destinations must roll back when connection_events insert fails"
    );

    // 4. Atomic export_to_path preserves pre-existing file if SQLite query fails mid-export.
    let out_file = tmp.path().join("alerts.json");
    let sentinel = r#"{"previous":"valid"}"#;
    std::fs::write(&out_file, sentinel).unwrap();
    raw_conn
        .execute(
            "UPDATE alerts SET status = 'corrupt_enum' WHERE id = ?1",
            [alert_id],
        )
        .unwrap();
    assert!(export_to_path(
        &store,
        ExportDataset::Alerts,
        ExportFormat::Json,
        &QueryFilter::default(),
        &out_file,
    )
    .is_err());
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        sentinel,
        "pre-existing export file must not be truncated on export failure"
    );
    let leaked: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("netledger-tmp"))
        .collect();
    assert!(leaked.is_empty(), "temp file leaked: {leaked:?}");
}

#[test]
fn promote_alert_honors_baseline_scope_and_rejects_unverified_ptr() {
    let store = Store::open_in_memory(Duration::ZERO).unwrap();
    let t0 = Utc::now();

    let mk_alert = |ip: &str, host: Option<&str>, dom: Option<&str>| NewAlert {
        kind: AlertKind::NewDestination,
        severity: AlertSeverity::Medium,
        process_key: r"c:\apps\client.exe".to_string(),
        process_name: "client.exe".to_string(),
        exe_path: Some(r"C:\Apps\client.exe".to_string()),
        signature_status: SignatureStatus::SignedTrusted,
        signer: Some("Vendor".to_string()),
        protocol: Protocol::Tcp4,
        remote_ip: ip.to_string(),
        remote_hostname: host.map(str::to_string),
        remote_domain: dom.map(str::to_string),
        remote_port: 443,
        reason: "Unfamiliar destination".to_string(),
        observed_at: t0,
    };

    let AlertOutcome::Created(id_exact) = store
        .record_or_bump_alert(
            &mk_alert(
                "198.51.100.1",
                Some("api.vendor.example"),
                Some("vendor.example"),
            ),
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("expected Created");
    };
    let rule_exact = store
        .promote_alert_to_baseline(id_exact, BaselineScope::ExactIpPort, t0)
        .unwrap()
        .unwrap();

    let AlertOutcome::Created(id_host) = store
        .record_or_bump_alert(
            &mk_alert(
                "198.51.100.2",
                Some("sub.vendor.example"),
                Some("vendor.example"),
            ),
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("expected Created");
    };
    let rule_host = store
        .promote_alert_to_baseline(id_host, BaselineScope::HostOrIpPort, t0)
        .unwrap()
        .unwrap();

    let AlertOutcome::Created(id_spoof) = store
        .record_or_bump_alert(
            &mk_alert(
                "203.0.113.99",
                Some("api.github.com (unverified ptr)"),
                None,
            ),
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("expected Created");
    };
    let rule_spoof = store
        .promote_alert_to_baseline(id_spoof, BaselineScope::DomainOrIpPort, t0)
        .unwrap()
        .unwrap();

    let rules = store.query_baseline_rules(&QueryFilter::default()).unwrap();
    let r_exact = rules.iter().find(|r| r.id == rule_exact).unwrap();
    assert_eq!(
        r_exact.remote_domain, None,
        "ExactIpPort promotion must never populate remote_domain"
    );

    let r_host = rules.iter().find(|r| r.id == rule_host).unwrap();
    assert_eq!(
        r_host.remote_domain.as_deref(),
        Some("sub.vendor.example"),
        "HostOrIpPort promotion must keep exact hostname rather than registrable apex"
    );

    let r_spoof = rules.iter().find(|r| r.id == rule_spoof).unwrap();
    assert_eq!(
        r_spoof.remote_domain, None,
        "Promoting an alert with an unverified PTR must never trust the spoofed hostname"
    );
}

#[test]
fn purge_older_than_preserves_open_alerts_and_db_enables_incremental_auto_vacuum() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("retention.db");
    let store = Store::open(&db_path, Duration::ZERO).unwrap();

    // Verify PRAGMA auto_vacuum = INCREMENTAL (2) is enabled on disk-backed databases.
    let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
    let auto_vac: i64 = raw_conn
        .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(auto_vac, 2, "expected auto_vacuum = INCREMENTAL (2)");

    let t_old = Utc::now() - ChronoDuration::days(120);
    let cutoff = Utc::now() - ChronoDuration::days(30);

    // 1. Old baselined process + old unbaselined process (resolved alert) + old unbaselined process (OPEN alert)
    let mut baselined_obs = sample_obs(
        "trusted.exe",
        r"C:\Apps\trusted.exe",
        [140, 82, 121, 4],
        Some("api.github.com"),
        Some("github.com"),
        443,
        SignatureStatus::SignedTrusted,
    );
    baselined_obs.observed_at = t_old;
    store.upsert_process(&baselined_obs, true, true).unwrap();
    store
        .upsert_destination(&baselined_obs, true, true)
        .unwrap();
    store.insert_connection_event(&baselined_obs, true).unwrap();

    let mut resolved_obs = sample_obs(
        "ephemeral.exe",
        r"C:\Temp\ephemeral.exe",
        [198, 51, 100, 11],
        None,
        None,
        8080,
        SignatureStatus::Unsigned,
    );
    resolved_obs.observed_at = t_old;
    store.upsert_process(&resolved_obs, false, true).unwrap();
    store
        .upsert_destination(&resolved_obs, false, true)
        .unwrap();
    store.insert_connection_event(&resolved_obs, false).unwrap();
    let AlertOutcome::Created(ack_id) = store
        .record_or_bump_alert(
            &NewAlert {
                kind: AlertKind::NewProcess,
                severity: AlertSeverity::High,
                process_key: resolved_obs.process_key.clone(),
                process_name: resolved_obs.process_name.clone(),
                exe_path: resolved_obs.exe_path.clone(),
                signature_status: SignatureStatus::Unsigned,
                signer: None,
                protocol: Protocol::Tcp4,
                remote_ip: "198.51.100.11".to_string(),
                remote_hostname: None,
                remote_domain: None,
                remote_port: 8080,
                reason: "Old acknowledged alert".to_string(),
                observed_at: t_old,
            },
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("expected Created");
    };
    store
        .update_alert_status(ack_id, AlertStatus::Acknowledged)
        .unwrap();

    let AlertOutcome::Created(open_id) = store
        .record_or_bump_alert(
            &NewAlert {
                kind: AlertKind::NewDestination,
                severity: AlertSeverity::High,
                process_key: baselined_obs.process_key.clone(),
                process_name: baselined_obs.process_name.clone(),
                exe_path: baselined_obs.exe_path.clone(),
                signature_status: SignatureStatus::SignedTrusted,
                signer: None,
                protocol: Protocol::Tcp4,
                remote_ip: "203.0.113.200".to_string(),
                remote_hostname: None,
                remote_domain: None,
                remote_port: 4444,
                reason: "Unreviewed open alert must survive purge_older_than".to_string(),
                observed_at: t_old,
            },
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("expected Created");
    };

    // Automatic retention pass + incremental reclaim
    let auto_summary = store.prune_stale_history(cutoff).unwrap();
    store.incremental_reclaim(256).unwrap();
    assert_eq!(auto_summary.events_deleted, 2);
    assert_eq!(auto_summary.alerts_deleted, 1);
    assert_eq!(auto_summary.destinations_deleted, 1);
    assert_eq!(auto_summary.processes_deleted, 1);

    // Open alert and baselined process MUST still exist!
    assert!(
        store.get_alert(open_id).unwrap().is_some(),
        "open unreviewed alert must be preserved by automatic retention"
    );
    assert!(store.get_alert(ack_id).unwrap().is_none());
    assert!(
        store
            .get_process(&baselined_obs.process_key)
            .unwrap()
            .is_some(),
        "baselined process hash reference must survive retention"
    );
    assert!(store
        .get_process(&resolved_obs.process_key)
        .unwrap()
        .is_none());

    // Manual `purge_older_than` MUST also preserve the open alert!
    let purge_summary = store.purge_older_than(cutoff).unwrap();
    assert_eq!(purge_summary.alerts_deleted, 0);
    assert_eq!(
        store.get_alert(open_id).unwrap().unwrap().status,
        AlertStatus::Open,
        "purge_older_than must never delete open unreviewed alerts"
    );
}

#[test]
fn migration_deduplicates_legacy_mixed_case_baseline_domains() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy_case_dups.db");

    {
        let store = Store::open(&db_path, Duration::ZERO).unwrap();
        let _ = store;
    }

    // Inject two legacy baseline rules differing only by case/trailing dot on `remote_domain`.
    let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
    let now = Utc::now().to_rfc3339();
    raw_conn
        .execute(
            "INSERT INTO baseline_rules (process_key, process_name, protocol, remote_ip, remote_domain, remote_port, source, notes, created_at)
             VALUES (?1, 'Code.exe', 'tcp4', NULL, 'github.com', 443, 'manual', NULL, ?2)",
            rusqlite::params![r"c:\apps\code.exe", now],
        )
        .unwrap();
    raw_conn
        .execute(
            "INSERT INTO baseline_rules (process_key, process_name, protocol, remote_ip, remote_domain, remote_port, source, notes, created_at)
             VALUES (?1, 'Code.exe', 'tcp4', NULL, 'GitHub.COM.', 443, 'manual', NULL, ?2)",
            rusqlite::params![r"c:\apps\code.exe", now],
        )
        .unwrap();
    drop(raw_conn);

    // Re-opening must succeed without violating `idx_baseline_unique`, leaving a single canonical rule.
    let reopened = Store::open(&db_path, Duration::ZERO).unwrap();
    let rules = reopened
        .query_baseline_rules(&QueryFilter::default())
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].remote_domain.as_deref(), Some("github.com"));
}

#[cfg(unix)]
#[test]
fn sqlite_database_uses_owner_only_permissions_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("private-ledger.db");
    let _store = Store::open(&db_path, Duration::from_secs(60)).unwrap();

    let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "expected SQLite ledger DB to be owner-only (0600), got {mode:o}"
    );

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let sidecar_mode = std::fs::metadata(&sidecar_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                sidecar_mode,
                0o600,
                "expected SQLite sidecar {} to be owner-only (0600), got {sidecar_mode:o}",
                sidecar_path.display()
            );
        }
    }
}
