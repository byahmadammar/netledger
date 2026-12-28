use chrono::{Duration as ChronoDuration, Utc};
use netledger::config::Config;
use netledger::dns::{CachedDnsResolver, StaticDnsBackend};
use netledger::engine::Engine;
use netledger::export::{export_to_writer, ExportDataset, ExportFormat};
use netledger::model::{
    AlertKind, AlertSeverity, BaselineScope, ConnectionState, OperatingMode, ProcessInfo, Protocol,
    QueryFilter, RawConnection, SignatureInfo, SignatureStatus,
};
use netledger::platform::{ConnectionCollector, PlatformResult, ProcessInspector};
use netledger::store::Store;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug)]
struct ScriptedCollector {
    frames: VecDeque<Vec<RawConnection>>,
}

impl ConnectionCollector for ScriptedCollector {
    fn collect_outbound(&mut self, _config: &Config) -> PlatformResult<Vec<RawConnection>> {
        Ok(self.frames.pop_front().unwrap_or_default())
    }

    fn backend_name(&self) -> &'static str {
        "ScriptedTestCollector"
    }
}

#[derive(Debug)]
struct ScriptedInspector {
    by_pid: HashMap<u32, VecDeque<ProcessInfo>>,
}

impl ProcessInspector for ScriptedInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        if let Some(q) = self.by_pid.get_mut(&pid) {
            if q.len() > 1 {
                return q.pop_front().unwrap();
            }
            if let Some(last) = q.front() {
                return last.clone();
            }
        }
        ProcessInfo {
            pid,
            name: format!("pid_{pid}.exe"),
            exe_path: None,
            sha256: None,
            signature: SignatureInfo::default(),
            create_time: None,
        }
    }
}

fn conn(pid: u32, local_port: u16, remote_ip: [u8; 4], remote_port: u16) -> RawConnection {
    RawConnection {
        pid,
        protocol: Protocol::Tcp4,
        local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        local_port,
        remote_ip: IpAddr::V4(Ipv4Addr::from(remote_ip)),
        remote_port,
        state: ConnectionState::Established,
        socket_create_time: None,
    }
}

#[test]
fn full_lifecycle_learn_lock_detect_trust_and_export() {
    let cfg = Config {
        learning_duration: Duration::from_secs(60),
        alert_cooldown: Duration::from_secs(600),
        ..Config::default()
    };

    let store = Store::open_in_memory(cfg.learning_duration).unwrap();

    // Scripted DNS records (including a second CDN IP under github.com)
    let mut dns_map = HashMap::new();
    dns_map.insert(
        IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)),
        "api.github.com".to_string(),
    );
    dns_map.insert(
        IpAddr::V4(Ipv4Addr::new(140, 82, 121, 55)),
        "edge-55.github.com".to_string(),
    );
    dns_map.insert(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90)),
        "unknown-drop.evil.example".to_string(),
    );
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::new(dns_map)),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        128,
    );

    let mut by_pid: HashMap<u32, VecDeque<ProcessInfo>> = HashMap::new();
    let code_good = ProcessInfo {
        pid: 100,
        name: "Code.exe".to_string(),
        exe_path: Some(r"C:\Apps\VSCode\Code.exe".to_string()),
        sha256: Some("11".repeat(32)),
        signature: SignatureInfo {
            status: SignatureStatus::SignedTrusted,
            signer: Some("Microsoft Corporation".to_string()),
            is_catalog_signed: false,
            detail: None,
        },
        create_time: None,
    };
    let code_tampered = ProcessInfo {
        pid: 100,
        name: "Code.exe".to_string(),
        exe_path: Some(r"C:\Apps\VSCode\Code.exe".to_string()),
        sha256: Some("99".repeat(32)),
        signature: SignatureInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            is_catalog_signed: false,
            detail: Some("Tampered binary".to_string()),
        },
        create_time: None,
    };
    by_pid.insert(
        100,
        VecDeque::from([
            code_good.clone(), // poll 1 (learn)
            code_good.clone(), // poll 2 (auto-lock + CDN rotation)
            code_good.clone(), // poll 3 (new port 22)
            code_good.clone(), // poll 4 (after trust)
            code_tampered,     // poll 5 (binary changed!)
        ]),
    );
    by_pid.insert(
        200,
        VecDeque::from([ProcessInfo {
            pid: 200,
            name: "updater_tmp.exe".to_string(),
            exe_path: Some(r"C:\Temp\updater_tmp.exe".to_string()),
            sha256: Some("22".repeat(32)),
            signature: SignatureInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                is_catalog_signed: false,
                detail: Some("TRUST_E_NOSIGNATURE".to_string()),
            },
            create_time: None,
        }]),
    );
    by_pid.insert(
        300,
        VecDeque::from([ProcessInfo {
            pid: 300,
            name: "corrupt_driver_helper.exe".to_string(),
            exe_path: Some(r"C:\Temp\corrupt_driver_helper.exe".to_string()),
            sha256: Some("33".repeat(32)),
            signature: SignatureInfo {
                status: SignatureStatus::Invalid,
                signer: Some("Revoked Publisher".to_string()),
                is_catalog_signed: false,
                detail: Some("TRUST_E_BAD_DIGEST".to_string()),
            },
            create_time: None,
        }]),
    );

    let collector = ScriptedCollector {
        frames: VecDeque::from([
            // Poll 1 (Learning): Code.exe -> api.github.com:443
            vec![conn(100, 50001, [140, 82, 121, 4], 443)],
            // Poll 2 (Monitoring after auto-lock): Code.exe -> rotated CDN IP edge-55.github.com:443
            vec![conn(100, 50002, [140, 82, 121, 55], 443)],
            // Poll 3 (Monitoring):
            //   - Code.exe -> github.com:22 (NewPort!)
            //   - Code.exe -> 198.51.100.90:8443 (NewDestination!)
            //   - updater_tmp.exe -> 203.0.113.55:4444 (NewProcess + UnsignedBinary!)
            //   - corrupt_driver_helper.exe -> 203.0.113.56:443 (InvalidSignature + NewProcess!)
            vec![
                conn(100, 50003, [140, 82, 121, 4], 22),
                conn(100, 50004, [198, 51, 100, 90], 8443),
                conn(200, 50005, [203, 0, 113, 55], 4444),
                conn(300, 50006, [203, 0, 113, 56], 443),
            ],
            // Poll 4: After trusting Code.exe -> github.com:22, re-observe on new ephemeral port
            vec![conn(100, 50007, [140, 82, 121, 4], 22)],
            // Poll 5: Code.exe binary SHA-256 changed & signature stripped!
            vec![conn(100, 50008, [140, 82, 121, 4], 443)],
        ]),
    };

    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(collector),
        Box::new(ScriptedInspector { by_pid }),
        dns,
    );

    let t0 = Utc::now();

    // Poll 1: Learning mode learns Code.exe -> github.com:443 with 0 alerts
    let r1 = engine.poll_at(t0).unwrap();
    assert_eq!(r1.mode, OperatingMode::Learning);
    assert!(!r1.auto_locked_baseline);
    assert_eq!(r1.new_alert_ids, Vec::<i64>::new());
    assert_eq!(r1.active_connections.len(), 1);
    assert!(r1.active_connections[0].is_baselined);

    // Poll 2: Past learning_duration (t0 + 120s) -> auto-locks to Monitoring.
    // Rotated CDN IP for github.com:443 still matches DomainOrIpPort baseline -> 0 alerts!
    let r2 = engine.poll_at(t0 + ChronoDuration::seconds(120)).unwrap();
    assert_eq!(r2.mode, OperatingMode::Monitoring);
    assert!(r2.auto_locked_baseline);
    assert_eq!(r2.new_alert_ids, Vec::<i64>::new());
    assert!(r2.active_connections[0].is_baselined);

    // Poll 3: Unfamiliar destinations, new port, unsigned process, invalid signature
    let r3 = engine.poll_at(t0 + ChronoDuration::seconds(130)).unwrap();
    assert_ne!(r3.new_alert_ids, Vec::<i64>::new());

    let alerts = engine
        .store()
        .query_alerts(&QueryFilter::default())
        .unwrap();
    let kinds: Vec<AlertKind> = alerts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&AlertKind::NewPort));
    assert!(kinds.contains(&AlertKind::NewDestination));
    assert!(kinds.contains(&AlertKind::NewProcess));
    assert!(kinds.contains(&AlertKind::UnsignedBinary));
    assert!(kinds.contains(&AlertKind::InvalidSignature));

    let invalid_alert = alerts
        .iter()
        .find(|a| a.kind == AlertKind::InvalidSignature)
        .unwrap();
    assert_eq!(invalid_alert.severity, AlertSeverity::Critical);

    // Trust the NewPort alert (Code.exe -> 140.82.121.4:22)
    let port_alert = alerts
        .iter()
        .find(|a| a.kind == AlertKind::NewPort)
        .unwrap();
    engine
        .store()
        .promote_alert_to_baseline(
            port_alert.id,
            engine.config().baseline_scope,
            t0 + ChronoDuration::seconds(135),
        )
        .unwrap();

    // Poll 4: Code.exe connecting to 140.82.121.4:22 again is now baselined -> 0 new alerts!
    let r4 = engine.poll_at(t0 + ChronoDuration::seconds(140)).unwrap();
    assert_eq!(r4.new_alert_ids, Vec::<i64>::new());
    assert!(r4.active_connections[0].is_baselined);

    // Poll 5: Code.exe SHA-256 changed & signature degraded -> Critical BinaryChanged alert!
    let r5 = engine.poll_at(t0 + ChronoDuration::seconds(150)).unwrap();
    assert_ne!(r5.new_alert_ids, Vec::<i64>::new());
    let alerts_after = engine
        .store()
        .query_alerts(&QueryFilter::default())
        .unwrap();
    let bin_changed = alerts_after
        .iter()
        .find(|a| a.kind == AlertKind::BinaryChanged)
        .expect("expected BinaryChanged alert");
    assert_eq!(bin_changed.severity, AlertSeverity::Critical);

    // Verify CSV, JSON, and NDJSON exports across all datasets
    for dataset in [
        ExportDataset::Connections,
        ExportDataset::Destinations,
        ExportDataset::Alerts,
        ExportDataset::Baseline,
        ExportDataset::Processes,
    ] {
        // CSV
        let mut csv_buf = Vec::new();
        let csv_count = export_to_writer(
            engine.store(),
            dataset,
            ExportFormat::Csv,
            &QueryFilter::default(),
            &mut csv_buf,
        )
        .unwrap();
        assert!(csv_count > 0, "dataset {dataset} should have rows");
        let csv_str = String::from_utf8(csv_buf).unwrap();
        assert_eq!(
            csv_str.lines().count(),
            csv_count + 1,
            "CSV must have header + data lines for {dataset}"
        );

        // JSON
        let mut json_buf = Vec::new();
        let json_count = export_to_writer(
            engine.store(),
            dataset,
            ExportFormat::Json,
            &QueryFilter::default(),
            &mut json_buf,
        )
        .unwrap();
        assert_eq!(json_count, csv_count);
        let parsed: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["dataset"], dataset.as_str());
        assert_eq!(parsed["count"], json_count);
        assert_eq!(parsed["records"].as_array().unwrap().len(), json_count);

        // NDJSON
        let mut ndjson_buf = Vec::new();
        let nd_count = export_to_writer(
            engine.store(),
            dataset,
            ExportFormat::Ndjson,
            &QueryFilter::default(),
            &mut ndjson_buf,
        )
        .unwrap();
        assert_eq!(nd_count, csv_count);
        let nd_str = String::from_utf8(ndjson_buf).unwrap();
        assert_eq!(nd_str.lines().count(), nd_count);
        for line in nd_str.lines() {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
    }

    // Verify empty CSV export still emits valid column headers
    let empty_store = Store::open_in_memory(Duration::from_secs(60)).unwrap();
    let mut empty_csv = Vec::new();
    let n = export_to_writer(
        &empty_store,
        ExportDataset::Alerts,
        ExportFormat::Csv,
        &QueryFilter::default(),
        &mut empty_csv,
    )
    .unwrap();
    assert_eq!(n, 0);
    let header_line = String::from_utf8(empty_csv).unwrap();
    assert!(header_line.starts_with("id,kind,severity,status,process_key"));
}

#[test]
fn fcrdns_spoofed_ptr_and_cloud_deny_collapse_do_not_suppress_alerts() {
    let cfg = Config {
        learning_duration: Duration::from_secs(60),
        baseline_scope: BaselineScope::DomainOrIpPort,
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();

    let legit_gh = IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4));
    let spoof_c2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    let legit_ec2 = IpAddr::V4(Ipv4Addr::new(54, 12, 34, 56));
    let other_ec2 = IpAddr::V4(Ipv4Addr::new(54, 99, 88, 77));

    let mut ptr_map = HashMap::new();
    ptr_map.insert(legit_gh, "api.github.com".to_string());
    // Attacker C2 spoofs PTR as api.github.com
    ptr_map.insert(spoof_c2, "api.github.com".to_string());
    ptr_map.insert(
        legit_ec2,
        "ec2-54-12-34-56.compute-1.amazonaws.com".to_string(),
    );
    ptr_map.insert(
        other_ec2,
        "ec2-54-99-88-77.compute-1.amazonaws.com".to_string(),
    );

    let mut fwd_map = HashMap::new();
    fwd_map.insert("api.github.com".to_string(), vec![legit_gh]);
    fwd_map.insert(
        "ec2-54-12-34-56.compute-1.amazonaws.com".to_string(),
        vec![legit_ec2],
    );
    fwd_map.insert(
        "ec2-54-99-88-77.compute-1.amazonaws.com".to_string(),
        vec![other_ec2],
    );

    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::with_forward_records(ptr_map, fwd_map)),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        128,
    );

    let mut by_pid = HashMap::new();
    by_pid.insert(
        100,
        VecDeque::from([ProcessInfo {
            pid: 100,
            name: "Code.exe".to_string(),
            exe_path: Some(r"C:\Apps\Code.exe".to_string()),
            sha256: Some("aa".repeat(32)),
            signature: SignatureInfo {
                status: SignatureStatus::SignedTrusted,
                signer: Some("Microsoft Corporation".to_string()),
                is_catalog_signed: false,
                detail: None,
            },
            create_time: None,
        }]),
    );

    let collector = ScriptedCollector {
        frames: VecDeque::from([
            // Poll 1 (Learning): learn GitHub + one legitimate AWS EC2 backend
            vec![
                conn(100, 50001, [140, 82, 121, 4], 443),
                conn(100, 50002, [54, 12, 34, 56], 443),
            ],
            // Poll 2 (Monitoring): spoofed PTR to api.github.com AND a different AWS EC2 tenant IP
            vec![
                conn(100, 50003, [203, 0, 113, 66], 443),
                conn(100, 50004, [54, 99, 88, 77], 443),
            ],
        ]),
    };

    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(collector),
        Box::new(ScriptedInspector { by_pid }),
        dns,
    );

    let t0 = Utc::now();
    let r1 = engine.poll_at(t0).unwrap();
    assert_eq!(r1.mode, OperatingMode::Learning);
    engine.lock_baseline_now().unwrap();

    let r2 = engine.poll_at(t0 + ChronoDuration::seconds(10)).unwrap();
    assert_eq!(
        r2.new_alert_ids.len(),
        2,
        "both spoofed PTR and neighbor AWS EC2 IP must raise NewDestination alerts"
    );
    assert!(r2.active_connections.iter().all(|c| !c.is_baselined));
}

#[test]
fn pid_reuse_detection_prevents_false_attribution_to_recycled_baselined_process() {
    let cfg = Config {
        learning_duration: Duration::from_secs(60),
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::default()),
        false,
        Duration::from_secs(60),
        Duration::from_secs(60),
        32,
    );

    let code_initial = ProcessInfo {
        pid: 4242,
        name: "Code.exe".to_string(),
        exe_path: Some(r"C:\Apps\Code.exe".to_string()),
        sha256: Some("11".repeat(32)),
        signature: SignatureInfo {
            status: SignatureStatus::SignedTrusted,
            signer: Some("Microsoft Corporation".to_string()),
            is_catalog_signed: false,
            detail: None,
        },
        create_time: Some(1_000_000),
    };
    let code_recycled = ProcessInfo {
        create_time: Some(3_000_000), // Spawned AFTER socket_create_time = 2_000_000!
        ..code_initial.clone()
    };

    let mut by_pid = HashMap::new();
    by_pid.insert(4242, VecDeque::from([code_initial, code_recycled]));

    let mut normal_sock = conn(4242, 51000, [140, 82, 121, 4], 443);
    normal_sock.socket_create_time = Some(1_500_000);

    // Socket created at t=2_000_000 by short-lived malware before PID 4242 was recycled at t=3_000_000!
    let mut orphan_sock = conn(4242, 51001, [140, 82, 121, 4], 443);
    orphan_sock.socket_create_time = Some(2_000_000);

    let collector = ScriptedCollector {
        frames: VecDeque::from([vec![normal_sock], vec![orphan_sock]]),
    };

    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(collector),
        Box::new(ScriptedInspector { by_pid }),
        dns,
    );

    let t0 = Utc::now();
    let r1 = engine.poll_at(t0).unwrap();
    assert!(r1.active_connections[0].is_baselined);
    engine.lock_baseline_now().unwrap();

    // Even though destination 140.82.121.4:443 is baselined for Code.exe, PID 4242 was recycled
    // after `orphan_sock` was created (`3_000_000 > 2_000_000`), so it MUST NOT match Code.exe!
    let r2 = engine.poll_at(t0 + ChronoDuration::seconds(5)).unwrap();
    assert!(!r2.active_connections[0].is_baselined);
    assert_eq!(
        r2.active_connections[0].observation.process_name,
        "exited-pid:4242"
    );
    assert_ne!(r2.new_alert_ids, Vec::<i64>::new());
}

#[test]
fn savepoint_rollback_lru_dns_and_atomic_export_regression() {
    use netledger::dns::ReverseDnsBackend;
    use netledger::export::export_to_path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Debug)]
    struct CountBackend(Arc<AtomicUsize>);
    impl ReverseDnsBackend for CountBackend {
        fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Some(format!("h-{ip}.example.org"))
        }
    }

    // 1. Nested savepoint rollback leaves database state untouched on error.
    let store = Store::open_in_memory(Duration::from_secs(60)).unwrap();
    let initial = store.baseline_state().unwrap();
    let err_res: Result<(), netledger::store::StoreError> = store.with_savepoint(|s| {
        let mut modified = initial.clone();
        modified.mode = OperatingMode::Monitoring;
        s.set_baseline_state(&modified)?;
        Err(netledger::store::StoreError::ParseEnum(
            "simulated failure".to_string(),
        ))
    });
    assert!(err_res.is_err());
    assert_eq!(store.baseline_state().unwrap().mode, initial.mode);

    // 2. LRU DNS eviction retains recently-used hot IPs under capacity overflow instead of clearing all.
    let lookups = Arc::new(AtomicUsize::new(0));
    let mut resolver = CachedDnsResolver::new(
        Box::new(CountBackend(Arc::clone(&lookups))),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        16,
    );
    for h in 1..=8u8 {
        let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 0, 0, h)));
    }
    for c in 1..=8u8 {
        let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 1, 0, c)));
    }
    for h in 1..=8u8 {
        let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 0, 0, h)));
    }
    assert_eq!(lookups.load(Ordering::Relaxed), 16);
    for c in 9..=12u8 {
        let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 1, 0, c)));
    }
    let before_hot_recheck = lookups.load(Ordering::Relaxed);
    for h in 1..=8u8 {
        let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 0, 0, h)));
    }
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        before_hot_recheck,
        "hot IPs must remain cached after capacity-triggered partial eviction"
    );

    // 3. Atomic export_to_path overwrites target cleanly and leaves zero `.tmp` siblings behind.
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("alerts.json");
    std::fs::write(&out_path, b"stale prior content").unwrap();
    let count = export_to_path(
        &store,
        ExportDataset::Alerts,
        ExportFormat::Json,
        &QueryFilter::default(),
        &out_path,
    )
    .unwrap();
    assert_eq!(count, 0);
    let parsed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(parsed["count"], 0);
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["alerts.json".to_string()]);
}

#[test]
#[ignore = "micro-benchmark; run with `cargo test --release --test integration_engine perf_benchmark_poll_and_dns_cache -- --ignored --nocapture`"]
fn perf_benchmark_poll_and_dns_cache() {
    use netledger::dns::ReverseDnsBackend;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[derive(Debug)]
    struct CountingDnsBackend {
        lookups: Arc<AtomicUsize>,
    }
    impl ReverseDnsBackend for CountingDnsBackend {
        fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
            self.lookups.fetch_add(1, Ordering::Relaxed);
            Some(format!("host-{ip}.example.net"))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("bench.db");
    let cfg = Config {
        learning_duration: Duration::from_secs(3600),
        ..Config::default()
    };
    let store = Store::open(&db_path, cfg.learning_duration).unwrap();

    let mut frames = VecDeque::new();
    for tick in 0..3u16 {
        let mut batch = Vec::with_capacity(100);
        for i in 0..100u16 {
            batch.push(conn(
                1000 + u32::from(i % 10),
                40_000 + tick * 100 + i,
                [198, 51, (tick as u8) + 1, (i as u8) + 1],
                443,
            ));
        }
        frames.push_back(batch);
    }

    let mut by_pid = HashMap::new();
    for i in 0..10u32 {
        by_pid.insert(
            1000 + i,
            VecDeque::from([ProcessInfo {
                pid: 1000 + i,
                name: format!("svc_{i}.exe"),
                exe_path: Some(format!(r"C:\Apps\svc_{i}.exe")),
                sha256: Some(format!("{i:064x}")),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("Vendor Inc".to_string()),
                    is_catalog_signed: false,
                    detail: None,
                },
                create_time: None,
            }]),
        );
    }

    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::default()),
        false,
        Duration::from_secs(300),
        Duration::from_secs(60),
        256,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(ScriptedCollector { frames }),
        Box::new(ScriptedInspector { by_pid }),
        dns,
    );

    let t0 = Instant::now();
    let base = Utc::now();
    for tick in 0..3i64 {
        let rep = engine
            .poll_at(base + ChronoDuration::seconds(tick * 5))
            .unwrap();
        assert_eq!(rep.new_sessions, 100);
    }
    let poll_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let lookups = Arc::new(AtomicUsize::new(0));
    let mut resolver = CachedDnsResolver::new(
        Box::new(CountingDnsBackend {
            lookups: Arc::clone(&lookups),
        }),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        32,
    );
    for round in 0..5u8 {
        for hot in 1..=20u8 {
            let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 0, 0, hot)));
        }
        for cold in 0..8u8 {
            let _ = resolver.resolve(IpAddr::V4(Ipv4Addr::new(10, 1, round, cold)));
        }
    }
    println!(
        "BENCH netledger disk_poll_3x100={poll_ms:.2}ms dns_backend_lookups={}",
        lookups.load(Ordering::Relaxed)
    );
}
