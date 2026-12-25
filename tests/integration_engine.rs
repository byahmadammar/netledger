use chrono::{Duration as ChronoDuration, Utc};
use netledger::config::Config;
use netledger::dns::{CachedDnsResolver, StaticDnsBackend};
use netledger::engine::Engine;
use netledger::export::{export_to_writer, ExportDataset, ExportFormat};
use netledger::model::{
    AlertKind, AlertSeverity, ConnectionState, OperatingMode, ProcessInfo, Protocol, QueryFilter,
    RawConnection, SignatureInfo, SignatureStatus,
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
        .promote_alert_to_baseline(port_alert.id, t0 + ChronoDuration::seconds(135))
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
