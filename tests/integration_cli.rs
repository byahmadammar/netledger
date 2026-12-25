use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_netledger")
}

#[test]
fn cli_end_to_end_demo_watch_baseline_alerts_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ledger.db");
    let alerts_csv = dir.path().join("alerts.csv");
    let conns_json = dir.path().join("connections.json");

    // 1. Run 2 demo polls in Learning mode to teach baseline apps
    let out = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "--demo",
            "--poll-ms",
            "100",
            "--learn-hours",
            "1",
            "watch",
            "--count",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "watch learning failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Lock baseline via CLI
    let lock = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "baseline", "lock"])
        .output()
        .unwrap();
    assert!(lock.status.success());
    assert!(String::from_utf8_lossy(&lock.stdout).contains("monitoring"));

    // 3. Run 5 demo polls in Monitoring mode with NDJSON output (ticks 3..5 trigger alerts)
    let watch_mon = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "--demo",
            "--poll-ms",
            "100",
            "watch",
            "--count",
            "5",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        watch_mon.status.success(),
        "watch monitoring failed: {}",
        String::from_utf8_lossy(&watch_mon.stderr)
    );
    let ndjson = String::from_utf8(watch_mon.stdout).unwrap();
    let lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(lines.len(), 5);
    for line in &lines {
        let val: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(val["mode"], "monitoring");
    }

    // 4. Verify `status --json` reports open alerts and baseline rules
    let status_out = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let stats: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(stats["mode"], "monitoring");
    assert!(stats["total_baseline_rules"].as_u64().unwrap() >= 4);
    assert!(stats["open_alerts"].as_u64().unwrap() >= 3);

    // 5. Manually trust an extra destination via CLI
    let trust = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "baseline",
            "trust",
            "--process",
            r"C:\Tools\git.exe",
            "--remote",
            "github.com",
            "--port",
            "22",
            "--notes",
            "SSH git push",
        ])
        .output()
        .unwrap();
    assert!(trust.status.success());

    // 6. Export open alerts to CSV and connections to JSON
    let exp_csv = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "export",
            "--dataset",
            "alerts",
            "--format",
            "csv",
            "--open-only",
            "--output",
            alerts_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_csv.status.success());
    let csv_text = std::fs::read_to_string(&alerts_csv).unwrap();
    assert!(csv_text.starts_with("id,kind,severity,status,process_key"));
    assert!(csv_text.contains("updater_tmp.exe"));

    let exp_json = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "export",
            "--dataset",
            "connections",
            "--format",
            "json",
            "--output",
            conns_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_json.status.success());
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&conns_json).unwrap()).unwrap();
    assert_eq!(parsed["dataset"], "connections");
    assert!(parsed["count"].as_u64().unwrap() >= 4);
}
