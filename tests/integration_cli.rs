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

    // 5. Manually trust an extra destination via CLI with `--protocol any` and Windows path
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
            "--protocol",
            "any",
            "--notes",
            "SSH git push",
        ])
        .output()
        .unwrap();
    assert!(
        trust.status.success(),
        "baseline trust --protocol any failed: {}",
        String::from_utf8_lossy(&trust.stderr)
    );

    let exp_base = dir.path().join("baseline.json");
    let exp_base_out = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "export",
            "--dataset",
            "baseline",
            "--format",
            "json",
            "--process",
            "git.exe",
            "--output",
            exp_base.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_base_out.status.success());
    let base_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&exp_base).unwrap()).unwrap();
    let base_recs = base_val["records"].as_array().unwrap();
    assert_eq!(
        base_recs.len(),
        2,
        "`--protocol any` on a domain must insert both tcp4 and tcp6 baseline rules"
    );
    for rec in base_recs {
        assert_eq!(
            rec["process_name"], "git.exe",
            "Windows backslash path must extract basename `git.exe` on all platforms"
        );
    }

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

#[test]
fn cli_export_redact_and_secure_purge_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("private").join("ledger.db");
    let redacted_json = dir.path().join("redacted-connections.json");

    // Populate demo data (includes synthetic user path C:\Users\analyst\...)
    let out = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "--demo",
            "--poll-ms",
            "100",
            "--retention-days",
            "30",
            "watch",
            "--count",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "demo watch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Export with --redact
    let exp = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "export",
            "--dataset",
            "connections",
            "--format",
            "json",
            "--redact",
            "--output",
            redacted_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "redacted export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "SQLite DB must be owner-only (0600)");
        let exp_mode = std::fs::metadata(&redacted_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(exp_mode, 0o600, "exported JSON must be owner-only (0600)");
    }

    let body = std::fs::read_to_string(&redacted_json).unwrap();
    assert!(body.contains("<REDACTED-LOCAL-IP>"));
    assert!(!body.contains("192.168."));
    assert!(!body.contains(r"Users\analyst"));
    assert!(!body.contains(r"users\analyst"));

    // Securely purge all history and verify events/alerts/destinations are 0
    let purge = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "purge", "--all"])
        .output()
        .unwrap();
    assert!(
        purge.status.success(),
        "purge failed: {}",
        String::from_utf8_lossy(&purge.stderr)
    );

    let status_out = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let stats: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(stats["total_events"], 0);
    assert_eq!(stats["total_destinations"], 0);
    assert_eq!(stats["open_alerts"], 0);
}

#[test]
fn cli_baseline_trust_canonicalizes_ipv6_and_redact_survives_utf8_paths() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("utf8_ipv6.db");
    let out_json = dir.path().join("baseline_redacted.json");

    // 1. Trust uppercase uncompressed IPv6 with multi-byte UTF-8 Windows path.
    let trust_v6 = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "baseline",
            "trust",
            "--process",
            r"C:\مجلد\app.exe",
            "--remote",
            "2620:01EC:0C11:0000:0000:0000:0000:0200",
            "--port",
            "443",
            "--protocol",
            "any",
        ])
        .output()
        .unwrap();
    assert!(
        trust_v6.status.success(),
        "trust IPv6 failed: {}",
        String::from_utf8_lossy(&trust_v6.stderr)
    );

    // 2. Trust IPv4-mapped IPv6 with `--protocol any` and Arabic username path.
    let trust_mapped = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "baseline",
            "trust",
            "--process",
            r"C:\Users\أحمد\sync.exe",
            "--remote",
            "::ffff:140.82.121.4",
            "--port",
            "443",
            "--protocol",
            "any",
        ])
        .output()
        .unwrap();
    assert!(
        trust_mapped.status.success(),
        "trust IPv4-mapped failed: {}",
        String::from_utf8_lossy(&trust_mapped.stderr)
    );

    // 3. Export with `--redact` must succeed with exit 0 (no UTF-8 slice panic).
    let exp = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "export",
            "--dataset",
            "baseline",
            "--format",
            "json",
            "--redact",
            "--output",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "redacted UTF-8 export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    let recs = parsed["records"].as_array().unwrap();
    assert_eq!(recs.len(), 3);

    let v6_rule = recs
        .iter()
        .find(|r| r["process_name"] == "app.exe")
        .expect("app.exe rule");
    assert_eq!(v6_rule["protocol"], "tcp6");
    assert_eq!(v6_rule["remote_ip"], "2620:1ec:c11::200");
    assert_eq!(v6_rule["process_key"], r"c:\مجلد\app.exe");

    let mapped_v4 = recs
        .iter()
        .find(|r| r["process_name"] == "sync.exe" && r["protocol"] == "tcp4")
        .expect("sync.exe tcp4 rule");
    assert_eq!(mapped_v4["remote_ip"], "140.82.121.4");
    assert_eq!(mapped_v4["process_key"], r"c:\users\<REDACTED>\sync.exe");

    let mapped_v6 = recs
        .iter()
        .find(|r| r["process_name"] == "sync.exe" && r["protocol"] == "tcp6")
        .expect("sync.exe tcp6 rule");
    assert_eq!(mapped_v6["remote_ip"], "::ffff:140.82.121.4");
    assert_eq!(mapped_v6["process_key"], r"c:\users\<REDACTED>\sync.exe");

    // 4. Trust bracketed IPv6 literal (`[2001:4860:4860::8888]`) and BiDi/ANSI process name,
    //    verifying CLI `baseline list` strips BiDi/ANSI and parses IPv6 rather than treating `[...]` as domain.
    let trust_bracketed = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "baseline",
            "trust",
            "--process",
            "dns_\u{202E}txt.exe\u{202C}\x1b]52;c;cHdu\x07",
            "--remote",
            "[2001:4860:4860::8888]",
            "--port",
            "53",
            "--protocol",
            "any",
        ])
        .output()
        .unwrap();
    assert!(
        trust_bracketed.status.success(),
        "bracketed IPv6 trust failed: {}",
        String::from_utf8_lossy(&trust_bracketed.stderr)
    );

    let list_out = Command::new(bin())
        .args(["--db", db.to_str().unwrap(), "baseline", "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8(list_out.stdout).unwrap();
    assert!(list_stdout.contains("2001:4860:4860::8888"));
    assert!(list_stdout.contains("dns_txt.exe"));
    assert!(!list_stdout.contains('\u{202E}'));
    assert!(!list_stdout.contains('\x1b'));
    assert!(!list_stdout.contains("cHdu"));
}
