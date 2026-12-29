use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use netledger::baseline::{lock_baseline, start_learning, trust_manual_destination};
use netledger::config::Config;
use netledger::dns::{is_verified_dns_hostname, CachedDnsResolver, StaticDnsBackend};
use netledger::engine::Engine;
use netledger::export::{
    export_to_path_with_options, export_to_writer_with_options, ExportDataset, ExportFormat,
    ExportOptions,
};
use netledger::model::{
    canonical_process_key, extract_process_basename, AlertStatus, BaselineScope, Protocol,
    QueryFilter, SignatureStatus,
};
use netledger::platform::sim::{DemoCollector, DemoProcessInspector};
use netledger::platform::{default_platform_providers, ConnectionCollector, ProcessInspector};
use netledger::sanitize::{format_ip_port, parse_ip_allow_brackets, sanitize_display};
use netledger::store::Store;
use netledger::tui::run_tui;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

/// NetLedger v1 — Local-first, strictly read-only Windows outbound connection logger.
#[derive(Debug, Parser)]
#[command(name = "netledger", version, about, long_about = None)]
struct Cli {
    /// Path to local SQLite ledger database.
    #[arg(long, env = "NETLEDGER_DB", global = true)]
    db: Option<PathBuf>,

    /// Directory where quick TUI CSV/JSON exports are written.
    #[arg(long, global = true)]
    export_dir: Option<PathBuf>,

    /// Socket table polling interval in milliseconds.
    #[arg(long, default_value_t = 1000, global = true)]
    poll_ms: u64,

    /// Initial baseline learning window in hours for new databases (0 = start in monitoring mode).
    #[arg(long, default_value_t = 24, global = true)]
    learn_hours: u64,

    /// Baseline match granularity: `exact_ip_port`, `host_or_ip_port`, or `domain_or_ip_port`.
    #[arg(long, default_value = "domain_or_ip_port", global = true)]
    scope: String,

    /// Disable reverse DNS lookups for zero-network air-gapped operation.
    #[arg(long, global = true)]
    no_dns: bool,

    /// Include loopback (`127.0.0.0/8` and `::1`) connections.
    #[arg(long, global = true)]
    include_loopback: bool,

    /// Only track globally routable (non-RFC1918 / non-link-local) remote IPs.
    #[arg(long, global = true)]
    public_only: bool,

    /// Suppress standalone alerts for unsigned binaries.
    #[arg(long, global = true)]
    no_unsigned_alert: bool,

    /// Event retention window in days (0 disables automatic pruning; default 90).
    #[arg(long, default_value_t = 90, global = true)]
    retention_days: u32,

    /// Run with simulated Windows workstation telemetry (no OS network access required).
    #[arg(long, global = true)]
    demo: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch the interactive ratatui terminal UI (default when no subcommand is specified).
    Tui,
    /// Run a headless read-only polling loop printing new alerts/events to stdout.
    Watch(WatchArgs),
    /// Show ledger summary statistics and baseline state.
    Status {
        /// Output status as pretty JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export ledger tables to CSV, JSON, or NDJSON.
    Export(ExportArgs),
    /// Securely purge historical connection events, alerts, and destinations and vacuum SQLite.
    Purge(PurgeArgs),
    /// Inspect or modify the learned outbound destination baseline.
    Baseline {
        #[command(subcommand)]
        action: BaselineCommand,
    },
    /// Inspect and triage outbound anomaly alerts.
    Alerts {
        #[command(subcommand)]
        action: AlertsCommand,
    },
}

#[derive(Debug, Args)]
struct PurgeArgs {
    /// Purge records older than this many days (preserves open unreviewed alerts).
    #[arg(long, conflicts_with = "all")]
    older_than_days: Option<u32>,

    /// Purge all historical connection events, alerts, and destinations (preserves baseline rules).
    #[arg(long, conflicts_with = "older_than_days")]
    all: bool,
}

#[derive(Debug, Args)]
struct WatchArgs {
    /// Optional maximum number of poll cycles before exiting (omit to run indefinitely).
    #[arg(long)]
    count: Option<u64>,

    /// Emit each poll summary and newly created alert as NDJSON lines.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ExportArgs {
    /// Dataset to export: connections, destinations, alerts, baseline, or processes.
    #[arg(long, short = 'd', default_value = "connections")]
    dataset: String,

    /// Output format: csv, json, or ndjson.
    #[arg(long, short = 'f', default_value = "csv")]
    format: String,

    /// Output file path (omit or pass `-` to write to stdout).
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,

    /// Filter by process name or executable path substring.
    #[arg(long)]
    process: Option<String>,

    /// Filter by remote IP, hostname, or domain substring.
    #[arg(long)]
    remote: Option<String>,

    /// Filter by remote port number.
    #[arg(long)]
    port: Option<u16>,

    /// Filter by Authenticode signature status.
    #[arg(long)]
    signature: Option<String>,

    /// Include records at or after this RFC 3339 timestamp.
    #[arg(long)]
    since: Option<String>,

    /// Include records at or before this RFC 3339 timestamp.
    #[arg(long)]
    until: Option<String>,

    /// When exporting alerts, include only currently open alerts.
    #[arg(long)]
    open_only: bool,

    /// Maximum number of rows to export.
    #[arg(long)]
    limit: Option<usize>,

    /// Redact OS usernames in paths, local IP addresses, and private/internal remote endpoints.
    #[arg(long)]
    redact: bool,
}

#[derive(Debug, Subcommand)]
enum BaselineCommand {
    /// List learned and manually trusted baseline rules.
    List {
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Lock the baseline immediately and enter Monitoring mode.
    Lock,
    /// Resume Learning mode for the specified number of minutes (preserving existing rules).
    Learn {
        #[arg(long, default_value_t = 60)]
        minutes: u64,
    },
    /// Manually trust an outbound destination for a process.
    Trust {
        /// Process executable path or name (e.g. `C:\Program Files\App\app.exe` or `app.exe`).
        #[arg(long)]
        process: String,
        /// Remote IP address or domain name to trust.
        #[arg(long)]
        remote: String,
        /// Optional remote port (omit for any port on this remote host).
        #[arg(long)]
        port: Option<u16>,
        /// Protocol (`tcp4`, `tcp6`, or `any` to trust both IPv4 and IPv6).
        #[arg(long, default_value = "any")]
        protocol: String,
        /// Optional note explaining why this rule was added.
        #[arg(long)]
        notes: Option<String>,
    },
    /// Remove a baseline rule by its numeric ID.
    Remove { id: i64 },
    /// Delete all baseline rules and restart learning mode.
    Reset {
        #[arg(long, default_value_t = 24)]
        learn_hours: u64,
    },
}

#[derive(Debug, Subcommand)]
enum AlertsCommand {
    /// List open alerts (or all alerts with `--all`).
    List {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Acknowledge an alert by ID.
    Ack { id: i64 },
    /// Trust an alert's destination, promoting it into the baseline.
    Trust { id: i64 },
    /// Dismiss an alert by ID.
    Dismiss { id: i64 },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = build_config(&cli)?;

    match cli.command.unwrap_or(Command::Tui) {
        Command::Tui => {
            let mut engine = build_engine(config, cli.demo)?;
            run_tui(&mut engine)?;
        }
        Command::Watch(args) => {
            let mut engine = build_engine(config, cli.demo)?;
            run_watch(&mut engine, &args)?;
        }
        Command::Status { json } => {
            let store = Store::open(&config.db_path, config.learning_duration)?;
            let stats = store.stats()?;
            let baseline_state = store.baseline_state()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "NetLedger v{} (strictly read-only)",
                    env!("CARGO_PKG_VERSION")
                );
                println!(
                    "Database       : {}",
                    sanitize_display(&config.db_path.display().to_string())
                );
                println!("Mode           : {}", baseline_state.mode);
                if let Some(ends) = baseline_state.learning_ends_at {
                    println!("Learning Until : {}", ends.to_rfc3339());
                }
                if let Some(locked) = baseline_state.locked_at {
                    println!("Locked At      : {}", locked.to_rfc3339());
                }
                println!("Processes      : {}", stats.total_processes);
                println!("Destinations   : {}", stats.total_destinations);
                println!("Logged Events  : {}", stats.total_events);
                println!("Baseline Rules : {}", stats.total_baseline_rules);
                println!(
                    "Open Alerts    : {} ({} high/critical)",
                    stats.open_alerts, stats.high_or_critical_open_alerts
                );
                println!("Unsigned Procs : {}", stats.unsigned_processes);
            }
        }
        Command::Export(args) => {
            let store = Store::open(&config.db_path, config.learning_duration)?;
            run_export(&store, &args)?;
        }
        Command::Purge(args) => {
            let store = Store::open(&config.db_path, config.learning_duration)?;
            run_purge(&store, &args)?;
        }
        Command::Baseline { action } => {
            let mut store = Store::open(&config.db_path, config.learning_duration)?;
            run_baseline_cmd(&mut store, action)?;
        }
        Command::Alerts { action } => {
            let store = Store::open(&config.db_path, config.learning_duration)?;
            run_alerts_cmd(&store, action, config.baseline_scope)?;
        }
    }

    Ok(())
}

fn build_config(cli: &Cli) -> Result<Config> {
    let mut cfg = Config::default();
    if let Some(ref db) = cli.db {
        cfg.db_path.clone_from(db);
    }
    if let Some(ref export_dir) = cli.export_dir {
        cfg.export_dir.clone_from(export_dir);
    }
    cfg.poll_interval = Duration::from_millis(cli.poll_ms.max(100));
    cfg.learning_duration = Duration::from_secs(cli.learn_hours.saturating_mul(3600));
    cfg.baseline_scope = BaselineScope::from_str(&cli.scope).map_err(|e| anyhow::anyhow!(e))?;
    cfg.enable_dns = !cli.no_dns;
    cfg.include_loopback = cli.include_loopback;
    cfg.include_private_ips = !cli.public_only;
    cfg.alert_on_unsigned = !cli.no_unsigned_alert;
    cfg.retention_days = if cli.retention_days == 0 {
        None
    } else {
        Some(cli.retention_days)
    };
    Ok(cfg)
}

fn build_engine(config: Config, demo: bool) -> Result<Engine> {
    let store = Store::open(&config.db_path, config.learning_duration)?;
    let (collector, inspector, dns): (
        Box<dyn ConnectionCollector>,
        Box<dyn ProcessInspector>,
        CachedDnsResolver,
    ) = if demo {
        (
            Box::new(DemoCollector::new()),
            Box::new(DemoProcessInspector::new()),
            CachedDnsResolver::new(
                Box::new(StaticDnsBackend::demo()),
                config.enable_dns,
                config.dns_cache_ttl,
                config.dns_negative_ttl,
                config.dns_cache_capacity,
            ),
        )
    } else {
        let (c, i) = default_platform_providers();
        let d = CachedDnsResolver::system(
            config.enable_dns,
            config.dns_cache_ttl,
            config.dns_negative_ttl,
            config.dns_cache_capacity,
        );
        (c, i, d)
    };

    Ok(Engine::new(config, store, collector, inspector, dns))
}

fn run_watch(engine: &mut Engine, args: &WatchArgs) -> Result<()> {
    let mut cycles = 0u64;
    if !args.json {
        println!(
            "NetLedger v{} watch mode — backend: {}",
            env!("CARGO_PKG_VERSION"),
            sanitize_display(engine.backend_name())
        );
    }

    loop {
        let report = engine.poll_once()?;
        cycles += 1;

        if args.json {
            let mut new_alerts = Vec::new();
            for id in &report.new_alert_ids {
                if let Some(mut alert) = engine.store().get_alert(*id)? {
                    sanitize_alert_fields(&mut alert);
                    new_alerts.push(alert);
                }
            }
            let payload = serde_json::json!({
                "observed_at": report.observed_at,
                "mode": report.mode,
                "active_connections": report.active_connections.len(),
                "new_sessions": report.new_sessions,
                "closed_sessions": report.closed_sessions,
                "auto_locked_baseline": report.auto_locked_baseline,
                "new_alerts": new_alerts,
            });
            println!("{}", serde_json::to_string(&payload)?);
        } else {
            if report.auto_locked_baseline {
                println!(
                    "[{}] Learning window elapsed — baseline locked (MONITORING)",
                    report.observed_at.format("%H:%M:%S")
                );
            }
            if report.new_sessions > 0 || !report.new_alert_ids.is_empty() || cycles == 1 {
                println!(
                    "[{}] mode={} active={} new_sessions={} closed={} new_alerts={}",
                    report.observed_at.format("%H:%M:%S"),
                    report.mode,
                    report.active_connections.len(),
                    report.new_sessions,
                    report.closed_sessions,
                    report.new_alert_ids.len()
                );
            }
            for id in &report.new_alert_ids {
                if let Some(alert) = engine.store().get_alert(*id)? {
                    println!(
                        "  ALERT #{} [{}][{}] {} -> {} ({}) — {}",
                        alert.id,
                        alert.severity.badge(),
                        alert.kind.label(),
                        sanitize_display(&alert.process_name),
                        format_ip_port(&alert.remote_ip, alert.remote_port),
                        alert.signature_status.short_badge(),
                        sanitize_display(&alert.reason)
                    );
                }
            }
        }

        if let Some(limit) = args.count {
            if cycles >= limit {
                break;
            }
        }

        std::thread::sleep(engine.config().poll_interval);
    }

    Ok(())
}

fn run_purge(store: &Store, args: &PurgeArgs) -> Result<()> {
    let summary = if args.all {
        store.purge_all_history()?
    } else if let Some(days) = args.older_than_days {
        let cutoff = Utc::now() - chrono::Duration::days(i64::from(days));
        store.purge_older_than(cutoff)?
    } else {
        bail!("specify either `--older-than-days <N>` or `--all`");
    };
    println!(
        "Purged {} event(s), {} alert(s), {} destination(s), and {} stale process(es) (WAL truncated & VACUUM complete).",
        summary.events_deleted,
        summary.alerts_deleted,
        summary.destinations_deleted,
        summary.processes_deleted
    );
    Ok(())
}

fn run_export(store: &Store, args: &ExportArgs) -> Result<()> {
    let dataset = ExportDataset::from_str(&args.dataset).map_err(|e| anyhow::anyhow!(e))?;
    let format = ExportFormat::from_str(&args.format).map_err(|e| anyhow::anyhow!(e))?;
    let signature_status = match args.signature {
        Some(ref s) => Some(SignatureStatus::from_str(s).map_err(|e| anyhow::anyhow!(e))?),
        None => None,
    };
    let since = parse_opt_ts(args.since.as_deref())?;
    let until = parse_opt_ts(args.until.as_deref())?;

    let filter = QueryFilter {
        process: args.process.clone(),
        remote: args.remote.clone(),
        port: args.port,
        signature_status,
        since,
        until,
        open_alerts_only: args.open_only,
        limit: args.limit,
    };
    let export_options = ExportOptions {
        redact: args.redact,
    };

    let write_stdout = match args.output.as_deref() {
        None => true,
        Some(p) => p.as_os_str() == "-",
    };

    if write_stdout {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        export_to_writer_with_options(
            store,
            dataset,
            format,
            &filter,
            &mut handle,
            export_options,
        )?;
        handle.flush()?;
    } else if let Some(ref path) = args.output {
        let count =
            export_to_path_with_options(store, dataset, format, &filter, path, export_options)?;
        println!(
            "Exported {count} {dataset} record(s) as {format} to {}",
            sanitize_display(&path.display().to_string())
        );
    }

    Ok(())
}

fn sanitize_alert_fields(alert: &mut netledger::model::Alert) {
    alert.process_key = sanitize_display(&alert.process_key);
    alert.process_name = sanitize_display(&alert.process_name);
    if let Some(ref mut exe) = alert.exe_path {
        *exe = sanitize_display(exe);
    }
    if let Some(ref mut signer) = alert.signer {
        *signer = sanitize_display(signer);
    }
    alert.remote_ip = sanitize_display(&alert.remote_ip);
    if let Some(ref mut host) = alert.remote_hostname {
        *host = sanitize_display(host);
    }
    if let Some(ref mut dom) = alert.remote_domain {
        *dom = sanitize_display(dom);
    }
    alert.reason = sanitize_display(&alert.reason);
}

fn resolve_trust_protocols(protocol_arg: &str, parsed_ip: Option<IpAddr>) -> Result<Vec<Protocol>> {
    let norm = protocol_arg.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "any" | "all") {
        let protos = match parsed_ip {
            Some(IpAddr::V4(_)) => vec![Protocol::Tcp4],
            Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
                vec![Protocol::Tcp4, Protocol::Tcp6]
            }
            Some(IpAddr::V6(_)) => vec![Protocol::Tcp6],
            None => vec![Protocol::Tcp4, Protocol::Tcp6],
        };
        return Ok(protos);
    }
    let proto = Protocol::from_str(&norm).map_err(|e| anyhow::anyhow!(e))?;
    Ok(vec![proto])
}

fn canonical_rule_ip_for_protocol(ip: IpAddr, proto: Protocol) -> String {
    match (proto, ip) {
        (Protocol::Tcp4, IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => IpAddr::V6(v6).to_string(),
        },
        (_, other) => other.to_string(),
    }
}

fn run_baseline_cmd(store: &mut Store, action: BaselineCommand) -> Result<()> {
    match action {
        BaselineCommand::List {
            process,
            remote,
            limit,
        } => {
            let filter = QueryFilter {
                process,
                remote,
                limit,
                ..QueryFilter::default()
            };
            let rules = store.query_baseline_rules(&filter)?;
            if rules.is_empty() {
                println!("No baseline rules recorded yet.");
                return Ok(());
            }
            println!(
                "{:<6} {:<20} {:<6} {:<18} {:<26} {:<6} {:<18} {:<7}",
                "ID", "PROCESS", "PROTO", "REMOTE IP", "DOMAIN", "PORT", "SOURCE", "MATCHES"
            );
            for r in rules {
                let proc_clean = sanitize_display(&r.process_name);
                let ip_clean = r
                    .remote_ip
                    .as_deref()
                    .map_or_else(|| "*".to_string(), sanitize_display);
                let dom_clean = r
                    .remote_domain
                    .as_deref()
                    .map_or_else(|| "-".to_string(), sanitize_display);
                println!(
                    "{:<6} {:<20} {:<6} {:<18} {:<26} {:<6} {:<18} {:<7}",
                    format!("#{}", r.id),
                    proc_clean,
                    r.protocol,
                    ip_clean,
                    dom_clean,
                    r.remote_port
                        .map_or_else(|| "*".to_string(), |p| p.to_string()),
                    r.source,
                    r.match_count
                );
            }
        }
        BaselineCommand::Lock => {
            let state = lock_baseline(store, Utc::now())?;
            println!(
                "Baseline locked at {} — mode is now {}.",
                state
                    .locked_at
                    .map_or_else(|| "-".to_string(), |t| t.to_rfc3339()),
                state.mode
            );
        }
        BaselineCommand::Learn { minutes } => {
            let state = start_learning(
                store,
                Utc::now(),
                Duration::from_secs(minutes.saturating_mul(60)),
            )?;
            println!(
                "Entered LEARNING mode until {} (existing baseline rules preserved).",
                state
                    .learning_ends_at
                    .map_or_else(|| "manual lock".to_string(), |t| t.to_rfc3339())
            );
        }
        BaselineCommand::Trust {
            process,
            remote,
            port,
            protocol,
            notes,
        } => {
            let parsed_ip = parse_ip_allow_brackets(&remote);
            let protocols = resolve_trust_protocols(&protocol, parsed_ip)?;
            let is_path = process.contains(['\\', '/']);
            let (exe_opt, proc_name) = if is_path {
                (
                    Some(process.as_str()),
                    extract_process_basename(&process).to_string(),
                )
            } else {
                (None, process.trim().to_string())
            };
            let proc_key = canonical_process_key(exe_opt, &proc_name);
            let remote_domain = if parsed_ip.is_some() {
                None
            } else {
                let dom = remote.trim().trim_end_matches('.').to_ascii_lowercase();
                if !is_verified_dns_hostname(&dom) {
                    bail!(
                        "invalid remote hostname or IP `{}`",
                        sanitize_display(&remote)
                    );
                }
                Some(dom)
            };

            let now = Utc::now();
            let ids: Vec<i64> =
                store.with_savepoint(|s| -> Result<Vec<i64>, netledger::store::StoreError> {
                    let mut added = Vec::with_capacity(protocols.len());
                    for proto in protocols {
                        let remote_ip =
                            parsed_ip.map(|ip| canonical_rule_ip_for_protocol(ip, proto));
                        let id = trust_manual_destination(
                            s,
                            proc_key.clone(),
                            proc_name.clone(),
                            proto,
                            remote_ip,
                            remote_domain.clone(),
                            port,
                            notes.clone(),
                            now,
                        )?;
                        added.push(id);
                    }
                    Ok(added)
                })?;

            if ids.len() == 1 {
                println!("Added trusted baseline rule #{}.", ids[0]);
            } else {
                let formatted: Vec<String> = ids.iter().map(|id| format!("#{id}")).collect();
                println!("Added trusted baseline rules {}.", formatted.join(", "));
            }
        }
        BaselineCommand::Remove { id } => {
            if store.remove_baseline_rule(id)? {
                println!("Removed baseline rule #{id}.");
            } else {
                bail!("Baseline rule #{id} not found");
            }
        }
        BaselineCommand::Reset { learn_hours } => {
            store.reset_baseline(
                Utc::now(),
                Duration::from_secs(learn_hours.saturating_mul(3600)),
            )?;
            println!("Baseline reset; learning mode started for {learn_hours} hour(s).");
        }
    }
    Ok(())
}

fn run_alerts_cmd(store: &Store, action: AlertsCommand, scope: BaselineScope) -> Result<()> {
    match action {
        AlertsCommand::List {
            all,
            process,
            remote,
            limit,
        } => {
            let filter = QueryFilter {
                process,
                remote,
                open_alerts_only: !all,
                limit,
                ..QueryFilter::default()
            };
            let alerts = store.query_alerts(&filter)?;
            if alerts.is_empty() {
                println!("No matching alerts.");
                return Ok(());
            }
            println!(
                "{:<6} {:<6} {:<12} {:<13} {:<18} {:<24} {:<10} {:<5}",
                "ID", "SEV", "KIND", "STATUS", "PROCESS", "REMOTE", "SIG", "HITS"
            );
            for a in alerts {
                println!(
                    "{:<6} {:<6} {:<12} {:<13} {:<18} {:<24} {:<10} {:<5}",
                    format!("#{}", a.id),
                    a.severity.badge(),
                    a.kind.label(),
                    a.status,
                    sanitize_display(&a.process_name),
                    format_ip_port(&a.remote_ip, a.remote_port),
                    a.signature_status.short_badge(),
                    a.occurrence_count
                );
            }
        }
        AlertsCommand::Ack { id } => {
            if store.update_alert_status(id, AlertStatus::Acknowledged)? {
                println!("Alert #{id} marked as acknowledged.");
            } else {
                bail!("Alert #{id} not found");
            }
        }
        AlertsCommand::Trust { id } => {
            if let Some(rule_id) = store.promote_alert_to_baseline(id, scope, Utc::now())? {
                println!("Alert #{id} trusted — promoted to baseline rule #{rule_id}.");
            } else {
                bail!("Alert #{id} not found");
            }
        }
        AlertsCommand::Dismiss { id } => {
            if store.update_alert_status(id, AlertStatus::Dismissed)? {
                println!("Alert #{id} dismissed.");
            } else {
                bail!("Alert #{id} not found");
            }
        }
    }
    Ok(())
}

fn parse_opt_ts(val: Option<&str>) -> Result<Option<DateTime<Utc>>> {
    val.map(|s| {
        DateTime::parse_from_rfc3339(s)
            .with_context(|| format!("invalid RFC 3339 timestamp `{}`", sanitize_display(s)))
            .map(|dt| dt.with_timezone(&Utc))
    })
    .transpose()
}
