//! CSV, JSON, and NDJSON exporters for NetLedger datasets.

use crate::model::QueryFilter;
use crate::store::{Store, StoreError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supported export output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
    Ndjson,
}

impl ExportFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Ndjson => "ndjson",
        }
    }

    pub const fn extension(self) -> &'static str {
        self.as_str()
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for ExportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "csv" => Ok(Self::Csv),
            "json" => Ok(Self::Json),
            "ndjson" | "jsonl" => Ok(Self::Ndjson),
            other => Err(format!(
                "unsupported export format `{other}` (expected csv, json, or ndjson)"
            )),
        }
    }
}

/// Selectable ledger datasets for export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportDataset {
    Connections,
    Destinations,
    Alerts,
    Baseline,
    Processes,
}

impl ExportDataset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connections => "connections",
            Self::Destinations => "destinations",
            Self::Alerts => "alerts",
            Self::Baseline => "baseline",
            Self::Processes => "processes",
        }
    }
}

impl fmt::Display for ExportDataset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for ExportDataset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "connections" | "events" => Ok(Self::Connections),
            "destinations" | "dests" => Ok(Self::Destinations),
            "alerts" => Ok(Self::Alerts),
            "baseline" | "rules" => Ok(Self::Baseline),
            "processes" | "procs" => Ok(Self::Processes),
            other => Err(format!(
                "unknown dataset `{other}` (expected connections, destinations, alerts, baseline, or processes)"
            )),
        }
    }
}

/// Errors produced during CSV/JSON export.
#[derive(Debug, Error)]
pub enum ExportError {
    #[error("storage query failed: {0}")]
    Store(#[from] StoreError),
    #[error("CSV serialization error: {0}")]
    Csv(#[from] csv::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type ExportResult<T> = Result<T, ExportError>;

#[derive(Debug, Serialize)]
struct JsonEnvelope<'a, T: Serialize> {
    schema_version: u32,
    exported_at: DateTime<Utc>,
    dataset: &'static str,
    count: usize,
    records: &'a [T],
}

/// Options controlling export privacy redaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportOptions {
    /// Scrub OS usernames from paths, mask `local_ip`, and mask private/local remote IPs/hostnames.
    pub redact: bool,
}

/// Exports the requested dataset from `store` atomically to a file at `path`.
/// Returns the number of exported records.
pub fn export_to_path(
    store: &Store,
    dataset: ExportDataset,
    format: ExportFormat,
    filter: &QueryFilter,
    path: &Path,
) -> ExportResult<usize> {
    export_to_path_with_options(
        store,
        dataset,
        format,
        filter,
        path,
        ExportOptions::default(),
    )
}

/// Exports the requested dataset from `store` atomically to a file at `path` with explicit privacy
/// options and owner-only permissions (`0600`) on Unix.
pub fn export_to_path_with_options(
    store: &Store,
    dataset: ExportDataset,
    format: ExportFormat,
    filter: &QueryFilter,
    path: &Path,
    options: ExportOptions,
) -> ExportResult<usize> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let pid = std::process::id();

    let (tmp_path, tmp_file) = loop {
        let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.netledger-tmp-{pid}-{seq}"));
        match create_private_temp_file(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(ExportError::Io(e)),
        }
    };

    let export_res = (|| -> ExportResult<usize> {
        let mut writer = BufWriter::new(tmp_file);
        let count =
            export_to_writer_with_options(store, dataset, format, filter, &mut writer, options)?;
        writer.flush()?;
        let file = writer
            .into_inner()
            .map_err(|err| ExportError::Io(err.into_error()))?;
        file.sync_all()?;
        Ok(count)
    })();

    let count = match export_res {
        Ok(c) => c,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = replace_file_atomically(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ExportError::Io(err));
    }

    restrict_export_permissions(path)?;
    Ok(count)
}

fn create_private_temp_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(windows)]
    {
        let _ = crate::platform::restrict_path_owner_only(path, false);
    }
    Ok(file)
}

fn restrict_export_permissions(path: &Path) -> std::io::Result<()> {
    crate::platform::restrict_path_owner_only(path, false)
}

fn replace_file_atomically(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err) if dest.exists() => {
            // On Windows, std::fs::rename may fail if destination already exists on older FS layers.
            fs::remove_file(dest)?;
            fs::rename(tmp_path, dest).map_err(|_| err)
        }
        Err(err) => Err(err),
    }
}

const CSV_FORMULA_TRIGGERS: &[char] = &['=', '+', '-', '@', '\t', '\r', '\n', '|'];

/// Neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, or any
/// leading whitespace/control/`BiDi` prefix followed by a formula trigger) in a CSV cell by
/// prepending a single quote `'` per OWASP CSV Injection guidelines.
pub fn sanitize_csv_cell(value: &str) -> String {
    let trimmed_leading = value.trim_start_matches(|c: char| {
        c.is_whitespace()
            || c.is_control()
            || crate::sanitize::is_bidi_control(c)
            || c == '\u{FEFF}'
    });
    if value.starts_with(CSV_FORMULA_TRIGGERS)
        || trimmed_leading.starts_with(['=', '+', '-', '@', '|'])
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn clean_export_str(s: &mut String, is_csv: bool) {
    *s = crate::sanitize::sanitize_display(s);
    if is_csv {
        let sanitized = sanitize_csv_cell(s);
        if sanitized.len() != s.len() {
            *s = sanitized;
        }
    }
}

fn clean_export_opt(opt: &mut Option<String>, is_csv: bool) {
    if let Some(ref mut s) = opt {
        clean_export_str(s, is_csv);
    }
}

/// Exports the requested dataset from `store` into any `Write` sink.
/// Returns the number of exported records.
pub fn export_to_writer<W: Write>(
    store: &Store,
    dataset: ExportDataset,
    format: ExportFormat,
    filter: &QueryFilter,
    writer: W,
) -> ExportResult<usize> {
    export_to_writer_with_options(
        store,
        dataset,
        format,
        filter,
        writer,
        ExportOptions::default(),
    )
}

/// Exports the requested dataset from `store` into any `Write` sink with explicit privacy options.
pub fn export_to_writer_with_options<W: Write>(
    store: &Store,
    dataset: ExportDataset,
    format: ExportFormat,
    filter: &QueryFilter,
    writer: W,
    options: ExportOptions,
) -> ExportResult<usize> {
    let is_csv = format == ExportFormat::Csv;
    match dataset {
        ExportDataset::Connections => {
            let mut rows = store.query_connection_events(filter)?;
            for row in &mut rows {
                if options.redact {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut exe) = row.exe_path {
                        *exe = redact_user_paths(exe);
                    }
                    row.local_ip = "<REDACTED-LOCAL-IP>".to_string();
                    redact_remote_if_private(
                        &mut row.remote_ip,
                        &mut row.remote_hostname,
                        &mut row.remote_domain,
                    );
                }
                clean_export_str(&mut row.process_key, is_csv);
                clean_export_str(&mut row.process_name, is_csv);
                clean_export_opt(&mut row.exe_path, is_csv);
                clean_export_opt(&mut row.sha256, is_csv);
                clean_export_opt(&mut row.signer, is_csv);
                clean_export_str(&mut row.local_ip, is_csv);
                clean_export_str(&mut row.remote_ip, is_csv);
                clean_export_opt(&mut row.remote_hostname, is_csv);
                clean_export_opt(&mut row.remote_domain, is_csv);
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Destinations => {
            let mut rows = store.query_destinations(filter)?;
            for row in &mut rows {
                if options.redact {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut exe) = row.exe_path {
                        *exe = redact_user_paths(exe);
                    }
                    redact_remote_if_private(
                        &mut row.remote_ip,
                        &mut row.remote_hostname,
                        &mut row.remote_domain,
                    );
                }
                clean_export_str(&mut row.process_key, is_csv);
                clean_export_str(&mut row.process_name, is_csv);
                clean_export_opt(&mut row.exe_path, is_csv);
                clean_export_opt(&mut row.signer, is_csv);
                clean_export_str(&mut row.remote_ip, is_csv);
                clean_export_opt(&mut row.remote_hostname, is_csv);
                clean_export_opt(&mut row.remote_domain, is_csv);
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Alerts => {
            let mut rows = store.query_alerts(filter)?;
            for row in &mut rows {
                if options.redact {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut exe) = row.exe_path {
                        *exe = redact_user_paths(exe);
                    }
                    row.reason = redact_user_paths(&row.reason);
                    redact_remote_if_private(
                        &mut row.remote_ip,
                        &mut row.remote_hostname,
                        &mut row.remote_domain,
                    );
                }
                clean_export_str(&mut row.process_key, is_csv);
                clean_export_str(&mut row.process_name, is_csv);
                clean_export_opt(&mut row.exe_path, is_csv);
                clean_export_opt(&mut row.signer, is_csv);
                clean_export_str(&mut row.remote_ip, is_csv);
                clean_export_opt(&mut row.remote_hostname, is_csv);
                clean_export_opt(&mut row.remote_domain, is_csv);
                clean_export_str(&mut row.reason, is_csv);
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Baseline => {
            let mut rows = store.query_baseline_rules(filter)?;
            for row in &mut rows {
                if options.redact {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut notes) = row.notes {
                        *notes = redact_user_paths(notes);
                    }
                    if let Some(ref mut ip_str) = row.remote_ip {
                        if ip_str
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(crate::config::is_private_or_local_ip)
                        {
                            *ip_str = "<REDACTED-PRIVATE-IP>".to_string();
                            if row.remote_domain.is_some() {
                                row.remote_domain = Some("<REDACTED-INTERNAL-DOMAIN>".to_string());
                            }
                        }
                    }
                }
                clean_export_str(&mut row.process_key, is_csv);
                clean_export_str(&mut row.process_name, is_csv);
                clean_export_opt(&mut row.remote_ip, is_csv);
                clean_export_opt(&mut row.remote_domain, is_csv);
                clean_export_opt(&mut row.notes, is_csv);
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Processes => {
            let mut rows = store.query_processes(filter)?;
            for row in &mut rows {
                if options.redact {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut exe) = row.exe_path {
                        *exe = redact_user_paths(exe);
                    }
                }
                clean_export_str(&mut row.process_key, is_csv);
                clean_export_str(&mut row.process_name, is_csv);
                clean_export_opt(&mut row.exe_path, is_csv);
                clean_export_opt(&mut row.sha256, is_csv);
                clean_export_opt(&mut row.signer, is_csv);
                clean_export_opt(&mut row.signature_detail, is_csv);
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
    }
}

fn redact_remote_if_private(
    remote_ip: &mut String,
    remote_hostname: &mut Option<String>,
    remote_domain: &mut Option<String>,
) {
    if remote_ip
        .parse::<std::net::IpAddr>()
        .is_ok_and(crate::config::is_private_or_local_ip)
    {
        *remote_ip = "<REDACTED-PRIVATE-IP>".to_string();
        if remote_hostname.is_some() {
            *remote_hostname = Some("<REDACTED-INTERNAL-HOST>".to_string());
        }
        if remote_domain.is_some() {
            *remote_domain = Some("<REDACTED-INTERNAL-DOMAIN>".to_string());
        }
    }
}

/// Redacts OS username segments inside Windows (`C:\Users\<name>`) and Unix (`/home/<name>`, `/Users/<name>`) paths.
pub fn redact_user_paths(input: &str) -> String {
    const REDACTED: &str = "<REDACTED>";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/')
        {
            let prefix_end = i + 9;
            let mut seg_end = prefix_end;
            while seg_end < bytes.len()
                && !matches!(
                    bytes[seg_end],
                    b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n' | b'\0'
                )
            {
                seg_end += 1;
            }
            if let (Some(prefix), Some(seg)) =
                (input.get(i..prefix_end), input.get(prefix_end..seg_end))
            {
                if !seg.is_empty()
                    && !seg.eq_ignore_ascii_case("public")
                    && !seg.eq_ignore_ascii_case("default")
                {
                    out.push_str(prefix);
                    out.push_str(REDACTED);
                    i = seg_end;
                    continue;
                }
            }
        }

        let prev_is_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'-';
        if prev_is_boundary && bytes[i] == b'/' {
            let mut matched = false;
            for marker in ["/Users/", "/home/"] {
                if input.get(i..).is_some_and(|rest| rest.starts_with(marker)) {
                    let prefix_end = i + marker.len();
                    let mut seg_end = prefix_end;
                    while seg_end < bytes.len()
                        && !matches!(
                            bytes[seg_end],
                            b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n' | b'\0'
                        )
                    {
                        seg_end += 1;
                    }
                    if let Some(seg) = input.get(prefix_end..seg_end) {
                        if !seg.is_empty() && !seg.eq_ignore_ascii_case("shared") {
                            out.push_str(marker);
                            out.push_str(REDACTED);
                            i = seg_end;
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                continue;
            }
        }

        let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn write_records<T: Serialize, W: Write>(
    dataset: ExportDataset,
    format: ExportFormat,
    records: &[T],
    mut writer: W,
) -> ExportResult<()> {
    match format {
        ExportFormat::Csv => {
            let mut csv_writer = csv::WriterBuilder::new()
                .has_headers(true)
                .from_writer(writer);
            if records.is_empty() {
                csv_writer.write_record(empty_csv_headers(dataset))?;
            } else {
                for rec in records {
                    csv_writer.serialize(rec)?;
                }
            }
            csv_writer.flush()?;
        }
        ExportFormat::Json => {
            let envelope = JsonEnvelope {
                schema_version: 1,
                exported_at: Utc::now(),
                dataset: dataset.as_str(),
                count: records.len(),
                records,
            };
            serde_json::to_writer_pretty(&mut writer, &envelope)?;
            writeln!(writer)?;
        }
        ExportFormat::Ndjson => {
            for rec in records {
                serde_json::to_writer(&mut writer, rec)?;
                writeln!(writer)?;
            }
        }
    }
    Ok(())
}

const fn empty_csv_headers(dataset: ExportDataset) -> &'static [&'static str] {
    match dataset {
        ExportDataset::Connections => &[
            "id",
            "observed_at",
            "pid",
            "process_key",
            "process_name",
            "exe_path",
            "sha256",
            "signature_status",
            "signer",
            "protocol",
            "local_ip",
            "local_port",
            "remote_ip",
            "remote_hostname",
            "remote_domain",
            "remote_port",
            "state",
            "is_baselined",
        ],
        ExportDataset::Destinations => &[
            "id",
            "process_key",
            "process_name",
            "exe_path",
            "signature_status",
            "signer",
            "protocol",
            "remote_ip",
            "remote_hostname",
            "remote_domain",
            "remote_port",
            "first_seen_at",
            "last_seen_at",
            "hit_count",
            "last_state",
            "is_baselined",
        ],
        ExportDataset::Alerts => &[
            "id",
            "kind",
            "severity",
            "status",
            "process_key",
            "process_name",
            "exe_path",
            "signature_status",
            "signer",
            "protocol",
            "remote_ip",
            "remote_hostname",
            "remote_domain",
            "remote_port",
            "reason",
            "first_seen_at",
            "last_seen_at",
            "occurrence_count",
        ],
        ExportDataset::Baseline => &[
            "id",
            "process_key",
            "process_name",
            "protocol",
            "remote_ip",
            "remote_domain",
            "remote_port",
            "source",
            "notes",
            "created_at",
            "last_matched_at",
            "match_count",
        ],
        ExportDataset::Processes => &[
            "process_key",
            "process_name",
            "exe_path",
            "sha256",
            "signature_status",
            "signer",
            "is_catalog_signed",
            "signature_detail",
            "baselined",
            "first_seen_at",
            "last_seen_at",
            "total_connections",
            "unique_destinations",
            "open_alerts",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BaselineSource, Protocol};
    use crate::store::NewBaselineRule;
    use std::time::Duration;

    #[test]
    fn csv_export_neutralizes_formula_injection_while_json_preserves_raw_strings() {
        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("+SUM(1,2)"), "'+SUM(1,2)");
        assert_eq!(sanitize_csv_cell("-2+3+cmd"), "'-2+3+cmd");
        assert_eq!(sanitize_csv_cell("@ malicious"), "'@ malicious");
        assert_eq!(
            sanitize_csv_cell("  =HYPERLINK(\"http://evil\")"),
            "'  =HYPERLINK(\"http://evil\")"
        );
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(
            sanitize_csv_cell("\n=CMD|' /C calc'!A0"),
            "'\n=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell(" \t=1+1"), "' \t=1+1");
        assert_eq!(sanitize_csv_cell(" \r=1+1"), "' \r=1+1");
        assert_eq!(sanitize_csv_cell("normal_app.exe"), "normal_app.exe");

        let store = Store::open_in_memory(Duration::from_secs(60)).unwrap();
        store
            .add_baseline_rule(&NewBaselineRule {
                process_key: "name:=calc.exe".to_string(),
                process_name: "=calc.exe".to_string(),
                protocol: Protocol::Tcp4,
                remote_ip: Some("198.51.100.10".to_string()),
                remote_domain: None,
                remote_port: Some(443),
                source: BaselineSource::Manual,
                notes: Some("@SUM(A1:A2)".to_string()),
                created_at: Utc::now(),
            })
            .unwrap();

        let mut csv_buf = Vec::new();
        export_to_writer(
            &store,
            ExportDataset::Baseline,
            ExportFormat::Csv,
            &QueryFilter::default(),
            &mut csv_buf,
        )
        .unwrap();
        let csv_out = String::from_utf8(csv_buf).unwrap();
        assert!(
            csv_out.contains("'=calc.exe"),
            "CSV must neutralize `=` prefix: {csv_out}"
        );
        assert!(
            csv_out.contains("'@SUM(A1:A2)"),
            "CSV must neutralize `@` prefix: {csv_out}"
        );

        let mut json_buf = Vec::new();
        export_to_writer(
            &store,
            ExportDataset::Baseline,
            ExportFormat::Json,
            &QueryFilter::default(),
            &mut json_buf,
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed["records"][0]["process_name"], "=calc.exe");
        assert_eq!(parsed["records"][0]["notes"], "@SUM(A1:A2)");
    }

    #[test]
    fn redact_user_paths_handles_multibyte_utf8_multiline_and_baseline_private_domains() {
        // Multi-byte UTF-8 paths where byte offset `i + 8` falls mid-codepoint MUST NOT panic.
        assert_eq!(redact_user_paths(r"C:\مجلد\app.exe"), r"C:\مجلد\app.exe");
        assert_eq!(
            redact_user_paths(r"C:\日本語\app.exe"),
            r"C:\日本語\app.exe"
        );
        assert_eq!(
            redact_user_paths(r"C:\Users\أحمد\app.exe"),
            r"C:\Users\<REDACTED>\app.exe"
        );
        // Multiline notes must stop redaction at `\r` / `\n` instead of eating the next line.
        assert_eq!(
            redact_user_paths("path C:\\Users\\alice\nsecond line\r\n/home/bob\nthird"),
            "path C:\\Users\\<REDACTED>\nsecond line\r\n/home/<REDACTED>\nthird"
        );

        // Baseline `--redact` must also scrub `remote_domain` when `remote_ip` is private.
        let store = Store::open_in_memory(Duration::from_secs(60)).unwrap();
        store
            .add_baseline_rule(&NewBaselineRule {
                process_key: r"c:\users\أحمد\tool.exe".to_string(),
                process_name: "tool.exe".to_string(),
                protocol: Protocol::Tcp4,
                remote_ip: Some("10.0.0.5".to_string()),
                remote_domain: Some("git.corp.local".to_string()),
                remote_port: Some(443),
                source: BaselineSource::Manual,
                notes: Some(r"C:\مجلد\tool.exe".to_string()),
                created_at: Utc::now(),
            })
            .unwrap();

        let mut buf = Vec::new();
        export_to_writer_with_options(
            &store,
            ExportDataset::Baseline,
            ExportFormat::Json,
            &QueryFilter::default(),
            &mut buf,
            ExportOptions { redact: true },
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(
            parsed["records"][0]["process_key"],
            r"c:\users\<REDACTED>\tool.exe"
        );
        assert_eq!(parsed["records"][0]["remote_ip"], "<REDACTED-PRIVATE-IP>");
        assert_eq!(
            parsed["records"][0]["remote_domain"],
            "<REDACTED-INTERNAL-DOMAIN>"
        );
        assert_eq!(parsed["records"][0]["notes"], r"C:\مجلد\tool.exe");
    }

    #[test]
    fn exports_strip_bidi_ansi_osc52_and_guard_pipe_and_smuggled_csv_formulas_without_mutating_store(
    ) {
        use crate::sanitize::has_unsafe_display_chars;

        // Direct pipe `|` and BiDi/control-prefixed formula triggers are neutralized in CSV.
        assert_eq!(sanitize_csv_cell("|calc.exe"), "'|calc.exe");
        assert_eq!(sanitize_csv_cell("  |powershell"), "'  |powershell");
        assert_eq!(sanitize_csv_cell("\u{202E}=CMD"), "'\u{202E}=CMD");

        let store = Store::open_in_memory(Duration::from_secs(60)).unwrap();
        let raw_key = "name:\u{202E}|evil.exe\u{202C}".to_string();
        let raw_proc = "\x1b]52;c;cHduZWQ=\x07\u{202E}|evil.exe\u{202C}".to_string();
        let raw_notes =
            "note\r\n\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\\0\u{009B}31mRED"
                .to_string();

        let rule_id = store
            .add_baseline_rule(&NewBaselineRule {
                process_key: raw_key.clone(),
                process_name: raw_proc.clone(),
                protocol: Protocol::Tcp4,
                remote_ip: Some("198.51.100.42".to_string()),
                remote_domain: Some("safe.example\u{200F}".to_string()),
                remote_port: Some(443),
                source: BaselineSource::Manual,
                notes: Some(raw_notes),
                created_at: Utc::now(),
            })
            .unwrap();
        assert!(rule_id > 0);

        // Underlying SQLite baseline identifier MUST remain byte-exact for forensic matching.
        let stored_rules = store.query_baseline_rules(&QueryFilter::default()).unwrap();
        assert_eq!(stored_rules[0].process_key, raw_key);
        assert_eq!(stored_rules[0].process_name, raw_proc);

        // CSV export strips OSC 52/BiDi/ANSI/NUL AND then neutralizes the exposed leading `|`!
        let mut csv_buf = Vec::new();
        export_to_writer(
            &store,
            ExportDataset::Baseline,
            ExportFormat::Csv,
            &QueryFilter::default(),
            &mut csv_buf,
        )
        .unwrap();
        let csv_out = String::from_utf8(csv_buf).unwrap();
        assert!(
            csv_out.contains("'|evil.exe"),
            "CSV must strip OSC52/BiDi and quote leading `|`: {csv_out}"
        );
        assert!(!csv_out.contains("cHduZWQ="));
        assert!(!csv_out.contains("https://evil.example"));
        assert!(!csv_out.contains('\x1b'));
        assert!(!csv_out.contains('\u{202E}'));

        // NDJSON (JSONL) and JSON exports strip BiDi/ANSI/OSC/C0/C1/NUL cleanly.
        for fmt in [ExportFormat::Ndjson, ExportFormat::Json] {
            let mut out_buf = Vec::new();
            export_to_writer(
                &store,
                ExportDataset::Baseline,
                fmt,
                &QueryFilter::default(),
                &mut out_buf,
            )
            .unwrap();
            let text = String::from_utf8(out_buf).unwrap();
            assert!(!text.contains("cHduZWQ="));
            assert!(!text.contains("https://evil.example"));
            for line in text.lines() {
                assert!(
                    !has_unsafe_display_chars(line),
                    "exported {fmt} line contained unsafe control/BiDi char: {line:?}"
                );
            }
        }
    }
}
