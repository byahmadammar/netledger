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
    opts.open(path)
}

fn restrict_export_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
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
    match dataset {
        ExportDataset::Connections => {
            let mut rows = store.query_connection_events(filter)?;
            if options.redact {
                for row in &mut rows {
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
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Destinations => {
            let mut rows = store.query_destinations(filter)?;
            if options.redact {
                for row in &mut rows {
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
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Alerts => {
            let mut rows = store.query_alerts(filter)?;
            if options.redact {
                for row in &mut rows {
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
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Baseline => {
            let mut rows = store.query_baseline_rules(filter)?;
            if options.redact {
                for row in &mut rows {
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
                        }
                    }
                }
            }
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Processes => {
            let mut rows = store.query_processes(filter)?;
            if options.redact {
                for row in &mut rows {
                    row.process_key = redact_user_paths(&row.process_key);
                    if let Some(ref mut exe) = row.exe_path {
                        *exe = redact_user_paths(exe);
                    }
                }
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
            && input[i + 3..i + 8].eq_ignore_ascii_case("users")
            && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/')
        {
            let prefix_end = i + 9;
            let mut seg_end = prefix_end;
            while seg_end < bytes.len()
                && !matches!(bytes[seg_end], b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\t')
            {
                seg_end += 1;
            }
            let seg = &input[prefix_end..seg_end];
            if !seg.is_empty()
                && !seg.eq_ignore_ascii_case("public")
                && !seg.eq_ignore_ascii_case("default")
            {
                out.push_str(&input[i..prefix_end]);
                out.push_str(REDACTED);
                i = seg_end;
                continue;
            }
        }

        let prev_is_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'-';
        if prev_is_boundary && bytes[i] == b'/' {
            let mut matched = false;
            for marker in ["/Users/", "/home/"] {
                if input[i..].starts_with(marker) {
                    let prefix_end = i + marker.len();
                    let mut seg_end = prefix_end;
                    while seg_end < bytes.len()
                        && !matches!(bytes[seg_end], b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\t')
                    {
                        seg_end += 1;
                    }
                    let seg = &input[prefix_end..seg_end];
                    if !seg.is_empty() && !seg.eq_ignore_ascii_case("shared") {
                        out.push_str(marker);
                        out.push_str(REDACTED);
                        i = seg_end;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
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
