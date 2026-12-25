//! CSV, JSON, and NDJSON exporters for NetLedger datasets.

use crate::model::QueryFilter;
use crate::store::{Store, StoreError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::str::FromStr;
use thiserror::Error;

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

/// Exports the requested dataset from `store` to a file at `path`.
/// Returns the number of exported records.
pub fn export_to_path(
    store: &Store,
    dataset: ExportDataset,
    format: ExportFormat,
    filter: &QueryFilter,
    path: &Path,
) -> ExportResult<usize> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    let count = export_to_writer(store, dataset, format, filter, &mut writer)?;
    writer.flush()?;
    Ok(count)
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
    match dataset {
        ExportDataset::Connections => {
            let rows = store.query_connection_events(filter)?;
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Destinations => {
            let rows = store.query_destinations(filter)?;
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Alerts => {
            let rows = store.query_alerts(filter)?;
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Baseline => {
            let rows = store.query_baseline_rules(filter)?;
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
        ExportDataset::Processes => {
            let rows = store.query_processes(filter)?;
            write_records(dataset, format, &rows, writer)?;
            Ok(rows.len())
        }
    }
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
