//! **NetLedger v1** — a local-first, strictly read-only Windows outbound connection logger.
//!
//! Tracks per-process outbound TCP connections using Windows IP Helper APIs (`GetExtendedTcpTable`),
//! resolves executable paths, SHA-256 digests, and Authenticode/Catalog binary signatures
//! (`WinVerifyTrust` + `CryptCATAdmin*`), learns a per-process destination baseline in SQLite,
//! raises deduplicated anomaly alerts, exports CSV/JSON/NDJSON reports, and provides an
//! interactive `ratatui` TUI — all without any kernel packet driver or firewall modification.

pub mod baseline;
pub mod config;
pub mod dns;
pub mod engine;
pub mod export;
pub mod model;
pub mod platform;
pub mod sanitize;
pub mod store;
pub mod tui;
