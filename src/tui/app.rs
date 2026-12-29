//! Pure, headless-testable TUI state machine for NetLedger.

use crate::engine::{LiveConnection, PollReport};
use crate::export::{ExportDataset, ExportFormat};
use crate::model::{
    Alert, AlertStatus, BaselineRule, BaselineSource, LedgerStats, OperatingMode, ProcessRecord,
    QueryFilter,
};
use crate::sanitize::{format_addr_port, format_ip_port, is_bidi_control, sanitize_display};
use crate::store::{Store, StoreResult};
use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::cell::Cell;

/// Top-level views in the NetLedger TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Live,
    Alerts,
    Processes,
    Baseline,
}

impl Tab {
    pub const ALL: [Self; 4] = [Self::Live, Self::Alerts, Self::Processes, Self::Baseline];

    pub const fn index(self) -> usize {
        match self {
            Self::Live => 0,
            Self::Alerts => 1,
            Self::Processes => 2,
            Self::Baseline => 3,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Live => Self::Alerts,
            Self::Alerts => Self::Processes,
            Self::Processes => Self::Baseline,
            Self::Baseline => Self::Live,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Live => Self::Baseline,
            Self::Alerts => Self::Live,
            Self::Processes => Self::Alerts,
            Self::Baseline => Self::Processes,
        }
    }

    pub const fn export_dataset(self) -> ExportDataset {
        match self {
            Self::Live => ExportDataset::Connections,
            Self::Alerts => ExportDataset::Alerts,
            Self::Processes => ExportDataset::Processes,
            Self::Baseline => ExportDataset::Baseline,
        }
    }
}

/// Quick semantic filter toggle cycled via `f` / `F`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuickFilter {
    #[default]
    All,
    Untrusted,
    New,
    Baseline,
}

impl QuickFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Untrusted, Self::New, Self::Baseline];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Untrusted,
            Self::Untrusted => Self::New,
            Self::New => Self::Baseline,
            Self::Baseline => Self::All,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::All => Self::Baseline,
            Self::Untrusted => Self::All,
            Self::New => Self::Untrusted,
            Self::Baseline => Self::New,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Untrusted => "Untrusted",
            Self::New => "New/Alert",
            Self::Baseline => "Baselined",
        }
    }
}

/// Table sort order cycled via `s` / `S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortMode {
    #[default]
    Anomaly,
    Process,
    Endpoint,
    Activity,
    Recent,
}

impl SortMode {
    pub const ALL: [Self; 5] = [
        Self::Anomaly,
        Self::Process,
        Self::Endpoint,
        Self::Activity,
        Self::Recent,
    ];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Anomaly => Self::Process,
            Self::Process => Self::Endpoint,
            Self::Endpoint => Self::Activity,
            Self::Activity => Self::Recent,
            Self::Recent => Self::Anomaly,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Anomaly => Self::Recent,
            Self::Process => Self::Anomaly,
            Self::Endpoint => Self::Process,
            Self::Activity => Self::Endpoint,
            Self::Recent => Self::Activity,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Anomaly => "Anomaly↓",
            Self::Process => "Process↑",
            Self::Endpoint => "Endpoint↑",
            Self::Activity => "Hits↓",
            Self::Recent => "Recent↓",
        }
    }
}

/// Side-effect action requested by a user keystroke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppAction {
    None,
    Quit,
    RefreshNow,
    ToggleBaselineMode,
    AckAlert(i64),
    TrustAlert(i64),
    DismissAlert(i64),
    TrustLiveSelected,
    DeleteBaselineRule(i64),
    Export {
        dataset: ExportDataset,
        format: ExportFormat,
    },
}

/// Maximum rows fetched per persisted SQLite table view in the interactive TUI.
pub const TUI_VIEW_ROW_CAP: usize = 500;

/// Point-in-time snapshot of persisted SQLite views captured on the background worker thread.
#[derive(Debug, Clone)]
pub struct StoreSnapshot {
    pub alerts: Vec<Alert>,
    pub processes: Vec<ProcessRecord>,
    pub baseline_rules: Vec<BaselineRule>,
    pub stats: LedgerStats,
}

impl StoreSnapshot {
    /// Queries the top [`TUI_VIEW_ROW_CAP`] rows of each TUI view plus summary stats from `store`.
    pub fn capture(store: &Store) -> StoreResult<Self> {
        let filter = QueryFilter {
            limit: Some(TUI_VIEW_ROW_CAP),
            ..QueryFilter::default()
        };
        Ok(Self {
            alerts: store.query_alerts(&filter)?,
            processes: store.query_processes(&filter)?,
            baseline_rules: store.query_baseline_rules(&filter)?,
            stats: store.stats()?,
        })
    }
}

/// Complete state of the interactive NetLedger TUI.
#[derive(Debug)]
pub struct TuiApp {
    pub active_tab: Tab,
    pub backend_name: String,
    pub live_connections: Vec<LiveConnection>,
    pub alerts: Vec<Alert>,
    pub processes: Vec<ProcessRecord>,
    pub baseline_rules: Vec<BaselineRule>,
    pub stats: LedgerStats,
    pub selected: [usize; 4],
    pub paused: bool,
    pub search_mode: bool,
    pub search_query: String,
    pub quick_filter: QuickFilter,
    pub sort_mode: SortMode,
    pub show_inspector: bool,
    pub inspector_scroll: u16,
    pub(crate) last_inspector_max_scroll: Cell<u16>,
    pub show_detail: bool,
    pub show_help: bool,
    pub modal_scroll: u16,
    pub(crate) last_modal_max_scroll: Cell<u16>,
    pub status_message: Option<String>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(backend_name: impl Into<String>, stats: LedgerStats) -> Self {
        Self {
            active_tab: Tab::Live,
            backend_name: sanitize_display(&backend_name.into()),
            live_connections: Vec::new(),
            alerts: Vec::new(),
            processes: Vec::new(),
            baseline_rules: Vec::new(),
            stats,
            selected: [0; 4],
            paused: false,
            search_mode: false,
            search_query: String::new(),
            quick_filter: QuickFilter::All,
            sort_mode: SortMode::Anomaly,
            show_inspector: true,
            inspector_scroll: 0,
            last_inspector_max_scroll: Cell::new(u16::MAX),
            show_detail: false,
            show_help: false,
            modal_scroll: 0,
            last_modal_max_scroll: Cell::new(u16::MAX),
            status_message: None,
            last_poll_at: None,
            should_quit: false,
        }
    }

    /// Applies the latest poll report and refreshes cached SQLite views synchronously.
    pub fn apply_poll(&mut self, report: PollReport, store: &Store) -> StoreResult<()> {
        let snapshot = StoreSnapshot::capture(store)?;
        self.apply_poll_snapshot(report, snapshot);
        Ok(())
    }

    /// Applies a pre-captured `(PollReport, StoreSnapshot)` delivered from the background worker
    /// thread without performing any blocking I/O on the UI thread.
    pub fn apply_poll_snapshot(&mut self, report: PollReport, snapshot: StoreSnapshot) {
        self.last_poll_at = Some(report.observed_at);
        self.live_connections = report.active_connections;
        if report.auto_locked_baseline {
            self.status_message =
                Some("Learning window elapsed — baseline automatically locked (MONITORING)".into());
        } else if !report.new_alert_ids.is_empty() {
            let count = report.new_alert_ids.len();
            self.status_message = Some(format!(
                "Raised {count} new outbound alert{} — press [2] to review",
                if count == 1 { "" } else { "s" }
            ));
        }
        self.apply_store_snapshot(snapshot);
    }

    /// Applies a pre-captured [`StoreSnapshot`] without touching SQLite on the UI thread.
    pub fn apply_store_snapshot(&mut self, snapshot: StoreSnapshot) {
        self.alerts = snapshot.alerts;
        self.processes = snapshot.processes;
        self.baseline_rules = snapshot.baseline_rules;
        self.stats = snapshot.stats;
        self.clamp_selections();
    }

    /// Reloads persisted tables and ledger stats from SQLite.
    pub fn refresh_from_store(&mut self, store: &Store) -> StoreResult<()> {
        let snapshot = StoreSnapshot::capture(store)?;
        self.apply_store_snapshot(snapshot);
        Ok(())
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_message = Some(sanitize_display(&msg.into()));
    }

    /// Returns filtered and sorted indices of `live_connections`.
    pub fn filtered_live_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .live_connections
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let o = &c.observation;
                let passes_quick = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::Untrusted => !o.signature_status.is_trusted(),
                    QuickFilter::New => !c.is_baselined || c.has_alert,
                    QuickFilter::Baseline => c.is_baselined,
                };
                if !passes_quick {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                o.process_name.to_lowercase().contains(&q)
                    || o.exe_path
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(&q))
                    || o.signer
                        .as_deref()
                        .is_some_and(|s| s.to_lowercase().contains(&q))
                    || o.remote_ip.to_string().to_lowercase().contains(&q)
                    || format_addr_port(o.remote_ip, o.remote_port)
                        .to_lowercase()
                        .contains(&q)
                    || o.remote_hostname
                        .as_deref()
                        .is_some_and(|h| h.to_lowercase().contains(&q))
                    || o.remote_domain
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(&q))
                    || o.remote_port.to_string().contains(&q)
                    || o.protocol.as_str().contains(&q)
                    || o.signature_status
                        .short_badge()
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        match self.sort_mode {
            SortMode::Anomaly => {}
            SortMode::Process => indices.sort_by(|&a, &b| {
                let ca = &self.live_connections[a].observation;
                let cb = &self.live_connections[b].observation;
                ca.process_name
                    .to_lowercase()
                    .cmp(&cb.process_name.to_lowercase())
                    .then_with(|| ca.pid.cmp(&cb.pid))
                    .then_with(|| ca.remote_port.cmp(&cb.remote_port))
            }),
            SortMode::Endpoint => indices.sort_by(|&a, &b| {
                let ca = &self.live_connections[a].observation;
                let cb = &self.live_connections[b].observation;
                let ea = ca
                    .remote_hostname
                    .as_deref()
                    .or(ca.remote_domain.as_deref())
                    .map_or_else(|| ca.remote_ip.to_string(), str::to_lowercase);
                let eb = cb
                    .remote_hostname
                    .as_deref()
                    .or(cb.remote_domain.as_deref())
                    .map_or_else(|| cb.remote_ip.to_string(), str::to_lowercase);
                ea.cmp(&eb)
                    .then_with(|| ca.remote_port.cmp(&cb.remote_port))
                    .then_with(|| ca.process_name.cmp(&cb.process_name))
            }),
            SortMode::Activity => indices.sort_by(|&a, &b| {
                let ca = &self.live_connections[a];
                let cb = &self.live_connections[b];
                cb.poll_hits.cmp(&ca.poll_hits).then_with(|| {
                    ca.observation
                        .process_name
                        .cmp(&cb.observation.process_name)
                })
            }),
            SortMode::Recent => indices.sort_by(|&a, &b| {
                let ca = &self.live_connections[a];
                let cb = &self.live_connections[b];
                cb.observation
                    .observed_at
                    .cmp(&ca.observation.observed_at)
                    .then_with(|| cb.first_seen_in_session.cmp(&ca.first_seen_in_session))
            }),
        }

        indices
    }

    /// Returns filtered and sorted indices of `alerts`.
    pub fn filtered_alert_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .alerts
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                let passes_quick = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::Untrusted => !a.signature_status.is_trusted(),
                    QuickFilter::New => a.status == AlertStatus::Open,
                    QuickFilter::Baseline => a.status == AlertStatus::Trusted,
                };
                if !passes_quick {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                a.process_name.to_lowercase().contains(&q)
                    || a.remote_ip.to_lowercase().contains(&q)
                    || format_ip_port(&a.remote_ip, a.remote_port)
                        .to_lowercase()
                        .contains(&q)
                    || a.remote_hostname
                        .as_deref()
                        .is_some_and(|h| h.to_lowercase().contains(&q))
                    || a.reason.to_lowercase().contains(&q)
                    || a.kind.as_str().contains(&q)
                    || a.status.as_str().contains(&q)
                    || a.severity.as_str().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        match self.sort_mode {
            SortMode::Anomaly => {}
            SortMode::Process => indices.sort_by(|&a, &b| {
                let aa = &self.alerts[a];
                let ab = &self.alerts[b];
                aa.process_name
                    .to_lowercase()
                    .cmp(&ab.process_name.to_lowercase())
                    .then_with(|| ab.id.cmp(&aa.id))
            }),
            SortMode::Endpoint => indices.sort_by(|&a, &b| {
                let aa = &self.alerts[a];
                let ab = &self.alerts[b];
                aa.remote_ip
                    .cmp(&ab.remote_ip)
                    .then_with(|| aa.remote_port.cmp(&ab.remote_port))
            }),
            SortMode::Activity => indices.sort_by(|&a, &b| {
                self.alerts[b]
                    .occurrence_count
                    .cmp(&self.alerts[a].occurrence_count)
                    .then_with(|| self.alerts[b].id.cmp(&self.alerts[a].id))
            }),
            SortMode::Recent => indices.sort_by(|&a, &b| {
                self.alerts[b]
                    .last_seen_at
                    .cmp(&self.alerts[a].last_seen_at)
                    .then_with(|| self.alerts[b].id.cmp(&self.alerts[a].id))
            }),
        }

        indices
    }

    /// Returns filtered and sorted indices of `processes`.
    pub fn filtered_process_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .processes
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                let passes_quick = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::Untrusted => !p.signature_status.is_trusted(),
                    QuickFilter::New => !p.baselined || p.open_alerts > 0,
                    QuickFilter::Baseline => p.baselined,
                };
                if !passes_quick {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                p.process_name.to_lowercase().contains(&q)
                    || p.exe_path
                        .as_deref()
                        .is_some_and(|path| path.to_lowercase().contains(&q))
                    || p.signer
                        .as_deref()
                        .is_some_and(|s| s.to_lowercase().contains(&q))
                    || p.signature_status
                        .short_badge()
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        match self.sort_mode {
            SortMode::Anomaly => {}
            SortMode::Process => indices.sort_by(|&a, &b| {
                self.processes[a]
                    .process_name
                    .to_lowercase()
                    .cmp(&self.processes[b].process_name.to_lowercase())
            }),
            SortMode::Endpoint => indices.sort_by(|&a, &b| {
                self.processes[b]
                    .unique_destinations
                    .cmp(&self.processes[a].unique_destinations)
                    .then_with(|| {
                        self.processes[a]
                            .process_name
                            .cmp(&self.processes[b].process_name)
                    })
            }),
            SortMode::Activity => indices.sort_by(|&a, &b| {
                self.processes[b]
                    .total_connections
                    .cmp(&self.processes[a].total_connections)
                    .then_with(|| {
                        self.processes[a]
                            .process_name
                            .cmp(&self.processes[b].process_name)
                    })
            }),
            SortMode::Recent => indices.sort_by(|&a, &b| {
                self.processes[b]
                    .last_seen_at
                    .cmp(&self.processes[a].last_seen_at)
            }),
        }

        indices
    }

    /// Returns filtered and sorted indices of `baseline_rules`.
    pub fn filtered_baseline_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_lowercase();
        let mut indices: Vec<usize> = self
            .baseline_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let passes_quick = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::Untrusted => self
                        .processes
                        .iter()
                        .find(|p| p.process_key == r.process_key)
                        .is_some_and(|p| !p.signature_status.is_trusted()),
                    QuickFilter::New => {
                        r.source == BaselineSource::PromotedFromAlert || r.match_count <= 1
                    }
                    QuickFilter::Baseline => {
                        matches!(r.source, BaselineSource::Learned | BaselineSource::Manual)
                    }
                };
                if !passes_quick {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                r.process_name.to_lowercase().contains(&q)
                    || r.remote_ip
                        .as_deref()
                        .is_some_and(|ip| ip.to_lowercase().contains(&q))
                    || r.remote_domain
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(&q))
                    || r.remote_port.is_some_and(|p| p.to_string().contains(&q))
                    || r.source.as_str().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        match self.sort_mode {
            SortMode::Anomaly => {}
            SortMode::Process => indices.sort_by(|&a, &b| {
                self.baseline_rules[a]
                    .process_name
                    .to_lowercase()
                    .cmp(&self.baseline_rules[b].process_name.to_lowercase())
                    .then_with(|| self.baseline_rules[a].id.cmp(&self.baseline_rules[b].id))
            }),
            SortMode::Endpoint => indices.sort_by(|&a, &b| {
                let ra = &self.baseline_rules[a];
                let rb = &self.baseline_rules[b];
                let ea = ra
                    .remote_domain
                    .as_deref()
                    .or(ra.remote_ip.as_deref())
                    .unwrap_or("");
                let eb = rb
                    .remote_domain
                    .as_deref()
                    .or(rb.remote_ip.as_deref())
                    .unwrap_or("");
                ea.cmp(eb).then_with(|| ra.remote_port.cmp(&rb.remote_port))
            }),
            SortMode::Activity => indices.sort_by(|&a, &b| {
                self.baseline_rules[b]
                    .match_count
                    .cmp(&self.baseline_rules[a].match_count)
            }),
            SortMode::Recent => indices.sort_by(|&a, &b| {
                let ta = self.baseline_rules[a]
                    .last_matched_at
                    .unwrap_or(self.baseline_rules[a].created_at);
                let tb = self.baseline_rules[b]
                    .last_matched_at
                    .unwrap_or(self.baseline_rules[b].created_at);
                tb.cmp(&ta)
            }),
        }

        indices
    }

    pub fn current_tab_len(&self) -> usize {
        match self.active_tab {
            Tab::Live => self.filtered_live_indices().len(),
            Tab::Alerts => self.filtered_alert_indices().len(),
            Tab::Processes => self.filtered_process_indices().len(),
            Tab::Baseline => self.filtered_baseline_indices().len(),
        }
    }

    pub fn current_selected(&self) -> usize {
        self.selected[self.active_tab.index()]
    }

    pub fn selected_live(&self) -> Option<&LiveConnection> {
        let indices = self.filtered_live_indices();
        let idx = *indices.get(self.selected[Tab::Live.index()])?;
        self.live_connections.get(idx)
    }

    pub fn selected_alert(&self) -> Option<&Alert> {
        let indices = self.filtered_alert_indices();
        let idx = *indices.get(self.selected[Tab::Alerts.index()])?;
        self.alerts.get(idx)
    }

    pub fn selected_process(&self) -> Option<&ProcessRecord> {
        let indices = self.filtered_process_indices();
        let idx = *indices.get(self.selected[Tab::Processes.index()])?;
        self.processes.get(idx)
    }

    pub fn selected_baseline_rule(&self) -> Option<&BaselineRule> {
        let indices = self.filtered_baseline_indices();
        let idx = *indices.get(self.selected[Tab::Baseline.index()])?;
        self.baseline_rules.get(idx)
    }

    fn clamp_selections(&mut self) {
        let lens = [
            self.filtered_live_indices().len(),
            self.filtered_alert_indices().len(),
            self.filtered_process_indices().len(),
            self.filtered_baseline_indices().len(),
        ];
        for (sel, len) in self.selected.iter_mut().zip(lens) {
            if len == 0 {
                *sel = 0;
            } else if *sel >= len {
                *sel = len - 1;
            }
        }
    }

    /// Processes a single keyboard event and returns any side-effect action to perform.
    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            self.should_quit = true;
            return AppAction::Quit;
        }

        // Search input mode captures printable characters cleanly while blocking control/BiDi bytes.
        if self.search_mode {
            match key.code {
                KeyCode::Esc => {
                    self.search_mode = false;
                    self.search_query.clear();
                    self.inspector_scroll = 0;
                    self.clamp_selections();
                }
                KeyCode::Enter => {
                    self.search_mode = false;
                    self.inspector_scroll = 0;
                    self.clamp_selections();
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.inspector_scroll = 0;
                    self.clamp_selections();
                }
                KeyCode::Char('u' | 'U') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.search_query.clear();
                    self.inspector_scroll = 0;
                    self.clamp_selections();
                }
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && !c.is_control()
                        && !is_bidi_control(c)
                        && !matches!(c, '\u{FEFF}' | '\u{2028}' | '\u{2029}') =>
                {
                    self.search_query.push(c);
                    self.reset_inspector_scroll();
                    self.clamp_selections();
                }
                _ => {}
            }
            return AppAction::None;
        }

        // Modal overlays (Help / Full Detail) support scrolling and dismissal.
        if self.show_help || self.show_detail {
            let max_s = self.last_modal_max_scroll.get();
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                    if self.show_help {
                        self.show_help = false;
                    } else {
                        self.show_detail = false;
                    }
                    self.reset_modal_scroll();
                }
                KeyCode::Char('?') if self.show_help => {
                    self.show_help = false;
                    self.reset_modal_scroll();
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.modal_scroll = self.modal_scroll.min(max_s).saturating_add(1).min(max_s);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.modal_scroll = self.modal_scroll.min(max_s).saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.modal_scroll = self.modal_scroll.min(max_s).saturating_add(8).min(max_s);
                }
                KeyCode::PageUp => {
                    self.modal_scroll = self.modal_scroll.min(max_s).saturating_sub(8);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.modal_scroll = 0;
                }
                KeyCode::End | KeyCode::Char('G') => {
                    self.modal_scroll = u16::MAX;
                }
                _ => {}
            }
            return AppAction::None;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                AppAction::Quit
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() || self.quick_filter != QuickFilter::All {
                    self.search_query.clear();
                    self.quick_filter = QuickFilter::All;
                    self.reset_inspector_scroll();
                    self.clamp_selections();
                    self.set_status("Filter cleared");
                    AppAction::None
                } else {
                    self.should_quit = true;
                    AppAction::Quit
                }
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                self.reset_modal_scroll();
                AppAction::None
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
                AppAction::None
            }
            KeyCode::Char('f') => {
                self.quick_filter = self.quick_filter.next();
                self.reset_inspector_scroll();
                self.clamp_selections();
                self.set_status(format!("Quick filter: {}", self.quick_filter.label()));
                AppAction::None
            }
            KeyCode::Char('F') => {
                self.quick_filter = self.quick_filter.prev();
                self.reset_inspector_scroll();
                self.clamp_selections();
                self.set_status(format!("Quick filter: {}", self.quick_filter.label()));
                AppAction::None
            }
            KeyCode::Char('c' | '0') => {
                self.search_query.clear();
                self.quick_filter = QuickFilter::All;
                self.reset_inspector_scroll();
                self.clamp_selections();
                self.set_status("All filters reset");
                AppAction::None
            }
            KeyCode::Char('s') => {
                self.sort_mode = self.sort_mode.next();
                self.reset_inspector_scroll();
                self.clamp_selections();
                self.set_status(format!("Sort order: {}", self.sort_mode.label()));
                AppAction::None
            }
            KeyCode::Char('S') => {
                self.sort_mode = self.sort_mode.prev();
                self.reset_inspector_scroll();
                self.clamp_selections();
                self.set_status(format!("Sort order: {}", self.sort_mode.label()));
                AppAction::None
            }
            KeyCode::Char('i') => {
                self.show_inspector = !self.show_inspector;
                self.reset_inspector_scroll();
                self.set_status(if self.show_inspector {
                    "Live inspector pane enabled"
                } else {
                    "Live inspector pane hidden (full-width table)"
                });
                AppAction::None
            }
            KeyCode::Char('J') => {
                let max_s = self.last_inspector_max_scroll.get();
                self.inspector_scroll = self
                    .inspector_scroll
                    .min(max_s)
                    .saturating_add(1)
                    .min(max_s);
                AppAction::None
            }
            KeyCode::Char('K') => {
                let max_s = self.last_inspector_max_scroll.get();
                self.inspector_scroll = self.inspector_scroll.min(max_s).saturating_sub(1);
                AppAction::None
            }
            KeyCode::Char('1') => {
                self.switch_tab(Tab::Live);
                AppAction::None
            }
            KeyCode::Char('2') => {
                self.switch_tab(Tab::Alerts);
                AppAction::None
            }
            KeyCode::Char('3') => {
                self.switch_tab(Tab::Processes);
                AppAction::None
            }
            KeyCode::Char('4') => {
                self.switch_tab(Tab::Baseline);
                AppAction::None
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.switch_tab(self.active_tab.next());
                AppAction::None
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.switch_tab(self.active_tab.prev());
                AppAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                AppAction::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                AppAction::None
            }
            KeyCode::PageDown => {
                self.move_selection(10);
                AppAction::None
            }
            KeyCode::PageUp => {
                self.move_selection(-10);
                AppAction::None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.selected[self.active_tab.index()] = 0;
                self.reset_inspector_scroll();
                AppAction::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.current_tab_len();
                self.selected[self.active_tab.index()] = len.saturating_sub(1);
                self.reset_inspector_scroll();
                AppAction::None
            }
            KeyCode::Enter => {
                if self.current_tab_len() > 0 {
                    self.show_detail = !self.show_detail;
                    self.reset_modal_scroll();
                }
                AppAction::None
            }
            KeyCode::Char(' ' | 'p') => {
                self.paused = !self.paused;
                self.set_status(if self.paused {
                    "Polling paused (press Space to resume)"
                } else {
                    "Polling resumed"
                });
                AppAction::None
            }
            KeyCode::Char('r') => AppAction::RefreshNow,
            KeyCode::Char('L') => AppAction::ToggleBaselineMode,
            KeyCode::Char('a') => {
                if self.active_tab == Tab::Alerts {
                    if let Some(alert) = self.selected_alert() {
                        return AppAction::AckAlert(alert.id);
                    }
                }
                AppAction::None
            }
            KeyCode::Char('d') => {
                if self.active_tab == Tab::Alerts {
                    if let Some(alert) = self.selected_alert() {
                        return AppAction::DismissAlert(alert.id);
                    }
                }
                AppAction::None
            }
            KeyCode::Char('t') => match self.active_tab {
                Tab::Alerts => self
                    .selected_alert()
                    .map_or(AppAction::None, |a| AppAction::TrustAlert(a.id)),
                Tab::Live => {
                    if self.selected_live().is_some() {
                        AppAction::TrustLiveSelected
                    } else {
                        AppAction::None
                    }
                }
                _ => AppAction::None,
            },
            KeyCode::Char('x') | KeyCode::Delete => {
                if self.active_tab == Tab::Baseline {
                    if let Some(rule) = self.selected_baseline_rule() {
                        return AppAction::DeleteBaselineRule(rule.id);
                    }
                }
                AppAction::None
            }
            KeyCode::Char('e') => AppAction::Export {
                dataset: self.active_tab.export_dataset(),
                format: ExportFormat::Csv,
            },
            KeyCode::Char('E') => AppAction::Export {
                dataset: self.active_tab.export_dataset(),
                format: ExportFormat::Json,
            },
            _ => AppAction::None,
        }
    }

    fn reset_inspector_scroll(&mut self) {
        self.inspector_scroll = 0;
        self.last_inspector_max_scroll.set(u16::MAX);
    }

    fn reset_modal_scroll(&mut self) {
        self.modal_scroll = 0;
        self.last_modal_max_scroll.set(u16::MAX);
    }

    fn switch_tab(&mut self, next_tab: Tab) {
        self.active_tab = next_tab;
        self.show_detail = false;
        self.reset_inspector_scroll();
        self.clamp_selections();
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_tab_len();
        self.reset_inspector_scroll();
        if len == 0 {
            self.selected[self.active_tab.index()] = 0;
            return;
        }
        let cur = self.selected[self.active_tab.index()] as isize;
        let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
        self.selected[self.active_tab.index()] = next;
    }

    /// Formats the current mode badge text for the TUI header.
    pub fn mode_label(&self, now: DateTime<Utc>) -> String {
        match self.stats.mode {
            OperatingMode::Learning => {
                if let Some(ends) = self.stats.learning_ends_at {
                    let rem = ends.signed_duration_since(now);
                    if rem.num_seconds() > 0 {
                        let hrs = rem.num_hours();
                        let mins = (rem.num_minutes() % 60).max(0);
                        return format!("LEARNING ({hrs}h {mins:02}m left)");
                    }
                }
                "LEARNING".to_string()
            }
            OperatingMode::Monitoring => "MONITORING".to_string(),
        }
    }
}
