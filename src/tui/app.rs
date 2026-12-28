//! Pure, headless-testable TUI state machine for NetLedger.

use crate::engine::{LiveConnection, PollReport};
use crate::export::{ExportDataset, ExportFormat};
use crate::model::{Alert, BaselineRule, LedgerStats, OperatingMode, ProcessRecord, QueryFilter};
use crate::store::{Store, StoreResult};
use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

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
    pub show_detail: bool,
    pub show_help: bool,
    pub status_message: Option<String>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(backend_name: impl Into<String>, stats: LedgerStats) -> Self {
        Self {
            active_tab: Tab::Live,
            backend_name: backend_name.into(),
            live_connections: Vec::new(),
            alerts: Vec::new(),
            processes: Vec::new(),
            baseline_rules: Vec::new(),
            stats,
            selected: [0; 4],
            paused: false,
            search_mode: false,
            search_query: String::new(),
            show_detail: false,
            show_help: false,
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
        self.status_message = Some(msg.into());
    }

    /// Returns filtered indices of `live_connections` matching `search_query`.
    pub fn filtered_live_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.live_connections
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                if q.is_empty() {
                    return true;
                }
                let o = &c.observation;
                o.process_name.to_ascii_lowercase().contains(&q)
                    || o.exe_path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                    || o.remote_ip.to_string().to_ascii_lowercase().contains(&q)
                    || o.remote_hostname
                        .as_deref()
                        .is_some_and(|h| h.to_ascii_lowercase().contains(&q))
                    || o.remote_port.to_string().contains(&q)
                    || o.signature_status
                        .short_badge()
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices of `alerts` matching `search_query`.
    pub fn filtered_alert_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.alerts
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                if q.is_empty() {
                    return true;
                }
                a.process_name.to_ascii_lowercase().contains(&q)
                    || a.remote_ip.to_ascii_lowercase().contains(&q)
                    || a.remote_hostname
                        .as_deref()
                        .is_some_and(|h| h.to_ascii_lowercase().contains(&q))
                    || a.reason.to_ascii_lowercase().contains(&q)
                    || a.kind.as_str().contains(&q)
                    || a.status.as_str().contains(&q)
                    || a.severity.as_str().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices of `processes` matching `search_query`.
    pub fn filtered_process_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.processes
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if q.is_empty() {
                    return true;
                }
                p.process_name.to_ascii_lowercase().contains(&q)
                    || p.exe_path
                        .as_deref()
                        .is_some_and(|path| path.to_ascii_lowercase().contains(&q))
                    || p.signer
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                    || p.signature_status
                        .short_badge()
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices of `baseline_rules` matching `search_query`.
    pub fn filtered_baseline_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.baseline_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if q.is_empty() {
                    return true;
                }
                r.process_name.to_ascii_lowercase().contains(&q)
                    || r.remote_ip
                        .as_deref()
                        .is_some_and(|ip| ip.to_ascii_lowercase().contains(&q))
                    || r.remote_domain
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                    || r.remote_port.is_some_and(|p| p.to_string().contains(&q))
                    || r.source.as_str().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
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
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return AppAction::Quit;
        }

        // Search input mode captures printable characters.
        if self.search_mode {
            match key.code {
                KeyCode::Esc => {
                    self.search_mode = false;
                    self.search_query.clear();
                    self.clamp_selections();
                }
                KeyCode::Enter => {
                    self.search_mode = false;
                    self.clamp_selections();
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.clamp_selections();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                    self.clamp_selections();
                }
                _ => {}
            }
            return AppAction::None;
        }

        // Dismiss modal overlays first.
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter
            ) {
                self.show_help = false;
            }
            return AppAction::None;
        }

        if self.show_detail
            && matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q'))
        {
            self.show_detail = false;
            return AppAction::None;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                AppAction::Quit
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                AppAction::None
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
                AppAction::None
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.clamp_selections();
                    self.set_status("Filter cleared");
                }
                AppAction::None
            }
            KeyCode::Char('1') => {
                self.active_tab = Tab::Live;
                self.show_detail = false;
                AppAction::None
            }
            KeyCode::Char('2') => {
                self.active_tab = Tab::Alerts;
                self.show_detail = false;
                AppAction::None
            }
            KeyCode::Char('3') => {
                self.active_tab = Tab::Processes;
                self.show_detail = false;
                AppAction::None
            }
            KeyCode::Char('4') => {
                self.active_tab = Tab::Baseline;
                self.show_detail = false;
                AppAction::None
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.active_tab = self.active_tab.next();
                self.show_detail = false;
                AppAction::None
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.active_tab = self.active_tab.prev();
                self.show_detail = false;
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
                AppAction::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.current_tab_len();
                self.selected[self.active_tab.index()] = len.saturating_sub(1);
                AppAction::None
            }
            KeyCode::Enter => {
                if self.current_tab_len() > 0 {
                    self.show_detail = !self.show_detail;
                }
                AppAction::None
            }
            KeyCode::Char(' ') => {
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
            KeyCode::Char('x') => {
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

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_tab_len();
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
