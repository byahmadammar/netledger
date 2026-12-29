//! Ratatui UI renderer for NetLedger — Aegis Native Graphite Dark aesthetic.
//!
//! Precision-engineering dark palette (`#111318` canvas, `#181B22` elevated surfaces, `#2A303C`
//! hairline borders, `#3B82F6` cobalt focus accent, and restrained semantic emerald/amber/crimson
//! indicators). Every dynamic string passes through [`crate::sanitize::sanitize_display`] or
//! [`crate::sanitize::sanitize_and_truncate`] before touching any terminal buffer cell.

use crate::dns::{is_verified_dns_hostname, UNVERIFIED_PTR_SUFFIX};
use crate::model::{AlertSeverity, AlertStatus, BaselineSource, OperatingMode, SignatureStatus};
use crate::sanitize::{
    format_addr_port, format_ip_port, sanitize_and_truncate, sanitize_display, truncate_chars,
};
use crate::tui::app::{QuickFilter, SortMode, Tab, TuiApp, TUI_VIEW_ROW_CAP};
use chrono::Utc;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

/// Calm Aegis Native Graphite Dark palette with `NO_COLOR` monochrome fallback.
#[derive(Debug, Clone, Copy)]
struct Palette {
    canvas: Color,
    surface: Color,
    select_bg: Color,
    border: Color,
    border_focus: Color,
    ink: Color,
    ink_secondary: Color,
    ink_muted: Color,
    cobalt: Color,
    cobalt_soft: Color,
    emerald: Color,
    amber: Color,
    crimson: Color,
    monochrome: bool,
}

impl Palette {
    const fn aegis_native() -> Self {
        Self {
            canvas: Color::Rgb(17, 19, 24),    // #111318 neutral graphite canvas
            surface: Color::Rgb(24, 27, 34),   // #181B22 elevated card/bar surface
            select_bg: Color::Rgb(29, 42, 63), // #1D2A3F calm cobalt selection wash
            border: Color::Rgb(42, 48, 60),    // #2A303C hairline border
            border_focus: Color::Rgb(59, 130, 246), // #3B82F6 cobalt focus highlight
            ink: Color::Rgb(241, 245, 249),    // #F1F5F9 crisp primary foreground
            ink_secondary: Color::Rgb(148, 163, 184), // #94A3B8 secondary labels & headers
            ink_muted: Color::Rgb(100, 116, 139), // #64748B muted hints & dividers
            cobalt: Color::Rgb(59, 130, 246),  // #3B82F6 primary accent
            cobalt_soft: Color::Rgb(96, 165, 250), // #60A5FA active tab text accent
            emerald: Color::Rgb(52, 211, 153), // #34D399 signed/trusted/baselined
            amber: Color::Rgb(251, 191, 36),   // #FBBF24 unsigned/unknown/new/learning
            crimson: Color::Rgb(248, 113, 113), // #F87171 untrusted/invalid/alert
            monochrome: false,
        }
    }

    const fn monochrome() -> Self {
        Self {
            canvas: Color::Reset,
            surface: Color::Reset,
            select_bg: Color::Reset,
            border: Color::Reset,
            border_focus: Color::Reset,
            ink: Color::Reset,
            ink_secondary: Color::Reset,
            ink_muted: Color::Reset,
            cobalt: Color::Reset,
            cobalt_soft: Color::Reset,
            emerald: Color::Reset,
            amber: Color::Reset,
            crimson: Color::Reset,
            monochrome: true,
        }
    }

    fn from_env() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if no_color {
            Self::monochrome()
        } else {
            Self::aegis_native()
        }
    }

    fn base_style(&self, bg: Color) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().bg(bg).fg(self.ink)
        }
    }

    fn block<'a>(&self, title: impl Into<Line<'a>>, focused: bool, bg: Color) -> Block<'a> {
        let border_col = if focused {
            self.border_focus
        } else {
            self.border
        };
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(border_col))
            .style(self.base_style(bg))
            .title(title)
    }

    fn select_style(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.select_bg)
                .fg(self.ink)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn header_row_style(&self) -> Style {
        Style::default()
            .fg(self.ink_secondary)
            .add_modifier(Modifier::BOLD)
    }

    fn signature_badge(&self, status: SignatureStatus) -> (&'static str, Style) {
        if self.monochrome {
            return match status {
                SignatureStatus::SignedTrusted => ("● TRUSTED", Style::default()),
                SignatureStatus::Unsigned => {
                    ("● UNSIGNED", Style::default().add_modifier(Modifier::BOLD))
                }
                SignatureStatus::SignedUntrusted => {
                    ("● UNTRUSTED", Style::default().add_modifier(Modifier::BOLD))
                }
                SignatureStatus::Invalid => {
                    ("● INVALID", Style::default().add_modifier(Modifier::BOLD))
                }
                SignatureStatus::AccessDenied => {
                    ("○ DENIED", Style::default().add_modifier(Modifier::DIM))
                }
                SignatureStatus::Unknown => {
                    ("○ UNKNOWN", Style::default().add_modifier(Modifier::DIM))
                }
            };
        }
        match status {
            SignatureStatus::SignedTrusted => ("● TRUSTED", Style::default().fg(self.emerald)),
            SignatureStatus::Unsigned => ("● UNSIGNED", Style::default().fg(self.amber)),
            SignatureStatus::SignedUntrusted => (
                "● UNTRUSTED",
                Style::default()
                    .fg(self.crimson)
                    .add_modifier(Modifier::BOLD),
            ),
            SignatureStatus::Invalid => (
                "● INVALID",
                Style::default()
                    .fg(self.crimson)
                    .add_modifier(Modifier::BOLD),
            ),
            SignatureStatus::AccessDenied => ("○ DENIED", Style::default().fg(self.ink_muted)),
            SignatureStatus::Unknown => ("○ UNKNOWN", Style::default().fg(self.ink_secondary)),
        }
    }

    fn severity_style(&self, sev: AlertSeverity) -> Style {
        if self.monochrome {
            return match sev {
                AlertSeverity::Critical | AlertSeverity::High => {
                    Style::default().add_modifier(Modifier::BOLD)
                }
                AlertSeverity::Medium => Style::default(),
                AlertSeverity::Low => Style::default().add_modifier(Modifier::DIM),
            };
        }
        match sev {
            AlertSeverity::Critical | AlertSeverity::High => Style::default()
                .fg(self.crimson)
                .add_modifier(Modifier::BOLD),
            AlertSeverity::Medium => Style::default().fg(self.amber),
            AlertSeverity::Low => Style::default().fg(self.cobalt_soft),
        }
    }

    fn alert_status_style(&self, status: AlertStatus) -> Style {
        if self.monochrome {
            return match status {
                AlertStatus::Open => Style::default().add_modifier(Modifier::BOLD),
                AlertStatus::Acknowledged | AlertStatus::Trusted => Style::default(),
                AlertStatus::Dismissed => Style::default().add_modifier(Modifier::DIM),
            };
        }
        match status {
            AlertStatus::Open => Style::default()
                .fg(self.crimson)
                .add_modifier(Modifier::BOLD),
            AlertStatus::Acknowledged => Style::default().fg(self.amber),
            AlertStatus::Trusted => Style::default().fg(self.emerald),
            AlertStatus::Dismissed => Style::default().fg(self.ink_muted),
        }
    }
}

/// Renders the entire NetLedger terminal interface into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let pal = Palette::from_env();
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Fill graphite canvas across the entire frame.
    if !pal.monochrome {
        frame.render_widget(Block::default().style(pal.base_style(pal.canvas)), area);
    }

    // Guard against ultra-tiny terminal dimensions (< 28x8) without panicking.
    if area.width < 28 || area.height < 8 {
        let msg = Paragraph::new(vec![
            Line::from(Span::styled(
                "NETLEDGER v1",
                Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!("Viewport {}x{} too small", area.width, area.height),
                Style::default().fg(pal.ink_secondary),
            )),
            Line::from(Span::styled(
                "Resize >= 60x18 (q/Esc: Quit)",
                Style::default().fg(pal.ink_muted),
            )),
        ])
        .style(pal.base_style(pal.canvas))
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }

    let compact = area.height < 24 || area.width < 88;
    let outer = if compact {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2), // Compact summary & metrics strip
                Constraint::Length(1), // Compact view tabs strip
                Constraint::Length(1), // Compact search / quick-filter / sort strip
                Constraint::Min(5),    // Full-width table
                Constraint::Length(1), // Compact keybinding footer
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3), // Summary header strip
                Constraint::Length(3), // Tabs + Search/Filter/Sort strip
                Constraint::Min(8),    // Main table + live inspector split
                Constraint::Length(4), // 2-line unclipped status & keybinding footer
            ])
            .split(area)
    };

    if compact {
        render_header_compact(frame, app, outer[0], &pal);
        render_tabs_compact(frame, app, outer[1], &pal);
        render_filter_compact(frame, app, outer[2], &pal);
        render_table_for_active_tab(frame, app, outer[3], &pal);
        render_footer_compact(frame, app, outer[4], &pal);
    } else {
        render_header(frame, app, outer[0], &pal);
        render_tabs_and_search(frame, app, outer[1], &pal);
        render_main_area(frame, app, outer[2], &pal);
        render_footer(frame, app, outer[3], &pal);
    }

    if app.show_detail {
        render_detail_popup(frame, app, &pal);
    }
    if app.show_help {
        render_help_popup(frame, app, &pal);
    }
}

fn render_header(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let now = Utc::now();
    let mode_text = app.mode_label(now);
    let (mode_dot_col, mode_fg) = match app.stats.mode {
        OperatingMode::Learning => (pal.amber, pal.amber),
        OperatingMode::Monitoring => (pal.emerald, pal.emerald),
    };

    let mut spans = vec![
        Span::styled(" ▪ ", Style::default().fg(pal.cobalt)),
        Span::styled(
            "NETLEDGER v1",
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ·  ", Style::default().fg(pal.ink_muted)),
        Span::styled("READ-ONLY", Style::default().fg(pal.ink_secondary)),
        Span::styled("  │  ", Style::default().fg(pal.border)),
        Span::styled("● ", Style::default().fg(mode_dot_col)),
        Span::styled(
            mode_text,
            Style::default().fg(mode_fg).add_modifier(Modifier::BOLD),
        ),
    ];

    if app.paused {
        spans.push(Span::styled("  ● ", Style::default().fg(pal.amber)));
        spans.push(Span::styled(
            "PAUSED",
            Style::default().fg(pal.amber).add_modifier(Modifier::BOLD),
        ));
    }

    spans.extend([
        Span::styled("  │  ", Style::default().fg(pal.border)),
        Span::styled("Active ", Style::default().fg(pal.ink_secondary)),
        Span::styled(
            app.live_connections.len().to_string(),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ·  Procs ", Style::default().fg(pal.ink_secondary)),
        Span::styled(
            app.stats.total_processes.to_string(),
            Style::default().fg(pal.ink),
        ),
        Span::styled("  ·  Rules ", Style::default().fg(pal.ink_secondary)),
        Span::styled(
            app.stats.total_baseline_rules.to_string(),
            Style::default().fg(pal.ink),
        ),
        Span::styled("  ·  Alerts ", Style::default().fg(pal.ink_secondary)),
    ]);

    if app.stats.open_alerts > 0 {
        spans.push(Span::styled("● ", Style::default().fg(pal.crimson)));
        spans.push(Span::styled(
            app.stats.open_alerts.to_string(),
            Style::default()
                .fg(pal.crimson)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled("0", Style::default().fg(pal.ink_muted)));
    }

    spans.push(Span::styled(
        "  ·  Unsigned ",
        Style::default().fg(pal.ink_secondary),
    ));
    spans.push(Span::styled(
        app.stats.unsigned_processes.to_string(),
        if app.stats.unsigned_processes > 0 {
            Style::default().fg(pal.amber).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(pal.ink_muted)
        },
    ));

    let max_title = usize::from(area.width.saturating_sub(6)).max(8);
    let backend_clean = sanitize_and_truncate(&app.backend_name, max_title);
    let block = pal.block(
        Line::from(Span::styled(
            format!(" {backend_clean} "),
            Style::default().fg(pal.ink_muted),
        )),
        false,
        pal.surface,
    );
    let header = Paragraph::new(Line::from(spans)).block(block);
    frame.render_widget(header, area);
}

fn render_header_compact(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let mode_short = match app.stats.mode {
        OperatingMode::Learning => ("LEARNING", pal.amber),
        OperatingMode::Monitoring => ("MONITORING", pal.emerald),
    };
    let mut l1 = vec![
        Span::styled("▪ ", Style::default().fg(pal.cobalt)),
        Span::styled(
            "NETLEDGER v1",
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · READ-ONLY · ", Style::default().fg(pal.ink_secondary)),
        Span::styled("● ", Style::default().fg(mode_short.1)),
        Span::styled(
            mode_short.0,
            Style::default()
                .fg(mode_short.1)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if app.paused {
        l1.push(Span::styled(" · PAUSED", Style::default().fg(pal.amber)));
    }

    let alert_style = if app.stats.open_alerts > 0 {
        Style::default()
            .fg(pal.crimson)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(pal.ink_muted)
    };
    let unsig_style = if app.stats.unsigned_processes > 0 {
        Style::default().fg(pal.amber)
    } else {
        Style::default().fg(pal.ink_muted)
    };

    let l2 = vec![
        Span::styled("Act:", Style::default().fg(pal.ink_muted)),
        Span::styled(
            app.live_connections.len().to_string(),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Proc:", Style::default().fg(pal.ink_muted)),
        Span::styled(
            app.stats.total_processes.to_string(),
            Style::default().fg(pal.ink),
        ),
        Span::styled(" Rule:", Style::default().fg(pal.ink_muted)),
        Span::styled(
            app.stats.total_baseline_rules.to_string(),
            Style::default().fg(pal.ink),
        ),
        Span::styled(" Alert:", Style::default().fg(pal.ink_muted)),
        Span::styled(app.stats.open_alerts.to_string(), alert_style),
        Span::styled(" Unsig:", Style::default().fg(pal.ink_muted)),
        Span::styled(app.stats.unsigned_processes.to_string(), unsig_style),
    ];

    let p = Paragraph::new(vec![Line::from(l1), Line::from(l2)]).style(pal.base_style(pal.surface));
    frame.render_widget(p, area);
}

fn render_tabs_and_search(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let live_count = app.filtered_live_indices().len();
    let alerts_shown = app.filtered_alert_indices().len();
    let alerts_count_label = if app.search_query.trim().is_empty()
        && app.quick_filter == QuickFilter::All
        && app.alerts.len() >= TUI_VIEW_ROW_CAP
    {
        format!("{alerts_shown}+")
    } else {
        alerts_shown.to_string()
    };
    let procs_shown = app.filtered_process_indices().len();
    let procs_label = if app.search_query.trim().is_empty()
        && app.quick_filter == QuickFilter::All
        && (app.stats.total_processes as usize) > app.processes.len()
    {
        format!("{procs_shown}/{}", app.stats.total_processes)
    } else {
        procs_shown.to_string()
    };
    let rules_shown = app.filtered_baseline_indices().len();
    let rules_label = if app.search_query.trim().is_empty()
        && app.quick_filter == QuickFilter::All
        && (app.stats.total_baseline_rules as usize) > app.baseline_rules.len()
    {
        format!("{rules_shown}/{}", app.stats.total_baseline_rules)
    } else {
        rules_shown.to_string()
    };

    let full_tabs = [
        format!(" [1] Live ({live_count}) "),
        format!(
            " [2] Alerts ({}/{alerts_count_label}) ",
            app.stats.open_alerts
        ),
        format!(" [3] Processes ({procs_label}) "),
        format!(" [4] Baseline ({rules_label}) "),
    ];
    let med_tabs = [
        format!(" [1] Live({live_count}) "),
        format!(
            " [2] Alerts({}/{alerts_count_label}) ",
            app.stats.open_alerts
        ),
        format!(" [3] Procs({procs_label}) "),
        format!(" [4] Base({rules_label}) "),
    ];
    let tight_tabs = [
        format!("[1]Live({live_count})"),
        format!("[2]Alerts({})", app.stats.open_alerts),
        format!("[3]Procs({procs_shown})"),
        format!("[4]Base({rules_shown})"),
    ];

    let tabs_width_of =
        |arr: &[String; 4]| -> usize { arr.iter().map(|s| s.chars().count()).sum::<usize>() + 3 };
    let full_w = tabs_width_of(&full_tabs);
    let med_w = tabs_width_of(&med_tabs);
    let tight_w = tabs_width_of(&tight_tabs);

    // Reserve at least 36 cols for Filter & Sort (`inner_w >= 34`, enough for `/..` + `f:Untrusted` + `s:Endpoint↑`).
    let max_left = usize::from(area.width).saturating_sub(36);
    let desired_left = if full_w + 2 <= max_left {
        (full_w + 4).min(max_left)
    } else if med_w + 2 <= max_left {
        (med_w + 2).min(max_left)
    } else {
        (tight_w + 2).max(48).min(max_left)
    };

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(desired_left as u16), Constraint::Min(30)])
        .split(area);

    let tabs_inner_w = usize::from(chunks[0].width.saturating_sub(2));
    let chosen_tabs = if full_w <= tabs_inner_w {
        full_tabs
    } else if med_w <= tabs_inner_w {
        med_tabs
    } else {
        tight_tabs
    };
    let titles: Vec<Line<'_>> = chosen_tabs.into_iter().map(Line::from).collect();

    let tabs_block = pal.block(
        Line::from(Span::styled(
            " Views ",
            Style::default().fg(pal.ink_secondary),
        )),
        false,
        pal.surface,
    );
    let tabs = Tabs::new(titles)
        .block(tabs_block)
        .padding("", "")
        .select(app.active_tab.index())
        .divider(Span::styled("│", Style::default().fg(pal.border)))
        .style(Style::default().fg(pal.ink_secondary))
        .highlight_style(
            Style::default()
                .fg(pal.ink)
                .bg(pal.select_bg)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, chunks[0]);

    let clean_query = sanitize_display(&app.search_query);
    let inner_w = usize::from(chunks[1].width.saturating_sub(2));
    let filter_badge_style = if app.quick_filter == QuickFilter::All {
        Style::default().fg(pal.ink_secondary)
    } else {
        Style::default()
            .fg(pal.cobalt_soft)
            .add_modifier(Modifier::BOLD)
    };
    let sort_badge_style = if app.sort_mode == SortMode::Anomaly {
        Style::default().fg(pal.ink_secondary)
    } else {
        Style::default()
            .fg(pal.cobalt_soft)
            .add_modifier(Modifier::BOLD)
    };

    let div = if inner_w >= 46 { "  │  " } else { " │ " };
    let div_w = div.chars().count();
    let right_w = div_w
        + 2
        + app.quick_filter.label().chars().count()
        + div_w
        + 2
        + app.sort_mode.label().chars().count();
    let search_budget = inner_w.saturating_sub(right_w);

    let mut search_spans = Vec::new();
    if app.search_mode {
        let prefix = if search_budget >= 4 { " /" } else { "/" };
        let fixed = prefix.chars().count() + 1; // +1 for '█'
        let q_trunc = truncate_chars(&clean_query, search_budget.saturating_sub(fixed));
        search_spans.push(Span::styled(
            format!("{prefix}{q_trunc}█"),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
    } else if !clean_query.is_empty() {
        let prefix = if search_budget >= 3 { " /" } else { "/" };
        let fixed = prefix.chars().count();
        let q_trunc = truncate_chars(&clean_query, search_budget.saturating_sub(fixed));
        search_spans.push(Span::styled(
            format!("{prefix}{q_trunc}"),
            Style::default()
                .fg(pal.cobalt_soft)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        let prompt = if search_budget >= 9 {
            " / Search"
        } else if search_budget >= 6 {
            " /Find"
        } else {
            "/Find"
        };
        search_spans.push(Span::styled(
            truncate_chars(prompt, search_budget),
            Style::default().fg(pal.ink_muted),
        ));
    }

    search_spans.extend([
        Span::styled(div, Style::default().fg(pal.border)),
        Span::styled("f:", Style::default().fg(pal.ink_muted)),
        Span::styled(app.quick_filter.label(), filter_badge_style),
        Span::styled(div, Style::default().fg(pal.border)),
        Span::styled("s:", Style::default().fg(pal.ink_muted)),
        Span::styled(app.sort_mode.label(), sort_badge_style),
    ]);

    let search_block = pal.block(
        Line::from(Span::styled(
            " Filter & Sort ",
            Style::default().fg(if app.search_mode {
                pal.cobalt_soft
            } else {
                pal.ink_secondary
            }),
        )),
        app.search_mode,
        pal.surface,
    );
    let search = Paragraph::new(Line::from(search_spans)).block(search_block);
    frame.render_widget(search, chunks[1]);
}

fn render_tabs_compact(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let items = [
        (
            Tab::Live,
            format!("[1]Live({})", app.filtered_live_indices().len()),
        ),
        (
            Tab::Alerts,
            format!("[2]Alerts({})", app.filtered_alert_indices().len()),
        ),
        (
            Tab::Processes,
            format!("[3]Procs({})", app.filtered_process_indices().len()),
        ),
        (
            Tab::Baseline,
            format!("[4]Base({})", app.filtered_baseline_indices().len()),
        ),
    ];
    let mut spans = Vec::with_capacity(items.len() * 2);
    for (idx, (tab, label)) in items.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" ", Style::default().fg(pal.ink_muted)));
        }
        let style = if app.active_tab == tab {
            pal.select_style()
        } else {
            Style::default().fg(pal.ink_secondary)
        };
        spans.push(Span::styled(format!(" {label} "), style));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(pal.base_style(pal.canvas)),
        area,
    );
}

fn render_filter_compact(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let clean_q = sanitize_and_truncate(&app.search_query, 18);
    let mut spans = Vec::new();
    if app.search_mode {
        spans.push(Span::styled(
            format!("/{clean_q}█ "),
            Style::default()
                .fg(pal.cobalt_soft)
                .add_modifier(Modifier::BOLD),
        ));
    } else if !clean_q.is_empty() {
        spans.push(Span::styled(
            format!("/{clean_q} "),
            Style::default().fg(pal.cobalt_soft),
        ));
    } else {
        spans.push(Span::styled(
            "/:Search ",
            Style::default().fg(pal.ink_muted),
        ));
    }
    spans.push(Span::styled(
        format!("f:{} ", app.quick_filter.label()),
        if app.quick_filter == QuickFilter::All {
            Style::default().fg(pal.ink_secondary)
        } else {
            Style::default()
                .fg(pal.cobalt_soft)
                .add_modifier(Modifier::BOLD)
        },
    ));
    spans.push(Span::styled(
        format!("s:{}", app.sort_mode.label()),
        Style::default().fg(pal.ink_secondary),
    ));
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(pal.base_style(pal.surface)),
        area,
    );
}

fn render_main_area(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    if app.show_inspector && area.width >= 100 {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(67), Constraint::Percentage(33)])
            .split(area);
        render_table_for_active_tab(frame, app, split[0], pal);
        render_inspector_pane(frame, app, split[1], pal);
    } else {
        render_table_for_active_tab(frame, app, area, pal);
    }
}

fn render_table_for_active_tab(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    match app.active_tab {
        Tab::Live => render_live_table(frame, app, area, pal),
        Tab::Alerts => render_alerts_table(frame, app, area, pal),
        Tab::Processes => render_processes_table(frame, app, area, pal),
        Tab::Baseline => render_baseline_table(frame, app, area, pal),
    }
}

fn render_live_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let indices = app.filtered_live_indices();
    let title = format!(" Active Outbound Connections ({}) ", indices.len());
    let block = pal.block(
        Line::from(Span::styled(title, Style::default().fg(pal.ink))),
        false,
        pal.canvas,
    );

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }

    if area.width < 80 {
        // Compact 5-column layout for 60x18 and narrow viewports.
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 4 (gaps) + (13+5+11+5 = 34) = 42.
        let header =
            Row::new(["Process", "PID", "Remote", "Trust", "Base"]).style(pal.header_row_style());
        let remote_max = usize::from(area.width.saturating_sub(42)).max(8);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.live_connections.get(idx))
            .map(|live| {
                let o = &live.observation;
                let remote = format_compact_endpoint(
                    o.remote_hostname.as_deref(),
                    &format_addr_port(o.remote_ip, o.remote_port),
                    o.remote_port,
                    remote_max,
                );
                let (sig_lbl, sig_style) = pal.signature_badge(o.signature_status);
                let (base_lbl, base_style) =
                    baseline_cell_badge(live.is_baselined, app.stats.mode, pal);
                Row::new([
                    Cell::from(sanitize_and_truncate(&o.process_name, 13)),
                    Cell::from(Line::from(o.pid.to_string()).alignment(Alignment::Right)),
                    Cell::from(remote),
                    Cell::from(sig_lbl).style(sig_style),
                    Cell::from(base_lbl).style(base_style),
                ])
            })
            .collect();
        let widths = [
            Constraint::Length(13),
            Constraint::Length(5),
            Constraint::Min(14),
            Constraint::Length(11),
            Constraint::Length(5),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    if area.width >= 121 {
        // Wide full-width 10-column layout when Inspector is hidden (`i`).
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 9 (gaps) + (16+6+5+23+11+11+5+5+8 = 90) = 103.
        let header = Row::new([
            Cell::from("Process"),
            Cell::from(Line::from("PID").alignment(Alignment::Right)),
            Cell::from("Proto"),
            Cell::from("Remote IP:Port"),
            Cell::from("Hostname (FCrDNS)"),
            Cell::from("State"),
            Cell::from("Trust"),
            Cell::from("Base"),
            Cell::from(Line::from("Hits").alignment(Alignment::Right)),
            Cell::from("Seen"),
        ])
        .style(pal.header_row_style())
        .bottom_margin(1);

        let host_max = usize::from(area.width.saturating_sub(103)).max(18);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.live_connections.get(idx))
            .map(|live| {
                let o = &live.observation;
                let host = o
                    .remote_hostname
                    .as_deref()
                    .map_or_else(|| "—".to_string(), |h| sanitize_and_truncate(h, host_max));
                let (sig_lbl, sig_style) = pal.signature_badge(o.signature_status);
                let (base_lbl, base_style) =
                    baseline_cell_badge(live.is_baselined, app.stats.mode, pal);
                Row::new([
                    Cell::from(sanitize_and_truncate(&o.process_name, 16)),
                    Cell::from(Line::from(o.pid.to_string()).alignment(Alignment::Right))
                        .style(Style::default().fg(pal.ink_secondary)),
                    Cell::from(o.protocol.as_str()).style(Style::default().fg(pal.ink_secondary)),
                    Cell::from(sanitize_and_truncate(
                        &format_addr_port(o.remote_ip, o.remote_port),
                        23,
                    )),
                    Cell::from(host).style(Style::default().fg(pal.ink_secondary)),
                    Cell::from(o.state.as_str()).style(Style::default().fg(pal.ink_secondary)),
                    Cell::from(sig_lbl).style(sig_style),
                    Cell::from(base_lbl).style(base_style),
                    Cell::from(Line::from(live.poll_hits.to_string()).alignment(Alignment::Right)),
                    Cell::from(o.observed_at.format("%H:%M:%S").to_string())
                        .style(Style::default().fg(pal.ink_secondary)),
                ])
            })
            .collect();

        let widths = [
            Constraint::Length(16),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(23),
            Constraint::Min(18),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Length(8),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    // Standard balanced 8-column layout alongside the Live Inspector pane (`80..120` cols).
    // Fixed overhead: 2 (borders) + 2 ("▸ ") + 7 (gaps) + (15+5+5+11+5+4+8 = 53) = 64.
    let header = Row::new([
        Cell::from("Process"),
        Cell::from(Line::from("PID").alignment(Alignment::Right)),
        Cell::from("Proto"),
        Cell::from("Remote Host / IP:Port"),
        Cell::from("Trust"),
        Cell::from("Base"),
        Cell::from(Line::from("Hits").alignment(Alignment::Right)),
        Cell::from("Seen"),
    ])
    .style(pal.header_row_style())
    .bottom_margin(1);

    let endpoint_max = usize::from(area.width.saturating_sub(64)).max(16);
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.live_connections.get(idx))
        .map(|live| {
            let o = &live.observation;
            let ip_port = format_addr_port(o.remote_ip, o.remote_port);
            let remote_display = format_compact_endpoint(
                o.remote_hostname.as_deref(),
                &ip_port,
                o.remote_port,
                endpoint_max,
            );
            let (sig_lbl, sig_style) = pal.signature_badge(o.signature_status);
            let (base_lbl, base_style) =
                baseline_cell_badge(live.is_baselined, app.stats.mode, pal);
            Row::new([
                Cell::from(sanitize_and_truncate(&o.process_name, 15)),
                Cell::from(Line::from(o.pid.to_string()).alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(o.protocol.as_str()).style(Style::default().fg(pal.ink_secondary)),
                Cell::from(remote_display),
                Cell::from(sig_lbl).style(sig_style),
                Cell::from(base_lbl).style(base_style),
                Cell::from(Line::from(live.poll_hits.to_string()).alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(o.observed_at.format("%H:%M:%S").to_string())
                    .style(Style::default().fg(pal.ink_muted)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(15),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Min(16),
        Constraint::Length(11),
        Constraint::Length(5),
        Constraint::Length(4),
        Constraint::Length(8),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(pal.select_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut state);
}

fn format_compact_endpoint(
    hostname: Option<&str>,
    ip_port: &str,
    port: u16,
    max_chars: usize,
) -> String {
    if let Some(host) = hostname {
        let clean_host = sanitize_display(host);
        let port_suffix = format!(":{port}");
        let host_budget = max_chars.saturating_sub(port_suffix.len()).max(4);
        let host_trunc = truncate_chars(&clean_host, host_budget);
        format!("{host_trunc}{port_suffix}")
    } else {
        sanitize_and_truncate(ip_port, max_chars)
    }
}

fn baseline_cell_badge(
    is_baselined: bool,
    mode: OperatingMode,
    pal: &Palette,
) -> (&'static str, Style) {
    if pal.monochrome {
        return if is_baselined {
            ("KNOWN", Style::default())
        } else {
            ("NEW", Style::default().add_modifier(Modifier::BOLD))
        };
    }
    if is_baselined {
        ("KNOWN", Style::default().fg(pal.emerald))
    } else if mode == OperatingMode::Monitoring {
        (
            "NEW",
            Style::default()
                .fg(pal.crimson)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        ("NEW", Style::default().fg(pal.amber))
    }
}

fn render_alerts_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let indices = app.filtered_alert_indices();
    let block = pal.block(
        Line::from(Span::styled(
            format!(" Outbound Anomaly Alerts ({}) ", indices.len()),
            Style::default().fg(pal.ink),
        )),
        false,
        pal.canvas,
    );

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }

    if area.width < 80 {
        // Compact 5-column layout (`60x18`, `100x30` split `67`).
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 4 (gaps) + (5+5+12+12 = 34) = 42.
        let header =
            Row::new(["ID", "Sev", "Process", "Remote", "Status"]).style(pal.header_row_style());
        let remote_max = usize::from(area.width.saturating_sub(42)).max(12);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.alerts.get(idx))
            .map(|a| {
                let ip_port = format_ip_port(&a.remote_ip, a.remote_port);
                let remote = format_compact_endpoint(
                    a.remote_hostname.as_deref(),
                    &ip_port,
                    a.remote_port,
                    remote_max,
                );
                Row::new([
                    Cell::from(format!("#{}", a.id)),
                    Cell::from(a.severity.badge()).style(pal.severity_style(a.severity)),
                    Cell::from(sanitize_and_truncate(&a.process_name, 12)),
                    Cell::from(remote),
                    Cell::from(a.status.as_str()).style(pal.alert_status_style(a.status)),
                ])
            })
            .collect();
        let widths = [
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Length(12),
            Constraint::Min(14),
            Constraint::Length(12),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    if area.width < 104 {
        // Balanced 7-column split layout (`88x24`, `120x36` split `80`, `136x36` split `91`).
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 6 (gaps) + (4+6+11+12+13+11 = 57) = 67.
        let header = Row::new([
            Cell::from("ID"),
            Cell::from("Sev"),
            Cell::from("Kind"),
            Cell::from("Status"),
            Cell::from("Process"),
            Cell::from("Destination"),
            Cell::from("Trust"),
        ])
        .style(pal.header_row_style())
        .bottom_margin(1);

        let dest_max = usize::from(area.width.saturating_sub(67)).max(13);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.alerts.get(idx))
            .map(|a| {
                let ip_port = format_ip_port(&a.remote_ip, a.remote_port);
                let dest = format_compact_endpoint(
                    a.remote_hostname.as_deref(),
                    &ip_port,
                    a.remote_port,
                    dest_max,
                );
                let (sig_lbl, sig_style) = pal.signature_badge(a.signature_status);
                Row::new([
                    Cell::from(format!("#{}", a.id)).style(Style::default().fg(pal.ink_secondary)),
                    Cell::from(format!("● {}", a.severity.badge()))
                        .style(pal.severity_style(a.severity)),
                    Cell::from(a.kind.label()),
                    Cell::from(a.status.as_str()).style(pal.alert_status_style(a.status)),
                    Cell::from(sanitize_and_truncate(&a.process_name, 13)),
                    Cell::from(dest),
                    Cell::from(sig_lbl).style(sig_style),
                ])
            })
            .collect();

        let widths = [
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Length(11),
            Constraint::Length(12),
            Constraint::Length(13),
            Constraint::Min(13),
            Constraint::Length(11),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    // Wide 9-column full-width layout (`area.width >= 104`).
    // Fixed overhead: 2 (borders) + 2 ("▸ ") + 8 (gaps) + (5+6+11+12+15+11+5+8 = 73) = 85.
    let header = Row::new([
        Cell::from("ID"),
        Cell::from("Sev"),
        Cell::from("Kind"),
        Cell::from("Status"),
        Cell::from("Process"),
        Cell::from("Destination"),
        Cell::from("Trust"),
        Cell::from(Line::from("Hits").alignment(Alignment::Right)),
        Cell::from("Seen"),
    ])
    .style(pal.header_row_style())
    .bottom_margin(1);

    let dest_max = usize::from(area.width.saturating_sub(85)).max(18);
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.alerts.get(idx))
        .map(|a| {
            let ip_port = format_ip_port(&a.remote_ip, a.remote_port);
            let dest = format_compact_endpoint(
                a.remote_hostname.as_deref(),
                &ip_port,
                a.remote_port,
                dest_max,
            );
            let (sig_lbl, sig_style) = pal.signature_badge(a.signature_status);
            Row::new([
                Cell::from(format!("#{}", a.id)).style(Style::default().fg(pal.ink_secondary)),
                Cell::from(format!("● {}", a.severity.badge()))
                    .style(pal.severity_style(a.severity)),
                Cell::from(a.kind.label()),
                Cell::from(a.status.as_str()).style(pal.alert_status_style(a.status)),
                Cell::from(sanitize_and_truncate(&a.process_name, 15)),
                Cell::from(dest),
                Cell::from(sig_lbl).style(sig_style),
                Cell::from(Line::from(a.occurrence_count.to_string()).alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(a.last_seen_at.format("%H:%M:%S").to_string())
                    .style(Style::default().fg(pal.ink_muted)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(5),
        Constraint::Length(6),
        Constraint::Length(11),
        Constraint::Length(12),
        Constraint::Length(15),
        Constraint::Min(18),
        Constraint::Length(11),
        Constraint::Length(5),
        Constraint::Length(8),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(pal.select_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut state);
}

fn render_processes_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let indices = app.filtered_process_indices();
    let block = pal.block(
        Line::from(Span::styled(
            format!(
                " Tracked Processes & Binary Signature Ledger ({}) ",
                indices.len()
            ),
            Style::default().fg(pal.ink),
        )),
        false,
        pal.canvas,
    );

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }

    if area.width < 80 {
        // Compact 5-column layout (`60x18`, `100x30` split `67`).
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 4 (gaps) + (13+11+4+6 = 34) = 42.
        let header =
            Row::new(["Process", "Trust", "Base", "Conns", "Path"]).style(pal.header_row_style());
        let path_max = usize::from(area.width.saturating_sub(42)).max(12);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.processes.get(idx))
            .map(|p| {
                let (sig_lbl, sig_style) = pal.signature_badge(p.signature_status);
                let path = p.exe_path.as_deref().unwrap_or("—");
                Row::new([
                    Cell::from(sanitize_and_truncate(&p.process_name, 13)),
                    Cell::from(sig_lbl).style(sig_style),
                    Cell::from(if p.baselined { "YES" } else { "NO" }).style(if p.baselined {
                        Style::default().fg(pal.emerald)
                    } else {
                        Style::default().fg(pal.amber)
                    }),
                    Cell::from(
                        Line::from(p.total_connections.to_string()).alignment(Alignment::Right),
                    ),
                    Cell::from(sanitize_and_truncate(path, path_max)),
                ])
            })
            .collect();
        let widths = [
            Constraint::Length(13),
            Constraint::Length(11),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Min(12),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    // Standard/Wide 8-column layout (`area.width >= 80`).
    // Fixed overhead: 2 (borders) + 2 ("▸ ") + 7 (gaps) + (14+11+14+4+5+5+6 = 59) = 70.
    let header = Row::new([
        Cell::from("Process"),
        Cell::from("Trust"),
        Cell::from("Signer"),
        Cell::from("Base"),
        Cell::from(Line::from("Dests").alignment(Alignment::Right)),
        Cell::from(Line::from("Conns").alignment(Alignment::Right)),
        Cell::from(Line::from("Alerts").alignment(Alignment::Right)),
        Cell::from("Executable Path"),
    ])
    .style(pal.header_row_style())
    .bottom_margin(1);

    let path_max = usize::from(area.width.saturating_sub(70)).max(10);
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.processes.get(idx))
        .map(|p| {
            let signer = p.signer.as_deref().unwrap_or("—");
            let path = p.exe_path.as_deref().unwrap_or("<unavailable>");
            let (sig_lbl, sig_style) = pal.signature_badge(p.signature_status);
            let alert_cell = if p.open_alerts > 0 {
                Cell::from(Line::from(p.open_alerts.to_string()).alignment(Alignment::Right)).style(
                    Style::default()
                        .fg(pal.crimson)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Cell::from(Line::from("0").alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_muted))
            };
            Row::new([
                Cell::from(sanitize_and_truncate(&p.process_name, 14)),
                Cell::from(sig_lbl).style(sig_style),
                Cell::from(sanitize_and_truncate(signer, 14))
                    .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(if p.baselined { "YES" } else { "NO" }).style(if p.baselined {
                    Style::default().fg(pal.emerald)
                } else {
                    Style::default().fg(pal.amber)
                }),
                Cell::from(
                    Line::from(p.unique_destinations.to_string()).alignment(Alignment::Right),
                )
                .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(Line::from(p.total_connections.to_string()).alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_secondary)),
                alert_cell,
                Cell::from(sanitize_and_truncate(path, path_max))
                    .style(Style::default().fg(pal.ink_secondary)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(14),
        Constraint::Length(11),
        Constraint::Length(14),
        Constraint::Length(4),
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Length(6),
        Constraint::Min(10),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(pal.select_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut state);
}

fn render_baseline_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let indices = app.filtered_baseline_indices();
    let block = pal.block(
        Line::from(Span::styled(
            format!(" Learned & Trusted Baseline Rules ({}) ", indices.len()),
            Style::default().fg(pal.ink),
        )),
        false,
        pal.canvas,
    );

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }

    if area.width < 84 {
        // Compact 5-column layout (`60x18`, `100x30` split `67`, `120x36` split `80`).
        // Fixed overhead: 2 (borders) + 2 ("▸ ") + 4 (gaps) + (5+13+5+6 = 29) = 37.
        let header =
            Row::new(["ID", "Process", "Proto", "Target", "Hits"]).style(pal.header_row_style());
        let target_max = usize::from(area.width.saturating_sub(37)).max(15);
        let rows: Vec<Row<'_>> = indices
            .iter()
            .filter_map(|&idx| app.baseline_rules.get(idx))
            .map(|r| {
                let target = r
                    .remote_domain
                    .as_deref()
                    .or(r.remote_ip.as_deref())
                    .unwrap_or("*");
                Row::new([
                    Cell::from(format!("#{}", r.id)),
                    Cell::from(sanitize_and_truncate(&r.process_name, 13)),
                    Cell::from(r.protocol.as_str()),
                    Cell::from(sanitize_and_truncate(target, target_max)),
                    Cell::from(Line::from(r.match_count.to_string()).alignment(Alignment::Right)),
                ])
            })
            .collect();
        let widths = [
            Constraint::Length(5),
            Constraint::Length(13),
            Constraint::Length(5),
            Constraint::Min(15),
            Constraint::Length(6),
        ];
        let table = Table::new(rows, widths)
            .header(header)
            .block(block)
            .row_highlight_style(pal.select_style())
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(table, area, &mut state);
        return;
    }

    // Standard/Wide 8-column layout (`area.width >= 84`).
    // Fixed overhead: 2 (borders) + 2 ("▸ ") + 7 (gaps) + (4+14+5+16+5+9+5 = 58) = 69.
    let header = Row::new([
        Cell::from("ID"),
        Cell::from("Process"),
        Cell::from("Proto"),
        Cell::from("Remote IP"),
        Cell::from("Domain / Host"),
        Cell::from(Line::from("Port").alignment(Alignment::Right)),
        Cell::from("Source"),
        Cell::from(Line::from("Hits").alignment(Alignment::Right)),
    ])
    .style(pal.header_row_style())
    .bottom_margin(1);

    let dom_max = usize::from(area.width.saturating_sub(69)).max(12);
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.baseline_rules.get(idx))
        .map(|r| {
            let source_lbl = match r.source {
                BaselineSource::Learned => ("learned", Style::default().fg(pal.emerald)),
                BaselineSource::Manual => ("manual", Style::default().fg(pal.cobalt_soft)),
                BaselineSource::PromotedFromAlert => ("promoted", Style::default().fg(pal.amber)),
            };
            Row::new([
                Cell::from(format!("#{}", r.id)).style(Style::default().fg(pal.ink_secondary)),
                Cell::from(sanitize_and_truncate(&r.process_name, 14)),
                Cell::from(r.protocol.as_str()).style(Style::default().fg(pal.ink_secondary)),
                Cell::from(
                    r.remote_ip
                        .as_deref()
                        .map_or_else(|| "*".to_string(), |ip| sanitize_and_truncate(ip, 16)),
                ),
                Cell::from(
                    r.remote_domain
                        .as_deref()
                        .map_or_else(|| "—".to_string(), |d| sanitize_and_truncate(d, dom_max)),
                )
                .style(Style::default().fg(pal.ink_secondary)),
                Cell::from(
                    Line::from(
                        r.remote_port
                            .map_or_else(|| "*".to_string(), |p| p.to_string()),
                    )
                    .alignment(Alignment::Right),
                ),
                Cell::from(source_lbl.0).style(source_lbl.1),
                Cell::from(Line::from(r.match_count.to_string()).alignment(Alignment::Right))
                    .style(Style::default().fg(pal.ink_secondary)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Length(5),
        Constraint::Length(16),
        Constraint::Min(12),
        Constraint::Length(5),
        Constraint::Length(9),
        Constraint::Length(5),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(pal.select_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut state);
}

fn render_inspector_pane(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let lines = build_inspector_lines(app, pal);
    let inner_w = area.width.saturating_sub(2);
    let inner_h = area.height.saturating_sub(2);
    let max_scroll = wrapped_line_count(&lines, inner_w).saturating_sub(inner_h);
    app.last_inspector_max_scroll.set(max_scroll);
    let scroll = app.inspector_scroll.min(max_scroll);

    let title = if scroll > 0 {
        format!(" Inspector (+{scroll} · J/K) ")
    } else {
        " Inspector ".to_string()
    };
    let block = pal.block(
        Line::from(Span::styled(title, Style::default().fg(pal.ink))),
        false,
        pal.surface,
    );

    let inspector = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(inspector, area);
}

fn build_inspector_lines(app: &TuiApp, pal: &Palette) -> Vec<Line<'static>> {
    match app.active_tab {
        Tab::Live => match app.selected_live() {
            Some(live) => {
                let o = &live.observation;
                let (sig_lbl, sig_style) = pal.signature_badge(o.signature_status);
                let (base_lbl, base_style) =
                    baseline_cell_badge(live.is_baselined, app.stats.mode, pal);
                let signer_text = match o.signer.as_deref() {
                    Some(s) if o.is_catalog_signed => format!("{} (Catalog)", sanitize_display(s)),
                    Some(s) => sanitize_display(s),
                    None => "None".to_string(),
                };
                let (ptr_val, ptr_status, ptr_style) =
                    classify_fcrdns(o.remote_hostname.as_deref(), pal);
                let diff_desc = if live.is_baselined {
                    ("Matched baseline rule", pal.emerald)
                } else if app.stats.mode == OperatingMode::Monitoring {
                    ("Outside locked baseline", pal.crimson)
                } else {
                    ("Learning candidate", pal.amber)
                };

                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(sig_lbl, sig_style),
                        Span::styled("  ·  ", Style::default().fg(pal.ink_muted)),
                        Span::styled(base_lbl, base_style),
                    ]),
                    insp_kv(
                        "Process",
                        &format!("{} (PID {})", sanitize_display(&o.process_name), o.pid),
                        pal,
                    ),
                    insp_kv(
                        "Path",
                        &o.exe_path
                            .as_deref()
                            .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                        pal,
                    ),
                    insp_kv("Signer", &signer_text, pal),
                ];
                if let Some(detail) = o.signature_detail.as_deref() {
                    lines.push(insp_kv("Verify", &sanitize_display(detail), pal));
                }
                lines.push(insp_kv(
                    "SHA-256",
                    &o.sha256
                        .as_deref()
                        .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                    pal,
                ));

                lines.extend([
                    Line::from(""),
                    section_heading("Network & FCrDNS", pal),
                    insp_kv(
                        "Socket",
                        &format!("{} · {}", o.protocol.as_str(), o.state.as_str()),
                        pal,
                    ),
                    insp_kv("Local", &format_addr_port(o.local_ip, o.local_port), pal),
                    insp_kv("Remote", &format_addr_port(o.remote_ip, o.remote_port), pal),
                    insp_kv("PTR Host", &ptr_val, pal),
                    insp_kv_styled("FCrDNS", ptr_status, ptr_style, pal),
                    insp_kv(
                        "Domain",
                        &o.remote_domain
                            .as_deref()
                            .map_or_else(|| "—".to_string(), sanitize_display),
                        pal,
                    ),
                    Line::from(""),
                    section_heading("Baseline & Activity", pal),
                    insp_kv_styled(
                        "Baseline",
                        diff_desc.0,
                        Style::default().fg(diff_desc.1),
                        pal,
                    ),
                    insp_kv("Hits", &format!("{} observation(s)", live.poll_hits), pal),
                    insp_kv(
                        "Seen",
                        &format!(
                            "{} → {} UTC",
                            live.first_seen_in_session.format("%H:%M:%S"),
                            o.observed_at.format("%H:%M:%S")
                        ),
                        pal,
                    ),
                ]);
                lines
            }
            None => empty_inspector_lines("No active outbound connections match filter.", pal),
        },
        Tab::Alerts => match app.selected_alert() {
            Some(a) => {
                let (sig_lbl, sig_style) = pal.signature_badge(a.signature_status);
                let (ptr_val, ptr_status, ptr_style) =
                    classify_fcrdns(a.remote_hostname.as_deref(), pal);
                vec![
                    Line::from(vec![
                        Span::styled(
                            format!("● {} ", a.severity.badge()),
                            pal.severity_style(a.severity),
                        ),
                        Span::styled(
                            a.kind.label(),
                            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled("  ·  ", Style::default().fg(pal.ink_muted)),
                        Span::styled(a.status.as_str(), pal.alert_status_style(a.status)),
                    ]),
                    Line::from(""),
                    insp_kv("Alert ID", &format!("#{}", a.id), pal),
                    insp_kv("Process", &sanitize_display(&a.process_name), pal),
                    insp_kv(
                        "Path",
                        &a.exe_path
                            .as_deref()
                            .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                        pal,
                    ),
                    insp_kv_styled("Trust", sig_lbl, sig_style, pal),
                    insp_kv(
                        "Signer",
                        &a.signer
                            .as_deref()
                            .map_or_else(|| "None".to_string(), sanitize_display),
                        pal,
                    ),
                    Line::from(""),
                    section_heading("Endpoint & FCrDNS", pal),
                    insp_kv(
                        "Remote",
                        &format!(
                            "{} {}",
                            a.protocol.as_str(),
                            format_ip_port(&a.remote_ip, a.remote_port)
                        ),
                        pal,
                    ),
                    insp_kv("PTR Host", &ptr_val, pal),
                    insp_kv_styled("FCrDNS", ptr_status, ptr_style, pal),
                    insp_kv("Hits", &a.occurrence_count.to_string(), pal),
                    insp_kv(
                        "First",
                        &a.first_seen_at.format("%Y-%m-%d %H:%M:%S").to_string(),
                        pal,
                    ),
                    insp_kv(
                        "Last",
                        &a.last_seen_at.format("%Y-%m-%d %H:%M:%S").to_string(),
                        pal,
                    ),
                    Line::from(""),
                    section_heading("Anomaly Reason", pal),
                    Line::from(Span::styled(
                        sanitize_display(&a.reason),
                        Style::default().fg(pal.ink),
                    )),
                ]
            }
            None => empty_inspector_lines("No alerts match current filter.", pal),
        },
        Tab::Processes => match app.selected_process() {
            Some(p) => {
                let (sig_lbl, sig_style) = pal.signature_badge(p.signature_status);
                vec![
                    Line::from(vec![
                        Span::styled(sig_lbl, sig_style),
                        Span::styled("  ·  ", Style::default().fg(pal.ink_muted)),
                        Span::styled(
                            if p.baselined {
                                "BASELINED"
                            } else {
                                "UNBASELINED"
                            },
                            Style::default().fg(if p.baselined { pal.emerald } else { pal.amber }),
                        ),
                    ]),
                    Line::from(""),
                    insp_kv("Process", &sanitize_display(&p.process_name), pal),
                    insp_kv("Key", &sanitize_display(&p.process_key), pal),
                    insp_kv(
                        "Path",
                        &p.exe_path
                            .as_deref()
                            .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                        pal,
                    ),
                    insp_kv(
                        "Signer",
                        &p.signer
                            .as_deref()
                            .map_or_else(|| "None".to_string(), sanitize_display),
                        pal,
                    ),
                    insp_kv(
                        "Catalog",
                        if p.is_catalog_signed { "yes" } else { "no" },
                        pal,
                    ),
                    insp_kv(
                        "Verify",
                        &p.signature_detail
                            .as_deref()
                            .map_or_else(|| "—".to_string(), sanitize_display),
                        pal,
                    ),
                    insp_kv(
                        "SHA-256",
                        &p.sha256
                            .as_deref()
                            .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                        pal,
                    ),
                    Line::from(""),
                    section_heading("Ledger Telemetry", pal),
                    insp_kv("Dests", &p.unique_destinations.to_string(), pal),
                    insp_kv("Conns", &p.total_connections.to_string(), pal),
                    insp_kv("Alerts", &p.open_alerts.to_string(), pal),
                    insp_kv(
                        "First",
                        &p.first_seen_at.format("%Y-%m-%d %H:%M:%S").to_string(),
                        pal,
                    ),
                    insp_kv(
                        "Last",
                        &p.last_seen_at.format("%Y-%m-%d %H:%M:%S").to_string(),
                        pal,
                    ),
                ]
            }
            None => empty_inspector_lines("No tracked processes match filter.", pal),
        },
        Tab::Baseline => match app.selected_baseline_rule() {
            Some(r) => vec![
                Line::from(vec![
                    Span::styled("● ", Style::default().fg(pal.emerald)),
                    Span::styled(
                        format!("RULE #{}", r.id),
                        Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("  ·  ", Style::default().fg(pal.ink_muted)),
                    Span::styled(r.source.as_str(), Style::default().fg(pal.cobalt_soft)),
                ]),
                Line::from(""),
                insp_kv("Process", &sanitize_display(&r.process_name), pal),
                insp_kv("Key", &sanitize_display(&r.process_key), pal),
                insp_kv("Protocol", r.protocol.as_str(), pal),
                insp_kv(
                    "Remote IP",
                    &r.remote_ip
                        .as_deref()
                        .map_or_else(|| "* (any)".to_string(), sanitize_display),
                    pal,
                ),
                insp_kv(
                    "Domain",
                    &r.remote_domain
                        .as_deref()
                        .map_or_else(|| "—".to_string(), sanitize_display),
                    pal,
                ),
                insp_kv(
                    "Port",
                    &r.remote_port
                        .map_or_else(|| "* (any)".to_string(), |p| p.to_string()),
                    pal,
                ),
                Line::from(""),
                section_heading("Audit & Provenance", pal),
                insp_kv("Matches", &r.match_count.to_string(), pal),
                insp_kv(
                    "Created",
                    &r.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
                    pal,
                ),
                insp_kv(
                    "Matched",
                    &r.last_matched_at.map_or_else(
                        || "—".to_string(),
                        |t| t.format("%Y-%m-%d %H:%M:%S").to_string(),
                    ),
                    pal,
                ),
                insp_kv(
                    "Notes",
                    &r.notes
                        .as_deref()
                        .map_or_else(|| "—".to_string(), sanitize_display),
                    pal,
                ),
            ],
            None => empty_inspector_lines("No baseline rules match filter.", pal),
        },
    }
}

fn classify_fcrdns(hostname: Option<&str>, pal: &Palette) -> (String, &'static str, Style) {
    match hostname {
        None => (
            "—".to_string(),
            "Not resolved (no PTR)",
            Style::default().fg(pal.ink_muted),
        ),
        Some(h) => {
            let clean = sanitize_display(h);
            if clean.ends_with(UNVERIFIED_PTR_SUFFIX) {
                (
                    clean,
                    "● Unverified PTR (forward mismatch)",
                    Style::default().fg(pal.amber),
                )
            } else if is_verified_dns_hostname(&clean) {
                (
                    clean,
                    "● Verified FCrDNS (PTR ↔ A/AAAA)",
                    Style::default().fg(pal.emerald),
                )
            } else {
                (
                    clean,
                    "○ Unconfirmed hostname",
                    Style::default().fg(pal.ink_secondary),
                )
            }
        }
    }
}

fn section_heading(title: &'static str, pal: &Palette) -> Line<'static> {
    Line::from(Span::styled(
        title,
        Style::default()
            .fg(pal.ink_secondary)
            .add_modifier(Modifier::BOLD),
    ))
}

fn insp_kv(label: &'static str, value: &str, pal: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label:<10} "),
            Style::default().fg(pal.ink_secondary),
        ),
        Span::styled(value.to_string(), Style::default().fg(pal.ink)),
    ])
}

fn insp_kv_styled(
    label: &'static str,
    value: &'static str,
    val_style: Style,
    pal: &Palette,
) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label:<10} "),
            Style::default().fg(pal.ink_secondary),
        ),
        Span::styled(value, val_style),
    ])
}

fn empty_inspector_lines(msg: &'static str, pal: &Palette) -> Vec<Line<'static>> {
    vec![
        Line::from(""),
        Line::from(Span::styled(msg, Style::default().fg(pal.ink_muted))),
    ]
}

fn render_footer(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let inner_w = usize::from(area.width.saturating_sub(4)).max(20);

    let (dot_col, status_text) = if let Some(ref msg) = app.status_message {
        let clean = sanitize_and_truncate(msg, inner_w.saturating_sub(3));
        let col = if clean.contains("alert") || clean.contains("error") {
            pal.amber
        } else {
            pal.cobalt_soft
        };
        (col, clean)
    } else {
        (
            pal.emerald,
            format!(
                "Ready · {} live session(s) · Filter: {} · Sort: {}",
                app.live_connections.len(),
                app.quick_filter.label(),
                app.sort_mode.label()
            ),
        )
    };

    let line1 = Line::from(vec![
        Span::styled(" ● ", Style::default().fg(dot_col)),
        Span::styled(status_text, Style::default().fg(pal.ink)),
    ]);

    let mut bindings: Vec<(&str, &str)> = vec![
        ("j/k", "Move"),
        ("1-4/Tab", "View"),
        ("/", "Search"),
        ("f", "Filter"),
        ("s", "Sort"),
        ("i", "Pane"),
        ("Enter", "Detail"),
    ];
    match app.active_tab {
        Tab::Live => bindings.push(("t", "Trust")),
        Tab::Alerts => {
            bindings.push(("t", "Trust"));
            bindings.push(("a/d", "Ack/Dis"));
        }
        Tab::Processes => {}
        Tab::Baseline => bindings.push(("x", "Remove")),
    }
    bindings.extend([
        ("L", "Mode"),
        ("e/E", "Export"),
        ("Space/r", "Poll"),
        ("?", "Help"),
        ("q", "Quit"),
    ]);

    let line2 = build_fitting_keybar(&bindings, inner_w, pal);
    let block = pal.block("", false, pal.surface);
    let footer = Paragraph::new(vec![line1, line2]).block(block);
    frame.render_widget(footer, area);
}

fn render_footer_compact(frame: &mut Frame<'_>, app: &TuiApp, area: Rect, pal: &Palette) {
    let bindings: &[(&str, &str)] = match app.active_tab {
        Tab::Live => &[
            ("j/k", "Nav"),
            ("1-4", "Tab"),
            ("/", "Find"),
            ("f", "Filt"),
            ("s", "Sort"),
            ("t", "Trust"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        Tab::Alerts => &[
            ("j/k", "Nav"),
            ("t", "Trust"),
            ("a/d", "Ack/Dis"),
            ("f", "Filt"),
            ("s", "Sort"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        Tab::Baseline => &[
            ("j/k", "Nav"),
            ("x", "Del"),
            ("L", "Mode"),
            ("f", "Filt"),
            ("s", "Sort"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        Tab::Processes => &[
            ("j/k", "Nav"),
            ("1-4", "Tab"),
            ("/", "Find"),
            ("f", "Filt"),
            ("s", "Sort"),
            ("Ent", "Info"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
    };
    let line = build_fitting_keybar(bindings, usize::from(area.width), pal);
    frame.render_widget(
        Paragraph::new(line).style(pal.base_style(pal.surface)),
        area,
    );
}

fn build_fitting_keybar(
    bindings: &[(&str, &str)],
    max_width: usize,
    pal: &Palette,
) -> Line<'static> {
    let item_width = |(k, d): (&str, &str)| -> usize { k.chars().count() + 1 + d.chars().count() };
    let total_with_gap = |gap: usize| -> usize {
        1 + bindings
            .iter()
            .enumerate()
            .map(|(i, &pair)| (if i == 0 { 0 } else { gap }) + item_width(pair))
            .sum::<usize>()
    };
    let gap_str = if total_with_gap(2) <= max_width {
        "  "
    } else {
        " "
    };
    let gap_len = gap_str.len();

    // Always pin trailing `?:Help` and `q:Quit` when present so exit/help hints never drop.
    let pin_count = bindings.len().min(2);
    let split_at = bindings.len() - pin_count;
    let (head, tail) = bindings.split_at(split_at);
    let tail_only_width: usize = tail
        .iter()
        .enumerate()
        .map(|(i, &pair)| (if i == 0 { 0 } else { gap_len }) + item_width(pair))
        .sum();

    let mut chosen: Vec<(&str, &str)> = Vec::with_capacity(bindings.len());
    let mut used = 1usize; // leading space

    for &pair in head {
        let sep = if chosen.is_empty() { 0 } else { gap_len };
        let cand_len = sep + item_width(pair);
        let tail_needed = if tail.is_empty() {
            0
        } else {
            gap_len + tail_only_width
        };
        if used + cand_len + tail_needed > max_width {
            break;
        }
        used += cand_len;
        chosen.push(pair);
    }

    for &pair in tail {
        let sep = if chosen.is_empty() { 0 } else { gap_len };
        let cand_len = sep + item_width(pair);
        if used + cand_len > max_width {
            break;
        }
        used += cand_len;
        chosen.push(pair);
    }

    let mut spans: Vec<Span<'static>> = vec![Span::raw(" ")];
    for (idx, (k, desc)) in chosen.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw(gap_str));
        }
        spans.push(Span::styled(
            k.to_string(),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(":{desc}"),
            Style::default().fg(pal.ink_secondary),
        ));
    }

    Line::from(spans)
}

fn render_detail_popup(frame: &mut Frame<'_>, app: &TuiApp, pal: &Palette) {
    let area = modal_rect(78, 74, frame.area());
    frame.render_widget(Clear, area);

    let (title, lines) = match app.active_tab {
        Tab::Live => match app.selected_live() {
            Some(live) => {
                let o = &live.observation;
                let proc_clean = sanitize_display(&o.process_name);
                (
                    format!(" Connection Detail — {proc_clean} (PID {}) ", o.pid),
                    vec![
                        kv("Process", &proc_clean, pal),
                        kv("PID", &o.pid.to_string(), pal),
                        kv(
                            "Executable Path",
                            &o.exe_path
                                .as_deref()
                                .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Binary SHA-256",
                            &o.sha256
                                .as_deref()
                                .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                            pal,
                        ),
                        kv("Signature Status", o.signature_status.as_str(), pal),
                        kv(
                            "Publisher / Signer",
                            &o.signer
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Catalog Signed",
                            if o.is_catalog_signed { "yes" } else { "no" },
                            pal,
                        ),
                        kv(
                            "Signature Detail",
                            &o.signature_detail
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Protocol / State",
                            &format!("{} / {}", o.protocol, o.state),
                            pal,
                        ),
                        kv(
                            "Local Endpoint",
                            &format_addr_port(o.local_ip, o.local_port),
                            pal,
                        ),
                        kv(
                            "Remote Endpoint",
                            &format_addr_port(o.remote_ip, o.remote_port),
                            pal,
                        ),
                        kv(
                            "Reverse DNS",
                            &o.remote_hostname
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Registrable Domain",
                            &o.remote_domain
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Baseline Match",
                            if live.is_baselined {
                                "KNOWN"
                            } else {
                                "UNFAMILIAR"
                            },
                            pal,
                        ),
                        kv("Poll Hits (Session)", &live.poll_hits.to_string(), pal),
                        kv(
                            "First / Last Seen",
                            &format!(
                                "{} -> {}",
                                live.first_seen_in_session.to_rfc3339(),
                                o.observed_at.to_rfc3339()
                            ),
                            pal,
                        ),
                    ],
                )
            }
            None => (" Detail ".to_string(), vec![Line::from("No row selected")]),
        },
        Tab::Alerts => match app.selected_alert() {
            Some(a) => (
                format!(
                    " Alert #{} — {} ({}) ",
                    a.id,
                    a.kind.label(),
                    a.severity.badge()
                ),
                vec![
                    kv("Alert ID", &format!("#{}", a.id), pal),
                    kv(
                        "Kind / Severity",
                        &format!("{} / {}", a.kind, a.severity),
                        pal,
                    ),
                    kv("Status", a.status.as_str(), pal),
                    kv("Process", &sanitize_display(&a.process_name), pal),
                    kv(
                        "Executable Path",
                        &a.exe_path
                            .as_deref()
                            .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                        pal,
                    ),
                    kv(
                        "Signature",
                        &format!(
                            "{} ({})",
                            a.signature_status,
                            a.signer
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display)
                        ),
                        pal,
                    ),
                    kv(
                        "Remote Endpoint",
                        &format!(
                            "{} {}",
                            a.protocol,
                            format_ip_port(&a.remote_ip, a.remote_port)
                        ),
                        pal,
                    ),
                    kv(
                        "Hostname / Domain",
                        &format!(
                            "{} / {}",
                            a.remote_hostname
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            a.remote_domain
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display)
                        ),
                        pal,
                    ),
                    kv("Occurrences", &a.occurrence_count.to_string(), pal),
                    kv("First Seen", &a.first_seen_at.to_rfc3339(), pal),
                    kv("Last Seen", &a.last_seen_at.to_rfc3339(), pal),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Reason:",
                        Style::default()
                            .fg(pal.cobalt_soft)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(sanitize_display(&a.reason)),
                ],
            ),
            None => (
                " Detail ".to_string(),
                vec![Line::from("No alert selected")],
            ),
        },
        Tab::Processes => match app.selected_process() {
            Some(p) => {
                let proc_clean = sanitize_display(&p.process_name);
                (
                    format!(" Process Detail — {proc_clean} "),
                    vec![
                        kv("Process Name", &proc_clean, pal),
                        kv("Process Key", &sanitize_display(&p.process_key), pal),
                        kv(
                            "Executable Path",
                            &p.exe_path
                                .as_deref()
                                .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Binary SHA-256",
                            &p.sha256
                                .as_deref()
                                .map_or_else(|| "<unavailable>".to_string(), sanitize_display),
                            pal,
                        ),
                        kv("Signature Status", p.signature_status.as_str(), pal),
                        kv(
                            "Publisher / Signer",
                            &p.signer
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv(
                            "Catalog Signed",
                            if p.is_catalog_signed { "yes" } else { "no" },
                            pal,
                        ),
                        kv(
                            "Signature Detail",
                            &p.signature_detail
                                .as_deref()
                                .map_or_else(|| "-".to_string(), sanitize_display),
                            pal,
                        ),
                        kv("Baselined", if p.baselined { "yes" } else { "no" }, pal),
                        kv(
                            "Unique Destinations",
                            &p.unique_destinations.to_string(),
                            pal,
                        ),
                        kv("Total Connections", &p.total_connections.to_string(), pal),
                        kv("Open Alerts", &p.open_alerts.to_string(), pal),
                        kv("First Seen", &p.first_seen_at.to_rfc3339(), pal),
                        kv("Last Seen", &p.last_seen_at.to_rfc3339(), pal),
                    ],
                )
            }
            None => (
                " Detail ".to_string(),
                vec![Line::from("No process selected")],
            ),
        },
        Tab::Baseline => match app.selected_baseline_rule() {
            Some(r) => (
                format!(" Baseline Rule #{} ", r.id),
                vec![
                    kv("Rule ID", &format!("#{}", r.id), pal),
                    kv("Process", &sanitize_display(&r.process_name), pal),
                    kv("Process Key", &sanitize_display(&r.process_key), pal),
                    kv("Protocol", r.protocol.as_str(), pal),
                    kv(
                        "Remote IP",
                        &r.remote_ip
                            .as_deref()
                            .map_or_else(|| "*".to_string(), sanitize_display),
                        pal,
                    ),
                    kv(
                        "Remote Domain",
                        &r.remote_domain
                            .as_deref()
                            .map_or_else(|| "-".to_string(), sanitize_display),
                        pal,
                    ),
                    kv(
                        "Remote Port",
                        &r.remote_port
                            .map_or_else(|| "*".to_string(), |p| p.to_string()),
                        pal,
                    ),
                    kv("Source", r.source.as_str(), pal),
                    kv("Matches", &r.match_count.to_string(), pal),
                    kv("Created At", &r.created_at.to_rfc3339(), pal),
                    kv(
                        "Last Matched",
                        &r.last_matched_at
                            .map_or_else(|| "-".to_string(), |t| t.to_rfc3339()),
                        pal,
                    ),
                    kv(
                        "Notes",
                        &r.notes
                            .as_deref()
                            .map_or_else(|| "-".to_string(), sanitize_display),
                        pal,
                    ),
                ],
            ),
            None => (" Detail ".to_string(), vec![Line::from("No rule selected")]),
        },
    };

    let max_title = usize::from(area.width.saturating_sub(4)).max(8);
    let title_clean = sanitize_and_truncate(&title, max_title);
    let inner_w = area.width.saturating_sub(2);
    let inner_h = area.height.saturating_sub(2);
    let max_scroll = wrapped_line_count(&lines, inner_w).saturating_sub(inner_h);
    app.last_modal_max_scroll.set(max_scroll);
    let scroll = app.modal_scroll.min(max_scroll);

    let popup = Paragraph::new(lines)
        .block(pal.block(
            Line::from(Span::styled(
                title_clean,
                Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
            )),
            true,
            pal.surface,
        ))
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(popup, area);
}

fn render_help_popup(frame: &mut Frame<'_>, app: &TuiApp, pal: &Palette) {
    let area = modal_rect(72, 76, frame.area());
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "NetLedger v1 — Keyboard Reference (Strictly Read-Only)",
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        kv(
            "1 / 2 / 3 / 4",
            "Switch between Live, Alerts, Processes, and Baseline views",
            pal,
        ),
        kv(
            "Tab / Shift+Tab",
            "Cycle next / previous view (also h / l / ← / →)",
            pal,
        ),
        kv(
            "j / k / ↑ / ↓",
            "Move row selection (or scroll active modal)",
            pal,
        ),
        kv(
            "g / G / Home / End",
            "Jump to first or last row (PgUp / PgDn jumps by 10)",
            pal,
        ),
        kv(
            "i / J / K",
            "Toggle live side-by-side Inspector pane or scroll Inspector",
            pal,
        ),
        kv(
            "Enter",
            "Open full Detail modal (path, SHA-256, signer, FCrDNS, reason)",
            pal,
        ),
        kv(
            "/",
            "Live search filter (process, IP:port, hostname, signer, status)",
            pal,
        ),
        kv(
            "f / F / c",
            "Cycle quick filter (All / Untrusted / New / Baselined) or reset (c)",
            pal,
        ),
        kv(
            "s / S",
            "Cycle sort order (Anomaly↓ / Process↑ / Endpoint↑ / Hits↓ / Recent↓)",
            pal,
        ),
        kv(
            "t",
            "Trust selected Live connection or Alert into baseline",
            pal,
        ),
        kv(
            "a / d",
            "Acknowledge or Dismiss selected alert (Alerts view)",
            pal,
        ),
        kv(
            "x / Del",
            "Remove selected baseline rule (Baseline view)",
            pal,
        ),
        kv(
            "L",
            "Toggle Learning <-> Monitoring (lock / unlock baseline)",
            pal,
        ),
        kv(
            "e / E",
            "Export active view dataset to CSV (e) or JSON (E)",
            pal,
        ),
        kv(
            "Space / p / r",
            "Pause/resume live polling (Space/p) or refresh immediately (r)",
            pal,
        ),
        kv(
            "? / Esc / q",
            "Toggle Help (?), clear filter / close modal (Esc), or Quit (q/Esc/Ctrl+C)",
            pal,
        ),
    ];

    let inner_w = area.width.saturating_sub(2);
    let inner_h = area.height.saturating_sub(2);
    let max_scroll = wrapped_line_count(&lines, inner_w).saturating_sub(inner_h);
    app.last_modal_max_scroll.set(max_scroll);
    let scroll = app.modal_scroll.min(max_scroll);

    let popup = Paragraph::new(lines)
        .block(pal.block(
            Line::from(Span::styled(
                " Help (j/k:Scroll · Esc to close) ",
                Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
            )),
            true,
            pal.surface,
        ))
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(popup, area);
}

fn kv(label: &str, value: &str, pal: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label:<19}: "),
            Style::default()
                .fg(pal.cobalt_soft)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(value.to_string(), Style::default().fg(pal.ink)),
    ])
}

/// Estimates the wrapped visual line count of `lines` inside `inner_width` matching
/// `Paragraph::wrap(Wrap { trim: false })` so `max_scroll` always reaches the bottom row.
fn wrapped_line_count(lines: &[Line<'_>], inner_width: u16) -> u16 {
    let width = usize::from(inner_width.max(1));
    let mut total_rows = 0usize;

    for line in lines {
        let mut plain = String::new();
        for span in &line.spans {
            plain.push_str(span.content.as_ref());
        }
        if plain.is_empty() {
            total_rows += 1;
            continue;
        }

        let mut row_used = 0usize;
        let mut line_rows = 1usize;
        let mut chars = plain.chars().peekable();

        while let Some(first) = chars.next() {
            let is_space = first == ' ';
            let mut token = String::new();
            token.push(first);
            while let Some(&next_ch) = chars.peek() {
                if (next_ch == ' ') == is_space {
                    token.push(next_ch);
                    chars.next();
                } else {
                    break;
                }
            }

            let tok_w = Line::from(token.as_str()).width();
            if tok_w == 0 {
                continue;
            }

            if row_used == 0 {
                if tok_w <= width {
                    row_used = tok_w;
                } else {
                    let full = tok_w / width;
                    let rem = tok_w % width;
                    if rem == 0 {
                        line_rows += full.saturating_sub(1);
                        row_used = width;
                    } else {
                        line_rows += full;
                        row_used = rem;
                    }
                }
            } else if row_used + tok_w <= width {
                row_used += tok_w;
            } else if is_space {
                // Overflowing spaces at end of wrapped line advance to the next row.
                line_rows += 1;
                row_used = tok_w.min(width);
            } else if tok_w <= width {
                line_rows += 1;
                row_used = tok_w;
            } else {
                line_rows += 1;
                let full = tok_w / width;
                let rem = tok_w % width;
                if rem == 0 {
                    line_rows += full.saturating_sub(1);
                    row_used = width;
                } else {
                    line_rows += full;
                    row_used = rem;
                }
            }
        }

        total_rows += line_rows;
    }

    total_rows.min(usize::from(u16::MAX)) as u16
}

/// Computes a responsive centered modal rectangle that automatically expands on small terminals
/// (`60x18`, `80x24`) so help and detail modals remain readable without clipping or panicking.
fn modal_rect(percent_x: u16, percent_y: u16, viewport: Rect) -> Rect {
    let modal_w = if viewport.width <= 84 {
        viewport.width.saturating_sub(2).max(1)
    } else {
        ((u32::from(viewport.width) * u32::from(percent_x)) / 100)
            .max(60)
            .min(u32::from(viewport.width)) as u16
    };
    let modal_h = if viewport.height <= 26 {
        viewport.height.saturating_sub(2).max(1)
    } else {
        ((u32::from(viewport.height) * u32::from(percent_y)) / 100)
            .max(16)
            .min(u32::from(viewport.height)) as u16
    };
    let pos_x = viewport.x + viewport.width.saturating_sub(modal_w) / 2;
    let pos_y = viewport.y + viewport.height.saturating_sub(modal_h) / 2;
    Rect::new(pos_x, pos_y, modal_w, modal_h)
}
