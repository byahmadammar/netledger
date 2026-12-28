//! Ratatui UI renderer for NetLedger.

use crate::model::{AlertSeverity, AlertStatus, OperatingMode, SignatureStatus};
use crate::tui::app::{Tab, TuiApp};
use chrono::Utc;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::Frame;

/// Renders the entire NetLedger terminal interface into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header / stats
            Constraint::Length(3), // Tabs + search filter
            Constraint::Min(8),    // Main table
            Constraint::Length(3), // Footer hints + toast
        ])
        .split(frame.area());

    render_header(frame, app, outer[0]);
    render_tabs_and_search(frame, app, outer[1]);
    match app.active_tab {
        Tab::Live => render_live_table(frame, app, outer[2]),
        Tab::Alerts => render_alerts_table(frame, app, outer[2]),
        Tab::Processes => render_processes_table(frame, app, outer[2]),
        Tab::Baseline => render_baseline_table(frame, app, outer[2]),
    }
    render_footer(frame, app, outer[3]);

    if app.show_detail {
        render_detail_popup(frame, app);
    }
    if app.show_help {
        render_help_popup(frame);
    }
}

fn render_header(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let now = Utc::now();
    let mode_text = app.mode_label(now);
    let mode_style = match app.stats.mode {
        OperatingMode::Learning => Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        OperatingMode::Monitoring => Style::default()
            .fg(Color::Black)
            .bg(Color::Green)
            .add_modifier(Modifier::BOLD),
    };

    let alert_style = if app.stats.open_alerts > 0 {
        Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green)
    };

    let mut spans = vec![
        Span::styled(
            " NETLEDGER v1 ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            " READ-ONLY · NO DRIVER ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(format!(" {mode_text} "), mode_style),
    ];

    if app.paused {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            " PAUSED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::LightYellow)
                .add_modifier(Modifier::BOLD),
        ));
    }

    spans.extend([
        Span::raw("   Active: "),
        Span::styled(
            app.live_connections.len().to_string(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  Procs: "),
        Span::styled(
            app.stats.total_processes.to_string(),
            Style::default().fg(Color::White),
        ),
        Span::raw("  Rules: "),
        Span::styled(
            app.stats.total_baseline_rules.to_string(),
            Style::default().fg(Color::White),
        ),
        Span::raw("  Open Alerts: "),
        Span::styled(app.stats.open_alerts.to_string(), alert_style),
        Span::raw("  Unsigned: "),
        Span::styled(
            app.stats.unsigned_processes.to_string(),
            if app.stats.unsigned_processes > 0 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            format!(" {} ", app.backend_name),
            Style::default().fg(Color::DarkGray),
        ));
    let header = Paragraph::new(Line::from(spans)).block(block);
    frame.render_widget(header, area);
}

fn render_tabs_and_search(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(area);

    let alerts_shown = app.filtered_alert_indices().len();
    let alerts_count_label = if app.search_query.trim().is_empty()
        && app.alerts.len() >= crate::tui::app::TUI_VIEW_ROW_CAP
    {
        format!("{alerts_shown}+")
    } else {
        alerts_shown.to_string()
    };
    let procs_shown = app.filtered_process_indices().len();
    let procs_label = if app.search_query.trim().is_empty()
        && (app.stats.total_processes as usize) > app.processes.len()
    {
        format!("{procs_shown}/{}", app.stats.total_processes)
    } else {
        procs_shown.to_string()
    };
    let rules_shown = app.filtered_baseline_indices().len();
    let rules_label = if app.search_query.trim().is_empty()
        && (app.stats.total_baseline_rules as usize) > app.baseline_rules.len()
    {
        format!("{rules_shown}/{}", app.stats.total_baseline_rules)
    } else {
        rules_shown.to_string()
    };

    let titles = vec![
        Line::from(format!("[1] Live ({})", app.filtered_live_indices().len())),
        Line::from(format!(
            "[2] Alerts ({} open / {alerts_count_label})",
            app.stats.open_alerts
        )),
        Line::from(format!("[3] Processes ({procs_label})")),
        Line::from(format!("[4] Baseline ({rules_label})")),
    ];

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Views "),
        )
        .select(app.active_tab.index())
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    frame.render_widget(tabs, chunks[0]);

    let search_border = if app.search_mode {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let search_text = if app.search_mode {
        format!("/{}█", app.search_query)
    } else if !app.search_query.is_empty() {
        format!("/{} (Esc to clear)", app.search_query)
    } else {
        "Press / to filter...".to_string()
    };
    let search_style = if app.search_mode || !app.search_query.is_empty() {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let search = Paragraph::new(Span::styled(search_text, search_style)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(search_border)
            .title(" Filter "),
    );
    frame.render_widget(search, chunks[1]);
}

fn render_live_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let header = Row::new([
        "Process",
        "PID",
        "Proto",
        "Remote IP",
        "Hostname",
        "Port",
        "State",
        "Signature",
        "Baseline",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let indices = app.filtered_live_indices();
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.live_connections.get(idx))
        .map(|live| {
            let o = &live.observation;
            let host = o.remote_hostname.as_deref().unwrap_or("-");
            let (base_text, base_style) = if live.is_baselined {
                ("KNOWN", Style::default().fg(Color::Green))
            } else {
                (
                    "NEW!",
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                )
            };
            Row::new([
                Cell::from(o.process_name.clone()),
                Cell::from(o.pid.to_string()),
                Cell::from(o.protocol.as_str()),
                Cell::from(o.remote_ip.to_string()),
                Cell::from(truncate(host, 34)),
                Cell::from(o.remote_port.to_string()),
                Cell::from(o.state.as_str()),
                Cell::from(o.signature_status.short_badge())
                    .style(signature_style(o.signature_status)),
                Cell::from(base_text).style(base_style),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(18),
        Constraint::Length(7),
        Constraint::Length(6),
        Constraint::Length(17),
        Constraint::Min(18),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(8),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Active Outbound Connections "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_alerts_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let header = Row::new([
        "ID",
        "Sev",
        "Kind",
        "Status",
        "Process",
        "Destination",
        "Sig",
        "Hits",
        "Last Seen",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let indices = app.filtered_alert_indices();
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.alerts.get(idx))
        .map(|a| {
            let dest = match a.remote_hostname.as_deref() {
                Some(h) => format!("{}:{} ({})", a.remote_ip, a.remote_port, truncate(h, 24)),
                None => format!("{}:{}", a.remote_ip, a.remote_port),
            };
            Row::new([
                Cell::from(format!("#{}", a.id)),
                Cell::from(a.severity.badge()).style(severity_style(a.severity)),
                Cell::from(a.kind.label()),
                Cell::from(a.status.as_str()).style(alert_status_style(a.status)),
                Cell::from(a.process_name.clone()),
                Cell::from(dest),
                Cell::from(a.signature_status.short_badge())
                    .style(signature_style(a.signature_status)),
                Cell::from(a.occurrence_count.to_string()),
                Cell::from(a.last_seen_at.format("%H:%M:%S").to_string()),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(13),
        Constraint::Length(18),
        Constraint::Min(24),
        Constraint::Length(10),
        Constraint::Length(6),
        Constraint::Length(9),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Outbound Anomaly Alerts (t:Trust  a:Ack  d:Dismiss) "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_processes_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let header = Row::new([
        "Process",
        "Signature",
        "Signer / Publisher",
        "Baselined",
        "Dests",
        "Conns",
        "Alerts",
        "Executable Path",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let indices = app.filtered_process_indices();
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.processes.get(idx))
        .map(|p| {
            let signer = p.signer.as_deref().unwrap_or("-");
            let path = p.exe_path.as_deref().unwrap_or("<unavailable>");
            let alert_cell = if p.open_alerts > 0 {
                Cell::from(p.open_alerts.to_string()).style(
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Cell::from("0").style(Style::default().fg(Color::DarkGray))
            };
            Row::new([
                Cell::from(p.process_name.clone()),
                Cell::from(p.signature_status.short_badge())
                    .style(signature_style(p.signature_status)),
                Cell::from(truncate(signer, 24)),
                Cell::from(if p.baselined { "YES" } else { "NO" }).style(if p.baselined {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::Yellow)
                }),
                Cell::from(p.unique_destinations.to_string()),
                Cell::from(p.total_connections.to_string()),
                alert_cell,
                Cell::from(truncate(path, 40)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(18),
        Constraint::Length(10),
        Constraint::Length(24),
        Constraint::Length(10),
        Constraint::Length(6),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Min(20),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Tracked Processes & Binary Signature Ledger "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_baseline_table(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let header = Row::new([
        "ID",
        "Process",
        "Proto",
        "Remote IP",
        "Domain / Host",
        "Port",
        "Source",
        "Matches",
        "Created",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let indices = app.filtered_baseline_indices();
    let rows: Vec<Row<'_>> = indices
        .iter()
        .filter_map(|&idx| app.baseline_rules.get(idx))
        .map(|r| {
            Row::new([
                Cell::from(format!("#{}", r.id)),
                Cell::from(r.process_name.clone()),
                Cell::from(r.protocol.as_str()),
                Cell::from(r.remote_ip.as_deref().unwrap_or("*")),
                Cell::from(truncate(r.remote_domain.as_deref().unwrap_or("-"), 28)),
                Cell::from(
                    r.remote_port
                        .map_or_else(|| "*".to_string(), |p| p.to_string()),
                ),
                Cell::from(r.source.as_str()),
                Cell::from(r.match_count.to_string()),
                Cell::from(r.created_at.format("%Y-%m-%d %H:%M").to_string()),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(18),
        Constraint::Length(6),
        Constraint::Length(17),
        Constraint::Min(20),
        Constraint::Length(6),
        Constraint::Length(19),
        Constraint::Length(8),
        Constraint::Length(16),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Learned & Trusted Baseline Rules (x:Remove  L:Toggle Learning) "),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    let mut state = TableState::default();
    if !indices.is_empty() {
        state.select(Some(app.current_selected().min(indices.len() - 1)));
    }
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_footer(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let tab_hints = match app.active_tab {
        Tab::Live => "t:Trust selected  ",
        Tab::Alerts => "t:Trust→Baseline  a:Ack  d:Dismiss  ",
        Tab::Processes => "",
        Tab::Baseline => "x:Delete rule  ",
    };
    let hints = format!(
        "j/k:Move  Enter:Inspect  /:Filter  {tab_hints}L:Lock/Learn  e:CSV  E:JSON  Space:Pause  ?:Help  q:Quit"
    );

    let status_line = if let Some(ref msg) = app.status_message {
        Line::from(vec![
            Span::styled(
                "STATUS: ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(msg.clone(), Style::default().fg(Color::Yellow)),
            Span::raw("   |   "),
            Span::styled(hints, Style::default().fg(Color::DarkGray)),
        ])
    } else {
        Line::from(Span::styled(hints, Style::default().fg(Color::Gray)))
    };

    let footer = Paragraph::new(status_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(footer, area);
}

fn render_detail_popup(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = centered_rect(76, 68, frame.area());
    frame.render_widget(Clear, area);

    let (title, lines) = match app.active_tab {
        Tab::Live => match app.selected_live() {
            Some(live) => {
                let o = &live.observation;
                (
                    format!(" Connection Detail — {} (PID {}) ", o.process_name, o.pid),
                    vec![
                        kv("Process", &o.process_name),
                        kv("PID", &o.pid.to_string()),
                        kv(
                            "Executable Path",
                            o.exe_path.as_deref().unwrap_or("<unavailable>"),
                        ),
                        kv(
                            "Binary SHA-256",
                            o.sha256.as_deref().unwrap_or("<unavailable>"),
                        ),
                        kv("Signature Status", o.signature_status.as_str()),
                        kv("Publisher / Signer", o.signer.as_deref().unwrap_or("-")),
                        kv(
                            "Catalog Signed",
                            if o.is_catalog_signed { "yes" } else { "no" },
                        ),
                        kv(
                            "Signature Detail",
                            o.signature_detail.as_deref().unwrap_or("-"),
                        ),
                        kv("Protocol / State", &format!("{} / {}", o.protocol, o.state)),
                        kv(
                            "Local Endpoint",
                            &format!("{}:{}", o.local_ip, o.local_port),
                        ),
                        kv(
                            "Remote Endpoint",
                            &format!("{}:{}", o.remote_ip, o.remote_port),
                        ),
                        kv("Reverse DNS", o.remote_hostname.as_deref().unwrap_or("-")),
                        kv(
                            "Registrable Domain",
                            o.remote_domain.as_deref().unwrap_or("-"),
                        ),
                        kv(
                            "Baseline Match",
                            if live.is_baselined {
                                "KNOWN"
                            } else {
                                "UNFAMILIAR"
                            },
                        ),
                        kv("Poll Hits (Session)", &live.poll_hits.to_string()),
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
                    kv("Alert ID", &format!("#{}", a.id)),
                    kv("Kind / Severity", &format!("{} / {}", a.kind, a.severity)),
                    kv("Status", a.status.as_str()),
                    kv("Process", &a.process_name),
                    kv(
                        "Executable Path",
                        a.exe_path.as_deref().unwrap_or("<unavailable>"),
                    ),
                    kv(
                        "Signature",
                        &format!(
                            "{} ({})",
                            a.signature_status,
                            a.signer.as_deref().unwrap_or("-")
                        ),
                    ),
                    kv(
                        "Remote Endpoint",
                        &format!("{} {}:{}", a.protocol, a.remote_ip, a.remote_port),
                    ),
                    kv(
                        "Hostname / Domain",
                        &format!(
                            "{} / {}",
                            a.remote_hostname.as_deref().unwrap_or("-"),
                            a.remote_domain.as_deref().unwrap_or("-")
                        ),
                    ),
                    kv("Occurrences", &a.occurrence_count.to_string()),
                    kv("First Seen", &a.first_seen_at.to_rfc3339()),
                    kv("Last Seen", &a.last_seen_at.to_rfc3339()),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Reason:",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(a.reason.clone()),
                ],
            ),
            None => (
                " Detail ".to_string(),
                vec![Line::from("No alert selected")],
            ),
        },
        Tab::Processes => match app.selected_process() {
            Some(p) => (
                format!(" Process Detail — {} ", p.process_name),
                vec![
                    kv("Process Name", &p.process_name),
                    kv("Process Key", &p.process_key),
                    kv(
                        "Executable Path",
                        p.exe_path.as_deref().unwrap_or("<unavailable>"),
                    ),
                    kv("SHA-256", p.sha256.as_deref().unwrap_or("<unavailable>")),
                    kv("Signature Status", p.signature_status.as_str()),
                    kv("Publisher / Signer", p.signer.as_deref().unwrap_or("-")),
                    kv(
                        "Catalog Signed",
                        if p.is_catalog_signed { "yes" } else { "no" },
                    ),
                    kv(
                        "Signature Detail",
                        p.signature_detail.as_deref().unwrap_or("-"),
                    ),
                    kv("Baselined", if p.baselined { "yes" } else { "no" }),
                    kv("Unique Destinations", &p.unique_destinations.to_string()),
                    kv("Total Connections", &p.total_connections.to_string()),
                    kv("Open Alerts", &p.open_alerts.to_string()),
                    kv("First Seen", &p.first_seen_at.to_rfc3339()),
                    kv("Last Seen", &p.last_seen_at.to_rfc3339()),
                ],
            ),
            None => (
                " Detail ".to_string(),
                vec![Line::from("No process selected")],
            ),
        },
        Tab::Baseline => match app.selected_baseline_rule() {
            Some(r) => (
                format!(" Baseline Rule #{} ", r.id),
                vec![
                    kv("Rule ID", &format!("#{}", r.id)),
                    kv("Process", &r.process_name),
                    kv("Process Key", &r.process_key),
                    kv("Protocol", r.protocol.as_str()),
                    kv("Remote IP", r.remote_ip.as_deref().unwrap_or("*")),
                    kv("Remote Domain", r.remote_domain.as_deref().unwrap_or("-")),
                    kv(
                        "Remote Port",
                        &r.remote_port
                            .map_or_else(|| "*".to_string(), |p| p.to_string()),
                    ),
                    kv("Source", r.source.as_str()),
                    kv("Matches", &r.match_count.to_string()),
                    kv("Created At", &r.created_at.to_rfc3339()),
                    kv(
                        "Last Matched",
                        &r.last_matched_at
                            .map_or_else(|| "-".to_string(), |t| t.to_rfc3339()),
                    ),
                    kv("Notes", r.notes.as_deref().unwrap_or("-")),
                ],
            ),
            None => (" Detail ".to_string(), vec![Line::from("No rule selected")]),
        },
    };

    let popup = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn render_help_popup(frame: &mut Frame<'_>) {
    let area = centered_rect(68, 66, frame.area());
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "NetLedger v1 — Keyboard Reference (Strictly Read-Only)",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        kv(
            "1 / 2 / 3 / 4",
            "Switch between Live, Alerts, Processes, and Baseline tabs",
        ),
        kv("Tab / Shift+Tab", "Cycle next / previous tab"),
        kv("j / k / ↑ / ↓", "Move table selection up and down"),
        kv(
            "g / G / PgUp/Dn",
            "Jump to top, bottom, or scroll by 10 rows",
        ),
        kv(
            "Enter",
            "Inspect full metadata (path, SHA-256, signer, DNS, reason)",
        ),
        kv(
            "/",
            "Filter active view (process, IP, hostname, signature, status)",
        ),
        kv("Esc", "Close popup or clear active filter"),
        kv("t", "Trust selected alert or live connection into baseline"),
        kv(
            "a / d",
            "Acknowledge or Dismiss selected alert (Alerts tab)",
        ),
        kv("x", "Remove selected baseline rule (Baseline tab)"),
        kv("L", "Toggle Learning <-> Monitoring (lock baseline)"),
        kv("e / E", "Export current tab dataset to CSV (e) or JSON (E)"),
        kv(
            "Space / r",
            "Pause/resume live polling or force immediate refresh",
        ),
        kv("? / q", "Toggle help or quit NetLedger"),
    ];

    let popup = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Help (Esc to close) "),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(popup, area);
}

fn kv(label: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{label:<19}: "),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(value.to_string()),
    ])
}

fn signature_style(status: SignatureStatus) -> Style {
    match status {
        SignatureStatus::SignedTrusted => Style::default().fg(Color::Green),
        SignatureStatus::Unsigned => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        SignatureStatus::SignedUntrusted => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        SignatureStatus::Invalid => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        SignatureStatus::AccessDenied => Style::default().fg(Color::DarkGray),
        SignatureStatus::Unknown => Style::default().fg(Color::Gray),
    }
}

fn severity_style(sev: AlertSeverity) -> Style {
    match sev {
        AlertSeverity::Critical => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        AlertSeverity::High => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        AlertSeverity::Medium => Style::default().fg(Color::Yellow),
        AlertSeverity::Low => Style::default().fg(Color::Cyan),
    }
}

fn alert_status_style(status: AlertStatus) -> Style {
    match status {
        AlertStatus::Open => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        AlertStatus::Acknowledged => Style::default().fg(Color::Yellow),
        AlertStatus::Trusted => Style::default().fg(Color::Green),
        AlertStatus::Dismissed => Style::default().fg(Color::DarkGray),
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
