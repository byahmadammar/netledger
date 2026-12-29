use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use netledger::config::Config;
use netledger::dns::{CachedDnsResolver, ReverseDnsBackend, StaticDnsBackend};
use netledger::engine::Engine;
use netledger::export::{ExportDataset, ExportFormat};
use netledger::model::{
    AlertStatus, BaselineScope, BaselineSource, ConnectionState, OperatingMode, ProcessInfo,
    Protocol, QueryFilter, RawConnection, SignatureInfo, SignatureStatus,
};
use netledger::platform::sim::{DemoCollector, DemoProcessInspector};
use netledger::platform::{ConnectionCollector, PlatformResult, ProcessInspector};
use netledger::sanitize::has_unsafe_display_chars;
use netledger::store::{NewBaselineRule, Store};
use netledger::tui::app::{AppAction, QuickFilter, SortMode, Tab, TuiApp};
use netledger::tui::{execute_action, ui};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn assert_buffer_has_no_unsafe_chars(terminal: &Terminal<TestBackend>, context: &str) {
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let sym = buf[(x, y)].symbol();
            assert!(
                !has_unsafe_display_chars(sym),
                "unsafe control/BiDi character {sym:?} leaked into TUI cell ({x}, {y}) during {context}"
            );
        }
    }
}

#[test]
fn tui_renders_all_tabs_popups_filters_and_executes_actions() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        export_dir: dir.path().join("exports"),
        learning_duration: Duration::from_secs(3600),
        ..Config::default()
    };

    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::demo()),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        128,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(DemoCollector::new()),
        Box::new(DemoProcessInspector::new()),
        dns,
    );

    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());

    // Poll twice in Learning mode to learn baseline apps (Code, Chrome, svchost, OneDrive)
    let r1 = engine.poll_once().unwrap();
    app.apply_poll(r1, engine.store()).unwrap();
    let r2 = engine.poll_once().unwrap();
    app.apply_poll(r2, engine.store()).unwrap();

    // Lock baseline via TUI 'L' key action -> switches to MONITORING mode
    let act = app.handle_key(key(KeyCode::Char('L')));
    assert_eq!(act, AppAction::ToggleBaselineMode);
    execute_action(&mut engine, &mut app, act).unwrap();
    assert_eq!(app.stats.mode, OperatingMode::Monitoring);

    // Poll 3 more ticks so DemoCollector emits NewPort, UnsignedBinary, and NewProcess alerts!
    for _ in 0..3 {
        let r = engine.poll_once().unwrap();
        app.apply_poll(r, engine.store()).unwrap();
    }
    assert!(app.stats.open_alerts > 0);

    // Render all 4 tabs and modals on a headless TestBackend
    let mut terminal = Terminal::new(TestBackend::new(140, 36)).unwrap();

    // Tab 1: Live (with side-by-side Live Inspector enabled by default)
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen1 = buffer_to_string(&terminal);
    assert!(screen1.contains("NETLEDGER v1"));
    assert!(screen1.contains("READ-ONLY"));
    assert!(screen1.contains("MONITORING"));
    assert!(screen1.contains("updater_tmp.exe"));
    assert!(screen1.contains("Inspector"));

    // Open Detail popup with Enter
    app.handle_key(key(KeyCode::Enter));
    assert!(app.show_detail);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let detail_screen = buffer_to_string(&terminal);
    assert!(detail_screen.contains("Connection Detail"));
    assert!(detail_screen.contains("Binary SHA-256"));
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.show_detail);

    // Tab 2: Alerts
    app.handle_key(key(KeyCode::Char('2')));
    assert_eq!(app.active_tab, Tab::Alerts);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen2 = buffer_to_string(&terminal);
    assert!(screen2.contains("Outbound Anomaly Alerts"));

    // Acknowledge first alert via 'a'
    let first_alert_id = app.selected_alert().unwrap().id;
    let ack_act = app.handle_key(key(KeyCode::Char('a')));
    assert_eq!(ack_act, AppAction::AckAlert(first_alert_id));
    execute_action(&mut engine, &mut app, ack_act).unwrap();
    assert_eq!(
        engine
            .store()
            .get_alert(first_alert_id)
            .unwrap()
            .unwrap()
            .status,
        AlertStatus::Acknowledged
    );

    // Trust currently selected alert via 't' -> promotes into baseline
    let trust_id = app.selected_alert().unwrap().id;
    let trust_act = app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(trust_act, AppAction::TrustAlert(trust_id));
    execute_action(&mut engine, &mut app, trust_act).unwrap();
    assert_eq!(
        engine.store().get_alert(trust_id).unwrap().unwrap().status,
        AlertStatus::Trusted
    );

    // Export alerts CSV ('e') and JSON ('E') directly from TUI
    let csv_act = app.handle_key(key(KeyCode::Char('e')));
    execute_action(&mut engine, &mut app, csv_act).unwrap();
    let json_act = app.handle_key(key(KeyCode::Char('E')));
    execute_action(&mut engine, &mut app, json_act).unwrap();

    let exported: Vec<_> = std::fs::read_dir(&engine.config().export_dir)
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(exported.len(), 2);

    // Tab 3: Processes
    app.handle_key(key(KeyCode::Char('3')));
    assert_eq!(app.active_tab, Tab::Processes);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen3 = buffer_to_string(&terminal);
    assert!(screen3.contains("Binary Signature Ledger"));

    // Tab 4: Baseline
    app.handle_key(key(KeyCode::Char('4')));
    assert_eq!(app.active_tab, Tab::Baseline);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen4 = buffer_to_string(&terminal);
    assert!(screen4.contains("Learned & Trusted Baseline Rules"));

    // Delete selected baseline rule with 'x'
    let before_rules = app.baseline_rules.len();
    let del_act = app.handle_key(key(KeyCode::Char('x')));
    execute_action(&mut engine, &mut app, del_act).unwrap();
    assert_eq!(app.baseline_rules.len(), before_rules - 1);

    // Filter mode ('/' -> type "chrome" -> Enter)
    app.handle_key(key(KeyCode::Char('1')));
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "chrome".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.filtered_live_indices().len(), 1);
    app.handle_key(key(KeyCode::Esc));
    assert!(app.filtered_live_indices().len() > 1);

    // Help overlay ('?') on compact 80x24 terminal must not panic
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    let mut small = Terminal::new(TestBackend::new(80, 24)).unwrap();
    small.draw(|f| ui::render(f, &app)).unwrap();
    let help_screen = buffer_to_string(&small);
    assert!(help_screen.contains("Keyboard Reference"));

    // Quit ('q' closes help first, then second 'q' quits)
    app.handle_key(key(KeyCode::Char('q')));
    assert!(!app.show_help);
    assert!(!app.should_quit);
    let quit_act = app.handle_key(key(KeyCode::Char('q')));
    assert_eq!(quit_act, AppAction::Quit);
    assert!(app.should_quit);
}

#[test]
fn tui_trust_live_selected_respects_exact_ip_scope_and_immediately_updates_live_row() {
    let cfg = Config {
        learning_duration: Duration::ZERO, // Start directly in Monitoring mode
        baseline_scope: BaselineScope::ExactIpPort,
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::demo()),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        64,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(DemoCollector::new()),
        Box::new(DemoProcessInspector::new()),
        dns,
    );
    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());

    let r1 = engine.poll_once().unwrap();
    app.apply_poll(r1, engine.store()).unwrap();
    assert!(!app.live_connections.is_empty());
    assert!(
        !app.live_connections[0].is_baselined,
        "first connection in monitoring mode should start unbaselined"
    );
    let trusted_ip = app.live_connections[0].observation.remote_ip;
    let trusted_port = app.live_connections[0].observation.remote_port;

    let act = app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(act, AppAction::TrustLiveSelected);
    execute_action(&mut engine, &mut app, act).unwrap();

    // Active live row must immediately reflect KNOWN / baselined without waiting for 30s stale refresh!
    let matching_live = app
        .live_connections
        .iter()
        .find(|c| {
            c.observation.remote_ip == trusted_ip && c.observation.remote_port == trusted_port
        })
        .expect("trusted live connection must remain in view");
    assert!(matching_live.is_baselined);
    assert!(!matching_live.has_alert);

    // And under ExactIpPort scope, remote_domain MUST be None!
    let rules = engine
        .store()
        .query_baseline_rules(&QueryFilter::default())
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].remote_domain, None);
}

#[test]
fn tui_complete_controls_audit_navigation_quickfilters_sort_inspector_pause_refresh_and_quit() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        export_dir: dir.path().join("exports"),
        learning_duration: Duration::from_secs(3600),
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::demo()),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        128,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(DemoCollector::new()),
        Box::new(DemoProcessInspector::new()),
        dns,
    );
    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());

    for _ in 0..2 {
        let r = engine.poll_once().unwrap();
        app.apply_poll(r, engine.store()).unwrap();
    }
    execute_action(&mut engine, &mut app, AppAction::ToggleBaselineMode).unwrap();
    for _ in 0..3 {
        let r = engine.poll_once().unwrap();
        app.apply_poll(r, engine.store()).unwrap();
    }
    assert_eq!(app.live_connections.len(), 7);

    let mut terminal = Terminal::new(TestBackend::new(136, 36)).unwrap();

    // 1. Navigation keys: j, k, Down, Up, End, Home, G, g, PageDown, PageUp
    assert_eq!(app.current_selected(), 0);
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.current_selected(), 1);
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.current_selected(), 2);
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.current_selected(), 1);
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.current_selected(), 0);
    app.handle_key(key(KeyCode::End));
    assert_eq!(app.current_selected(), 6);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.current_selected(), 0);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.current_selected(), 6);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.current_selected(), 0);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.current_selected(), 6);
    app.handle_key(key(KeyCode::PageUp));
    assert_eq!(app.current_selected(), 0);

    // 2. Tab cycling: Tab, Right, l, BackTab, Left, h, 1..4
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.active_tab, Tab::Alerts);
    app.handle_key(key(KeyCode::Right));
    assert_eq!(app.active_tab, Tab::Processes);
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.active_tab, Tab::Baseline);
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.active_tab, Tab::Live);
    app.handle_key(key(KeyCode::BackTab));
    assert_eq!(app.active_tab, Tab::Baseline);
    app.handle_key(key(KeyCode::Left));
    assert_eq!(app.active_tab, Tab::Processes);
    app.handle_key(key(KeyCode::Char('h')));
    assert_eq!(app.active_tab, Tab::Alerts);
    app.handle_key(key(KeyCode::Char('1')));
    assert_eq!(app.active_tab, Tab::Live);

    // 3. Quick filter cycling (`f` / `F` / `c` / `0`) across all 4 tabs
    assert_eq!(app.quick_filter, QuickFilter::All);
    app.handle_key(key(KeyCode::Char('f')));
    assert_eq!(app.quick_filter, QuickFilter::Untrusted);
    assert_eq!(
        app.filtered_live_indices().len(),
        1,
        "only updater_tmp.exe is unsigned/untrusted in demo live set"
    );
    app.handle_key(key(KeyCode::Char('f')));
    assert_eq!(app.quick_filter, QuickFilter::New);
    assert_eq!(
        app.filtered_live_indices().len(),
        3,
        "3 unfamiliar connections in monitoring mode"
    );
    app.handle_key(key(KeyCode::Char('f')));
    assert_eq!(app.quick_filter, QuickFilter::Baseline);
    assert_eq!(app.filtered_live_indices().len(), 4);
    app.handle_key(key(KeyCode::Char('F')));
    assert_eq!(app.quick_filter, QuickFilter::New);
    for tab_key in ['1', '2', '3', '4'] {
        app.handle_key(key(KeyCode::Char(tab_key)));
        terminal.draw(|f| ui::render(f, &app)).unwrap();
    }
    app.handle_key(key(KeyCode::Char('c')));
    assert_eq!(app.quick_filter, QuickFilter::All);
    app.handle_key(key(KeyCode::Char('1')));

    // 4. Sort cycling (`s` / `S`) across all 5 sort modes and all 4 tabs
    for expected in [
        SortMode::Process,
        SortMode::Endpoint,
        SortMode::Activity,
        SortMode::Recent,
        SortMode::Anomaly,
    ] {
        app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(app.sort_mode, expected);
        for tab_key in ['1', '2', '3', '4'] {
            app.handle_key(key(KeyCode::Char(tab_key)));
            terminal.draw(|f| ui::render(f, &app)).unwrap();
        }
    }
    app.handle_key(key(KeyCode::Char('1')));
    app.handle_key(key(KeyCode::Char('S')));
    assert_eq!(app.sort_mode, SortMode::Recent);
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.sort_mode, SortMode::Anomaly);

    // 5. Live Inspector pane toggle (`i`) and scroll (`J`/`K`)
    assert!(app.show_inspector);
    app.handle_key(key(KeyCode::Char('J')));
    assert_eq!(app.inspector_scroll, 1);
    app.handle_key(key(KeyCode::Char('K')));
    assert_eq!(app.inspector_scroll, 0);
    app.handle_key(key(KeyCode::Char('i')));
    assert!(!app.show_inspector);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let wide_screen = buffer_to_string(&terminal);
    assert!(
        wide_screen.contains("Hostname (FCrDNS)"),
        "hiding inspector on 136-col viewport must expand table to wide multi-column view"
    );
    app.handle_key(key(KeyCode::Char('i')));
    assert!(app.show_inspector);

    // 6. Search input: Backspace, Ctrl+U, control/BiDi rejection, empty-result navigation immunity
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.search_mode);
    app.handle_key(key(KeyCode::Char('\u{202E}'))); // BiDi override rejected
    app.handle_key(key(KeyCode::Char('\x1b'))); // ESC control char via Char rejected
    for ch in "zzzz_nomatchx".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(app.search_query, "zzzz_nomatch");
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.search_mode);
    assert_eq!(app.current_tab_len(), 0);
    // Navigating and pressing Enter on 0-row filtered table must never panic!
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('k')));
    app.handle_key(key(KeyCode::End));
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.show_detail);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    // Test Ctrl+U inside search_mode
    app.handle_key(key(KeyCode::Char('/')));
    app.handle_key(ctrl('u'));
    assert_eq!(app.search_query, "");
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.search_mode);
    assert_eq!(app.current_tab_len(), 7);

    // 7. Pause (`Space` & `p`), Manual Refresh (`r`), Dismiss Alert (`d`), Delete Rule (`Delete`), Exports
    assert!(!app.paused);
    app.handle_key(key(KeyCode::Char(' ')));
    assert!(app.paused);
    app.handle_key(key(KeyCode::Char('p')));
    assert!(!app.paused);

    let ref_act = app.handle_key(key(KeyCode::Char('r')));
    assert_eq!(ref_act, AppAction::RefreshNow);
    execute_action(&mut engine, &mut app, ref_act).unwrap();

    // Dismiss alert on Alerts tab
    app.handle_key(key(KeyCode::Char('2')));
    let dismiss_id = app.selected_alert().unwrap().id;
    let dis_act = app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(dis_act, AppAction::DismissAlert(dismiss_id));
    execute_action(&mut engine, &mut app, dis_act).unwrap();
    assert_eq!(
        engine
            .store()
            .get_alert(dismiss_id)
            .unwrap()
            .unwrap()
            .status,
        AlertStatus::Dismissed
    );

    // Export Processes tab CSV (`e`) and Baseline tab JSON (`E`), plus Delete key on Baseline tab
    app.handle_key(key(KeyCode::Char('3')));
    assert_eq!(
        app.handle_key(key(KeyCode::Char('e'))),
        AppAction::Export {
            dataset: ExportDataset::Processes,
            format: ExportFormat::Csv,
        }
    );
    app.handle_key(key(KeyCode::Char('4')));
    assert_eq!(
        app.handle_key(key(KeyCode::Char('E'))),
        AppAction::Export {
            dataset: ExportDataset::Baseline,
            format: ExportFormat::Json,
        }
    );
    let rule_id = app.selected_baseline_rule().unwrap().id;
    let del_key_act = app.handle_key(key(KeyCode::Delete));
    assert_eq!(del_key_act, AppAction::DeleteBaselineRule(rule_id));
    execute_action(&mut engine, &mut app, del_key_act).unwrap();

    // 8. Help & Detail modal scrolling + `?` toggle close + layered `Esc` quit + `Ctrl+C` quit
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.modal_scroll, 1);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.modal_scroll, 9);
    app.handle_key(key(KeyCode::Home));
    assert_eq!(app.modal_scroll, 0);
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    app.handle_key(key(KeyCode::Char('?')));
    assert!(!app.show_help);

    // Top-level Esc when no modal and no filter is active quits cleanly!
    let esc_quit = app.handle_key(key(KeyCode::Esc));
    assert_eq!(esc_quit, AppAction::Quit);
    assert!(app.should_quit);

    // Ctrl+C quits immediately even from inside search_mode!
    app.should_quit = false;
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.search_mode);
    let ctrl_c_quit = app.handle_key(ctrl('c'));
    assert_eq!(ctrl_c_quit, AppAction::Quit);
    assert!(app.should_quit);
}

#[test]
fn tui_smooth_resize_down_to_60x18_and_zero_dimensions_without_panicking() {
    let cfg = Config {
        learning_duration: Duration::from_secs(3600),
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::demo()),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        128,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(DemoCollector::new()),
        Box::new(DemoProcessInspector::new()),
        dns,
    );
    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());
    for _ in 0..2 {
        let r = engine.poll_once().unwrap();
        app.apply_poll(r, engine.store()).unwrap();
    }
    execute_action(&mut engine, &mut app, AppAction::ToggleBaselineMode).unwrap();
    for _ in 0..3 {
        let r = engine.poll_once().unwrap();
        app.apply_poll(r, engine.store()).unwrap();
    }

    // Specifically verify 60x18 across all 4 tabs, Detail modal, Help modal, and active Search!
    let mut term_60x18 = Terminal::new(TestBackend::new(60, 18)).unwrap();
    for tab in Tab::ALL {
        app.active_tab = tab;
        app.show_detail = false;
        app.show_help = false;
        term_60x18.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&term_60x18);
        assert!(
            rendered.contains("NETLEDGER v1"),
            "60x18 must render header on {tab:?}"
        );

        app.show_detail = true;
        term_60x18.draw(|f| ui::render(f, &app)).unwrap();
        app.show_detail = false;
    }
    app.show_help = true;
    term_60x18.draw(|f| ui::render(f, &app)).unwrap();
    assert!(buffer_to_string(&term_60x18).contains("Help"));
    app.show_help = false;

    // Stress sweep across extreme tiny and odd dimensions including 0x0 and 1x1
    for &(w, h) in &[
        (0, 0),
        (1, 1),
        (10, 4),
        (27, 7),
        (28, 8),
        (45, 12),
        (60, 18),
        (79, 23),
        (80, 24),
        (99, 25),
        (100, 26),
        (136, 36),
        (220, 60),
    ] {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        for tab in Tab::ALL {
            app.active_tab = tab;
            t.draw(|f| ui::render(f, &app)).unwrap();
        }
    }
}

#[derive(Debug)]
struct HostileCollector;

impl ConnectionCollector for HostileCollector {
    fn collect_outbound(&mut self, _config: &Config) -> PlatformResult<Vec<RawConnection>> {
        Ok(vec![
            RawConnection {
                pid: 6660,
                protocol: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                local_port: 55001,
                remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66)),
                remote_port: 4444,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
            RawConnection {
                pid: 7770,
                protocol: Protocol::Tcp6,
                local_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x1)),
                local_port: 55002,
                remote_ip: IpAddr::V6(Ipv6Addr::new(0x2620, 0x01ec, 0x0c11, 0, 0, 0, 0, 0x0200)),
                remote_port: 443,
                state: ConnectionState::Established,
                socket_create_time: None,
            },
        ])
    }

    fn backend_name(&self) -> &'static str {
        "Hostile\x1b]0;PWNED_BACKEND\x07\u{202E}Backend\u{202C}"
    }
}

#[derive(Debug)]
struct HostileInspector;

impl ProcessInspector for HostileInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        if pid == 6660 {
            ProcessInfo {
                pid,
                name: "invoice_\u{202E}gpj.exe\u{202C}\x1b]52;c;cHduZWQ=\x07\r\n\0".to_string(),
                exe_path: Some(
                    "C:\\Temp\\\x1b]8;;https://evil.example\x1b\\spoof\x1b]8;;\x1b\\\u{2066}dropper.exe\u{2069}"
                        .to_string(),
                ),
                sha256: Some("aa".repeat(32) + "\x1b[31m\u{009B}2J"),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedUntrusted,
                    signer: Some("Evil\x1b]0;PWNED\x07\u{061C}Corp\u{200F}".to_string()),
                    is_catalog_signed: false,
                    detail: Some("Bad\x1bP1$r\x1b\\chain\x1b_apc\x07\x7F".to_string()),
                },
                create_time: None,
            }
        } else {
            let huge_suffix = "🌐".repeat(4_000);
            ProcessInfo {
                pid,
                name: "🛡️_👨‍👩‍👧‍👦_أحمد_svc.exe".to_string(),
                exe_path: Some(format!(
                    r"C:\Users\أحمد\مجلد_الشبكة\🛡️_👨‍👩‍👧‍👦_svc_{huge_suffix}.exe"
                )),
                sha256: Some("bb".repeat(32)),
                signature: SignatureInfo {
                    status: SignatureStatus::SignedTrusted,
                    signer: Some("شركة الاختبار الآمنة".to_string()),
                    is_catalog_signed: true,
                    detail: Some("Verified catalog".to_string()),
                },
                create_time: None,
            }
        }
    }
}

#[derive(Debug)]
struct HostileDnsBackend;

impl ReverseDnsBackend for HostileDnsBackend {
    fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
        if ip.is_ipv4() {
            Some("ptr\x1b]52;c;cHduZWQ=\x07\u{202E}.evil.example\u{202C}".to_string())
        } else {
            None
        }
    }
}

#[test]
fn tui_neutralizes_ansi_osc_c1_bidi_and_handles_utf8_torture_and_ipv6_brackets() {
    let cfg = Config {
        learning_duration: Duration::ZERO, // Monitoring mode immediately -> raises alerts on hostile payloads!
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    store
        .add_baseline_rule(&NewBaselineRule {
            process_key: "name:hostile".to_string(),
            process_name: "base_\u{202E}exe.txt\u{202C}".to_string(),
            protocol: Protocol::Tcp6,
            remote_ip: Some("2620:1ec:c11::200".to_string()),
            remote_domain: None,
            remote_port: Some(443),
            source: BaselineSource::Manual,
            notes: Some("note\x1b]52;c;cHduZWQ=\x07\u{009D}0;PWNED\u{009C}\r\n\0end".to_string()),
            created_at: Utc::now(),
        })
        .unwrap();

    let dns = CachedDnsResolver::new(
        Box::new(HostileDnsBackend),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        64,
    );
    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(HostileCollector),
        Box::new(HostileInspector),
        dns,
    );

    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());
    app.set_status("Toast \x1b]52;c;cHduZWQ=\x07 \u{202E}spoof\u{202C}\r\nok");
    let rep = engine.poll_once().unwrap();
    app.apply_poll(rep, engine.store()).unwrap();

    // Verify HostileDnsBackend's BiDi/OSC52 PTR was rejected right at the DNS boundary, AND
    // also inject a direct hostile remote_hostname into `app.live_connections[0]` to verify
    // render-time sanitization as a second independent defense layer!
    assert_eq!(app.live_connections[0].observation.remote_hostname, None);
    app.live_connections[0].observation.remote_hostname =
        Some("direct\x1b]52;c;cHduZWQ=\x07\u{202E}ptr.evil.example\u{202C}".to_string());

    for &(w, h) in &[(136, 36), (60, 18)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        for tab in Tab::ALL {
            app.active_tab = tab;
            for idx in 0..app.current_tab_len() {
                app.selected[tab.index()] = idx;
                app.show_detail = false;
                terminal.draw(|f| ui::render(f, &app)).unwrap();
                assert_buffer_has_no_unsafe_chars(&terminal, &format!("{tab:?} ({w}x{h})"));
                let screen = buffer_to_string(&terminal);
                assert!(!screen.contains("cHduZWQ="), "OSC 52 payload leaked");
                assert!(!screen.contains("https://evil.example"), "OSC 8 URI leaked");
                assert!(!screen.contains("PWNED"), "OSC 0 title payload leaked");

                app.show_detail = true;
                terminal.draw(|f| ui::render(f, &app)).unwrap();
                assert_buffer_has_no_unsafe_chars(&terminal, &format!("{tab:?} detail ({w}x{h})"));
                let detail = buffer_to_string(&terminal);
                assert!(!detail.contains("cHduZWQ="));
                assert!(!detail.contains("https://evil.example"));
                assert!(!detail.contains("PWNED"));
                app.show_detail = false;
            }
        }
    }

    // Verify IPv6 connection renders with RFC 3986 `[2620:1ec:c11::200]:443` brackets and
    // Unicode Arabic + bracketed IPv6 live search both match cleanly!
    app.active_tab = Tab::Live;
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "[2620:1ec:c11::200]:443".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.filtered_live_indices().len(), 1);

    let mut terminal = Terminal::new(TestBackend::new(136, 36)).unwrap();
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let v6_screen = buffer_to_string(&terminal);
    assert!(
        v6_screen.contains("[2620:1ec:c11::200]:443"),
        "IPv6 endpoint must render with RFC 3986 brackets: {v6_screen}"
    );

    // Search by Arabic username `"أحمد"` and verify U+2028 / U+2029 are rejected in search input!
    app.handle_key(key(KeyCode::Esc));
    app.handle_key(key(KeyCode::Char('/')));
    app.handle_key(key(KeyCode::Char('\u{2028}')));
    app.handle_key(key(KeyCode::Char('\u{2029}')));
    for ch in "أحمد".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    assert_eq!(app.search_query, "أحمد");
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.filtered_live_indices().len(), 1);
}

#[derive(Debug)]
struct UntrustedLongHostCollector;

impl ConnectionCollector for UntrustedLongHostCollector {
    fn collect_outbound(&mut self, _config: &Config) -> PlatformResult<Vec<RawConnection>> {
        Ok(vec![RawConnection {
            pid: 8888,
            protocol: Protocol::Tcp4,
            local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
            local_port: 54321,
            remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
            remote_port: 8443,
            state: ConnectionState::Established,
            socket_create_time: None,
        }])
    }

    fn backend_name(&self) -> &'static str {
        "ResponsiveLayoutAuditBackend"
    }
}

#[derive(Debug)]
struct UntrustedLongHostInspector;

impl ProcessInspector for UntrustedLongHostInspector {
    fn inspect(&mut self, pid: u32) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: "untrusted_agent.exe".to_string(),
            exe_path: Some(
                r"C:\Program Files\Vendor\Subfolder\Deep\Path\For\Wrapping\untrusted_agent.exe"
                    .to_string(),
            ),
            sha256: Some("cc".repeat(32)),
            signature: SignatureInfo {
                status: SignatureStatus::SignedUntrusted,
                signer: Some("Self-Signed Untrusted Publisher Corp".to_string()),
                is_catalog_signed: false,
                detail: Some("CERT_E_UNTRUSTEDROOT (0x800B0109)".to_string()),
            },
            create_time: None,
        }
    }
}

#[test]
fn tui_responsive_viewports_60_88_100_120_136_never_clip_badges_tabs_footer_or_wrapped_scroll() {
    use std::collections::HashMap;

    let cfg = Config {
        learning_duration: Duration::ZERO, // Start directly in Monitoring mode so alerts are raised
        ..Config::default()
    };
    let store = Store::open_in_memory(cfg.learning_duration).unwrap();
    store
        .add_baseline_rule(&NewBaselineRule {
            process_key: r"c:\program files\trusted.exe".to_string(),
            process_name: "trusted.exe".to_string(),
            protocol: Protocol::Tcp4,
            remote_ip: Some("140.82.121.4".to_string()),
            remote_domain: Some("very-long-registrable-domain-example.org".to_string()),
            remote_port: Some(443),
            source: BaselineSource::PromotedFromAlert,
            notes: Some("Promoted baseline rule".to_string()),
            created_at: Utc::now(),
        })
        .unwrap();

    let mut dns_records = HashMap::new();
    dns_records.insert(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
        "very-long-suspicious-edge-node-01.untrusted-cdn.example.net".to_string(),
    );
    let dns = CachedDnsResolver::new(
        Box::new(StaticDnsBackend::new(dns_records)),
        true,
        Duration::from_secs(300),
        Duration::from_secs(60),
        64,
    );

    let mut engine = Engine::new(
        cfg,
        store,
        Box::new(UntrustedLongHostCollector),
        Box::new(UntrustedLongHostInspector),
        dns,
    );
    let mut app = TuiApp::new(engine.backend_name(), engine.store().stats().unwrap());
    let rep = engine.poll_once().unwrap();
    app.apply_poll(rep, engine.store()).unwrap();

    // Mark the first alert as Acknowledged so `"acknowledged"` (12 chars) is rendered in Alerts table!
    app.active_tab = Tab::Alerts;
    let first_alert_id = app.selected_alert().unwrap().id;
    execute_action(&mut engine, &mut app, AppAction::AckAlert(first_alert_id)).unwrap();
    app.active_tab = Tab::Live;

    // 1. Audit all 5 required viewports (`60x18`, `88x24`, `100x30`, `120x36`, `136x36`) + `122x36` wide
    for &(w, h) in &[(60, 18), (88, 24), (100, 30), (120, 36), (136, 36)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();

        for &show_insp in &[true, false] {
            app.show_inspector = show_insp;
            for tab in Tab::ALL {
                app.active_tab = tab;
                terminal.draw(|f| ui::render(f, &app)).unwrap();
                let screen = buffer_to_string(&terminal);

                // Pinned trailing footer hints MUST always be visible on every tab & viewport!
                assert!(
                    screen.contains("?:Help"),
                    "missing `?:Help` on {tab:?} at {w}x{h} (inspector={show_insp}):\n{screen}"
                );
                assert!(
                    screen.contains("q:Quit"),
                    "missing `q:Quit` on {tab:?} at {w}x{h} (inspector={show_insp}):\n{screen}"
                );

                // All 4 view tabs (`[1]`..`[4]` and `Base`) MUST always be visible without clipping!
                for marker in ["[1]", "[2]", "[3]", "[4]", "Base"] {
                    assert!(
                        screen.contains(marker),
                        "clipped tab `{marker}` on {tab:?} at {w}x{h}:\n{screen}"
                    );
                }

                match tab {
                    Tab::Live => {
                        assert!(
                            screen.contains("● UNTRUSTED"),
                            "`● UNTRUSTED` clipped on Live tab at {w}x{h} (inspector={show_insp}):\n{screen}"
                        );
                        assert!(
                            screen.contains(":8443"),
                            "`:8443` port suffix clipped on Live tab at {w}x{h} (inspector={show_insp}):\n{screen}"
                        );
                    }
                    Tab::Alerts => {
                        assert!(
                            screen.contains("acknowledged"),
                            "`acknowledged` (12 chars) clipped on Alerts tab at {w}x{h} (inspector={show_insp}):\n{screen}"
                        );
                    }
                    Tab::Processes => {
                        assert!(
                            screen.contains("● UNTRUSTED"),
                            "`● UNTRUSTED` clipped on Processes tab at {w}x{h} (inspector={show_insp}):\n{screen}"
                        );
                    }
                    Tab::Baseline => {}
                }
            }
        }

        // Also verify Filter & Sort box never clips `s:Endpoint↑` even with `f:Untrusted` + long search query!
        if w >= 88 {
            app.show_inspector = true;
            app.active_tab = Tab::Live;
            app.quick_filter = QuickFilter::Untrusted;
            app.sort_mode = SortMode::Endpoint;
            app.search_query = "very_long_filter_query_token_12345".to_string();
            for search_active in [true, false] {
                app.search_mode = search_active;
                terminal.draw(|f| ui::render(f, &app)).unwrap();
                let screen = buffer_to_string(&terminal);
                assert!(
                    screen.contains("f:Untrusted"),
                    "`f:Untrusted` clipped at {w}x{h} (search_mode={search_active}):\n{screen}"
                );
                assert!(
                    screen.contains("s:Endpoint↑"),
                    "`s:Endpoint↑` clipped at {w}x{h} (search_mode={search_active}):\n{screen}"
                );
            }
            app.search_mode = false;
            app.search_query.clear();
            app.quick_filter = QuickFilter::All;
            app.sort_mode = SortMode::Anomaly;
        }
    }

    // 2. Verify wrapped scroll clamping at `60x18` reaches the bottom of Help (`?` + `G`) and Detail (`Enter` + `G`)!
    let mut compact_term = Terminal::new(TestBackend::new(60, 18)).unwrap();
    app.active_tab = Tab::Live;
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    compact_term.draw(|f| ui::render(f, &app)).unwrap();

    // Jump to bottom via `G` -> bottom-most Help row (`Quit (q/Esc/Ctrl+C)`) MUST be visible!
    app.handle_key(key(KeyCode::Char('G')));
    compact_term.draw(|f| ui::render(f, &app)).unwrap();
    let help_bottom = buffer_to_string(&compact_term);
    assert!(
        help_bottom.contains("Quit (q/Esc/Ctrl+C)"),
        "Help bottom line unreachable via `G` at 60x18:\n{help_bottom}"
    );

    // Pressing `k` once from bottom immediately scrolls up 1 row (no 65,500 dead presses)!
    let max_help_scroll = app.modal_scroll;
    assert!(max_help_scroll > 4);
    app.handle_key(key(KeyCode::Char('k')));
    assert!(app.modal_scroll < max_help_scroll);
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.show_help);

    // Same for Detail modal at `60x18`: `Enter` + `G` reaches bottom `First / Last Seen`!
    app.handle_key(key(KeyCode::Enter));
    assert!(app.show_detail);
    compact_term.draw(|f| ui::render(f, &app)).unwrap();
    app.handle_key(key(KeyCode::End));
    compact_term.draw(|f| ui::render(f, &app)).unwrap();
    let detail_bottom = buffer_to_string(&compact_term);
    assert!(
        detail_bottom.contains("First / Last Seen"),
        "Detail bottom line unreachable via `End` at 60x18:\n{detail_bottom}"
    );
}
