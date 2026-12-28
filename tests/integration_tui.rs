use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use netledger::config::Config;
use netledger::dns::{CachedDnsResolver, StaticDnsBackend};
use netledger::engine::Engine;
use netledger::model::{AlertStatus, OperatingMode};
use netledger::platform::sim::{DemoCollector, DemoProcessInspector};
use netledger::store::Store;
use netledger::tui::app::{AppAction, Tab, TuiApp};
use netledger::tui::{execute_action, ui};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::time::Duration;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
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

    // Tab 1: Live
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen1 = buffer_to_string(&terminal);
    assert!(screen1.contains("NETLEDGER v1"));
    assert!(screen1.contains("READ-ONLY"));
    assert!(screen1.contains("MONITORING"));
    assert!(screen1.contains("updater_tmp.exe"));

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
    use netledger::model::{BaselineScope, QueryFilter};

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
