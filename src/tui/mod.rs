//! Terminal runner wiring `crossterm` events, `Engine` polling ticks, and `ratatui` rendering.

pub mod app;
pub mod ui;

use crate::baseline::trust_manual_destination;
use crate::engine::Engine;
use crate::export::export_to_path;
use crate::model::{AlertStatus, OperatingMode, QueryFilter};
use crate::tui::app::{AppAction, TuiApp};
use anyhow::Result;
use chrono::Utc;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::time::{Duration, Instant};

/// Guard that guarantees terminal restoration on normal exit or panic.
struct TerminalGuard {
    alt_screen_entered: bool,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        if self.alt_screen_entered {
            let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        } else {
            let _ = execute!(io::stdout(), crossterm::cursor::Show);
        }
    }
}

/// Launches the interactive NetLedger ratatui TUI until the user quits (`q` / `Ctrl+C`).
pub fn run_tui(engine: &mut Engine) -> Result<()> {
    enable_raw_mode()?;
    let mut guard = TerminalGuard {
        alt_screen_entered: false,
    };
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    guard.alt_screen_entered = true;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let initial_stats = engine.store().stats()?;
    let mut app = TuiApp::new(engine.backend_name(), initial_stats);

    // Perform an initial poll immediately so the user sees live data right away.
    match engine.poll_once() {
        Ok(report) => {
            app.apply_poll(report, engine.store())?;
        }
        Err(err) => {
            app.set_status(format!("Initial poll error: {err}"));
            app.refresh_from_store(engine.store())?;
        }
    }

    let poll_interval = engine.config().poll_interval;
    let mut last_poll = Instant::now();

    loop {
        terminal.draw(|frame| ui::render(frame, &app))?;

        if app.should_quit {
            break;
        }

        let timeout = Duration::from_millis(100);
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    let action = app.handle_key(key);
                    execute_action(engine, &mut app, action)?;
                }
            }
        }

        if !app.paused && last_poll.elapsed() >= poll_interval {
            last_poll = Instant::now();
            match engine.poll_once() {
                Ok(report) => {
                    app.apply_poll(report, engine.store())?;
                }
                Err(err) => {
                    app.set_status(format!("Poll error: {err}"));
                }
            }
        }
    }

    Ok(())
}

/// Executes a single `AppAction` against `engine` and updates `app` state/toast message.
/// Exposed publicly for deterministic integration testing without a TTY.
pub fn execute_action(engine: &mut Engine, app: &mut TuiApp, action: AppAction) -> Result<()> {
    match action {
        AppAction::None | AppAction::Quit => {}
        AppAction::RefreshNow => {
            let report = engine.poll_once()?;
            app.apply_poll(report, engine.store())?;
            app.set_status("Refreshed live socket table");
        }
        AppAction::ToggleBaselineMode => {
            let current = engine.store().baseline_state()?.mode;
            match current {
                OperatingMode::Learning => {
                    engine.lock_baseline_now()?;
                    app.refresh_from_store(engine.store())?;
                    app.set_status("Baseline locked — switched to MONITORING mode");
                }
                OperatingMode::Monitoring => {
                    engine.start_learning_for(Duration::from_secs(60 * 60))?;
                    app.refresh_from_store(engine.store())?;
                    app.set_status("Resumed LEARNING mode for 1 hour (existing rules kept)");
                }
            }
        }
        AppAction::AckAlert(id) => {
            engine
                .store()
                .update_alert_status(id, AlertStatus::Acknowledged)?;
            app.refresh_from_store(engine.store())?;
            app.set_status(format!("Alert #{id} acknowledged"));
        }
        AppAction::DismissAlert(id) => {
            engine
                .store()
                .update_alert_status(id, AlertStatus::Dismissed)?;
            app.refresh_from_store(engine.store())?;
            app.set_status(format!("Alert #{id} dismissed"));
        }
        AppAction::TrustAlert(id) => {
            if let Some(rule_id) = engine.store().promote_alert_to_baseline(id, Utc::now())? {
                app.refresh_from_store(engine.store())?;
                app.set_status(format!(
                    "Alert #{id} trusted — added baseline rule #{rule_id}"
                ));
            }
        }
        AppAction::TrustLiveSelected => {
            if let Some(live) = app.selected_live().cloned() {
                let o = &live.observation;
                let rule_id = trust_manual_destination(
                    engine.store(),
                    o.process_key.clone(),
                    o.process_name.clone(),
                    o.protocol,
                    Some(o.remote_ip.to_string()),
                    o.remote_domain
                        .clone()
                        .or_else(|| o.remote_hostname.clone()),
                    Some(o.remote_port),
                    Some("Trusted interactively from Live TUI".to_string()),
                    Utc::now(),
                )?;
                app.refresh_from_store(engine.store())?;
                app.set_status(format!(
                    "Trusted {} -> {}:{} (rule #{rule_id})",
                    o.process_name, o.remote_ip, o.remote_port
                ));
            }
        }
        AppAction::DeleteBaselineRule(id) => {
            if engine.store().remove_baseline_rule(id)? {
                app.refresh_from_store(engine.store())?;
                app.set_status(format!("Removed baseline rule #{id}"));
            }
        }
        AppAction::Export { dataset, format } => {
            let stamp = Utc::now().format("%Y%m%d_%H%M%S");
            let filename = format!(
                "netledger_{}_{stamp}.{}",
                dataset.as_str(),
                format.extension()
            );
            let out_path = engine.config().export_dir.join(filename);
            let count = export_to_path(
                engine.store(),
                dataset,
                format,
                &QueryFilter::default(),
                &out_path,
            )?;
            app.set_status(format!(
                "Exported {count} {} rows -> {}",
                dataset.as_str(),
                out_path.display()
            ));
        }
    }
    Ok(())
}
