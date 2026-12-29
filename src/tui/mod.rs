//! Terminal runner wiring `crossterm` events, background `Engine` polling ticks, and `ratatui` rendering.

pub mod app;
pub mod ui;

use crate::baseline::{domain_for_scope, trust_manual_destination};
use crate::engine::{Engine, LiveConnection, PollReport};
use crate::export::export_to_path;
use crate::model::{AlertStatus, ObservedConnection, OperatingMode, QueryFilter};
use crate::sanitize::{format_addr_port, sanitize_display};
use crate::tui::app::{AppAction, StoreSnapshot, TuiApp};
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

static PANIC_HOOK_ONCE: Once = Once::new();
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static ALT_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Idempotently restores raw mode, alternate screen, and cursor visibility.
///
/// Safe to invoke concurrently or repeatedly from [`TerminalGuard::drop`],
/// [`WorkerShutdownGuard::drop`], and the global panic hook (covering `panic = "abort"`).
pub fn restore_terminal_idempotent() {
    let was_alt = ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst);
    let was_raw = RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst);

    if was_alt {
        let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
    } else if was_raw {
        let _ = execute!(io::stdout(), crossterm::cursor::Show);
    }
    if was_raw {
        let _ = disable_raw_mode();
    }
}

fn install_panic_hook_once() {
    PANIC_HOOK_ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_idempotent();
            previous(info);
        }));
    });
}

/// RAII guard that guarantees terminal restoration on normal exit, `?` error return, or panic.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal_idempotent();
    }
}

struct WorkerShutdownGuard<'a> {
    shutdown: &'a AtomicBool,
    cmd_tx: &'a Sender<WorkerCommand>,
}

impl Drop for WorkerShutdownGuard<'_> {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(WorkerCommand::Quit);
        restore_terminal_idempotent();
    }
}

#[derive(Debug)]
enum WorkerCommand {
    Action {
        action: AppAction,
        selected_live: Option<Box<ObservedConnection>>,
    },
    Quit,
}

#[derive(Debug)]
enum WorkerUpdate {
    PollCompleted {
        report: PollReport,
        snapshot: StoreSnapshot,
    },
    ActionCompleted {
        live_connections: Option<Vec<LiveConnection>>,
        snapshot: StoreSnapshot,
        status_message: Option<String>,
    },
    Error(String),
}

/// Launches the interactive NetLedger ratatui TUI until the user quits (`q` / `Esc` / `Ctrl+C`).
///
/// All potentially slow OS socket polls, reverse/forward DNS queries, binary SHA-256 hashing,
/// `WinVerifyTrust` calls, and SQLite transactions run on a dedicated background worker thread
/// communicating over `mpsc` channels so keyboard navigation and exit keys remain instant.
pub fn run_tui(engine: &mut Engine) -> Result<()> {
    let initial_snapshot = StoreSnapshot::capture(engine.store())?;
    let mut app = TuiApp::new(engine.backend_name(), initial_snapshot.stats.clone());
    app.apply_store_snapshot(initial_snapshot);
    app.set_status("Scanning active outbound connections...");

    install_panic_hook_once();

    enable_raw_mode()?;
    RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
    let _term_guard = TerminalGuard;

    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide)?;
    ALT_SCREEN_ACTIVE.store(true, Ordering::SeqCst);

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let poll_interval = engine.config().poll_interval;
    let paused = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
    let (update_tx, update_rx) = mpsc::sync_channel::<WorkerUpdate>(8);

    std::thread::scope(|scope| -> Result<()> {
        let worker_paused = Arc::clone(&paused);
        let worker_shutdown = Arc::clone(&shutdown);
        scope.spawn(move || {
            run_engine_worker(
                engine,
                poll_interval,
                &worker_paused,
                &worker_shutdown,
                &cmd_rx,
                &update_tx,
            );
        });

        // Dropped before `std::thread::scope` joins the worker thread even on panic unwind,
        // guaranteeing the worker is always signalled to exit and the terminal is restored first.
        let _shutdown_guard = WorkerShutdownGuard {
            shutdown: &shutdown,
            cmd_tx: &cmd_tx,
        };

        run_ui_event_loop(
            &mut terminal,
            &mut app,
            &paused,
            &shutdown,
            &cmd_tx,
            &update_rx,
        )
    })
}

fn run_ui_event_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut TuiApp,
    paused: &AtomicBool,
    shutdown: &AtomicBool,
    cmd_tx: &Sender<WorkerCommand>,
    update_rx: &Receiver<WorkerUpdate>,
) -> Result<()>
where
    B::Error: Send + Sync + std::error::Error + 'static,
{
    loop {
        while let Ok(update) = update_rx.try_recv() {
            apply_worker_update(app, update);
        }

        terminal.draw(|frame| ui::render(frame, app))?;

        if app.should_quit {
            shutdown.store(true, Ordering::SeqCst);
            let _ = cmd_tx.send(WorkerCommand::Quit);
            break;
        }

        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key)
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    let selected_live =
                        app.selected_live().map(|l| Box::new(l.observation.clone()));
                    let action = app.handle_key(key);
                    paused.store(app.paused, Ordering::Relaxed);
                    match action {
                        AppAction::None => {}
                        AppAction::Quit => {
                            shutdown.store(true, Ordering::SeqCst);
                            let _ = cmd_tx.send(WorkerCommand::Quit);
                            break;
                        }
                        other => {
                            let _ = cmd_tx.send(WorkerCommand::Action {
                                action: other,
                                selected_live,
                            });
                        }
                    }
                }
                // Resize and other terminal events fall through and trigger immediate redraw on the next loop tick.
                _ => {}
            }
        }
    }
    Ok(())
}

fn apply_worker_update(app: &mut TuiApp, update: WorkerUpdate) {
    match update {
        WorkerUpdate::PollCompleted { report, snapshot } => {
            app.apply_poll_snapshot(report, snapshot);
        }
        WorkerUpdate::ActionCompleted {
            live_connections,
            snapshot,
            status_message,
        } => {
            if let Some(live) = live_connections {
                app.live_connections = live;
            }
            app.apply_store_snapshot(snapshot);
            if let Some(msg) = status_message {
                app.set_status(sanitize_display(&msg));
            }
        }
        WorkerUpdate::Error(msg) => {
            app.set_status(sanitize_display(&msg));
        }
    }
}

fn send_update(tx: &SyncSender<WorkerUpdate>, update: WorkerUpdate) -> bool {
    match tx.try_send(update) {
        Ok(()) | Err(TrySendError::Full(_)) => true,
        Err(TrySendError::Disconnected(_)) => false,
    }
}

fn run_engine_worker(
    engine: &mut Engine,
    poll_interval: Duration,
    paused: &AtomicBool,
    shutdown: &AtomicBool,
    cmd_rx: &Receiver<WorkerCommand>,
    update_tx: &SyncSender<WorkerUpdate>,
) {
    // Run initial poll immediately on the worker thread and record `last_poll` AFTER completion.
    if !shutdown.load(Ordering::Relaxed) {
        let update = match engine
            .poll_once()
            .and_then(|r| Ok((r, StoreSnapshot::capture(engine.store())?)))
        {
            Ok((report, snapshot)) => WorkerUpdate::PollCompleted { report, snapshot },
            Err(err) => WorkerUpdate::Error(format!(
                "Initial poll error: {}",
                sanitize_display(&err.to_string())
            )),
        };
        if !send_update(update_tx, update) {
            return;
        }
    }
    let mut last_poll = Instant::now();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        // Process any queued user commands first so UI actions remain immediate.
        while let Ok(cmd) = cmd_rx.try_recv() {
            if !handle_worker_command(engine, cmd, &mut last_poll, update_tx) {
                return;
            }
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
        }

        let is_paused = paused.load(Ordering::Relaxed);
        if !is_paused && last_poll.elapsed() >= poll_interval {
            let update = match engine
                .poll_once()
                .and_then(|r| Ok((r, StoreSnapshot::capture(engine.store())?)))
            {
                Ok((report, snapshot)) => WorkerUpdate::PollCompleted { report, snapshot },
                Err(err) => WorkerUpdate::Error(format!(
                    "Poll error: {}",
                    sanitize_display(&err.to_string())
                )),
            };
            // Update `last_poll` AFTER poll completion so slow DNS/WinVerifyTrust polls never
            // cause continuous back-to-back poll starvation.
            last_poll = Instant::now();
            if !send_update(update_tx, update) {
                return;
            }
            continue;
        }

        let wait = if is_paused {
            Duration::from_millis(100)
        } else {
            poll_interval
                .saturating_sub(last_poll.elapsed())
                .min(Duration::from_millis(100))
        };

        match cmd_rx.recv_timeout(wait) {
            Ok(cmd) => {
                if !handle_worker_command(engine, cmd, &mut last_poll, update_tx) {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn handle_worker_command(
    engine: &mut Engine,
    cmd: WorkerCommand,
    last_poll: &mut Instant,
    update_tx: &SyncSender<WorkerUpdate>,
) -> bool {
    match cmd {
        WorkerCommand::Quit => false,
        WorkerCommand::Action {
            action,
            selected_live,
        } => {
            if action == AppAction::RefreshNow {
                let update = match engine
                    .poll_once()
                    .and_then(|r| Ok((r, StoreSnapshot::capture(engine.store())?)))
                {
                    Ok((report, snapshot)) => {
                        let status_message = if report.auto_locked_baseline {
                            Some(
                                "Learning window elapsed — baseline automatically locked (MONITORING)"
                                    .to_string(),
                            )
                        } else {
                            Some("Refreshed live socket table".to_string())
                        };
                        WorkerUpdate::ActionCompleted {
                            live_connections: Some(report.active_connections),
                            snapshot,
                            status_message,
                        }
                    }
                    Err(err) => WorkerUpdate::Error(format!(
                        "Refresh error: {}",
                        sanitize_display(&err.to_string())
                    )),
                };
                *last_poll = Instant::now();
                return send_update(update_tx, update);
            }

            let update = match perform_engine_action(engine, action, selected_live.as_deref()) {
                Ok((live_connections, snapshot, status_message)) => WorkerUpdate::ActionCompleted {
                    live_connections,
                    snapshot,
                    status_message,
                },
                Err(err) => WorkerUpdate::Error(format!(
                    "Action error: {}",
                    sanitize_display(&err.to_string())
                )),
            };
            send_update(update_tx, update)
        }
    }
}

fn perform_engine_action(
    engine: &mut Engine,
    action: AppAction,
    selected_live: Option<&ObservedConnection>,
) -> Result<(Option<Vec<LiveConnection>>, StoreSnapshot, Option<String>)> {
    let mut updated_live: Option<Vec<LiveConnection>> = None;
    let mut status_msg: Option<String> = None;

    match action {
        AppAction::None | AppAction::Quit | AppAction::RefreshNow => {}
        AppAction::ToggleBaselineMode => {
            let current = engine.store().baseline_state()?.mode;
            match current {
                OperatingMode::Learning => {
                    engine.lock_baseline_now()?;
                    status_msg = Some("Baseline locked — switched to MONITORING mode".to_string());
                }
                OperatingMode::Monitoring => {
                    engine.start_learning_for(Duration::from_secs(60 * 60))?;
                    status_msg =
                        Some("Resumed LEARNING mode for 1 hour (existing rules kept)".to_string());
                }
            }
            updated_live = Some(engine.refresh_active_sessions()?);
        }
        AppAction::AckAlert(id) => {
            engine
                .store()
                .update_alert_status(id, AlertStatus::Acknowledged)?;
            status_msg = Some(format!("Alert #{id} acknowledged"));
        }
        AppAction::DismissAlert(id) => {
            engine
                .store()
                .update_alert_status(id, AlertStatus::Dismissed)?;
            status_msg = Some(format!("Alert #{id} dismissed"));
        }
        AppAction::TrustAlert(id) => {
            let scope = engine.config().baseline_scope;
            if let Some(rule_id) =
                engine
                    .store()
                    .promote_alert_to_baseline(id, scope, Utc::now())?
            {
                updated_live = Some(engine.refresh_active_sessions()?);
                status_msg = Some(format!(
                    "Alert #{id} trusted — added baseline rule #{rule_id}"
                ));
            }
        }
        AppAction::TrustLiveSelected => {
            if let Some(o) = selected_live {
                let scope = engine.config().baseline_scope;
                let domain = domain_for_scope(o, scope);
                let rule_id = trust_manual_destination(
                    engine.store(),
                    o.process_key.clone(),
                    o.process_name.clone(),
                    o.protocol,
                    Some(o.remote_ip.to_string()),
                    domain,
                    Some(o.remote_port),
                    Some("Trusted interactively from Live TUI".to_string()),
                    Utc::now(),
                )?;
                updated_live = Some(engine.refresh_active_sessions()?);
                status_msg = Some(format!(
                    "Trusted {} -> {} (rule #{rule_id})",
                    sanitize_display(&o.process_name),
                    format_addr_port(o.remote_ip, o.remote_port)
                ));
            }
        }
        AppAction::DeleteBaselineRule(id) => {
            if engine.store().remove_baseline_rule(id)? {
                updated_live = Some(engine.refresh_active_sessions()?);
                status_msg = Some(format!("Removed baseline rule #{id}"));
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
            status_msg = Some(format!(
                "Exported {count} {} rows -> {}",
                dataset.as_str(),
                sanitize_display(&out_path.display().to_string())
            ));
        }
    }

    let snapshot = StoreSnapshot::capture(engine.store())?;
    Ok((updated_live, snapshot, status_msg))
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
        other => {
            let selected_live = app.selected_live().map(|l| l.observation.clone());
            let (updated_live, snapshot, status_msg) =
                perform_engine_action(engine, other, selected_live.as_ref())?;
            if let Some(live) = updated_live {
                app.live_connections = live;
            }
            app.apply_store_snapshot(snapshot);
            if let Some(msg) = status_msg {
                app.set_status(msg);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::dns::{CachedDnsResolver, ReverseDnsBackend};
    use crate::platform::sim::{DemoCollector, DemoProcessInspector};
    use crate::store::Store;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::net::IpAddr;
    use std::sync::atomic::AtomicUsize;

    #[derive(Debug)]
    struct SlowDnsBackend {
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    impl ReverseDnsBackend for SlowDnsBackend {
        fn lookup_ptr(&self, _ip: IpAddr) -> Option<String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            None
        }
    }

    #[test]
    fn terminal_restore_guard_is_idempotent_when_inactive_and_across_drop() {
        assert!(!RAW_MODE_ACTIVE.load(Ordering::SeqCst));
        assert!(!ALT_SCREEN_ACTIVE.load(Ordering::SeqCst));
        install_panic_hook_once();
        install_panic_hook_once();
        restore_terminal_idempotent();
        {
            let _guard = TerminalGuard;
        }
        assert!(!RAW_MODE_ACTIVE.load(Ordering::SeqCst));
        assert!(!ALT_SCREEN_ACTIVE.load(Ordering::SeqCst));
    }

    #[test]
    fn background_worker_keeps_ui_responsive_and_updates_last_poll_after_completion() {
        let cfg = Config {
            poll_interval: Duration::from_millis(120),
            ..Config::default()
        };
        let store = Store::open_in_memory(Duration::from_secs(3600)).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        // DemoCollector emits 4 IPs on tick 1 -> ~160ms total slow DNS (> 120ms poll_interval).
        let dns = CachedDnsResolver::new(
            Box::new(SlowDnsBackend {
                delay: Duration::from_millis(40),
                calls: Arc::clone(&calls),
            }),
            true,
            Duration::from_secs(300),
            Duration::from_secs(300),
            64,
        );
        let mut engine = Engine::new(
            cfg.clone(),
            store,
            Box::new(DemoCollector::new()),
            Box::new(DemoProcessInspector::new()),
            dns,
        );

        let initial_snapshot = StoreSnapshot::capture(engine.store()).unwrap();
        let mut app = TuiApp::new(engine.backend_name(), initial_snapshot.stats.clone());
        app.apply_store_snapshot(initial_snapshot);

        let paused = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (update_tx, update_rx) = mpsc::sync_channel::<WorkerUpdate>(8);

        std::thread::scope(|scope| {
            let worker_paused = Arc::clone(&paused);
            let worker_shutdown = Arc::clone(&shutdown);
            scope.spawn(move || {
                run_engine_worker(
                    &mut engine,
                    cfg.poll_interval,
                    &worker_paused,
                    &worker_shutdown,
                    &cmd_rx,
                    &update_tx,
                );
            });

            // While initial slow DNS poll (~160ms) is in flight on worker thread, UI keystrokes
            // execute immediately (<10ms) without blocking!
            let key_start = Instant::now();
            app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
            app.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE));
            assert!(
                key_start.elapsed() < Duration::from_millis(40),
                "UI key handling must not block on background DNS poll"
            );

            // Wait for initial poll completion snapshot.
            let first = update_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("worker should deliver initial poll");
            let first_done = Instant::now();
            apply_worker_update(&mut app, first);
            assert_eq!(app.live_connections.len(), 4);

            // Because `last_poll` is updated AFTER poll completion, the second poll MUST wait
            // at least ~poll_interval (allowing small scheduler slack) instead of firing immediately!
            let second = update_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("worker should deliver second poll");
            let gap = first_done.elapsed();
            assert!(
                gap >= Duration::from_millis(90),
                "expected post-completion poll_interval spacing (>=90ms), got {gap:?}"
            );
            apply_worker_update(&mut app, second);

            shutdown.store(true, Ordering::Relaxed);
            let _ = cmd_tx.send(WorkerCommand::Quit);
        });
    }
}
