use crate::{
    model::{ChoosePathsOptions, ChosenPaths, CloseResult, SavedExport, StartupState},
    notifications::Notifications,
    policy::{
        decode_open_target, is_safe_external_url, CloseContext, CloseEffect, CloseEvent,
        CloseIntent, CloseMachine, PromptId,
    },
    power_off::{self, CountdownOutcome, Finished, Plan, PowerOff, Refusal},
    restart,
    scan_progress::ScanProgressCoalescer,
    startup_trace::{self, StartupTrace},
    tray::{reveals_hidden_window, TrayController, TrayEvent, TrayLabels},
    window_chrome,
    window_state::{self, WindowState},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use clamui_core::{
    autostart::AUTOSTART_ARGUMENT,
    common::{path_from_wire, path_to_wire, sanitize_line, Context, Event},
    dispatch,
    i18n::{translate, translate_plural},
};
use gtk::prelude::*;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    webview::NewWindowResponse, AppHandle, DragDropEvent, Emitter, Manager, RunEvent, State,
    WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
#[cfg(not(target_os = "linux"))]
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_notification::{Action, ActionType, NotificationExt};

const CANONICAL_LINUX_APPLICATION_ID: &str = "io.github.linx_systems.ClamUI";
const RESTART_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// The main window starts hidden and appears once the frontend has rendered
/// with the system accent. This shows it anyway when the frontend takes longer,
/// so a stuck start still shows its boot diagnostics.
const STARTUP_REVEAL_TIMEOUT: Duration = Duration::from_secs(4);
/// The first `startup_state` waits for the accent color portal's first answer
/// until this long before the reveal timeout, leaving the frontend time to
/// render with it. The wait ends as soon as the portal answers or turns out to
/// be unavailable.
const STARTUP_RENDER_MARGIN: Duration = Duration::from_millis(750);

struct RestartStartup(mpsc::SyncSender<Result<(), ()>>);

pub struct AppState {
    ctx: Context,
    initial: Mutex<StartupState>,
    active_jobs: RunningJobs,
    scan_progress: Mutex<ScanProgressCoalescer>,
    start_minimized_pending: AtomicBool,
    /// Started by the login autostart entry: goes to the tray like
    /// "Start in System Tray", whatever that setting says.
    autostart_launch: bool,
    /// The only record of a close under way; see [`close_step`].
    close_state: Mutex<CloseMachine>,
    /// The hidden main window still waits for its first show (see
    /// [`reveal_startup_window`]). A restart shows its window after handover.
    startup_reveal_pending: AtomicBool,
    /// When the reveal timeout shows the hidden main window, set as it starts.
    reveal_deadline: OnceLock<Instant>,
    tray: Arc<TrayController>,
    /// Scans armed to shut down the computer when they finish (#216).
    power_off: Arc<PowerOff>,
    /// Size and maximized state of the main window, saved for the next start.
    window_state: window_state::Tracker,
    monitor: Mutex<Option<clamui_core::platform::MonitorHandle>>,
    notifications: Notifications,
    /// Desktop default for the native title bar, decided once at startup.
    titlebar_default: bool,
    /// Title bar the main window was created with. Decorations are fixed for
    /// the life of the window: on Wayland, GTK cannot add a native title bar
    /// to a window created without one, so a changed setting applies on the
    /// next start.
    active_system_titlebar: AtomicBool,
}

struct RunningJobs {
    entries: Mutex<HashMap<u64, String>>,
    next_token: AtomicU64,
    accepting: AtomicBool,
    idle: Condvar,
}

struct OperationGuard<'a> {
    jobs: &'a RunningJobs,
    token: u64,
}

impl RunningJobs {
    fn register(&self, action: String) -> Result<OperationGuard<'_>, String> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err("ClamUI is shutting down".into());
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let mut entries = self.entries.lock().expect("job state poisoned");
        if !self.accepting.load(Ordering::Acquire) {
            return Err("ClamUI is shutting down".into());
        }
        entries.insert(token, action);
        Ok(OperationGuard { jobs: self, token })
    }

    /// A restart waits for outstanding jobs to finish. Some jobs refuse it
    /// immediately: a scan (the user's work), a manual definition update (its
    /// cancellation does not reach freshclam's process group under Flatpak),
    /// and a helper installation (the package installer can outlast the
    /// shutdown wait). The check and closing the door to new jobs happen under
    /// the job lock, so no job can slip in between; `register` re-checks
    /// `accepting` under the same lock.
    fn begin_restart(&self) -> Result<(), String> {
        let entries = self.entries.lock().expect("job state poisoned");
        // A restart already under way (or a shutdown) owns the exit.
        if !self.accepting.load(Ordering::Acquire) {
            return Err("ClamUI is shutting down".into());
        }
        if let Some(reason) = entries.values().find_map(|action| restart_blocker(action)) {
            return Err(reason.into());
        }
        self.accepting.store(false, Ordering::Release);
        drop(entries);
        Ok(())
    }

    /// Reopens for jobs after a restart attempt failed and this process stays.
    fn cancel_restart(&self) {
        self.accepting.store(true, Ordering::Release);
    }

    fn scan_active(&self) -> bool {
        self.entries
            .lock()
            .expect("job state poisoned")
            .values()
            .any(|action| action == "scanner.scan")
    }

    fn snapshot(&self) -> Vec<String> {
        self.entries
            .lock()
            .expect("job state poisoned")
            .iter()
            .map(|(token, action)| format!("{action}#{token}"))
            .collect()
    }

    fn freeze(&self) {
        self.accepting.store(false, Ordering::Release);
    }

    fn wait_until_restart_idle(&self, limit: Duration) -> Result<(), String> {
        let entries = self.entries.lock().expect("job state poisoned");
        let (entries, _) = self
            .idle
            .wait_timeout_while(entries, limit, |entries| !entries.is_empty())
            .expect("job state poisoned");
        if entries.is_empty() {
            Ok(())
        } else {
            Err(restart::JOBS_ACTIVE.into())
        }
    }

    fn wait_until_idle(&self) {
        let mut entries = self.entries.lock().expect("job state poisoned");
        while !entries.is_empty() {
            entries = self.idle.wait(entries).expect("job state poisoned");
        }
    }
}

/// The frontend-facing reason a running job refuses a restart, if it does.
fn restart_blocker(action: &str) -> Option<&'static str> {
    match action {
        "scanner.scan" => Some(restart::SCAN_ACTIVE),
        "updater.update" => Some(restart::UPDATE_ACTIVE),
        "privileged.install" => Some(restart::HELPER_INSTALL_ACTIVE),
        _ => None,
    }
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        let mut entries = self.jobs.entries.lock().expect("job state poisoned");
        entries.remove(&self.token);
        if entries.is_empty() {
            self.jobs.idle.notify_all();
        }
    }
}

impl AppState {
    fn scan_active(&self) -> bool {
        self.active_jobs.scan_active()
    }

    fn shutdown(&self) {
        let _ = clamui_core::logs::write_debug(
            &self.ctx,
            "INFO",
            "native-runtime",
            "native runtime shutdown started",
        );
        self.active_jobs.freeze();
        if let Some(monitor) = self.monitor.lock().expect("monitor state poisoned").take() {
            monitor.stop();
        }
        self.ctx.shutdown_jobs();
        self.active_jobs.wait_until_idle();
        self.tray.shutdown();
        let _ = clamui_core::logs::write_debug(
            &self.ctx,
            "INFO",
            "native-runtime",
            "native runtime shutdown completed",
        );
    }
}

/// `bundle_dir` is set in an AppImage: the bundled WebKitGTK starts its helper
/// processes through paths relative to that directory.
pub fn run(arguments: Vec<String>, bundle_dir: Option<PathBuf>) -> Result<(), String> {
    let replacement = restart::Replacement::from_environment()?;
    let restarted = replacement.is_some();
    let trace = StartupTrace::new();
    trace.mark("native runtime started");
    let targets = parse_startup_targets(
        &arguments,
        &env::current_dir().map_err(|error| error.to_string())?,
    )?;

    let mut tauri_context = tauri::generate_context!();
    tauri_context.config_mut().identifier = CANONICAL_LINUX_APPLICATION_ID.into();
    if restarted {
        // GTK's application registration would forward activation to the old
        // process before Tauri reaches setup. Keep the window's desktop ID
        // and defer owning its public activation name until after handover.
        tauri_context.config_mut().app.enable_gtk_app_id = false;
        gtk::glib::set_prgname(Some(CANONICAL_LINUX_APPLICATION_ID));
    }
    let app_slot: Arc<Mutex<Option<AppHandle>>> = Arc::new(Mutex::new(None));
    let slot_for_events = app_slot.clone();
    let ctx = Context::new()?.with_emitter(move |event: Event| {
        if let Some(app) = slot_for_events
            .lock()
            .expect("app handle poisoned")
            .as_ref()
        {
            let state = app.state::<AppState>();
            state.tray.apply_event(&event.event, &event.data);
            note_device_scan(&state.power_off, &event.event, &event.data);
            state
                .notifications
                .dispatch(&state.ctx, app, &event.event, &event.data);
            state
                .scan_progress
                .lock()
                .expect("scan progress state poisoned")
                .forward(event, Instant::now(), |event| {
                    let _ = app.emit("clamui-event", event);
                });
        }
    });

    trace.mark("core context created");
    startup_trace::spawn_watchdog(trace.clone(), app_slot.clone(), {
        let ctx = ctx.clone();
        move |level, message| {
            let _ = clamui_core::logs::write_debug(&ctx, level, "startup-watchdog", message);
        }
    });

    let tray_events: TrayEvent = Arc::new({
        let slot = app_slot.clone();
        move |event, data| {
            if let Some(app) = slot.lock().expect("app handle poisoned").as_ref() {
                if event == "quit" {
                    request_tray_quit(app);
                } else if event == "toggle-window" {
                    toggle_window(app);
                } else {
                    if event == "tray-availability" {
                        if data.get("available").and_then(Value::as_bool) == Some(true) {
                            // On the main thread too, so it cannot interleave
                            // with the startup reveal and leave the window shown.
                            let handle = app.clone();
                            let _ = app.run_on_main_thread(move || {
                                apply_start_minimize(&handle);
                            });
                        } else if reveals_hidden_window(&data) {
                            // Decided on the main thread, where the startup
                            // reveal runs, so a window hidden for the tray is
                            // never left without either.
                            let handle = app.clone();
                            let _ = app.run_on_main_thread(move || {
                                let reveal_pending = handle
                                    .state::<AppState>()
                                    .startup_reveal_pending
                                    .load(Ordering::Acquire);
                                let hidden = handle
                                    .get_webview_window("main")
                                    .is_some_and(|window| !window.is_visible().unwrap_or(true));
                                if !reveal_pending && hidden {
                                    let _ = show_window(&handle);
                                }
                            });
                        }
                    }
                    let _ = app.emit("clamui-event", json!({ "event": event, "data": data }));
                    if event != "tray-availability" {
                        let _ = show_window(app);
                    }
                }
            }
        }
    });
    trace.mark("tray start requested");
    let tray = TrayController::start(
        tray_events,
        TrayLabels {
            show: "ClamUI".into(),
            quick_scan: translate(&ctx, "Quick Scan"),
            full_scan: translate(&ctx, "Full Scan"),
            home_folder: translate(&ctx, "Home Folder"),
            update_database: translate(&ctx, "Update Database"),
            scan_profile: translate(&ctx, "Scan Profile"),
            quit: translate(&ctx, "Quit"),
            scanning: translate(&ctx, "Scanning…"),
            updating: translate(&ctx, "Updating…"),
            files_scanned: Arc::new({
                let ctx = ctx.clone();
                move |count| {
                    translate_plural(&ctx, "{count} file scanned", "{count} files scanned", count)
                        .replace("{count}", &count.to_string())
                }
            }),
        },
        path_to_wire(&ctx.paths.home),
        tauri_context
            .default_window_icon()
            .expect("Tauri context must contain the bundled application icon"),
    );
    trace.mark(format!(
        "tray start returned (available={})",
        tray.available()
    ));
    let (saved_window, window_state_invalid) =
        match window_state::load(&ctx.paths.config_dir, window_chrome::MIN_CSS_SIZE) {
            Ok(state) => (state, false),
            Err(error) => {
                let _ = clamui_core::logs::write_debug(&ctx, "WARNING", "native-runtime", &error);
                (WindowState::default(), true)
            }
        };
    let autostart_launch = targets.autostart;
    let state = AppState {
        ctx: ctx.clone(),
        initial: Mutex::new(StartupState {
            paths: targets.paths,
            virustotal: targets.virustotal,
            tray_available: false,
            version: env!("CARGO_PKG_VERSION").into(),
            active_jobs: Vec::new(),
            accent: None,
            system_titlebar: false,
            system_titlebar_default: false,
        }),
        active_jobs: RunningJobs {
            entries: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            accepting: AtomicBool::new(true),
            idle: Condvar::new(),
        },
        scan_progress: Mutex::new(ScanProgressCoalescer::new(Duration::from_millis(50))),
        start_minimized_pending: AtomicBool::new(false),
        autostart_launch,
        close_state: Mutex::new(CloseMachine::default()),
        startup_reveal_pending: AtomicBool::new(!restarted),
        reveal_deadline: OnceLock::new(),
        tray,
        power_off: Arc::new(PowerOff::default()),
        // An invalid file is replaced on the next save instead of being
        // reported again on every start.
        window_state: window_state::Tracker::new(saved_window, window_state_invalid),
        monitor: Mutex::new(None),
        notifications: Notifications::new(),
        titlebar_default: window_chrome::desktop_default(),
        active_system_titlebar: AtomicBool::new(false),
    };

    let single_instance = tauri_plugin_single_instance::init(move |app, args, cwd| {
        match second_start(args, Path::new(&cwd)) {
            SecondStart::Ignore => return,
            SecondStart::Open(targets) => {
                let _ = app.emit(
                    "clamui-event",
                    json!({
                        "event": "open-targets",
                        "data": { "paths": targets.paths, "virustotal": targets.virustotal, "start": true }
                    }),
                );
            }
            SecondStart::Show => {}
        }
        let _ = show_window(app);
    });
    let builder = tauri::Builder::default();
    let (builder, deferred_single_instance) = if restarted {
        (builder, Some(single_instance))
    } else {
        (builder.plugin(single_instance), None)
    };
    let builder = builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        .manage(state)
        .manage(crate::accent_color::AccentColor::default())
        .manage(trace.clone())
        .on_page_load({
            let trace = trace.clone();
            move |_, payload| {
                let stage = match payload.event() {
                    tauri::webview::PageLoadEvent::Started => "started",
                    tauri::webview::PageLoadEvent::Finished => "finished",
                };
                trace.mark(format!("page load {stage}"));
            }
        })
        .invoke_handler(tauri::generate_handler![
            frontend_ready,
            frontend_report,
            request,
            choose_paths,
            save_export,
            copy_text,
            open_external,
            open_path,
            app_close,
            app_restart,
            startup_state,
            show_window_menu,
            power_off_after_scan,
            power_off_countdown_shown,
            cancel_power_off
        ])
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(size) if window.label() == "main" => {
                if let Some(size) = window_state::restorable_size(window, *size) {
                    window.app_handle().state::<AppState>().window_state.observe(
                        size,
                        window.is_maximized().unwrap_or(false),
                    );
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = request_close(window.app_handle(), None, None, false);
            }
            WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
                let paths = paths.iter().map(|path| path_to_wire(path)).collect::<Vec<_>>();
                let _ = window.emit(
                    "clamui-event",
                    json!({ "event": "dropped-targets", "data": { "paths": paths, "start": false } }),
                );
            }
            _ => {}
        })
        .setup({
            let trace = trace.clone();
            move |app| {
                trace.mark("setup entered");
                // The startup targets are resolved and a second start has been
                // forwarded with the caller's directory, so nothing needs it
                // any more. No window, and so no WebKitGTK, exists before this.
                if let Some(dir) = &bundle_dir {
                    env::set_current_dir(dir)?;
                }
                if restarted {
                    gtk::gdk::set_program_class(CANONICAL_LINUX_APPLICATION_ID);
                }
                let system_titlebar = current_system_titlebar(&app.state::<AppState>());
                app.state::<AppState>()
                    .active_system_titlebar
                    .store(system_titlebar, Ordering::SeqCst);
                let main_window = WebviewWindowBuilder::new(
                    app,
                    "main",
                    WebviewUrl::App("index.html".into()),
                )
                .title("ClamUI")
                .inner_size(saved_window.width, saved_window.height)
                .maximized(saved_window.maximized)
                .min_inner_size(window_chrome::MIN_CSS_SIZE.0, window_chrome::MIN_CSS_SIZE.1)
                .resizable(true)
                .decorations(system_titlebar)
                // Shown by reveal_startup_window, or after a restart's handover,
                // so the first frame already has the system accent.
                .visible(false)
                .on_navigation(allow_navigation)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()
                .map_err(|error| error.to_string())?;
                #[cfg(target_os = "linux")]
                window_chrome::follow_font_dpi(&main_window);
                #[cfg(target_os = "linux")]
                follow_animation_setting(app.state::<AppState>().tray.clone());
                #[cfg(target_os = "linux")]
                if !system_titlebar {
                    window_chrome::track_presses(&main_window);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = main_window;
                trace.mark("main window created");
                if let Some(replacement) = replacement {
                    let (sender, receiver) = mpsc::sync_channel(1);
                    app.manage(RestartStartup(sender));
                    let handle = app.handle().clone();
                    let trace = trace.clone();
                    tauri::async_runtime::spawn_blocking(move || {
                        if let Err(error) = replacement.handover(receiver) {
                            trace.mark(format!("restart handover failed: {error}"));
                            handle.exit(1);
                            return;
                        }
                        let main_thread = handle.clone();
                        let queued = handle.run_on_main_thread(move || {
                            if let Err(error) =
                                activate_replacement(&main_thread, deferred_single_instance)
                            {
                                trace.mark(format!("restart activation failed: {error}"));
                                main_thread.exit(1);
                                return;
                            }
                            initialize_runtime(&main_thread, &app_slot, &trace, true);
                            trace.mark("restart handover complete");
                        });
                        if queued.is_err() {
                            handle.exit(1);
                        }
                    });
                } else {
                    initialize_runtime(app.handle(), &app_slot, &trace, false);
                    let handle = app.handle().clone();
                    let _ = app
                        .state::<AppState>()
                        .reveal_deadline
                        .set(Instant::now() + STARTUP_REVEAL_TIMEOUT);
                    thread::spawn(move || {
                        thread::sleep(STARTUP_REVEAL_TIMEOUT);
                        let main_thread = handle.clone();
                        let _ = handle
                            .run_on_main_thread(move || reveal_startup_window(&main_thread));
                    });
                }
                trace.setup_finished();
                Ok(())
            }
        });

    trace.mark("builder configured");
    let app = builder
        .build(tauri_context)
        .map_err(|error| error.to_string())?;
    trace.mark("app built");
    app.run(move |handle, event| match event {
        RunEvent::Ready => trace.mark("event loop ready"),
        RunEvent::Exit => {
            let state = handle.state::<AppState>();
            persist_window_state(&state);
            state.shutdown();
        }
        _ => {}
    });
    Ok(())
}

fn activate_replacement(
    app: &AppHandle,
    single_instance: Option<tauri::plugin::TauriPlugin<tauri::Wry>>,
) -> Result<(), String> {
    let window = app
        .get_webview_window("main")
        .ok_or("missing replacement window")?;
    if let Some(plugin) = single_instance {
        app.plugin(plugin).map_err(|error| error.to_string())?;
    }
    // GTK registers a fixed profiler object on the shared bus
    // connection. Use GApplication for the deferred public name
    // so the existing GtkApplication can keep driving the window.
    let activation = gtk::gio::Application::new(
        Some(CANONICAL_LINUX_APPLICATION_ID),
        gtk::gio::ApplicationFlags::empty(),
    );
    let gtk_window = window.gtk_window().map_err(|error| error.to_string())?;
    // A second start reaches this name without arguments. Show the window the
    // same way the tray does, also when it is hidden there.
    let app_for_activation = app.clone();
    activation.connect_activate(move |_| {
        let _ = show_window(&app_for_activation);
    });
    activation
        .register(gtk::gio::Cancellable::NONE)
        .map_err(|error| error.to_string())?;
    if activation.is_remote() {
        return Err("the GTK activation name is already owned".into());
    }
    gtk_window.connect_destroy(move |_| activation.quit());
    window.show().map_err(|error| error.to_string())
}

fn initialize_runtime(
    app: &AppHandle,
    app_slot: &Mutex<Option<AppHandle>>,
    trace: &StartupTrace,
    restarted: bool,
) {
    *app_slot.lock().expect("app handle poisoned") = Some(app.clone());
    let state = app.state::<AppState>();
    if std::env::var_os("APPIMAGE").is_some() {
        let ctx = state.ctx.clone();
        drop(tauri::async_runtime::spawn_blocking(move || {
            if let Err(error) = clamui_core::scheduler::rebind_appimage_schedule(&ctx) {
                let _ = clamui_core::logs::write_debug(&ctx, "WARNING", "scheduler", &error);
            }
        }));
    }
    crate::accent_color::init(app.clone(), state.ctx.clone());
    trace.mark("accent color initialised");
    crate::appearance_watch::init(app.clone(), state.ctx.clone());
    let _ = clamui_core::logs::write_debug(
        &state.ctx,
        "INFO",
        "native-runtime",
        "native runtime startup completed",
    );
    install_notification_actions(app, &state.ctx);
    trace.mark("notification actions registered");
    match clamui_core::platform::start_monitor(state.ctx.clone()) {
        Ok(handle) => *state.monitor.lock().expect("monitor state poisoned") = Some(handle),
        Err(error) => {
            let _ = app.emit(
                "clamui-event",
                json!({
                    "event": "runtime-error",
                    "data": { "component": "device-monitor", "message": error }
                }),
            );
            let _ = clamui_core::logs::write_debug(
                &state.ctx,
                "WARNING",
                "native-runtime",
                "device monitor startup failed",
            );
        }
    }
    trace.mark("device monitor started");
    sync_profiles(&state.ctx, &state.tray);
    trace.mark("profiles synced");
    let startup = state
        .initial
        .lock()
        .expect("startup state poisoned")
        .clone();
    let start_minimized = state
        .ctx
        .settings()
        .ok()
        .and_then(|value| value.get("start_minimized").and_then(Value::as_bool))
        .unwrap_or(false);
    state.start_minimized_pending.store(
        // After a restart the user is looking at the window that asked
        // for it; do not hide it in the tray.
        (start_minimized || state.autostart_launch) && startup.paths.is_empty() && !restarted,
        Ordering::Release,
    );
    apply_start_minimize(app);
}

/// The frontend calls this once React has committed its first render.
#[tauri::command]
fn frontend_ready(app: AppHandle, trace: State<'_, Arc<StartupTrace>>) {
    if trace.frontend_ready() {
        if let Some(startup) = app.try_state::<RestartStartup>() {
            let _ = startup.0.try_send(Ok(()));
        }
        reveal_startup_window(&app);
    }
}

/// Lets the frontend leave a diagnostic line in the debug log when it fails to
/// start. Arguments are untrusted: the kind is an allowlist, the text is
/// stripped and truncated, and the number of reports per run is capped.
#[tauri::command]
async fn frontend_report(
    app: AppHandle,
    state: State<'_, AppState>,
    trace: State<'_, Arc<StartupTrace>>,
    kind: String,
    message: String,
) -> Result<(), String> {
    let (kind, message) = startup_trace::sanitize_report(&kind, &message)?;
    if matches!(kind.as_str(), "catalog" | "render") {
        if let Some(startup) = app.try_state::<RestartStartup>() {
            let _ = startup.0.try_send(Err(()));
        }
        // Show the failure page right away instead of after the timeout, on
        // the main thread like every other reveal and minimize decision.
        let handle = app.clone();
        let _ = app.run_on_main_thread(move || reveal_startup_window(&handle));
    }
    if !trace.take_report_slot() {
        return Ok(());
    }
    trace.mark(format!("frontend report: {kind}"));
    // write_debug reads the settings file and appends to the log, so keep that
    // disk I/O off the UI thread, which is the one that may already be struggling.
    let ctx = state.ctx.clone();
    let _ = tauri::async_runtime::spawn_blocking(move || {
        clamui_core::logs::write_debug(
            &ctx,
            "WARNING",
            "frontend-startup",
            &format!("{kind}: {message}"),
        )
    })
    .await;
    Ok(())
}

#[tauri::command]
async fn request(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
    args: Value,
) -> Result<Value, String> {
    app.state::<Arc<StartupTrace>>().note_request(&action);
    // Declared before the job guard, so it is dropped after it: the scan's job
    // is gone when a confirmed close is carried out.
    let _scan_end = ScanEndNotice((action == "scanner.scan").then(|| app.clone()));
    let _operation = state.active_jobs.register(action.clone())?;
    let progress_registration = if action == "scanner.scan" {
        match args.get("id").and_then(Value::as_str) {
            Some(operation_id) => state
                .scan_progress
                .lock()
                .expect("scan progress state poisoned")
                .register(operation_id)
                .map(|registration| (operation_id.to_owned(), registration)),
            None => None,
        }
    } else {
        None
    };
    let power_off_scan = if action == "scanner.scan" {
        args.get("id")
            .and_then(Value::as_str)
            .filter(|id| state.power_off.scan_started(id))
            .map(str::to_owned)
    } else {
        None
    };
    // Before the core sees the cancel, so a scan that still returns a regular
    // result never powers off. Logged only after the core has the cancel.
    let disarmed = if action == "scanner.cancel" {
        args.get("id")
            .and_then(Value::as_str)
            .filter(|id| state.power_off.scan_cancelled(id))
            .map(sanitize_line)
    } else {
        None
    };
    let ctx = state.ctx.clone();
    let action_for_work = action.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let result = dispatch(&ctx, &action_for_work, args);
        if let Some(id) = disarmed {
            power_off_log(
                &ctx,
                "INFO",
                &format!("scan {id} cancelled; the computer stays on"),
            );
        }
        result
    })
    .await
    .map_err(|error| format!("operation task failed: {error}"));
    if let Some(scan_id) = power_off_scan {
        let finished = match &result {
            Ok(Ok(value)) => Some(value),
            _ => None,
        };
        match (state.power_off.scan_finished(&scan_id, finished), finished) {
            // Only with a result, which the core saved to the history.
            (Finished::PowerOff { plan, generation }, Some(result)) => {
                power_off_after(app.clone(), plan, generation, result.clone());
            }
            (Finished::Nothing, _) => {}
            (Finished::Busy, _) => {
                power_off_log(
                    &state.ctx,
                    "WARNING",
                    "another scan runs or started meanwhile; the computer stays on",
                );
                emit_power_off(
                    &app,
                    "power-off-skipped",
                    json!({ "id": scan_id, "reason": "busy" }),
                );
            }
            (Finished::Unsaved, _) => {
                power_off_log(
                    &state.ctx,
                    "WARNING",
                    "the scan result was not saved; the computer stays on",
                );
                emit_power_off(
                    &app,
                    "power-off-skipped",
                    json!({ "id": scan_id, "reason": "unsaved" }),
                );
            }
            _ => {
                power_off_log(
                    &state.ctx,
                    "WARNING",
                    "scan did not finish regularly; the computer stays on",
                );
                emit_power_off(&app, "power-off-skipped", json!({ "id": scan_id }));
            }
        }
    }
    if action.starts_with("scanner.") || action.starts_with("updater.") {
        // A rejected duplicate leaves the running job alone; only work whose
        // core job is gone without a completion event leaves the tray.
        state.tray.reconcile(|id| state.ctx.job_running(id));
    }
    app.state::<Arc<StartupTrace>>()
        .note_response(&action, matches!(&result, Ok(Ok(_))));
    if let Some((operation_id, registration)) = progress_registration {
        state
            .scan_progress
            .lock()
            .expect("scan progress state poisoned")
            .finish(&operation_id, registration, |event| {
                let _ = app.emit("clamui-event", event);
            });
    }
    let value = result??;
    if action.starts_with("profiles.") {
        sync_profiles(&state.ctx, &state.tray);
    }
    Ok(value)
}

/// Arms or disarms "Shut down when the scan finishes" for one running scan.
/// Arming first asks logind whether this session may power off unattended,
/// so a refusal shows up now and not after a night of scanning.
#[tauri::command]
async fn power_off_after_scan(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
    quarantine: bool,
) -> Result<(), Refusal> {
    if id.is_empty() || id.len() > 128 {
        return Err(Refusal::NotRunning);
    }
    let id_label = sanitize_line(&id);
    let result = if enabled {
        match power_off::can_power_off().await {
            Ok(()) => state.power_off.set_plan(&id, Some(Plan { quarantine })),
            Err(refusal) => Err(refusal),
        }
    } else {
        state.power_off.set_plan(&id, None)
    };
    match &result {
        Ok(()) if enabled => power_off_log(
            &state.ctx,
            "INFO",
            &format!("shutdown armed for {id_label} (quarantine: {quarantine})"),
        ),
        Ok(()) => power_off_log(
            &state.ctx,
            "INFO",
            &format!("shutdown disarmed for {id_label}"),
        ),
        Err(refusal) => power_off_log(
            &state.ctx,
            "WARNING",
            &format!("shutdown for {id_label} refused: {refusal:?}"),
        ),
    }
    result
}

/// The dialog confirms that it shows this countdown and its cancel button.
/// The runtime counts down only after this.
#[tauri::command]
fn power_off_countdown_shown(state: State<'_, AppState>, generation: u64) -> bool {
    state.power_off.shown(generation)
}

/// Cancels the countdown the dialog shows. Returns whether it was still
/// running.
#[tauri::command]
fn cancel_power_off(state: State<'_, AppState>, generation: u64) -> bool {
    let cancelled = state.power_off.cancel(generation);
    if cancelled {
        power_off_log(&state.ctx, "INFO", "shutdown countdown cancelled");
    }
    cancelled
}

/// Device scans start in the core and never pass `request`, so the shutdown
/// learns about them from their events.
fn note_device_scan(power_off: &PowerOff, event: &str, data: &Value) {
    let Some(id) = data.get("id").and_then(Value::as_str) else {
        return;
    };
    match event {
        "device-scan-start" => power_off.device_scan_started(id),
        "device-scan-complete" => power_off.device_scan_finished(id),
        _ => {}
    }
}

fn power_off_log(ctx: &Context, level: &str, message: &str) {
    let _ = clamui_core::logs::write_debug(ctx, level, "power-off", message);
}

fn emit_power_off(app: &AppHandle, event: &str, data: Value) {
    let _ = app.emit("clamui-event", json!({ "event": event, "data": data }));
}

/// Moves the threats of a finished scan to quarantine, then counts down and
/// powers off unless the user cancels.
fn power_off_after(app: AppHandle, plan: Plan, generation: u64, result: Value) {
    thread::spawn(move || {
        let state = app.state::<AppState>();
        let (quarantined, quarantine_failed) = if plan.quarantine {
            quarantine_threats(&state.ctx, &result)
        } else {
            (0, 0)
        };
        let dry_run = power_off::dry_run();
        power_off_log(
            &state.ctx,
            "INFO",
            &format!(
                "scan finished; shutdown in {}s (quarantined {quarantined}, failed {quarantine_failed}, dry run: {dry_run})",
                power_off::COUNTDOWN_SECONDS
            ),
        );
        // Nobody could cancel a countdown in a window that cannot be shown.
        let outcome = if let Err(error) = reveal_window(&app) {
            state.power_off.cancel(generation);
            power_off_log(
                &state.ctx,
                "WARNING",
                &format!(
                    "window could not be shown: {}; the computer stays on",
                    sanitize_line(&error)
                ),
            );
            CountdownOutcome::NotShown
        } else {
            power_off::run_countdown(
                &state.power_off,
                generation,
                power_off::COUNTDOWN_SECONDS,
                |remaining| {
                    emit_power_off(
                        &app,
                        "power-off-countdown",
                        json!({
                            "generation": generation,
                            "remaining": remaining,
                            "total": power_off::COUNTDOWN_SECONDS,
                            "quarantined": quarantined,
                            "quarantine_failed": quarantine_failed,
                            "dry_run": dry_run,
                        }),
                    );
                },
                thread::sleep,
                || {
                    if dry_run {
                        Ok(None)
                    } else {
                        let manager = tauri::async_runtime::block_on(power_off::connect())?;
                        // Logged here, because writing the log can take a while
                        // and the countdown can still be cancelled now.
                        power_off_log(&state.ctx, "INFO", "requesting power-off from logind");
                        Ok(Some(manager))
                    }
                },
                |manager| match manager {
                    None => {
                        power_off_log(&state.ctx, "INFO", "dry run: would power off now");
                        Ok(())
                    }
                    Some(manager) => tauri::async_runtime::block_on(power_off::power_off(manager)),
                },
            )
        };
        match outcome {
            CountdownOutcome::Cancelled => emit_power_off(
                &app,
                "power-off-cancelled",
                json!({ "generation": generation }),
            ),
            CountdownOutcome::NotShown => {
                power_off_log(
                    &state.ctx,
                    "WARNING",
                    "the countdown was not shown; the computer stays on",
                );
                emit_power_off(
                    &app,
                    "power-off-not-shown",
                    json!({ "generation": generation }),
                );
            }
            CountdownOutcome::PoweredOff => emit_power_off(
                &app,
                "power-off-started",
                json!({ "generation": generation, "dry_run": dry_run }),
            ),
            CountdownOutcome::Failed(refusal) => {
                power_off_log(
                    &state.ctx,
                    "WARNING",
                    &format!("power-off refused: {refusal:?}"),
                );
                emit_power_off(
                    &app,
                    "power-off-failed",
                    json!({ "generation": generation, "error": refusal }),
                );
            }
        }
    });
}

/// Quarantines every ClamAV threat of a scan result; YARA-X rule matches stay
/// for review. Returns (moved, failed).
fn quarantine_threats(ctx: &Context, result: &Value) -> (u64, u64) {
    let mut moved = 0;
    let mut failed = 0;
    for threat in result
        .get("threat_details")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|threat| !clamui_core::scanner::is_rule_match(threat))
    {
        let (Some(path), Some(threat_name)) = (
            threat.get("file_path").and_then(Value::as_str),
            threat.get("threat_name").and_then(Value::as_str),
        ) else {
            failed += 1;
            continue;
        };
        let response = dispatch(
            ctx,
            "quarantine.quarantine",
            json!({ "path": path, "threat_name": threat_name }),
        );
        match response {
            Ok(value) if value.get("status").and_then(Value::as_str) == Some("success") => {
                moved += 1;
            }
            _ => failed += 1,
        }
    }
    (moved, failed)
}

#[tauri::command]
async fn choose_paths(
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    options: ChoosePathsOptions,
) -> Result<ChosenPaths, String> {
    let _operation = state.active_jobs.register("native.choose_paths".into())?;
    let ChoosePathsOptions {
        title,
        multiple,
        directory,
        filters,
        clamav_config,
    } = options;
    // Picking a ClamAV configuration lets the config actions read and write the
    // file, so that dialog always picks one file under a title ClamUI sets.
    let clamav_config = clamav_config == Some(true);
    let directory = !clamav_config && directory.unwrap_or(false);
    let multiple = !clamav_config && multiple.unwrap_or(true);
    let title = if clamav_config {
        Some(translate(&state.ctx, "Select a .conf configuration file."))
    } else {
        title
    };
    let title = title.unwrap_or_else(|| {
        if directory {
            translate(&state.ctx, "Add Folders")
        } else {
            translate(&state.ctx, "Add Files")
        }
    });
    let mut dialog = rfd::FileDialog::new().set_parent(&window).set_title(title);
    for filter in filters.unwrap_or_default() {
        dialog = dialog.add_filter(filter.name, &filter.extensions);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = match (directory, multiple) {
            (true, true) => dialog.pick_folders().unwrap_or_default(),
            (true, false) => dialog.pick_folder().into_iter().collect(),
            (false, true) => dialog.pick_files().unwrap_or_default(),
            (false, false) => dialog.pick_file().into_iter().collect(),
        };
        if clamav_config {
            clamui_core::config::remember_chosen_paths(
                paths.iter().map(std::path::PathBuf::as_path),
            );
        }
        Ok(ChosenPaths {
            paths: paths.into_iter().map(|path| path_to_wire(&path)).collect(),
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn save_export(
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    content: String,
    default_name: String,
    filters: Option<Vec<crate::model::FileFilter>>,
    encoding: Option<String>,
) -> Result<SavedExport, String> {
    let _operation = state.active_jobs.register("native.save_export".into())?;
    if Path::new(&default_name).components().count() != 1 || default_name.is_empty() {
        return Err("default export name must be a filename".into());
    }
    let bytes = match encoding.as_deref().unwrap_or("utf8") {
        "utf8" => content.into_bytes(),
        "base64" => STANDARD
            .decode(content)
            .map_err(|_| "invalid base64 export payload".to_owned())?,
        _ => return Err("unsupported export encoding".into()),
    };
    let mut dialog = rfd::FileDialog::new()
        .set_parent(&window)
        .set_title(translate(&state.ctx, "Export"))
        .set_file_name(&default_name);
    for filter in filters.unwrap_or_default() {
        dialog = dialog.add_filter(filter.name, &filter.extensions);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let Some(destination) = dialog.save_file() else {
            return Ok(SavedExport {
                saved: false,
                path: None,
            });
        };
        std::fs::write(&destination, bytes)
            .map_err(|error| format!("failed to save export: {error}"))?;
        Ok(SavedExport {
            saved: true,
            path: Some(path_to_wire(&destination)),
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn copy_text(app: AppHandle, text: String) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        // Arboard needs Wayland data-control or an X11 fallback. GNOME Flatpak
        // sessions may expose neither; GTK already owns a usable display and
        // uses the normal Wayland selection protocol. GTK must run on its thread.
        let (sender, mut receiver) = tauri::async_runtime::channel(1);
        let clipboard_app = app.clone();
        app.run_on_main_thread(move || {
            let state = clipboard_app.state::<AppState>();
            // Register only while executing: shutdown waits for active jobs on
            // this thread and must never wait for work queued behind itself.
            let result = state
                .active_jobs
                .register("native.copy_text".into())
                .and_then(|_operation| crate::clipboard::write_text(&text));
            let _ = sender.try_send(result);
        })
        .map_err(|error| error.to_string())?;
        receiver
            .recv()
            .await
            .ok_or_else(|| "clipboard operation did not complete".to_owned())?
    }
    #[cfg(not(target_os = "linux"))]
    {
        let state_app = app.clone();
        let state = state_app.state::<AppState>();
        let _operation = state.active_jobs.register("native.copy_text".into())?;
        tauri::async_runtime::spawn_blocking(move || {
            app.clipboard()
                .write_text(text)
                .map_err(|error| error.to_string())
        })
        .await
        .map_err(|error| error.to_string())?
    }
}

/// Opens a validated URL or path with the desktop's default handler. Inside
/// the classic snap the handler is a host program, so it is started through
/// the host-command environment that drops the snap's library and GTK paths.
fn open_with_desktop(target: &std::ffi::OsStr) -> Result<(), String> {
    if !clamui_core::common::is_snap() {
        return open::that(target).map_err(|error| error.to_string());
    }
    let status = clamui_core::common::host_app_command("xdg-open", &[])
        .arg(target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("xdg-open failed with {status}"))
    }
}

#[tauri::command]
async fn open_external(state: State<'_, AppState>, url: String) -> Result<(), String> {
    let _operation = state.active_jobs.register("native.open_external".into())?;
    let url = is_safe_external_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        open_with_desktop(std::ffi::OsStr::new(url.as_str()))
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn open_path(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let _operation = state.active_jobs.register("native.open_path".into())?;
    let path = openable_path(&state.ctx.paths, &path_from_wire(&path)?)?;
    tauri::async_runtime::spawn_blocking(move || open_with_desktop(path.as_os_str()))
        .await
        .map_err(|error| error.to_string())?
}

/// Returns ClamUI's own spelling of the requested location, so the type check and
/// the desktop handler see the same path, never a variant such as a trailing slash
/// that would follow a symlink.
fn openable_path(paths: &clamui_core::Paths, requested: &Path) -> Result<PathBuf, String> {
    let path = openable_paths(paths)
        .into_iter()
        .find(|allowed| allowed.as_path() == requested)
        .ok_or_else(|| "requested path cannot be opened from ClamUI".to_owned())?;
    let metadata =
        std::fs::symlink_metadata(&path).map_err(|_| "requested path does not exist".to_owned())?;
    if !metadata.file_type().is_file() && !metadata.file_type().is_dir() {
        return Err("requested path is not a regular file or directory".into());
    }
    Ok(path)
}

/// The only places the interface opens in the desktop handler: the themes folder,
/// the custom stylesheet and its folder, and the debug log folder.
fn openable_paths(paths: &clamui_core::Paths) -> [PathBuf; 4] {
    [
        clamui_core::appearance::themes_dir(paths),
        clamui_core::appearance::custom_css_path(paths),
        paths.config_dir.clone(),
        clamui_core::logs::debug_log_dir(paths),
    ]
}

#[tauri::command]
fn app_close(
    app: AppHandle,
    choice: Option<String>,
    prompt: Option<PromptId>,
    remember: Option<bool>,
) -> Result<CloseResult, String> {
    request_close(&app, choice.as_deref(), prompt, remember.unwrap_or(false))
}

fn request_close(
    app: &AppHandle,
    requested: Option<&str>,
    prompt: Option<PromptId>,
    remember: bool,
) -> Result<CloseResult, String> {
    let answer = || prompt.ok_or_else(|| "this close answer needs its prompt".to_owned());
    let event = match requested {
        None => CloseEvent::Window,
        Some("quit-request") => CloseEvent::Quit,
        Some("confirm") => CloseEvent::Confirm(answer()?),
        Some("dismiss") => CloseEvent::Dismiss(answer()?),
        Some("abort") => CloseEvent::Abort(answer()?),
        Some(choice @ ("minimize" | "quit")) => CloseEvent::Choice(choice, answer()?),
        Some(_) => return Err("invalid close choice".into()),
    };
    let effect = close_step(app, event, remember)?;
    Ok(CloseResult {
        action: match effect {
            CloseEffect::Prompt { .. } => "prompt",
            CloseEffect::Hide => "hide",
            CloseEffect::Quit => "quit",
            CloseEffect::Confirmed { .. } | CloseEffect::Wait => "wait",
            CloseEffect::Stale => "stale",
            CloseEffect::Expired | CloseEffect::Nothing => "none",
        }
        .into(),
    })
}

/// Moves the close state one step and carries out what that step decided.
/// The step runs under the state's lock, so two close requests, or a close
/// request and a scan's end, cannot interleave.
fn close_transition(app: &AppHandle, event: CloseEvent<'_>) -> Result<CloseEffect, String> {
    close_step(app, event, false)
}

/// `close_transition`, and with `remember` a choice is saved as the close
/// behaviour, but only if it answers the open prompt. The check, the save and
/// the step share one lock, and the save comes before a quit ends the
/// process; a failed save leaves the prompt open.
fn close_step(
    app: &AppHandle,
    event: CloseEvent<'_>,
    remember: bool,
) -> Result<CloseEffect, String> {
    let state = app.state::<AppState>();
    // Unreadable settings fall back to the defaults, so a scan's end or a
    // deadline still moves the close state.
    let settings = state.ctx.settings().unwrap_or(Value::Null);
    let effect = {
        let mut machine = state.close_state.lock().expect("close state poisoned");
        if let (true, CloseEvent::Choice(choice, id)) = (remember, event) {
            if machine.is_open(id) {
                state
                    .ctx
                    .update_settings(json!({ "close_behavior": choice }))?;
            }
        }
        machine.step(
            event,
            CloseContext {
                scan_active: state.scan_active(),
                tray_available: state.tray.available(),
                configured: settings.get("close_behavior").and_then(Value::as_str),
            },
        )?
    };
    match effect {
        CloseEffect::Hide => {
            if let Some(window) = app.get_webview_window("main") {
                window.hide().map_err(|error| error.to_string())?;
            }
            persist_window_state_later(app);
        }
        CloseEffect::Quit => app.exit(0),
        CloseEffect::Prompt { intent, id } => {
            if intent == CloseIntent::Quit {
                // The window may be hidden in the tray.
                let _ = reveal_window(app);
            }
            let intent = match intent {
                CloseIntent::Close => "close",
                CloseIntent::Quit => "quit",
            };
            app.emit(
                "clamui-event",
                json!({ "event": "close-requested", "data": { "scan_active": state.scan_active(), "tray_available": state.tray.available(), "intent": intent, "prompt": id, "request": if event == CloseEvent::Quit { "quit" } else { "window" } } }),
            )
            .map_err(|error| error.to_string())?;
        }
        CloseEffect::Confirmed { id, until } => {
            let app = app.clone();
            std::thread::spawn(move || {
                // A late report changes nothing: a scan's end checks `until`
                // itself.
                std::thread::sleep(until.saturating_duration_since(std::time::Instant::now()));
                let _ = close_transition(&app, CloseEvent::Expire(id));
            });
        }
        CloseEffect::Expired => {
            app.emit(
                "clamui-event",
                json!({ "event": "close-expired", "data": {} }),
            )
            .map_err(|error| error.to_string())?;
        }
        CloseEffect::Wait | CloseEffect::Stale | CloseEffect::Nothing => {}
    }
    Ok(effect)
}

/// Quit from the tray: asks first while a scan runs, otherwise quits at once.
fn request_tray_quit(app: &AppHandle) {
    let _ = close_transition(app, CloseEvent::Quit);
}

/// Tells the close state that a scan request returned, once its job is gone.
struct ScanEndNotice(Option<AppHandle>);

impl Drop for ScanEndNotice {
    fn drop(&mut self) {
        if let Some(app) = self.0.take() {
            let _ = close_transition(&app, CloseEvent::ScanEnded);
        }
    }
}

/// Starts a fresh instance and exits through the normal shutdown path once the
/// replacement frontend has mounted and this instance accepts it. The
/// replacement waits for this process to exit before claiming the
/// single-instance name. If the startup fails, this process accepts jobs again.
#[tauri::command]
async fn app_restart(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.active_jobs.begin_restart()?;
    let app_for_work = app.clone();
    let started = tauri::async_runtime::spawn_blocking(move || {
        let state = app_for_work.state::<AppState>();
        state
            .active_jobs
            .wait_until_restart_idle(RESTART_DRAIN_TIMEOUT)?;
        // The replacement reads the window state before this process exits.
        persist_window_state(&state);
        let launch = restart::Install::detect()?.launch(&restart::new_ready_token());
        restart::start(&launch)
    })
    .await
    .map_err(|error| format!("restart task failed: {error}"))
    .and_then(|result| result);
    if let Err(error) = started {
        state.active_jobs.cancel_restart();
        let _ = clamui_core::logs::write_debug(
            &state.ctx,
            "WARNING",
            "native-runtime",
            &format!("restart failed: {error}"),
        );
        return Err(error);
    }
    let _ = clamui_core::logs::write_debug(
        &state.ctx,
        "INFO",
        "native-runtime",
        "restart requested; new instance confirmed its start",
    );
    app.exit(0);
    Ok(())
}

/// How long `startup_state` may still wait for the accent portal, given the
/// time `remaining` until the reveal timeout (the full timeout before it runs).
fn startup_accent_wait(remaining: Option<Duration>) -> Duration {
    remaining
        .unwrap_or(STARTUP_REVEAL_TIMEOUT)
        .saturating_sub(STARTUP_RENDER_MARGIN)
}

#[tauri::command]
async fn startup_state(app: AppHandle) -> StartupState {
    let state = app.state::<AppState>();
    if state.startup_reveal_pending.load(Ordering::Acquire) {
        app.state::<crate::accent_color::AccentColor>()
            .wait_settled(startup_accent_wait(
                state
                    .reveal_deadline
                    .get()
                    .map(|deadline| deadline.saturating_duration_since(Instant::now())),
            ))
            .await;
    }
    let mut startup = state
        .initial
        .lock()
        .expect("startup state poisoned")
        .clone();
    startup.tray_available = state.tray.available();
    startup.active_jobs = state.active_jobs.snapshot();
    startup.accent = app.state::<crate::accent_color::AccentColor>().current();
    startup.system_titlebar = state.active_system_titlebar.load(Ordering::SeqCst);
    startup.system_titlebar_default = state.titlebar_default;
    startup
}

fn current_system_titlebar(state: &AppState) -> bool {
    let settings = state.ctx.settings().unwrap_or(Value::Null);
    window_chrome::use_system_titlebar(&settings, state.titlebar_default)
}

/// Opens the window manager's menu (move, resize, always on top, ...) for a
/// secondary click on an empty part of ClamUI's headerbar. `x` and `y` are
/// the click position as fractions of the viewport's width and height.
#[tauri::command]
fn show_window_menu(app: AppHandle, x: f64, y: f64) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let Some(window) = app.get_webview_window("main") else {
            return Ok(());
        };
        let ctx = &app.state::<AppState>().ctx;
        let labels = window_chrome::MenuLabels {
            minimize: translate(ctx, "Minimize"),
            maximize: translate(ctx, "Maximize"),
            restore: translate(ctx, "Restore"),
            close: translate(ctx, "Close"),
        };
        let target = window.clone();
        window
            .run_on_main_thread(move || window_chrome::show_window_menu(&target, labels, x, y))
            .map_err(|error| error.to_string())?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (app, x, y);
    Ok(())
}

fn install_notification_actions(app: &AppHandle, ctx: &Context) {
    let open = translate(ctx, "Open");
    let action_types = ["show-scan", "show-update", "show-audit"]
        .into_iter()
        .map(|action| {
            ActionType::builder(action)
                .actions(vec![Action::builder(action, open.clone()).build()])
                .build()
        })
        .collect();
    let _ = app.notification().register_action_types(action_types);
    let handle = app.clone();
    let _ = app.notification().on_action(move |performed| {
        let action = match performed.action_id() {
            "show-scan" | "show-update" | "show-audit" => Some(performed.action_id().to_owned()),
            "tap" => performed
                .notification()
                .and_then(|notification| notification.extra().get("clamui-action"))
                .and_then(Value::as_str)
                .filter(|action| matches!(*action, "show-scan" | "show-update" | "show-audit"))
                .map(ToOwned::to_owned),
            _ => None,
        };
        let Some(action) = action else {
            return;
        };
        let identity = performed
            .notification()
            .and_then(|notification| notification.extra().get("clamui-identity"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let _ = show_window(&handle);
        let _ = handle.emit(
            "clamui-event",
            json!({ "event": "notification-activated", "data": { "action": action, "identity": identity } }),
        );
    });
}

fn forwarded_instance_args(args: Vec<String>) -> Vec<String> {
    args.into_iter().skip(1).collect()
}

/// What a second start asks of the running instance. A second start brings
/// the window up and opens its targets; the login autostart entry finding
/// ClamUI already running changes nothing.
#[derive(Debug, PartialEq)]
enum SecondStart {
    Show,
    Open(Targets),
    Ignore,
}

fn second_start(args: Vec<String>, cwd: &Path) -> SecondStart {
    match parse_startup_targets(&forwarded_instance_args(args), cwd) {
        Ok(targets) if !targets.paths.is_empty() => SecondStart::Open(targets),
        Ok(targets) if targets.autostart => SecondStart::Ignore,
        _ => SecondStart::Show,
    }
}

#[derive(Debug, Default, PartialEq)]
struct Targets {
    paths: Vec<String>,
    virustotal: bool,
    /// Launched by the login autostart entry ([`AUTOSTART_ARGUMENT`]).
    autostart: bool,
}

fn parse_startup_targets(args: &[String], cwd: &Path) -> Result<Targets, String> {
    let mut targets = Targets::default();
    let mut positional_only = false;
    for (index, argument) in args.iter().enumerate() {
        if !positional_only && argument == "--virustotal" {
            targets.virustotal = true;
            continue;
        }
        if !positional_only && argument == AUTOSTART_ARGUMENT {
            targets.autostart = true;
            continue;
        }
        if !positional_only && (argument == "--" || (index == 0 && argument == "--open")) {
            positional_only = true;
            continue;
        }
        if !positional_only && argument.starts_with('-') {
            continue;
        }
        targets
            .paths
            .push(path_to_wire(&decode_open_target(argument, cwd)?));
    }
    Ok(targets)
}

fn allow_navigation(url: &url::Url) -> bool {
    let production_origin =
        (url.scheme() == "tauri" && url.host_str() == Some("localhost") && url.port().is_none())
            || (url.scheme() == "http"
                && url.host_str() == Some("tauri.localhost")
                && matches!(url.port(), None | Some(80)));
    let development_origin = cfg!(debug_assertions)
        && url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(1420);
    production_origin || development_origin
}

/// Keeps the tray's busy icon static when the desktop turns animations off.
#[cfg(target_os = "linux")]
fn follow_animation_setting(tray: Arc<TrayController>) {
    let Some(settings) = gtk::Settings::default() else {
        return;
    };
    tray.set_animations(settings.is_gtk_enable_animations());
    settings.connect_gtk_enable_animations_notify(move |settings| {
        tray.set_animations(settings.is_gtk_enable_animations());
    });
}

fn sync_profiles(ctx: &Context, tray: &TrayController) {
    let Ok(value) = dispatch(ctx, "profiles.list", json!({})) else {
        return;
    };
    let profiles = value
        .get("profiles")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| value.as_array().cloned())
        .unwrap_or_default();
    tray.update_profiles(profiles);
}

/// Hides the main window to the tray for a start minimized; returns whether
/// it did.
fn apply_start_minimize(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    if state.tray.available() && state.start_minimized_pending.swap(false, Ordering::AcqRel) {
        // The window stays in the tray, so it is not revealed later either.
        state.startup_reveal_pending.store(false, Ordering::Release);
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.hide();
        }
        return true;
    }
    false
}

/// Shows the hidden main window once at startup: when the frontend has
/// rendered, when it reports a startup failure, or after
/// [`STARTUP_REVEAL_TIMEOUT`]. A start minimized to an available tray stays
/// hidden.
fn reveal_startup_window(app: &AppHandle) {
    let state = app.state::<AppState>();
    if !state.startup_reveal_pending.swap(false, Ordering::AcqRel) {
        return;
    }
    if apply_start_minimize(app) {
        return;
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
    }
}

/// Saves the main window's size and maximized state when they changed.
fn persist_window_state(state: &AppState) {
    if let Err(error) = state
        .window_state
        .save_if_changed(&state.ctx.paths.config_dir)
    {
        let _ = clamui_core::logs::write_debug(
            &state.ctx,
            "WARNING",
            "native-runtime",
            &format!("window state was not saved: {error}"),
        );
    }
}

/// [`persist_window_state`] off the UI thread, for a window going to the tray.
fn persist_window_state_later(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || persist_window_state(&app.state::<AppState>()));
}

fn show_window(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    state
        .start_minimized_pending
        .store(false, Ordering::Release);
    state.startup_reveal_pending.store(false, Ordering::Release);
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "main window is unavailable".to_owned())?;
    window.show().map_err(|error| error.to_string())?;
    // A second launch or the tray must also bring back a minimized window.
    window.unminimize().map_err(|error| error.to_string())?;
    window.set_focus().map_err(|error| error.to_string())
}

/// Brings the window up for the shutdown countdown, also from minimized.
/// Focus is only a wish: Wayland may refuse it while the window shows.
fn reveal_window(app: &AppHandle) -> Result<(), String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "main window is unavailable".to_owned())?;
    if show_window(app).is_err() {
        // Shown without focus is enough; only a failed show is an error.
        window.show().map_err(|error| error.to_string())?;
    }
    window.unminimize().map_err(|error| error.to_string())
}

fn toggle_window(app: &AppHandle) {
    app.state::<AppState>()
        .start_minimized_pending
        .store(false, Ordering::Release);
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible().unwrap_or(true) {
            let _ = window.hide();
            persist_window_state_later(app);
        } else {
            let _ = show_window(app);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_theme_stylesheet_and_log_locations_can_be_opened() {
        let paths = clamui_core::Paths {
            home: PathBuf::from("/home/user"),
            config_dir: PathBuf::from("/home/user/.config/clamui"),
            data_dir: PathBuf::from("/home/user/.local/share/clamui"),
        };
        let openable = openable_paths(&paths);
        for allowed in [
            "/home/user/.config/clamui",
            "/home/user/.config/clamui/themes",
            "/home/user/.config/clamui/custom.css",
            "/home/user/.local/share/clamui/debug",
        ] {
            assert!(openable.contains(&PathBuf::from(allowed)), "{allowed}");
        }
        for refused in [
            "/home/user",
            "/home/user/.config",
            "/home/user/.config/clamui/settings.json",
            "/home/user/.config/clamui/themes/../settings.json",
            "/home/user/.local/share/clamui",
            "/home/user/.local/share/clamui/debug/clamui.log",
            "/etc/passwd",
        ] {
            assert!(!openable.contains(&PathBuf::from(refused)), "{refused}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_path_uses_the_allowlisted_spelling_and_refuses_symlinks() {
        let directory = tempfile::tempdir().expect("tempdir");
        let paths = clamui_core::Paths {
            home: directory.path().join("home"),
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
        };
        let themes = clamui_core::appearance::themes_dir(&paths);
        std::fs::create_dir_all(&themes).expect("themes");
        let mut with_slash = themes.clone().into_os_string();
        with_slash.push("/");
        assert_eq!(
            openable_path(&paths, Path::new(&with_slash)).expect("themes folder"),
            themes
        );
        assert!(openable_path(&paths, &clamui_core::appearance::custom_css_path(&paths)).is_err());

        let elsewhere = directory.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("target");
        let debug = clamui_core::logs::debug_log_dir(&paths);
        std::fs::create_dir_all(debug.parent().expect("data dir")).expect("data dir");
        std::os::unix::fs::symlink(&elsewhere, &debug).expect("symlink");
        let mut debug_with_slash = debug.clone().into_os_string();
        debug_with_slash.push("/");
        for requested in [debug.as_os_str(), debug_with_slash.as_os_str()] {
            assert!(
                openable_path(&paths, Path::new(requested)).is_err(),
                "{requested:?}"
            );
        }
    }

    #[test]
    fn device_scan_events_reach_the_shutdown() {
        let power_off = PowerOff::default();
        let clean = json!({ "status": "clean" });
        let finish = |power_off: &PowerOff| {
            power_off.scan_started("scan");
            power_off.set_plan("scan", Some(Plan::default())).unwrap();
            power_off.scan_finished("scan", Some(&clean))
        };
        let data = json!({ "id": "device" });
        note_device_scan(&power_off, "device-scan-start", &data);
        note_device_scan(&power_off, "scan-complete", &data);
        assert_eq!(finish(&power_off), Finished::Busy);
        note_device_scan(&power_off, "device-scan-complete", &data);
        assert!(matches!(finish(&power_off), Finished::PowerOff { .. }));
    }

    #[test]
    fn the_accent_wait_ends_before_the_reveal_timeout() {
        assert_eq!(
            startup_accent_wait(None),
            STARTUP_REVEAL_TIMEOUT - STARTUP_RENDER_MARGIN
        );
        assert_eq!(
            startup_accent_wait(Some(Duration::from_secs(3))),
            Duration::from_secs(3) - STARTUP_RENDER_MARGIN
        );
        assert_eq!(startup_accent_wait(Some(Duration::ZERO)), Duration::ZERO);
    }

    /// Every invoke handler needs an entry in the app manifest and an allow
    /// permission for the main window, or Tauri rejects the call at runtime.
    #[test]
    fn every_command_is_in_the_manifest_and_the_main_capability() {
        let source = include_str!("runtime.rs");
        let start = source.find("generate_handler![").unwrap() + "generate_handler![".len();
        let end = start + source[start..].find(']').unwrap();
        let handlers: Vec<&str> = source[start..end]
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        assert!(handlers.contains(&"show_window_menu"));

        let manifest = include_str!("../build.rs");
        let capability: Value =
            serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
        let permissions = capability["permissions"].as_array().unwrap();
        for handler in handlers {
            assert!(
                manifest.contains(&format!("\"{handler}\"")),
                "{handler} missing from build.rs"
            );
            let permission = format!("allow-{}", handler.replace('_', "-"));
            assert!(
                permissions.iter().any(|entry| entry == permission.as_str()),
                "{permission} missing from capabilities/main.json"
            );
        }
    }

    #[test]
    fn startup_arguments_keep_every_clamav_target() {
        let parsed =
            parse_startup_targets(&["/a".into(), "file:///b%20c".into()], Path::new("/")).unwrap();
        assert_eq!(parsed.paths, vec!["/a", "/b c"]);
        assert!(!parsed.virustotal);
    }

    #[test]
    fn second_start_without_arguments_shows_the_window() {
        assert_eq!(
            second_start(vec!["clamui".into()], Path::new("/")),
            SecondStart::Show
        );
        assert_eq!(
            second_start(vec!["clamui".into(), "--virustotal".into()], Path::new("/")),
            SecondStart::Show
        );
        assert_eq!(
            second_start(vec!["clamui".into(), "/a".into()], Path::new("/")),
            SecondStart::Open(Targets {
                paths: vec!["/a".into()],
                virustotal: false,
                autostart: false,
            })
        );
    }

    #[test]
    fn autostart_launches_are_flagged_and_leave_a_running_instance_alone() {
        let parsed = parse_startup_targets(&[AUTOSTART_ARGUMENT.into()], Path::new("/")).unwrap();
        assert!(parsed.autostart);
        assert!(parsed.paths.is_empty());
        assert_eq!(
            second_start(
                vec!["clamui".into(), AUTOSTART_ARGUMENT.into()],
                Path::new("/")
            ),
            SecondStart::Ignore
        );
        // Targets still open, and after "--" the flag is a file name.
        assert!(matches!(
            second_start(
                vec!["clamui".into(), AUTOSTART_ARGUMENT.into(), "/a".into()],
                Path::new("/")
            ),
            SecondStart::Open(_)
        ));
        let literal = parse_startup_targets(
            &["--".into(), AUTOSTART_ARGUMENT.into()],
            Path::new("/owned"),
        )
        .unwrap();
        assert!(!literal.autostart);
        assert_eq!(literal.paths, vec!["/owned/--autostart"]);
    }

    #[test]
    fn virustotal_flag_is_separate_from_targets() {
        let parsed = parse_startup_targets(
            &["--virustotal".into(), "/a".into(), "/b".into()],
            Path::new("/"),
        )
        .unwrap();
        assert!(parsed.virustotal);
        assert_eq!(parsed.paths, vec!["/a", "/b"]);
    }

    #[test]
    fn explicit_gui_paths_preserve_subcommand_and_flag_like_filenames() {
        for marker in ["--open", "--"] {
            let parsed = parse_startup_targets(
                &[
                    marker.into(),
                    "scan".into(),
                    "--virustotal".into(),
                    "--".into(),
                ],
                Path::new("/owned"),
            )
            .unwrap();
            assert!(!parsed.virustotal);
            assert_eq!(
                parsed.paths,
                vec!["/owned/scan", "/owned/--virustotal", "/owned/--"]
            );
        }
    }

    #[test]
    fn non_utf8_file_uri_stays_lossless_at_the_frontend_boundary() {
        let parsed = parse_startup_targets(&["file:///tmp/%FF".into()], Path::new("/")).unwrap();
        assert_eq!(parsed.paths, vec!["file:///tmp/%FF"]);
    }

    #[test]
    fn concurrent_same_action_workers_remain_active_until_each_finishes() {
        let jobs = RunningJobs {
            entries: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            accepting: AtomicBool::new(true),
            idle: Condvar::new(),
        };
        let first = jobs.register("scanner.scan".into()).unwrap();
        let second = jobs.register("scanner.scan".into()).unwrap();
        drop(first);
        assert!(jobs.scan_active());
        assert_eq!(jobs.snapshot().len(), 1);
        drop(second);
        assert!(!jobs.scan_active());
    }

    fn jobs() -> RunningJobs {
        RunningJobs {
            entries: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            accepting: AtomicBool::new(true),
            idle: Condvar::new(),
        }
    }

    #[test]
    fn restart_is_refused_while_a_job_the_shutdown_cannot_end_runs() {
        for (action, reason) in [
            ("scanner.scan", restart::SCAN_ACTIVE),
            ("updater.update", restart::UPDATE_ACTIVE),
            ("privileged.install", restart::HELPER_INSTALL_ACTIVE),
        ] {
            let jobs = jobs();
            let job = jobs.register(action.into()).unwrap();
            assert_eq!(jobs.begin_restart(), Err(reason.to_owned()), "{action}");
            // A refused restart leaves the app working normally.
            drop(jobs.register("settings.get".into()).expect(action));
            drop(job);
            assert_eq!(jobs.begin_restart(), Ok(()), "{action}");
        }
    }

    #[test]
    fn a_restart_waits_until_other_jobs_finish() {
        let jobs = jobs();
        let status = jobs.register("updater.status".into()).unwrap();
        let lookup = jobs.register("virustotal.scan".into()).unwrap();
        jobs.begin_restart().unwrap();
        drop(status);
        std::thread::scope(|scope| {
            scope.spawn(move || drop(lookup));
            assert_eq!(jobs.wait_until_restart_idle(Duration::from_secs(2)), Ok(()));
        });
    }

    #[test]
    fn a_slow_job_expires_the_drain_without_leaving_the_app_frozen() {
        let jobs = jobs();
        let lookup = jobs.register("virustotal.scan".into()).unwrap();
        jobs.begin_restart().unwrap();
        assert_eq!(
            jobs.wait_until_restart_idle(Duration::from_millis(10)),
            Err(restart::JOBS_ACTIVE.into())
        );
        jobs.cancel_restart();
        drop(jobs.register("settings.get".into()).unwrap());
        drop(lookup);
        jobs.begin_restart().unwrap();
        assert_eq!(jobs.wait_until_restart_idle(Duration::ZERO), Ok(()));
    }

    #[test]
    fn an_accepted_restart_takes_no_new_jobs_until_it_is_cancelled() {
        let jobs = jobs();
        assert_eq!(jobs.begin_restart(), Ok(()));
        assert!(jobs.register("scanner.scan".into()).is_err());
        assert!(jobs.register("updater.update".into()).is_err());
        assert!(
            jobs.begin_restart().is_err(),
            "a second restart must not start"
        );
        jobs.cancel_restart();
        drop(jobs.register("scanner.scan".into()).unwrap());
    }

    #[test]
    fn no_blocking_job_starts_between_the_check_and_the_restart() {
        let jobs = Arc::new(jobs());
        for _ in 0..200 {
            jobs.cancel_restart();
            let racer = {
                let jobs = Arc::clone(&jobs);
                std::thread::spawn(move || {
                    jobs.register("scanner.scan".into())
                        .map(std::mem::forget)
                        .is_ok()
                })
            };
            let restart = jobs.begin_restart();
            let registered = racer.join().unwrap();
            // Either the scan got in first and refused the restart, or the
            // restart won and the scan was turned away; never both.
            assert_ne!(restart.is_ok(), registered, "{restart:?} {registered}");
            jobs.entries.lock().unwrap().clear();
        }
    }
}
