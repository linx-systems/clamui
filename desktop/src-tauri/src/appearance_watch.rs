use clamui_core::{appearance, common::Context};
use serde_json::json;
use std::{thread, time::Duration};
use tauri::{AppHandle, Emitter};

/// How often custom.css and the themes folder are checked for changes. A stat
/// per file once a second costs nothing and needs no file watcher dependency.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Emits `appearance-files-changed` when custom.css or a theme file changes,
/// so the window reloads them live. Off with `CLAMUI_NO_CUSTOM_CSS`.
pub(crate) fn init(app: AppHandle, ctx: Context) {
    if appearance::disabled_by_environment() {
        return;
    }
    let paths = ctx.paths.clone();
    let spawned = thread::Builder::new()
        .name("clamui-appearance-watch".into())
        .spawn(move || {
            let mut last = appearance::fingerprint(&paths);
            loop {
                thread::sleep(POLL_INTERVAL);
                let current = appearance::fingerprint(&paths);
                if current != last {
                    last = current;
                    let _ = app.emit(
                        "clamui-event",
                        json!({ "event": "appearance-files-changed", "data": null }),
                    );
                }
            }
        });
    if let Err(error) = spawned {
        let _ = clamui_core::logs::write_debug(
            &ctx,
            "WARNING",
            "native-runtime",
            &format!("stylesheet watcher could not start: {error}"),
        );
    }
}
