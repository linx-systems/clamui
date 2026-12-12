fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "request",
            "choose_paths",
            "save_export",
            "copy_text",
            "open_external",
            "open_path",
            "app_close",
            "app_restart",
            "startup_state",
            "frontend_ready",
            "frontend_report",
            "show_window_menu",
            "power_off_after_scan",
            "power_off_countdown_shown",
            "cancel_power_off",
        ]),
    ))
    .expect("failed to generate Tauri command bindings");
}
