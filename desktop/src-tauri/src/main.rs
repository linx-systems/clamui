mod accent_color;
mod appearance_watch;
#[cfg(target_os = "linux")]
mod clipboard;
mod model;
mod notifications;
mod policy;
mod power_off;
mod restart;
mod runtime;
mod scan_progress;
mod startup_trace;
mod tray;
mod window_chrome;
mod window_state;

use clamui_core::common::path_to_wire;
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::{Path, PathBuf},
};

const NORMALIZED_GUI_ARGS: &str = "CLAMUI_NORMALIZED_GUI_ARGS";

fn main() {
    // Set only in an AppImage: the directory its WebKitGTK has to run from.
    let bundle_dir = clamui_core::common::restore_launch_cwd();
    let mut raw = env::args_os();
    let executable = PathBuf::from(raw.next().unwrap_or_else(|| OsString::from("clamui")));
    let raw_args: Vec<OsString> = raw.collect();
    let name = executable
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("clamui");

    let exit_code = match name {
        "clamui-apply-preferences" => unicode_args(&raw_args)
            .map(|args| clamui_core::privileged::run_helper(&args))
            .unwrap_or_else(report_non_unicode_cli_argument),
        "clamui-scheduled-scan" => unicode_args(&raw_args)
            .map(|args| clamui_core::scheduler::run_scheduled(&args))
            .unwrap_or_else(report_non_unicode_cli_argument),
        _ => route_main(&executable, &raw_args, bundle_dir),
    };
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn route_main(executable: &Path, raw_args: &[OsString], bundle_dir: Option<PathBuf>) -> i32 {
    if raw_args
        .first()
        .is_some_and(|arg| arg == "--scheduled-scan")
    {
        return unicode_args(&raw_args[1..])
            .map(|args| clamui_core::scheduler::run_scheduled(&args))
            .unwrap_or_else(report_non_unicode_cli_argument);
    }
    if clamui_core::cli::is_cli(raw_args) {
        return clamui_core::cli::run_os(raw_args);
    }
    match unicode_args(raw_args) {
        Ok(args) => run_gui(args, bundle_dir),
        Err(()) => normalize_and_reexec_gui(executable, raw_args, bundle_dir.as_deref()),
    }
}

fn run_gui(args: Vec<String>, bundle_dir: Option<PathBuf>) -> i32 {
    // Core reports this optional metadata in platform.system_info without
    // importing Tauri into the headless library.
    env::set_var("CLAMUI_TAURI_VERSION", "2");
    match runtime::run(args, bundle_dir) {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(io::stderr(), "ClamUI could not start: {error}");
            1
        }
    }
}

fn unicode_args(raw_args: &[OsString]) -> Result<Vec<String>, ()> {
    raw_args
        .iter()
        .map(|argument| argument.to_str().map(str::to_owned).ok_or(()))
        .collect()
}

fn report_non_unicode_cli_argument(_: ()) -> i32 {
    let _ = writeln!(
        io::stderr(),
        "ClamUI CLI arguments must be valid Unicode; use the GUI file-selection route for arbitrary filesystem names."
    );
    2
}

#[cfg(unix)]
fn normalize_and_reexec_gui(
    executable: &Path,
    raw_args: &[OsString],
    bundle_dir: Option<&Path>,
) -> i32 {
    use std::os::unix::process::CommandExt;

    if env::var_os(NORMALIZED_GUI_ARGS).is_some() {
        let _ = writeln!(
            io::stderr(),
            "ClamUI could not normalize a non-Unicode GUI argument"
        );
        return 2;
    }
    let cwd = match env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            let _ = writeln!(
                io::stderr(),
                "ClamUI could not determine the current directory: {error}"
            );
            return 1;
        }
    };
    let normalized = raw_args.iter().map(|argument| match argument.to_str() {
        Some(value) => value.to_owned(),
        None => {
            let path = PathBuf::from(argument);
            let absolute = if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            };
            path_to_wire(&absolute)
        }
    });
    let mut command = std::process::Command::new(executable);
    command.args(normalized).env(NORMALIZED_GUI_ARGS, "1");
    if let Some(bundle_dir) = bundle_dir {
        // Start over as the AppImage launcher did, so the new process knows
        // both directories.
        command
            .current_dir(bundle_dir)
            .env(clamui_core::common::LAUNCH_CWD_ENV, &cwd);
    }
    let error = command.exec();
    let _ = writeln!(
        io::stderr(),
        "ClamUI could not restart with normalized GUI arguments: {error}"
    );
    1
}

#[cfg(not(unix))]
fn normalize_and_reexec_gui(
    _executable: &Path,
    _raw_args: &[OsString],
    _bundle_dir: Option<&Path>,
) -> i32 {
    let _ = writeln!(
        io::stderr(),
        "ClamUI cannot preserve a non-Unicode GUI argument on this platform"
    );
    2
}
