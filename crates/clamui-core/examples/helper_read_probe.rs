//! Reads one protected ClamAV configuration file through the privileged
//! helper, the same way the GUI does: trust check of the helper path, pkexec
//! and polkit. The NixOS VM test uses it to cover that path without a display.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("usage: helper_read_probe <path>");
        return ExitCode::from(2);
    };
    let result = clamui_core::common::Context::new()
        .and_then(|ctx| clamui_core::privileged::read_config(&ctx, Path::new(&path)));
    match result {
        Ok(content) => {
            if std::io::stdout().write_all(&content).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
