//! Runs one documented ClamUI operation the way the GUI does and prints its
//! JSON result. The NixOS VM test uses it to reach the configuration reader,
//! the privileged network snapshot and the forced database update without a
//! display.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(operation), Some(arguments)) = (args.next(), args.next()) else {
        eprintln!("usage: dispatch_probe <operation> <json arguments>");
        return ExitCode::from(2);
    };
    let arguments = match serde_json::from_str(&arguments) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("invalid arguments: {error}");
            return ExitCode::from(2);
        }
    };
    let result = clamui_core::common::Context::new()
        .and_then(|ctx| clamui_core::dispatch(&ctx, &operation, arguments));
    match result {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
