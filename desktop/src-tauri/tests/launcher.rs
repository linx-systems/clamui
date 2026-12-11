#![cfg(target_os = "linux")]

use std::{ffi::OsString, fs::File, os::unix::ffi::OsStringExt, process::Command};

#[test]
fn invalid_cli_argument_exits_with_usage_error_when_stderr_write_fails() {
    let status = Command::new(env!("CARGO_BIN_EXE_clamui"))
        .arg("--help")
        .arg(OsString::from_vec(vec![0xff]))
        .stderr(File::options().write(true).open("/dev/full").unwrap())
        .status()
        .unwrap();

    assert_eq!(status.code(), Some(2));
}
