use clamui_core::common::{launch_cwd_from, restore_launch_cwd, LAUNCH_CWD_ENV};
use std::{env, ffi::OsStr, fs};

// Changes the process working directory, so this file holds a single test and
// runs in its own test binary.
#[test]
fn launch_cwd_is_restored_once_and_not_inherited() {
    let caller = tempfile::tempdir().expect("caller dir");
    let caller_path = fs::canonicalize(caller.path()).expect("canonical caller dir");
    fs::write(caller_path.join("probe.txt"), b"x").expect("probe file");

    // Validation: only an absolute, existing directory is accepted.
    assert_eq!(
        launch_cwd_from(Some(caller_path.as_os_str())),
        Some(caller_path.clone())
    );
    assert_eq!(launch_cwd_from(None), None);
    assert_eq!(launch_cwd_from(Some(OsStr::new("relative"))), None);
    assert_eq!(
        launch_cwd_from(Some(OsStr::new("/clamui/does/not/exist"))),
        None
    );
    assert_eq!(
        launch_cwd_from(Some(caller_path.join("probe.txt").as_os_str())),
        None
    );

    // Without the variable the working directory is untouched.
    let original = env::current_dir().expect("cwd");
    env::remove_var(LAUNCH_CWD_ENV);
    assert!(!restore_launch_cwd());
    assert_eq!(env::current_dir().expect("cwd"), original);

    // An invalid value changes nothing and is still cleared.
    env::set_var(LAUNCH_CWD_ENV, "relative");
    assert!(!restore_launch_cwd());
    assert_eq!(env::current_dir().expect("cwd"), original);
    assert!(env::var_os(LAUNCH_CWD_ENV).is_none());

    // A valid value moves the process there, so relative paths resolve against
    // the caller, and the variable is removed.
    env::set_var(LAUNCH_CWD_ENV, &caller_path);
    assert!(restore_launch_cwd());
    assert_eq!(env::current_dir().expect("cwd"), caller_path);
    assert_eq!(
        fs::canonicalize("probe.txt").expect("relative path resolves"),
        caller_path.join("probe.txt")
    );
    assert!(env::var_os(LAUNCH_CWD_ENV).is_none());
    env::set_current_dir(original).expect("restore cwd");
}
