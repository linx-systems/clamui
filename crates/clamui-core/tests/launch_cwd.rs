use clamui_core::common::{launch_cwd_from, restore_launch_cwd, LAUNCH_CWD_ENV};
use std::{env, ffi::OsStr, fs};

// Changes the process working directory, so this file holds a single test and
// runs in its own test binary.
#[test]
fn launch_cwd_is_restored_only_inside_an_appimage() {
    let caller = tempfile::tempdir().expect("caller dir");
    let caller_path = fs::canonicalize(caller.path()).expect("canonical caller dir");
    fs::write(caller_path.join("probe.txt"), b"x").expect("probe file");
    let other = tempfile::tempdir().expect("other dir");

    // The running test binary stands in for ClamUI; its directory for the AppDir.
    let executable = env::current_exe().expect("current exe");
    let appdir = executable.parent().expect("exe dir").to_owned();
    let caller_value = caller_path.as_os_str();

    // Inside an AppImage: absolute, existing directories only.
    let accept =
        |value: Option<&OsStr>| launch_cwd_from(value, Some(appdir.as_os_str()), &executable);
    assert_eq!(accept(Some(caller_value)), Some(caller_path.clone()));
    assert_eq!(accept(None), None);
    assert_eq!(accept(Some(OsStr::new("relative"))), None);
    assert_eq!(accept(Some(OsStr::new("/clamui/does/not/exist"))), None);
    assert_eq!(
        accept(Some(caller_path.join("probe.txt").as_os_str())),
        None
    );

    // Outside an AppImage the variable is ignored: no APPDIR, or an APPDIR the
    // binary does not live in (native, Flatpak or a leaked variable).
    assert_eq!(launch_cwd_from(Some(caller_value), None, &executable), None);
    assert_eq!(
        launch_cwd_from(
            Some(caller_value),
            Some(other.path().as_os_str()),
            &executable
        ),
        None
    );

    let original = env::current_dir().expect("cwd");

    // Native start with a leaked variable: cwd stays, variable is still removed.
    env::remove_var("APPDIR");
    env::set_var(LAUNCH_CWD_ENV, caller_value);
    assert_eq!(restore_launch_cwd(), None);
    assert_eq!(env::current_dir().expect("cwd"), original);
    assert!(env::var_os(LAUNCH_CWD_ENV).is_none());

    // APPDIR set but the binary is elsewhere: same.
    env::set_var("APPDIR", other.path());
    env::set_var(LAUNCH_CWD_ENV, caller_value);
    assert_eq!(restore_launch_cwd(), None);
    assert_eq!(env::current_dir().expect("cwd"), original);

    // AppImage start without the variable: untouched.
    env::set_var("APPDIR", &appdir);
    assert_eq!(restore_launch_cwd(), None);
    assert_eq!(env::current_dir().expect("cwd"), original);

    // AppImage start: the caller's directory is restored, relative paths resolve
    // against it, the variable is removed, and the bundle directory is returned.
    env::set_var(LAUNCH_CWD_ENV, caller_value);
    assert_eq!(restore_launch_cwd(), Some(original.clone()));
    assert_eq!(env::current_dir().expect("cwd"), caller_path);
    assert_eq!(
        fs::canonicalize("probe.txt").expect("relative path resolves"),
        caller_path.join("probe.txt")
    );
    assert!(env::var_os(LAUNCH_CWD_ENV).is_none());

    env::remove_var("APPDIR");
    env::set_current_dir(original).expect("restore cwd");
}
