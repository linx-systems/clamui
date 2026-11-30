//! In-app restart (issue #400): relaunch target selection, detached spawn, the
//! start confirmation, and the startup handshake that keeps the new process
//! from racing the old one for the single-instance D-Bus name.

use std::{
    env,
    ffi::OsString,
    fs, io,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Error strings the frontend maps to its own translated hints.
pub const SCAN_ACTIVE: &str = "scan_active";
pub const UPDATE_ACTIVE: &str = "update_active";
pub const HELPER_INSTALL_ACTIVE: &str = "helper_install_active";

/// Set on the new process so it waits for the previous one to finish exiting.
const RESTARTED_ENV: &str = "CLAMUI_RESTARTED";
/// PID of the previous process, when it shares this process's PID namespace.
const WAIT_PID_ENV: &str = "CLAMUI_RESTART_WAIT_PID";
/// Token of the bus name the new process claims to confirm that it started.
const READY_TOKEN_ENV: &str = "CLAMUI_RESTART_TOKEN";
const SINGLE_INSTANCE_NAME: &str = "io.github.linx_systems.ClamUI.SingleInstance";
/// Below the application ID, so the Flatpak bus proxy lets the app own it.
const READY_NAME_PREFIX: &str = "io.github.linx_systems.ClamUI.Restart.";
const FLATPAK_APP_ID: &str = "io.github.linx_systems.ClamUI";
const FLATPAK_INFO: &str = "/.flatpak-info";
/// Default system installation root; a user installation lives below the home.
const FLATPAK_SYSTEM_ROOT: &str = "/var/lib/flatpak";
const FLATPAK_USER_ROOT_SUFFIX: &str = "/.local/share/flatpak";
/// Covers the whole startup handshake, bus connection included.
const WAIT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the old process waits for the new one to confirm its start.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The Flatpak installation the running app was deployed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlatpakInstallation {
    System,
    User,
}

/// Which deployment of the app to start again. With the same app installed
/// both per user and system-wide, a bare `flatpak run <id>` picks the user
/// installation, so the running one is named explicitly.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FlatpakTarget {
    pub app_id: String,
    pub installation: Option<FlatpakInstallation>,
    pub arch: Option<String>,
    pub branch: Option<String>,
}

/// What the running process knows about how it was installed and started.
#[derive(Debug, Default)]
pub struct Install {
    pub flatpak: Option<FlatpakTarget>,
    pub snap_launcher: Option<PathBuf>,
    pub appimage: Option<PathBuf>,
    pub executable: PathBuf,
}

/// A fully resolved relaunch command.
#[derive(Debug, PartialEq, Eq)]
pub struct Launch {
    pub program: OsString,
    pub args: Vec<OsString>,
    /// Whether the new process can see the old PID (same PID namespace).
    pub shares_pid_namespace: bool,
    /// Token for the bus name that confirms the new process started.
    pub ready_token: String,
}

impl Install {
    pub fn detect() -> Result<Self, String> {
        let executable = env::current_exe()
            .map_err(|error| format!("could not locate the running executable: {error}"))?;
        let flatpak = clamui_core::common::is_flatpak().then(|| {
            let app_id = env::var("FLATPAK_ID")
                .ok()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| FLATPAK_APP_ID.to_owned());
            let info = fs::read_to_string(FLATPAK_INFO).unwrap_or_default();
            FlatpakTarget::from_info(app_id, &info)
        });
        let snap_launcher = clamui_core::common::snap_root().map(|root| {
            ["/snap/bin/clamui", "/var/lib/snapd/snap/bin/clamui"]
                .into_iter()
                .map(PathBuf::from)
                .find(|path| path.exists())
                // The launch wrapper sets up the bundled GTK/WebKitGTK paths.
                .unwrap_or_else(|| root.join("bin/clamui-launch"))
        });
        let appimage = env::var_os("APPIMAGE")
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        Ok(Self {
            flatpak,
            snap_launcher,
            appimage,
            executable,
        })
    }

    pub fn launch(&self, ready_token: &str) -> Launch {
        if let Some(target) = &self.flatpak {
            // A process started inside the sandbox dies with it, so the new
            // instance is started on the host and gets a sandbox of its own.
            // That sandbox has its own PID namespace: it waits for the bus
            // name instead of the PID. The sandbox working directory (/app)
            // does not exist on the host, so the host command starts in /.
            let mut args: Vec<OsString> = vec![
                "--host".into(),
                "--directory=/".into(),
                "flatpak".into(),
                "run".into(),
            ];
            match target.installation {
                Some(FlatpakInstallation::System) => args.push("--system".into()),
                Some(FlatpakInstallation::User) => args.push("--user".into()),
                None => {}
            }
            if let Some(arch) = &target.arch {
                args.push(format!("--arch={arch}").into());
            }
            if let Some(branch) = &target.branch {
                args.push(format!("--branch={branch}").into());
            }
            args.push(format!("--env={RESTARTED_ENV}=1").into());
            args.push(format!("--env={READY_TOKEN_ENV}={ready_token}").into());
            args.push(target.app_id.clone().into());
            return Launch {
                program: "flatpak-spawn".into(),
                args,
                shares_pid_namespace: false,
                ready_token: ready_token.to_owned(),
            };
        }
        let program = if let Some(launcher) = &self.snap_launcher {
            launcher.clone().into_os_string()
        } else if let Some(image) = &self.appimage {
            // $APPIMAGE is the file on disk; current_exe() points into the
            // transient mount that disappears when this process exits.
            image.clone().into_os_string()
        } else {
            strip_deleted_suffix(&self.executable).into_os_string()
        };
        Launch {
            program,
            args: Vec::new(),
            shares_pid_namespace: true,
            ready_token: ready_token.to_owned(),
        }
    }
}

impl FlatpakTarget {
    /// Reads the deployment from `/.flatpak-info`. Fields that are missing or
    /// malformed are left out, so `flatpak run` falls back to its own choice
    /// for them instead of being handed an unchecked value.
    fn from_info(app_id: String, info: &str) -> Self {
        let instance = ini_section(info, "Instance");
        let field = |key: &str| {
            instance
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        let arch = field("arch").filter(|value| is_ref_part(value, false));
        let branch = field("branch").filter(|value| is_ref_part(value, true));
        let installation = field("app-path").and_then(|path| installation_of(path, &app_id));
        Self {
            app_id,
            installation,
            arch: arch.map(str::to_owned),
            branch: branch.map(str::to_owned),
        }
    }
}

/// The `key=value` pairs of one `[section]` of a keyfile.
fn ini_section<'a>(text: &'a str, section: &str) -> Vec<(&'a str, &'a str)> {
    let header = format!("[{section}]");
    let mut inside = false;
    let mut pairs = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == header;
        } else if inside {
            if let Some((key, value)) = line.split_once('=') {
                pairs.push((key.trim(), value.trim()));
            }
        }
    }
    pairs
}

/// Architecture and branch names as Flatpak accepts them in a ref.
fn is_ref_part(value: &str, allow_dot_and_dash: bool) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with(['-', '.'])
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || ch == '_'
                || (allow_dot_and_dash && matches!(ch, '.' | '-'))
        })
}

/// `app-path` is `<installation>/app/<id>/<arch>/<branch>/<commit>/files`.
/// Only the two default installation roots map to a `flatpak run` option; a
/// custom installation is left to Flatpak's own lookup.
fn installation_of(app_path: &str, app_id: &str) -> Option<FlatpakInstallation> {
    let marker = format!("/app/{app_id}/");
    let root = &app_path[..app_path.find(&marker)?];
    if root == FLATPAK_SYSTEM_ROOT {
        Some(FlatpakInstallation::System)
    } else if root.ends_with(FLATPAK_USER_ROOT_SUFFIX) {
        Some(FlatpakInstallation::User)
    } else {
        None
    }
}

/// After a package upgrade replaces the binary, Linux reports the running
/// executable as `/usr/bin/clamui (deleted)`; the path without the suffix is
/// the upgraded binary.
fn strip_deleted_suffix(path: &Path) -> PathBuf {
    match path
        .to_str()
        .and_then(|text| text.strip_suffix(" (deleted)"))
    {
        Some(stripped) => PathBuf::from(stripped),
        None => path.to_path_buf(),
    }
}

/// A token unique to this restart attempt, valid as a D-Bus name element.
pub fn new_ready_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!("r{}x{nanos}", process::id())
}

/// The value reaches the new process through its environment, so it is
/// validated before it becomes part of a bus name.
fn parse_ready_token(raw: &str) -> Option<&str> {
    (raw.len() <= 48 && raw.starts_with('r') && raw.chars().all(|ch| ch.is_ascii_alphanumeric()))
        .then_some(raw)
}

fn ready_name(token: &str) -> String {
    format!("{READY_NAME_PREFIX}{token}")
}

/// Starts the new process detached from this one and waits until it has
/// confirmed its start. Only then may the caller exit; on an error this
/// process keeps running.
pub fn start(launch: &Launch) -> Result<(), String> {
    let deadline = Instant::now() + CONFIRM_TIMEOUT;
    let mut child = spawn(launch)
        .map_err(|error| format!("could not start the new ClamUI process: {error}"))?;
    let bus = block_on_with_timeout(zbus::Connection::session(), remaining(deadline))
        .and_then(Result::ok);
    let name = ready_name(&launch.ready_token);
    confirm_started(&mut child, deadline, || {
        bus.as_ref().is_some_and(|bus| {
            name_owned_within(bus, &name, remaining(deadline).min(POLL_INTERVAL * 20))
        })
    })
}

fn spawn(launch: &Launch) -> io::Result<Child> {
    let mut command = Command::new(&launch.program);
    command
        .args(&launch.args)
        .env(RESTARTED_ENV, "1")
        .env(READY_TOKEN_ENV, &launch.ready_token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Own process group: a terminal Ctrl-C aimed at the old process must
        // not reach the new one.
        .process_group(0);
    if launch.shares_pid_namespace {
        command.env(WAIT_PID_ENV, process::id().to_string());
    } else {
        command.env_remove(WAIT_PID_ENV);
    }
    command.spawn()
}

/// `spawn` only proves that the local program started. Under Flatpak that is
/// `flatpak-spawn`, which exits as soon as the host refuses the command or
/// `flatpak run` fails, so an early exit means the new instance never came up.
/// The start counts as confirmed once the new process owns its ready name, or
/// when the launched process is still running at the deadline (no session bus
/// to ask).
fn confirm_started(
    child: &mut Child,
    deadline: Instant,
    mut ready: impl FnMut() -> bool,
) -> Result<(), String> {
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            return Err(format!(
                "the new ClamUI process exited before it started ({status})"
            ));
        }
        if ready() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Called first thing in `run()`, before anything claims the single-instance
/// name. Returns whether this process is the product of an in-app restart.
///
/// The old process may still be shutting down (cancelling jobs, stopping the
/// tray). Starting the single-instance plugin while it still owns the D-Bus
/// name would forward our arguments to it and exit this process, leaving the
/// user with no window at all.
pub fn await_previous_instance() -> bool {
    let restarted = env::var_os(RESTARTED_ENV).is_some();
    let pid = env::var(WAIT_PID_ENV).ok();
    let token = env::var(READY_TOKEN_ENV).ok();
    // None of the markers should reach helpers, scans or a later restart's child.
    env::remove_var(RESTARTED_ENV);
    env::remove_var(WAIT_PID_ENV);
    env::remove_var(READY_TOKEN_ENV);
    if !restarted {
        return false;
    }
    // The deadline covers the whole handshake, bus connection included.
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let pid = pid
        .as_deref()
        .and_then(|raw| parse_wait_pid(raw, process::id()));
    let bus = block_on_with_timeout(zbus::Connection::session(), WAIT_TIMEOUT).and_then(Result::ok);
    if let (Some(bus), Some(token)) = (&bus, token.as_deref().and_then(parse_ready_token)) {
        // Tells the old process that this one is running; released when the
        // connection is dropped at the end of the handshake.
        claim_name(bus, &ready_name(token), remaining(deadline));
    }
    while Instant::now() < deadline {
        let process_gone = pid.is_none_or(|pid| !process_alive(pid));
        let name_free = bus
            .as_ref()
            .is_none_or(|bus| !name_owned_within(bus, SINGLE_INSTANCE_NAME, remaining(deadline)));
        if process_gone && name_free {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }
    true
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Runs a bus call on the async runtime but gives up after `limit`; `None`
/// means the limit was reached.
fn block_on_with_timeout<F: std::future::Future>(future: F, limit: Duration) -> Option<F::Output> {
    tauri::async_runtime::block_on(async { tokio::time::timeout(limit, future).await.ok() })
}

/// The value comes from the environment, so it is validated like any other
/// input: a plain decimal PID that is neither init nor this process.
fn parse_wait_pid(raw: &str, own_pid: u32) -> Option<u32> {
    let pid: u32 = raw.parse().ok()?;
    (pid > 1 && pid != own_pid).then_some(pid)
}

fn process_alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !is_dead_state(&stat),
        Err(_) => false,
    }
}

/// A zombie has exited and only waits to be reaped by its parent.
fn is_dead_state(stat: &str) -> bool {
    // `pid (comm) S ...`; comm may itself contain spaces and parentheses.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .is_some_and(|state| matches!(state, 'Z' | 'X'))
}

/// A bus that cannot be asked in time counts as "not owned": waiting on an
/// answer that never comes would only delay the start.
fn name_owned_within(bus: &zbus::Connection, name: &str, limit: Duration) -> bool {
    block_on_with_timeout(
        bus.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &name,
        ),
        limit,
    )
    .and_then(Result::ok)
    .and_then(|reply| reply.body().deserialize::<bool>().ok())
    .unwrap_or(false)
}

/// Best effort: without the name the old process falls back to its deadline.
fn claim_name(bus: &zbus::Connection, name: &str, limit: Duration) {
    // DBUS_NAME_FLAG_DO_NOT_QUEUE
    const DO_NOT_QUEUE: u32 = 4;
    let _ = block_on_with_timeout(
        bus.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "RequestName",
            &(name, DO_NOT_QUEUE),
        ),
        limit,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "r42x1";

    fn install() -> Install {
        Install {
            executable: PathBuf::from("/usr/bin/clamui"),
            ..Install::default()
        }
    }

    fn flatpak(target: FlatpakTarget) -> Launch {
        Install {
            flatpak: Some(target),
            appimage: Some("/ignored".into()),
            executable: "/app/bin/clamui".into(),
            ..Install::default()
        }
        .launch(TOKEN)
    }

    fn args(launch: &Launch) -> Vec<&str> {
        launch
            .args
            .iter()
            .map(|arg| arg.to_str().unwrap())
            .collect()
    }

    const SYSTEM_INFO: &str = "[Application]
name=io.github.linx_systems.ClamUI
runtime=runtime/org.gnome.Platform/x86_64/51

[Instance]
instance-id=2049584796
app-path=/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x86_64/stable/ef9f/files
branch=stable
arch=x86_64
flatpak-version=1.18.6
";

    #[test]
    fn plain_install_relaunches_the_running_executable() {
        let launch = install().launch(TOKEN);
        assert_eq!(launch.program, OsString::from("/usr/bin/clamui"));
        assert!(launch.args.is_empty());
        assert!(launch.shares_pid_namespace);
        assert_eq!(launch.ready_token, TOKEN);
    }

    #[test]
    fn appimage_relaunches_the_image_not_its_transient_mount() {
        let launch = Install {
            appimage: Some("/home/u/ClamUI.AppImage".into()),
            executable: "/tmp/.mount_ClamUIabc/usr/bin/clamui".into(),
            ..Install::default()
        }
        .launch(TOKEN);
        assert_eq!(launch.program, OsString::from("/home/u/ClamUI.AppImage"));
    }

    #[test]
    fn snap_relaunches_through_its_launcher() {
        let launch = Install {
            snap_launcher: Some("/snap/bin/clamui".into()),
            executable: "/snap/clamui/7/bin/clamui".into(),
            ..Install::default()
        }
        .launch(TOKEN);
        assert_eq!(launch.program, OsString::from("/snap/bin/clamui"));
    }

    #[test]
    fn flatpak_relaunches_the_running_deployment_on_the_host_from_root() {
        let target = FlatpakTarget::from_info("io.github.linx_systems.ClamUI".into(), SYSTEM_INFO);
        let launch = flatpak(target);
        assert_eq!(launch.program, OsString::from("flatpak-spawn"));
        assert_eq!(
            args(&launch),
            [
                "--host",
                "--directory=/",
                "flatpak",
                "run",
                "--system",
                "--arch=x86_64",
                "--branch=stable",
                "--env=CLAMUI_RESTARTED=1",
                "--env=CLAMUI_RESTART_TOKEN=r42x1",
                "io.github.linx_systems.ClamUI",
            ]
        );
        assert!(!launch.shares_pid_namespace);
    }

    #[test]
    fn flatpak_user_installation_is_relaunched_with_user() {
        let info = SYSTEM_INFO
            .replace(
                "app-path=/var/lib/flatpak/",
                "app-path=/home/u/.local/share/flatpak/",
            )
            .replace("arch=x86_64", "arch=aarch64")
            .replace("branch=stable", "branch=beta");
        let launch = flatpak(FlatpakTarget::from_info(
            "io.github.linx_systems.ClamUI".into(),
            &info,
        ));
        let args = args(&launch);
        assert!(args.contains(&"--user"), "{args:?}");
        assert!(!args.contains(&"--system"), "{args:?}");
        assert!(args.contains(&"--arch=aarch64"), "{args:?}");
        assert!(args.contains(&"--branch=beta"), "{args:?}");
    }

    #[test]
    fn flatpak_without_usable_info_leaves_the_choice_to_flatpak() {
        for info in [
            "",
            "[Instance]\napp-path=/mnt/custom/flatpak/app/io.github.linx_systems.ClamUI/x86_64/stable/c/files\narch=x86 64\nbranch=--system",
            // Fields outside [Instance] do not count.
            "[Application]\narch=x86_64\nbranch=stable\napp-path=/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x/s/c/files",
        ] {
            let target =
                FlatpakTarget::from_info("io.github.linx_systems.ClamUI".into(), info);
            assert_eq!(target.installation, None, "{info:?}");
            assert_eq!(target.arch, None, "{info:?}");
            assert_eq!(target.branch, None, "{info:?}");
            let launch = flatpak(target);
            let args = args(&launch);
            assert!(
                !args
                    .iter()
                    .any(|arg| ["--system", "--user"].contains(arg)
                        || arg.starts_with("--arch")
                        || arg.starts_with("--branch")),
                "{args:?}"
            );
            assert_eq!(args.last(), Some(&"io.github.linx_systems.ClamUI"));
        }
    }

    #[test]
    fn replaced_binary_is_relaunched_from_its_path() {
        let launch = Install {
            executable: "/usr/bin/clamui (deleted)".into(),
            ..Install::default()
        }
        .launch(TOKEN);
        assert_eq!(launch.program, OsString::from("/usr/bin/clamui"));
    }

    #[test]
    fn ready_token_is_a_valid_bus_name_element() {
        let token = new_ready_token();
        assert_eq!(parse_ready_token(&token), Some(token.as_str()));
        assert!(zbus::names::WellKnownName::try_from(ready_name(&token)).is_ok());
        for rejected in [
            "",
            "x1",
            "r1.2",
            "r-1",
            "r1 ",
            &format!("r{}", "1".repeat(48)),
        ] {
            assert_eq!(parse_ready_token(rejected), None, "{rejected:?}");
        }
    }

    fn confirm(program: &str, limit: Duration, ready: bool) -> (Result<(), String>, Duration) {
        let mut child = Command::new("sh").args(["-c", program]).spawn().unwrap();
        let started = Instant::now();
        let result = confirm_started(&mut child, Instant::now() + limit, || ready);
        let elapsed = started.elapsed();
        let _ = child.kill();
        let _ = child.wait();
        (result, elapsed)
    }

    #[test]
    fn a_launch_that_exits_early_is_not_a_confirmed_start() {
        for program in ["exit 1", "exit 0"] {
            let (result, elapsed) = confirm(program, Duration::from_secs(5), false);
            assert!(result.is_err(), "{program}: {result:?}");
            assert!(elapsed < Duration::from_secs(4), "{program}: {elapsed:?}");
        }
    }

    #[test]
    fn a_running_launch_is_confirmed_by_its_ready_name_or_the_deadline() {
        let (result, elapsed) = confirm("sleep 10", Duration::from_secs(5), true);
        assert_eq!(result, Ok(()));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        let (result, elapsed) = confirm("sleep 10", Duration::from_millis(200), false);
        assert_eq!(result, Ok(()));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn a_missing_program_is_reported_and_not_confirmed() {
        let launch = Launch {
            program: "/nonexistent/clamui-restart-test".into(),
            args: Vec::new(),
            shares_pid_namespace: true,
            ready_token: TOKEN.into(),
        };
        assert!(start(&launch).is_err());
    }

    #[test]
    fn wait_pid_accepts_only_a_foreign_decimal_pid() {
        assert_eq!(parse_wait_pid("4242", 100), Some(4242));
        for rejected in ["", "0", "1", "100", "-5", "12x", " 7", "4294967296"] {
            assert_eq!(parse_wait_pid(rejected, 100), None, "{rejected:?}");
        }
    }

    #[test]
    fn zombie_counts_as_exited() {
        assert!(is_dead_state("123 (clamui) Z 1 123 123 0"));
        assert!(!is_dead_state("123 (clamui) S 1 123 123 0"));
        assert!(!is_dead_state("123 (a) Z (b)) S 1 123"));
        assert!(is_dead_state("123 (a) Z (b)) Z 1 123"));
    }

    #[test]
    fn own_process_is_alive_and_a_missing_one_is_not() {
        assert!(process_alive(process::id()));
        assert!(!process_alive(u32::MAX));
    }

    #[test]
    fn the_ready_name_claimed_by_one_connection_is_seen_by_another() {
        let limit = Duration::from_secs(5);
        let connect =
            || block_on_with_timeout(zbus::Connection::session(), limit).and_then(Result::ok);
        let (Some(new), Some(old)) = (connect(), connect()) else {
            eprintln!("skipped: no session bus");
            return;
        };
        let name = ready_name(&new_ready_token());
        assert!(!name_owned_within(&old, &name, limit));
        claim_name(&new, &name, limit);
        assert!(name_owned_within(&old, &name, limit));
        drop(new);
        let deadline = Instant::now() + limit;
        while name_owned_within(&old, &name, limit) && Instant::now() < deadline {
            thread::sleep(POLL_INTERVAL);
        }
        assert!(
            !name_owned_within(&old, &name, limit),
            "released with its connection"
        );
    }

    #[test]
    fn bus_waits_end_at_their_limit() {
        let started = Instant::now();
        let result =
            block_on_with_timeout(std::future::pending::<()>(), Duration::from_millis(100));
        assert_eq!(result, None);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
