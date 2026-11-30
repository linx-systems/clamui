//! In-app restart (issue #400): relaunch target selection, detached spawn, the
//! start confirmation, and the startup handshake that keeps the new process
//! from racing the old one for the single-instance D-Bus name.

use std::{
    env,
    ffi::OsString,
    fs, io,
    io::Read,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Error strings the frontend maps to its own translated hints.
pub const SCAN_ACTIVE: &str = "scan_active";
pub const UPDATE_ACTIVE: &str = "update_active";
pub const HELPER_INSTALL_ACTIVE: &str = "helper_install_active";
/// The new process never confirmed its start; this one stays open.
pub const START_UNCONFIRMED: &str = "start_unconfirmed";
/// The Flatpak deployment to start again cannot be named unambiguously.
pub const FLATPAK_TARGET_UNKNOWN: &str = "flatpak_target_unknown";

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
/// Host configuration of additional system installations, see
/// flatpak-installation(5). Readable in the sandbox only with host-etc access.
const HOST_INSTALLATIONS_DIR: &str = "/run/host/etc/flatpak/installations.d";
const HOST_ETC: &str = "/run/host/etc";
const HOST_INSTALLATIONS_SCRIPT: &str = "for f in /etc/flatpak/installations.d/*.conf; do if [ -f \"$f\" ]; then cat -- \"$f\"; echo; fi; done";
/// How long reading the host installation configuration may take.
const HOST_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Prefix of the file the new process creates to confirm its start when the
/// session bus is not available to it.
const READY_FILE_PREFIX: &str = "clamui-restart-";
/// Covers the whole startup handshake, bus connection included.
const WAIT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the old process waits for the new one to confirm its start.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The Flatpak installation the running app was deployed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatpakInstallation {
    System,
    User,
    /// An additional system installation from `installations.d`, by its ID.
    Named(String),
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

/// Where the running deployment is installed, before it is mapped to a
/// `flatpak run` option.
#[derive(Debug, PartialEq, Eq)]
enum InstallationRoot<'a> {
    System,
    User,
    Other(&'a str),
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
        let flatpak = if clamui_core::common::is_flatpak() {
            let app_id = env::var("FLATPAK_ID")
                .ok()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| FLATPAK_APP_ID.to_owned());
            let info = fs::read_to_string(FLATPAK_INFO).unwrap_or_default();
            let user_data = env::var("HOST_XDG_DATA_HOME").ok();
            Some(FlatpakTarget::from_info(
                app_id,
                &info,
                user_data.as_deref(),
                host_installation_configs,
            )?)
        } else {
            None
        };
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
            match &target.installation {
                Some(FlatpakInstallation::System) => args.push("--system".into()),
                Some(FlatpakInstallation::User) => args.push("--user".into()),
                Some(FlatpakInstallation::Named(name)) => {
                    args.push(format!("--installation={name}").into());
                }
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
    /// Reads the deployment from `/.flatpak-info`. With the same app in more
    /// than one installation, architecture or branch, `flatpak run` could
    /// open another copy, so every part must be known: a missing or malformed
    /// field, or an installation that cannot be named, refuses the restart
    /// instead of guessing. `host_configs` returns the host's
    /// `installations.d` files and is only asked for a non-default
    /// installation.
    fn from_info(
        app_id: String,
        info: &str,
        host_user_data: Option<&str>,
        host_configs: impl FnOnce() -> Option<String>,
    ) -> Result<Self, String> {
        let instance = ini_section(info, "Instance");
        let field = |key: &str| {
            instance
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        };
        let unknown = || FLATPAK_TARGET_UNKNOWN.to_owned();
        let arch = field("arch")
            .filter(|value| is_ref_part(value, false))
            .ok_or_else(unknown)?;
        let branch = field("branch")
            .filter(|value| is_ref_part(value, true))
            .ok_or_else(unknown)?;
        let root = field("app-path")
            .and_then(|path| installation_root(path, &app_id, host_user_data))
            .ok_or_else(unknown)?;
        let installation = match root {
            InstallationRoot::System => FlatpakInstallation::System,
            InstallationRoot::User => FlatpakInstallation::User,
            InstallationRoot::Other(path) => host_configs()
                .and_then(|configs| named_installation(path, &configs))
                .map(FlatpakInstallation::Named)
                .ok_or_else(unknown)?,
        };
        Ok(Self {
            app_id,
            installation: Some(installation),
            arch: Some(arch.to_owned()),
            branch: Some(branch.to_owned()),
        })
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
fn installation_root<'a>(
    app_path: &'a str,
    app_id: &str,
    host_user_data: Option<&str>,
) -> Option<InstallationRoot<'a>> {
    let marker = format!("/app/{app_id}/");
    let root = trim_trailing_slashes(&app_path[..app_path.find(&marker)?]);
    let user_root = host_user_data
        .filter(|dir| dir.starts_with('/'))
        .map(|dir| format!("{}/flatpak", trim_trailing_slashes(dir)));
    if root.is_empty() || !root.starts_with('/') {
        None
    } else if root == FLATPAK_SYSTEM_ROOT {
        Some(InstallationRoot::System)
    } else if user_root.as_deref() == Some(root) || root.ends_with(FLATPAK_USER_ROOT_SUFFIX) {
        Some(InstallationRoot::User)
    } else {
        Some(InstallationRoot::Other(root))
    }
}

fn trim_trailing_slashes(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

/// The ID of the one `[Installation "ID"]` group whose `Path` is `root`.
/// No match, more than one, or an ID that is not safe as an argument all
/// leave the target unknown.
fn named_installation(root: &str, configs: &str) -> Option<String> {
    let mut current: Option<&str> = None;
    let mut matches: Vec<&str> = Vec::new();
    for line in configs.lines().map(str::trim) {
        if line.starts_with('[') {
            current = line
                .strip_prefix("[Installation \"")
                .and_then(|rest| rest.strip_suffix("\"]"));
        } else if let (Some(name), Some(("Path", path))) = (
            current,
            line.split_once('=')
                .map(|(key, value)| (key.trim(), value.trim())),
        ) {
            if trim_trailing_slashes(path) == root && !matches.contains(&name) {
                matches.push(name);
            }
        }
    }
    match matches.as_slice() {
        [name] if is_installation_id(name) => Some((*name).to_owned()),
        _ => None,
    }
}

fn is_installation_id(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['-', '.'])
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

/// The host's `installations.d` files, concatenated. Read directly when the
/// sandbox can see the host `/etc`, otherwise through `flatpak-spawn --host`.
/// `None` means they could not be read.
fn host_installation_configs() -> Option<String> {
    if Path::new(HOST_ETC).is_dir() {
        let entries = match fs::read_dir(HOST_INSTALLATIONS_DIR) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(String::new()),
            Err(_) => return None,
        };
        let mut text = String::new();
        for entry in entries {
            let path = entry.ok()?.path();
            if path.extension().is_some_and(|ext| ext == "conf") && path.is_file() {
                text.push_str(&fs::read_to_string(&path).ok()?);
                text.push('\n');
            }
        }
        return Some(text);
    }
    let mut child = Command::new("flatpak-spawn")
        .args([
            "--host",
            "--directory=/",
            "sh",
            "-c",
            HOST_INSTALLATIONS_SCRIPT,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + HOST_QUERY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut text = String::new();
    child.stdout.take()?.read_to_string(&mut text).ok()?;
    status.success().then_some(text)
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

/// Where the ready file goes: the user's runtime directory, which only the
/// user can write to. Flatpak gives each sandbox a runtime directory of its
/// own; the per-app directory below it is shared by all instances of the app.
fn ready_dir() -> Option<PathBuf> {
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())?;
    let dir = if clamui_core::common::is_flatpak() {
        let app_id = env::var("FLATPAK_ID")
            .ok()
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| FLATPAK_APP_ID.to_owned());
        runtime.join("app").join(app_id)
    } else {
        runtime
    };
    dir.is_dir().then_some(dir)
}

fn ready_file(dir: &Path, token: &str) -> PathBuf {
    dir.join(format!("{READY_FILE_PREFIX}{token}"))
}

/// The new process created the file; a symlink or anything else that is not
/// a plain file does not count.
fn ready_file_present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

/// Best effort: without the file the old process relies on the bus name.
fn write_ready_file(path: &Path) {
    let _ = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
}

/// Starts the new process detached from this one and waits until it has
/// confirmed its start. Only then may the caller exit; on an error this
/// process keeps running.
pub fn start(launch: &Launch) -> Result<(), String> {
    let deadline = Instant::now() + CONFIRM_TIMEOUT;
    let bus = block_on_with_timeout(zbus::Connection::session(), remaining(deadline))
        .and_then(Result::ok);
    let file = ready_dir().map(|dir| ready_file(&dir, &launch.ready_token));
    if bus.is_none() && file.is_none() {
        // Nothing the new process could confirm its start through.
        return Err(START_UNCONFIRMED.to_owned());
    }
    let mut child = spawn(launch)
        .map_err(|error| format!("could not start the new ClamUI process: {error}"))?;
    let name = ready_name(&launch.ready_token);
    let result = confirm_started(&mut child, deadline, || {
        file.as_deref().is_some_and(ready_file_present)
            || bus.as_ref().is_some_and(|bus| {
                name_owned_within(bus, &name, remaining(deadline).min(POLL_INTERVAL * 20))
            })
    });
    if let Some(file) = &file {
        let _ = fs::remove_file(file);
    }
    if result.is_err() {
        // A launcher that still runs is left alone: should it start ClamUI
        // late, that instance finds this one still open and hands over to it.
        // It is reaped here so it does not linger as a zombie.
        thread::spawn(move || {
            let _ = child.wait();
        });
    }
    result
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
/// The start counts as confirmed only once the new process signals it, through
/// its ready name on the session bus or its ready file. A launcher that is
/// still running at the deadline is no confirmation: it may hang without ever
/// starting ClamUI.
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
            return Err(START_UNCONFIRMED.to_owned());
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
    let token = token.as_deref().and_then(parse_ready_token);
    if let (Some(dir), Some(token)) = (ready_dir(), token) {
        // Tells the old process that this one is running, also without a
        // session bus. The old process removes the file once it has seen it.
        write_ready_file(&ready_file(&dir, token));
    }
    let bus = block_on_with_timeout(zbus::Connection::session(), WAIT_TIMEOUT).and_then(Result::ok);
    if let (Some(bus), Some(token)) = (&bus, token) {
        // The same over the bus; released when the connection is dropped at
        // the end of the handshake.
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

/// Best effort: without the name the old process relies on the ready file.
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

    const APP_ID: &str = "io.github.linx_systems.ClamUI";

    fn no_configs() -> Option<String> {
        panic!("the host configuration is only read for a non-default installation")
    }

    fn target(info: &str, configs: Option<&str>) -> Result<FlatpakTarget, String> {
        FlatpakTarget::from_info(APP_ID.into(), info, None, || configs.map(str::to_owned))
    }

    fn custom_info(root: &str) -> String {
        SYSTEM_INFO.replace("app-path=/var/lib/flatpak/", &format!("app-path={root}/"))
    }

    #[test]
    fn flatpak_relaunches_the_running_deployment_on_the_host_from_root() {
        let target =
            FlatpakTarget::from_info(APP_ID.into(), SYSTEM_INFO, None, no_configs).unwrap();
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
        let launch =
            flatpak(FlatpakTarget::from_info(APP_ID.into(), &info, None, no_configs).unwrap());
        let args = args(&launch);
        assert!(args.contains(&"--user"), "{args:?}");
        assert!(!args.contains(&"--system"), "{args:?}");
        assert!(args.contains(&"--arch=aarch64"), "{args:?}");
        assert!(args.contains(&"--branch=beta"), "{args:?}");
    }

    #[test]
    fn flatpak_user_installation_below_a_custom_data_home_is_relaunched_with_user() {
        let info = custom_info("/data/u/xdg/flatpak");
        let target =
            FlatpakTarget::from_info(APP_ID.into(), &info, Some("/data/u/xdg/"), no_configs)
                .unwrap();
        assert_eq!(target.installation, Some(FlatpakInstallation::User));
    }

    #[test]
    fn flatpak_named_installation_is_relaunched_with_its_id() {
        let configs = "[Installation \"other\"]\nPath=/srv/other\n\n# comment\n[Installation \"extra\"]\nPath = /mnt/sdcard/flatpak/\nDisplayName=Extra Installation\nStorageType=sdcard\n";
        let target = target(&custom_info("/mnt/sdcard/flatpak"), Some(configs)).unwrap();
        assert_eq!(
            target.installation,
            Some(FlatpakInstallation::Named("extra".into()))
        );
        let launch = flatpak(target);
        let args = args(&launch);
        assert!(args.contains(&"--installation=extra"), "{args:?}");
        assert!(
            !args.iter().any(|arg| ["--system", "--user"].contains(arg)),
            "{args:?}"
        );
    }

    #[test]
    fn flatpak_with_an_unclear_installation_refuses_the_restart() {
        let info = custom_info("/mnt/sdcard/flatpak");
        let unknown = Err(FLATPAK_TARGET_UNKNOWN.to_owned());
        for configs in [
            // Host configuration unreadable.
            None,
            // No installation with that path.
            Some("[Installation \"other\"]\nPath=/srv/other\n"),
            // Two installations claim the path.
            Some("[Installation \"a\"]\nPath=/mnt/sdcard/flatpak\n[Installation \"b\"]\nPath=/mnt/sdcard/flatpak/\n"),
            // An ID that would turn into another option.
            Some("[Installation \"-x --system\"]\nPath=/mnt/sdcard/flatpak\n"),
            // A Path outside an installation group does not count.
            Some("[Remote \"x\"]\nPath=/mnt/sdcard/flatpak\n"),
        ] {
            assert_eq!(target(&info, configs), unknown, "{configs:?}");
        }
    }

    #[test]
    fn flatpak_without_usable_info_refuses_the_restart() {
        for info in [
            "",
            "[Instance]\napp-path=/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x86_64/stable/c/files\narch=x86 64\nbranch=stable",
            "[Instance]\napp-path=/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x86_64/stable/c/files\narch=x86_64\nbranch=--system",
            "[Instance]\napp-path=relative/app/io.github.linx_systems.ClamUI/x86_64/stable/c/files\narch=x86_64\nbranch=stable",
            "[Instance]\napp-path=/var/lib/flatpak/app/other.App/x86_64/stable/c/files\narch=x86_64\nbranch=stable",
            // Fields outside [Instance] do not count.
            "[Application]\narch=x86_64\nbranch=stable\napp-path=/var/lib/flatpak/app/io.github.linx_systems.ClamUI/x/s/c/files",
        ] {
            assert_eq!(
                FlatpakTarget::from_info(APP_ID.into(), info, None, no_configs),
                Err(FLATPAK_TARGET_UNKNOWN.to_owned()),
                "{info:?}"
            );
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
    fn a_running_launch_is_confirmed_only_by_its_signal() {
        let (result, elapsed) = confirm("sleep 10", Duration::from_secs(5), true);
        assert_eq!(result, Ok(()));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        // A launcher that hangs without the new process signalling its start
        // keeps the old window open.
        let (result, elapsed) = confirm("sleep 10", Duration::from_millis(200), false);
        assert_eq!(result, Err(START_UNCONFIRMED.to_owned()));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn the_ready_file_written_by_the_new_process_confirms_the_start() {
        let dir = env::temp_dir().join(format!("clamui-restart-test-{}", new_ready_token()));
        fs::create_dir(&dir).unwrap();
        let file = ready_file(&dir, TOKEN);
        assert!(!ready_file_present(&file));
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        let writer = {
            let file = file.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(100));
                write_ready_file(&file);
            })
        };
        let result = confirm_started(&mut child, Instant::now() + Duration::from_secs(5), || {
            ready_file_present(&file)
        });
        writer.join().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(result, Ok(()));
        // A symlink planted under the name is neither followed nor counted.
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &file).unwrap();
        write_ready_file(&file);
        assert!(!ready_file_present(&file));
        assert!(!dir.join("elsewhere").exists());
        fs::remove_dir_all(&dir).unwrap();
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
