//! In-app restart (issue #400): relaunch target selection, detached spawn, and
//! the startup handshake that keeps the new process from racing the old one
//! for the single-instance D-Bus name.

use std::{
    env,
    ffi::OsString,
    io,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Error string the frontend maps to its own translated hint.
pub const SCAN_ACTIVE: &str = "scan_active";

/// Set on the new process so it waits for the previous one to finish exiting.
const RESTARTED_ENV: &str = "CLAMUI_RESTARTED";
/// PID of the previous process, when it shares this process's PID namespace.
const WAIT_PID_ENV: &str = "CLAMUI_RESTART_WAIT_PID";
const SINGLE_INSTANCE_NAME: &str = "io.github.linx_systems.ClamUI.SingleInstance";
const FLATPAK_APP_ID: &str = "io.github.linx_systems.ClamUI";
const WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// What the running process knows about how it was installed and started.
#[derive(Debug, Default)]
pub struct Install {
    pub flatpak_app_id: Option<String>,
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
}

impl Install {
    pub fn detect() -> Result<Self, String> {
        let executable = env::current_exe()
            .map_err(|error| format!("could not locate the running executable: {error}"))?;
        let flatpak_app_id = clamui_core::common::is_flatpak().then(|| {
            env::var("FLATPAK_ID")
                .ok()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| FLATPAK_APP_ID.to_owned())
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
            flatpak_app_id,
            snap_launcher,
            appimage,
            executable,
        })
    }

    pub fn launch(&self) -> Launch {
        if let Some(app_id) = &self.flatpak_app_id {
            // A process started inside the sandbox dies with it, so the new
            // instance is started on the host and gets a sandbox of its own.
            // That sandbox has its own PID namespace: it waits for the bus
            // name instead of the PID.
            return Launch {
                program: "flatpak-spawn".into(),
                args: vec![
                    "--host".into(),
                    "flatpak".into(),
                    "run".into(),
                    format!("--env={RESTARTED_ENV}=1").into(),
                    app_id.into(),
                ],
                shares_pid_namespace: false,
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
        }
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

/// Starts the new process detached from this one. The caller exits afterwards.
pub fn spawn(launch: &Launch) -> io::Result<()> {
    let mut command = Command::new(&launch.program);
    command
        .args(&launch.args)
        .env(RESTARTED_ENV, "1")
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
    command.spawn().map(drop)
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
    // Neither marker should reach helpers, scans or a later restart's child.
    env::remove_var(RESTARTED_ENV);
    env::remove_var(WAIT_PID_ENV);
    if !restarted {
        return false;
    }
    let pid = pid
        .as_deref()
        .and_then(|raw| parse_wait_pid(raw, process::id()));
    let bus = tauri::async_runtime::block_on(zbus::Connection::session()).ok();
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while Instant::now() < deadline {
        let process_gone = pid.is_none_or(|pid| !process_alive(pid));
        let name_free = bus.as_ref().is_none_or(|bus| !name_owned(bus));
        if process_gone && name_free {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }
    true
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

/// A bus that cannot be asked counts as "not owned": waiting on an answer that
/// never comes would only delay the start.
fn name_owned(bus: &zbus::Connection) -> bool {
    tauri::async_runtime::block_on(async {
        bus.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &SINGLE_INSTANCE_NAME,
        )
        .await
        .ok()
        .and_then(|reply| reply.body().deserialize::<bool>().ok())
        .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install() -> Install {
        Install {
            executable: PathBuf::from("/usr/bin/clamui"),
            ..Install::default()
        }
    }

    #[test]
    fn plain_install_relaunches_the_running_executable() {
        let launch = install().launch();
        assert_eq!(launch.program, OsString::from("/usr/bin/clamui"));
        assert!(launch.args.is_empty());
        assert!(launch.shares_pid_namespace);
    }

    #[test]
    fn appimage_relaunches_the_image_not_its_transient_mount() {
        let launch = Install {
            appimage: Some("/home/u/ClamUI.AppImage".into()),
            executable: "/tmp/.mount_ClamUIabc/usr/bin/clamui".into(),
            ..Install::default()
        }
        .launch();
        assert_eq!(launch.program, OsString::from("/home/u/ClamUI.AppImage"));
    }

    #[test]
    fn snap_relaunches_through_its_launcher() {
        let launch = Install {
            snap_launcher: Some("/snap/bin/clamui".into()),
            executable: "/snap/clamui/7/bin/clamui".into(),
            ..Install::default()
        }
        .launch();
        assert_eq!(launch.program, OsString::from("/snap/bin/clamui"));
    }

    #[test]
    fn flatpak_relaunches_on_the_host_and_cannot_wait_on_a_pid() {
        let launch = Install {
            flatpak_app_id: Some("io.github.linx_systems.ClamUI".into()),
            appimage: Some("/ignored".into()),
            executable: "/app/bin/clamui".into(),
            ..Install::default()
        }
        .launch();
        assert_eq!(launch.program, OsString::from("flatpak-spawn"));
        assert_eq!(launch.args.first(), Some(&OsString::from("--host")));
        assert_eq!(
            launch.args.last(),
            Some(&OsString::from("io.github.linx_systems.ClamUI"))
        );
        assert!(!launch.shares_pid_namespace);
    }

    #[test]
    fn replaced_binary_is_relaunched_from_its_path() {
        let launch = Install {
            executable: "/usr/bin/clamui (deleted)".into(),
            ..Install::default()
        }
        .launch();
        assert_eq!(launch.program, OsString::from("/usr/bin/clamui"));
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
}
