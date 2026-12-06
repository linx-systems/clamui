//! In-app restart (issue #400): relaunch target selection, detached spawn, the
//! start confirmation, and the startup handshake that keeps the new process
//! from racing the old one for the single-instance D-Bus name.

use clamui_core::capture_bounded_stdout;
use gtk::{gio, gio::prelude::*, glib};
use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    fs, io,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Error strings the frontend maps to its own translated hints.
pub const SCAN_ACTIVE: &str = "scan_active";
pub const UPDATE_ACTIVE: &str = "update_active";
pub const HELPER_INSTALL_ACTIVE: &str = "helper_install_active";
pub const JOBS_ACTIVE: &str = "restart_jobs_active";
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
const ACK_TOKEN_PREFIX: &str = "rV2x";
const SINGLE_INSTANCE_NAME: &str = "io.github.linx_systems.ClamUI.SingleInstance";
/// Below the application ID, so the Flatpak bus proxy lets the app own it.
const READY_NAME_PREFIX: &str = "io.github.linx_systems.ClamUI.Restart.";
const READY_OBJECT: &str = "/io/github/linx_systems/ClamUI/Restart";
const READY_INTERFACE: &str = "io.github.linx_systems.ClamUI.Restart";
const FLATPAK_APP_ID: &str = "io.github.linx_systems.ClamUI";
const APPLICATION_BUS_NAMES: [&str; 2] = [SINGLE_INSTANCE_NAME, FLATPAK_APP_ID];
const FLATPAK_HOST_ARGS: [&str; 2] = ["--host", "--directory=/"];
const FLATPAK_INFO: &str = "/.flatpak-info";
/// Default system installation root; a user installation lives below the home.
const FLATPAK_SYSTEM_ROOT: &str = "/var/lib/flatpak";
/// Host configuration of additional system installations, see
/// flatpak-installation(5). Readable in the sandbox only with host-etc access.
const HOST_INSTALLATIONS_DIR: &str = "/run/host/etc/flatpak/installations.d";
const HOST_ETC: &str = "/run/host/etc";
// Keep file boundaries: GLib merges repeated groups within a file, while
// Flatpak keeps the first valid ID encountered across files.
const HOST_INSTALLATIONS_SCRIPT: &str = r#"
dir=${FLATPAK_CONFIG_DIR-/etc/flatpak}/installations.d
[ -d "$dir" ] || exit 0
for f in "$dir"/*.conf "$dir"/.[!.]* "$dir"/..?*; do
    case "$f" in *.conf) ;; *) continue ;; esac
    [ -f "$f" ] || continue
    cat -- "$f" || exit "$?"
    printf '\0' || exit "$?"
done
"#;
/// How long resolving an installation through the host helper may take.
const HOST_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const HOST_QUERY_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
/// Prefix for the file-based handshake, which also works without a session bus.
const READY_FILE_PREFIX: &str = "clamui-restart-v2-";
/// Covers the whole startup handshake, bus connection included.
const WAIT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the old process waits for the new one to confirm its start.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an accepted replacement waits for the predecessor to shut down.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const BUS_CALL_TIMEOUT: Duration = Duration::from_millis(500);

/// The Flatpak installation the running app was deployed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatpakInstallation {
    System,
    User,
    /// An additional system installation from `installations.d`, by its ID.
    Named(String),
}

impl FlatpakInstallation {
    fn option(&self) -> String {
        match self {
            Self::System => "--system".into(),
            Self::User => "--user".into(),
            Self::Named(name) => format!("--installation={name}"),
        }
    }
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
            let user_data = env::var_os("HOST_XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| glib::home_dir().join(".local/share"));
            let user_root = user_data.join("flatpak");
            let deadline = Instant::now() + HOST_QUERY_TIMEOUT;
            Some(FlatpakTarget::from_info(
                app_id,
                &info,
                &user_root,
                |root, app_id, arch, branch| {
                    host_named_installation(root, app_id, arch, branch, deadline)
                },
                |root, installation, app_id, arch, branch| {
                    verify_host_installation(root, installation, app_id, arch, branch, |args| {
                        host_output(args, remaining(deadline))
                    })
                },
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
            let mut args: Vec<OsString> = FLATPAK_HOST_ARGS
                .into_iter()
                .chain(["flatpak", "run"])
                .map(OsString::from)
                .collect();
            if let Some(installation) = &target.installation {
                args.push(installation.option().into());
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
    /// instead of guessing. The host resolver is called only for a named
    /// installation.
    fn from_info(
        app_id: String,
        info: &str,
        user_root: &Path,
        resolve_named: impl FnOnce(&str, &str, &str, &str) -> Option<String>,
        verify: impl FnOnce(&str, &FlatpakInstallation, &str, &str, &str) -> bool,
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
            .and_then(|path| installation_root(path, &app_id, user_root))
            .ok_or_else(unknown)?;
        let (root, installation) = match root {
            InstallationRoot::System => (FLATPAK_SYSTEM_ROOT, FlatpakInstallation::System),
            InstallationRoot::User => (
                user_root.to_str().ok_or_else(unknown)?,
                FlatpakInstallation::User,
            ),
            InstallationRoot::Other(path) => (
                path,
                resolve_named(path, &app_id, arch, branch)
                    .map(FlatpakInstallation::Named)
                    .ok_or_else(unknown)?,
            ),
        };
        if !verify(root, &installation, &app_id, arch, branch) {
            return Err(unknown());
        }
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
    user_root: &Path,
) -> Option<InstallationRoot<'a>> {
    let marker = format!("/app/{app_id}/");
    let (root, _) = app_path.rsplit_once(&marker)?;
    let root = trim_trailing_slashes(root);
    if root.is_empty() || !root.starts_with('/') {
        None
    } else if root == FLATPAK_SYSTEM_ROOT {
        Some(InstallationRoot::System)
    } else if user_root.as_os_str() == root {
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

/// Apply Flatpak 1.18.6's keyfile and first-ID-wins rules in enumeration order.
fn named_installation(root: &str, configs: &[&str]) -> Option<String> {
    let mut seen = HashSet::new();
    let mut matching = None;
    for config in configs {
        for (id, path) in installation_paths(config)? {
            if !seen.insert(id.clone()) {
                continue;
            }
            if matches_root(&path?, root) && matching.replace(id).is_some() {
                return None;
            }
        }
    }
    matching
}

fn installation_paths(config: &str) -> Option<Vec<(String, Option<glib::GString>)>> {
    let keyfile = glib::KeyFile::new();
    keyfile
        .load_from_data(config, glib::KeyFileFlags::NONE)
        .ok()?;
    Some(
        keyfile
            .groups()
            .iter()
            .filter_map(|group| {
                let id = group.strip_prefix("Installation \"")?.strip_suffix('"')?;
                is_installation_id(id).then(|| (id.to_owned(), keyfile.string(group, "Path").ok()))
            })
            .collect(),
    )
}

fn is_installation_id(name: &str) -> bool {
    !matches!(name, "" | "user" | "default" | "system")
        && name.len() <= 80
        && name.is_ascii()
        && !name.contains([' ', '/', '\n'])
}

fn matches_root(path: &str, root: &str) -> bool {
    Path::new(path).is_absolute()
        && gio::File::for_path(path).path() == gio::File::for_path(root).path()
}

fn visible_installation_configs() -> Option<Vec<String>> {
    let directory = gio::File::for_path(HOST_INSTALLATIONS_DIR);
    // GIO's enumeration order is the one Flatpak uses to resolve duplicates.
    let entries = directory
        .enumerate_children(
            "standard::name,standard::type",
            gio::FileQueryInfoFlags::NONE,
            gio::Cancellable::NONE,
        )
        .ok()?;
    let mut configs = Vec::new();
    while let Some(info) = entries.next_file(gio::Cancellable::NONE).ok()? {
        if info.file_type() == gio::FileType::Regular
            && info
                .name()
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(b".conf")
        {
            configs.push(fs::read_to_string(entries.child(&info).path()?).ok()?);
        }
    }
    Some(configs)
}

fn host_named_installation(
    root: &str,
    app_id: &str,
    arch: &str,
    branch: &str,
    deadline: Instant,
) -> Option<String> {
    if Path::new(HOST_ETC).is_dir() {
        if let Some(configs) = visible_installation_configs() {
            let configs: Vec<_> = configs.iter().map(String::as_str).collect();
            return named_installation(root, &configs);
        }
    }

    let configs = host_output(
        &["sh", "-c", HOST_INSTALLATIONS_SCRIPT],
        remaining(deadline),
    )?;
    let mut candidates = HashSet::new();
    for config in configs.split_terminator('\0') {
        for (id, path) in installation_paths(config)? {
            if path.is_some_and(|path| matches_root(&path, root)) {
                candidates.insert(id);
            }
        }
    }

    // Shell enumeration does not use GIO's order. Ask Flatpak itself
    // which deployment each candidate ID actually selects on the host.
    let mut matching = None;
    for id in candidates {
        let installation = FlatpakInstallation::Named(id.clone());
        if verify_host_installation(root, &installation, app_id, arch, branch, |args| {
            host_output(args, remaining(deadline))
        }) && matching.replace(id).is_some()
        {
            return None;
        }
    }
    (Instant::now() < deadline).then_some(matching).flatten()
}

fn verify_host_installation(
    root: &str,
    installation: &FlatpakInstallation,
    app_id: &str,
    arch: &str,
    branch: &str,
    output: impl FnOnce(&[&str]) -> Option<String>,
) -> bool {
    // Use the same host helper and installation selector as flatpak run.
    // Its FLATPAK_CONFIG_DIR and data home can differ from the sandbox's.
    let location = output(&[
        "flatpak",
        "info",
        &installation.option(),
        "--show-location",
        &format!("--arch={arch}"),
        "--",
        app_id,
        branch,
    ]);
    let marker = format!("/app/{app_id}/{arch}/{branch}/");
    location.is_some_and(|location| {
        location
            .strip_suffix('\n')
            .unwrap_or(&location)
            .rsplit_once(&marker)
            .is_some_and(|(path, deployment)| {
                !deployment.is_empty()
                    && !deployment.contains(['\n', '/'])
                    && matches_root(path, root)
            })
    })
}

fn host_output(args: &[&str], limit: Duration) -> Option<String> {
    let mut command = Command::new("flatpak-spawn");
    command
        .args(FLATPAK_HOST_ARGS)
        .arg("--watch-bus")
        .args(args);
    capture_bounded_stdout(command, limit, HOST_QUERY_OUTPUT_LIMIT)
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
    format!("{ACK_TOKEN_PREFIX}{}x{nanos}", process::id())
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

struct ReadyFile {
    ready: PathBuf,
    accepted: PathBuf,
}

impl ReadyFile {
    fn new(dir: &Path, token: &str) -> Self {
        let ready = ready_file(dir, token);
        let accepted = ready.with_extension("accepted");
        Self { ready, accepted }
    }

    fn publish(&self) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.ready)
    }

    fn accept(&self) -> bool {
        ready_file_present(&self.ready) && fs::rename(&self.ready, &self.accepted).is_ok()
    }

    fn accepted(&self, published: &fs::File) -> bool {
        let Ok(ready) = published.metadata() else {
            return false;
        };
        fs::symlink_metadata(&self.accepted).is_ok_and(|accepted| {
            accepted.is_file() && (accepted.dev(), accepted.ino()) == (ready.dev(), ready.ino())
        })
    }

    fn withdraw(&self, published: &fs::File) -> bool {
        // Unlinking the ready file races with the predecessor's atomic rename.
        // Check acceptance after unlinking so either outcome is definitive.
        let _ = fs::remove_file(&self.ready);
        let accepted = self.accepted(published);
        if accepted {
            let _ = fs::remove_file(&self.accepted);
        }
        accepted
    }
}

struct BusReady {
    accepted: Arc<Mutex<bool>>,
    deadline: Instant,
}

#[zbus::interface(name = "io.github.linx_systems.ClamUI.Restart")]
impl BusReady {
    fn accept(&self) -> bool {
        let mut accepted = self.accepted.lock().expect("restart acceptance poisoned");
        if Instant::now() >= self.deadline {
            return false;
        }
        *accepted = true;
        true
    }
}

fn accept_on_bus(bus: &zbus::Connection, name: &str, limit: Duration) -> bool {
    block_on_with_timeout(
        bus.call_method(
            Some(name),
            READY_OBJECT,
            Some(READY_INTERFACE),
            "Accept",
            &(),
        ),
        limit,
    )
    .and_then(Result::ok)
    .and_then(|reply| reply.body().deserialize::<bool>().ok())
    .unwrap_or(false)
}

/// Starts the new process detached from this one and waits until it has
/// confirmed its start. Only then may the caller exit; on an error this
/// process keeps running.
pub fn start(launch: &Launch) -> Result<(), String> {
    let deadline = Instant::now() + CONFIRM_TIMEOUT;
    let bus =
        block_on_with_timeout(zbus::Connection::session(), BUS_CALL_TIMEOUT).and_then(Result::ok);
    let file = ready_dir().map(|dir| ReadyFile::new(&dir, &launch.ready_token));
    if bus.is_none() && file.is_none() {
        // Nothing the new process could confirm its start through.
        return Err(START_UNCONFIRMED.to_owned());
    }
    let mut child = spawn(launch)
        .map_err(|error| format!("could not start the new ClamUI process: {error}"))?;
    let name = ready_name(&launch.ready_token);
    let result = confirm_started(&mut child, deadline, || {
        file.as_ref().is_some_and(ReadyFile::accept)
            || bus.as_ref().is_some_and(|bus| {
                accept_on_bus(bus, &name, remaining(deadline).min(BUS_CALL_TIMEOUT))
            })
    });
    if result.is_err() {
        // Kill a hung local launcher before reaping it. A detached host
        // replacement that already started still has its own acceptance limit.
        stop_unconfirmed_launcher(&mut child);
        if let Some(file) = file {
            let _ = fs::remove_file(file.ready);
        }
    }
    result
}

fn stop_unconfirmed_launcher(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            return Err(format!(
                "the new ClamUI process exited before it started ({status})"
            ));
        }
        if ready() {
            return Ok(());
        }
        thread::sleep(POLL_INTERVAL.min(remaining(deadline)));
    }
    Err(START_UNCONFIRMED.to_owned())
}

/// A restart mounts its frontend before advertising readiness. It may acquire
/// the single-instance name and show the window only after the handover.
pub struct Replacement {
    pid: Option<u32>,
    token: String,
    deadline: Instant,
}

impl Replacement {
    pub fn from_environment() -> Result<Option<Self>, String> {
        let restarted = env::var_os(RESTARTED_ENV).is_some();
        let pid = env::var(WAIT_PID_ENV).ok();
        let token = env::var(READY_TOKEN_ENV).ok();
        // The markers must not reach helpers or another restart's child.
        env::remove_var(RESTARTED_ENV);
        env::remove_var(WAIT_PID_ENV);
        env::remove_var(READY_TOKEN_ENV);
        if !restarted {
            return Ok(None);
        }
        let pid = pid
            .as_deref()
            .and_then(|raw| parse_wait_pid(raw, process::id()));
        let token = token
            .filter(|token| parse_ready_token(token).is_some())
            .ok_or_else(|| START_UNCONFIRMED.to_owned())?;
        Ok(Some(Self {
            pid,
            token,
            deadline: Instant::now() + WAIT_TIMEOUT,
        }))
    }

    /// The native event loop keeps running while this worker waits for React.
    pub fn handover(self, frontend: mpsc::Receiver<Result<(), ()>>) -> Result<(), String> {
        if frontend.recv_timeout(remaining(self.deadline)) != Ok(Ok(())) {
            return Err(START_UNCONFIRMED.into());
        }
        let bus = block_on_with_timeout(
            zbus::Connection::session(),
            remaining(self.deadline).min(BUS_CALL_TIMEOUT),
        )
        .and_then(Result::ok);
        let file = ready_dir().map(|dir| ReadyFile::new(&dir, &self.token));
        self.handover_with(bus.as_ref(), file.as_ref(), SHUTDOWN_GRACE)
    }

    fn handover_with(
        &self,
        bus: Option<&zbus::Connection>,
        file: Option<&ReadyFile>,
        shutdown_grace: Duration,
    ) -> Result<(), String> {
        let unconfirmed = || START_UNCONFIRMED.to_owned();
        if Instant::now() >= self.deadline || (bus.is_none() && self.pid.is_none()) {
            return Err(unconfirmed());
        }
        // GTK and Tauri use separate bus connections. Capture their owners
        // before the readiness signal lets the predecessor begin shutdown.
        let predecessor = bus
            .map(|bus| BusPredecessor::capture(bus, remaining(self.deadline)))
            .transpose()?;
        let name = ready_name(&self.token);
        if !self.token.starts_with(ACK_TOKEN_PREFIX) {
            // Releases using the first protocol observe only the ready name.
            // Require the old instance's bus name before publishing and its
            // release afterwards. With no bus we cannot verify that handover.
            let bus = bus.ok_or_else(unconfirmed)?;
            if predecessor
                .as_ref()
                .is_some_and(|old| old.owners[0].is_some())
                && block_on_with_timeout(
                    bus.request_name_with_flags(
                        name.as_str(),
                        zbus::fdo::RequestNameFlags::DoNotQueue.into(),
                    ),
                    remaining(self.deadline).min(BUS_CALL_TIMEOUT),
                )
                .is_some_and(|result| result.is_ok())
            {
                return self.wait_for_predecessor(predecessor.as_ref(), self.deadline);
            }
            return Err(unconfirmed());
        }

        let file = file.and_then(|file| Some((file, file.publish().ok()?)));
        let accepted = Arc::new(Mutex::new(false));
        let bus_ready = bus.is_some_and(|bus| {
            block_on_with_timeout(
                async {
                    bus.object_server()
                        .at(
                            READY_OBJECT,
                            BusReady {
                                accepted: accepted.clone(),
                                deadline: self.deadline,
                            },
                        )
                        .await?;
                    bus.request_name_with_flags(
                        name.as_str(),
                        zbus::fdo::RequestNameFlags::DoNotQueue.into(),
                    )
                    .await
                },
                remaining(self.deadline).min(BUS_CALL_TIMEOUT),
            )
            .is_some_and(|result| result.is_ok())
        });
        if file.is_some() || bus_ready {
            wait_until(self.deadline, || {
                file.as_ref()
                    .is_some_and(|(file, published)| file.accepted(published))
                    || *accepted.lock().expect("restart acceptance poisoned")
            });
        }
        let file_accepted = file.is_some_and(|(file, published)| file.withdraw(&published));
        if file_accepted || *accepted.lock().expect("restart acceptance poisoned") {
            // Once accepted, the predecessor gets a separate grace period to
            // exit. It might hang or miss the D-Bus Accept reply.
            return self
                .wait_for_predecessor(predecessor.as_ref(), Instant::now() + shutdown_grace);
        }
        Err(unconfirmed())
    }

    fn wait_for_predecessor(
        &self,
        bus: Option<&BusPredecessor<'_>>,
        deadline: Instant,
    ) -> Result<(), String> {
        loop {
            if Instant::now() >= deadline {
                return Err(START_UNCONFIRMED.into());
            }
            let bus_released = bus
                .map(|old| old.released(remaining(deadline).min(BUS_CALL_TIMEOUT)))
                .transpose()?
                .unwrap_or(true);
            if bus_released && self.pid.is_none_or(|pid| !process_alive(pid)) {
                return Ok(());
            }
            thread::sleep(POLL_INTERVAL.min(remaining(deadline)));
        }
    }
}

type ApplicationNameOwners = [Option<zbus::names::OwnedUniqueName>; APPLICATION_BUS_NAMES.len()];

struct BusPredecessor<'a> {
    bus: &'a zbus::Connection,
    owners: ApplicationNameOwners,
}

impl<'a> BusPredecessor<'a> {
    fn capture(bus: &'a zbus::Connection, limit: Duration) -> Result<Self, String> {
        Ok(Self {
            bus,
            owners: application_name_owners(bus, limit.min(BUS_CALL_TIMEOUT))
                .ok_or_else(|| START_UNCONFIRMED.to_owned())?,
        })
    }

    fn released(&self, limit: Duration) -> Result<bool, String> {
        let current = application_name_owners(self.bus, limit);
        if self.bus.is_closed() {
            return Err(START_UNCONFIRMED.into());
        }
        let Some(current) = current else {
            // An unanswered query leaves ownership unknown. Retry within the
            // handover deadline while the connection is still alive.
            return Ok(false);
        };
        for (owner, previous) in current.iter().zip(&self.owners) {
            if owner.is_some() && owner != previous {
                // Another instance won activation. Leave its registrations alone.
                return Err(START_UNCONFIRMED.into());
            }
        }
        Ok(current.iter().all(Option::is_none))
    }
}

fn application_name_owners(
    bus: &zbus::Connection,
    limit: Duration,
) -> Option<ApplicationNameOwners> {
    block_on_with_timeout(
        async {
            let proxy = zbus::fdo::DBusProxy::new(bus).await?;
            let mut owners = [None, None];
            for (name, owner) in APPLICATION_BUS_NAMES.into_iter().zip(&mut owners) {
                *owner = match proxy
                    .get_name_owner(name.try_into().map_err(zbus::Error::from)?)
                    .await
                {
                    Ok(owner) => Some(owner),
                    Err(zbus::fdo::Error::NameHasNoOwner(_)) => None,
                    Err(error) => return Err(error),
                };
            }
            Ok(owners)
        },
        limit,
    )
    .and_then(Result::ok)
}

fn wait_until(deadline: Instant, mut ready: impl FnMut() -> bool) -> bool {
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        thread::sleep(POLL_INTERVAL.min(remaining(deadline)));
    }
    false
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

/// An unanswered query is not proof that the name has been released.
#[cfg(test)]
fn name_owned_within(bus: &zbus::Connection, name: &str, limit: Duration) -> Option<bool> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "rV2x42x1";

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

    fn no_configs(_: &str, _: &str, _: &str, _: &str) -> Option<String> {
        panic!("the host configuration is only read for a non-default installation")
    }

    fn skip_location_check(_: &str, _: &FlatpakInstallation, _: &str, _: &str, _: &str) -> bool {
        true
    }

    fn target(info: &str, configs: Option<&str>) -> Result<FlatpakTarget, String> {
        FlatpakTarget::from_info(
            APP_ID.into(),
            info,
            Path::new("/home/u/.local/share/flatpak"),
            |root, _, _, _| named_installation(root, &[configs?]),
            skip_location_check,
        )
    }

    fn custom_info(root: &str) -> String {
        SYSTEM_INFO.replace("app-path=/var/lib/flatpak/", &format!("app-path={root}/"))
    }

    #[test]
    fn flatpak_relaunches_the_running_deployment_on_the_host_from_root() {
        let target = FlatpakTarget::from_info(
            APP_ID.into(),
            SYSTEM_INFO,
            Path::new("/home/u/.local/share/flatpak"),
            no_configs,
            skip_location_check,
        )
        .unwrap();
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
                "--env=CLAMUI_RESTART_TOKEN=rV2x42x1",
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
        let launch = flatpak(
            FlatpakTarget::from_info(
                APP_ID.into(),
                &info,
                Path::new("/home/u/.local/share/flatpak"),
                no_configs,
                skip_location_check,
            )
            .unwrap(),
        );
        let args = args(&launch);
        assert!(args.contains(&"--user"), "{args:?}");
        assert!(!args.contains(&"--system"), "{args:?}");
        assert!(args.contains(&"--arch=aarch64"), "{args:?}");
        assert!(args.contains(&"--branch=beta"), "{args:?}");
    }

    #[test]
    fn flatpak_user_installation_below_a_custom_data_home_is_relaunched_with_user() {
        let info = custom_info("/data/u/xdg/flatpak");
        let target = FlatpakTarget::from_info(
            APP_ID.into(),
            &info,
            Path::new("/data/u/xdg/flatpak"),
            no_configs,
            skip_location_check,
        )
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
    fn flatpak_does_not_classify_a_named_installation_by_a_user_path_suffix() {
        let root = "/srv/shared/.local/share/flatpak";
        let configs = format!("[Installation \"shared\"]\nPath={root}\n");
        assert_eq!(
            target(&custom_info(root), Some(&configs))
                .unwrap()
                .installation,
            Some(FlatpakInstallation::Named("shared".into()))
        );
    }

    #[test]
    fn all_flatpak_launch_targets_must_match_the_host_selected_installation() {
        let user_root = Path::new("/home/u/.local/share/flatpak");
        for (root, option) in [
            (FLATPAK_SYSTEM_ROOT, "--system"),
            (user_root.to_str().unwrap(), "--user"),
            ("/srv/visible", "--installation=extra"),
        ] {
            let info = custom_info(root);
            let target = |location: Option<String>| {
                FlatpakTarget::from_info(
                    APP_ID.into(),
                    &info,
                    user_root,
                    |_, _, _, _| Some("extra".into()),
                    |root, installation, app_id, arch, branch| {
                        verify_host_installation(root, installation, app_id, arch, branch, |args| {
                            assert_eq!(
                                args,
                                [
                                    "flatpak",
                                    "info",
                                    option,
                                    "--show-location",
                                    "--arch=x86_64",
                                    "--",
                                    APP_ID,
                                    "stable"
                                ],
                            );
                            location
                        })
                    },
                )
            };

            // The helper can map the visible installation ID or a default
            // selector to a different path. Only the matching root may run.
            for invalid in [
                None,
                Some(format!("/srv/host/app/{APP_ID}/x86_64/stable/updated\n")),
                Some(format!("{root}/app/{APP_ID}/x86_64/beta/updated\n")),
            ] {
                assert_eq!(target(invalid), Err(FLATPAK_TARGET_UNKNOWN.into()));
            }
            let target =
                target(Some(format!("{root}/app/{APP_ID}/x86_64/stable/updated\n"))).unwrap();
            assert!(args(&flatpak(target)).contains(&option));
        }
    }

    #[test]
    fn flatpak_duplicate_id_uses_the_first_configuration_file() {
        let first = "[Installation \"shared\"]\nPath=/srv/first\n";
        let duplicate = "[Installation \"shared\"]\nPath=/srv/second\nPriority=100\n";
        let files = [first, duplicate];
        assert_eq!(
            named_installation("/srv/first", &files).as_deref(),
            Some("shared")
        );
        assert_eq!(named_installation("/srv/second", &files), None);
        assert_eq!(
            named_installation("/srv/second", &[duplicate, first]).as_deref(),
            Some("shared")
        );
    }

    #[test]
    fn flatpak_repeated_keys_in_one_file_use_glib_keyfile_semantics() {
        let config = "[Installation \"shared\"]\nPath=/srv/first\n[Installation \"shared\"]\nPath=/srv/second\n";
        assert_eq!(named_installation("/srv/first", &[config]), None);
        assert_eq!(
            named_installation("/srv/second", &[config]).as_deref(),
            Some("shared")
        );
    }

    #[test]
    fn command_output_drains_more_than_a_pipe_buffer() {
        let mut command = Command::new("sh");
        command.args(["-c", "head -c 262144 /dev/zero"]);
        assert_eq!(
            capture_bounded_stdout(command, Duration::from_secs(5), HOST_QUERY_OUTPUT_LIMIT)
                .unwrap()
                .len(),
            262_144
        );
    }

    #[test]
    fn command_output_rejects_partial_output_followed_by_a_read_failure() {
        let dir = env::temp_dir().join(format!("clamui-host-query-{}", new_ready_token()));
        fs::create_dir_all(dir.join("installations.d")).unwrap();
        fs::write(dir.join("installations.d/extra.conf"), "").unwrap();
        let cat = dir.join("cat");
        fs::write(&cat, "#!/bin/sh\nprintf partial\nexit 23\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cat, fs::Permissions::from_mode(0o700)).unwrap();
        let path = env::join_paths(
            [dir.clone()]
                .into_iter()
                .chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
        )
        .unwrap();
        let mut command = Command::new("sh");
        command
            .args(["-c", HOST_INSTALLATIONS_SCRIPT])
            .env("FLATPAK_CONFIG_DIR", &dir)
            .env("PATH", path);
        assert_eq!(command.output().unwrap().status.code(), Some(23));
        assert_eq!(
            capture_bounded_stdout(command, Duration::from_secs(5), HOST_QUERY_OUTPUT_LIMIT),
            None
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn command_output_times_out_while_a_pipe_is_still_open() {
        let mut command = Command::new("sh");
        command.args(["-c", "printf partial; exec sleep 10"]);
        let start = Instant::now();
        assert_eq!(
            capture_bounded_stdout(command, Duration::from_millis(200), HOST_QUERY_OUTPUT_LIMIT),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(2));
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
                FlatpakTarget::from_info(APP_ID.into(), info, Path::new("/home/u/.local/share/flatpak"), no_configs, skip_location_check),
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
        stop_unconfirmed_launcher(&mut child);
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
    fn an_unconfirmed_launcher_is_killed_and_reaped() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id();
        assert_eq!(
            confirm_started(&mut child, Instant::now(), || false),
            Err(START_UNCONFIRMED.into())
        );
        stop_unconfirmed_launcher(&mut child);
        assert!(child.try_wait().unwrap().is_some());
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn a_ready_file_is_accepted_only_by_renaming_it() {
        let dir = env::temp_dir().join(format!("clamui-restart-test-{}", new_ready_token()));
        fs::create_dir(&dir).unwrap();
        let file = ReadyFile::new(&dir, TOKEN);
        std::os::unix::fs::symlink(dir.join("elsewhere"), &file.ready).unwrap();
        assert!(file.publish().is_err());
        assert!(!file.accept());
        assert!(!dir.join("elsewhere").exists());
        fs::remove_file(&file.ready).unwrap();

        let published = file.publish().unwrap();
        fs::write(&file.accepted, "").unwrap();
        assert!(!file.accepted(&published));
        assert!(file.accept());
        assert!(file.accepted(&published));
        assert!(!file.ready.exists());
        assert!(file.withdraw(&published));
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn without_a_bus_an_unaccepted_replacement_exits_and_cleans_up() {
        let dir = env::temp_dir().join(format!("clamui-restart-test-{}", new_ready_token()));
        fs::create_dir(&dir).unwrap();
        let file = ReadyFile::new(&dir, TOKEN);
        let replacement = Replacement {
            pid: Some(u32::MAX),
            token: TOKEN.into(),
            deadline: Instant::now() + Duration::from_millis(200),
        };

        // Even if the old PID is gone, the replacement needs acceptance.
        assert_eq!(
            replacement.handover_with(None, Some(&file), SHUTDOWN_GRACE),
            Err(START_UNCONFIRMED.to_owned())
        );
        assert!(!file.accept());
        assert!(!file.accepted.exists());
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn after_acceptance_the_replacement_waits_past_the_startup_deadline() {
        let dir = env::temp_dir().join(format!("clamui-restart-test-{}", new_ready_token()));
        fs::create_dir(&dir).unwrap();
        let file = ReadyFile::new(&dir, TOKEN);
        let mut old_process = Command::new("sleep").arg("10").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let replacement = Replacement {
            pid: Some(old_process.id()),
            token: TOKEN.into(),
            deadline,
        };
        thread::scope(|scope| {
            let waiter =
                scope.spawn(|| replacement.handover_with(None, Some(&file), SHUTDOWN_GRACE));
            assert!(wait_until(deadline, || file.accept()));
            assert!(wait_until(deadline, || !file.accepted.exists()));
            thread::sleep(remaining(deadline) + 2 * POLL_INTERVAL);
            let still_waiting = !waiter.is_finished();
            old_process.kill().unwrap();
            old_process.wait().unwrap();
            assert!(
                still_waiting,
                "accepted replacement left while predecessor was still active"
            );
            assert_eq!(waiter.join().unwrap(), Ok(()));
        });
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn file_acceptance_expires_while_the_predecessor_is_still_running() {
        let dir = env::temp_dir().join(format!("clamui-restart-test-{}", new_ready_token()));
        fs::create_dir(&dir).unwrap();
        let file = ReadyFile::new(&dir, TOKEN);
        let mut predecessor = Command::new("sleep").arg("10").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let replacement = Replacement {
            pid: Some(predecessor.id()),
            token: TOKEN.into(),
            deadline,
        };

        thread::scope(|scope| {
            let (sender, result) = mpsc::channel();
            let ready_file = &file;
            scope.spawn(move || {
                let outcome =
                    replacement.handover_with(None, Some(ready_file), Duration::from_millis(200));
                let _ = sender.send(outcome);
            });
            let accepted = wait_until(deadline, || file.accept());
            let outcome = result.recv_timeout(Duration::from_secs(1));
            let still_running = predecessor.try_wait().unwrap().is_none();
            stop_unconfirmed_launcher(&mut predecessor);

            assert!(accepted);
            assert!(still_running);
            assert_eq!(outcome.unwrap(), Err(START_UNCONFIRMED.to_owned()));
            assert!(!file.ready.exists());
            assert!(!file.accepted.exists());
        });
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn confirmation_cannot_accept_a_ready_signal_after_the_deadline() {
        let (result, _) = confirm("exec sleep 10", Duration::ZERO, true);
        assert_eq!(result, Err(START_UNCONFIRMED.to_owned()));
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
    fn the_bus_handshake_needs_explicit_acceptance() {
        let limit = Duration::from_secs(5);
        let connect =
            || block_on_with_timeout(zbus::Connection::session(), limit).and_then(Result::ok);
        let Some(old) = connect() else {
            assert!(env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none());
            return;
        };
        let token = new_ready_token();
        let name = ready_name(&token);
        assert_eq!(name_owned_within(&old, &name, limit), Some(false));
        let run = |token: String, pid| {
            let new = connect().unwrap();
            let name = ready_name(&token);
            let deadline = Instant::now() + limit;
            let replacement = Replacement {
                pid,
                token,
                deadline,
            };
            thread::scope(|scope| {
                let waiter = scope.spawn(|| {
                    replacement.handover_with(Some(&new), None, Duration::from_millis(200))
                });
                assert!(wait_until(deadline, || name_owned_within(
                    &old,
                    &name,
                    BUS_CALL_TIMEOUT
                ) == Some(true)));
                assert!(!waiter.is_finished());
                assert!(accept_on_bus(&old, &name, BUS_CALL_TIMEOUT));
                waiter.join().unwrap()
            })
        };
        assert_eq!(run(token, None), Ok(()));
        // Simulate acceptance with a predecessor that stays open. Give the
        // subprocess its own limit so a regression cannot hang the test.
        let mut predecessor = Command::new("sleep").arg("8").spawn().unwrap();
        let unconfirmed = run(new_ready_token(), Some(predecessor.id()));
        stop_unconfirmed_launcher(&mut predecessor);
        assert_eq!(unconfirmed, Err(START_UNCONFIRMED.to_owned()));
    }

    struct HandoverBus {
        daemon: Child,
        address: String,
    }

    impl HandoverBus {
        fn start() -> Self {
            use std::io::BufRead;

            let daemon = Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut bus = Self {
                daemon,
                address: String::new(),
            };
            io::BufReader::new(bus.daemon.stdout.take().unwrap())
                .read_line(&mut bus.address)
                .unwrap();
            assert!(!bus.address.trim().is_empty());
            bus
        }

        fn connect(&self) -> zbus::Connection {
            block_on_with_timeout(
                async {
                    zbus::connection::Builder::address(self.address.trim())?
                        .build()
                        .await
                },
                Duration::from_secs(5),
            )
            .unwrap()
            .unwrap()
        }
    }

    impl Drop for HandoverBus {
        fn drop(&mut self) {
            stop_unconfirmed_launcher(&mut self.daemon);
        }
    }

    fn accept_replacement_on_disk(bus: zbus::Connection) -> mpsc::Receiver<Result<(), String>> {
        let token = new_ready_token();
        let dir = env::temp_dir().join(format!("clamui-restart-test-{token}"));
        fs::create_dir(&dir).unwrap();
        let file = ReadyFile::new(&dir, &token);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (sender, result) = mpsc::channel();
        thread::spawn(move || {
            let replacement = Replacement {
                pid: None,
                token,
                deadline,
            };
            let file = ReadyFile::new(&dir, &replacement.token);
            let outcome = replacement.handover_with(Some(&bus), Some(&file), SHUTDOWN_GRACE);
            let _ = fs::remove_dir_all(&dir);
            let _ = sender.send(outcome);
        });
        assert!(wait_until(deadline, || file.accept()));
        assert!(wait_until(deadline, || !file.accepted.exists()));
        result
    }

    #[test]
    fn an_accepted_replacement_exits_if_another_instance_takes_over() {
        let bus = HandoverBus::start();
        let old = bus.connect();
        let other = bus.connect();
        tauri::async_runtime::block_on(async {
            old.request_name(SINGLE_INSTANCE_NAME).await.unwrap();
            // Queue the next instance so ownership changes without a gap.
            let reply = other
                .request_name_with_flags(SINGLE_INSTANCE_NAME, enumflags2::BitFlags::empty())
                .await
                .unwrap();
            assert_eq!(reply, zbus::fdo::RequestNameReply::InQueue);
        });
        let result = accept_replacement_on_disk(bus.connect());
        tauri::async_runtime::block_on(old.close()).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(2)).unwrap(),
            Err(START_UNCONFIRMED.to_owned())
        );
    }

    #[test]
    fn an_accepted_replacement_retries_a_timed_out_bus_query() {
        let bus = HandoverBus::start();
        let old = bus.connect();
        tauri::async_runtime::block_on(old.request_name(SINGLE_INSTANCE_NAME)).unwrap();
        let result = accept_replacement_on_disk(bus.connect());

        // Pause the private daemon for longer than a full owner query, then
        // let the predecessor release its name on the same connection.
        let signal = |signal: &str| {
            assert!(Command::new("kill")
                .args([signal, &bus.daemon.id().to_string()])
                .status()
                .unwrap()
                .success());
        };
        signal("-STOP");
        let while_paused = result.recv_timeout(2 * BUS_CALL_TIMEOUT + POLL_INTERVAL);
        signal("-CONT");
        tauri::async_runtime::block_on(old.close()).unwrap();

        assert_eq!(while_paused, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(result.recv_timeout(Duration::from_secs(2)).unwrap(), Ok(()));
    }

    #[test]
    fn an_accepted_replacement_exits_if_the_session_bus_disconnects() {
        let bus = HandoverBus::start();
        let old = bus.connect();
        tauri::async_runtime::block_on(old.request_name(FLATPAK_APP_ID)).unwrap();
        let result = accept_replacement_on_disk(bus.connect());
        drop(bus);
        assert_eq!(
            result.recv_timeout(Duration::from_secs(2)).unwrap(),
            Err(START_UNCONFIRMED.to_owned())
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
