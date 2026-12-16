//! Start at login. A native install writes an XDG autostart entry; inside
//! Flatpak the sandbox cannot reach the host's autostart folder, so the
//! Background portal writes the entry for us.

use crate::common::{atomic_write, is_flatpak, snap_root, Context};
use crate::{i18n, AppResult};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{atomic::Ordering, mpsc, Arc, Mutex, MutexGuard, TryLockError},
    thread,
    time::Duration,
};
use zbus5::zvariant::{OwnedObjectPath, OwnedValue, Value as DbusValue};

pub const SETTING_KEY: &str = "start_at_login";
/// Launch argument of an autostart entry. The runtime starts in the tray for
/// it, as if "Start in System Tray" were on.
pub const AUTOSTART_ARGUMENT: &str = "--autostart";
const PROGRAM_NAME: &str = "clamui";
const ENTRY_NAME: &str = "io.github.linx_systems.ClamUI.desktop";
const ICON_NAME: &str = "io.github.linx_systems.ClamUI";
const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const REQUEST_INTERFACE: &str = "org.freedesktop.portal.Request";
/// Plain method calls to the portal answer at once; the user's answer comes
/// later as a signal and is waited for without a limit (see
/// [`request_background`]).
const CALL_TIMEOUT: Duration = Duration::from_secs(25);
/// How often a waiting portal request checks whether ClamUI is shutting down.
const SHUTDOWN_POLL: Duration = Duration::from_millis(200);
/// Registered as a job so the native shutdown cancels the wait.
const PORTAL_JOB: &str = "autostart-portal";

/// Per ClamUI instance: one change at a time, because a second change while
/// the portal dialog is open would race the first; and the last answer the
/// portal confirmed, which wins over a stored setting that failed to save.
#[derive(Default)]
struct Changes {
    running: Mutex<()>,
    portal_confirmed: Mutex<Option<bool>>,
}

fn changes(ctx: &Context) -> AppResult<Arc<Changes>> {
    ctx.shared_state(Changes::default)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    /// `$XDG_CONFIG_HOME/autostart/<app id>.desktop`, written by ClamUI.
    DesktopEntry,
    /// `org.freedesktop.portal.Background`, for Flatpak.
    Portal,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::DesktopEntry => "desktop-entry",
            Self::Portal => "portal",
        }
    }
}

/// What the entry's `Exec` key starts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Program {
    /// `clamui` from `PATH`, when the running program cannot be found.
    OnPath,
    /// An absolute path: the AppImage, the snap launcher, or the running
    /// ClamUI.
    File(PathBuf),
}

impl Program {
    fn detect() -> Self {
        if let Some(image) = env::var_os("APPIMAGE")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Self::File(image);
        }
        if snap_root().is_some() {
            // /snap/bin survives refreshes; $SNAP names one revision.
            let name = env::var("SNAP_INSTANCE_NAME")
                .or_else(|_| env::var("SNAP_NAME"))
                .unwrap_or_default();
            if !name.is_empty() && !name.contains('/') {
                return Self::File(Path::new("/snap/bin").join(name));
            }
        }
        // The full path: PATH at login may differ from PATH now.
        env::current_exe()
            .map(without_deleted_suffix)
            .map_or(Self::OnPath, Self::File)
    }

    fn exec(&self) -> AppResult<String> {
        match self {
            Self::OnPath => Ok(PROGRAM_NAME.to_owned()),
            Self::File(path) => exec_argument(
                path.to_str()
                    .ok_or_else(|| "the program path is not valid Unicode".to_owned())?,
            ),
        }
    }
}

/// `/proc/self/exe` names a binary that a package upgrade replaced
/// "<path> (deleted)"; the new binary sits at the original path.
fn without_deleted_suffix(path: PathBuf) -> PathBuf {
    match path
        .to_str()
        .and_then(|text| text.strip_suffix(" (deleted)"))
    {
        Some(original) => PathBuf::from(original),
        None => path,
    }
}

/// Where and how this install starts at login. Injectable for tests.
#[derive(Clone, Debug)]
struct Install {
    method: Method,
    autostart_dir: PathBuf,
    program: Program,
}

impl Install {
    fn from_context(ctx: &Context) -> Self {
        // config_dir is $XDG_CONFIG_HOME/clamui; autostart is its sibling.
        let config_home = ctx
            .paths
            .config_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| ctx.paths.home.join(".config"));
        let method = if is_flatpak() {
            Method::Portal
        } else {
            Method::DesktopEntry
        };
        Self {
            method,
            autostart_dir: config_home.join("autostart"),
            program: match method {
                Method::DesktopEntry => Program::detect(),
                Method::Portal => Program::OnPath,
            },
        }
    }

    fn entry_path(&self) -> PathBuf {
        self.autostart_dir.join(ENTRY_NAME)
    }
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    let install = Install::from_context(ctx);
    match action {
        "status" => Ok(status(ctx, &install)),
        "set" => {
            let enabled = args
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| "autostart.set needs a boolean \"enabled\"".to_owned())?;
            set(ctx, &install, enabled)
        }
        _ => Err(format!("unsupported autostart action: {action}")),
    }
}

fn status(ctx: &Context, install: &Install) -> Value {
    let changes = changes(ctx).ok();
    let enabled = match install.method {
        Method::DesktopEntry => entry_enabled(&install.entry_path()),
        // The portal cannot be asked; use its last answer, else the setting.
        Method::Portal => changes
            .as_deref()
            .and_then(portal_confirmed)
            .unwrap_or_else(|| {
                ctx.settings()
                    .ok()
                    .and_then(|settings| settings.get(SETTING_KEY).and_then(Value::as_bool))
                    .unwrap_or(false)
            }),
    };
    json!({
        "enabled": enabled,
        "method": install.method.name(),
        "busy": changes.is_some_and(|changes| {
            matches!(changes.running.try_lock(), Err(TryLockError::WouldBlock))
        }),
    })
}

/// A portal change may wait for a dialog, so a second one is refused rather
/// than queued; writing the entry is quick and simply waits its turn.
fn begin_change(changes: &Changes, method: Method) -> AppResult<MutexGuard<'_, ()>> {
    match method {
        Method::DesktopEntry => Ok(changes
            .running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())),
        Method::Portal => match changes.running.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                Err("another start at login change is still waiting for an answer".to_owned())
            }
        },
    }
}

fn portal_confirmed(changes: &Changes) -> Option<bool> {
    *changes
        .portal_confirmed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set(ctx: &Context, install: &Install, enabled: bool) -> AppResult<Value> {
    let changes = changes(ctx)?;
    let change = begin_change(&changes, install.method)?;
    match install.method {
        Method::DesktopEntry if enabled => write_entry(install)?,
        Method::DesktopEntry => remove_entry(&install.entry_path())?,
        Method::Portal => {
            let reason = i18n::translate(ctx, "Start ClamUI in the system tray when you log in.");
            request_background(ctx, enabled, &reason)?;
            *changes
                .portal_confirmed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(enabled);
        }
    }
    // The change itself is done; a setting that fails to save is reported
    // next to the new state instead of as a failed change.
    let saved = ctx.update_settings(json!({ SETTING_KEY: enabled }));
    drop(change);
    let mut result = status(ctx, install);
    if let Err(error) = saved {
        result["warning"] = Value::String(error);
    }
    Ok(result)
}

/// An entry is active unless the desktop marked it `Hidden=true`, which is
/// how session settings switch an autostart entry off without deleting it.
fn entry_enabled(path: &Path) -> bool {
    match fs::read_to_string(path) {
        Ok(contents) => !contents
            .lines()
            .map(str::trim)
            .any(|line| line.eq_ignore_ascii_case("Hidden=true")),
        Err(_) => false,
    }
}

fn write_entry(install: &Install) -> AppResult<()> {
    let program = install.program.exec()?;
    let entry = desktop_entry(&format!("{program} {AUTOSTART_ARGUMENT}"));
    atomic_write(&install.entry_path(), entry.as_bytes(), 0o644)
        .map_err(|error| format!("could not write the autostart entry: {error}"))
}

fn remove_entry(path: &Path) -> AppResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "could not remove the autostart entry {}: {error}",
            path.display()
        )),
    }
}

fn desktop_entry(exec: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=ClamUI\n\
         Comment=Start ClamUI in the system tray\n\
         Exec={exec}\n\
         Icon={ICON_NAME}\n\
         Terminal=false\n\
         NoDisplay=true\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// Quotes one argument for an `Exec` key: the Desktop Entry spec's quoting,
/// then its string escaping (a backslash is written twice), and `%` doubled
/// so it is not read as a field code.
fn exec_argument(argument: &str) -> AppResult<String> {
    if argument.chars().any(char::is_control) {
        return Err("the program path contains a control character".to_owned());
    }
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('"');
    for character in argument.chars() {
        match character {
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(character);
            }
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

type PortalAnswer = AppResult<(u32, HashMap<String, OwnedValue>)>;

/// Asks the Background portal to add or remove the autostart entry and waits
/// for its answer.
///
/// There is no timeout: xdg-desktop-portal writes the entry under the same
/// lock as its dialog, so closing an unanswered request cannot stop a later
/// "Allow" from taking effect. Waiting for the real answer keeps the switch
/// truthful; it shows as busy meanwhile. The wait ends early only when the
/// portal leaves the bus, or when ClamUI shuts down (then the outcome is
/// unknown and the setting keeps its old value).
fn request_background(ctx: &Context, autostart: bool, reason: &str) -> AppResult<()> {
    use zbus5::blocking::{connection, fdo::DBusProxy, MessageIterator};
    use zbus5::{message::Type, MatchRule};

    let job = ctx.job(PORTAL_JOB)?;
    let dbus = |error: zbus5::Error| format!("background portal is unavailable: {error}");
    let connection = connection::Builder::session()
        .map_err(dbus)?
        .method_timeout(CALL_TIMEOUT)
        .build()
        .map_err(dbus)?;
    // One stream for the answer and the portal leaving, so both are seen in
    // the order the bus delivered them. It exists before any rule or call.
    let incoming = MessageIterator::from(&connection);
    let bus = DBusProxy::new(&connection).map_err(dbus)?;
    let answers = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(REQUEST_INTERFACE)
        .and_then(|rule| rule.member("Response"))
        .map_err(dbus)?
        .build();
    let departures = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")
        .and_then(|rule| rule.interface("org.freedesktop.DBus"))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.arg(0, PORTAL_NAME))
        .map_err(dbus)?
        .build();
    bus.add_match_rule(answers)
        .map_err(|error| dbus(error.into()))?;
    bus.add_match_rule(departures)
        .map_err(|error| dbus(error.into()))?;

    let token = format!("clamui_{}", uuid::Uuid::new_v4().simple());
    let mut options: HashMap<&str, DbusValue<'_>> = HashMap::new();
    options.insert("handle_token", DbusValue::from(token.as_str()));
    options.insert("reason", DbusValue::from(reason));
    options.insert("autostart", DbusValue::from(autostart));
    options.insert(
        "commandline",
        DbusValue::from(vec![PROGRAM_NAME, AUTOSTART_ARGUMENT]),
    );
    options.insert("dbus-activatable", DbusValue::from(false));
    let reply = connection
        .call_method(
            Some(PORTAL_NAME),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Background"),
            "RequestBackground",
            &("", options),
        )
        .map_err(dbus)?;
    let handle: OwnedObjectPath = reply
        .body()
        .deserialize()
        .map_err(|error| format!("background portal sent an invalid answer: {error}"))?;
    // Only the portal that took the call may answer it.
    let portal = reply
        .header()
        .sender()
        .map(|sender| sender.to_string())
        .ok_or_else(|| "background portal sent an answer without a sender".to_owned())?;

    let (sender, receiver) = mpsc::channel::<PortalAnswer>();
    thread::Builder::new()
        .name("clamui-autostart".into())
        .spawn(move || {
            for message in incoming.flatten() {
                if let Some(answer) = portal_event(&message, &handle, &portal) {
                    let _ = sender.send(answer);
                    return;
                }
            }
        })
        .map_err(|error| format!("could not start the portal request: {error}"))?;

    let answer = loop {
        match receiver.recv_timeout(SHUTDOWN_POLL) {
            Ok(answer) => break answer,
            Err(mpsc::RecvTimeoutError::Timeout) if !job.cancelled.load(Ordering::Acquire) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                break Err("ClamUI closed before the desktop answered".to_owned());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err("background portal closed the request".to_owned());
            }
        }
    };
    // Ends the worker's wait as well.
    let _ = connection.close();
    let (code, results) = answer?;
    portal_outcome(autostart, code, &results)
}

/// The portal's answer to our request, or the portal leaving the bus, which
/// means no answer can come any more. Anything else is not ours.
fn portal_event(message: &zbus5::Message, handle: &str, portal: &str) -> Option<PortalAnswer> {
    let header = message.header();
    let member = header.member()?.as_str();
    let sender = header.sender()?.as_str();
    match member {
        "Response"
            if sender == portal && header.path().map(|path| path.as_str()) == Some(handle) =>
        {
            Some(response_body(message))
        }
        "NameOwnerChanged" if sender == "org.freedesktop.DBus" => {
            let (name, old_owner, _new_owner) = message
                .body()
                .deserialize::<(String, String, String)>()
                .ok()?;
            (name == PORTAL_NAME && old_owner == portal)
                .then(|| Err("the background portal stopped before it answered".to_owned()))
        }
        _ => None,
    }
}

fn response_body(message: &zbus5::Message) -> PortalAnswer {
    message
        .body()
        .deserialize::<(u32, HashMap<String, OwnedValue>)>()
        .map_err(|error| format!("background portal sent an invalid answer: {error}"))
}

fn portal_outcome(
    autostart: bool,
    code: u32,
    results: &HashMap<String, OwnedValue>,
) -> AppResult<()> {
    match code {
        0 => {
            let granted = results
                .get("autostart")
                .and_then(|value| bool::try_from(value).ok())
                .unwrap_or(autostart);
            if autostart && !granted {
                Err("the desktop did not allow ClamUI to start at login".to_owned())
            } else {
                Ok(())
            }
        }
        1 => Err("the background request was declined".to_owned()),
        _ => Err("the background request failed".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Paths;

    fn context(root: &Path) -> Context {
        Context::with_paths(Paths {
            home: root.join("home"),
            config_dir: root.join("config/clamui"),
            data_dir: root.join("data/clamui"),
        })
        .expect("test context")
    }

    fn native(root: &Path, program: Option<&str>) -> Install {
        Install {
            method: Method::DesktopEntry,
            autostart_dir: root.join("config/autostart"),
            program: program.map_or(Program::OnPath, |path| Program::File(path.into())),
        }
    }

    fn exec_line(install: &Install) -> String {
        fs::read_to_string(install.entry_path())
            .expect("autostart entry")
            .lines()
            .find_map(|line| line.strip_prefix("Exec=").map(str::to_owned))
            .expect("Exec line")
    }

    #[test]
    fn native_toggle_writes_and_removes_the_entry_and_records_the_setting() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = native(root.path(), None);

        let on = set(&ctx, &install, true).expect("enable");
        assert_eq!(on["enabled"], true);
        assert_eq!(on["method"], "desktop-entry");
        assert!(on.get("warning").is_none());
        assert_eq!(exec_line(&install), "clamui --autostart");
        assert_eq!(ctx.settings().unwrap()[SETTING_KEY], true);

        let off = set(&ctx, &install, false).expect("disable");
        assert_eq!(off["enabled"], false);
        assert!(!install.entry_path().exists());
        assert_eq!(ctx.settings().unwrap()[SETTING_KEY], false);
        // Turning it off again is not an error.
        set(&ctx, &install, false).expect("disable twice");
    }

    #[test]
    fn native_status_follows_the_entry_not_the_setting() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = native(root.path(), None);
        assert_eq!(status(&ctx, &install)["enabled"], false);

        // An entry copied by hand, as the old guide described, counts.
        fs::create_dir_all(&install.autostart_dir).unwrap();
        fs::write(install.entry_path(), "[Desktop Entry]\nExec=clamui %U\n").unwrap();
        assert_eq!(status(&ctx, &install)["enabled"], true);

        // A desktop that switched it off in its session settings does not.
        fs::write(
            install.entry_path(),
            "[Desktop Entry]\nExec=clamui\nHidden=true\n",
        )
        .unwrap();
        assert_eq!(status(&ctx, &install)["enabled"], false);
    }

    #[test]
    fn portal_status_reads_the_recorded_setting() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = Install {
            method: Method::Portal,
            ..native(root.path(), None)
        };
        let before = status(&ctx, &install);
        assert_eq!(before["enabled"], false);
        assert_eq!(before["method"], "portal");
        ctx.update_settings(json!({ SETTING_KEY: true })).unwrap();
        assert_eq!(status(&ctx, &install)["enabled"], true);
    }

    #[test]
    fn portal_changes_run_one_at_a_time_and_its_answer_wins_over_the_setting() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = Install {
            method: Method::Portal,
            ..native(root.path(), None)
        };
        let changes = changes(&ctx).unwrap();
        {
            let _open_dialog = changes.running.lock().unwrap();
            assert_eq!(status(&ctx, &install)["busy"], true);
            // Refused before the portal is asked.
            assert!(set(&ctx, &install, true).is_err());
        }
        assert_eq!(status(&ctx, &install)["busy"], false);

        *changes.portal_confirmed.lock().unwrap() = Some(true);
        assert_eq!(ctx.settings().unwrap()[SETTING_KEY], false);
        assert_eq!(status(&ctx, &install)["enabled"], true);
    }

    #[test]
    fn appimage_entries_start_the_image_with_a_quoted_path() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = native(root.path(), Some("/home/u/Apps/Clam UI $1 100%.AppImage"));
        set(&ctx, &install, true).expect("enable");
        assert_eq!(
            exec_line(&install),
            r#""/home/u/Apps/Clam UI \\$1 100%%.AppImage" --autostart"#
        );
    }

    #[test]
    fn exec_quoting_escapes_reserved_characters_and_refuses_control_characters() {
        assert_eq!(exec_argument("/a/b").unwrap(), r#""/a/b""#);
        assert_eq!(
            exec_argument(r#"/a"b`c\d"#).unwrap(),
            r#""/a\\"b\\`c\\\\d""#
        );
        assert!(exec_argument("/a\nExec=evil").is_err());
    }

    #[test]
    fn a_setting_that_fails_to_save_does_not_undo_the_change() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        let install = native(root.path(), None);
        // A file where the settings folder should be makes saving fail.
        fs::create_dir_all(ctx.paths.config_dir.parent().unwrap()).unwrap();
        fs::write(&ctx.paths.config_dir, "").unwrap();

        let on = set(&ctx, &install, true).expect("the entry is still written");
        assert_eq!(on["enabled"], true);
        assert!(on["warning"].is_string());
        assert!(install.entry_path().is_file());
    }

    #[test]
    fn program_paths_and_replaced_binaries() {
        assert_eq!(Program::OnPath.exec().unwrap(), "clamui");
        assert_eq!(
            Program::File("/home/u/src/clamui/target/release/clamui".into())
                .exec()
                .unwrap(),
            r#""/home/u/src/clamui/target/release/clamui""#
        );
        assert_eq!(
            without_deleted_suffix("/usr/bin/clamui (deleted)".into()),
            PathBuf::from("/usr/bin/clamui")
        );
        assert_eq!(
            without_deleted_suffix("/usr/bin/clamui".into()),
            PathBuf::from("/usr/bin/clamui")
        );
    }

    #[test]
    fn portal_answers_map_to_results() {
        let mut results = HashMap::new();
        assert!(portal_outcome(true, 0, &results).is_ok());
        results.insert("autostart".to_owned(), OwnedValue::from(false));
        assert!(portal_outcome(true, 0, &results).is_err());
        assert!(portal_outcome(false, 0, &results).is_ok());
        assert!(portal_outcome(true, 1, &HashMap::new()).is_err());
        assert!(portal_outcome(false, 2, &HashMap::new()).is_err());
    }

    #[test]
    fn dispatch_validates_its_arguments() {
        let root = tempfile::tempdir().expect("temporary root");
        let ctx = context(root.path());
        assert!(dispatch(&ctx, "set", json!({ "enabled": "yes" })).is_err());
        assert!(dispatch(&ctx, "remove", json!({})).is_err());
    }

    #[test]
    fn only_our_portal_answers_or_departure_count() {
        use zbus5::Message;
        let handle = "/org/freedesktop/portal/desktop/request/1_7/clamui_x";
        let response = |path: &str, sender: &str| {
            Message::signal(path, REQUEST_INTERFACE, "Response")
                .and_then(|builder| builder.sender(sender))
                .and_then(|builder| builder.build(&(0u32, HashMap::<String, OwnedValue>::new())))
                .unwrap()
        };
        let owner_changed = |name: &str, old: &str| {
            Message::signal(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
            )
            .and_then(|builder| builder.sender("org.freedesktop.DBus"))
            .and_then(|builder| builder.build(&(name, old, "")))
            .unwrap()
        };

        assert!(matches!(
            portal_event(&response(handle, ":1.3"), handle, ":1.3"),
            Some(Ok((0, _)))
        ));
        assert!(portal_event(&response(handle, ":1.9"), handle, ":1.3").is_none());
        assert!(portal_event(&response("/other", ":1.3"), handle, ":1.3").is_none());
        assert!(matches!(
            portal_event(&owner_changed(PORTAL_NAME, ":1.3"), handle, ":1.3"),
            Some(Err(_))
        ));
        assert!(portal_event(&owner_changed(PORTAL_NAME, ":1.4"), handle, ":1.3").is_none());
        assert!(portal_event(&owner_changed("org.example", ":1.3"), handle, ":1.3").is_none());
    }
}
