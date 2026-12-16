//! Start at login. A native install writes an XDG autostart entry; inside
//! Flatpak the sandbox cannot reach the host's autostart folder, so the
//! Background portal writes the entry for us.

use crate::common::{atomic_write, is_flatpak, Context};
use crate::{i18n, AppResult};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};
use zbus5::zvariant::{OwnedObjectPath, OwnedValue, Value as DbusValue};

pub const SETTING_KEY: &str = "start_at_login";
/// Launch argument of an autostart entry. The runtime starts in the tray for
/// it, as if "Start in System Tray" were on.
pub const AUTOSTART_ARGUMENT: &str = "--autostart";
const ENTRY_NAME: &str = "io.github.linx_systems.ClamUI.desktop";
const ICON_NAME: &str = "io.github.linx_systems.ClamUI";
/// The portal may ask the user first (GNOME shows a dialog), so allow time
/// for an answer, but do not keep the operation open forever.
const PORTAL_TIMEOUT: Duration = Duration::from_secs(120);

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

/// Where and how this install starts at login. Injectable for tests.
#[derive(Clone, Debug)]
struct Install {
    method: Method,
    autostart_dir: PathBuf,
    appimage: Option<PathBuf>,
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
        Self {
            method: if is_flatpak() {
                Method::Portal
            } else {
                Method::DesktopEntry
            },
            autostart_dir: config_home.join("autostart"),
            appimage: std::env::var_os("APPIMAGE")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute()),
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
    let enabled = match install.method {
        Method::DesktopEntry => entry_enabled(&install.entry_path()),
        // The portal cannot be asked; the setting records its last answer.
        Method::Portal => ctx
            .settings()
            .ok()
            .and_then(|settings| settings.get(SETTING_KEY).and_then(Value::as_bool))
            .unwrap_or(false),
    };
    json!({ "enabled": enabled, "method": install.method.name() })
}

fn set(ctx: &Context, install: &Install, enabled: bool) -> AppResult<Value> {
    match install.method {
        Method::DesktopEntry if enabled => write_entry(install)?,
        Method::DesktopEntry => remove_entry(&install.entry_path())?,
        Method::Portal => {
            let reason = i18n::translate(ctx, "Start ClamUI in the system tray when you log in.");
            request_background(enabled, reason)?;
        }
    }
    ctx.update_settings(json!({ SETTING_KEY: enabled }))?;
    Ok(status(ctx, install))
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
    let program = match &install.appimage {
        Some(path) => exec_argument(
            path.to_str()
                .ok_or_else(|| "the AppImage path is not valid Unicode".to_owned())?,
        )?,
        None => "clamui".to_owned(),
    };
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

/// Asks the Background portal to add or remove the autostart entry and waits
/// for its answer. The portal answers on a Request object whose path is
/// derived from our bus name and token, so subscribe before calling.
fn request_background(autostart: bool, reason: String) -> AppResult<()> {
    let (sender, receiver) = mpsc::channel();
    // A dialog may stay open; the worker ends when the portal answers.
    thread::Builder::new()
        .name("clamui-autostart".into())
        .spawn(move || {
            let _ = sender.send(portal_request(autostart, &reason));
        })
        .map_err(|error| format!("could not start the portal request: {error}"))?;
    let (code, results) = receiver
        .recv_timeout(PORTAL_TIMEOUT)
        .map_err(|_| "the desktop did not answer the background request".to_owned())??;
    portal_outcome(autostart, code, &results)
}

fn portal_request(autostart: bool, reason: &str) -> AppResult<(u32, HashMap<String, OwnedValue>)> {
    use zbus5::blocking::{proxy::Builder, Connection, Proxy};
    use zbus5::proxy::CacheProperties;

    let dbus = |error: zbus5::Error| format!("background portal is unavailable: {error}");
    let connection = Connection::session().map_err(dbus)?;
    let unique_name = connection
        .unique_name()
        .ok_or_else(|| "background portal is unavailable: no bus name".to_owned())?
        .to_string();
    let token = format!("clamui_{}", uuid::Uuid::new_v4().simple());
    let request_path = request_path(&unique_name, &token);
    let request: Proxy<'_> = Builder::new(&connection)
        .destination("org.freedesktop.portal.Desktop")
        .and_then(|builder| builder.path(request_path.as_str()))
        .and_then(|builder| builder.interface("org.freedesktop.portal.Request"))
        .map(|builder| builder.cache_properties(CacheProperties::No))
        .and_then(Builder::build)
        .map_err(dbus)?;
    let mut responses = request.receive_signal("Response").map_err(dbus)?;
    let background: Proxy<'_> = Builder::new(&connection)
        .destination("org.freedesktop.portal.Desktop")
        .and_then(|builder| builder.path("/org/freedesktop/portal/desktop"))
        .and_then(|builder| builder.interface("org.freedesktop.portal.Background"))
        .map(|builder| builder.cache_properties(CacheProperties::No))
        .and_then(Builder::build)
        .map_err(dbus)?;
    let mut options: HashMap<&str, DbusValue<'_>> = HashMap::new();
    options.insert("handle_token", DbusValue::from(token.as_str()));
    options.insert("reason", DbusValue::from(reason));
    options.insert("autostart", DbusValue::from(autostart));
    options.insert(
        "commandline",
        DbusValue::from(vec!["clamui", AUTOSTART_ARGUMENT]),
    );
    options.insert("dbus-activatable", DbusValue::from(false));
    let handle: OwnedObjectPath = background
        .call("RequestBackground", &("", options))
        .map_err(dbus)?;
    if handle.as_str() != request_path {
        // Old portals return their own path; the signal arrives there.
        let request: Proxy<'_> = Builder::new(&connection)
            .destination("org.freedesktop.portal.Desktop")
            .and_then(|builder| builder.path(handle.as_str()))
            .and_then(|builder| builder.interface("org.freedesktop.portal.Request"))
            .map(|builder| builder.cache_properties(CacheProperties::No))
            .and_then(Builder::build)
            .map_err(dbus)?;
        responses = request.receive_signal("Response").map_err(dbus)?;
    }
    let message = responses
        .next()
        .ok_or_else(|| "background portal closed the request".to_owned())?;
    message
        .body()
        .deserialize::<(u32, HashMap<String, OwnedValue>)>()
        .map_err(|error| format!("background portal sent an invalid answer: {error}"))
}

fn request_path(unique_name: &str, token: &str) -> String {
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    format!("/org/freedesktop/portal/desktop/request/{sender}/{token}")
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

    fn native(root: &Path, appimage: Option<&str>) -> Install {
        Install {
            method: Method::DesktopEntry,
            autostart_dir: root.join("config/autostart"),
            appimage: appimage.map(PathBuf::from),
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
        assert_eq!(on, json!({ "enabled": true, "method": "desktop-entry" }));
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
        assert_eq!(
            status(&ctx, &install),
            json!({ "enabled": false, "method": "portal" })
        );
        ctx.update_settings(json!({ SETTING_KEY: true })).unwrap();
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
    fn request_paths_follow_the_portal_convention() {
        assert_eq!(
            request_path(":1.42", "clamui_abc"),
            "/org/freedesktop/portal/desktop/request/1_42/clamui_abc"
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
}
