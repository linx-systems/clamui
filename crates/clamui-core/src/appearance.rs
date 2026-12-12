//! User stylesheets: `custom.css` and theme files in the configuration folder.
//!
//! The frontend injects their text as stylesheets; nothing here is executed.
//! Reads are capped so a huge or endless file cannot stall the window, and the
//! `CLAMUI_NO_CUSTOM_CSS` environment variable turns every user stylesheet off
//! so a broken one cannot lock anyone out of the app.

use crate::{
    common::{atomic_write, Context, Paths},
    AppResult,
};
use serde_json::{json, Value};
use std::{
    collections::hash_map::DefaultHasher,
    fs::{self, File, OpenOptions},
    hash::{Hash, Hasher},
    io::{ErrorKind, Read},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};

pub const DISABLE_ENV: &str = "CLAMUI_NO_CUSTOM_CSS";
pub const MAX_STYLESHEET_BYTES: u64 = 256 * 1024;
const CUSTOM_CSS_FILE: &str = "custom.css";
const CUSTOM_CSS_BACKUP_FILE: &str = "custom.css.bak";
const THEMES_DIR: &str = "themes";
const THEME_EXTENSION: &str = "css";
const MAX_THEMES: usize = 200;
/// A reset keeps files that are too large to load too, up to this size.
const MAX_BACKUP_BYTES: u64 = 16 * 1024 * 1024;

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    let paths = &ctx.paths;
    let disabled = disabled_by_environment();
    match action {
        "custom_css" => Ok(custom_css(paths, disabled)),
        "themes" => themes(paths, disabled),
        "theme" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "appearance.theme needs an id".to_owned())?;
            theme(paths, disabled, id)
        }
        "create_custom_css" => create_custom_css(paths, template_arg(&args)?),
        "reset_custom_css" => reset_custom_css(paths, template_arg(&args)?),
        "ensure_themes_dir" => {
            let dir = themes_dir(paths);
            fs::create_dir_all(&dir)
                .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
            Ok(json!({ "dir": path_text(&dir) }))
        }
        _ => Err(format!("unsupported appearance action: {action}")),
    }
}

/// True when `CLAMUI_NO_CUSTOM_CSS` is set to anything but empty or `0`.
pub fn disabled_by_environment() -> bool {
    std::env::var_os(DISABLE_ENV).is_some_and(|value| !value.is_empty() && value != "0")
}

pub fn custom_css_path(paths: &Paths) -> PathBuf {
    paths.config_dir.join(CUSTOM_CSS_FILE)
}

pub fn themes_dir(paths: &Paths) -> PathBuf {
    paths.config_dir.join(THEMES_DIR)
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn template_arg(args: &Value) -> AppResult<&[u8]> {
    let template = args
        .get("template")
        .and_then(Value::as_str)
        .ok_or_else(|| "a custom.css template is required".to_owned())?;
    if template.len() as u64 > MAX_STYLESHEET_BYTES {
        return Err("the custom.css template is too large".to_owned());
    }
    Ok(template.as_bytes())
}

/// Why a stylesheet was not loaded. The frontend translates these codes.
#[derive(Debug, PartialEq)]
enum ReadError {
    Missing,
    TooLarge,
    NotUtf8,
    NotAFile,
    Unreadable,
}

impl ReadError {
    fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::NotAFile => "not_a_file",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Opens a file for reading without blocking on a named pipe or device that
/// sits where a stylesheet is expected. `follow` false refuses symlinks.
fn open_regular_file(path: &Path, follow: bool) -> Result<File, ReadError> {
    let mut flags = libc::O_CLOEXEC | libc::O_NONBLOCK;
    if !follow {
        flags |= libc::O_NOFOLLOW;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => ReadError::Missing,
            _ if error.raw_os_error() == Some(libc::ELOOP) => ReadError::NotAFile,
            _ => ReadError::Unreadable,
        })?;
    // Checked on the open handle, so the file cannot be swapped after the check.
    let metadata = file.metadata().map_err(|_| ReadError::Unreadable)?;
    if !metadata.is_file() {
        return Err(ReadError::NotAFile);
    }
    Ok(file)
}

/// Reads at most `limit` bytes; one more means the file is too large, also
/// when it grows while it is read.
fn read_capped(file: File, limit: u64) -> Result<Vec<u8>, ReadError> {
    if file.metadata().map_err(|_| ReadError::Unreadable)?.len() > limit {
        return Err(ReadError::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ReadError::Unreadable)?;
    if bytes.len() as u64 > limit {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}

/// Reads a stylesheet of at most `MAX_STYLESHEET_BYTES`. Symlinks are
/// followed on purpose: themes and custom.css may be linked from dotfiles.
fn read_stylesheet(path: &Path) -> Result<String, ReadError> {
    let bytes = read_capped(open_regular_file(path, true)?, MAX_STYLESHEET_BYTES)?;
    String::from_utf8(bytes).map_err(|_| ReadError::NotUtf8)
}

fn custom_css(paths: &Paths, disabled: bool) -> Value {
    let path = custom_css_path(paths);
    let (css, error) = if disabled {
        (None, None)
    } else {
        match read_stylesheet(&path) {
            Ok(css) => (Some(css), None),
            Err(error) => (None, Some(error.code())),
        }
    };
    json!({
        "path": path_text(&path),
        "dir": path_text(&paths.config_dir),
        "css": css,
        "error": error,
        "disabled": disabled,
    })
}

/// A theme id is the file name without `.css`. It must stay one plain path
/// component, so a request can never leave the themes folder.
fn valid_theme_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.contains(['/', '\\', '\0'])
        && !id.chars().any(char::is_control)
}

fn theme_ids(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some(THEME_EXTENSION) {
                return None;
            }
            let id = path.file_stem()?.to_str()?.to_owned();
            // Follows symlinks on purpose: themes may be linked from dotfiles.
            let is_file = fs::metadata(&path).is_ok_and(|metadata| metadata.is_file());
            (is_file && valid_theme_id(&id)).then_some(id)
        })
        .collect();
    ids.sort_by_key(|id| (id.to_lowercase(), id.clone()));
    ids.truncate(MAX_THEMES);
    ids
}

fn themes(paths: &Paths, disabled: bool) -> AppResult<Value> {
    let dir = themes_dir(paths);
    let ids = if disabled {
        Vec::new()
    } else {
        theme_ids(&dir)
    };
    Ok(json!({
        "dir": path_text(&dir),
        "themes": ids.iter().map(|id| json!({ "id": id, "name": id })).collect::<Vec<_>>(),
        "disabled": disabled,
    }))
}

fn theme(paths: &Paths, disabled: bool, id: &str) -> AppResult<Value> {
    if disabled {
        return Ok(json!({ "css": null, "error": "disabled" }));
    }
    if !valid_theme_id(id) {
        return Err("invalid theme id".to_owned());
    }
    let path = themes_dir(paths).join(format!("{id}.{THEME_EXTENSION}"));
    Ok(match read_stylesheet(&path) {
        Ok(css) => json!({ "css": css, "error": null }),
        Err(error) => json!({ "css": null, "error": error.code() }),
    })
}

/// Writes the template unless `custom.css` already exists.
fn create_custom_css(paths: &Paths, template: &[u8]) -> AppResult<Value> {
    let path = custom_css_path(paths);
    let created = match fs::symlink_metadata(&path) {
        Ok(_) => false,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            atomic_write(&path, template, 0o644)?;
            true
        }
        Err(error) => return Err(format!("failed to inspect {}: {error}", path.display())),
    };
    Ok(json!({ "path": path_text(&path), "created": created }))
}

/// Replaces `custom.css` with the template and keeps the old file as
/// `custom.css.bak`, so a reset never loses someone's work for good.
fn reset_custom_css(paths: &Paths, template: &[u8]) -> AppResult<Value> {
    let path = custom_css_path(paths);
    let backup = paths.config_dir.join(CUSTOM_CSS_BACKUP_FILE);
    // The old file is read without following a symlink and written next to
    // it with atomic_write, which renames over custom.css.bak: a symlink
    // planted there is replaced, never followed.
    let backed_up = match open_regular_file(&path, false) {
        Ok(file) => {
            // The copy keeps the file's permission bits, so a private
            // custom.css does not become readable to others through the backup.
            let mode = file
                .metadata()
                .map(|metadata| metadata.permissions().mode() & 0o777)
                .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
            let bytes = read_capped(file, MAX_BACKUP_BYTES).map_err(|error| {
                format!("failed to back up {}: {}", path.display(), error.code())
            })?;
            atomic_write(&backup, &bytes, mode)?;
            true
        }
        Err(ReadError::Missing) => false,
        Err(ReadError::NotAFile) => {
            return Err(format!("{} is not a regular file", path.display()))
        }
        Err(error) => {
            return Err(format!(
                "failed to read {}: {}",
                path.display(),
                error.code()
            ))
        }
    };
    atomic_write(&path, template, 0o644)?;
    Ok(json!({
        "path": path_text(&path),
        "backup": backed_up.then(|| path_text(&backup)),
    }))
}

/// A cheap fingerprint of every user stylesheet (size and modification time),
/// so a watcher can poll it and only reload when something changed.
pub fn fingerprint(paths: &Paths) -> u64 {
    fn add(hasher: &mut DefaultHasher, path: &Path) {
        match fs::metadata(path) {
            Ok(metadata) => {
                metadata.len().hash(hasher);
                metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .hash(hasher);
            }
            Err(_) => u64::MAX.hash(hasher),
        }
    }
    let mut hasher = DefaultHasher::new();
    add(&mut hasher, &custom_css_path(paths));
    let dir = themes_dir(paths);
    for id in theme_ids(&dir) {
        id.hash(&mut hasher);
        add(&mut hasher, &dir.join(format!("{id}.{THEME_EXTENSION}")));
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn paths(root: &TempDir) -> Paths {
        Paths {
            home: root.path().to_path_buf(),
            config_dir: root.path().join("config/clamui"),
            data_dir: root.path().join("data/clamui"),
        }
    }

    #[test]
    fn custom_css_lives_in_the_config_folder() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        assert_eq!(
            custom_css_path(&paths),
            root.path().join("config/clamui/custom.css")
        );
        assert_eq!(themes_dir(&paths), root.path().join("config/clamui/themes"));
    }

    #[test]
    fn a_missing_custom_css_is_reported_not_failed() {
        let root = TempDir::new().unwrap();
        let state = custom_css(&paths(&root), false);
        assert_eq!(state["css"], Value::Null);
        assert_eq!(state["error"], "missing");
        assert_eq!(state["disabled"], false);
    }

    #[test]
    fn custom_css_is_read_up_to_the_size_limit() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        let limit = MAX_STYLESHEET_BYTES as usize;
        fs::write(custom_css_path(&paths), "a".repeat(limit)).unwrap();
        assert_eq!(
            custom_css(&paths, false)["css"].as_str().map(str::len),
            Some(limit)
        );

        fs::write(custom_css_path(&paths), "a".repeat(limit + 1)).unwrap();
        let state = custom_css(&paths, false);
        assert_eq!(state["css"], Value::Null);
        assert_eq!(state["error"], "too_large");
    }

    #[test]
    fn invalid_utf8_and_directories_are_refused() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(custom_css_path(&paths), [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(custom_css(&paths, false)["error"], "not_utf8");

        fs::remove_file(custom_css_path(&paths)).unwrap();
        fs::create_dir(custom_css_path(&paths)).unwrap();
        assert_eq!(custom_css(&paths, false)["error"], "not_a_file");
    }

    #[test]
    fn the_environment_switch_turns_every_user_stylesheet_off() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(themes_dir(&paths)).unwrap();
        fs::write(custom_css_path(&paths), ":root { --bg: red; }").unwrap();
        fs::write(themes_dir(&paths).join("mine.css"), ":root {}").unwrap();

        let state = custom_css(&paths, true);
        assert_eq!(state["css"], Value::Null);
        assert_eq!(state["error"], Value::Null);
        assert_eq!(state["disabled"], true);
        assert_eq!(themes(&paths, true).unwrap()["themes"], json!([]));
        assert_eq!(theme(&paths, true, "mine").unwrap()["css"], Value::Null);
    }

    #[test]
    fn themes_are_css_files_listed_by_name() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        let dir = themes_dir(&paths);
        fs::create_dir_all(dir.join("folder.css")).unwrap();
        fs::write(dir.join("Zebra.css"), ":root {}").unwrap();
        fs::write(dir.join("autumn.css"), ":root { --bg: #fff; }").unwrap();
        fs::write(dir.join("notes.txt"), "").unwrap();
        fs::write(dir.join(".hidden.css"), "").unwrap();

        let listed = themes(&paths, false).unwrap();
        assert_eq!(
            listed["themes"],
            json!([{ "id": "autumn", "name": "autumn" }, { "id": "Zebra", "name": "Zebra" }])
        );
        assert_eq!(
            theme(&paths, false, "autumn").unwrap()["css"],
            ":root { --bg: #fff; }"
        );
        assert_eq!(theme(&paths, false, "gone").unwrap()["error"], "missing");
    }

    #[test]
    fn theme_ids_cannot_leave_the_themes_folder() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(paths.config_dir.join("secret.css"), "x").unwrap();
        for id in ["../secret", "", ".hidden", "a/b", "a\\b", "a\0b"] {
            assert!(theme(&paths, false, id).is_err(), "{id:?} was accepted");
        }
    }

    #[test]
    fn create_keeps_an_existing_file_and_reset_backs_it_up() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        let created = create_custom_css(&paths, b"/* template */").unwrap();
        assert_eq!(created["created"], true);
        fs::write(custom_css_path(&paths), "mine").unwrap();

        assert_eq!(
            create_custom_css(&paths, b"/* template */").unwrap()["created"],
            false
        );
        assert_eq!(fs::read_to_string(custom_css_path(&paths)).unwrap(), "mine");

        let reset = reset_custom_css(&paths, b"/* template */").unwrap();
        assert_eq!(
            fs::read_to_string(custom_css_path(&paths)).unwrap(),
            "/* template */"
        );
        let backup = PathBuf::from(reset["backup"].as_str().unwrap());
        assert_eq!(fs::read_to_string(backup).unwrap(), "mine");
    }

    #[test]
    fn the_fingerprint_changes_with_any_stylesheet() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        let empty = fingerprint(&paths);
        fs::create_dir_all(themes_dir(&paths)).unwrap();
        fs::write(custom_css_path(&paths), "a").unwrap();
        let with_custom = fingerprint(&paths);
        assert_ne!(empty, with_custom);
        fs::write(themes_dir(&paths).join("one.css"), "b").unwrap();
        let with_theme = fingerprint(&paths);
        assert_ne!(with_custom, with_theme);
        fs::write(themes_dir(&paths).join("one.css"), "bb").unwrap();
        assert_ne!(with_theme, fingerprint(&paths));
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_refused_without_blocking() {
        let root = TempDir::new().unwrap();
        let pipe = root.path().join("custom.css");
        let status = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(read_stylesheet(&pipe), Err(ReadError::NotAFile));
    }

    #[cfg(unix)]
    #[test]
    fn reset_replaces_a_symlinked_backup_instead_of_writing_through_it() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        let outside = root.path().join("outside.txt");
        fs::write(&outside, "keep me").unwrap();
        fs::write(custom_css_path(&paths), "/* mine */").unwrap();
        let backup = paths.config_dir.join(CUSTOM_CSS_BACKUP_FILE);
        std::os::unix::fs::symlink(&outside, &backup).unwrap();

        reset_custom_css(&paths, b"/* template */").unwrap();

        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep me");
        assert!(!fs::symlink_metadata(&backup).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&backup).unwrap(), "/* mine */");
        assert_eq!(
            fs::read_to_string(custom_css_path(&paths)).unwrap(),
            "/* template */"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reset_refuses_a_symlinked_custom_css() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        let outside = root.path().join("dotfiles.css");
        fs::write(&outside, "/* linked */").unwrap();
        std::os::unix::fs::symlink(&outside, custom_css_path(&paths)).unwrap();

        assert!(reset_custom_css(&paths, b"/* template */").is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "/* linked */");
    }

    #[cfg(unix)]
    #[test]
    fn reset_keeps_the_permissions_of_a_private_custom_css() {
        let root = TempDir::new().unwrap();
        let paths = paths(&root);
        fs::create_dir_all(&paths.config_dir).unwrap();
        let path = custom_css_path(&paths);
        fs::write(&path, "/* private */").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        reset_custom_css(&paths, b"/* template */").unwrap();

        let backup = paths.config_dir.join(CUSTOM_CSS_BACKUP_FILE);
        let mode = fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
