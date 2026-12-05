use crate::{settings, AppResult};
use jiff::{
    civil::{Date, DateTime, Time, Weekday},
    tz::{Offset, TimeZone},
    SignedDuration, Timestamp, ZonedDateTime,
};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    ops::RangeInclusive,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl Paths {
    pub fn from_environment() -> AppResult<Self> {
        let home = env::var_os("HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "HOME is not set".to_owned())?;
        let config_home = env::var_os("XDG_CONFIG_HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let data_home = env::var_os("XDG_DATA_HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));

        Ok(Self {
            home,
            config_dir: config_home.join("clamui"),
            data_dir: data_home.join("clamui"),
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub event: String,
    pub data: Value,
}

type EventSink = dyn Fn(Event) + Send + Sync + 'static;
type JobRegistry = Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>;
type DeferredCancels = Arc<Mutex<Vec<(String, Instant)>>>;

/// How long a cancel request for a job that has not started yet is kept.
const DEFERRED_CANCEL_TTL: Duration = Duration::from_secs(60);
/// Upper bound on remembered early cancel requests; the oldest is dropped first.
const DEFERRED_CANCEL_LIMIT: usize = 32;
type SharedStateRegistry = Arc<Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>;

#[derive(Clone)]
pub struct Context {
    pub paths: Paths,
    emitter: Arc<EventSink>,
    settings_lock: Arc<Mutex<()>>,
    jobs: JobRegistry,
    jobs_shutting_down: Arc<AtomicBool>,
    deferred_cancels: DeferredCancels,
    shared_state: SharedStateRegistry,
    interrupt_latch: Option<Arc<AtomicBool>>,
}

impl Context {
    pub fn new() -> AppResult<Self> {
        Self::with_paths(Paths::from_environment()?)
    }

    pub fn with_paths(paths: Paths) -> AppResult<Self> {
        if paths.home.as_os_str().is_empty()
            || paths.config_dir.as_os_str().is_empty()
            || paths.data_dir.as_os_str().is_empty()
        {
            return Err("ClamUI paths must not be empty".to_owned());
        }
        Ok(Self {
            paths,
            emitter: Arc::new(|_| {}),
            settings_lock: Arc::new(Mutex::new(())),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            jobs_shutting_down: Arc::new(AtomicBool::new(false)),
            deferred_cancels: Arc::new(Mutex::new(Vec::new())),
            shared_state: Arc::new(Mutex::new(HashMap::new())),
            interrupt_latch: None,
        })
    }

    pub fn with_emitter(self, emitter: impl Fn(Event) + Send + Sync + 'static) -> Self {
        Self {
            emitter: Arc::new(emitter),
            ..self
        }
    }

    /// Adds the CLI-owned interrupt latch to a headless context. GUI/native
    /// contexts keep the default `None` and are unaffected by process signals.
    pub fn with_interrupt_latch(self, interrupt_latch: Arc<AtomicBool>) -> Self {
        Self {
            interrupt_latch: Some(interrupt_latch),
            ..self
        }
    }

    pub fn interrupted(&self) -> bool {
        self.interrupt_latch
            .as_ref()
            .is_some_and(|latch| latch.load(Ordering::Acquire))
    }

    pub fn emit(&self, event: &str, data: Value) {
        (self.emitter)(Event {
            event: event.to_owned(),
            data,
        });
    }

    pub fn settings(&self) -> AppResult<Value> {
        let _guard = self
            .settings_lock
            .lock()
            .map_err(|_| "settings lock is poisoned".to_owned())?;
        settings::read(&self.paths)
    }

    pub fn update_settings(&self, patch: Value) -> AppResult<Value> {
        let _guard = self
            .settings_lock
            .lock()
            .map_err(|_| "settings lock is poisoned".to_owned())?;
        settings::update(&self.paths, patch)
    }

    /// Lazily stores one clone-shared, typed state value for this context.
    ///
    /// Domain modules use this for long-lived state such as per-context
    /// rate-limit counters without coupling `common` to a domain type.
    pub fn shared_state<T>(&self, create: impl FnOnce() -> T) -> AppResult<Arc<T>>
    where
        T: Send + Sync + 'static,
    {
        let mut registry = self
            .shared_state
            .lock()
            .map_err(|_| "shared state registry lock is poisoned".to_owned())?;
        let stored = registry
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Arc::new(create()));
        Arc::downcast::<T>(Arc::clone(stored))
            .map_err(|_| "shared state registry type mismatch".to_owned())
    }

    pub fn job(&self, id: &str) -> AppResult<Job> {
        if id.is_empty() {
            return Err("operation id must not be empty".to_owned());
        }
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| "operation registry lock is poisoned".to_owned())?;
        if jobs.contains_key(id) {
            return Err(format!("operation '{id}' is already running"));
        }

        // Read both latches under the same lock used by cancel_all so a
        // request queued before shutdown or SIGINT starts out cancelled.
        let cancelled = Arc::new(AtomicBool::new(
            self.jobs_shutting_down.load(Ordering::Acquire)
                || self.interrupted()
                || self.take_deferred_cancel(id),
        ));
        jobs.insert(id.to_owned(), Arc::clone(&cancelled));
        Ok(Job {
            id: id.to_owned(),
            cancelled,
            registry: Arc::clone(&self.jobs),
        })
    }

    pub fn cancel(&self, id: &str) -> bool {
        let Ok(jobs) = self.jobs.lock() else {
            return false;
        };
        let Some(cancelled) = jobs.get(id) else {
            return false;
        };
        cancelled.store(true, Ordering::Release);
        true
    }

    /// Cancels a running job, or remembers the request so a job registered
    /// under this id shortly afterwards starts out cancelled. Only callers
    /// whose client picks the id before starting the job should use this;
    /// the request expires after a minute and only a few are kept.
    pub fn cancel_or_defer(&self, id: &str) -> bool {
        // Hold the job lock while deferring so the job cannot register in between.
        let Ok(jobs) = self.jobs.lock() else {
            return false;
        };
        if let Some(cancelled) = jobs.get(id) {
            cancelled.store(true, Ordering::Release);
            return true;
        }
        let Ok(mut deferred) = self.deferred_cancels.lock() else {
            return false;
        };
        deferred.retain(|(pending, at)| pending != id && at.elapsed() < DEFERRED_CANCEL_TTL);
        if deferred.len() >= DEFERRED_CANCEL_LIMIT {
            deferred.remove(0);
        }
        deferred.push((id.to_owned(), Instant::now()));
        true
    }

    /// Removes and reports a still valid deferred cancel for `id`. Called with
    /// the job lock held.
    fn take_deferred_cancel(&self, id: &str) -> bool {
        let Ok(mut deferred) = self.deferred_cancels.lock() else {
            return false;
        };
        deferred.retain(|(_, at)| at.elapsed() < DEFERRED_CANCEL_TTL);
        let Some(index) = deferred.iter().position(|(pending, _)| pending == id) else {
            return false;
        };
        deferred.remove(index);
        true
    }

    /// Whether a job with this id is registered right now.
    pub fn job_running(&self, id: &str) -> bool {
        self.jobs.lock().is_ok_and(|jobs| jobs.contains_key(id))
    }

    /// Cancels current jobs and starts any subsequently registered job cancelled.
    pub fn shutdown_jobs(&self) {
        self.jobs_shutting_down.store(true, Ordering::Release);
        self.cancel_all();
    }

    pub fn cancel_all(&self) {
        if let Ok(jobs) = self.jobs.lock() {
            for cancelled in jobs.values() {
                cancelled.store(true, Ordering::Release);
            }
        }
    }
}

pub struct Job {
    pub id: String,
    pub cancelled: Arc<AtomicBool>,
    registry: JobRegistry,
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Ok(mut jobs) = self.registry.lock() {
            jobs.remove(&self.id);
        }
    }
}

pub fn new_operation_id(id: Option<&str>) -> String {
    id.filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> AppResult<()> {
    let parent = match path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Some(parent) => parent,
        None if path.file_name().is_some() => Path::new("."),
        None => return Err(format!("{} has no parent directory", path.display())),
    };
    fs::create_dir_all(parent)
        .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;

    let mut temporary = None;
    for _ in 0..32 {
        let candidate = parent.join(format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("clamui"),
            Uuid::new_v4()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&candidate);
        match file {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("failed to create temporary settings file: {error}")),
        }
    }

    let Some((temporary_path, mut file)) = temporary else {
        return Err("failed to allocate a temporary file".to_owned());
    };
    let write_result = (|| -> AppResult<()> {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| format!("failed to restrict temporary file permissions: {error}"))?;
        file.write_all(bytes)
            .map_err(|error| format!("failed to write {}: {error}", temporary_path.display()))?;
        file.sync_all()
            .map_err(|error| format!("failed to sync {}: {error}", temporary_path.display()))?;
        fs::rename(&temporary_path, path)
            .map_err(|error| format!("failed to replace {}: {error}", path.display()))?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("failed to sync {}: {error}", parent.display()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    write_result
}

pub fn is_flatpak() -> bool {
    Path::new("/.flatpak-info").is_file()
}

/// Root of the running snap (`$SNAP`), when this executable was started from
/// it. The executable must live below `$SNAP`: other classic snaps such as
/// editors leak `SNAP*` variables into terminals that start unrelated builds.
pub fn snap_root() -> Option<PathBuf> {
    env::var_os("SNAP_NAME")?;
    let root = PathBuf::from(env::var_os("SNAP")?);
    let executable = env::current_exe().ok()?;
    (root.is_absolute() && executable.starts_with(&root)).then_some(root)
}

pub fn is_snap() -> bool {
    snap_root().is_some()
}

/// Variables the classic-snap launcher sets so the bundled GTK/WebKitGTK
/// runtime loads its modules from the snap. Host tools must not inherit them.
const SNAP_RUNTIME_VARIABLES: &[&str] = &[
    "GDK_PIXBUF_MODULEDIR",
    "GIO_MODULE_DIR",
    "LIBGL_DRIVERS_PATH",
    "__EGL_VENDOR_LIBRARY_DIRS",
    "GST_PLUGIN_SYSTEM_PATH",
    "GST_PLUGIN_SCANNER",
    "WEBKIT_DMABUF_RENDERER_FORCE_SHM",
];

/// Locale handed to a host program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostLocale {
    /// `C` messages, so ClamUI can parse the output.
    Neutral,
    /// The user's own locale, for applications the user opens.
    User,
}

/// Host command whose output ClamUI reads; it runs with the `C` locale.
pub fn host_command(program: &str, args: &[String]) -> Command {
    build_host_command(program, args, is_flatpak(), false, HostLocale::Neutral)
}

pub(crate) fn watched_host_command(program: &str, args: &[String]) -> Command {
    build_host_command(program, args, is_flatpak(), true, HostLocale::Neutral)
}

/// Host program that keeps the user's language: applications the user opens
/// and tools whose result depends on the locale, such as per-language caches.
pub fn host_app_command(program: &str, args: &[String]) -> Command {
    build_host_command(program, args, is_flatpak(), false, HostLocale::User)
}

/// Like [`watched_host_command`], but keeps the user's locale. For tools whose
/// output ClamUI does not read as text, so their matching stays unchanged.
pub(crate) fn watched_host_command_in_user_locale(program: &str, args: &[String]) -> Command {
    build_host_command(program, args, is_flatpak(), true, HostLocale::User)
}

fn build_host_command(
    program: &str,
    args: &[String],
    flatpak: bool,
    watch_bus: bool,
    locale: HostLocale,
) -> Command {
    let mut command = if flatpak {
        let mut command = Command::new("flatpak-spawn");
        command.arg("--host");
        if locale == HostLocale::Neutral {
            // The Flatpak session helper starts from its own environment.
            command.args(["--env=LC_ALL=C", "--env=LANGUAGE="]);
        }
        if watch_bus {
            command.arg("--watch-bus");
        }
        command.arg(program).args(args);
        command
    } else {
        let mut command = Command::new(program);
        command.args(args);
        command
    };
    if locale == HostLocale::Neutral {
        // Python's gettext checks LANGUAGE before LC_ALL, even when LC_ALL=C.
        command.env("LC_ALL", "C").env_remove("LANGUAGE");
    }
    for variable in [
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONDONTWRITEBYTECODE",
        "GI_TYPELIB_PATH",
        "GTK_PATH",
        "GTK_EXE_PREFIX",
        "GTK_DATA_PREFIX",
        "GSETTINGS_SCHEMA_DIR",
        "GDK_PIXBUF_MODULE_FILE",
        "GDK_PIXBUF_MODULEDIR",
    ] {
        command.env_remove(variable);
    }
    if let Some(root) = snap_root() {
        for variable in SNAP_RUNTIME_VARIABLES {
            command.env_remove(variable);
        }
        if let Some(data_dirs) = env::var_os("XDG_DATA_DIRS") {
            let host_dirs = without_snap_entries(&data_dirs.to_string_lossy(), &root);
            if host_dirs.is_empty() {
                command.env_remove("XDG_DATA_DIRS");
            } else {
                command.env("XDG_DATA_DIRS", host_dirs);
            }
        }
    }
    for (key, _) in env::vars_os() {
        if key.to_string_lossy().starts_with("APPIMAGE")
            || key.to_string_lossy().starts_with("APPDIR")
        {
            command.env_remove(key);
        }
    }
    command
}

/// Drops the entries below the snap root from a colon-separated search path.
pub fn without_snap_entries(search_path: &str, snap_root: &Path) -> String {
    search_path
        .split(':')
        .filter(|entry| !entry.is_empty() && !Path::new(entry).starts_with(snap_root))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn expand_path(path: &str) -> PathBuf {
    if path == "~" {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(path));
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join(rest))
            .unwrap_or_else(|| PathBuf::from(path));
    }
    PathBuf::from(path)
}

/// Converts a local filesystem path to the JSON wire representation used by
/// native/frontend boundaries. UTF-8 paths remain unchanged; non-UTF-8 Unix
/// paths use a byte-preserving percent-encoded local file URI.
pub fn path_to_wire(path: &Path) -> String {
    let bytes = path.as_os_str().as_bytes();
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_owned();
    }

    let mut wire = if bytes.starts_with(b"/") {
        String::from("file://")
    } else {
        String::from("file:")
    };
    for &byte in bytes {
        if matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b'~'
        ) {
            wire.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(wire, "%{byte:02X}");
        }
    }
    wire
}

/// Decodes a plain UTF-8 path or the byte-preserving local `file:` wire
/// representation. It never expands `~`, resolves symlinks, or accepts an
/// authority-bearing URI.
pub fn path_from_wire(wire: &str) -> AppResult<PathBuf> {
    let encoded = if let Some(encoded) = wire.strip_prefix("file://") {
        if !encoded.starts_with('/') {
            return Err("file URI authority is not permitted".to_owned());
        }
        encoded
    } else if let Some(encoded) = wire.strip_prefix("file:") {
        encoded
    } else {
        return Ok(PathBuf::from(wire));
    };

    fn hex(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }

    let source = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(source.len());
    let mut index = 0;
    while index < source.len() {
        if source[index] == b'%' {
            if index + 2 >= source.len() {
                return Err("file URI contains an incomplete percent escape".to_owned());
            }
            let high = hex(source[index + 1])
                .ok_or_else(|| "file URI contains an invalid percent escape".to_owned())?;
            let low = hex(source[index + 2])
                .ok_or_else(|| "file URI contains an invalid percent escape".to_owned())?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(source[index]);
            index += 1;
        }
    }
    if decoded.contains(&0) {
        return Err("file URI contains a NUL byte".to_owned());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(decoded)))
}

fn strip_escape_sequences(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                chars.next();
            }
            continue;
        }
        output.push(character);
    }
    output
}

fn is_bidi_override(character: char) -> bool {
    matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub fn sanitize_line(input: &str) -> String {
    strip_escape_sequences(input)
        .chars()
        .filter_map(|character| {
            let value = character as u32;
            if is_bidi_override(character)
                || (0xD800..=0xDFFF).contains(&value)
                || value == 0x7f
                || (0x80..=0x9f).contains(&value)
            {
                None
            } else if character == '\n'
                || character == '\r'
                || matches!(character, '\u{0085}' | '\u{2028}' | '\u{2029}')
            {
                Some(' ')
            } else if character == '\t' || value >= 0x20 {
                Some(character)
            } else {
                None
            }
        })
        .collect()
}

pub fn sanitize_text(input: &str) -> String {
    strip_escape_sequences(input)
        .chars()
        .filter(|character| {
            let value = *character as u32;
            !is_bidi_override(*character)
                && !(0xD800..=0xDFFF).contains(&value)
                && value != 0x7f
                && !(0x80..=0x9f).contains(&value)
                && (*character == '\n' || *character == '\r' || *character == '\t' || value >= 0x20)
        })
        .collect()
}

pub fn now_iso() -> String {
    Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

#[derive(Clone)]
pub(crate) struct LocalTimeZone {
    pub(crate) zone: TimeZone,
    rules: Arc<TransitionRules>,
}

#[derive(Default)]
pub(crate) struct TransitionRules {
    explicit: Option<TimeZone>,
    recurring: Option<RecurringRule>,
    last_transition: Option<i64>,
    leaps: Vec<LeapSecond>,
    has_footer: bool,
}

impl LocalTimeZone {
    fn utc() -> Self {
        Self {
            zone: TimeZone::UTC,
            rules: Arc::default(),
        }
    }

    pub(crate) fn transition_rules(&self) -> &TransitionRules {
        &self.rules
    }

    /// Converts an instant the way Chrono did. Where Jiff picks another
    /// offset, the result carries a fixed offset instead of this zone.
    pub(crate) fn to_zoned(&self, instant: Timestamp) -> ZonedDateTime {
        match self.rules.utc_offset(instant) {
            Some(offset) if offset != self.zone.to_offset(instant) => {
                instant.to_zoned_datetime(offset.to_time_zone())
            }
            _ => instant.to_zoned_datetime(self.zone.clone()),
        }
    }
}

impl TransitionRules {
    pub(crate) fn has_explicit_transition(&self, boundary: Timestamp) -> bool {
        let Ok(before) = boundary.checked_sub(SignedDuration::from_secs(1)) else {
            return false;
        };
        self.explicit.as_ref().is_some_and(|zone| {
            zone.following(before)
                .next()
                .is_some_and(|transition| transition.timestamp() == boundary)
        })
    }

    /// The outer option selects the recurring rule. The inner option is
    /// absent when that rule maps the clock reading to a gap or fold.
    pub(crate) fn recurring_local_offset(&self, local: DateTime) -> Option<Option<Offset>> {
        let rule = self.recurring.as_ref()?;
        if let Some(last) = self.last_transition {
            let zone = self.explicit.as_ref()?;
            let transition = Timestamp::from_second(last).ok()?;
            let prior = Timestamp::from_second(last.checked_sub(1)?).ok()?;
            let offset = zone.to_offset(prior).max(zone.to_offset(transition));
            if Offset::UTC.to_timestamp(local).ok()?.as_second()
                <= last + i64::from(offset.seconds())
            {
                return None;
            }
        }
        Some(rule.local_offset(local))
    }

    fn utc_offset(&self, instant: Timestamp) -> Option<Offset> {
        if let Some(offset) = self.explicit_utc_offset(instant) {
            return Some(offset);
        }
        // Only direct TZ rules. TZif footers keep Jiff's evaluation.
        match (&self.explicit, &self.recurring) {
            (None, Some(rule)) => rule.utc_offset(instant),
            _ => None,
        }
    }

    fn explicit_utc_offset(&self, instant: Timestamp) -> Option<Offset> {
        if self.leaps.is_empty() {
            return None;
        }
        let unix = instant.as_second();
        let mut leap_time = unix;
        for &LeapSecond {
            transition,
            correction,
        } in &self.leaps
        {
            if leap_time < transition {
                break;
            }
            leap_time = unix + i64::from(correction);
        }
        if leap_time == unix
            || (self.has_footer && self.last_transition.is_some_and(|last| leap_time >= last))
        {
            return None;
        }
        Some(
            self.explicit
                .as_ref()?
                .to_offset(Timestamp::from_second(leap_time).ok()?),
        )
    }
}

#[derive(Clone, Copy)]
struct RecurringRule {
    standard: Offset,
    daylight: Offset,
    start: RuleTransition,
    end: RuleTransition,
}

impl RecurringRule {
    fn parse(rule: &str) -> Option<Self> {
        // Jiff validates the enclosing POSIX rule before we read its fields.
        static OFFSETS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"^(?:[a-zA-Z]+|<[^>]+>)([+-]?\d+(?::\d+){0,2})",
                r"(?:[a-zA-Z]+|<[^>]+>)([+-]?\d+(?::\d+){0,2})?$",
            ))
            .expect("POSIX offset pattern")
        });
        let (header, transitions) = rule.split_once(',')?;
        let (start, end) = transitions.split_once(',')?;
        let offsets = OFFSETS.captures(header)?;
        let standard = -clock_seconds(offsets.get(1)?.as_str())?;
        let daylight = match offsets.get(2) {
            Some(offset) => -clock_seconds(offset.as_str())?,
            None => standard + 3600,
        };
        Some(Self {
            standard: Offset::from_seconds(standard).ok()?,
            daylight: Offset::from_seconds(daylight).ok()?,
            start: RuleTransition::parse(start)?,
            end: RuleTransition::parse(end)?,
        })
    }

    /// Chrono evaluated the rule in the UTC year of the instant and checked
    /// the neighbouring years. A transition on zero-based day 365 of a
    /// common year therefore falls on 1 January of the next year, where Jiff
    /// caps it at the end of the current year.
    fn utc_offset(self, instant: Timestamp) -> Option<Offset> {
        if self.standard == self.daylight {
            return Some(self.standard);
        }
        // Chrono took whole seconds rounded down, also before 1970.
        let time = instant.as_second() - i64::from(instant.subsec_nanosecond() < 0);
        let year = Offset::UTC.to_datetime(instant).year();
        let start = |year: i16| {
            let (_, local) = self.start.in_year(year)?;
            Some(local - i64::from(self.standard.seconds()))
        };
        let end = |year: i16| {
            let (_, local) = self.end.in_year(year)?;
            Some(local - i64::from(self.daylight.seconds()))
        };
        let (previous, next) = (year.checked_sub(1)?, year.checked_add(1)?);
        let (start_now, end_now) = (start(year)?, end(year)?);
        let daylight = if start_now <= end_now {
            if time < start_now {
                time < end(previous)? && start(previous)? <= time
            } else if time < end_now {
                true
            } else {
                start(next)? <= time && time < end(next)?
            }
        } else if time < end_now {
            start(previous)? <= time || time < end(previous)?
        } else if time < start_now {
            false
        } else {
            time < end(next)? || start(next)? <= time
        };
        Some(if daylight {
            self.daylight
        } else {
            self.standard
        })
    }

    fn local_offset(self, local: DateTime) -> Option<Offset> {
        if self.standard == self.daylight {
            return Some(self.standard);
        }
        let (start_month, start) = self.start.in_year(local.year())?;
        let (end_month, end) = self.end.in_year(local.year())?;
        let time = Offset::UTC.to_timestamp(local).ok()?.as_second();
        let (gap, fold, before, after, gap_first) = if self.standard < self.daylight {
            (
                start,
                end,
                self.standard,
                self.daylight,
                start_month < end_month,
            )
        } else {
            (
                end,
                start,
                self.daylight,
                self.standard,
                end_month <= start_month,
            )
        };
        let change = i64::from(after.seconds() - before.seconds());
        // Chrono chooses the season order from the nominal months of the
        // local year, even for same-month or out-of-day transitions.
        if gap_first {
            if time <= gap {
                Some(before)
            } else if time < gap + change {
                None
            } else if time < fold - change {
                Some(after)
            } else if time <= fold {
                None
            } else {
                Some(before)
            }
        } else if time < fold - change {
            Some(after)
        } else if time <= fold {
            None
        } else if time < gap {
            Some(before)
        } else if time < gap + change {
            None
        } else {
            Some(after)
        }
    }
}

#[derive(Clone, Copy)]
struct RuleTransition {
    day: RuleDay,
    seconds: i32,
}

#[derive(Clone, Copy)]
enum RuleDay {
    MonthWeekday {
        month: i8,
        week: i8,
        weekday: Weekday,
    },
    JulianWithoutLeap(i16),
    JulianWithLeap(i16),
}

impl RuleTransition {
    fn parse(rule: &str) -> Option<Self> {
        let (day, time) = rule.split_once('/').unwrap_or((rule, "2"));
        let day = if let Some(day) = day.strip_prefix('M') {
            let (month, rest) = day.split_once('.')?;
            let (week, weekday) = rest.split_once('.')?;
            let week = week.parse().ok()?;
            RuleDay::MonthWeekday {
                month: month.parse().ok()?,
                week: if week == 5 { -1 } else { week },
                weekday: Weekday::from_sunday_zero_offset(weekday.parse().ok()?).ok()?,
            }
        } else if let Some(day) = day.strip_prefix('J') {
            RuleDay::JulianWithoutLeap(day.parse().ok()?)
        } else {
            RuleDay::JulianWithLeap(day.parse().ok()?)
        };
        Some(Self {
            day,
            seconds: clock_seconds(time)?,
        })
    }

    fn in_year(self, year: i16) -> Option<(i8, i64)> {
        let january = Date::new(year, 1, 1).ok()?;
        let (day, extra_day) = match self.day {
            RuleDay::MonthWeekday {
                month,
                week,
                weekday,
            } => (
                Date::new(year, month, 1)
                    .ok()?
                    .nth_weekday_of_month(week, weekday)
                    .ok()?,
                0,
            ),
            RuleDay::JulianWithoutLeap(ordinal) => {
                let ordinal = ordinal + i16::from(january.in_leap_year() && ordinal >= 60);
                (january.with().day_of_year(ordinal).build().ok()?, 0)
            }
            RuleDay::JulianWithLeap(day) => {
                let ordinal = day + 1;
                let clamped = ordinal.min(january.days_in_year());
                (
                    january.with().day_of_year(clamped).build().ok()?,
                    ordinal - clamped,
                )
            }
        };
        let midnight = Offset::UTC
            .to_timestamp(day.at(0, 0, 0, 0))
            .ok()?
            .as_second();
        Some((
            day.month(),
            midnight + i64::from(extra_day) * 86_400 + i64::from(self.seconds),
        ))
    }
}

fn clock_seconds(value: &str) -> Option<i32> {
    let value_without_sign = value.trim_start_matches(['+', '-']);
    let mut parts = value_without_sign.split(':');
    let hours: i32 = parts.next()?.parse().ok()?;
    let minutes: i32 = parts.next().unwrap_or("0").parse().ok()?;
    let seconds: i32 = parts.next().unwrap_or("0").parse().ok()?;
    let sign = if value.starts_with('-') { -1 } else { 1 };
    Some(sign * (hours * 3600 + minutes * 60 + seconds))
}

pub(crate) fn local_now() -> ZonedDateTime {
    local_time_zone().to_zoned(Timestamp::now())
}

pub(crate) fn local_time_zone() -> LocalTimeZone {
    // TZ is inherited at startup. Cache explicit overrides so reading history
    // does not reopen the same zoneinfo file for every entry.
    static OVERRIDE: LazyLock<Option<LocalTimeZone>> = LazyLock::new(|| {
        let setting = env::var("TZ").ok()?;
        Some(
            resolve_time_zone(&setting)
                .or_else(fallback_time_zone)
                .unwrap_or_else(LocalTimeZone::utc),
        )
    });
    OVERRIDE
        .clone()
        .unwrap_or_else(|| system_time_zone(Path::new(SYSTEM_TIME_ZONE)))
}

const SYSTEM_TIME_ZONE: &str = "/etc/localtime";

/// Chrono read /etc/localtime with its own TZif parser, fell back to the
/// IANA system zone and then UTC, and rechecked the file's mtime at most once
/// per second.
fn system_time_zone(path: &Path) -> LocalTimeZone {
    struct Cached {
        path: PathBuf,
        checked: Instant,
        mtime: Option<SystemTime>,
        zone: LocalTimeZone,
    }
    static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
    let load = || {
        read_time_zone(path)
            .or_else(fallback_time_zone)
            .unwrap_or_else(LocalTimeZone::utc)
    };
    let Ok(mut cache) = CACHE.lock() else {
        return load();
    };
    let cached = cache.as_mut().filter(|cached| cached.path == path);
    if let Some(cached) = &cached {
        if cached.checked.elapsed() < Duration::from_secs(1) {
            return cached.zone.clone();
        }
    }
    let mtime = fs::symlink_metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok();
    if let Some(cached) = cached {
        cached.checked = Instant::now();
        if mtime.is_some() && cached.mtime == mtime {
            return cached.zone.clone();
        }
    }
    let zone = load();
    *cache = Some(Cached {
        path: path.to_owned(),
        checked: Instant::now(),
        mtime,
        zone: zone.clone(),
    });
    zone
}

fn fallback_time_zone() -> Option<LocalTimeZone> {
    let name = iana_time_zone::get_timezone().ok()?;
    let relative = Path::new(&name);
    if !relative
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return None;
    }
    read_time_zone(&Path::new("/usr/share/zoneinfo").join(relative))
}

pub(crate) fn resolve_time_zone(setting: &str) -> Option<LocalTimeZone> {
    match setting {
        "" => return Some(LocalTimeZone::utc()),
        "localtime" => return read_time_zone(Path::new("/etc/localtime")),
        _ => {}
    }

    // Chrono tried these files before POSIX rules. Jiff's zone database
    // skips some of them (notably right/ and posix/).
    let path = Path::new(setting.strip_prefix(':').unwrap_or(setting));
    if path.is_absolute() {
        return read_time_zone(path);
    }
    for dir in [
        "/usr/share/zoneinfo",
        "/share/zoneinfo",
        "/etc/zoneinfo",
        "/usr/share/lib/zoneinfo",
    ] {
        if let Some(zone) = read_time_zone(&Path::new(dir).join(path)) {
            return Some(zone);
        }
    }
    if setting.starts_with(':') {
        return None;
    }
    let setting = chrono_posix_rule(setting.trim_ascii(), false)?;
    let setting = setting.as_str();
    let zone = TimeZone::posix(setting).ok()?;
    Some(LocalTimeZone {
        zone,
        rules: Arc::new(TransitionRules {
            recurring: RecurringRule::parse(setting),
            ..TransitionRules::default()
        }),
    })
}

/// Chrono 0.4 read POSIX rules with its own grammar: integer fields of any
/// width, zone names of 3 to 7 characters, offset hours up to 23, unsigned
/// transition hours up to 24 and, only in TZif v3 footers, signed transition
/// hours up to 167. Return the rule in a form Jiff reads the same way, or None
/// where Chrono rejected it.
fn chrono_posix_rule(rule: &str, extended: bool) -> Option<String> {
    struct Cursor<'a>(&'a [u8]);
    impl<'a> Cursor<'a> {
        fn eat(&mut self, byte: u8) -> bool {
            let found = self.0.first() == Some(&byte);
            if found {
                self.0 = &self.0[1..];
            }
            found
        }
        fn take_while(&mut self, keep: impl Fn(&u8) -> bool) -> &'a [u8] {
            let end = self.0.iter().position(|b| !keep(b)).unwrap_or(self.0.len());
            let (head, tail) = self.0.split_at(end);
            self.0 = tail;
            head
        }
        fn int<T: std::str::FromStr>(&mut self) -> Option<T> {
            std::str::from_utf8(self.take_while(u8::is_ascii_digit))
                .ok()?
                .parse()
                .ok()
        }
        fn name(&mut self, out: &mut String) -> Option<()> {
            let name = if self.eat(b'<') {
                let name = self.take_while(|&b| b != b'>');
                self.eat(b'>').then_some(name)?
            } else {
                self.take_while(u8::is_ascii_alphabetic)
            };
            let valid = (3..=7).contains(&name.len())
                && name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'));
            if !valid {
                return None;
            }
            out.push('<');
            out.push_str(std::str::from_utf8(name).ok()?);
            out.push('>');
            Some(())
        }
        fn clock(
            &mut self,
            signed: bool,
            hours: RangeInclusive<i32>,
            out: &mut String,
        ) -> Option<()> {
            let sign = if !signed {
                ""
            } else if self.eat(b'-') {
                "-"
            } else {
                self.eat(b'+');
                ""
            };
            let hour: i32 = self.int()?;
            let mut minute: i32 = 0;
            let mut second: i32 = 0;
            if self.eat(b':') {
                minute = self.int()?;
                if self.eat(b':') {
                    second = self.int()?;
                }
            }
            let valid =
                hours.contains(&hour) && (0..=59).contains(&minute) && (0..=59).contains(&second);
            valid.then(|| out.push_str(&format!("{sign}{hour}:{minute:02}:{second:02}")))
        }
        fn transition(&mut self, extended: bool, out: &mut String) -> Option<()> {
            out.push(',');
            if self.eat(b'M') {
                let month: u8 = self.int()?;
                let week: u8 = self.eat(b'.').then(|| self.int())??;
                let weekday: u8 = self.eat(b'.').then(|| self.int())??;
                let valid = (1..=12).contains(&month) && (1..=5).contains(&week) && weekday <= 6;
                valid.then(|| out.push_str(&format!("M{month}.{week}.{weekday}")))?;
            } else if self.eat(b'J') {
                let day: u16 = self.int()?;
                (1..=365)
                    .contains(&day)
                    .then(|| out.push_str(&format!("J{day}")))?;
            } else {
                let day: u16 = self.int()?;
                (day <= 365).then(|| out.push_str(&day.to_string()))?;
            }
            if self.eat(b'/') {
                out.push('/');
                match extended {
                    true => self.clock(true, -167..=167, out)?,
                    false => self.clock(false, 0..=24, out)?,
                }
            }
            Some(())
        }
    }

    let mut cursor = Cursor(rule.as_bytes());
    let mut out = String::with_capacity(rule.len() + 16);
    cursor.name(&mut out)?;
    cursor.clock(true, 0..=23, &mut out)?;
    if cursor.0.is_empty() {
        return Some(out);
    }
    cursor.name(&mut out)?;
    match cursor.0.first() {
        Some(b',') => {}
        Some(_) => cursor.clock(true, 0..=23, &mut out)?,
        None => return None,
    }
    // Chrono required both transition rules once a DST name was given.
    cursor.eat(b',').then_some(())?;
    cursor.transition(extended, &mut out)?;
    cursor.eat(b',').then_some(())?;
    cursor.transition(extended, &mut out)?;
    cursor.0.is_empty().then_some(out)
}

fn read_time_zone(path: &Path) -> Option<LocalTimeZone> {
    // TZ can name an arbitrary path. Avoid blocking on pipes or reading
    // an unbounded amount of data from a non-TZif file.
    const MAX_TZIF_BYTES: u64 = 1024 * 1024;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    file.take(MAX_TZIF_BYTES + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_TZIF_BYTES {
        return None;
    }
    // Chrono only read TZif v1 to v3 and fell back to the system zone for v4.
    if data.get(4) == Some(&b'4') {
        return None;
    }
    let name = path.to_str()?;
    let footer_start = |data: &[u8]| {
        data.strip_suffix(b"\n")
            .and_then(|body| body.iter().rposition(|&b| b == b'\n'))
            .filter(|&start| matches!(data.get(4), Some(b'2'..=b'4')) && start + 2 < data.len())
    };
    if let Some(start) = footer_start(&data) {
        // Chrono rejected the whole file when its footer did not parse.
        let footer = std::str::from_utf8(&data[start + 1..data.len() - 1]).ok()?;
        let footer = footer.trim_ascii();
        if footer.starts_with(':') || footer.contains('\0') {
            return None;
        }
        if !footer.is_empty() {
            let footer = chrono_posix_rule(footer, data[4] == b'3')?;
            data.truncate(start + 1);
            data.extend_from_slice(footer.as_bytes());
            data.push(b'\n');
        }
    }
    let zone = TimeZone::tzif(name, &data).ok()?;

    // TZif v2 and later end with a POSIX rule enclosed in newlines. Let Jiff
    // read the same explicit transitions with an empty rule for boundary checks.
    let mut explicit = Some(zone.clone());
    let mut recurring = None;
    let (last_transition, leaps) = tzif_transition_metadata(&data)?;
    let mut has_footer = false;
    if let Some(footer) = footer_start(&data) {
        has_footer = true;
        recurring = std::str::from_utf8(&data[footer + 1..data.len() - 1])
            .ok()
            .and_then(RecurringRule::parse);
        data.truncate(footer + 1);
        data.push(b'\n');
        explicit = TimeZone::tzif(name, &data).ok();
    }
    Some(LocalTimeZone {
        zone,
        rules: Arc::new(TransitionRules {
            explicit,
            recurring,
            last_transition,
            leaps,
            has_footer,
        }),
    })
}

#[derive(Clone, Copy)]
struct LeapSecond {
    transition: i64,
    correction: i32,
}

// The validated TZif block stores transitions, indices, local time types,
// abbreviations, then leap records. Version 2+ repeats it with 64-bit times.
fn tzif_transition_metadata(data: &[u8]) -> Option<(Option<i64>, Vec<LeapSecond>)> {
    fn counts(header: &[u8]) -> Option<[usize; 6]> {
        let mut counts = [0; 6];
        let (fields, _) = header.get(20..44)?.as_chunks::<4>();
        for (count, bytes) in counts.iter_mut().zip(fields) {
            *count = u32::from_be_bytes(*bytes) as usize;
        }
        Some(counts)
    }

    let mut header = data;
    let mut width = 4;
    if matches!(*data.get(4)?, b'2'..=b'4') {
        let [ut, std, leaps, transitions, types, names] = counts(header)?;
        let first_block = ut + std + leaps * 8 + transitions * 5 + types * 6 + names;
        header = data.get(44 + first_block..)?;
        width = 8;
    }
    let [_, _, leap_count, transitions, types, names] = counts(header)?;
    let time = |bytes: &[u8]| match width {
        4 => Some(i64::from(i32::from_be_bytes(bytes.try_into().ok()?))),
        _ => Some(i64::from_be_bytes(bytes.try_into().ok()?)),
    };
    let transition_end = 44 + transitions * width;
    let last = if transitions == 0 {
        None
    } else {
        Some(time(header.get(transition_end - width..transition_end)?)?)
    };
    let leap_start = transition_end + transitions + types * 6 + names;
    let leaps = header
        .get(leap_start..leap_start + leap_count * (width + 4))?
        .chunks_exact(width + 4)
        .map(|record| {
            let (when, correction) = record.split_at(width);
            Some(LeapSecond {
                transition: time(when)?,
                correction: i32::from_be_bytes(correction.try_into().ok()?),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((last, leaps))
}

pub(crate) fn format_rfc3339(value: &ZonedDateTime) -> String {
    // Keep the persisted fractional precision in groups of three digits.
    let nanos = value.subsec_nanosecond();
    let format = if nanos == 0 {
        "%Y-%m-%dT%H:%M:%S"
    } else if nanos % 1_000_000 == 0 {
        "%Y-%m-%dT%H:%M:%S%.3f"
    } else if nanos % 1_000 == 0 {
        "%Y-%m-%dT%H:%M:%S%.6f"
    } else {
        "%Y-%m-%dT%H:%M:%S%.9f"
    };
    // RFC 3339 uses minute offsets. Keep the local clock and round the offset
    // independently, including for time zones with offsets specified in seconds.
    let offset = value.offset().seconds();
    let minutes = (offset.unsigned_abs() + 30) / 60;
    let sign = if offset < 0 { '-' } else { '+' };
    format!(
        "{}{sign}{:02}:{:02}",
        value.datetime().strftime(format),
        minutes / 60,
        minutes % 60,
    )
}

pub(crate) fn parse_rfc3339(value: &str) -> Option<ZonedDateTime> {
    let (datetime, offset) = parse_rfc3339_parts(value)?;
    datetime.to_zoned_datetime(offset.to_time_zone()).ok()
}

pub(crate) fn parse_rfc3339_parts(value: &str) -> Option<(DateTime, Offset)> {
    // The temporal parser also accepts annotations and abbreviated ISO forms.
    // Keep the history format's complete date, clock and minute-precision offset.
    static RFC3339: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt ]",
            r"([0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?)",
            r"(?:[Zz]|([+−-])([0-9]{2}):([0-9]{2}))\z",
        ))
        .expect("static timestamp pattern")
    });
    let parts = RFC3339.captures(value)?;
    let date = Date::strptime("%Y-%m-%d", &parts[1]).ok()?;
    let time = Time::strptime("%H:%M:%S%.f", trim_extra_fraction(&parts[2])).ok()?;
    let offset = match parts.get(3) {
        Some(sign) => parse_minute_offset(sign.as_str(), &parts[4], &parts[5])?,
        None => Offset::UTC,
    };
    Some((date.to_datetime(time), offset))
}

pub(crate) fn parse_minute_offset(sign: &str, hours: &str, minutes: &str) -> Option<Offset> {
    let hours = hours.parse::<u8>().ok()?;
    let minutes = minutes.parse::<u8>().ok()?;
    if hours >= 24 || minutes >= 60 {
        return None;
    }
    let seconds = i32::from(hours) * 3600 + i32::from(minutes) * 60;
    Offset::from_seconds(if sign == "+" { seconds } else { -seconds }).ok()
}

pub(crate) fn parse_naive_timestamp(value: &str) -> Option<DateTime> {
    let (date, rest) = parse_legacy_date_prefix(value)?;
    Some(date.to_datetime(parse_legacy_clock(rest)?))
}

fn parse_legacy_clock(value: &str) -> Option<Time> {
    static CLOCK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\AT\s*([0-9]{1,2}):\s*([0-9]{1,2}):\s*([0-9]{1,2})(?:\.([0-9]+))?\z")
            .expect("static legacy clock pattern")
    });
    let parts = CLOCK.captures(value)?;
    let hour = parts[1].parse().ok()?;
    let minute = parts[2].parse().ok()?;
    // Jiff represents a leap second as second 59, as in its RFC 3339 parser.
    let second = match parts[3].parse::<i8>().ok()? {
        60 => 59,
        second => second,
    };
    let nanos = parts.get(4).map_or(Some(0), |fraction| {
        let digits = fraction.as_str();
        let digits = &digits[..digits.len().min(9)];
        Some(digits.parse::<i32>().ok()? * 10_i32.pow(9 - digits.len() as u32))
    })?;
    Time::new(hour, minute, second, nanos).ok()
}

pub(crate) fn parse_naive_date(value: &str) -> Option<Date> {
    let (date, rest) = parse_legacy_date_prefix(value)?;
    rest.is_empty().then_some(date)
}

pub(crate) fn is_legacy_civil_timestamp(value: &str) -> bool {
    let Some((year, month, day, rest)) = legacy_date_fields(value) else {
        return false;
    };
    // Validate Chrono's wider year range without converting it to a Jiff
    // timestamp. The Gregorian leap-year pattern repeats every 400 years.
    (-262_143..=262_142).contains(&year)
        && Date::new(year.rem_euclid(400) as i16, month, day).is_ok()
        && (rest.is_empty() || parse_legacy_clock(rest).is_some())
}

fn parse_legacy_date_prefix(value: &str) -> Option<(Date, &str)> {
    let (year, month, day, rest) = legacy_date_fields(value)?;
    Some((Date::new(i16::try_from(year).ok()?, month, day).ok()?, rest))
}

fn legacy_date_fields(value: &str) -> Option<(i32, i8, i8, &str)> {
    // Chrono skipped Unicode whitespace before numeric fields and allowed
    // shorter fields. Only a signed year could exceed the usual field width.
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A\s*([+-][0-9]+|[0-9]{1,4})-\s*([0-9]{1,2})-\s*([0-9]{1,2})")
            .expect("static legacy date pattern")
    });
    let parts = DATE.captures(value)?;
    Some((
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
        parts[3].parse().ok()?,
        &value[parts.get(0)?.end()..],
    ))
}

fn trim_extra_fraction(value: &str) -> &str {
    // Historical entries may have more fractional digits than we can store.
    match value.rsplit_once('.') {
        Some((_, fraction))
            if fraction.len() > 9 && fraction.bytes().all(|b| b.is_ascii_digit()) =>
        {
            &value[..value.len() - fraction.len() + 9]
        }
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, sync::atomic::Ordering};

    fn assert_transition_at(zone: &TimeZone, utc: &str) {
        let at = utc.parse::<Timestamp>().unwrap();
        let before = at.checked_sub(SignedDuration::from_secs(1)).unwrap();
        assert_eq!(zone.to_offset(before), Offset::UTC, "before {utc}");
        assert_eq!(zone.to_offset(at), Offset::constant(1), "at {utc}");
    }

    #[test]
    fn direct_tz_rules_follow_chrono_grammar() {
        // Chrono reserves signed and extended transition hours for TZif footers.
        for time in ["-1", "25", "+2"] {
            let rule = format!("STD0DST,M3.2.0/{time},M11.1.0/2");
            assert!(resolve_time_zone(&rule).is_none(), "{rule}");
        }
        // Chrono reads minutes and seconds of any width.
        for time in ["2:3:4", "2:03:4", "2:3:04", "2:003:4"] {
            let rule = format!("STD0DST,M3.2.0/{time},M11.1.0/2");
            let zone = resolve_time_zone(&rule).unwrap_or_else(|| panic!("{rule}"));
            assert_transition_at(&zone.zone, "2024-03-10T02:03:04Z");
        }
        // Hours of any width too.
        for time in ["0002:3:4", "02:03:04"] {
            let rule = format!("STD0DST,M03.02.00/{time},M11.1.0/2");
            let zone = resolve_time_zone(&rule).unwrap_or_else(|| panic!("{rule}"));
            assert_transition_at(&zone.zone, "2024-03-10T02:03:04Z");
        }
        for rule in [
            "STD0DST,M3.2.0/2:60,M11.1.0/2",
            "STD0DST,M3.2.0/2:,M11.1.0/2",
            // Offsets must fit Chrono's FixedOffset, at most 23:59:59.
            "STD24:1DST23:1,M3.2.0/2,M11.1.0/2",
            "STD0DST24,M3.2.0/2,M11.1.0/2",
            "STD0:60DST,M3.2.0/2,M11.1.0/2",
            // Zone names have 3 to 7 characters.
            "ST0DST,M3.2.0/2,M11.1.0/2",
            "<LONGNAME>0DST,M3.2.0/2,M11.1.0/2",
            // A DST name needs both transition rules.
            "STD0DST",
            "STD0DST,M3.2.0/2",
            "STD0DST,M3.2.0/2,M11.1.0/2,",
            "STD0DST,M13.2.0/2,M11.1.0/2",
            "STD0DST,J0/2,M11.1.0/2",
        ] {
            assert!(resolve_time_zone(rule).is_none(), "{rule}");
        }
        // The DST offset defaults to one hour ahead, and offsets may be signed.
        let zone = resolve_time_zone("<-01>+1<+00>,M3.2.0/1,M11.1.0/2").unwrap();
        assert_eq!(
            zone.zone.to_offset("2024-01-01T00:00:00Z".parse().unwrap()),
            Offset::constant(-1)
        );
        assert_eq!(
            zone.zone.to_offset("2024-07-01T00:00:00Z".parse().unwrap()),
            Offset::UTC
        );
    }

    fn tzif_with_footer(version: u8, footer: &str) -> (tempfile::TempDir, PathBuf) {
        let mut block = b"TZif".to_vec();
        block.push(version);
        block.extend_from_slice(&[0; 15]);
        for count in [0_u32, 0, 0, 0, 2, 8] {
            block.extend_from_slice(&count.to_be_bytes());
        }
        block.extend_from_slice(&0_i32.to_be_bytes());
        block.extend_from_slice(&[0, 0]);
        block.extend_from_slice(&3600_i32.to_be_bytes());
        block.extend_from_slice(&[1, 4]);
        block.extend_from_slice(b"STD\0DST\0");
        let mut tzif = block.repeat(2);
        tzif.extend_from_slice(format!("\n{footer}\n").as_bytes());
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("zone");
        fs::write(&path, &tzif).unwrap();
        (temp, path)
    }

    #[test]
    fn system_zone_uses_the_chrono_parser_and_fallback() {
        let fallback = fallback_time_zone().unwrap_or_else(LocalTimeZone::utc).zone;
        let footer = "STD0DST,M3.2.0/-1,M11.1.0/2";
        let (_temp, path) = tzif_with_footer(b'3', footer);
        let expected = resolve_time_zone(path.to_str().unwrap()).unwrap().zone;
        assert_eq!(system_time_zone(&path).zone, expected);

        // Chrono rejected TZif v4 in /etc/localtime too and used the IANA
        // system zone, then UTC. It reread the file once its mtime changed.
        let (_v4_temp, v4) = tzif_with_footer(b'4', footer);
        fs::copy(&v4, &path).unwrap();
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(system_time_zone(&path).zone, fallback);
        assert_eq!(system_time_zone(&v4).zone, fallback);
        assert_eq!(
            system_time_zone(&path.with_extension("missing")).zone,
            fallback
        );
    }

    #[test]
    fn tzif_footers_follow_chrono_grammar() {
        for version in *b"23" {
            let (_temp, path) = tzif_with_footer(version, "STD0DST,M3.2.0/2:3:4,M11.1.0/2");
            let zone = resolve_time_zone(path.to_str().unwrap()).expect("short fields");
            assert_transition_at(&zone.zone, "2024-03-10T02:03:04Z");
        }
        // Signed and extended transition hours need TZif v3.
        for time in ["+2:3", "-0:30", "25"] {
            let footer = format!("STD0DST,M3.2.0/{time},M11.1.0/2");
            let (_temp, path) = tzif_with_footer(b'2', &footer);
            assert!(
                resolve_time_zone(path.to_str().unwrap()).is_none(),
                "v2 {footer}"
            );
            let (_temp, path) = tzif_with_footer(b'3', &footer);
            assert!(
                resolve_time_zone(path.to_str().unwrap()).is_some(),
                "v3 {footer}"
            );
        }
        let (_temp, path) = tzif_with_footer(b'3', "STD0DST,M3.2.0/+2:3,M11.1.0/2");
        let zone = resolve_time_zone(path.to_str().unwrap()).unwrap();
        assert_transition_at(&zone.zone, "2024-03-10T02:03:00Z");
        let (_temp, path) = tzif_with_footer(b'3', "STD0DST,M3.2.0/-0:30,M11.1.0/2");
        let zone = resolve_time_zone(path.to_str().unwrap()).unwrap();
        assert_transition_at(&zone.zone, "2024-03-09T23:30:00Z");
        // Chrono rejected TZif v4 files whatever their footer.
        for footer in ["STD0DST,M3.2.0/2,M11.1.0/2", "STD0DST,M3.2.0/-1,M11.1.0/2"] {
            let (_temp, path) = tzif_with_footer(b'4', footer);
            assert!(
                resolve_time_zone(path.to_str().unwrap()).is_none(),
                "v4 {footer}"
            );
        }
        // Offsets stay limited to 23 hours in footers too.
        let (_temp, path) = tzif_with_footer(b'3', "STD24:1DST23:1,M3.2.0/2,M11.1.0/2");
        assert!(resolve_time_zone(path.to_str().unwrap()).is_none());
    }

    #[test]
    fn legacy_timestamp_allows_whitespace_only_before_numeric_fields() {
        assert_eq!(
            parse_naive_timestamp("\u{2003}+00002026- 3-29T\t1:\u{a0}2: 3.12345678942"),
            Some(Date::new(2026, 3, 29).unwrap().at(1, 2, 3, 123_456_789))
        );
        for input in [
            "2026 -03-29T01:02:03",
            "2026-03 -29T01:02:03",
            "2026-03-29 T01:02:03",
            "2026-03-29T01 :02:03",
            "2026-03-29T01:02:03 .1",
            "2026-03-29T01:02:03. 1",
            "2026-03-29T01:02:03.",
            "2026-03-29T01:02:03 ",
            "2026-03-29T01:02:003",
            "02026-03-29T01:02:03",
            "2026-02-29T01:02:03",
        ] {
            assert!(parse_naive_timestamp(input).is_none(), "{input:?}");
        }
        assert_eq!(
            parse_naive_date(" 2026-\t3- 29"),
            Date::new(2026, 3, 29).ok()
        );
        assert!(parse_naive_date("2026-3-29 ").is_none());
        assert!(parse_naive_date("2026-3-290").is_none());
    }

    #[test]
    fn rfc3339_matches_persisted_offset_and_fraction_widths() {
        for (input, expected) in [
            ("2026-03-29T00:30:00Z", "2026-03-29T00:30:00+00:00"),
            ("2026-03-29T00:30:00−03:30", "2026-03-29T00:30:00-03:30"),
            (
                "2026-03-29T00:30:00.1+05:30",
                "2026-03-29T00:30:00.100+05:30",
            ),
            (
                "2026-03-29 00:30:00.1234-03:30",
                "2026-03-29T00:30:00.123400-03:30",
            ),
            (
                "2026-03-29t00:30:00.1234567891z",
                "2026-03-29T00:30:00.123456789+00:00",
            ),
        ] {
            assert_eq!(format_rfc3339(&parse_rfc3339(input).unwrap()), expected);
        }
    }

    #[test]
    fn rfc3339_rounds_subminute_offsets_without_changing_the_local_clock() {
        let offset = Offset::from_seconds(-9 * 60 - 30).unwrap();
        let zoned = Timestamp::UNIX_EPOCH.to_zoned_datetime(offset.to_time_zone());
        assert_eq!(format_rfc3339(&zoned), "1969-12-31T23:50:30-00:10");
    }

    #[test]
    fn rfc3339_rejects_abbreviated_and_annotated_timestamps() {
        for input in [
            "2026-03-29T00:30Z",
            "2026-3-29T1:2:3Z",
            "2026-03-29T00:\u{a0}30:00Z",
            "2026-03-29T00:30:001Z",
            "2026-03-29T00:30:00+0200",
            "2026-03-29T00:30:00+24:00",
            "2026-03-29T00:30:00+02:00[Europe/Berlin]",
        ] {
            assert!(parse_rfc3339(input).is_none(), "{input}");
        }
    }

    #[test]
    fn host_command_clears_bundled_runtime_environment() {
        const CHILD: &str = "CLAMUI_HOST_COMMAND_ENV_TEST";
        let variables = [
            ("LD_LIBRARY_PATH", "/bundled/lib"),
            ("LD_PRELOAD", ""),
            ("PYTHONHOME", "/bundled/python"),
            ("PYTHONPATH", "/bundled/python/lib"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            ("GI_TYPELIB_PATH", "/bundled/typelib"),
            ("GTK_PATH", "/bundled/gtk"),
            ("GTK_EXE_PREFIX", "/bundled"),
            ("GTK_DATA_PREFIX", "/bundled/share"),
            ("GSETTINGS_SCHEMA_DIR", "/bundled/schemas"),
            ("GDK_PIXBUF_MODULE_FILE", "/bundled/loaders.cache"),
            ("GDK_PIXBUF_MODULEDIR", "/bundled/loaders"),
            ("APPIMAGE", "/tmp/ClamUI.AppImage"),
            ("APPDIR", "/bundled"),
        ];

        // Supply the environment in a child to keep parallel tests isolated.
        if env::var_os(CHILD).is_none() {
            let status = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "common::tests::host_command_clears_bundled_runtime_environment",
                ])
                .env(CHILD, "1")
                .env("LC_ALL", "POSIX")
                .env("LANGUAGE", "de")
                .envs(variables)
                .status()
                .expect("run isolated host-command test");
            assert!(status.success());
            return;
        }

        let command = build_host_command("firewall-cmd", &[], false, false, HostLocale::Neutral);
        let overrides: HashMap<_, _> = command.get_envs().collect();
        assert_eq!(env::var("LANGUAGE").as_deref(), Ok("de"));
        assert_eq!(overrides.get(OsStr::new("LANGUAGE")), Some(&None));
        for (key, value) in variables {
            assert_eq!(env::var(key).as_deref(), Ok(value));
            assert_eq!(overrides.get(OsStr::new(key)), Some(&None), "{key}");
        }
        assert_eq!(
            overrides.get(OsStr::new("LC_ALL")),
            Some(&Some(OsStr::new("C")))
        );
    }

    #[test]
    fn flatpak_host_commands_pass_the_neutral_locale_to_the_session_helper() {
        for watch_bus in [false, true] {
            let command = build_host_command(
                "ufw",
                &["status".into()],
                true,
                watch_bus,
                HostLocale::Neutral,
            );
            let mut expected = vec!["--host", "--env=LC_ALL=C", "--env=LANGUAGE="];
            if watch_bus {
                expected.push("--watch-bus");
            }
            expected.extend(["ufw", "status"]);

            assert_eq!(command.get_program(), "flatpak-spawn");
            assert!(command.get_args().eq(expected));
        }
    }

    #[test]
    fn ufw_authorization_keeps_pkexec_as_the_direct_launcher() {
        let args = [
            "--disable-internal-agent",
            "/usr/sbin/ufw",
            "status",
            "verbose",
        ]
        .map(str::to_owned);
        let native = build_host_command("/usr/bin/pkexec", &args, false, true, HostLocale::Neutral);
        assert_eq!(native.get_program(), "/usr/bin/pkexec");
        assert!(native.get_args().eq(args.iter().map(OsStr::new)));
        let overrides: HashMap<_, _> = native.get_envs().collect();
        assert_eq!(overrides.get(OsStr::new("LANGUAGE")), Some(&None));
        assert_eq!(
            overrides.get(OsStr::new("LC_ALL")),
            Some(&Some(OsStr::new("C")))
        );

        let flatpak = build_host_command("/usr/bin/pkexec", &args, true, true, HostLocale::Neutral);
        assert_eq!(flatpak.get_program(), "flatpak-spawn");
        assert!(flatpak.get_args().eq([
            "--host",
            "--env=LC_ALL=C",
            "--env=LANGUAGE=",
            "--watch-bus",
            "/usr/bin/pkexec",
            "--disable-internal-agent",
            "/usr/sbin/ufw",
            "status",
            "verbose",
        ]));
    }

    #[test]
    fn host_applications_keep_the_user_language() {
        let native = build_host_command("gufw", &[], false, false, HostLocale::User);
        let overrides: HashMap<_, _> = native.get_envs().collect();
        assert!(!overrides.contains_key(OsStr::new("LC_ALL")));
        assert!(!overrides.contains_key(OsStr::new("LANGUAGE")));

        let flatpak = build_host_command("gufw", &[], true, false, HostLocale::User);
        assert_eq!(flatpak.get_program(), "flatpak-spawn");
        assert!(flatpak.get_args().eq(["--host", "gufw"]));

        let watched = build_host_command("find", &[], true, true, HostLocale::User);
        assert!(watched.get_args().eq(["--host", "--watch-bus", "find"]));
    }

    #[test]
    fn jobs_are_isolated_and_unregistered_on_drop() {
        let paths = Paths {
            home: PathBuf::from("/tmp"),
            config_dir: PathBuf::from("/tmp/clamui-test"),
            data_dir: PathBuf::from("/tmp/clamui-data"),
        };
        let context = Context::with_paths(paths).expect("context");
        let scan = context.job("scan-a").expect("scan job");
        let update = context.job("update-b").expect("update job");
        assert!(context.job_running("scan-a"));
        assert!(context.cancel("scan-a"));
        assert!(scan.cancelled.load(Ordering::Acquire));
        assert!(!update.cancelled.load(Ordering::Acquire));
        drop(scan);
        assert!(!context.job_running("scan-a"));
        assert!(context.job("scan-a").is_ok());
    }

    #[test]
    fn deferred_cancel_starts_the_next_job_with_that_id_cancelled_once() {
        let context = Context::with_paths(Paths {
            home: PathBuf::from("/tmp"),
            config_dir: PathBuf::from("/tmp/clamui-deferred-test"),
            data_dir: PathBuf::from("/tmp/clamui-deferred-data"),
        })
        .expect("context");
        assert!(!context.cancel("vt-early"));
        assert!(context.cancel_or_defer("vt-early"));
        let other = context.job("vt-other").expect("other job");
        assert!(!other.cancelled.load(Ordering::Acquire));
        let early = context.job("vt-early").expect("early job");
        assert!(early.cancelled.load(Ordering::Acquire));
        drop(early);
        let again = context.job("vt-early").expect("job reused id");
        assert!(!again.cancelled.load(Ordering::Acquire));
        assert!(context.cancel_or_defer("vt-early"));
        assert!(again.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn deferred_cancels_are_bounded() {
        let context = Context::with_paths(Paths {
            home: PathBuf::from("/tmp"),
            config_dir: PathBuf::from("/tmp/clamui-deferred-bound-test"),
            data_dir: PathBuf::from("/tmp/clamui-deferred-bound-data"),
        })
        .expect("context");
        for index in 0..=DEFERRED_CANCEL_LIMIT {
            assert!(context.cancel_or_defer(&format!("vt-{index}")));
        }
        assert!(!context
            .job("vt-0")
            .expect("oldest")
            .cancelled
            .load(Ordering::Acquire));
        let newest = context
            .job(&format!("vt-{DEFERRED_CANCEL_LIMIT}"))
            .expect("newest");
        assert!(newest.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn shutdown_cancels_jobs_registered_before_and_after_it() {
        let context = Context::with_paths(Paths {
            home: PathBuf::from("/tmp"),
            config_dir: PathBuf::from("/tmp/clamui-shutdown-test"),
            data_dir: PathBuf::from("/tmp/clamui-shutdown-data"),
        })
        .expect("context");
        let queued_context = context.clone();
        let running = context.job("running").expect("running job");
        context.shutdown_jobs();
        let queued = queued_context.job("queued").expect("queued job");

        assert!(running.cancelled.load(Ordering::Acquire));
        assert!(queued.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn interrupt_latch_cancels_jobs_registered_after_signal() {
        let latch = Arc::new(AtomicBool::new(true));
        let context = Context::with_paths(Paths {
            home: PathBuf::from("/tmp"),
            config_dir: PathBuf::from("/tmp/clamui-interrupt-test"),
            data_dir: PathBuf::from("/tmp/clamui-interrupt-data"),
        })
        .expect("context")
        .with_interrupt_latch(Arc::clone(&latch));

        let job = context.job("scan-after-sigint").expect("job");
        assert!(context.interrupted());
        assert!(latch.load(Ordering::Acquire));
        assert!(job.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn sanitizers_remove_control_sequences_without_collapsing_text() {
        assert_eq!(
            sanitize_line("safe\n\u{1b}[31mred\u{1b}[0m\u{202e}"),
            "safe red"
        );
        assert_eq!(sanitize_text("safe\n\u{1b}[31mred\u{1b}[0m"), "safe\nred");
    }

    #[test]
    fn non_utf8_paths_round_trip_through_wire_encoding() {
        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff, b' ', b'%', b'x',
        ]));
        let wire = path_to_wire(&path);
        assert_eq!(wire, "file:///tmp/%FF%20%25x");
        assert_eq!(
            path_from_wire(&wire)
                .expect("decoded path")
                .as_os_str()
                .as_bytes(),
            path.as_os_str().as_bytes()
        );
    }

    #[test]
    fn path_wire_rejects_uri_authorities() {
        assert!(path_from_wire("file://host/tmp/item").is_err());
    }
}
