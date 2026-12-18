use crate::common::{host_command, path_to_wire, Context, Job};
#[cfg(test)]
use crate::scan_parser::interpret_daemon;
use crate::scan_parser::{
    anonymous_error_message, attribute_anonymous_error, detection, wire_path, BackendEvidence,
    StreamEvidence,
};
use crate::AppResult;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod host_count;

pub(crate) const DATABASE_READ_ERROR: &str = "ClamAV could not read its virus database. Check that the database files exist and that you have read access (for example, through the 'clamav' group), or use the ClamAV daemon backend.";

const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct DaemonAvailability {
    checked_at: Instant,
    config_path: Option<String>,
    available: bool,
}

static DAEMON_AVAILABILITY: LazyLock<Mutex<Option<DaemonAvailability>>> =
    LazyLock::new(|| Mutex::new(None));

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Clean,
    Infected,
    Error,
    Cancelled,
}

impl ScanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Infected => "infected",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ThreatDetail {
    pub file_path: String,
    pub threat_name: String,
    pub category: String,
    pub severity: String,
    /// `clamav` for ClamAV detections, `yara` for YARA-X rule matches. Only
    /// non-ClamAV engines are serialized, so existing results stay unchanged.
    #[serde(default = "default_engine", skip_serializing_if = "is_default_engine")]
    pub engine: String,
}

fn default_engine() -> String {
    "clamav".into()
}

fn is_default_engine(engine: &str) -> bool {
    engine == "clamav"
}

/// Whether a serialized threat is a YARA-X rule match. Rule matches are
/// indicators that need a person's review, so automatic quarantine (device
/// scans, `clamui scan --quarantine`, quarantine before power off) leaves them
/// in place; the Results page still offers manual quarantine per file.
pub fn is_rule_match(threat: &Value) -> bool {
    threat.get("engine").and_then(Value::as_str) == Some("yara")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanProgress {
    pub current_file: String,
    pub files_scanned: u64,
    pub files_total: Option<u64>,
    /// Compatibility alias for consumers that adopted the UI wording.
    pub total_files: Option<u64>,
    pub infected_count: u64,
    pub new_threats: Vec<ThreatDetail>,
    pub bytes_scanned: u64,
    pub estimate_exceeded: bool,
    pub percentage: Option<f64>,
    #[serde(default)]
    pub target_index: usize,
    #[serde(default)]
    pub target_count: usize,
    #[serde(default)]
    pub files_scanned_total: u64,
    #[serde(default)]
    pub total_estimate: Option<u64>,
    #[serde(default)]
    pub estimate_approximate: bool,
    /// Progress of the YARA-X pass that follows ClamAV, while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yara_files_scanned: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yara_files_total: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanResult {
    pub status: ScanStatus,
    pub path: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub infected_files: Vec<String>,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub infected_count: u64,
    pub error_message: Option<String>,
    pub threat_details: Vec<ThreatDetail>,
    pub skipped_files: Vec<String>,
    pub skipped_count: u64,
    pub warning_message: Option<String>,
    pub nonfatal_warnings: Vec<String>,
    pub backend: String,
}

impl ScanResult {
    fn error(path: impl Into<String>, message: impl Into<String>, backend: &str) -> Self {
        let message = message.into();
        Self {
            status: ScanStatus::Error,
            path: path.into(),
            stdout: String::new(),
            stderr: message.clone(),
            exit_code: -1,
            infected_files: Vec::new(),
            scanned_files: 0,
            scanned_dirs: 0,
            infected_count: 0,
            error_message: Some(message),
            threat_details: Vec::new(),
            skipped_files: Vec::new(),
            skipped_count: 0,
            warning_message: None,
            nonfatal_warnings: Vec::new(),
            backend: backend.into(),
        }
    }

    fn cancelled(path: impl Into<String>, backend: &str) -> Self {
        Self {
            status: ScanStatus::Cancelled,
            path: path.into(),
            stdout: String::new(),
            stderr: String::new(),
            exit_code: -1,
            infected_files: Vec::new(),
            scanned_files: 0,
            scanned_dirs: 0,
            infected_count: 0,
            error_message: Some("Scan cancelled by user".into()),
            threat_details: Vec::new(),
            skipped_files: Vec::new(),
            skipped_count: 0,
            warning_message: None,
            nonfatal_warnings: Vec::new(),
            backend: backend.into(),
        }
    }
}

#[derive(Deserialize)]
struct ScanRequest {
    id: Option<String>,
    paths: Vec<String>,
    #[serde(default = "default_recursive")]
    recursive: bool,
    profile_id: Option<String>,
    profile_name: Option<String>,
    backend_override: Option<String>,
    #[serde(default)]
    force_stream: bool,
    exclusions: Option<Value>,
    #[serde(default)]
    scheduled: bool,
}

fn default_recursive() -> bool {
    true
}

#[derive(Default)]
struct Exclusions {
    directories: Vec<String>,
    patterns: Vec<String>,
}

#[derive(Default)]
struct TargetCount {
    unreadable: BTreeSet<String>,
    files: u64,
    directories: u64,
    /// Files clamd can scan by descriptor passing (`--fdpass`).
    file_paths: Vec<PathBuf>,
    /// Files on FUSE mounts, which clamd (a different user) cannot `fstat`
    /// through a passed descriptor; these must be streamed instead.
    stream_paths: Vec<PathBuf>,
    fuse: FuseDetector,
}

/// `statfs` `f_type` of every FUSE filesystem (`fuse` and `fuseblk`).
const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

fn is_fuse_magic(f_type: u64) -> bool {
    f_type == FUSE_SUPER_MAGIC
}

fn statfs_is_fuse(path: &Path) -> bool {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buffer = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated string and `buffer` is a
    // writable `statfs` that is only read after the call reports success.
    let status = unsafe { libc::statfs(c_path.as_ptr(), buffer.as_mut_ptr()) };
    if status != 0 {
        return false;
    }
    // SAFETY: statfs returned 0, so the buffer is initialised.
    let buffer = unsafe { buffer.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    let f_type = buffer.f_type as u64;
    is_fuse_magic(f_type)
}

/// Remembers per `st_dev` whether a filesystem is FUSE so that classifying
/// hundreds of thousands of files costs one `statfs` per mounted filesystem.
#[derive(Default)]
struct FuseDetector {
    devices: HashMap<u64, bool>,
    /// Replaces the `statfs` probe in tests.
    probe: Option<fn(&Path) -> bool>,
}

impl FuseDetector {
    fn is_fuse(&mut self, path: &Path) -> bool {
        let probe = self.probe.unwrap_or(statfs_is_fuse);
        let Ok(metadata) = fs::metadata(path) else {
            return false;
        };
        *self
            .devices
            .entry(metadata.dev())
            .or_insert_with(|| probe(path))
    }
}

#[derive(Clone, Copy)]
enum TraversalMode {
    CountOnly,
    CollectPaths,
}

struct CapturedOutput {
    stdout_bytes: Vec<u8>,
    stdout_truncated: bool,
    stderr: String,
    exit_code: i32,
    cancelled: bool,
    termination_diagnostic: String,
    evidence: StreamEvidence,
}

impl CapturedOutput {
    fn finish(self, backend: BackendEvidence, path: &str, counts: (u64, u64)) -> ScanResult {
        let stdout = display_stdout(&self);
        let mut result =
            self.evidence
                .finish(backend, path, stdout, self.stderr, self.exit_code, counts);
        if self.cancelled {
            result.status = ScanStatus::Cancelled;
            result.error_message = Some("Scan cancelled by user".into());
        } else if !self.termination_diagnostic.is_empty() {
            let mut diagnostic = self.termination_diagnostic;
            if let Some(error) = result.error_message.take() {
                append_bounded_text(&mut diagnostic, &error);
            }
            result.error_message = Some(diagnostic);
        }
        result
    }
}

struct DaemonPhase<'a> {
    arguments: &'a [String],
    stdin: Option<File>,
    files: u64,
    directories: u64,
    stdin_path: Option<&'a str>,
    /// Holds live progress back until the caller accepts the result.
    defer_progress: bool,
}

struct DaemonPhaseEvidence<'a> {
    output: CapturedOutput,
    files: u64,
    directories: u64,
    stdin_path: Option<&'a str>,
    scanned_files: u64,
}

struct DaemonResultAccumulator {
    result: ScanResult,
    saw_infected: bool,
    saw_error: bool,
    saw_cancelled: bool,
    saw_incomplete_warning: bool,
    failure_exit_code: Option<i32>,
}

impl DaemonResultAccumulator {
    fn new(raw_path: &str) -> Self {
        Self {
            result: ScanResult {
                status: ScanStatus::Clean,
                path: raw_path.into(),
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
                infected_files: Vec::new(),
                scanned_files: 0,
                scanned_dirs: 0,
                infected_count: 0,
                error_message: None,
                threat_details: Vec::new(),
                skipped_files: Vec::new(),
                skipped_count: 0,
                warning_message: None,
                nonfatal_warnings: Vec::new(),
                backend: "daemon".into(),
            },
            saw_infected: false,
            saw_error: false,
            saw_cancelled: false,
            saw_incomplete_warning: false,
            failure_exit_code: None,
        }
    }

    fn add(&mut self, phase: ScanResult) {
        append_bounded_text(&mut self.result.stdout, &phase.stdout);
        append_bounded_text(&mut self.result.stderr, &phase.stderr);
        if phase.status == ScanStatus::Error && phase.exit_code != 0 {
            self.failure_exit_code.get_or_insert(phase.exit_code);
        } else if self.result.exit_code == 0 && phase.exit_code != 0 {
            self.result.exit_code = phase.exit_code;
        }
        self.result.scanned_files += phase.scanned_files;
        self.result.scanned_dirs += phase.scanned_dirs;
        self.saw_infected |= phase.status == ScanStatus::Infected;
        self.saw_error |= phase.status == ScanStatus::Error;
        self.saw_cancelled |= phase.status == ScanStatus::Cancelled;
        if let Some(error) = phase.error_message {
            match &mut self.result.error_message {
                Some(current) => append_bounded_text(current, &error),
                None => self.result.error_message = Some(error),
            }
        }
        if !self.saw_incomplete_warning
            && phase.status == ScanStatus::Infected
            && phase.infected_count == 0
            && phase.warning_message.is_some()
        {
            self.result.warning_message = phase.warning_message;
            self.saw_incomplete_warning = true;
        } else if self.result.warning_message.is_none() {
            self.result.warning_message = phase.warning_message;
        }
        self.result
            .nonfatal_warnings
            .extend(phase.nonfatal_warnings);
        self.result.threat_details.extend(phase.threat_details);
        self.result.skipped_files.extend(phase.skipped_files);
    }

    fn finish(mut self) -> ScanResult {
        self.result.infected_files = self
            .result
            .threat_details
            .iter()
            .map(|threat| threat.file_path.clone())
            .collect();
        self.result.infected_count = self.result.threat_details.len() as u64;
        self.result.skipped_count = self.result.skipped_files.len() as u64;
        self.result.status = if self.saw_cancelled {
            ScanStatus::Cancelled
        } else if self.saw_infected {
            ScanStatus::Infected
        } else if self.saw_error {
            ScanStatus::Error
        } else {
            ScanStatus::Clean
        };
        if let Some(exit_code) = self.failure_exit_code {
            self.result.exit_code = exit_code;
        }
        if self.saw_cancelled {
            self.result.exit_code = -1;
            self.result.error_message = Some("Scan cancelled by user".into());
        }
        self.result
    }
}

struct CapturedStream {
    bytes: Vec<u8>,
    truncated: bool,
    evidence: StreamEvidence,
}
#[derive(Default)]
struct ProgressState {
    files_scanned: u64,
    infected_paths: HashSet<String>,
    infected_count: u64,
}

struct ProgressReporter<'a> {
    ctx: &'a Context,
    job: &'a Job,
    path: &'a str,
    backend: &'a str,
    target_index: usize,
    target_count: usize,
    previous_files: u64,
    previous_infected: u64,
    previous_bytes: u64,
    previous_total: Option<u64>,
    estimate_exceeded: bool,
    last: ScanProgress,
}

impl ProgressReporter<'_> {
    fn emit(&mut self, mut event: ScanProgress) {
        self.estimate_exceeded |= event.estimate_exceeded
            || event
                .files_total
                .is_some_and(|total| event.files_scanned > total);
        let mut outgoing = event.clone();
        event.new_threats.clear();
        self.last = event;
        outgoing.target_index = self.target_index;
        outgoing.target_count = self.target_count;
        outgoing.files_scanned = self.previous_files.saturating_add(outgoing.files_scanned);
        outgoing.files_scanned_total = outgoing.files_scanned;
        outgoing.infected_count = self
            .previous_infected
            .saturating_add(outgoing.infected_count);
        outgoing.bytes_scanned = self.previous_bytes.saturating_add(outgoing.bytes_scanned);
        let total = if self.target_index == self.target_count {
            self.previous_total
                .zip(self.last.files_total)
                .and_then(|(previous, current)| previous.checked_add(current))
        } else {
            None
        };
        outgoing.files_total = total;
        outgoing.total_files = total;
        outgoing.total_estimate = if self.target_count == 1 { total } else { None };
        outgoing.estimate_exceeded = self.estimate_exceeded;
        outgoing.estimate_approximate =
            total.is_none_or(|total| total == 0) || self.estimate_exceeded;
        outgoing.percentage = total
            .filter(|total| *total > 0 && !self.estimate_exceeded)
            .map(|total| (outgoing.files_scanned as f64 / total as f64) * 100.0);
        emit_scan_progress(self.ctx, self.job, self.path, self.backend, &outgoing);
    }

    fn snapshot(&mut self) {
        self.emit(self.last.clone());
    }
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "status" => status(ctx),
        "scan" => scan(
            ctx,
            serde_json::from_value(args)
                .map_err(|error| format!("Invalid scanner.scan arguments: {error}"))?,
            true,
        ),
        "cancel" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| "scanner.cancel requires id".to_owned())?;
            Ok(json!({"id": id, "cancelled": ctx.cancel(id)}))
        }
        "eicar" => eicar(ctx, args),
        _ => Err(format!("Unknown scanner action: {action}")),
    }
}

fn status(ctx: &Context) -> AppResult<Value> {
    let configured_backend = ctx
        .settings()?
        .get("scan_backend")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_owned();
    let clamscan = probe_program("clamscan", &["--version"]);
    let clamdscan = probe_program("clamdscan", &["--version"]);
    let daemon_ping = if clamdscan.available {
        probe_clamd(ctx, &["--ping", "1"])
    } else {
        ProgramProbe::unavailable(
            clamdscan
                .error
                .clone()
                .unwrap_or_else(|| "clamdscan unavailable".into()),
        )
    };
    let daemon_available = clamdscan.available && daemon_ping.available;
    let (backend, available, error) = match configured_backend.as_str() {
        "clamscan" => ("clamscan", clamscan.available, clamscan.error.clone()),
        "daemon" => (
            if daemon_available {
                "daemon"
            } else {
                "unavailable"
            },
            daemon_available,
            if daemon_available {
                None
            } else {
                daemon_ping.error.clone().or(clamdscan.error.clone())
            },
        ),
        _ => {
            if daemon_available {
                ("daemon", true, None)
            } else {
                ("clamscan", clamscan.available, clamscan.error.clone())
            }
        }
    };
    let database = database_status(ctx);
    let database_available = daemon_available
        || database
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let database_error = (!database_available).then(|| {
        crate::i18n::translate(
            ctx,
            "No ClamAV database files were found in standard host locations",
        )
    });
    Ok(json!({
        "available": available,
        "version": if backend == "daemon" { clamdscan.version.clone() } else { clamscan.version.clone() },
        "error": error,
        "backend": backend,
        "active_backend": backend,
        "configured_backend": configured_backend,
        "database_available": database_available,
        "database_error": database_error,
        "daemon_status": {
            "available": daemon_available,
            "connected": daemon_ping.available,
            "clamdscan_available": clamdscan.available,
            "version": clamdscan.version.clone(),
            "message": daemon_ping.error.clone().or(clamdscan.error.clone()),
        },
        "clamscan": {"available": clamscan.available, "version": clamscan.version.clone(), "error": clamscan.error.clone()},
        "database": database,
    }))
}

pub(crate) fn scan_for_scheduler(ctx: &Context, paths: Vec<String>) -> AppResult<Value> {
    scan(
        ctx,
        ScanRequest {
            id: None,
            paths,
            recursive: true,
            profile_id: None,
            profile_name: None,
            backend_override: None,
            force_stream: false,
            exclusions: None,
            scheduled: true,
        },
        false,
    )
}

fn scan(ctx: &Context, mut request: ScanRequest, save_history: bool) -> AppResult<Value> {
    if request.paths.is_empty() {
        return Err("scanner.scan requires at least one path".into());
    }
    let exclusions = merged_exclusions(ctx, &request)?;
    let id = request.id.take().unwrap_or_else(new_scan_id);
    let job = ctx.job(&id)?;
    let started = Instant::now();
    let configured = request
        .backend_override
        .clone()
        .unwrap_or_else(|| configured_backend(ctx));
    if !matches!(configured.as_str(), "auto" | "daemon" | "clamscan") {
        return Err("backend_override must be auto, daemon, or clamscan".into());
    }
    let selected_backend = select_backend(ctx, &configured);
    // The optional YARA-X pass (#655). A missing rule download is reported once
    // and never fails the ClamAV scan.
    #[cfg(feature = "yara")]
    let (yara_rules, mut yara_warning) = match crate::yara::active_rules(ctx) {
        Ok(rules) => (rules, None),
        Err(error) => (None, Some(format!("YARA-X scan skipped: {error}"))),
    };
    let mut results = Vec::with_capacity(request.paths.len());
    let mut completed_files = 0_u64;
    let mut completed_infected = 0_u64;
    let mut completed_bytes = 0_u64;
    let mut completed_total = Some(0_u64);
    let mut estimate_exceeded = false;

    for (index, path) in request.paths.iter().enumerate() {
        if job.cancelled.load(Ordering::Acquire) {
            let mut result = ScanResult::cancelled(path, &selected_backend);
            localize_result(ctx, &mut result);
            results.push(result);
            continue;
        }
        let mut reporter = ProgressReporter {
            ctx,
            job: &job,
            path,
            backend: &selected_backend,
            target_index: index + 1,
            target_count: request.paths.len(),
            previous_files: completed_files,
            previous_infected: completed_infected,
            previous_bytes: completed_bytes,
            previous_total: completed_total,
            estimate_exceeded,
            last: ScanProgress {
                current_file: String::new(),
                files_scanned: 0,
                files_total: None,
                total_files: None,
                infected_count: 0,
                new_threats: Vec::new(),
                bytes_scanned: 0,
                estimate_exceeded: false,
                percentage: None,
                target_index: index + 1,
                target_count: request.paths.len(),
                files_scanned_total: completed_files,
                total_estimate: None,
                estimate_approximate: true,
                yara_files_scanned: None,
                yara_files_total: None,
            },
        };
        reporter.snapshot();
        let mut result = scan_target(
            &mut reporter,
            request.recursive,
            request.force_stream,
            &exclusions,
        );
        #[cfg(feature = "yara")]
        {
            if let Some(rules) = &yara_rules {
                run_yara_pass(
                    &mut reporter,
                    rules,
                    request.recursive,
                    &exclusions,
                    &mut result,
                );
            }
            if let Some(warning) = yara_warning.take() {
                result.nonfatal_warnings.push(warning);
            }
        }
        // Summaries can account for files that never produced a live line.
        reporter.last.files_scanned = reporter.last.files_scanned.max(result.scanned_files);
        reporter.last.infected_count = reporter.last.infected_count.max(result.infected_count);
        reporter.snapshot();
        completed_files = completed_files.saturating_add(reporter.last.files_scanned);
        completed_infected = completed_infected.saturating_add(reporter.last.infected_count);
        completed_bytes = completed_bytes.saturating_add(reporter.last.bytes_scanned);
        completed_total = completed_total
            .zip(reporter.last.files_total)
            .and_then(|(previous, current)| previous.checked_add(current));
        estimate_exceeded = reporter.estimate_exceeded;
        localize_result(ctx, &mut result);
        results.push(result);
        if job.cancelled.load(Ordering::Acquire) {
            for skipped in request.paths.iter().skip(index + 1) {
                let mut result = ScanResult::cancelled(skipped, &selected_backend);
                localize_result(ctx, &mut result);
                results.push(result);
            }
            break;
        }
    }
    let mut result = aggregate_result(&id, results, started.elapsed(), request.scheduled);
    if save_history {
        if let Err(error) = save_result(ctx, &result, request.scheduled) {
            result["history_error"] = json!(error);
            if let Some(warnings) = result["nonfatal_warnings"].as_array_mut() {
                warnings.push(json!(error));
            }
        }
    }
    ctx.emit("scan-complete", json!({"id": id, "result": result}));
    Ok(result)
}

fn eicar(ctx: &Context, args: Value) -> AppResult<Value> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(new_scan_id);
    fs::create_dir_all(&ctx.paths.data_dir)
        .map_err(|error| format!("Unable to create EICAR temporary directory: {error}"))?;
    let filename = ctx.paths.data_dir.join(format!(
        ".clamui-eicar-{}",
        REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&filename)
        .map_err(|error| format!("Unable to create temporary EICAR file: {error}"))?;
    let scan = (|| {
        file.write_all(EICAR)
            .map_err(|error| format!("Unable to write temporary EICAR file: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("Unable to sync temporary EICAR file: {error}"))?;
        drop(file);
        scan(
            ctx,
            ScanRequest {
                id: Some(id),
                paths: vec![filename.to_string_lossy().into_owned()],
                recursive: false,
                profile_id: None,
                profile_name: None,
                backend_override: args
                    .get("backend_override")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                force_stream: args
                    .get("force_stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                exclusions: None,
                scheduled: false,
            },
            true,
        )
    })();
    let _ = fs::remove_file(&filename);
    scan
}

fn scan_target(
    reporter: &mut ProgressReporter<'_>,
    recursive: bool,
    force_stream: bool,
    exclusions: &Exclusions,
) -> ScanResult {
    let ctx = reporter.ctx;
    let job = reporter.job;
    let raw_path = reporter.path;
    let backend = reporter.backend;
    let path = match scan_path_from_wire(ctx, raw_path) {
        Ok(path) => path,
        Err(error) => return ScanResult::error(raw_path, error, backend),
    };
    let flatpak_clamscan = backend == "clamscan" && crate::common::is_flatpak();
    if raw_path.contains('\0') || (!flatpak_clamscan && !path.exists()) {
        return ScanResult::error(
            raw_path,
            "Scan target does not exist or contains an invalid NUL byte",
            backend,
        );
    }
    let traversal_mode = if backend == "daemon" {
        TraversalMode::CollectPaths
    } else {
        TraversalMode::CountOnly
    };
    // Avoid an unbounded prewalk of an entire root-level filesystem.
    let count = if backend != "daemon" && is_root_level(&path) {
        None
    } else if flatpak_clamscan {
        host_count::count(&path, recursive, exclusions, &job.cancelled)
            .ok()
            .map(|files| TargetCount {
                files,
                ..TargetCount::default()
            })
    } else {
        match count_targets(&path, exclusions, &job.cancelled, traversal_mode, recursive) {
            Ok(count) => Some(count),
            Err(error) => return ScanResult::error(raw_path, error, backend),
        }
    };
    if job.cancelled.load(Ordering::Acquire) {
        return ScanResult::cancelled(raw_path, backend);
    }
    let total = count
        .as_ref()
        .map(|count| count.files)
        .filter(|total| backend == "daemon" || *total > 0);
    reporter.last.files_total = total;
    reporter.last.total_files = total;
    reporter.last.estimate_approximate = total.is_none();
    reporter.last.percentage = total.map(|_| 0.0);
    reporter.snapshot();

    if backend == "daemon" {
        let Some(count) = count else {
            return ScanResult::error(raw_path, "Unable to count scan targets", backend);
        };
        let mut result = if count.files == 0 {
            ScanResult {
                status: ScanStatus::Clean,
                path: raw_path.into(),
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
                infected_files: Vec::new(),
                scanned_files: 0,
                scanned_dirs: count.directories,
                infected_count: 0,
                error_message: None,
                threat_details: Vec::new(),
                skipped_files: Vec::new(),
                skipped_count: 0,
                warning_message: None,
                nonfatal_warnings: Vec::new(),
                backend: backend.into(),
            }
        } else {
            scan_daemon_target(reporter, &count, force_stream)
        };
        if !count.unreadable.is_empty() {
            if result.status == ScanStatus::Clean {
                result.status = ScanStatus::Error;
                result.exit_code = 2;
            }
            if result.status != ScanStatus::Cancelled {
                let message = if count.unreadable.len() == 1 {
                    "1 file could not be accessed".to_owned()
                } else {
                    format!("{} files could not be accessed", count.unreadable.len())
                };
                if result.status == ScanStatus::Error && result.error_message.is_none() {
                    let count = count.unreadable.len() as u64;
                    result.error_message = Some(trnf(
                        ctx,
                        "{count} file could not be accessed",
                        "{count} files could not be accessed",
                        count,
                        &[("{count}", &count.to_string())],
                    ));
                }
                if result.warning_message.is_none() {
                    result.warning_message = Some(message);
                }
            }
            result.skipped_files.extend(count.unreadable);
            result.skipped_count = result.skipped_files.len() as u64;
        }
        return result;
    }

    let command = "clamscan".to_owned();
    let args = clamscan_arguments(ctx, &path, recursive, flatpak_clamscan, exclusions);
    let mut progress = ProgressState::default();
    let output = execute(ctx, &command, &args, None, &job.cancelled, |line| {
        update_progress(line, backend, None, &mut progress, total, |event| {
            reporter.emit(event);
        });
    });
    let output = match output {
        Ok(output) => output,
        Err(error) => return ScanResult::error(raw_path, error, backend),
    };
    finalize_clamscan(raw_path, output, progress.files_scanned)
}

/// How often the YARA-X pass reports progress without a new match.
#[cfg(feature = "yara")]
const YARA_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// Scans the target's files with YARA-X after ClamAV and adds rule matches to
/// `result` as threats with engine `yara`. Matches are streamed as live threats.
#[cfg(feature = "yara")]
fn run_yara_pass(
    reporter: &mut ProgressReporter<'_>,
    rules: &yara_x::Rules,
    recursive: bool,
    exclusions: &Exclusions,
    result: &mut ScanResult,
) {
    if result.status == ScanStatus::Cancelled {
        return;
    }
    let ctx = reporter.ctx;
    let job = reporter.job;
    let Ok(path) = scan_path_from_wire(ctx, reporter.path) else {
        return;
    };
    let count = match count_targets(
        &path,
        exclusions,
        &job.cancelled,
        TraversalMode::CollectPaths,
        recursive,
    ) {
        Ok(count) => count,
        Err(error) => {
            result
                .nonfatal_warnings
                .push(format!("YARA-X scan skipped: {error}"));
            return;
        }
    };
    let files = count
        .file_paths
        .into_iter()
        .chain(count.stream_paths)
        .collect::<Vec<_>>();
    let total = files.len() as u64;
    // Files ClamAV already flagged keep counting once.
    let mut infected = result
        .infected_files
        .iter()
        .cloned()
        .collect::<HashSet<_>>();
    let mut infected_count = reporter.last.infected_count.max(result.infected_count);
    let mut done = 0_u64;
    let mut last_emit = Instant::now();
    let mut progress = reporter.last.clone();
    progress.new_threats.clear();
    progress.yara_files_scanned = Some(0);
    progress.yara_files_total = Some(total);
    reporter.emit(progress.clone());
    let outcome = crate::yara::scan_files(rules, &files, &job.cancelled, |file, threat| {
        done += 1;
        let mut event = progress.clone();
        event.yara_files_scanned = Some(done);
        if let Some(threat) = threat {
            if infected.insert(threat.file_path.clone()) {
                infected_count = infected_count.saturating_add(1);
            }
            event.new_threats = vec![threat.clone()];
        } else if last_emit.elapsed() < YARA_PROGRESS_INTERVAL && done < total {
            return;
        }
        event.current_file = path_to_wire(file);
        event.infected_count = infected_count;
        last_emit = Instant::now();
        reporter.emit(event);
    });
    // The YARA counters belong to this pass only.
    reporter.last.yara_files_scanned = None;
    reporter.last.yara_files_total = None;
    reporter.last.current_file.clear();

    result.stdout.push_str(&format!(
        "\nYARA-X: {} files scanned, {} files matched\n",
        outcome.scanned,
        outcome.threats.len()
    ));
    for (file, matched) in &outcome.matches {
        result
            .stdout
            .push_str(&format!("{file}: {}\n", matched.join(", ")));
    }
    if outcome.errors > 0 || outcome.skipped_large > 0 {
        result.nonfatal_warnings.push(format!(
            "YARA-X could not read {} files and skipped {} files larger than {} MiB",
            outcome.errors,
            outcome.skipped_large,
            crate::yara::MAX_SCAN_FILE / (1024 * 1024)
        ));
    }
    if job.cancelled.load(Ordering::Acquire) {
        result.status = ScanStatus::Cancelled;
    }
    for threat in &outcome.threats {
        if !result.infected_files.contains(&threat.file_path) {
            result.infected_files.push(threat.file_path.clone());
            result.infected_count = result.infected_count.saturating_add(1);
        }
    }
    result.threat_details.extend(outcome.threats);
    // A ClamAV error stays visible; the rule matches are still listed.
    if result.infected_count > 0
        && !matches!(result.status, ScanStatus::Cancelled | ScanStatus::Error)
    {
        result.status = ScanStatus::Infected;
    }
}

fn finalize_clamscan(raw_path: &str, output: CapturedOutput, scanned_files: u64) -> ScanResult {
    output.finish(BackendEvidence::Clamscan, raw_path, (scanned_files, 0))
}

fn scan_daemon_target(
    reporter: &mut ProgressReporter<'_>,
    count: &TargetCount,
    force_stream: bool,
) -> ScanResult {
    let ctx = reporter.ctx;
    let job = reporter.job;
    let raw_path = reporter.path;
    let config_path = clamd_config_path(ctx);
    let base_arguments = match daemon_arguments(ctx, force_stream, config_path.clone()) {
        Ok(arguments) => arguments,
        Err(error) => return ScanResult::error(raw_path, error, "daemon"),
    };
    if job.cancelled.load(Ordering::Acquire) {
        return ScanResult::cancelled(raw_path, "daemon");
    }
    let stream_arguments = stream_transport_arguments(&base_arguments);
    let (fd_list, fd_stdin) = split_daemon_stdin_paths(&count.file_paths);
    let (stream_list, stream_stdin) = split_daemon_stdin_paths(&count.stream_paths);
    let mut progress = ProgressState::default();
    if fd_stdin.is_empty() && stream_list.is_empty() && stream_stdin.is_empty() {
        return run_daemon_file_lists(
            reporter,
            DaemonFileLists {
                base_arguments: &base_arguments,
                paths: &fd_list,
                directories: count.directories,
            },
            count.files,
            &mut progress,
        );
    }

    let mut accumulator = DaemonResultAccumulator::new(raw_path);
    let mut stopped_for_cancellation = false;
    let mut retry_config: Option<AppResult<StreamRetryConfig>> = None;
    // The directory count is reported by exactly one phase: the first one that
    // reports it, so a phase that failed or was cancelled passes it on.
    let mut directories = count.directories;
    let mut oversized_streams = 0;
    for (arguments, paths) in [
        (&base_arguments, &fd_list),
        (&stream_arguments, &stream_list),
    ] {
        if paths.is_empty() {
            continue;
        }
        if job.cancelled.load(Ordering::Acquire) {
            stopped_for_cancellation = true;
            break;
        }
        let phase = run_daemon_file_lists(
            reporter,
            DaemonFileLists {
                base_arguments: arguments,
                paths,
                directories,
            },
            count.files,
            &mut progress,
        );
        directories = directories.saturating_sub(phase.scanned_dirs);
        accumulator.add(phase);
    }

    let stdin_targets = fd_stdin
        .iter()
        .map(|path| (*path, false))
        .chain(stream_stdin.iter().map(|path| (*path, true)));
    for (path, streamed) in stdin_targets {
        if stopped_for_cancellation || job.cancelled.load(Ordering::Acquire) {
            stopped_for_cancellation = true;
            break;
        }
        let wire_path = path_to_wire(path);
        let arguments = if streamed {
            &stream_arguments
        } else {
            &base_arguments
        };
        let (mut phase, mut reply) = run_daemon_stdin_file(
            reporter,
            DaemonStdinFile {
                path,
                wire_path: &wire_path,
                arguments,
                directories,
                stream_limit: None,
            },
            count.files,
            &mut progress,
        );
        if !streamed
            && reply == StdinReply::RejectedDescriptor
            && !job.cancelled.load(Ordering::Acquire)
        {
            let retry = retry_config.get_or_insert_with(|| {
                stream_retry_config(ctx, config_path.as_deref(), &stream_arguments)
            });
            let (mut retried, retried_reply) = match retry {
                Ok(retry) => run_daemon_stdin_file(
                    reporter,
                    DaemonStdinFile {
                        path,
                        wire_path: &wire_path,
                        arguments: &retry.arguments,
                        directories,
                        stream_limit: Some(retry.limit),
                    },
                    count.files,
                    &mut progress,
                ),
                Err(error) => {
                    let mut result = ScanResult::error(raw_path, error.clone(), "daemon");
                    result.skipped_files.push(wire_path.clone());
                    result.skipped_count = 1;
                    (result, StdinReply::Scanned)
                }
            };
            // The rejected attempt already reported the directories, even when
            // the retry fails (for example because the file is gone by then).
            if retried.status != ScanStatus::Cancelled {
                retried.scanned_dirs = phase.scanned_dirs;
            }
            (phase, reply) = (retried, retried_reply);
        }
        if reply == StdinReply::Oversized {
            oversized_streams += 1;
        }
        directories = directories.saturating_sub(phase.scanned_dirs);
        accumulator.add(phase);
        if job.cancelled.load(Ordering::Acquire) {
            stopped_for_cancellation = true;
            break;
        }
    }

    finish_daemon_target(accumulator, oversized_streams, stopped_for_cancellation)
}

fn finish_daemon_target(
    accumulator: DaemonResultAccumulator,
    oversized_streams: u64,
    stopped_for_cancellation: bool,
) -> ScanResult {
    let mut result = accumulator.finish();
    if oversized_streams > 0 && result.warning_message.is_none() {
        result.warning_message = Some(oversized_streams_message(oversized_streams));
    }
    if result.status == ScanStatus::Clean && result.scanned_files == 0 && result.skipped_count > 0 {
        result.status = ScanStatus::Error;
        if result.exit_code == 0 {
            result.exit_code = 2;
        }
        result.error_message = Some(
            result
                .warning_message
                .take()
                .unwrap_or_else(|| "No files could be scanned".into()),
        );
    }
    if stopped_for_cancellation && result.status != ScanStatus::Cancelled {
        result.status = ScanStatus::Cancelled;
        result.exit_code = -1;
        result.error_message = Some("Scan cancelled by user".into());
    }
    result
}

fn oversized_streams_message(count: u64) -> String {
    if count == 1 {
        format!("{count} {OVERSIZED_STREAM_SINGULAR}")
    } else {
        format!("{count} {OVERSIZED_STREAM_PLURAL}")
    }
}

const OVERSIZED_STREAM_SINGULAR: &str = "file was too large to stream to clamd and was not scanned";
const OVERSIZED_STREAM_PLURAL: &str =
    "files were too large to stream to clamd and were not scanned";

/// Splits paths into those clamdscan can take through `--file-list` and those
/// that must be sent through stdin one by one.
fn split_daemon_stdin_paths(paths: &[PathBuf]) -> (Vec<&PathBuf>, Vec<&PathBuf>) {
    paths.iter().partition(|path| !requires_daemon_stdin(path))
}

/// How clamd handled a file sent through stdin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StdinReply {
    Scanned,
    /// clamd's own `fd[N]: Not a regular file` reply, seen before it is
    /// rewritten to the path.
    RejectedDescriptor,
    /// Not sent because it exceeds `StreamMaxLength`.
    Oversized,
}

struct DaemonStdinFile<'a> {
    path: &'a Path,
    wire_path: &'a str,
    arguments: &'a [String],
    directories: u64,
    /// Set when retrying as a stream: larger files are skipped, not truncated.
    stream_limit: Option<u64>,
}

/// Scans one file through stdin.
fn run_daemon_stdin_file(
    reporter: &mut ProgressReporter<'_>,
    target: DaemonStdinFile<'_>,
    total: u64,
    progress: &mut ProgressState,
) -> (ScanResult, StdinReply) {
    let file = match open_daemon_stdin_file(target.path) {
        Ok(file) => file,
        Err(error) => {
            let mut result = ScanResult::error(reporter.path, error, "daemon");
            result.skipped_files.push(target.wire_path.into());
            result.skipped_count = 1;
            return (result, StdinReply::Scanned);
        }
    };
    let exceeds = |file: &File, limit: u64| file.metadata().is_ok_and(|meta| meta.len() > limit);
    // A second handle on the same open file shows whether it grew while
    // clamdscan read it, which would also truncate the stream.
    let mut size_probe = None;
    if let Some(limit) = target.stream_limit {
        if exceeds(&file, limit) {
            return (
                oversized_stream_result(reporter.path, &target, limit),
                StdinReply::Oversized,
            );
        }
        size_probe = file.try_clone().ok().map(|probe| (probe, limit));
    }
    let mut arguments = target.arguments.to_vec();
    arguments.push("-".into());
    let before = progress.files_scanned;
    let (phase, rejected_descriptor, held_progress) = run_daemon_phase_with_reply(
        reporter,
        DaemonPhase {
            arguments: &arguments,
            stdin: Some(file),
            files: 1,
            directories: target.directories,
            stdin_path: Some(target.wire_path),
            defer_progress: size_probe.is_some(),
        },
        total,
        progress,
    );
    // Only a clean verdict depends on having read the whole file.
    match size_probe {
        Some((probe, limit)) if phase.status == ScanStatus::Clean && exceeds(&probe, limit) => {
            progress.files_scanned = before;
            progress.infected_paths.remove(target.wire_path);
            (
                oversized_stream_result(reporter.path, &target, limit),
                StdinReply::Oversized,
            )
        }
        _ => {
            if let Some(event) = held_progress {
                reporter.emit(event);
            }
            let reply = if rejected_descriptor {
                StdinReply::RejectedDescriptor
            } else {
                StdinReply::Scanned
            };
            (phase, reply)
        }
    }
}

/// The settings for stream retries. clamdscan rereads its configuration on
/// every run, so the retries use a private copy of the clamd.conf whose
/// `StreamMaxLength` ClamUI checks file sizes against.
struct StreamRetryConfig {
    arguments: Vec<String>,
    limit: u64,
    copy: PathBuf,
}

impl Drop for StreamRetryConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.copy);
    }
}

fn stream_retry_config(
    ctx: &Context,
    config_path: Option<&str>,
    stream_arguments: &[String],
) -> AppResult<StreamRetryConfig> {
    let path = config_path.ok_or_else(|| {
        "Cannot stream this file to clamd: the clamd configuration with its StreamMaxLength was not found".to_owned()
    })?;
    let bytes = crate::config::read_config_bytes(ctx, Path::new(path))?;
    let limit = stream_max_length(&bytes).ok_or_else(|| {
        format!("Cannot stream this file to clamd: StreamMaxLength in {path} is not a valid size")
    })?;
    let copy = write_private_scan_file(ctx, "conf", |file| file.write_all(&bytes))
        .map_err(|error| format!("Unable to copy the clamd configuration: {error}"))?;
    let mut arguments = vec![
        "--config-file".to_owned(),
        copy.to_string_lossy().into_owned(),
    ];
    let mut rest = stream_arguments.iter();
    if stream_arguments
        .first()
        .is_some_and(|argument| argument == "--config-file")
    {
        rest.nth(1);
    }
    arguments.extend(rest.cloned());
    Ok(StreamRetryConfig {
        arguments,
        limit,
        copy,
    })
}

/// clamd answers `fd[N]: Not a regular file ERROR` when it cannot `fstat` a
/// passed descriptor. An AppArmor-confined clamd (Debian, Ubuntu) fails that
/// way for any file ClamUI opens inside the Flatpak sandbox ("Failed name
/// lookup - disconnected path"), while the host `clamdscan` can still stream
/// it (#451). A `stream:` reply, for example over TCP, is not retried.
fn rejected_descriptor_reply(stdout: &[u8]) -> bool {
    stdout.split(|byte| *byte == b'\n').any(|line| {
        let line = String::from_utf8_lossy(line);
        line.starts_with("fd[") && anonymous_error_message(&line) == Some("Not a regular file")
    })
}

/// ClamAV's default `StreamMaxLength`.
const DEFAULT_STREAM_MAX_LENGTH: u64 = 100 * 1024 * 1024;

/// The byte limit `clamdscan --stream` applies with this clamd.conf. Past it
/// clamdscan silently stops sending, so a larger file would be reported clean
/// after a partial scan. Like ClamAV's parser, the option name is case
/// sensitive, the first line wins and any invalid value fails (`None`).
fn stream_max_length(config: &[u8]) -> Option<u64> {
    let mut limit = None;
    for line in config.split(|byte| *byte == b'\n') {
        let line = line.trim_ascii_start();
        let Some(value) = line.strip_prefix(b"StreamMaxLength") else {
            continue;
        };
        if !value
            .first()
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            continue;
        }
        let size = parse_clamd_size(std::str::from_utf8(value).ok()?)?;
        limit.get_or_insert(size);
    }
    Some(limit.unwrap_or(DEFAULT_STREAM_MAX_LENGTH))
}

/// Mirrors ClamAV's option parser: an optional pair of double quotes, a
/// `strtoll` base-0 number (a leading 0 means octal) and a K, M or G suffix.
fn parse_clamd_size(value: &str) -> Option<u64> {
    let value = value.trim();
    let value = match value.strip_prefix('"') {
        Some(quoted) => &quoted[..quoted.rfind('"')?],
        None => value,
    };
    let (digits, factor) = match value.as_bytes().last()? {
        b'k' | b'K' => (&value[..value.len() - 1], 1 << 10),
        b'm' | b'M' => (&value[..value.len() - 1], 1 << 20),
        b'g' | b'G' => (&value[..value.len() - 1], 1 << 30),
        _ => (value, 1),
    };
    let (digits, radix) = match digits.strip_prefix('0') {
        Some(octal) if !octal.is_empty() => (octal, 8),
        _ => (digits, 10),
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    // ClamAV resets 0 and values above its limit to the largest size.
    let bytes = u64::from_str_radix(digits, radix)
        .ok()
        .and_then(|number| number.checked_mul(factor))
        .filter(|bytes| (1..=CLAMD_SIZE_MAX).contains(bytes))
        .unwrap_or(CLAMD_SIZE_MAX);
    Some(bytes)
}

/// `LLONG_MAX`, the cap of ClamAV's size options on 64-bit systems.
const CLAMD_SIZE_MAX: u64 = i64::MAX as u64;

/// The result for a file that was not streamed. It reports the directories the
/// skipped phase would have, and `scan_daemon_target` words the warning once
/// it knows how many files were skipped.
fn oversized_stream_result(raw_path: &str, target: &DaemonStdinFile<'_>, limit: u64) -> ScanResult {
    let wire_path = target.wire_path;
    let message = format!(
        "{wire_path}: Not scanned because clamd cannot read it directly and it exceeds StreamMaxLength ({limit} bytes)"
    );
    ScanResult {
        status: ScanStatus::Clean,
        path: raw_path.into(),
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 2,
        infected_files: Vec::new(),
        scanned_files: 0,
        scanned_dirs: target.directories,
        infected_count: 0,
        error_message: None,
        threat_details: Vec::new(),
        skipped_files: vec![wire_path.into()],
        skipped_count: 1,
        warning_message: None,
        nonfatal_warnings: vec![message],
        backend: "daemon".into(),
    }
}

/// clamd cannot `fstat` a descriptor from a FUSE mount that its user may not
/// access ("Not a regular file ERROR"), so such files are streamed instead.
fn stream_transport_arguments(arguments: &[String]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| {
            if argument == "--fdpass" {
                "--stream".to_owned()
            } else {
                argument.clone()
            }
        })
        .collect()
}

struct DaemonFileLists<'a> {
    base_arguments: &'a [String],
    paths: &'a [&'a PathBuf],
    directories: u64,
}

// clamdscan opens a separate clamd session for every --file-list entry, so a
// single clamdscan process keeps clamd on one scanning thread regardless of
// MaxThreads or --multiscan (which only parallelizes clamdscan's own directory
// walk). Splitting the private file list across a bounded set of concurrent
// clamdscan processes lets clamd use its configured thread pool while keeping
// ClamUI's exclusion-filtered file list and per-file progress.
const DAEMON_MIN_FILES_PER_WORKER: usize = 16;
const DAEMON_MAX_WORKERS: usize = 16;
// clamd's documented MaxThreads default.
const CLAMD_DEFAULT_MAX_THREADS: usize = 10;

fn daemon_worker_count(clamd_max_threads: Option<&str>, cpus: usize, files: usize) -> usize {
    let clamd_threads = clamd_max_threads
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|threads| *threads > 0)
        .unwrap_or(CLAMD_DEFAULT_MAX_THREADS);
    clamd_threads
        .min(cpus.max(1))
        .min(DAEMON_MAX_WORKERS)
        .min(files.div_ceil(DAEMON_MIN_FILES_PER_WORKER))
        .max(1)
}

fn shard_paths<'a>(paths: &[&'a PathBuf], workers: usize) -> Vec<Vec<&'a PathBuf>> {
    let workers = workers.max(1);
    let mut shards = vec![Vec::new(); workers];
    for (index, path) in paths.iter().enumerate() {
        shards[index % workers].push(*path);
    }
    shards.retain(|shard| !shard.is_empty());
    if shards.is_empty() {
        shards.push(Vec::new());
    }
    shards
}

fn run_daemon_file_lists(
    reporter: &mut ProgressReporter<'_>,
    lists: DaemonFileLists<'_>,
    total: u64,
    progress: &mut ProgressState,
) -> ScanResult {
    let ctx = reporter.ctx;
    let job = reporter.job;
    let raw_path = reporter.path;
    let DaemonFileLists {
        base_arguments,
        paths,
        directories,
    } = lists;
    let cpus = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let workers = daemon_worker_count(clamd_limit(ctx, "MaxThreads").as_deref(), cpus, paths.len());
    let shards = shard_paths(paths, workers);

    let mut list_files = Vec::with_capacity(shards.len());
    for shard in &shards {
        match write_private_file_list(ctx, shard.iter().copied()) {
            Ok(list) => list_files.push(list),
            Err(error) => {
                for list in &list_files {
                    let _ = fs::remove_file(list);
                }
                return ScanResult::error(raw_path, error, "daemon");
            }
        }
    }
    let shard_arguments: Vec<Vec<String>> = list_files
        .iter()
        .map(|list| {
            let mut arguments = base_arguments.to_vec();
            arguments.extend(["--file-list".into(), list.to_string_lossy().into_owned()]);
            arguments
        })
        .collect();

    if shards.len() == 1 {
        let result = run_daemon_phase(
            reporter,
            DaemonPhase {
                arguments: &shard_arguments[0],
                stdin: None,
                files: paths.len() as u64,
                directories,
                stdin_path: None,
                defer_progress: false,
            },
            total,
            progress,
        );
        let _ = fs::remove_file(&list_files[0]);
        return result;
    }

    let cancelled: &AtomicBool = &job.cancelled;
    let mut scanned = vec![0_u64; shards.len()];
    let started = Instant::now();
    let outputs: Vec<AppResult<CapturedOutput>> = thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel::<(usize, Vec<u8>)>(256);
        let handles: Vec<_> = shard_arguments
            .iter()
            .enumerate()
            .map(|(index, arguments)| {
                let sender = sender.clone();
                scope.spawn(move || {
                    execute(ctx, "clamdscan", arguments, None, cancelled, |line| {
                        let _ = sender.send((index, line.to_vec()));
                    })
                })
            })
            .collect();
        drop(sender);
        for (index, line) in receiver {
            let before = progress.files_scanned;
            update_progress(&line, "daemon", None, progress, Some(total), |event| {
                reporter.emit(event)
            });
            scanned[index] += progress.files_scanned.saturating_sub(before);
        }
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("clamdscan worker panicked".into()))
            })
            .collect()
    });
    let elapsed = started.elapsed();
    for list in &list_files {
        let _ = fs::remove_file(list);
    }

    // Interpret the workers' combined output once, exactly as for a single
    // clamdscan run, so warnings, error counts and the raw output describe the
    // whole scan rather than whichever worker happened to report first.
    let mut combined = Vec::with_capacity(outputs.len());
    let mut failures = Vec::new();
    for output in outputs {
        match output {
            Ok(output) => combined.push(output),
            Err(error) => failures.push(error),
        }
    }
    let mut result = if combined.is_empty() {
        None
    } else {
        Some(finalize_daemon_phase(
            raw_path,
            DaemonPhaseEvidence {
                output: merge_daemon_worker_outputs(combined, elapsed),
                files: paths.len() as u64,
                directories,
                stdin_path: None,
                scanned_files: scanned.iter().sum(),
            },
        ))
    };
    if !failures.is_empty() {
        let mut accumulator = DaemonResultAccumulator::new(raw_path);
        if let Some(result) = result.take() {
            accumulator.add(result);
        }
        for error in failures {
            accumulator.add(ScanResult::error(raw_path, error, "daemon"));
        }
        return accumulator.finish();
    }
    result.unwrap_or_else(|| ScanResult::error(raw_path, "No clamdscan worker ran", "daemon"))
}

const CLAMDSCAN_SUMMARY_MARKER: &[u8] = b"----------- SCAN SUMMARY -----------";

/// Splits clamdscan stdout into the per-file report and its trailing summary.
fn split_clamdscan_summary(stdout: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut search = stdout.len();
    while let Some(position) = stdout[..search]
        .windows(CLAMDSCAN_SUMMARY_MARKER.len())
        .rposition(|window| window == CLAMDSCAN_SUMMARY_MARKER)
    {
        if position == 0 || stdout[position - 1] == b'\n' {
            return (&stdout[..position], Some(&stdout[position..]));
        }
        search = position;
    }
    (stdout, None)
}

#[derive(Default)]
struct ClamdscanSummary {
    infected: u64,
    errors: u64,
    start: Option<String>,
    end: Option<String>,
}

impl ClamdscanSummary {
    fn add(&mut self, summary: &[u8]) {
        for line in String::from_utf8_lossy(summary).lines() {
            if let Some(value) = line.strip_prefix("Infected files:") {
                self.infected += value.trim().parse::<u64>().unwrap_or(0);
            } else if let Some(value) = line.strip_prefix("Total errors:") {
                self.errors += value.trim().parse::<u64>().unwrap_or(0);
            } else if let Some(value) = line.strip_prefix("Start Date:") {
                // clamdscan dates are "YYYY:MM:DD HH:MM:SS", so they order as text.
                let value = value.trim().to_owned();
                if self.start.as_ref().is_none_or(|start| value < *start) {
                    self.start = Some(value);
                }
            } else if let Some(value) = line.strip_prefix("End Date:") {
                let value = value.trim().to_owned();
                if self.end.as_ref().is_none_or(|end| value > *end) {
                    self.end = Some(value);
                }
            }
        }
    }

    fn render(&self, elapsed: Duration) -> String {
        let seconds = elapsed.as_secs();
        let mut text = format!(
            "\n{}\nInfected files: {}\n",
            String::from_utf8_lossy(CLAMDSCAN_SUMMARY_MARKER),
            self.infected
        );
        if self.errors > 0 {
            text.push_str(&format!("Total errors: {}\n", self.errors));
        }
        text.push_str(&format!(
            "Time: {:.3} sec ({} m {} s)\n",
            elapsed.as_secs_f64(),
            seconds / 60,
            seconds % 60
        ));
        if let Some(start) = &self.start {
            text.push_str(&format!("Start Date: {start}\n"));
        }
        if let Some(end) = &self.end {
            text.push_str(&format!("End Date:   {end}\n"));
        }
        text
    }
}

/// Merges the outputs of concurrent clamdscan workers into one output with a
/// single combined scan summary, as a single clamdscan process would print.
fn merge_daemon_worker_outputs(outputs: Vec<CapturedOutput>, elapsed: Duration) -> CapturedOutput {
    let mut stdout = Vec::new();
    let mut truncated = false;
    let mut stderr = String::new();
    let mut termination_diagnostic = String::new();
    let mut evidence: Option<StreamEvidence> = None;
    let mut summary = ClamdscanSummary::default();
    let mut saw_summary = false;
    let mut exit_codes = Vec::with_capacity(outputs.len());
    let mut cancelled = false;
    for output in outputs {
        truncated |= output.stdout_truncated;
        let (body, worker_summary) = split_clamdscan_summary(&output.stdout_bytes);
        let end = body
            .iter()
            .rposition(|byte| *byte != b'\n')
            .map_or(0, |position| position + 1);
        if end > 0 {
            stdout.extend_from_slice(&body[..end]);
            stdout.push(b'\n');
        }
        if let Some(worker_summary) = worker_summary {
            summary.add(worker_summary);
            saw_summary = true;
        }
        append_bounded_text(&mut stderr, output.stderr.trim_end_matches('\n'));
        append_bounded_text(&mut termination_diagnostic, &output.termination_diagnostic);
        match &mut evidence {
            Some(evidence) => evidence.absorb_shard(output.evidence),
            None => evidence = Some(output.evidence),
        }
        exit_codes.push(output.exit_code);
        cancelled |= output.cancelled;
    }
    if saw_summary && !truncated {
        stdout.extend_from_slice(summary.render(elapsed).as_bytes());
    }
    if stdout.len() > OUTPUT_LIMIT {
        stdout.truncate(OUTPUT_LIMIT);
        truncated = true;
    }
    if !stderr.is_empty() {
        stderr.push('\n');
    }
    CapturedOutput {
        stdout_bytes: stdout,
        stdout_truncated: truncated,
        stderr,
        exit_code: combined_clamdscan_exit_code(&exit_codes),
        cancelled,
        termination_diagnostic,
        evidence: evidence.unwrap_or_else(|| StreamEvidence::new(true)),
    }
}

/// clamdscan exits 1 when any virus was found (even if errors occurred), 2 when
/// only errors occurred and 0 otherwise; anything else is an abnormal exit.
fn combined_clamdscan_exit_code(exit_codes: &[i32]) -> i32 {
    exit_codes
        .iter()
        .copied()
        .find(|code| !(0..=2).contains(code))
        .or_else(|| exit_codes.iter().copied().find(|code| *code == 1))
        .or_else(|| exit_codes.iter().copied().find(|code| *code == 2))
        .unwrap_or(0)
}

fn run_daemon_phase(
    reporter: &mut ProgressReporter<'_>,
    phase: DaemonPhase<'_>,
    total: u64,
    progress: &mut ProgressState,
) -> ScanResult {
    run_daemon_phase_with_reply(reporter, phase, total, progress).0
}

/// Runs one clamdscan phase and reports whether clamd rejected a descriptor,
/// plus the progress held back by `defer_progress`.
fn run_daemon_phase_with_reply(
    reporter: &mut ProgressReporter<'_>,
    phase: DaemonPhase<'_>,
    total: u64,
    progress: &mut ProgressState,
) -> (ScanResult, bool, Option<ScanProgress>) {
    let job = reporter.job;
    let raw_path = reporter.path;
    let DaemonPhase {
        arguments,
        stdin,
        files,
        directories,
        stdin_path,
        defer_progress,
    } = phase;
    let before_files = progress.files_scanned;
    let mut held: Option<ScanProgress> = None;
    let output = execute(
        reporter.ctx,
        "clamdscan",
        arguments,
        stdin,
        &job.cancelled,
        |line| {
            update_progress(
                line,
                "daemon",
                stdin_path,
                progress,
                Some(total),
                |mut event| {
                    if !defer_progress {
                        reporter.emit(event);
                        return;
                    }
                    if let Some(previous) = held.take() {
                        let mut threats = previous.new_threats;
                        threats.append(&mut event.new_threats);
                        event.new_threats = threats;
                    }
                    held = Some(event);
                },
            );
        },
    );
    let output = match output {
        Ok(output) => output,
        Err(error) => return (ScanResult::error(raw_path, error, "daemon"), false, None),
    };
    let rejected_descriptor = !output.cancelled && rejected_descriptor_reply(&output.stdout_bytes);
    let result = finalize_daemon_phase(
        raw_path,
        DaemonPhaseEvidence {
            output,
            files,
            directories,
            stdin_path,
            scanned_files: progress.files_scanned.saturating_sub(before_files),
        },
    );
    (result, rejected_descriptor, held)
}

fn finalize_daemon_phase(raw_path: &str, evidence: DaemonPhaseEvidence<'_>) -> ScanResult {
    let DaemonPhaseEvidence {
        mut output,
        files,
        directories,
        stdin_path,
        scanned_files,
    } = evidence;
    if let Some(path) = stdin_path {
        output.evidence.attribute_anonymous_errors(path);
    }
    let counts = if output.cancelled {
        (scanned_files, 0)
    } else {
        (files, directories)
    };
    let mut result = output.finish(
        BackendEvidence::Daemon { precounted: true },
        raw_path,
        counts,
    );
    if let Some(path) = stdin_path {
        restore_stdin_paths(&mut result, path);
    }
    result
}

fn open_daemon_stdin_file(path: &Path) -> AppResult<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("Unable to safely open scan input: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("Unable to inspect scan input: {error}"))?;
    if !metadata.is_file() {
        return Err("Scan input is not a regular file".into());
    }
    Ok(file)
}

fn restore_stdin_paths(result: &mut ScanResult, path: &str) {
    result.stdout = result
        .stdout
        .split_inclusive('\n')
        .map(|line| {
            let text = line.trim_end_matches(['\r', '\n']);
            if anonymous_error_message(text).is_some() {
                format!(
                    "{}{}",
                    attribute_anonymous_error(text, path),
                    &line[text.len()..]
                )
            } else {
                line.to_owned()
            }
        })
        .collect();
    for threat in &mut result.threat_details {
        threat.file_path = path.into();
    }
    result.infected_files = result
        .threat_details
        .iter()
        .map(|threat| threat.file_path.clone())
        .collect();
    for skipped in &mut result.skipped_files {
        *skipped = path.into();
    }
    result.skipped_count = result.skipped_files.len() as u64;
}

fn append_bounded_text(target: &mut String, value: &str) {
    if value.is_empty() || target.len() >= OUTPUT_LIMIT {
        return;
    }
    if !target.is_empty() {
        if target.len() + 1 >= OUTPUT_LIMIT {
            return;
        }
        target.push('\n');
    }
    let remaining = OUTPUT_LIMIT - target.len();
    if value.len() <= remaining {
        target.push_str(value);
        return;
    }
    let mut end = remaining;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    target.push_str(&value[..end]);
}

fn emit_scan_progress(
    ctx: &Context,
    job: &Job,
    raw_path: &str,
    backend: &str,
    event: &ScanProgress,
) {
    let mut data = serde_json::to_value(event).unwrap_or(Value::Null);
    if let Some(object) = data.as_object_mut() {
        object.insert("id".into(), Value::String(job.id.clone()));
        object.insert("path".into(), Value::String(raw_path.into()));
        object.insert("backend".into(), Value::String(backend.into()));
    }
    ctx.emit("scan-progress", data);
}

fn configured_backend(ctx: &Context) -> String {
    ctx.settings()
        .ok()
        .and_then(|settings| {
            settings
                .get("scan_backend")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "auto".into())
}

fn select_backend(ctx: &Context, configured: &str) -> String {
    match configured {
        "clamscan" => "clamscan".into(),
        "daemon" => "daemon".into(),
        _ if daemon_usable(ctx) => "daemon".into(),
        _ => "clamscan".into(),
    }
}

fn clamd_config_path(ctx: &Context) -> Option<String> {
    crate::dispatch(ctx, "config.load", json!({"kind": "clamd"}))
        .ok()?
        .get("path")
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
}

fn probe_clamd(ctx: &Context, arguments: &[&str]) -> ProgramProbe {
    let mut owned = Vec::new();
    if let Some(path) = clamd_config_path(ctx) {
        owned.extend(["--config-file".to_owned(), path]);
    }
    owned.extend(arguments.iter().map(|argument| (*argument).to_owned()));
    probe_program_owned("clamdscan", &owned)
}

fn daemon_usable(ctx: &Context) -> bool {
    let config = clamd_config_path(ctx);
    if let Ok(cache) = DAEMON_AVAILABILITY.lock() {
        if let Some(cache) = cache.as_ref() {
            if cache.config_path == config && cache.checked_at.elapsed() < Duration::from_secs(60) {
                return cache.available;
            }
        }
    }
    let available = probe_program("clamdscan", &["--version"]).available
        && probe_clamd(ctx, &["--ping", "1"]).available;
    if let Ok(mut cache) = DAEMON_AVAILABILITY.lock() {
        *cache = Some(DaemonAvailability {
            checked_at: Instant::now(),
            config_path: config,
            available,
        });
    }
    available
}

fn clamscan_arguments(
    ctx: &Context,
    path: &Path,
    recursive: bool,
    flatpak: bool,
    exclusions: &Exclusions,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if recursive && (flatpak || path.is_dir()) {
        args.push("-r".into());
    }
    args.push("-v".into());
    for (key, flag) in [
        ("MaxFileSize", "--max-filesize"),
        ("MaxScanSize", "--max-scansize"),
        ("MaxRecursion", "--max-recursion"),
        ("MaxFiles", "--max-files"),
    ] {
        if let Some(value) = clamd_limit(ctx, key) {
            args.push(format!("{flag}={value}").into());
        }
    }
    for directory in &exclusions.directories {
        args.extend(["--exclude-dir".into(), directory_regex(directory, path)]);
    }
    for pattern in &exclusions.patterns {
        args.extend(["--exclude".into(), file_exclusion_regex(pattern)]);
    }
    args.push("--".into());
    args.push(path.as_os_str().to_os_string());
    args
}

fn daemon_arguments(
    ctx: &Context,
    force_stream: bool,
    config_path: Option<String>,
) -> AppResult<Vec<String>> {
    if !probe_program("clamdscan", &["--version"]).available {
        return Err("clamdscan is not installed".into());
    }
    if !probe_clamd(ctx, &["--ping", "1"]).available {
        return Err("clamd is not accessible".into());
    }
    let mut args = Vec::new();
    if let Some(path) = config_path {
        args.extend(["--config-file".into(), path]);
    }
    if force_stream {
        args.push("--stream".into());
    } else {
        args.push("--fdpass".into());
    }
    args.push("-v".into());
    Ok(args)
}

// clamdscan's 1024-byte file-list line buffer must also hold LF and NUL.
const CLAMDSCAN_FILE_LIST_MAX_PATH_BYTES: usize = 1022;

fn requires_daemon_stdin(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    bytes.len() > CLAMDSCAN_FILE_LIST_MAX_PATH_BYTES
        || bytes.contains(&b'\n')
        || bytes.contains(&b'\r')
}

/// Creates a new 0600 file for clamdscan in the data directory, which the
/// host sees at the same path when ClamUI runs as a Flatpak. Every ClamUI
/// process in a sandbox has the same PID, so the name also carries the time,
/// and a name another scan already holds is skipped, never reused or removed.
fn create_private_scan_file(ctx: &Context, extension: &str) -> std::io::Result<(PathBuf, File)> {
    create_private_scan_file_with(ctx, extension, || {
        let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        (nanos, sequence)
    })
}

fn create_private_scan_file_with(
    ctx: &Context,
    extension: &str,
    mut next_candidate: impl FnMut() -> (u128, u64),
) -> std::io::Result<(PathBuf, File)> {
    fs::create_dir_all(&ctx.paths.data_dir)?;
    let mut attempts = 0;
    loop {
        let (nanos, sequence) = next_candidate();
        let path = ctx.paths.data_dir.join(format!(
            ".clamui-clamdscan-{}-{nanos:x}-{sequence}.{extension}",
            std::process::id()
        ));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn write_private_scan_file(
    ctx: &Context,
    extension: &str,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> std::io::Result<PathBuf> {
    let (path, mut file) = create_private_scan_file(ctx, extension)?;
    let result = write(&mut file).and_then(|()| file.sync_all());
    if let Err(error) = result {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

fn write_private_file_list<'a>(
    ctx: &Context,
    paths: impl IntoIterator<Item = &'a PathBuf>,
) -> AppResult<PathBuf> {
    fs::create_dir_all(&ctx.paths.data_dir)
        .map_err(|error| format!("Unable to create private scan-list directory: {error}"))?;
    let (path, mut file) = create_private_scan_file(ctx, "list")
        .map_err(|error| format!("Unable to create private clamd file list: {error}"))?;
    let result = (|| -> AppResult<()> {
        for target in paths {
            let bytes = target.as_os_str().as_bytes();
            if bytes.contains(&b'\n') || bytes.contains(&b'\r') || bytes.contains(&0) {
                return Err("Cannot scan paths containing newline, carriage return, or NUL with clamd file lists".into());
            }
            file.write_all(bytes)
                .and_then(|_| file.write_all(b"\n"))
                .map_err(|error| format!("Unable to write private clamd file list: {error}"))?;
        }
        file.sync_all()
            .map_err(|error| format!("Unable to sync private clamd file list: {error}"))
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

fn clamd_limit(ctx: &Context, key: &str) -> Option<String> {
    let loaded = crate::dispatch(ctx, "config.load", json!({"kind": "clamd"})).ok()?;
    loaded
        .get("values")?
        .get(key)?
        .as_array()?
        .first()?
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
}

fn merged_exclusions(ctx: &Context, request: &ScanRequest) -> AppResult<Exclusions> {
    let mut exclusions = Exclusions::default();
    append_exclusions(
        &mut exclusions,
        ctx.settings()?
            .get("exclusion_patterns")
            .unwrap_or(&Value::Null),
    );
    if let Some(extra) = &request.exclusions {
        append_exclusions(&mut exclusions, extra);
    }
    if request.profile_id.is_some() || request.profile_name.is_some() {
        let profiles = crate::dispatch(ctx, "profiles.list", json!({}))?;
        let records = profiles
            .as_array()
            .cloned()
            .or_else(|| profiles.get("profiles").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        if let Some(profile) = records.into_iter().find(|profile| {
            request
                .profile_id
                .as_deref()
                .is_some_and(|id| profile.get("id").and_then(Value::as_str) == Some(id))
                || request
                    .profile_name
                    .as_deref()
                    .is_some_and(|name| profile.get("name").and_then(Value::as_str) == Some(name))
        }) {
            append_exclusions(
                &mut exclusions,
                profile.get("exclusions").unwrap_or(&Value::Null),
            );
        } else {
            return Err("Requested scan profile was not found".into());
        }
    }
    Ok(exclusions)
}

fn append_exclusions(into: &mut Exclusions, value: &Value) {
    if let Some(records) = value.as_array() {
        for record in records {
            let enabled = record
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let pattern = record
                .get("pattern")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty());
            if !enabled {
                continue;
            }
            match (record.get("type").and_then(Value::as_str), pattern) {
                (Some("directory"), Some(pattern)) => into.directories.push(expand_home(pattern)),
                (_, Some(pattern)) => into.patterns.push(expand_home(pattern)),
                _ => {}
            }
        }
    }
    if let Some(paths) = value.get("paths").and_then(Value::as_array) {
        into.directories.extend(
            paths
                .iter()
                .filter_map(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(expand_home),
        );
    }
    if let Some(patterns) = value.get("patterns").and_then(Value::as_array) {
        into.patterns.extend(
            patterns
                .iter()
                .filter_map(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(expand_home),
        );
    }
}

fn count_targets(
    path: &Path,
    exclusions: &Exclusions,
    cancelled: &AtomicBool,
    mode: TraversalMode,
    recursive: bool,
) -> AppResult<TargetCount> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    // Folder name rules apply below the target, not to the target itself.
    let path_rules = exclusions
        .directories
        .iter()
        .filter(|pattern| !is_name_rule(pattern))
        .cloned()
        .collect::<Vec<_>>();
    if path.is_file() {
        if is_excluded(path, name, &path_rules) || is_excluded(path, name, &exclusions.patterns) {
            return Ok(TargetCount::default());
        }
        let mut count = TargetCount {
            files: 1,
            ..TargetCount::default()
        };
        if matches!(mode, TraversalMode::CollectPaths) {
            if count.fuse.is_fuse(path) {
                count.stream_paths.push(path.to_path_buf());
            } else {
                count.file_paths.push(path.to_path_buf());
            }
        }
        return Ok(count);
    }
    if !path.is_dir() {
        return Err("Scan target is not a regular file or directory".into());
    }
    if is_excluded(path, name, &path_rules) {
        return Ok(TargetCount::default());
    }
    let mut count = TargetCount::default();
    walk_targets(
        path, exclusions, cancelled, &mut count, mode, true, recursive,
    )?;
    if count.files > 0 || count.directories > 0 {
        count.directories += 1;
    }
    Ok(count)
}

fn walk_targets(
    path: &Path,
    exclusions: &Exclusions,
    cancelled: &AtomicBool,
    count: &mut TargetCount,
    mode: TraversalMode,
    root: bool,
    recursive: bool,
) -> AppResult<()> {
    if cancelled.load(Ordering::Acquire) {
        return Ok(());
    }
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if root && matches!(mode, TraversalMode::CountOnly) => {
            return Err(format!(
                "Unable to enumerate scan target {}: {error}",
                path.display()
            ))
        }
        Err(_) => {
            record_unreadable(count, mode, path);
            return Ok(());
        }
    };
    if !root {
        count.directories += 1;
    }
    // Files cannot sit on another filesystem than their directory, so one
    // check per directory (cached per device) classifies all of its files.
    let on_fuse = matches!(mode, TraversalMode::CollectPaths) && count.fuse.is_fuse(path);
    for entry in entries {
        if cancelled.load(Ordering::Acquire) {
            return Ok(());
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                record_unreadable(count, mode, path);
                continue;
            }
        };
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(_) => {
                record_unreadable(count, mode, &entry_path);
                continue;
            }
        };
        if kind.is_dir() {
            if !recursive || is_excluded(&entry_path, &name, &exclusions.directories) {
                continue;
            }
            walk_targets(
                &entry_path,
                exclusions,
                cancelled,
                count,
                mode,
                false,
                recursive,
            )?;
        } else if kind.is_file() && !is_excluded(&entry_path, &name, &exclusions.patterns) {
            count.files += 1;
            if matches!(mode, TraversalMode::CollectPaths) {
                if on_fuse {
                    count.stream_paths.push(entry_path);
                } else {
                    count.file_paths.push(entry_path);
                }
            }
        }
    }
    Ok(())
}

fn record_unreadable(count: &mut TargetCount, mode: TraversalMode, path: &Path) {
    if matches!(mode, TraversalMode::CollectPaths) {
        count.unreadable.insert(path_to_wire(path));
    }
}

fn is_excluded(path: &Path, name: &str, exclusions: &[String]) -> bool {
    let full = path.to_string_lossy();
    exclusions.iter().any(|pattern| {
        let expanded = expand_home(pattern);
        // ClamUI shows non-UTF-8 paths as byte-preserving `file://` URIs, so a
        // rule copied from a result names that raw path, not a glob.
        if let Some(excluded) = expanded
            .starts_with("file://")
            .then(|| crate::common::path_from_wire(&expanded).ok())
            .flatten()
        {
            return path.starts_with(excluded);
        }
        if expanded.starts_with('/') {
            full == expanded || full.starts_with(&(expanded.trim_end_matches('/').to_owned() + "/"))
        } else {
            glob_matches(name, &expanded) || glob_matches(&full, &expanded)
        }
    })
}

fn display_stdout(output: &CapturedOutput) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout_bytes).into_owned();
    if output.stdout_truncated {
        text.push_str("\n[stdout truncated at 67108864 bytes]\n");
    }
    text
}

fn update_progress(
    raw: &[u8],
    backend: &str,
    stdin_path: Option<&str>,
    state: &mut ProgressState,
    total: Option<u64>,
    emit: impl FnOnce(ScanProgress),
) {
    let decoded = String::from_utf8_lossy(raw);
    let line = decoded.as_ref();
    let mut current = None;
    let mut threat = None;
    if backend == "daemon" {
        if let Some(path) = line
            .strip_suffix(": OK")
            .or_else(|| line.strip_suffix(": OK\r"))
        {
            current =
                Some(stdin_path.map_or_else(|| wire_path(raw, &decoded, path), str::to_owned));
        }
    } else if let Some(path) = line.strip_prefix("Scanning ") {
        current = Some(wire_path(raw, &decoded, path));
    }
    if let Some(mut detail) =
        detection(raw).filter(|_| backend == "daemon" || !line.starts_with("Scanning "))
    {
        if let Some(path) = stdin_path {
            detail.file_path = path.to_owned();
        }
        current = Some(detail.file_path.clone());
        if state.infected_paths.insert(detail.file_path.clone()) {
            state.files_scanned += 1;
        }
        state.infected_count += 1;
        threat = Some(detail);
    } else if let Some(path) = current.as_ref() {
        if state.infected_paths.insert(path.clone()) {
            state.files_scanned += 1;
        }
    } else {
        return;
    }
    let estimate_exceeded = total.is_some_and(|total| state.files_scanned > total);
    let percentage = total
        .filter(|total| *total > 0 && !estimate_exceeded)
        .map(|total| (state.files_scanned as f64 / total as f64) * 100.0);
    emit(ScanProgress {
        current_file: current.unwrap_or_default(),
        files_scanned: state.files_scanned,
        files_total: total,
        total_files: total,
        infected_count: state.infected_count,
        new_threats: threat.into_iter().collect(),
        bytes_scanned: 0,
        estimate_exceeded,
        percentage,
        target_index: 0,
        target_count: 0,
        files_scanned_total: 0,
        total_estimate: None,
        estimate_approximate: total.is_none_or(|total| total == 0) || estimate_exceeded,
        yara_files_scanned: None,
        yara_files_total: None,
    });
}

fn execute(
    ctx: &Context,
    program: &str,
    args: &[impl AsRef<OsStr>],
    stdin: Option<File>,
    cancelled: &AtomicBool,
    mut line: impl FnMut(&[u8]),
) -> AppResult<CapturedOutput> {
    let mut command = host_command(program, &[]);
    command.args(args);
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(stdin) = stdin {
        command.stdin(Stdio::from(stdin));
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("Unable to start {program}: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Unable to capture scanner stdout".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Unable to capture scanner stderr".to_owned())?;
    let (sender, receiver) = mpsc::sync_channel(128);
    let stdout_reader = spawn_reader(stdout, true, program == "clamdscan", sender.clone());
    let stderr_reader = spawn_reader(stderr, false, program == "clamdscan", sender);
    let (status, cancelled_process) =
        wait_with_cancel(&mut child, cancelled, &receiver, &mut line)?;
    while !stdout_reader.is_finished() || !stderr_reader.is_finished() {
        if let Ok(value) = receiver.recv_timeout(Duration::from_millis(10)) {
            line(&value);
        }
    }
    let stdout = stdout_reader
        .join()
        .map_err(|_| "Scanner stdout reader panicked".to_owned())?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "Scanner stderr reader panicked".to_owned())?;
    while let Ok(value) = receiver.try_recv() {
        line(&value);
    }
    let mut stderr_text = String::from_utf8_lossy(&stderr.bytes).into_owned();
    if stderr.truncated {
        stderr_text.push_str("\n[stderr truncated at 67108864 bytes]\n");
    }
    let termination_diagnostic = if cancelled_process {
        String::new()
    } else {
        scanner_termination_diagnostic(ctx, program, status)
    };
    Ok(CapturedOutput {
        stdout_bytes: stdout.bytes,
        stdout_truncated: stdout.truncated,
        stderr: stderr_text,
        evidence: {
            let mut evidence = stdout.evidence;
            evidence.merge_stderr(stderr.evidence);
            evidence
        },
        exit_code: status.code().unwrap_or(-1),
        cancelled: cancelled_process,
        termination_diagnostic,
    })
}

fn scanner_termination_diagnostic(ctx: &Context, program: &str, status: ExitStatus) -> String {
    // Process wrappers may report SIGKILL as exit code 128 + SIGKILL.
    let signal = match status.signal() {
        Some(signal) => signal,
        None if status.code() == Some(128 + libc::SIGKILL) => libc::SIGKILL,
        None => return String::new(),
    };
    let message = if signal == libc::SIGKILL {
        crate::i18n::translate(
            ctx,
            "{program} may have been killed by {signal}, possibly out of memory",
        )
    } else {
        crate::i18n::translate(ctx, "{program} was terminated by signal {signal}")
    };
    message
        .replace("{program}", program)
        .replace("{signal}", &format_signal(signal))
}

fn format_signal(signal: i32) -> String {
    let name = match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGUSR1 => "SIGUSR1",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGUSR2 => "SIGUSR2",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        libc::SIGSTKFLT => "SIGSTKFLT",
        libc::SIGCHLD => "SIGCHLD",
        libc::SIGCONT => "SIGCONT",
        libc::SIGSTOP => "SIGSTOP",
        libc::SIGTSTP => "SIGTSTP",
        libc::SIGTTIN => "SIGTTIN",
        libc::SIGTTOU => "SIGTTOU",
        libc::SIGURG => "SIGURG",
        libc::SIGXCPU => "SIGXCPU",
        libc::SIGXFSZ => "SIGXFSZ",
        libc::SIGVTALRM => "SIGVTALRM",
        libc::SIGPROF => "SIGPROF",
        libc::SIGWINCH => "SIGWINCH",
        libc::SIGIO => "SIGIO",
        libc::SIGPWR => "SIGPWR",
        libc::SIGSYS => "SIGSYS",
        _ => return signal.to_string(),
    };
    format!("{name} ({signal})")
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    is_stdout: bool,
    daemon: bool,
    sender: mpsc::SyncSender<Vec<u8>>,
) -> thread::JoinHandle<CapturedStream> {
    spawn_reader_with_limit(reader, is_stdout, daemon, sender, OUTPUT_LIMIT)
}

fn spawn_reader_with_limit<R: Read + Send + 'static>(
    reader: R,
    is_stdout: bool,
    daemon: bool,
    sender: mpsc::SyncSender<Vec<u8>>,
    limit: usize,
) -> thread::JoinHandle<CapturedStream> {
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut bytes = Vec::new();
        let mut truncated = false;
        let mut buffer = [0_u8; 8192];
        let mut pending = Vec::new();
        let mut line_start = 0_usize;
        let mut evidence = StreamEvidence::new(daemon);
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            if bytes.len() < limit {
                let remaining = limit - bytes.len();
                let retained = read.min(remaining);
                bytes.extend_from_slice(&buffer[..retained]);
                truncated |= retained < read;
            } else {
                truncated = true;
            }
            let previous_len = pending.len();
            pending.extend_from_slice(&buffer[..read]);
            let mut start = 0;
            for (index, byte) in pending.iter().enumerate().skip(previous_len) {
                if *byte == b'\n' {
                    let raw = &pending[start..index];
                    let line_end = line_start.saturating_add(raw.len());
                    evidence.observe(raw, is_stdout, line_end <= limit);
                    line_start = line_end.saturating_add(1);
                    if is_stdout {
                        let _ = sender.send(raw.to_vec());
                    }
                    start = index + 1;
                }
            }
            pending.drain(..start);
        }
        if !pending.is_empty() {
            evidence.observe(
                &pending,
                is_stdout,
                line_start.saturating_add(pending.len()) <= limit,
            );
            if is_stdout {
                let _ = sender.send(pending);
            }
        }
        CapturedStream {
            bytes,
            truncated,
            evidence,
        }
    })
}

fn wait_with_cancel(
    child: &mut Child,
    cancelled: &AtomicBool,
    receiver: &Receiver<Vec<u8>>,
    line: &mut impl FnMut(&[u8]),
) -> AppResult<(ExitStatus, bool)> {
    let mut terminated = false;
    loop {
        let mut received = false;
        for _ in 0..128 {
            match receiver.try_recv() {
                Ok(value) => {
                    received = true;
                    line(&value);
                }
                Err(_) => break,
            }
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("Unable to wait for scanner: {error}"))?
        {
            return Ok((status, terminated));
        }
        if cancelled.load(Ordering::Acquire) && !terminated {
            terminate_group(child);
            terminated = true;
        }
        if !received {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(value) => line(&value),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

fn terminate_group(child: &mut Child) {
    #[cfg(target_family = "unix")]
    {
        let group = -(child.id() as i32);
        unsafe {
            let _ = libc::kill(group, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            // Reap the leader so its zombie cannot keep an otherwise empty group alive.
            let _ = child.try_wait();
            if !process_group_alive(group) {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        if process_group_alive(group) {
            unsafe {
                let _ = libc::kill(group, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(target_family = "unix"))]
    {
        let _ = child.kill();
    }
}

#[cfg(target_family = "unix")]
fn process_group_alive(group: i32) -> bool {
    (unsafe { libc::kill(group, 0) == 0 })
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn aggregate_result(
    id: &str,
    results: Vec<ScanResult>,
    duration: Duration,
    scheduled: bool,
) -> Value {
    let status = if results
        .iter()
        .any(|result| result.status == ScanStatus::Infected)
    {
        ScanStatus::Infected
    } else if results
        .iter()
        .any(|result| result.status == ScanStatus::Error)
    {
        ScanStatus::Error
    } else if results
        .iter()
        .any(|result| result.status == ScanStatus::Cancelled)
    {
        ScanStatus::Cancelled
    } else {
        ScanStatus::Clean
    };
    let threats = results
        .iter()
        .flat_map(|result| result.threat_details.clone())
        .collect::<Vec<_>>();
    let errors = results
        .iter()
        .filter_map(|result| result.error_message.clone())
        .collect::<Vec<_>>();
    json!({
        "id": id,
        "status": status.as_str(),
        "scanned_files": results.iter().map(|result| result.scanned_files).sum::<u64>(),
        "scanned_dirs": results.iter().map(|result| result.scanned_dirs).sum::<u64>(),
        // One file can be flagged by ClamAV and YARA-X; count it once.
        "infected_count": threats.iter().map(|threat| threat.file_path.as_str()).collect::<HashSet<_>>().len(),
        "threat_details": threats,
        "infected_files": results.iter().flat_map(|result| result.infected_files.clone()).collect::<Vec<_>>(),
        "stdout": results.iter().map(|result| result.stdout.as_str()).collect::<Vec<_>>().join("\n"),
        "stderr": results.iter().map(|result| result.stderr.as_str()).collect::<Vec<_>>().join("\n"),
        "error_message": errors.first(),
        "errors": errors,
        "skipped_files": results.iter().flat_map(|result| result.skipped_files.clone()).collect::<Vec<_>>(),
        "skipped_count": results.iter().map(|result| result.skipped_count).sum::<u64>(),
        "warning_message": results.iter()
            .filter(|result| result.status == ScanStatus::Infected && result.infected_count == 0)
            .find_map(|result| result.warning_message.as_ref())
            .or_else(|| results.iter().find_map(|result| result.warning_message.as_ref())),
        "nonfatal_warnings": results.iter().flat_map(|result| result.nonfatal_warnings.clone()).collect::<Vec<_>>(),
        "duration_seconds": duration.as_secs_f64(),
        "scheduled": scheduled,
        "per_target_results": results,
    })
}

fn save_result(ctx: &Context, aggregate: &Value, scheduled: bool) -> AppResult<()> {
    crate::dispatch(
        ctx,
        "logs.save",
        json!({
            "type": "scan", "status": aggregate["status"], "path": Value::Null,
            "scanned_files": aggregate["scanned_files"], "scanned_dirs": aggregate["scanned_dirs"],
            "infected_count": aggregate["infected_count"], "threat_details": aggregate["threat_details"],
            "error_message": aggregate["error_message"], "duration": aggregate["duration_seconds"],
            "scheduled": scheduled,
            "backend_suffix": aggregate["per_target_results"].as_array().and_then(|results| results.first()).and_then(|result| result.get("backend")).and_then(Value::as_str).map(|backend| format!("({backend})")),
        }),
    )?;
    Ok(())
}

#[derive(Default)]
struct ProgramProbe {
    available: bool,
    version: Option<String>,
    error: Option<String>,
}
impl ProgramProbe {
    fn unavailable(error: String) -> Self {
        Self {
            available: false,
            version: None,
            error: Some(error),
        }
    }
}
fn probe_program(program: &str, arguments: &[&str]) -> ProgramProbe {
    let args = arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect::<Vec<_>>();
    probe_program_owned(program, &args)
}

fn probe_program_owned(program: &str, arguments: &[String]) -> ProgramProbe {
    let mut command = host_command(program, arguments);
    match command.output() {
        Ok(output) if output.status.success() => ProgramProbe {
            available: true,
            version: String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(str::to_owned),
            error: None,
        },
        Ok(output) => {
            ProgramProbe::unavailable(String::from_utf8_lossy(&output.stderr).trim().to_owned())
        }
        Err(error) => ProgramProbe::unavailable(format!("{program}: {error}")),
    }
}

fn database_status(ctx: &Context) -> Value {
    let mut locations = vec!["/var/lib/clamav".to_owned(), "/var/lib/ClamAV".to_owned()];
    for kind in ["clamd", "freshclam"] {
        if let Ok(config) = crate::dispatch(ctx, "config.load", json!({"kind": kind})) {
            if let Some(directory) = config
                .get("values")
                .and_then(|values| values.get("DatabaseDirectory"))
                .and_then(Value::as_array)
                .and_then(|values| values.first())
                .and_then(Value::as_str)
                .filter(|directory| !directory.is_empty())
            {
                let directory = expand_home(directory);
                if !locations.contains(&directory) {
                    locations.push(directory);
                }
            }
        }
    }

    let mut newest = None;
    let mut selected = None;
    let mut files = 0_u64;
    for location in locations {
        let Ok(inventory) = crate::host::database_directory_inventory(&location) else {
            continue;
        };
        selected = Some(location);
        files += inventory.files;
        if let Some(modified) = inventory.latest_modified_unix {
            newest = Some(newest.map_or(modified, |current: u64| current.max(modified)));
        }
    }
    json!({"available": files > 0, "path": selected, "files": files, "latest_modified_unix": newest})
}

fn new_scan_id() -> String {
    let sequence = REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let high = (nanos >> 64) as u64 ^ (std::process::id() as u64);
    let low = nanos as u64 ^ sequence;
    format!(
        "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
        high as u32,
        (high >> 32) as u16,
        (low >> 48) as u16 & 0x0fff,
        (low >> 36) as u16 & 0x0fff,
        low & 0x0000_0fff_ffff_ffff
    )
}

fn is_root_level(path: &Path) -> bool {
    matches!(
        path.to_string_lossy().as_ref(),
        "/" | "/home" | "/usr" | "/var" | "/opt" | "/etc" | "/tmp" | "/root"
    )
}

fn expand_home(value: &str) -> String {
    value
        .strip_prefix("~/")
        .and_then(|tail| {
            std::env::var_os("HOME").map(|home| {
                PathBuf::from(home)
                    .join(tail)
                    .to_string_lossy()
                    .into_owned()
            })
        })
        .unwrap_or_else(|| value.to_owned())
}

fn scan_path_from_wire(ctx: &Context, wire: &str) -> AppResult<PathBuf> {
    let path = crate::common::path_from_wire(wire)?;
    let bytes = path.as_os_str().as_bytes();
    if bytes == b"~" {
        return Ok(ctx.paths.home.clone());
    }
    if let Some(rest) = bytes.strip_prefix(b"~/") {
        return Ok(ctx
            .paths
            .home
            .join(std::ffi::OsString::from_vec(rest.to_vec())));
    }
    Ok(path)
}

fn trn(ctx: &Context, singular: &str, plural: &str, count: u64) -> String {
    crate::i18n::translate_plural(ctx, singular, plural, count)
}

fn trnf(
    ctx: &Context,
    singular: &str,
    plural: &str,
    count: u64,
    replacements: &[(&str, &str)],
) -> String {
    let mut rendered = trn(ctx, singular, plural, count);
    for (placeholder, value) in replacements {
        rendered = rendered.replace(placeholder, value);
    }
    rendered
}

fn localize_result(ctx: &Context, result: &mut ScanResult) {
    if result.error_message.as_deref() == Some("Scan cancelled by user") {
        result.error_message = Some(crate::i18n::translate(ctx, "Scan cancelled by user"));
    } else if let Some(suffix) = result
        .error_message
        .as_deref()
        .and_then(|message| message.strip_prefix(DATABASE_READ_ERROR))
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('\n'))
    {
        let mut translated = crate::i18n::translate(
            ctx,
            // Translators: Keep the Linux group name 'clamav' unchanged.
            "ClamAV could not read its virus database. Check that the database files exist and that you have read access (for example, through the 'clamav' group), or use the ClamAV daemon backend.",
        );
        translated.push_str(suffix);
        result.error_message = Some(translated);
    } else if let Some(suffix) = result
        .error_message
        .as_deref()
        .and_then(|message| message.strip_prefix("No files could be scanned"))
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('\n'))
    {
        let mut translated = crate::i18n::translate(ctx, "No files could be scanned");
        translated.push_str(suffix);
        result.error_message = Some(translated);
    } else if result.error_message.as_deref()
        == Some("Scan target does not exist or contains an invalid NUL byte")
    {
        result.error_message = Some(crate::i18n::translate(
            ctx,
            "Scan target does not exist or contains an invalid NUL byte",
        ));
    } else if result.error_message.as_deref()
        == Some("Scan target is not a regular file or directory")
    {
        result.error_message = Some(crate::i18n::translate(
            ctx,
            "Scan target is not a regular file or directory",
        ));
    } else if let Some(translated) = result
        .error_message
        .as_deref()
        .and_then(|message| localize_oversized_streams(ctx, message))
    {
        result.error_message = Some(translated);
    }
    let Some(warning) = result.warning_message.as_deref() else {
        return;
    };
    if let Some(translated) = localize_oversized_streams(ctx, warning) {
        result.warning_message = Some(translated);
        return;
    }
    if warning == "Threats were detected, but details are unavailable." {
        result.warning_message = Some(crate::i18n::translate(
            ctx,
            "Threats were detected, but details are unavailable.",
        ));
        return;
    }
    if let Some(count) = warning
        .strip_suffix(" file could not be accessed")
        .or_else(|| warning.strip_suffix(" files could not be accessed"))
        .and_then(|count| count.parse::<u64>().ok())
    {
        let rendered_count = count.to_string();
        result.warning_message = Some(trnf(
            ctx,
            "{count} file could not be accessed",
            "{count} files could not be accessed",
            count,
            &[("{count}", &rendered_count)],
        ));
    } else if let Some(count) = warning
        .strip_suffix(" file could not be read")
        .or_else(|| warning.strip_suffix(" files could not be read"))
        .and_then(|count| count.parse::<u64>().ok())
    {
        let rendered_count = count.to_string();
        result.warning_message = Some(trnf(
            ctx,
            "{count} file could not be read",
            "{count} files could not be read",
            count,
            &[("{count}", &rendered_count)],
        ));
    } else if let Some(count) = warning
        .strip_suffix(
            " non-fatal warning during scan; some files may have been only partially scanned",
        )
        .or_else(|| {
            warning.strip_suffix(
                " non-fatal warnings during scan; some files may have been only partially scanned",
            )
        })
        .and_then(|count| count.parse::<u64>().ok())
    {
        let rendered_count = count.to_string();
        result.warning_message = Some(trnf(
            ctx,
            "{count} non-fatal warning during scan; some files may have been only partially scanned",
            "{count} non-fatal warnings during scan; some files may have been only partially scanned",
            count,
            &[("{count}", &rendered_count)],
        ));
    }
}

fn localize_oversized_streams(ctx: &Context, message: &str) -> Option<String> {
    let count = message
        .strip_suffix(OVERSIZED_STREAM_SINGULAR)
        .or_else(|| message.strip_suffix(OVERSIZED_STREAM_PLURAL))?
        .strip_suffix(' ')?
        .parse::<u64>()
        .ok()?;
    let rendered_count = count.to_string();
    Some(trnf(
        ctx,
        "{count} file was too large to stream to clamd and was not scanned",
        "{count} files were too large to stream to clamd and were not scanned",
        count,
        &[("{count}", &rendered_count)],
    ))
}

fn glob_matches(value: &str, pattern: &str) -> bool {
    fn matches(value: &[char], pattern: &[char], value_index: usize, pattern_index: usize) -> bool {
        if pattern_index == pattern.len() {
            return value_index == value.len();
        }
        match pattern[pattern_index] {
            '*' => {
                let mut next = pattern_index + 1;
                while next < pattern.len() && pattern[next] == '*' {
                    next += 1;
                }
                (value_index..=value.len()).any(|index| matches(value, pattern, index, next))
            }
            '?' => {
                value_index < value.len()
                    && matches(value, pattern, value_index + 1, pattern_index + 1)
            }
            '[' => match class_match(pattern, pattern_index, value.get(value_index).copied()) {
                Some((next, true)) => matches(value, pattern, value_index + 1, next),
                Some((_, false)) => false,
                None => {
                    value.get(value_index) == Some(&'[')
                        && matches(value, pattern, value_index + 1, pattern_index + 1)
                }
            },
            literal => {
                value.get(value_index) == Some(&literal)
                    && matches(value, pattern, value_index + 1, pattern_index + 1)
            }
        }
    }

    matches(
        &value.chars().collect::<Vec<_>>(),
        &pattern.chars().collect::<Vec<_>>(),
        0,
        0,
    )
}

fn class_end(pattern: &[char], open: usize) -> Option<usize> {
    let mut index = open + 1;
    if matches!(pattern.get(index), Some('!')) {
        index += 1;
    }
    if matches!(pattern.get(index), Some(']')) {
        index += 1;
    }
    while index < pattern.len() {
        if pattern[index] == ']' {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn class_match(pattern: &[char], open: usize, value: Option<char>) -> Option<(usize, bool)> {
    let end = class_end(pattern, open)?;
    let value = value?;
    let mut index = open + 1;
    let negated = if pattern.get(index) == Some(&'!') {
        index += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    while index < end {
        let start = pattern[index];
        if index + 2 < end && pattern[index + 1] == '-' {
            matched |= start <= value && value <= pattern[index + 2];
            index += 3;
        } else {
            matched |= start == value;
            index += 1;
        }
    }
    Some((end + 1, if negated { !matched } else { matched }))
}

fn glob_regex(pattern: &str) -> String {
    glob_regex_with(pattern, ".*", ".", false)
}

/// Wildcards that stay inside one path segment, for folder name rules.
fn segment_glob_regex(pattern: &str) -> String {
    glob_regex_with(pattern, "[^/]*", "[^/]", true)
}

fn glob_regex_with(pattern: &str, any: &str, one: &str, segment: bool) -> String {
    let characters = pattern.chars().collect::<Vec<_>>();
    let mut output = String::from("^");
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            '*' => output.push_str(any),
            '?' => output.push_str(one),
            '[' if class_end(&characters, index).is_some() => {
                let end = class_end(&characters, index).expect("checked class end");
                output.push('[');
                let mut class_index = index + 1;
                if characters.get(class_index) == Some(&'!') {
                    output.push('^');
                    class_index += 1;
                    if segment {
                        // A leading `]` stays first so it remains a literal.
                        if characters.get(class_index) == Some(&']') {
                            output.push(']');
                            class_index += 1;
                        }
                        output.push('/');
                    }
                }
                for (offset, character) in characters[class_index..=end].iter().enumerate() {
                    if *character == '\\' || (*character == '^' && offset == 0) {
                        output.push('\\');
                    }
                    output.push(*character);
                }
                index = end;
            }
            '\\' | '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' => {
                output.push('\\');
                output.push(characters[index]);
            }
            character => output.push(character),
        }
        index += 1;
    }
    output.push('$');
    output
}
fn file_exclusion_regex(pattern: &str) -> OsString {
    let path = if pattern.starts_with('/') {
        PathBuf::from(pattern)
    } else if let Some(path) = pattern
        .starts_with("file://")
        .then(|| crate::common::path_from_wire(pattern).ok())
        .flatten()
    {
        path
    } else {
        return glob_regex(pattern).into();
    };

    let mut regex = vec![b'^'];
    push_escaped(&mut regex, path.as_os_str().as_bytes());
    if regex.ends_with(b"/") {
        regex.push(b'.');
        regex.push(b'*');
    } else {
        regex.extend_from_slice(b"(/|$)");
    }
    OsString::from_vec(regex)
}

/// A folder name rule such as `build` only skips folders below the scan
/// target, never the target or its parents, the way `clamscan -r` users
/// expect. Rules with a path keep matching the full path.
fn directory_regex(pattern: &str, target: &Path) -> OsString {
    if !is_name_rule(pattern) {
        return glob_regex(pattern).into();
    }
    let mut regex = vec![b'^'];
    let target = target.as_os_str().as_bytes();
    let end = target
        .iter()
        .rposition(|byte| *byte != b'/')
        .map_or(0, |index| index + 1);
    push_escaped(&mut regex, &target[..end]);
    regex.extend_from_slice(b"/(.*/)?");
    // The name must cover a whole, non-empty folder name, so a rule such as
    // `*` never matches the target itself (`/` or a target with a trailing
    // slash).
    if pattern.chars().all(|character| character == '*') {
        regex.extend_from_slice(b"[^/]+");
    } else {
        regex.extend_from_slice(
            segment_glob_regex(pattern)
                .trim_start_matches('^')
                .trim_end_matches('$')
                .as_bytes(),
        );
    }
    regex.extend_from_slice(b"(/|$)");
    OsString::from_vec(regex)
}

/// A rule that names a folder or file rather than a path.
fn is_name_rule(pattern: &str) -> bool {
    !pattern.contains('/') && !pattern.contains('\\')
}

fn push_escaped(regex: &mut Vec<u8>, bytes: &[u8]) {
    for byte in bytes.iter().copied() {
        if br"\.^$*+?()[]{}|".contains(&byte) {
            regex.push(b'\\');
        }
        regex.push(byte);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fuse_super_magic_selects_the_stream_transport() {
        assert!(is_fuse_magic(0x6573_5546));
        // ext4, tmpfs, btrfs, overlayfs, nfs
        for f_type in [0xEF53, 0x0102_1994, 0x9123_683E, 0x794C_7630, 0x6969] {
            assert!(!is_fuse_magic(f_type), "{f_type:#x}");
        }
    }

    #[test]
    fn fuse_detection_probes_each_device_once() {
        use std::sync::atomic::AtomicUsize;
        static PROBES: AtomicUsize = AtomicUsize::new(0);
        fn probe(_: &Path) -> bool {
            PROBES.fetch_add(1, Ordering::SeqCst);
            true
        }
        let temp = tempfile::tempdir().expect("temporary directory");
        let nested = temp.path().join("nested");
        fs::create_dir(&nested).expect("nested directory");
        let mut detector = FuseDetector {
            probe: Some(probe),
            ..FuseDetector::default()
        };
        assert!(detector.is_fuse(temp.path()));
        assert!(detector.is_fuse(&nested));
        assert!(detector.is_fuse(temp.path()));
        assert_eq!(PROBES.load(Ordering::SeqCst), 1);
        assert!(!detector.is_fuse(&temp.path().join("missing")));
    }

    #[test]
    fn target_collection_routes_fuse_files_to_the_stream_transport() {
        fn on_fuse(_: &Path) -> bool {
            true
        }
        fn on_disk(_: &Path) -> bool {
            false
        }
        let temp = tempfile::tempdir().expect("temporary directory");
        fs::create_dir(temp.path().join("sub")).expect("subdirectory");
        fs::write(temp.path().join("a"), b"a").expect("file a");
        fs::write(temp.path().join("sub/b"), b"b").expect("file b");
        let cancelled = AtomicBool::new(false);
        for (probe, fd_files, stream_files) in
            [(on_fuse as fn(&Path) -> bool, 0, 2), (on_disk, 2, 0)]
        {
            let mut count = TargetCount {
                fuse: FuseDetector {
                    probe: Some(probe),
                    ..FuseDetector::default()
                },
                ..TargetCount::default()
            };
            walk_targets(
                temp.path(),
                &Exclusions::default(),
                &cancelled,
                &mut count,
                TraversalMode::CollectPaths,
                true,
                true,
            )
            .expect("walk");
            assert_eq!(count.files, 2);
            assert_eq!(count.file_paths.len(), fd_files);
            assert_eq!(count.stream_paths.len(), stream_files);
        }
        // Counting for clamscan never needs the classification.
        let mut count = TargetCount::default();
        walk_targets(
            temp.path(),
            &Exclusions::default(),
            &cancelled,
            &mut count,
            TraversalMode::CountOnly,
            true,
            true,
        )
        .expect("walk");
        assert_eq!(count.files, 2);
        assert!(count.file_paths.is_empty() && count.stream_paths.is_empty());
        assert!(count.fuse.devices.is_empty());
    }

    #[test]
    fn stream_max_length_follows_clamd_size_syntax() {
        assert_eq!(parse_clamd_size("25M"), Some(25 << 20));
        assert_eq!(parse_clamd_size(" 512k "), Some(512 << 10));
        assert_eq!(parse_clamd_size("2G"), Some(2 << 30));
        assert_eq!(parse_clamd_size("4096"), Some(4096));
        assert_eq!(parse_clamd_size("lots"), None);
        assert_eq!(parse_clamd_size("M"), None);
        // clamd.conf values may be quoted.
        assert_eq!(parse_clamd_size("\"1K\""), Some(1 << 10));
        assert_eq!(parse_clamd_size("\"1K"), None);
        // ClamAV reads sizes with strtoll(..., 0).
        assert_eq!(parse_clamd_size("010K"), Some(8 << 10));
        assert_eq!(parse_clamd_size("0"), Some(CLAMD_SIZE_MAX));
        assert_eq!(parse_clamd_size("99999999999G"), Some(CLAMD_SIZE_MAX));
        assert_eq!(parse_clamd_size("08"), None);
    }

    #[test]
    fn stream_max_length_reads_the_option_like_clamav() {
        assert_eq!(
            stream_max_length(b"LocalSocket /run/clamd.sock\n"),
            Some(DEFAULT_STREAM_MAX_LENGTH)
        );
        // A later line does not override an option ClamAV already set.
        let config = b"# StreamMaxLength 1K\n  StreamMaxLength\t\"4K\"\nStreamMaxLength 2M\n";
        assert_eq!(stream_max_length(config), Some(4 << 10));
        // Other spellings are different options to ClamAV.
        assert_eq!(
            stream_max_length(b"streammaxlength 1K\nStreamMaxLengthX 1K\n"),
            Some(DEFAULT_STREAM_MAX_LENGTH)
        );
        // clamdscan refuses to start with an invalid size.
        assert_eq!(
            stream_max_length(b"StreamMaxLength lots\nStreamMaxLength 1K\n"),
            None
        );
        assert_eq!(
            stream_max_length(b"StreamMaxLength 1K\nStreamMaxLength lots\n"),
            None
        );
    }

    #[test]
    fn wire_form_exclusions_match_raw_paths_and_leave_other_file_text_as_globs() {
        let raw = PathBuf::from(OsStr::from_bytes(b"/home/user/P-\x04\r\xa1U"));
        let child = raw.join("inner.txt");
        let wire = path_to_wire(&raw);
        assert_eq!(wire, "file:///home/user/P-%04%0D%A1U");

        assert!(is_excluded(&raw, "", std::slice::from_ref(&wire)));
        assert!(is_excluded(
            &child,
            "inner.txt",
            std::slice::from_ref(&wire)
        ));
        let sibling = PathBuf::from(OsStr::from_bytes(b"/home/user/P-\x04\r\xa1Ux"));
        assert!(!is_excluded(&sibling, "", std::slice::from_ref(&wire)));
        for pattern in ["file:", "file:P-%04", "file:///tmp/%G1", "file://host/home"] {
            assert!(!is_excluded(&raw, "", &[pattern.to_owned()]), "{pattern}");
        }
        // Other `file:` text stays an ordinary glob.
        let colon = Path::new("/home/user/file:notes.txt");
        assert!(is_excluded(colon, "file:notes.txt", &["file:*".to_owned()]));
    }

    #[test]
    fn stream_transport_replaces_only_the_descriptor_passing_flag() {
        let arguments: Vec<String> = ["--config-file", "/etc/clamd.conf", "--fdpass", "-v"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            stream_transport_arguments(&arguments),
            ["--config-file", "/etc/clamd.conf", "--stream", "-v"]
        );
        let stream: Vec<String> = vec!["--stream".into(), "-v".into()];
        assert_eq!(stream_transport_arguments(&stream), stream);
    }

    #[test]
    fn stdin_split_keeps_long_and_multiline_paths_off_the_file_list() {
        let paths = vec![
            PathBuf::from("/a/short"),
            PathBuf::from(format!("/a/{}", "x".repeat(1100))),
            PathBuf::from("/a/new\nline"),
        ];
        let (list, stdin) = split_daemon_stdin_paths(&paths);
        assert_eq!(list, [&paths[0]]);
        assert_eq!(stdin, [&paths[1], &paths[2]]);
    }

    #[test]
    fn pathless_clamd_errors_are_recognised_and_attributed() {
        for (line, message) in [
            ("fd[10]: Not a regular file ERROR", "Not a regular file"),
            ("fd[0]: Failed to open file ERROR\r", "Failed to open file"),
            (
                "stream: INSTREAM size limit exceeded. ERROR",
                "INSTREAM size limit exceeded.",
            ),
        ] {
            assert_eq!(anonymous_error_message(line), Some(message), "{line}");
        }
        for line in [
            "/tmp/a: Not a regular file ERROR",
            "fd[x]: Not a regular file ERROR",
            "fd[]: Not a regular file ERROR",
            "fd[10]: OK",
            "stream: OK",
            "stream: ERROR",
            "/tmp/fd[10]: x ERROR",
        ] {
            assert_eq!(anonymous_error_message(line), None, "{line}");
        }
        assert_eq!(
            attribute_anonymous_error("fd[10]: Not a regular file ERROR", "/mnt/a b"),
            "/mnt/a b: Not a regular file ERROR"
        );
        assert_eq!(
            attribute_anonymous_error("/tmp/a: Not a regular file ERROR", "/mnt/x"),
            "/tmp/a: Not a regular file ERROR"
        );
    }

    #[test]
    fn stdin_phase_names_the_file_clamd_could_not_scan() {
        let stdout = b"fd[10]: Not a regular file ERROR\n\n----------- SCAN SUMMARY -----------\nInfected files: 0\n".to_vec();
        let (output, progress, _) =
            capture_fixture(stdout, Vec::new(), true, false, 0, Some("/mnt/fuse/file"));
        let result = finalize_daemon_phase(
            "/mnt/fuse",
            DaemonPhaseEvidence {
                output,
                files: 1,
                directories: 0,
                stdin_path: Some("/mnt/fuse/file"),
                scanned_files: progress.files_scanned,
            },
        );
        // clamdscan exits 0 for this error, so it must not pass as clean.
        assert_eq!(result.status, ScanStatus::Error);
        assert_eq!(
            result.error_message.as_deref(),
            Some("/mnt/fuse/file: Not a regular file ERROR")
        );
        assert!(result
            .stdout
            .starts_with("/mnt/fuse/file: Not a regular file ERROR\n"));
        assert!(!result.stdout.contains("fd[10]"));
    }

    #[test]
    fn daemon_workers_follow_clamd_max_threads_cpus_and_file_count() {
        assert_eq!(daemon_worker_count(Some("12"), 32, 10_000), 12);
        assert_eq!(
            daemon_worker_count(Some("64"), 32, 10_000),
            DAEMON_MAX_WORKERS
        );
        assert_eq!(daemon_worker_count(Some("12"), 4, 10_000), 4);
        assert_eq!(
            daemon_worker_count(None, 32, 10_000),
            CLAMD_DEFAULT_MAX_THREADS
        );
        assert_eq!(
            daemon_worker_count(Some("bogus"), 32, 10_000),
            CLAMD_DEFAULT_MAX_THREADS
        );
        assert_eq!(
            daemon_worker_count(Some("0"), 32, 10_000),
            CLAMD_DEFAULT_MAX_THREADS
        );
        assert_eq!(daemon_worker_count(Some("12"), 32, 40), 3);
        assert_eq!(daemon_worker_count(Some("12"), 32, 1), 1);
        assert_eq!(daemon_worker_count(Some("1"), 32, 10_000), 1);
        assert_eq!(daemon_worker_count(Some("12"), 0, 0), 1);
    }

    #[test]
    fn daemon_shards_cover_every_path_once_and_never_come_back_empty() {
        let owned: Vec<PathBuf> = (0..10)
            .map(|index| PathBuf::from(format!("/f{index}")))
            .collect();
        let paths: Vec<&PathBuf> = owned.iter().collect();
        let shards = shard_paths(&paths, 3);
        assert_eq!(shards.len(), 3);
        assert_eq!(shards.iter().map(Vec::len).collect::<Vec<_>>(), [4, 3, 3]);
        let mut seen: Vec<&PathBuf> = shards.into_iter().flatten().collect();
        seen.sort();
        let mut expected = paths.clone();
        expected.sort();
        assert_eq!(seen, expected);
        assert_eq!(shard_paths(&paths[..2], 8).len(), 2);
        assert_eq!(shard_paths(&[], 4), vec![Vec::<&PathBuf>::new()]);
    }

    fn daemon_worker_output(stdout: &str, exit_code: i32) -> CapturedOutput {
        let mut evidence = StreamEvidence::new(true);
        for line in stdout.lines() {
            evidence.observe(line.as_bytes(), true, true);
        }
        CapturedOutput {
            stdout_bytes: stdout.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr: String::new(),
            exit_code,
            cancelled: false,
            termination_diagnostic: String::new(),
            evidence,
        }
    }

    #[test]
    fn concurrent_daemon_workers_are_reported_as_one_scan() {
        let first = daemon_worker_output(
            "/s/a: OK\n/s/locked1: Failed to open file ERROR\n\n----------- SCAN SUMMARY -----------\nInfected files: 0\nTotal errors: 1\nTime: 1.000 sec (0 m 1 s)\nStart Date: 2026:11:16 10:00:02\nEnd Date:   2026:11:16 10:00:03\n",
            2,
        );
        let second = daemon_worker_output(
            "/s/b: OK\n/s/locked2: Failed to open file ERROR\n\n----------- SCAN SUMMARY -----------\nInfected files: 0\nTotal errors: 1\nTime: 1.000 sec (0 m 1 s)\nStart Date: 2026:11:16 10:00:01\nEnd Date:   2026:11:16 10:00:04\n",
            2,
        );
        let output = merge_daemon_worker_outputs(vec![first, second], Duration::from_millis(3_250));
        let stdout = String::from_utf8(output.stdout_bytes.clone()).expect("utf-8 stdout");
        assert_eq!(stdout.matches("SCAN SUMMARY").count(), 1, "{stdout}");
        assert!(stdout.ends_with(
            "/s/locked2: Failed to open file ERROR\n\n----------- SCAN SUMMARY -----------\nInfected files: 0\nTotal errors: 2\nTime: 3.250 sec (0 m 3 s)\nStart Date: 2026:11:16 10:00:01\nEnd Date:   2026:11:16 10:00:04\n"
        ));
        let result = finalize_daemon_phase(
            "/s",
            DaemonPhaseEvidence {
                output,
                files: 4,
                directories: 1,
                stdin_path: None,
                scanned_files: 4,
            },
        );
        assert_eq!(result.status, ScanStatus::Clean);
        assert_eq!(result.scanned_files, 4);
        assert_eq!(result.skipped_count, 2);
        assert_eq!(
            result.warning_message.as_deref(),
            Some("2 files could not be accessed")
        );
    }

    #[test]
    fn concurrent_daemon_worker_exit_codes_follow_clamdscan_precedence() {
        assert_eq!(combined_clamdscan_exit_code(&[0, 0]), 0);
        assert_eq!(combined_clamdscan_exit_code(&[0, 2, 0]), 2);
        assert_eq!(combined_clamdscan_exit_code(&[2, 1, 0]), 1);
        assert_eq!(combined_clamdscan_exit_code(&[1, -1, 2]), -1);
    }

    #[test]
    fn flatpak_recursive_scan_does_not_depend_on_sandbox_path_visibility() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context");
        let host_only = temp.path().join("host-only");
        let exclusions = Exclusions::default();
        let args = |recursive, flatpak| {
            clamscan_arguments(&context, &host_only, recursive, flatpak, &exclusions)
        };

        assert!(args(true, true).iter().any(|arg| arg == "-r"));
        assert!(!args(false, true).iter().any(|arg| arg == "-r"));
        assert!(!args(true, false).iter().any(|arg| arg == "-r"));
        assert_eq!(args(true, true).last(), Some(&host_only.into_os_string()));
    }

    #[test]
    fn progress_estimate_becomes_indeterminate_only_when_exceeded() {
        let mut state = ProgressState::default();
        let mut events = Vec::new();
        for line in [
            b"Scanning /one".as_slice(),
            b"/one: Test.Signature FOUND".as_slice(),
            b"Scanning /two".as_slice(),
            b"Scanning /three".as_slice(),
        ] {
            update_progress(line, "clamscan", None, &mut state, Some(2), |event| {
                events.push(event);
            });
        }
        assert_eq!(
            events
                .iter()
                .map(|event| event.files_scanned)
                .collect::<Vec<_>>(),
            [1, 1, 2, 3]
        );
        assert_eq!(events[0].percentage, Some(50.0));
        assert_eq!(events[1].percentage, Some(50.0));
        assert_eq!(events[2].percentage, Some(100.0));
        assert!(!events[2].estimate_exceeded);
        assert!(!events[2].estimate_approximate);
        assert_eq!(events[3].percentage, None);
        assert!(events[3].estimate_exceeded);
        assert!(events[3].estimate_approximate);
    }

    #[test]
    fn unknown_estimate_reports_indeterminate_progress() {
        let mut state = ProgressState::default();
        let mut event = None;
        update_progress(
            b"Scanning /one",
            "clamscan",
            None,
            &mut state,
            None,
            |progress| {
                event = Some(progress);
            },
        );
        let event = event.expect("progress");
        assert_eq!(event.files_scanned, 1);
        assert_eq!(event.files_total, None);
        assert_eq!(event.percentage, None);
        assert!(event.estimate_approximate);
        assert!(!event.estimate_exceeded);
    }

    #[test]
    fn request_progress_keeps_unknown_and_overflowed_estimates_indeterminate() {
        use std::sync::{Arc, Mutex};

        let temp = tempfile::tempdir().expect("temporary workspace");
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context")
        .with_emitter(move |event| captured.lock().expect("events").push(event));
        let job = context.job("estimate-test").expect("job");
        for previous_total in [None, Some(u64::MAX)] {
            let mut reporter = ProgressReporter {
                ctx: &context,
                job: &job,
                path: "/second",
                backend: "clamscan",
                target_index: 2,
                target_count: 2,
                previous_files: 4,
                previous_infected: 2,
                previous_bytes: 8,
                previous_total,
                estimate_exceeded: false,
                last: ScanProgress {
                    current_file: "/second/file".into(),
                    files_scanned: 1,
                    files_total: Some(1),
                    total_files: Some(1),
                    infected_count: 0,
                    new_threats: Vec::new(),
                    bytes_scanned: 3,
                    estimate_exceeded: false,
                    percentage: Some(100.0),
                    target_index: 0,
                    target_count: 0,
                    files_scanned_total: 0,
                    total_estimate: None,
                    estimate_approximate: false,
                    yara_files_scanned: None,
                    yara_files_total: None,
                },
            };
            reporter.snapshot();
        }
        let events = events.lock().expect("events");
        assert_eq!(events.len(), 2);
        for event in events.iter() {
            assert_eq!(event.data["files_scanned"], 5);
            assert_eq!(event.data["files_scanned_total"], 5);
            assert_eq!(event.data["infected_count"], 2);
            assert_eq!(event.data["bytes_scanned"], 11);
            assert!(event.data["files_total"].is_null());
            assert!(event.data["percentage"].is_null());
            assert_eq!(event.data["estimate_approximate"], true);
            assert_eq!(event.data["estimate_exceeded"], false);
        }
    }

    #[test]
    fn old_progress_payload_deserializes_with_default_request_fields() {
        let event: ScanProgress = serde_json::from_value(json!({
            "current_file": "/one",
            "files_scanned": 1,
            "files_total": null,
            "total_files": null,
            "infected_count": 0,
            "new_threats": [],
            "bytes_scanned": 0,
            "estimate_exceeded": false,
            "percentage": null
        }))
        .expect("legacy progress event");
        assert_eq!(event.target_index, 0);
        assert_eq!(event.target_count, 0);
        assert_eq!(event.files_scanned_total, 0);
        assert_eq!(event.total_estimate, None);
        assert!(!event.estimate_approximate);
    }

    #[test]
    fn caret_is_literal_in_fnmatch_character_classes_for_daemon_and_clamscan() {
        let expression = regex::Regex::new(&glob_regex("sample[^a].txt")).expect("regex");
        for (name, expected) in [
            ("samplea.txt", true),
            ("sample^.txt", true),
            ("sampleb.txt", false),
        ] {
            assert_eq!(
                glob_matches(name, "sample[^a].txt"),
                expected,
                "daemon: {name}"
            );
            assert_eq!(expression.is_match(name), expected, "clamscan: {name}");
        }
    }

    fn capture_fixture(
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        daemon: bool,
        cancelled: bool,
        exit_code: i32,
        stdin_path: Option<&str>,
    ) -> (CapturedOutput, ProgressState, Vec<ScanProgress>) {
        let (sender, receiver) = mpsc::sync_channel(128);
        let stdout = spawn_reader_with_limit(
            std::io::Cursor::new(stdout),
            true,
            daemon,
            sender.clone(),
            32,
        );
        let stderr =
            spawn_reader_with_limit(std::io::Cursor::new(stderr), false, daemon, sender, 32);
        let stdout = stdout.join().expect("stdout reader");
        let stderr = stderr.join().expect("stderr reader");
        let mut progress = ProgressState::default();
        let mut events = Vec::new();
        while let Ok(line) = receiver.try_recv() {
            update_progress(
                &line,
                if daemon { "daemon" } else { "clamscan" },
                stdin_path,
                &mut progress,
                None,
                |event| events.push(event),
            );
        }
        let mut evidence = stdout.evidence;
        evidence.merge_stderr(stderr.evidence);
        let mut stderr_text = String::from_utf8_lossy(&stderr.bytes).into_owned();
        if stderr.truncated {
            stderr_text.push_str("\n[stderr truncated at 67108864 bytes]\n");
        }
        (
            CapturedOutput {
                stdout_bytes: stdout.bytes,
                stdout_truncated: stdout.truncated,
                stderr: stderr_text,
                exit_code,
                cancelled,
                termination_diagnostic: String::new(),
                evidence,
            },
            progress,
            events,
        )
    }

    #[test]
    fn final_results_keep_late_threats_skips_and_warnings_for_both_backends() {
        let stdout = b"Scanning /filler...........................\n/tmp/late: Eicar FOUND\n/tmp/missing: Failed to open file\nScanned files: 7\nScanned directories: 3\nTotal errors: 1\n".to_vec();
        let stderr = b"unimportant filler beyond display cap...........\nLibClamAV Warning: file truncated\n".to_vec();
        for daemon in [false, true] {
            let (output, progress, _) =
                capture_fixture(stdout.clone(), stderr.clone(), daemon, false, 2, None);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 7,
                        directories: 3,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert!(result.stdout.contains("[stdout truncated"));
            assert!(!result.stdout.contains("Eicar FOUND"));
            assert!(result.stderr.contains("[stderr truncated"));
            assert_eq!(result.status, ScanStatus::Infected);
            assert_eq!(result.infected_count, 1);
            assert_eq!(result.infected_files, ["/tmp/late"]);
            assert_eq!(result.scanned_files, 7);
            assert_eq!(result.scanned_dirs, 3);
            assert_eq!(result.skipped_files, ["/tmp/missing"]);
            assert_eq!(
                result.warning_message.as_deref(),
                Some("1 file could not be accessed")
            );
            assert_eq!(
                result.nonfatal_warnings,
                ["LibClamAV Warning: file truncated"]
            );
        }
    }

    #[test]
    fn late_hard_errors_and_total_error_summary_affect_final_verdict() {
        for daemon in [false, true] {
            let stdout = b"ordinary filler beyond display limit........\nScanned files: 4\nTotal errors: 1\n".to_vec();
            let stderr =
                b"ordinary filler beyond display limit........\nERROR: database failure\n".to_vec();
            let (output, progress, _) =
                capture_fixture(stdout.clone(), stderr, daemon, false, 2, None);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 4,
                        directories: 0,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert_eq!(result.status, ScanStatus::Error);
            assert!(result
                .error_message
                .as_deref()
                .unwrap()
                .contains("ERROR: database failure"));

            let (output, progress, _) = capture_fixture(stdout, Vec::new(), daemon, false, 2, None);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 4,
                        directories: 0,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert_eq!(result.status, ScanStatus::Clean);
            assert_eq!(
                result.warning_message.as_deref(),
                Some("1 file could not be read")
            );
        }
    }

    #[test]
    fn hard_errors_crossing_display_boundary_are_retained_without_duplicates() {
        for daemon in [false, true] {
            let stdout = b"Scanned files: 4\nERROR: early\nERROR: late\n".to_vec();
            let (output, progress, _) = capture_fixture(stdout, Vec::new(), daemon, false, 2, None);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 4,
                        directories: 0,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert_eq!(result.status, ScanStatus::Error);
            assert_eq!(
                result.error_message.as_deref(),
                Some("ERROR: early\nERROR: late")
            );
        }
    }

    #[test]
    fn localizes_all_failed_heading_without_translating_appended_diagnostics() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context");
        context
            .update_settings(json!({"language": "de"}))
            .expect("language");

        let stdout = b"ordinary filler beyond display limit........\nScanned files: 0\nERROR: engine unavailable\n".to_vec();
        let (output, progress, _) = capture_fixture(stdout, Vec::new(), false, false, 2, None);
        let mut result = finalize_clamscan("/tmp", output, progress.files_scanned);
        assert_eq!(
            result.error_message.as_deref(),
            Some("No files could be scanned\nERROR: engine unavailable")
        );
        localize_result(&context, &mut result);
        assert_eq!(
            result.error_message.as_deref(),
            Some("Keine Dateien konnten gescannt werden\nERROR: engine unavailable")
        );
    }

    #[test]
    fn explicit_zero_summary_after_truncation_overrides_progress_hint() {
        let stdout = b"Scanning /filler...........................\nScanned files: 0\nScanned directories: 0\n".to_vec();
        let (output, progress, _) = capture_fixture(stdout, Vec::new(), false, false, 0, None);
        assert!(progress.files_scanned > 0);
        let result = finalize_clamscan("/tmp", output, progress.files_scanned);
        assert_eq!((result.scanned_files, result.scanned_dirs), (0, 0));
    }

    #[test]
    fn cancellation_preserves_late_raw_paths_and_daemon_stdin_mapping() {
        let stdout = b"filler beyond display limit................\n/tmp/raw-\xff: First FOUND\n/tmp/other: Second FOUND".to_vec();
        let expected = path_to_wire(Path::new(OsStr::from_bytes(b"/tmp/raw-\xff")));
        for daemon in [false, true] {
            let (output, progress, events) =
                capture_fixture(stdout.clone(), Vec::new(), daemon, true, -1, None);
            assert_eq!(events[0].new_threats[0].file_path, expected);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 2,
                        directories: 0,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert_eq!(result.status, ScanStatus::Cancelled);
            assert_eq!(result.infected_count, 2);
            assert_eq!(result.infected_files[0], expected);
            assert_eq!(result.infected_files[1], "/tmp/other");
        }
        let path = "file:///tmp/raw%FF";
        let (output, progress, _) = capture_fixture(
            b"filler beyond display limit................\nfd[0]: First FOUND\nfd[0]: Second FOUND"
                .to_vec(),
            Vec::new(),
            true,
            true,
            -1,
            Some(path),
        );
        let result = finalize_daemon_phase(
            "/tmp",
            DaemonPhaseEvidence {
                output,
                files: 1,
                directories: 0,
                stdin_path: Some(path),
                scanned_files: progress.files_scanned,
            },
        );
        assert_eq!(result.status, ScanStatus::Cancelled);
        assert_eq!(result.infected_count, 2);
        assert!(result.infected_files.iter().all(|actual| actual == path));
    }

    #[test]
    fn cancelled_daemon_phase_keeps_prior_phase_findings_without_remapping_them() {
        let (first, progress, _) = capture_fixture(
            b"filler beyond display limit................\n/tmp/first: First FOUND\n".to_vec(),
            Vec::new(),
            true,
            false,
            1,
            None,
        );
        let first = finalize_daemon_phase(
            "/tmp",
            DaemonPhaseEvidence {
                output: first,
                files: 1,
                directories: 2,
                stdin_path: None,
                scanned_files: progress.files_scanned,
            },
        );
        let path = "file:///tmp/raw%FF";
        let (second, progress, _) = capture_fixture(
            b"filler beyond display limit................\nfd[0]: Second FOUND".to_vec(),
            Vec::new(),
            true,
            true,
            -1,
            Some(path),
        );
        let second = finalize_daemon_phase(
            "/tmp",
            DaemonPhaseEvidence {
                output: second,
                files: 1,
                directories: 0,
                stdin_path: Some(path),
                scanned_files: progress.files_scanned,
            },
        );
        let mut accumulator = DaemonResultAccumulator::new("/tmp");
        accumulator.add(first);
        accumulator.add(second);
        let result = accumulator.finish();
        assert_eq!(result.status, ScanStatus::Cancelled);
        assert_eq!(result.infected_files, ["/tmp/first", path]);
        assert_eq!(result.infected_count, 2);
        assert_eq!(result.scanned_dirs, 2);
    }

    #[test]
    fn split_utf8_and_non_utf8_paths_survive_reader_and_finalization() {
        let mut stdout = vec![b'x'; 8182];
        stdout.push(b'\n');
        stdout.extend_from_slice("/tmp/café: First FOUND\n".as_bytes());
        stdout.extend_from_slice(b"/tmp/raw-\xff: Second FOUND");
        let stderr = b"filler beyond display limit................\nWARNING: Can't open file /tmp/skip-\xff: Permission denied".to_vec();
        let (output, progress, events) = capture_fixture(stdout, stderr, false, false, 1, None);
        let result = finalize_clamscan("/tmp", output, progress.files_scanned);
        assert_eq!(result.infected_files[0], "/tmp/café");
        assert_eq!(events[0].new_threats[0].file_path, "/tmp/café");
        assert_eq!(
            result.infected_files[1],
            path_to_wire(Path::new(OsStr::from_bytes(b"/tmp/raw-\xff")))
        );
        assert_eq!(
            result.skipped_files[0],
            path_to_wire(Path::new(OsStr::from_bytes(b"/tmp/skip-\xff")))
        );
    }

    #[test]
    fn live_and_final_paths_preserve_unicode_whitespace_and_raw_byte_boundaries() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let clean = directory.path().join("item");
        let infected = directory.path().join("item\u{a0}");
        let infected_space = directory.path().join("item ");
        let skipped_space = directory.path().join("skip ");
        let raw = directory
            .path()
            .join(std::ffi::OsString::from_vec(b"raw-\xff\xc2\xa0".to_vec()));
        let skipped = directory
            .path()
            .join(std::ffi::OsString::from_vec(b"skip-\xff\xc2\xa0".to_vec()));
        fs::write(&clean, b"clean sibling").expect("write clean file");
        fs::write(&infected, b"infected").expect("write infected file");
        fs::write(&infected_space, b"space infected").expect("write space infected file");
        fs::write(&raw, b"raw infected").expect("write raw infected file");
        let expected = path_to_wire(&infected);
        let expected_space = path_to_wire(&infected_space);
        let expected_skipped_space = path_to_wire(&skipped_space);
        let expected_raw = path_to_wire(&raw);
        let expected_skipped = path_to_wire(&skipped);

        for daemon in [false, true] {
            for cancelled in [false, true] {
                let mut stdout = b"filler beyond display limit................\n".to_vec();
                if !daemon {
                    stdout.extend_from_slice(b"Scanning ");
                }
                stdout.extend_from_slice(infected.as_os_str().as_bytes());
                stdout.extend_from_slice(if daemon { b": OK\n" } else { b"\n" });
                stdout.extend_from_slice(infected.as_os_str().as_bytes());
                stdout.extend_from_slice(b": First FOUND\n");
                if !daemon {
                    stdout.extend_from_slice(b"Scanning ");
                }
                stdout.extend_from_slice(infected_space.as_os_str().as_bytes());
                stdout.extend_from_slice(if daemon { b": OK\n" } else { b"\n" });
                stdout.extend_from_slice(infected_space.as_os_str().as_bytes());
                stdout.extend_from_slice(b": Space FOUND\n");
                stdout.extend_from_slice(raw.as_os_str().as_bytes());
                stdout.extend_from_slice(b": Second FOUND");
                let mut stderr = b"filler beyond display limit................\n".to_vec();
                stderr.extend_from_slice(skipped.as_os_str().as_bytes());
                stderr.extend_from_slice(b": Failed to open file\n");
                stderr.extend_from_slice(b"ERROR: Can't access file ");
                stderr.extend_from_slice(skipped_space.as_os_str().as_bytes());
                stderr.push(b'\n');
                let (output, progress, events) = capture_fixture(
                    stdout,
                    stderr,
                    daemon,
                    cancelled,
                    if cancelled { -1 } else { 1 },
                    None,
                );
                assert_eq!(events[0].current_file, expected);
                assert_eq!(events[1].new_threats[0].file_path, expected);
                assert_eq!(events[2].current_file, expected_space);
                assert_eq!(events[3].new_threats[0].file_path, expected_space);
                assert_eq!(events[4].new_threats[0].file_path, expected_raw);
                assert_eq!(events[4].infected_count, 3);
                let result = if daemon {
                    finalize_daemon_phase(
                        "/tmp",
                        DaemonPhaseEvidence {
                            output,
                            files: 3,
                            directories: 0,
                            stdin_path: None,
                            scanned_files: progress.files_scanned,
                        },
                    )
                } else {
                    finalize_clamscan("/tmp", output, progress.files_scanned)
                };
                assert_eq!(
                    result.infected_files,
                    [
                        expected.as_str(),
                        expected_space.as_str(),
                        expected_raw.as_str()
                    ]
                );
                assert_eq!(
                    result.skipped_files,
                    [expected_skipped.as_str(), expected_skipped_space.as_str()]
                );
                let selected =
                    crate::common::path_from_wire(&result.infected_files[0]).expect("wire path");
                assert_eq!(fs::read(selected).expect("selected file"), b"infected");
                let selected =
                    crate::common::path_from_wire(&result.infected_files[1]).expect("wire path");
                assert_eq!(
                    fs::read(selected).expect("selected file"),
                    b"space infected"
                );
                assert_eq!(fs::read(&clean).expect("clean sibling"), b"clean sibling");
            }
        }
    }

    #[test]
    fn exit_one_without_details_has_incomplete_details_warning() {
        for daemon in [false, true] {
            let (output, progress, _) =
                capture_fixture(Vec::new(), Vec::new(), daemon, false, 1, None);
            let result = if daemon {
                finalize_daemon_phase(
                    "/tmp",
                    DaemonPhaseEvidence {
                        output,
                        files: 1,
                        directories: 0,
                        stdin_path: None,
                        scanned_files: progress.files_scanned,
                    },
                )
            } else {
                finalize_clamscan("/tmp", output, progress.files_scanned)
            };
            assert_eq!(result.status, ScanStatus::Infected);
            assert_eq!(result.infected_count, 0);
            assert_eq!(
                result.warning_message.as_deref(),
                Some("Threats were detected, but details are unavailable.")
            );
        }
    }

    #[test]
    fn daemon_incomplete_detection_warning_takes_priority_over_access_warnings() {
        let benign = interpret_daemon("/tmp", "/tmp/missing: Failed to open file\n", "", 2, 2, 0);
        let incomplete = interpret_daemon("/tmp", "", "", 1, 1, 0);
        for (first, second) in [
            (benign.clone(), incomplete.clone()),
            (incomplete.clone(), benign.clone()),
        ] {
            let mut accumulator = DaemonResultAccumulator::new("/tmp");
            accumulator.add(first);
            accumulator.add(second);
            let result = accumulator.finish();
            assert_eq!(result.status, ScanStatus::Infected);
            assert_eq!(result.infected_count, 0);
            assert_eq!(result.scanned_files, 3);
            assert_eq!(result.skipped_count, 1);
            assert_eq!(
                result.warning_message.as_deref(),
                Some("Threats were detected, but details are unavailable.")
            );
        }
    }

    #[test]
    fn aggregate_prioritizes_localized_incomplete_detection_warning() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context");
        context
            .update_settings(json!({"language": "de"}))
            .expect("language");
        let mut benign =
            interpret_daemon("/tmp", "/tmp/missing: Failed to open file\n", "", 2, 2, 0);
        let mut incomplete = interpret_daemon("/tmp", "", "", 1, 1, 0);
        localize_result(&context, &mut benign);
        localize_result(&context, &mut incomplete);
        let result = aggregate_result("test", vec![benign, incomplete], Duration::ZERO, false);
        assert_eq!(result["status"], "infected");
        assert_eq!(result["infected_count"], 0);
        assert_eq!(result["scanned_files"], 3);
        assert_eq!(result["skipped_count"], 1);
        assert_eq!(
            result["warning_message"],
            "Bedrohungen wurden erkannt, aber es sind keine Details verfügbar."
        );
    }

    #[test]
    fn daemon_accumulator_preserves_error_exit_codes() {
        let mut accumulator = DaemonResultAccumulator::new("/tmp");
        accumulator.add(ScanResult::error("/tmp", "open failed", "daemon"));
        assert_eq!(accumulator.finish().exit_code, -1);

        let mut accumulator = DaemonResultAccumulator::new("/tmp");
        accumulator.add(interpret_daemon(
            "/tmp",
            "/tmp/infected: Signature FOUND\n",
            "",
            1,
            1,
            0,
        ));
        accumulator.add(ScanResult::error("/tmp", "open failed", "daemon"));
        let result = accumulator.finish();
        assert_eq!(result.status, ScanStatus::Infected);
        assert_eq!(result.exit_code, -1);
    }

    fn stdin_test_reporter<'a>(context: &'a Context, job: &'a Job) -> ProgressReporter<'a> {
        ProgressReporter {
            ctx: context,
            job,
            path: "/target",
            backend: "daemon",
            target_index: 1,
            target_count: 1,
            previous_files: 0,
            previous_infected: 0,
            previous_bytes: 0,
            previous_total: None,
            estimate_exceeded: false,
            last: ScanProgress {
                current_file: String::new(),
                files_scanned: 0,
                files_total: None,
                total_files: None,
                infected_count: 0,
                new_threats: Vec::new(),
                bytes_scanned: 0,
                estimate_exceeded: false,
                percentage: None,
                target_index: 0,
                target_count: 0,
                files_scanned_total: 0,
                total_estimate: None,
                estimate_approximate: false,
                yara_files_scanned: None,
                yara_files_total: None,
            },
        }
    }

    #[test]
    fn oversized_stream_skip_keeps_the_target_directory_count() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context");
        let job = context.job("oversized-test").expect("job");
        let file = temp.path().join("large");
        fs::write(&file, b"more than four bytes").expect("file");
        let mut reporter = stdin_test_reporter(&context, &job);
        // The size check runs before clamdscan, so none is needed here.
        let (result, reply) = run_daemon_stdin_file(
            &mut reporter,
            DaemonStdinFile {
                path: &file,
                wire_path: "/target/large",
                arguments: &[],
                directories: 2,
                stream_limit: Some(4),
            },
            1,
            &mut ProgressState::default(),
        );
        assert_eq!(reply, StdinReply::Oversized);
        assert_eq!(result.scanned_dirs, 2);
        assert_eq!(result.skipped_files, ["/target/large"]);
        assert_eq!(result.warning_message, None);
    }

    #[test]
    fn daemon_target_counts_every_oversized_stream_skip() {
        let skip = |wire_path: &str, directories: u64| {
            oversized_stream_result(
                "/target",
                &DaemonStdinFile {
                    path: Path::new(wire_path),
                    wire_path,
                    arguments: &[],
                    directories,
                    stream_limit: Some(4),
                },
                4,
            )
        };
        // The directory bookkeeping is covered by the daemon fixture tests.
        let mut accumulator = DaemonResultAccumulator::new("/target");
        for wire_path in ["/target/a", "/target/b", "/target/c"] {
            accumulator.add(skip(wire_path, 0));
        }
        let result = finish_daemon_target(accumulator, 3, false);
        assert_eq!(result.skipped_count, 3);
        assert_eq!(result.status, ScanStatus::Error);
        assert_eq!(
            result.error_message.as_deref(),
            Some("3 files were too large to stream to clamd and were not scanned")
        );

        let mut accumulator = DaemonResultAccumulator::new("/target");
        accumulator.add(interpret_daemon("/target", "/target/ok: OK\n", "", 0, 1, 1));
        accumulator.add(skip("/target/a", 0));
        let result = finish_daemon_target(accumulator, 1, false);
        assert_eq!(result.status, ScanStatus::Clean);
        assert_eq!(result.scanned_dirs, 1);
        assert_eq!(
            result.warning_message.as_deref(),
            Some("1 file was too large to stream to clamd and was not scanned")
        );
    }

    #[test]
    fn oversized_stream_messages_are_localized_with_their_count() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config/clamui"),
            data_dir: temp.path().join("data/clamui"),
        })
        .expect("context");
        context
            .update_settings(json!({"language": "de"}))
            .expect("language");
        let mut result = ScanResult::error(
            "/target",
            "3 files were too large to stream to clamd and were not scanned",
            "daemon",
        );
        result.warning_message =
            Some("1 file was too large to stream to clamd and was not scanned".into());
        localize_result(&context, &mut result);
        assert_eq!(
            result.error_message.as_deref(),
            Some("3 Dateien waren zu groß, um sie an clamd zu streamen, und wurden nicht gescannt")
        );
        assert_eq!(
            result.warning_message.as_deref(),
            Some("1 Datei war zu groß, um sie an clamd zu streamen, und wurde nicht gescannt")
        );
        assert_eq!(
            localize_oversized_streams(
                &context,
                "files were too large to stream to clamd and were not scanned"
            ),
            None
        );
    }

    fn private_scan_file_context() -> (tempfile::TempDir, Context) {
        let directory = tempfile::tempdir().expect("tempdir");
        let ctx = Context::with_paths(crate::common::Paths {
            home: directory.path().to_path_buf(),
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
        })
        .expect("context");
        fs::create_dir_all(&ctx.paths.data_dir).expect("data dir");
        (directory, ctx)
    }

    #[test]
    fn private_scan_files_leave_names_held_by_another_scan_alone() {
        let (_directory, ctx) = private_scan_file_context();
        let pid = std::process::id();
        let held = ctx
            .paths
            .data_dir
            .join(format!(".clamui-clamdscan-{pid}-ab-7.list"));
        let expected = ctx
            .paths
            .data_dir
            .join(format!(".clamui-clamdscan-{pid}-ab-8.list"));
        fs::write(&held, b"other scan\n").expect("held file");

        let mut candidates = [(0xab, 7), (0xab, 8)].into_iter();
        let (path, mut file) = create_private_scan_file_with(&ctx, "list", || {
            candidates.next().expect("at most two candidates")
        })
        .expect("retry with the second candidate");
        file.write_all(b"/srv/scan\n").expect("file list");

        assert_eq!(path, expected);
        assert_eq!(fs::read(path).expect("list"), b"/srv/scan\n");
        assert_eq!(fs::read(held).expect("held file kept"), b"other scan\n");
    }

    #[test]
    fn private_scan_file_returns_already_exists_after_sixteen_retries() {
        let (_directory, ctx) = private_scan_file_context();
        let pid = std::process::id();
        let held: Vec<_> = (0..=16)
            .map(|sequence| {
                ctx.paths
                    .data_dir
                    .join(format!(".clamui-clamdscan-{pid}-ab-{sequence}.list"))
            })
            .collect();
        for path in &held {
            fs::write(path, b"other scan\n").expect("held file");
        }

        let mut candidates = (0..=16).map(|sequence| (0xab, sequence));
        let error = create_private_scan_file_with(&ctx, "list", || {
            candidates
                .next()
                .expect("initial attempt and at most sixteen retries")
        })
        .expect_err("every candidate is held");

        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(candidates.next().is_none(), "must use all sixteen retries");
        for path in held {
            assert_eq!(fs::read(path).expect("held file kept"), b"other scan\n");
        }
    }

    #[test]
    fn production_private_scan_writers_use_timestamped_sequence_names() {
        let (_directory, ctx) = private_scan_file_context();
        let start = REQUEST_SEQUENCE.load(Ordering::Relaxed);
        let target = PathBuf::from("/srv/scan");
        let list = write_private_file_list(&ctx, [&target]).expect("file list");
        let conf = write_private_scan_file(&ctx, "conf", |file| file.write_all(b"LogVerbose no\n"))
            .expect("scan file");
        let end = REQUEST_SEQUENCE.load(Ordering::Relaxed);
        let prefix = format!(".clamui-clamdscan-{}-", std::process::id());
        let sequence = |path: &Path, extension: &str| {
            assert_eq!(path.parent(), Some(ctx.paths.data_dir.as_path()));
            assert_eq!(path.extension().and_then(OsStr::to_str), Some(extension));
            let (nanos, sequence) = path
                .file_stem()
                .and_then(OsStr::to_str)
                .and_then(|name| name.strip_prefix(&prefix))
                .and_then(|name| name.split_once('-'))
                .expect("process prefix, timestamp and sequence");
            assert!(u128::from_str_radix(nanos, 16).expect("hex nanoseconds") > 0);
            let sequence = sequence.parse::<u64>().expect("decimal sequence");
            assert!((start..end).contains(&sequence));
            sequence
        };

        assert!(sequence(&list, "list") < sequence(&conf, "conf"));
        assert_eq!(fs::read(list).expect("list"), b"/srv/scan\n");
        assert_eq!(fs::read(conf).expect("conf"), b"LogVerbose no\n");
    }
}

#[cfg(test)]
mod clamscan_exclusion_tests {
    use super::*;

    #[test]
    fn clamscan_uses_literal_regexes_for_exact_exclusion_paths() {
        let temp = tempfile::tempdir().unwrap();
        let context = Context::with_paths(crate::common::Paths {
            home: temp.path().join("home"),
            config_dir: temp.path().join("config"),
            data_dir: temp.path().join("data"),
        })
        .unwrap();
        let mut exclusions = Exclusions::default();
        append_exclusions(
            &mut exclusions,
            &json!([
                {"type": "file", "pattern": "/tmp/literal[1]*.com"},
                {"type": "file", "pattern": "file:///tmp/raw%FF.com"},
                {"type": "file", "pattern": "*.log"}
            ]),
        );
        let args = clamscan_arguments(&context, Path::new("/tmp"), true, false, &exclusions);
        let regexes = args
            .windows(2)
            .filter(|pair| pair[0] == "--exclude")
            .map(|pair| pair[1].as_bytes())
            .collect::<Vec<_>>();
        assert_eq!(
            regexes,
            [
                br"^/tmp/literal\[1\]\*\.com(/|$)".as_slice(),
                b"^/tmp/raw\xff\\.com(/|$)",
                br"^.*\.log$",
            ]
        );
    }

    /// Folders `find` would skip for the `--exclude-dir` rules clamscan gets.
    fn clamscan_skipped_dirs(target: &Path, exclusions: &Exclusions) -> Vec<PathBuf> {
        let home = tempfile::tempdir().expect("home");
        let context = Context::with_paths(crate::common::Paths {
            home: home.path().to_path_buf(),
            config_dir: home.path().join("config"),
            data_dir: home.path().join("data"),
        })
        .expect("context");
        let args = clamscan_arguments(&context, target, true, false, exclusions);
        let mut skipped = Vec::new();
        for pair in args.windows(2).filter(|pair| pair[0] == "--exclude-dir") {
            // clamscan searches the path for the rule, find matches it whole.
            let mut search = OsString::from(".*(");
            search.push(&pair[1]);
            search.push(").*");
            let output = std::process::Command::new("find")
                .arg(target)
                .args(["-regextype", "posix-extended", "-type", "d", "-regex"])
                .arg(search)
                .output()
                .expect("find");
            skipped.extend(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(PathBuf::from),
            );
        }
        skipped.sort();
        skipped
    }

    #[test]
    fn folder_name_rules_skip_only_folders_below_the_scan_target() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let target = temp.path().join("proj/build/release");
        fs::create_dir_all(target.join("src/build/out")).expect("folders");
        fs::write(target.join("eicar.com"), b"test").expect("file");
        fs::write(target.join("src/build/out/skipped"), b"test").expect("file");
        let exclusions = Exclusions {
            directories: vec!["build".to_owned()],
            patterns: Vec::new(),
        };

        assert_eq!(
            clamscan_skipped_dirs(&target, &exclusions),
            [target.join("src/build"), target.join("src/build/out")]
        );
        let count = count_targets(
            &target,
            &exclusions,
            &AtomicBool::new(false),
            TraversalMode::CountOnly,
            true,
        )
        .expect("count");
        assert_eq!(count.files, 1);
    }

    #[test]
    fn a_scan_target_named_like_a_folder_rule_is_still_scanned() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let target = temp.path().join("build");
        fs::create_dir_all(&target).expect("folder");
        fs::write(target.join("eicar.com"), b"test").expect("file");
        let exclusions = Exclusions {
            directories: vec!["build".to_owned()],
            patterns: Vec::new(),
        };

        assert!(clamscan_skipped_dirs(&target, &exclusions).is_empty());
        let count = count_targets(
            &target,
            &exclusions,
            &AtomicBool::new(false),
            TraversalMode::CountOnly,
            true,
        )
        .expect("count");
        assert_eq!(count.files, 1);
    }

    #[test]
    fn a_wildcard_folder_rule_never_matches_the_scan_target_itself() {
        let matches = |pattern: &str, target: &str, path: &str| {
            let regex = directory_regex(pattern, Path::new(target));
            regex::Regex::new(regex.to_str().expect("utf-8 regex"))
                .expect("regex")
                .is_match(path)
        };

        assert!(!matches("*", "/", "/"));
        assert!(matches("*", "/", "/etc"));
        assert!(!matches("*", "/tmp/proj/", "/tmp/proj/"));
        assert!(!matches("*", "/tmp/proj/", "/tmp/proj"));
        assert!(matches("*", "/tmp/proj/", "/tmp/proj/sub"));
        assert!(!matches("b?ild*", "/tmp/proj", "/tmp/proj/b/ild"));
        assert!(matches("b?ild*", "/tmp/proj", "/tmp/proj/src/build-x/out"));
        assert!(!matches("a[!z]b", "/project", "/project/a/b"));
        assert!(matches("a[!z]b", "/project", "/project/src/axb"));
        assert!(!matches("a[!]]b", "/project", "/project/a/b"));
        assert!(matches("a[!]]b", "/project", "/project/axb"));
    }

    #[test]
    fn folder_path_rules_still_match_the_full_path() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let target = temp.path().join("proj/build");
        fs::create_dir_all(&target).expect("folder");
        fs::write(target.join("file"), b"test").expect("file");
        let exclusions = Exclusions {
            directories: vec![temp.path().join("proj").to_string_lossy().into_owned()],
            patterns: Vec::new(),
        };
        let count = count_targets(
            &target,
            &exclusions,
            &AtomicBool::new(false),
            TraversalMode::CountOnly,
            true,
        )
        .expect("count");
        assert_eq!(count.files, 0);
    }
}
