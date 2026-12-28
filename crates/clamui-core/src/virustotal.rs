use crate::credentials::{Account, CredentialStore};
use crate::{common::path_from_wire, AppResult, Context};
use reqwest::blocking::{multipart, Client};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const VT_API_BASE: &str = "https://www.virustotal.com/api/v3";
/// The only origin that receives the API key.
const VT_ORIGIN: &str = "https://www.virustotal.com";
/// Path prefix of the one-time URLs that `/files/upload_url` hands out.
const VT_UPLOAD_PATH_PREFIX: &str = "/_ah/upload/";
pub const VT_MAX_FILE_SIZE: u64 = 650 * 1024 * 1024;
pub const VT_DIRECT_UPLOAD_MAX: u64 = 32 * 1024 * 1024;
pub const VT_RATE_LIMIT_REQUESTS: usize = 4;
pub const VT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
pub const VT_DAILY_RATE_LIMIT_REQUESTS: usize = 500;
pub const VT_DAILY_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
pub const VT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const VT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(300);
pub const VT_MAX_RETRIES: usize = 3;
const VT_RETRY_BASE_DELAY: Duration = Duration::from_secs(2);
const ANALYSIS_POLL_INTERVAL: Duration = Duration::from_secs(5);
const ANALYSIS_MAX_WAIT: Duration = Duration::from_secs(120);
/// Requests of the last 24 hours, shared by every ClamUI process of the user.
const DAILY_QUOTA_FILE: &str = "virustotal-quota.json";
const DAILY_QUOTA_LOCK_FILE: &str = "virustotal-quota.lock";
/// Marks a minute slot as booked but not yet sent: it lies in the future, so it
/// cannot expire while the daily count waits for another process.
const PENDING_SLOT_HOLD: Duration = Duration::from_secs(24 * 60 * 60);
const DAILY_LIMIT_REACHED: &str =
    "Daily VirusTotal request limit reached. Try again later or raise the limit in Preferences.";

/// Local request budget for the VirusTotal API. The defaults match the free
/// tier; zero turns a limit off and leaves throttling to VirusTotal's HTTP 429.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtRateLimits {
    pub per_minute: usize,
    pub per_day: usize,
}

impl VtRateLimits {
    pub const FREE_TIER: Self = Self {
        per_minute: VT_RATE_LIMIT_REQUESTS,
        per_day: VT_DAILY_RATE_LIMIT_REQUESTS,
    };

    pub fn from_settings(settings: &Value) -> Self {
        let (per_minute, per_day) = crate::settings::virustotal_rate_limits(settings);
        Self {
            per_minute: usize::try_from(per_minute).unwrap_or(VT_RATE_LIMIT_REQUESTS),
            per_day: usize::try_from(per_day).unwrap_or(VT_DAILY_RATE_LIMIT_REQUESTS),
        }
    }
}

impl Default for VtRateLimits {
    fn default() -> Self {
        Self::FREE_TIER
    }
}
const CONNECTION_FAILED: &str = "Could not connect to VirusTotal. If your network requires a proxy, set it in the system proxy settings or in HTTPS_PROXY.";
const PROXY_UNSUPPORTED: &str = "The system proxy settings only offer a SOCKS proxy, which VirusTotal lookups cannot use. Configure an HTTP proxy or set HTTPS_PROXY.";
/// Upper bound for asking the desktop which proxy to use (PAC scripts, the portal).
const PROXY_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

struct RateLimiter {
    history: Mutex<RateLimitHistory>,
}

#[derive(Default)]
struct RateLimitHistory {
    minute_requests: Vec<Instant>,
    daily_requests: Vec<Instant>,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            history: Mutex::new(RateLimitHistory::default()),
        }
    }
}

struct VtRateState {
    limiter: Arc<RateLimiter>,
}

impl VtRateState {
    fn new() -> Self {
        Self {
            limiter: Arc::new(RateLimiter::new()),
        }
    }
}

static GENERATED_ID: AtomicU64 = AtomicU64::new(0);

const SCAN_RUNNING: u8 = 0;
const SCAN_CANCELLED: u8 = 1;
const SCAN_FINISHED: u8 = 2;
/// How long a cancel for a scan id that has not registered yet, or the outcome
/// of an ended scan, is remembered.
const SCAN_MEMORY_TTL: Duration = Duration::from_secs(60);
/// Upper bound for each remembered list; the oldest entry is dropped first.
const SCAN_MEMORY_LIMIT: usize = 32;

/// Whether one scan ended as finished or cancelled. Finishing and cancelling
/// both go through the same compare-exchange, so exactly one of them wins.
struct ScanOutcome {
    state: AtomicU8,
    cancelled: Arc<AtomicBool>,
}

impl ScanOutcome {
    /// Returns true when the scan is (now) cancelled, false when it already finished.
    fn cancel(&self) -> bool {
        match self.state.compare_exchange(
            SCAN_RUNNING,
            SCAN_CANCELLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) | Err(SCAN_CANCELLED) => {
                self.cancelled.store(true, Ordering::Release);
                true
            }
            Err(_) => false,
        }
    }

    /// Returns true when the scan finished normally, false when it was cancelled.
    fn finish(&self) -> bool {
        // Shutdown and SIGINT set the job flag without going through `cancel`.
        if self.cancelled.load(Ordering::Acquire) {
            let _ = self.state.compare_exchange(
                SCAN_RUNNING,
                SCAN_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return false;
        }
        self.state
            .compare_exchange(
                SCAN_RUNNING,
                SCAN_FINISHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

/// VirusTotal scans by id. Cancels that arrive before a scan registered are
/// kept here, so other job types registered through `Context::job` never see them.
#[derive(Default)]
struct VtScans {
    inner: Mutex<VtScansInner>,
}

#[derive(Default)]
struct VtScansInner {
    running: HashMap<String, Arc<ScanOutcome>>,
    deferred: Vec<(String, Instant)>,
    ended: Vec<(String, Arc<ScanOutcome>, Instant)>,
}

impl VtScansInner {
    fn expire(&mut self) {
        self.deferred
            .retain(|(_, at)| at.elapsed() < SCAN_MEMORY_TTL);
        self.ended
            .retain(|(_, _, at)| at.elapsed() < SCAN_MEMORY_TTL);
    }
}

/// A registered VirusTotal scan. Dropping it unregisters the scan and its job.
struct VtScan {
    scans: Arc<VtScans>,
    id: String,
    outcome: Arc<ScanOutcome>,
    job: crate::common::Job,
}

impl Drop for VtScan {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.scans.inner.lock() {
            inner.running.remove(&self.id);
            inner.expire();
            if inner.ended.len() >= SCAN_MEMORY_LIMIT {
                inner.ended.remove(0);
            }
            inner
                .ended
                .push((self.id.clone(), Arc::clone(&self.outcome), Instant::now()));
        }
    }
}

fn register_scan(ctx: &Context, id: &str) -> AppResult<VtScan> {
    let scans = ctx.shared_state(VtScans::default)?;
    let mut inner = scans
        .inner
        .lock()
        .map_err(|_| "VirusTotal scan registry lock is poisoned".to_owned())?;
    let job = ctx.job(id)?;
    let outcome = Arc::new(ScanOutcome {
        state: AtomicU8::new(SCAN_RUNNING),
        cancelled: Arc::clone(&job.cancelled),
    });
    inner.expire();
    inner.ended.retain(|(ended, _, _)| ended != id);
    if let Some(index) = inner.deferred.iter().position(|(pending, _)| pending == id) {
        inner.deferred.remove(index);
        outcome.cancel();
    }
    inner.running.insert(id.to_owned(), Arc::clone(&outcome));
    drop(inner);
    Ok(VtScan {
        scans,
        id: id.to_owned(),
        outcome,
        job,
    })
}

/// Cancels a VirusTotal scan. Returns false when the scan already finished;
/// a cancel for an id that has not registered yet is remembered for a minute.
fn cancel_scan(ctx: &Context, id: &str) -> AppResult<bool> {
    let scans = ctx.shared_state(VtScans::default)?;
    let mut inner = scans
        .inner
        .lock()
        .map_err(|_| "VirusTotal scan registry lock is poisoned".to_owned())?;
    if let Some(outcome) = inner.running.get(id) {
        return Ok(outcome.cancel());
    }
    inner.expire();
    if let Some((_, outcome, _)) = inner.ended.iter().find(|(ended, _, _)| ended == id) {
        return Ok(outcome.cancel());
    }
    if !inner.deferred.iter().any(|(pending, _)| pending == id) {
        if inner.deferred.len() >= SCAN_MEMORY_LIMIT {
            inner.deferred.remove(0);
        }
        inner.deferred.push((id.to_owned(), Instant::now()));
    }
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VTScanStatus {
    Clean,
    Detected,
    Error,
    Pending,
    RateLimited,
    NotFound,
    FileTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VTDetection {
    pub engine_name: String,
    pub category: String,
    pub result: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VTScanResult {
    pub status: VTScanStatus,
    pub file_path: String,
    pub sha256: String,
    pub detections: u64,
    pub total_engines: u64,
    pub detection_details: Vec<VTDetection>,
    pub scan_date: Option<String>,
    pub permalink: Option<String>,
    pub error_message: Option<String>,
    pub duration: f64,
}

impl VTScanResult {
    fn empty(
        status: VTScanStatus,
        file_path: impl Into<String>,
        sha256: impl Into<String>,
    ) -> Self {
        Self {
            status,
            file_path: file_path.into(),
            sha256: sha256.into(),
            detections: 0,
            total_engines: 0,
            detection_details: Vec::new(),
            scan_date: None,
            permalink: None,
            error_message: None,
            duration: 0.0,
        }
    }

    pub fn is_clean(&self) -> bool {
        self.status == VTScanStatus::Clean
    }

    pub fn has_threats(&self) -> bool {
        self.status == VTScanStatus::Detected
    }

    pub fn is_error(&self) -> bool {
        matches!(
            self.status,
            VTScanStatus::Error | VTScanStatus::RateLimited | VTScanStatus::FileTooLarge
        )
    }

    fn error(
        file_path: impl Into<String>,
        sha256: impl Into<String>,
        message: &'static str,
    ) -> Self {
        let mut result = Self::empty(VTScanStatus::Error, file_path, sha256);
        result.error_message = Some(message.into());
        result
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl FileIdentity {
    fn from_file(file: &File) -> Result<Self, TransportError> {
        let metadata = file.metadata().map_err(|_| TransportError::Other)?;
        if !metadata.file_type().is_file() {
            return Err(TransportError::Other);
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

#[derive(Debug, Clone)]
struct PinnedFile {
    file: Arc<Mutex<File>>,
    identity: FileIdentity,
    path: PathBuf,
    filename: String,
}

impl PinnedFile {
    fn open(path: &Path) -> Result<Self, &'static str> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    "File not found"
                } else {
                    "Cannot access file"
                }
            })?;
        let identity = FileIdentity::from_file(&file).map_err(|_| "Path is not a regular file")?;
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file")
            .to_owned();
        Ok(Self {
            file: Arc::new(Mutex::new(file)),
            identity,
            path: path.to_owned(),
            filename,
        })
    }

    fn path_unchanged(&self) -> bool {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&self.path)
            .ok()
            .and_then(|file| FileIdentity::from_file(&file).ok())
            .is_some_and(|identity| identity == self.identity)
    }

    fn unchanged(&self) -> bool {
        self.file
            .lock()
            .ok()
            .and_then(|file| FileIdentity::from_file(&file).ok())
            .is_some_and(|identity| identity == self.identity)
            && self.path_unchanged()
    }

    fn snapshot(
        &self,
        directory: &Path,
        expected_sha256: &str,
        cancelled: &AtomicBool,
    ) -> Result<File, &'static str> {
        if cancelled.load(Ordering::Relaxed) {
            return Err("Scan cancelled");
        }
        if !self.unchanged() {
            return Err("File changed before upload");
        }
        std::fs::create_dir_all(directory).map_err(snapshot_io_error)?;
        let mut snapshot = tempfile::tempfile_in(directory).map_err(snapshot_io_error)?;
        // Require an unlinked file and set its permissions before writing any private bytes.
        if snapshot.metadata().map_err(snapshot_io_error)?.nlink() != 0 {
            return Err("Cannot prepare the private upload copy.");
        }
        snapshot
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(snapshot_io_error)?;
        {
            let mut source = self.file.lock().map_err(|_| "Cannot read file")?;
            source
                .seek(SeekFrom::Start(0))
                .map_err(|_| "Cannot read file")?;
            copy_confirmed_file(
                &mut *source,
                &mut snapshot,
                self.identity.size,
                expected_sha256,
                cancelled,
            )?;
        }
        if !self.unchanged() {
            return Err("File changed before upload");
        }
        // Some filesystems report space or quota exhaustion only on writeback.
        snapshot.sync_data().map_err(snapshot_io_error)?;
        Ok(snapshot)
    }

    fn calculate_sha256(&self, cancelled: &AtomicBool) -> AppResult<String> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| "Cannot read file".to_owned())?;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| "Cannot read file".to_owned())?;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 8192];
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err("Scan cancelled".into());
            }
            let count = file.read(&mut buffer).map_err(|_| "Cannot read file")?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        Ok(hex::encode(digest.finalize()))
    }
}

#[derive(Debug, Clone)]
pub enum HttpBody {
    Empty,
    File {
        upload: UploadBody,
        filename: String,
    },
}

fn snapshot_io_error(error: io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => "Not enough disk space for the private upload copy.",
        _ => "Cannot prepare the private upload copy.",
    }
}

fn copy_confirmed_file(
    source: &mut impl Read,
    snapshot: &mut impl Write,
    length: u64,
    expected_sha256: &str,
    cancelled: &AtomicBool,
) -> Result<(), &'static str> {
    let mut source = source.take(length + 1);
    let mut remaining = length;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err("Scan cancelled");
        }
        let count = source.read(&mut buffer).map_err(|_| "Cannot read file")?;
        if cancelled.load(Ordering::Relaxed) {
            return Err("Scan cancelled");
        }
        if count == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(count as u64)
            .ok_or("File changed before upload")?;
        let bytes = &buffer[..count];
        snapshot.write_all(bytes).map_err(snapshot_io_error)?;
        digest.update(bytes);
    }
    if remaining != 0 || !hex::encode(digest.finalize()).eq_ignore_ascii_case(expected_sha256) {
        return Err("File changed before upload");
    }
    Ok(())
}

/// A private copy of the exact approved file bytes.
#[derive(Debug, Clone)]
pub struct UploadBody {
    file: Arc<File>,
    length: u64,
    cancelled: Arc<AtomicBool>,
}

impl UploadBody {
    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// A retry uses its own offset and reads the same confirmed bytes from the beginning.
    pub fn reader(&self) -> impl Read + Send + 'static {
        UploadReader {
            upload: self.clone(),
            offset: 0,
        }
    }
}

struct UploadReader {
    upload: UploadBody,
    offset: u64,
}

impl UploadReader {
    fn check_cancelled(&self) -> io::Result<()> {
        if self.upload.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::other("Scan cancelled"));
        }
        Ok(())
    }
}

impl Read for UploadReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check_cancelled()?;
        let count = self.upload.file.read_at(buffer, self.offset)?;
        self.check_cancelled()?;
        self.offset += count as u64;
        Ok(count)
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub timeout: Duration,
    pub body: HttpBody,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Connection,
    /// The configured proxy uses a protocol the client cannot speak.
    ProxyUnsupported,
    Other,
}

/// Kept deliberately narrow so tests can assert real HTTP protocol decisions
/// without touching a keyring or network account.
pub trait HttpTransport: Send + Sync {
    /// Settles slow work before a request, such as the proxy lookup, so the
    /// caller can check cancellation again right before anything is sent.
    fn prepare(&self, _url: &str, _limit: Duration) -> Result<(), TransportError> {
        Ok(())
    }

    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

struct ReqwestTransport {
    api_key: HeaderValue,
    /// Requests to any other scheme, host or port are refused before the key is attached.
    origin: String,
    /// HTTPS_PROXY or ALL_PROXY is set; reqwest then routes every request itself.
    environment_proxy: bool,
    /// Desktop proxy decision per scheme, host and port.
    routes: Mutex<HashMap<String, ProxyRoute>>,
    /// One client per route: `None` connects directly or uses the environment.
    clients: Mutex<HashMap<Option<String>, Client>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyRoute {
    Direct,
    Http(String),
    /// The desktop asks for a proxy this client cannot speak; never fall back to direct.
    Unsupported,
}

impl ReqwestTransport {
    fn new(api_key: &str) -> AppResult<Self> {
        let api_key = HeaderValue::from_str(api_key).map_err(|_| "Invalid API key")?;
        let transport = Self {
            api_key,
            origin: VT_ORIGIN.to_owned(),
            environment_proxy: environment_proxy_configured(),
            routes: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
        };
        transport
            .client(None)
            .map_err(|_| "Unable to initialize VirusTotal connection")?;
        Ok(transport)
    }

    // reqwest applies HTTPS_PROXY, ALL_PROXY and NO_PROXY itself. Without them, follow
    // the desktop proxy (GNOME settings, or the proxy portal inside Flatpak).
    // TLS still ends at VirusTotal and only trusts the bundled web roots, so a proxy
    // tunnels the API key but cannot read it.
    fn client_for(&self, url: &str, limit: Duration) -> Result<Client, TransportError> {
        if self.environment_proxy {
            return self.client(None);
        }
        let origin = reqwest::Url::parse(url)
            .map(|url| url.origin().ascii_serialization())
            .map_err(|_| TransportError::Other)?;
        let cached = self
            .routes
            .lock()
            .map_err(|_| TransportError::Other)?
            .get(&origin)
            .cloned();
        let route = match cached {
            Some(route) => route,
            None => {
                let route = desktop_route(url, limit.min(PROXY_LOOKUP_TIMEOUT))?;
                self.routes
                    .lock()
                    .map_err(|_| TransportError::Other)?
                    .insert(origin, route.clone());
                route
            }
        };
        match route {
            ProxyRoute::Direct => self.client(None),
            ProxyRoute::Http(proxy) => self.client(Some(proxy)),
            ProxyRoute::Unsupported => Err(TransportError::ProxyUnsupported),
        }
    }

    fn client(&self, proxy: Option<String>) -> Result<Client, TransportError> {
        let mut clients = self.clients.lock().map_err(|_| TransportError::Other)?;
        if let Some(client) = clients.get(&proxy) {
            return Ok(client.clone());
        }
        // A redirect would keep the API key and skip the proxy decision for its
        // target, and VirusTotal does not redirect API calls.
        let mut builder = Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none());
        if let Some(proxy) = &proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| TransportError::Other)?);
        } else if !self.environment_proxy {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|_| TransportError::Other)?;
        clients.insert(proxy, client.clone());
        Ok(client)
    }
}

/// The variables reqwest reads for HTTPS requests.
fn environment_proxy_configured() -> bool {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Asks the desktop proxy resolver on a helper thread, so a stuck PAC script or
/// portal call ends after `limit` (the request timeout, itself capped by the scan
/// deadline). A failed or late answer is a connection failure, never a direct
/// connection.
fn desktop_route(url: &str, limit: Duration) -> Result<ProxyRoute, TransportError> {
    let cancellable = gio::Cancellable::new();
    let (sender, receiver) = std::sync::mpsc::channel();
    let url = url.to_owned();
    let worker_cancellable = cancellable.clone();
    thread::Builder::new()
        .name("clamui-proxy-lookup".into())
        .spawn(move || {
            use gio::prelude::ProxyResolverExt;
            let resolver = gio::ProxyResolver::default();
            let answer = if resolver.is_supported() {
                resolver
                    .lookup(&url, Some(&worker_cancellable))
                    .map(|uris| uris.iter().map(ToString::to_string).collect())
                    .map_err(|_| ())
            } else {
                Ok(Vec::new())
            };
            let _ = sender.send(answer);
        })
        .map_err(|_| TransportError::Other)?;
    match receiver.recv_timeout(limit) {
        Ok(Ok(uris)) => Ok(proxy_route(uris.iter().map(String::as_str))),
        Ok(Err(())) => Err(TransportError::Connection),
        Err(_) => {
            gio::prelude::CancellableExt::cancel(&cancellable);
            Err(TransportError::Connection)
        }
    }
}

/// Reads a resolver answer in its order of preference: the first `direct://` or
/// HTTP(S) entry wins. SOCKS entries are skipped because the client has no SOCKS
/// support; an answer with no usable entry must not silently go direct.
fn proxy_route<'a>(uris: impl IntoIterator<Item = &'a str>) -> ProxyRoute {
    let mut any = false;
    for uri in uris {
        any = true;
        let Some((scheme, _)) = uri.split_once("://") else {
            continue;
        };
        if scheme.eq_ignore_ascii_case("direct") {
            return ProxyRoute::Direct;
        }
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            return ProxyRoute::Http(uri.to_owned());
        }
    }
    if any {
        ProxyRoute::Unsupported
    } else {
        ProxyRoute::Direct
    }
}

fn classify_transport_error(error: reqwest::Error, method: HttpMethod) -> TransportError {
    if error.is_timeout() {
        TransportError::Timeout
    } else if error.is_connect()
        || (method == HttpMethod::Get
            && (error.is_request() || error.is_body() || error.is_decode()))
    {
        TransportError::Connection
    } else {
        TransportError::Other
    }
}

impl HttpTransport for ReqwestTransport {
    fn prepare(&self, url: &str, limit: Duration) -> Result<(), TransportError> {
        self.client_for(url, limit).map(|_| ())
    }

    fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let started = Instant::now();
        if url_origin(&request.url).as_deref() != Some(self.origin.as_str()) {
            return Err(TransportError::Other);
        }
        let client = self.client_for(&request.url, request.timeout)?;
        // The proxy lookup spends part of the request's time budget.
        let timeout = request
            .timeout
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or(TransportError::Timeout)?;
        let builder = match request.method {
            HttpMethod::Get => client.get(&request.url),
            HttpMethod::Post => client.post(&request.url),
        }
        .timeout(timeout)
        .header("x-apikey", self.api_key.clone());

        let builder = match request.body {
            HttpBody::Empty => builder,
            HttpBody::File { upload, filename } => {
                let part = multipart::Part::reader_with_length(upload.reader(), upload.len())
                    .file_name(filename);
                builder.multipart(multipart::Form::new().part("file", part))
            }
        };

        let classify = |error| classify_transport_error(error, request.method);
        let response = builder.send().map_err(classify)?;
        let status = response.status().as_u16();
        let body = if status == 200 {
            response.bytes().map_err(classify)?.to_vec()
        } else {
            // Callers only use the status on failure, even if its body is incomplete.
            Vec::new()
        };
        Ok(HttpResponse { status, body })
    }
}

/// Coarse stage of a running VirusTotal scan, reported so the UI can show
/// what the scan is waiting for and offer cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VTScanPhase {
    Hashing,
    Lookup,
    RateLimit,
    Uploading,
    Analyzing,
}

type ProgressCallback = dyn Fn(VTScanPhase) + Send + Sync;

pub struct VirusTotalClient {
    base_url: String,
    transport: Arc<dyn HttpTransport>,
    limiter: Arc<RateLimiter>,
    limits: VtRateLimits,
    daily_quota_file: Option<PathBuf>,
    progress: Option<Box<ProgressCallback>>,
    phase: Mutex<Option<VTScanPhase>>,
}

impl VirusTotalClient {
    pub fn new(api_key: &str) -> AppResult<Self> {
        Self::with_limiter(
            api_key,
            VT_API_BASE,
            Arc::new(ReqwestTransport::new(api_key)?),
            Arc::new(RateLimiter::new()),
        )
    }

    fn new_for_context(ctx: &Context, api_key: &str) -> AppResult<Self> {
        let state = ctx.shared_state(VtRateState::new)?;
        let limits = VtRateLimits::from_settings(&ctx.settings()?);
        Ok(Self::with_limiter(
            api_key,
            VT_API_BASE,
            Arc::new(ReqwestTransport::new(api_key)?),
            Arc::clone(&state.limiter),
        )?
        .with_rate_limits(limits, Some(ctx.paths.data_dir.join(DAILY_QUOTA_FILE))))
    }

    pub fn with_transport(
        api_key: &str,
        base_url: impl Into<String>,
        transport: Arc<dyn HttpTransport>,
    ) -> AppResult<Self> {
        Self::with_limiter(api_key, base_url, transport, Arc::new(RateLimiter::new()))
    }

    fn with_limiter(
        api_key: &str,
        base_url: impl Into<String>,
        transport: Arc<dyn HttpTransport>,
        limiter: Arc<RateLimiter>,
    ) -> AppResult<Self> {
        if api_key.is_empty() {
            return Err("API key not configured".into());
        }
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            transport,
            limiter,
            limits: VtRateLimits::FREE_TIER,
            daily_quota_file: None,
            progress: None,
            phase: Mutex::new(None),
        })
    }

    /// Replaces the free-tier request budget. With `daily_quota_file` the daily
    /// count is kept on disk, so it survives restarts and is shared between
    /// processes; without it the count lives only in this process.
    pub fn with_rate_limits(
        mut self,
        limits: VtRateLimits,
        daily_quota_file: Option<PathBuf>,
    ) -> Self {
        self.limits = limits;
        self.daily_quota_file = daily_quota_file;
        self
    }

    /// Reports each phase change of `scan_file`. A wait for the shared rate
    /// limit is reported as `RateLimit`, followed by the phase it interrupted.
    pub fn with_progress(mut self, progress: impl Fn(VTScanPhase) + Send + Sync + 'static) -> Self {
        self.progress = Some(Box::new(progress));
        self
    }

    fn report(&self, phase: VTScanPhase) {
        if let Ok(mut current) = self.phase.lock() {
            *current = Some(phase);
        }
        if let Some(progress) = &self.progress {
            progress(phase);
        }
    }

    fn report_rate_limit(&self, waiting: bool) {
        let Some(progress) = &self.progress else {
            return;
        };
        if waiting {
            progress(VTScanPhase::RateLimit);
        } else if let Some(phase) = self.phase.lock().ok().and_then(|current| *current) {
            progress(phase);
        }
    }

    pub fn calculate_sha256(path: &Path, cancelled: &AtomicBool) -> AppResult<String> {
        PinnedFile::open(path)
            .map_err(str::to_owned)?
            .calculate_sha256(cancelled)
    }

    /// Look up the file's hash without uploading its contents.
    pub fn scan_file(&self, file_path: &str, cancelled: &AtomicBool) -> VTScanResult {
        self.scan_file_with_policy(file_path, UploadPolicy::LookupOnly, cancelled)
    }

    /// Permit upload after a lookup miss. An expected hash binds consent to the reviewed file.
    pub fn scan_file_with_upload(
        &self,
        file_path: &str,
        expected_sha256: &str,
        cancelled: &Arc<AtomicBool>,
    ) -> VTScanResult {
        self.scan_file_with_policy(
            file_path,
            UploadPolicy::Allowed {
                expected_sha256,
                cancelled,
            },
            cancelled,
        )
    }

    fn scan_file_with_policy(
        &self,
        file_path: &str,
        upload: UploadPolicy<'_>,
        cancelled: &AtomicBool,
    ) -> VTScanResult {
        let started = Instant::now();
        let mut result = match path_from_wire(file_path) {
            Ok(path) => self.scan_file_inner(&path, file_path, upload, cancelled),
            Err(_) => VTScanResult::error(file_path, "", "Invalid file path"),
        };
        result.duration = started.elapsed().as_secs_f64();
        result
    }

    fn scan_file_inner(
        &self,
        path: &Path,
        file_path: &str,
        upload: UploadPolicy<'_>,
        cancelled: &AtomicBool,
    ) -> VTScanResult {
        if cancelled.load(Ordering::Relaxed) {
            return VTScanResult::error(file_path, "", "Scan cancelled");
        }
        let file = match PinnedFile::open(path) {
            Ok(file) => file,
            Err(message) => return VTScanResult::error(file_path, "", message),
        };
        let size = file.identity.size;
        if size > VT_MAX_FILE_SIZE {
            let mut result = VTScanResult::empty(VTScanStatus::FileTooLarge, file_path, "");
            result.error_message = Some(format!(
                "File too large ({:.1}MB). Maximum size is 650MB",
                size as f64 / (1024.0 * 1024.0)
            ));
            return result;
        }
        if size == 0 {
            return VTScanResult::error(file_path, "", "Cannot scan empty files");
        }

        self.report(VTScanPhase::Hashing);
        let sha256 = match file.calculate_sha256(cancelled) {
            Ok(sha256) if file.unchanged() => sha256,
            Ok(_) => return VTScanResult::error(file_path, "", "File changed while hashing"),
            Err(message) => {
                return VTScanResult::error(
                    file_path,
                    "",
                    if message == "Scan cancelled" {
                        "Scan cancelled"
                    } else {
                        "Cannot read file"
                    },
                )
            }
        };
        if let UploadPolicy::Allowed {
            expected_sha256, ..
        } = upload
        {
            if !sha256.eq_ignore_ascii_case(expected_sha256) {
                return VTScanResult::error(file_path, &sha256, "File changed before upload");
            }
        }

        self.report(VTScanPhase::Lookup);
        let mut result = self.check_file_hash(&sha256, cancelled);
        if let UploadPolicy::Allowed { cancelled, .. } = upload {
            if result.status == VTScanStatus::NotFound {
                self.report(VTScanPhase::Uploading);
                return self.upload_file(&file, file_path, &sha256, cancelled);
            }
        }
        result.file_path = file_path.into();
        result
    }

    fn check_file_hash(&self, sha256: &str, cancelled: &AtomicBool) -> VTScanResult {
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: format!("{}/files/{sha256}", self.base_url),
            timeout: VT_REQUEST_TIMEOUT,
            body: HttpBody::Empty,
        };
        match self.request(request, cancelled) {
            Err(failure) => request_failure_result("", sha256, failure),
            Ok(response) if response.status == 404 => {
                VTScanResult::empty(VTScanStatus::NotFound, "", sha256)
            }
            Ok(response) if response.status != 200 => {
                VTScanResult::error("", sha256, "API request failed")
            }
            Ok(response) => match serde_json::from_slice(&response.body) {
                Ok(value) => self.parse_file_report(&value, sha256),
                Err(_) => VTScanResult::error("", sha256, "Invalid JSON response from API"),
            },
        }
    }

    fn upload_file(
        &self,
        file: &PinnedFile,
        file_path: &str,
        sha256: &str,
        cancelled: &Arc<AtomicBool>,
    ) -> VTScanResult {
        let length = file.identity.size;
        let directory = glib::user_cache_dir().join("clamui");
        let snapshot = match file.snapshot(&directory, sha256, cancelled) {
            Ok(snapshot) => snapshot,
            Err(error) => return VTScanResult::error(file_path, sha256, error),
        };
        let upload_url = if length <= VT_DIRECT_UPLOAD_MAX {
            format!("{}/files", self.base_url)
        } else {
            let request = HttpRequest {
                method: HttpMethod::Get,
                url: format!("{}/files/upload_url", self.base_url),
                timeout: VT_REQUEST_TIMEOUT,
                body: HttpBody::Empty,
            };
            let response = match self.request(request, cancelled) {
                Ok(response) => response,
                Err(failure) => return request_failure_result(file_path, sha256, failure),
            };
            if response.status != 200 {
                return VTScanResult::error(
                    file_path,
                    sha256,
                    "Failed to obtain upload URL for large file",
                );
            }
            match serde_json::from_slice::<Value>(&response.body)
                .ok()
                .and_then(|value| value.get("data").and_then(Value::as_str).map(str::to_owned))
            {
                Some(url) if Self::is_upload_url(&url) => url,
                _ => {
                    return VTScanResult::error(
                        file_path,
                        sha256,
                        "Failed to obtain upload URL for large file",
                    )
                }
            }
        };

        let upload = UploadBody {
            file: Arc::new(snapshot),
            length,
            cancelled: Arc::clone(cancelled),
        };
        let request = HttpRequest {
            method: HttpMethod::Post,
            url: upload_url,
            timeout: VT_UPLOAD_TIMEOUT,
            body: HttpBody::File {
                upload,
                filename: file.filename.clone(),
            },
        };
        let response = match self.request(request, cancelled) {
            Ok(response) => response,
            Err(failure) => return request_failure_result(file_path, sha256, failure),
        };
        if response.status != 200 {
            return VTScanResult::error(file_path, sha256, "Upload failed");
        }
        let analysis_id = serde_json::from_slice::<Value>(&response.body)
            .ok()
            .and_then(|value| value.get("data")?.get("id")?.as_str().map(str::to_owned));
        self.report(VTScanPhase::Analyzing);
        match analysis_id {
            Some(analysis_id) => self.poll_analysis(
                &analysis_id,
                file_path,
                sha256,
                cancelled,
                Instant::now() + ANALYSIS_MAX_WAIT,
            ),
            None => VTScanResult::error(
                file_path,
                sha256,
                "Upload response is missing an analysis ID",
            ),
        }
    }

    fn poll_analysis(
        &self,
        analysis_id: &str,
        file_path: &str,
        sha256: &str,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> VTScanResult {
        loop {
            let request = HttpRequest {
                method: HttpMethod::Get,
                url: format!("{}/analyses/{analysis_id}", self.base_url),
                timeout: VT_REQUEST_TIMEOUT,
                body: HttpBody::Empty,
            };
            let response = match self.request_with_deadline(request, cancelled, Some(deadline)) {
                Ok(response) if response.status == 200 => response,
                Ok(response) if (500..600).contains(&response.status) => {
                    return pending_upload(file_path, sha256);
                }
                Ok(_) => {
                    return VTScanResult::error(
                        file_path,
                        sha256,
                        "Could not retrieve the VirusTotal analysis",
                    )
                }
                Err(
                    RequestFailure::Deadline
                    | RequestFailure::Timeout
                    | RequestFailure::Connection
                    | RequestFailure::RateLimited
                    | RequestFailure::DailyLimit,
                ) => return pending_upload(file_path, sha256),
                Err(failure) => return request_failure_result(file_path, sha256, failure),
            };
            let value = serde_json::from_slice::<Value>(&response.body).ok();
            let attributes = value
                .as_ref()
                .and_then(|value| value.get("data")?.get("attributes"));
            match attributes.and_then(|attributes| attributes.get("status")?.as_str()) {
                Some("completed") => {
                    let mut result = Self::parse_report(attributes, ReportKind::Analysis, sha256);
                    result.file_path = file_path.into();
                    return result;
                }
                Some("queued" | "in-progress") => {}
                _ => {
                    return VTScanResult::error(
                        file_path,
                        sha256,
                        "Invalid VirusTotal analysis response",
                    )
                }
            }
            match wait_with_deadline(ANALYSIS_POLL_INTERVAL, cancelled, Some(deadline)) {
                Ok(()) => {}
                Err(RequestFailure::Deadline) => return pending_upload(file_path, sha256),
                Err(failure) => return request_failure_result(file_path, sha256, failure),
            }
        }
    }

    fn parse_file_report(&self, value: &Value, sha256: &str) -> VTScanResult {
        let attributes = value.get("data").and_then(|data| data.get("attributes"));
        Self::parse_report(attributes, ReportKind::File, sha256)
    }

    fn parse_report(attributes: Option<&Value>, kind: ReportKind, sha256: &str) -> VTScanResult {
        let (stats_key, results_key, date_key) = match kind {
            ReportKind::File => (
                "last_analysis_stats",
                "last_analysis_results",
                "last_analysis_date",
            ),
            ReportKind::Analysis => ("stats", "results", "date"),
        };
        let Some(attributes) = attributes else {
            return VTScanResult::error(
                "",
                sha256,
                "Malformed response: missing report attributes",
            );
        };
        let stats = match attributes.get(stats_key) {
            Some(stats) => match stats.as_object() {
                Some(stats) => Some(stats),
                None => {
                    return VTScanResult::error(
                        "",
                        sha256,
                        "VirusTotal report is missing scan statistics",
                    )
                }
            },
            None => None,
        };
        let count = |key| {
            stats
                .and_then(|stats| stats.get(key))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        let detections = u64::saturating_add(count("malicious"), count("suspicious"));
        // Only engines that produced a verdict count; type-unsupported, timeout and
        // failure entries did not scan the file (matches the VirusTotal web page).
        let total_engines = ["malicious", "suspicious", "undetected", "harmless"]
            .into_iter()
            .map(count)
            .fold(0, u64::saturating_add);
        let status = if detections > 0 {
            VTScanStatus::Detected
        } else if count("harmless") > 0 || count("undetected") > 0 {
            VTScanStatus::Clean
        } else if matches!(kind, ReportKind::File) {
            VTScanStatus::Pending
        } else {
            return VTScanResult::error(
                "",
                sha256,
                "No VirusTotal engine returned a usable result.",
            );
        };
        let detection_details = attributes
            .get(results_key)
            .and_then(Value::as_object)
            .map(|results| {
                results
                    .iter()
                    .filter_map(|(engine_name, detail)| {
                        let category = detail.get("category")?.as_str()?;
                        (category == "malicious" || category == "suspicious").then(|| VTDetection {
                            engine_name: engine_name.clone(),
                            category: category.into(),
                            result: detail
                                .get("result")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        VTScanResult {
            status,
            file_path: String::new(),
            sha256: sha256.into(),
            detections,
            total_engines,
            detection_details,
            scan_date: attributes
                .get(date_key)
                .and_then(Value::as_i64)
                .and_then(unix_timestamp_iso8601),
            permalink: Some(report_permalink(sha256)),
            error_message: None,
            duration: 0.0,
        }
    }

    /// The one-time upload URL comes from the API response and receives the key and
    /// the file, so it must stay on the VirusTotal origin, carry no credentials, query
    /// or fragment, and point at the upload path.
    fn is_upload_url(raw: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(raw) else {
            return false;
        };
        url_origin(raw).as_deref() == Some(VT_ORIGIN)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path().starts_with(VT_UPLOAD_PATH_PREFIX)
            && url.path().len() > VT_UPLOAD_PATH_PREFIX.len()
    }

    fn request(
        &self,
        request: HttpRequest,
        cancelled: &AtomicBool,
    ) -> Result<HttpResponse, RequestFailure> {
        self.request_with_deadline(request, cancelled, None)
    }

    fn request_with_deadline(
        &self,
        request: HttpRequest,
        cancelled: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<HttpResponse, RequestFailure> {
        for attempt in 0..VT_MAX_RETRIES {
            let mut attempt_request = request.clone();
            // Settle the proxy route first: a failed lookup never reaches VirusTotal, so it
            // must not spend a minute slot or a unit of the daily quota.
            let response = match self.transport.prepare(
                &request.url,
                request.timeout.min(remaining_time(cancelled, deadline)?),
            ) {
                Ok(()) => {
                    // Every attempt past this point can reach VirusTotal and count against the
                    // key's quota.
                    self.wait_for_rate_limit(cancelled, deadline)?;
                    attempt_request.timeout =
                        request.timeout.min(remaining_time(cancelled, deadline)?);
                    self.transport.execute(attempt_request)
                }
                Err(error) => Err(error),
            };
            // Keep a response that already arrived: a verdict received right at the deadline,
            // or an upload VirusTotal accepted while the user cancelled, must not be hidden.
            if response.is_err() {
                remaining_time(cancelled, deadline)?;
            }
            match response {
                Ok(response) if response.status == 429 => return Err(RequestFailure::RateLimited),
                Ok(response) if response.status == 401 => {
                    return Err(RequestFailure::Authentication)
                }
                Ok(response) if response.status == 403 => return Err(RequestFailure::Permission),
                Ok(response) => return Ok(response),
                Err(TransportError::Timeout) if attempt + 1 == VT_MAX_RETRIES => {
                    return Err(RequestFailure::Timeout);
                }
                Err(TransportError::Connection) if attempt + 1 == VT_MAX_RETRIES => {
                    return Err(RequestFailure::Connection);
                }
                Err(TransportError::Other) => return Err(RequestFailure::Other),
                Err(TransportError::ProxyUnsupported) => {
                    return Err(RequestFailure::ProxyUnsupported)
                }
                Err(TransportError::Timeout | TransportError::Connection) => {
                    let delay = VT_RETRY_BASE_DELAY.saturating_mul(1u32 << attempt);
                    wait_with_deadline(delay, cancelled, deadline)?;
                }
            }
        }
        Err(RequestFailure::Other)
    }

    fn wait_for_rate_limit(
        &self,
        cancelled: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<(), RequestFailure> {
        let mut waited = false;
        loop {
            remaining_time(cancelled, deadline)?;
            // An exhausted day fails at once instead of waiting for the minute window.
            if !self.daily_budget(false, cancelled, deadline)? {
                return Err(RequestFailure::DailyLimit);
            }
            let slot: Result<Instant, Duration> = {
                let mut history = self
                    .limiter
                    .history
                    .lock()
                    .map_err(|_| RequestFailure::Other)?;
                let now = Instant::now();
                history
                    .minute_requests
                    .retain(|timestamp| now.duration_since(*timestamp) < VT_RATE_LIMIT_WINDOW);
                if self.limits.per_minute == 0
                    || history.minute_requests.len() < self.limits.per_minute
                {
                    let pending = now + PENDING_SLOT_HOLD;
                    history.minute_requests.push(pending);
                    Ok(pending)
                } else {
                    let oldest = history.minute_requests.iter().min().copied();
                    Err(oldest.map_or(Duration::ZERO, |oldest| {
                        VT_RATE_LIMIT_WINDOW.saturating_sub(now.duration_since(oldest))
                    }))
                }
            };
            match slot {
                Ok(slot) => {
                    // The quota file is locked outside the in-process mutex, so other
                    // scans, cancellation and deadlines are not held up by another process.
                    let daily = self.daily_budget(true, cancelled, deadline);
                    if !matches!(daily, Ok(true)) {
                        self.release_minute_slot(slot, None);
                    }
                    if !daily? {
                        return Err(RequestFailure::DailyLimit);
                    }
                    // The minute window starts when the request is sent.
                    self.release_minute_slot(slot, Some(Instant::now()));
                    if waited {
                        self.report_rate_limit(false);
                    }
                    return Ok(());
                }
                Err(wait) => {
                    if !waited {
                        waited = true;
                        self.report_rate_limit(true);
                    }
                    wait_with_deadline(wait.min(Duration::from_secs(5)), cancelled, deadline)?;
                }
            }
        }
    }

    /// Drops a pending minute slot, or with `sent` turns it into a sent request.
    fn release_minute_slot(&self, slot: Instant, sent: Option<Instant>) {
        if let Ok(mut history) = self.limiter.history.lock() {
            if let Some(index) = history.minute_requests.iter().rposition(|t| *t == slot) {
                match sent {
                    Some(sent) => history.minute_requests[index] = sent,
                    None => {
                        history.minute_requests.remove(index);
                    }
                }
            }
        }
    }

    /// Checks the daily budget and, with `reserve`, counts one request against
    /// it. The on-disk count is authoritative; the in-memory one is the
    /// fallback when the quota file cannot be used.
    fn daily_budget(
        &self,
        reserve: bool,
        cancelled: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<bool, RequestFailure> {
        let on_disk = match &self.daily_quota_file {
            Some(path) => match daily_quota(
                path,
                self.limits.per_day,
                SystemTime::now(),
                reserve,
                &|| remaining_time(cancelled, deadline).map(|_| ()),
            ) {
                Ok(allowed) => Some(allowed),
                Err(QuotaError::Aborted(failure)) => return Err(failure),
                Err(QuotaError::Unavailable) => None,
            },
            None => None,
        };
        let mut history = self
            .limiter
            .history
            .lock()
            .map_err(|_| RequestFailure::Other)?;
        let now = Instant::now();
        history
            .daily_requests
            .retain(|timestamp| now.duration_since(*timestamp) < VT_DAILY_RATE_LIMIT_WINDOW);
        let allowed = on_disk.unwrap_or_else(|| {
            self.limits.per_day == 0 || history.daily_requests.len() < self.limits.per_day
        });
        if allowed && reserve {
            history.daily_requests.push(now);
        }
        Ok(allowed)
    }
}

/// Requests per wall-clock minute (Unix minute, count) within the last day.
#[derive(Default, Serialize, Deserialize)]
struct DailyQuota {
    minutes: Vec<(u64, u64)>,
}

#[derive(Debug)]
enum QuotaError {
    /// The scan was cancelled or ran out of time while waiting for the lock.
    Aborted(RequestFailure),
    /// The quota file cannot be used; the caller falls back to memory.
    Unavailable,
}

/// Reads the shared daily count under a file lock and, with `reserve`,
/// records one request if the budget allows it. Returns whether it does.
/// Minute buckets keep the file small for any limit; a request expires up to
/// one minute early, which is well within VirusTotal's own accounting.
/// A missing or unparsable file starts empty; any other read error leaves the
/// file untouched. A check without `reserve` reads without the lock, since the
/// file is only ever replaced whole, so it never waits for another process.
fn daily_quota(
    path: &Path,
    per_day: usize,
    now: SystemTime,
    reserve: bool,
    proceed: &dyn Fn() -> Result<(), RequestFailure>,
) -> Result<bool, QuotaError> {
    let directory = path.parent().ok_or(QuotaError::Unavailable)?;
    if !reserve {
        return quota_allows(path, per_day, now, false);
    }
    std::fs::create_dir_all(directory).map_err(|_| QuotaError::Unavailable)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(directory.join(DAILY_QUOTA_LOCK_FILE))
        .map_err(|_| QuotaError::Unavailable)?;
    let contended = fs2::lock_contended_error().raw_os_error();
    loop {
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => break,
            Err(error) if error.raw_os_error() == contended => {
                proceed().map_err(QuotaError::Aborted)?;
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(QuotaError::Unavailable),
        }
    }
    let result = proceed()
        .map_err(QuotaError::Aborted)
        .and_then(|()| quota_allows(path, per_day, now, true));
    let _ = fs2::FileExt::unlock(&lock);
    result
}

/// Counts the requests in the quota file and, with `reserve`, records one if
/// the budget allows it. Writing needs the caller to hold the quota lock.
fn quota_allows(
    path: &Path,
    per_day: usize,
    now: SystemTime,
    reserve: bool,
) -> Result<bool, QuotaError> {
    let minute = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| QuotaError::Unavailable)?
        .as_secs()
        / 60;
    let window = VT_DAILY_RATE_LIMIT_WINDOW.as_secs() / 60;
    let mut quota = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<DailyQuota>(&bytes).unwrap_or_default(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => DailyQuota::default(),
        Err(_) => return Err(QuotaError::Unavailable),
    };
    // A clock that moved backwards must not keep old requests forever.
    quota
        .minutes
        .retain(|(start, _)| minute.abs_diff(*start) < window);
    let used = quota
        .minutes
        .iter()
        .fold(0u64, |total, (_, count)| total.saturating_add(*count));
    if per_day != 0 && used >= per_day as u64 {
        return Ok(false);
    }
    if reserve {
        match quota.minutes.iter_mut().find(|(start, _)| *start == minute) {
            Some((_, count)) => *count = count.saturating_add(1),
            None => quota.minutes.push((minute, 1)),
        }
        let bytes = serde_json::to_vec(&quota).map_err(|_| QuotaError::Unavailable)?;
        crate::common::atomic_write(path, &bytes, 0o600).map_err(|_| QuotaError::Unavailable)?;
    }
    Ok(true)
}

enum UploadPolicy<'a> {
    LookupOnly,
    Allowed {
        expected_sha256: &'a str,
        cancelled: &'a Arc<AtomicBool>,
    },
}

enum ReportKind {
    File,
    Analysis,
}

#[derive(Debug, Clone, Copy)]
enum RequestFailure {
    Cancelled,
    Deadline,
    RateLimited,
    DailyLimit,
    Authentication,
    Permission,
    Timeout,
    Connection,
    ProxyUnsupported,
    Other,
}

fn tr(ctx: &Context, message: &str) -> String {
    crate::i18n::translate(ctx, message)
}

fn localize_result(ctx: &Context, result: &mut VTScanResult) {
    let Some(message) = result.error_message.take() else {
        return;
    };
    let localized = if let Some(size) = message
        .strip_prefix("File too large (")
        .and_then(|value| value.strip_suffix("MB). Maximum size is 650MB"))
    {
        tr(ctx, "File too large ({size}MB). Maximum size is {max}MB")
            .replace("{size}", size)
            .replace("{max}", "650")
    } else if message == DAILY_LIMIT_REACHED {
        tr(
            ctx,
            "Daily VirusTotal request limit reached. Try again later or raise the limit in Preferences.",
        )
    } else if message == "Invalid file path" {
        tr(ctx, "Invalid file path")
    } else if message == "Path is not a regular file" {
        tr(ctx, "Path is not a regular file")
    } else if message == "File changed while hashing" {
        tr(ctx, "File changed while hashing")
    } else if message == "File changed before upload" {
        tr(ctx, "File changed before upload")
    } else if message == "Not enough disk space for the private upload copy." {
        tr(ctx, "Not enough disk space for the private upload copy.")
    } else if message == "Cannot prepare the private upload copy." {
        tr(ctx, "Cannot prepare the private upload copy.")
    } else if message == "Upload response is missing an analysis ID" {
        tr(
            ctx,
            // Translators: ID means identifier for the VirusTotal analysis.
            "Upload response is missing an analysis ID",
        )
    } else if message == "Could not retrieve the VirusTotal analysis" {
        tr(ctx, "Could not retrieve the VirusTotal analysis")
    } else if message == "Invalid VirusTotal analysis response" {
        tr(ctx, "Invalid VirusTotal analysis response")
    } else if message == CONNECTION_FAILED {
        tr(
            ctx,
            // Translators: Keep HTTPS_PROXY unchanged; it is the name of an environment variable.
            "Could not connect to VirusTotal. If your network requires a proxy, set it in the system proxy settings or in HTTPS_PROXY.",
        )
    } else if message == PROXY_UNSUPPORTED {
        tr(
            ctx,
            // Translators: Keep HTTPS_PROXY unchanged; it is the name of an environment variable.
            "The system proxy settings only offer a SOCKS proxy, which VirusTotal lookups cannot use. Configure an HTTP proxy or set HTTPS_PROXY.",
        )
    } else if message == "VirusTotal report is missing scan statistics" {
        tr(ctx, "VirusTotal report is missing scan statistics")
    } else if message == "No VirusTotal engine returned a usable result." {
        tr(ctx, "No VirusTotal engine returned a usable result.")
    } else if message == "VirusTotal received the file. Check its analysis status on VirusTotal." {
        tr(
            ctx,
            "VirusTotal received the file. Check its analysis status on VirusTotal.",
        )
    } else {
        tr(ctx, &message)
    };
    result.error_message = Some(localized);
}

fn save_log(ctx: &Context, result: &VTScanResult) {
    let (status, summary) = match result.status {
        VTScanStatus::Clean => ("clean", tr(ctx, "VirusTotal: Clean scan")),
        VTScanStatus::Detected if result.detections > 0 && result.total_engines > 0 => (
            "infected",
            tr(
                ctx,
                "VirusTotal: {detections}/{total} engines detected threats",
            )
            .replace("{detections}", &result.detections.to_string())
            .replace("{total}", &result.total_engines.to_string()),
        ),
        VTScanStatus::Detected => ("infected", tr(ctx, "VirusTotal: Threats detected")),
        VTScanStatus::RateLimited => ("error", tr(ctx, "VirusTotal: Rate limit exceeded")),
        VTScanStatus::Pending => ("pending", tr(ctx, "VirusTotal: Analysis pending")),
        VTScanStatus::NotFound => (
            "unknown",
            tr(ctx, "VirusTotal: File not previously analyzed"),
        ),
        VTScanStatus::FileTooLarge => ("error", tr(ctx, "VirusTotal: File too large for upload")),
        VTScanStatus::Error => ("error", tr(ctx, "VirusTotal: Scan error")),
    };
    let mut details = Vec::new();
    if result.total_engines > 0 {
        details.push(
            tr(ctx, "Detections: {detections}/{total}")
                .replace("{detections}", &result.detections.to_string())
                .replace("{total}", &result.total_engines.to_string()),
        );
    }
    for detection in &result.detection_details {
        details.push(format!(
            "{} ({}): {}",
            detection.engine_name,
            detection.category,
            detection.result.as_deref().unwrap_or("unknown")
        ));
    }
    if let Some(error) = &result.error_message {
        details.push(if result.status == VTScanStatus::Pending {
            error.clone()
        } else {
            tr(ctx, "Error: {error}").replace("{error}", error)
        });
    }
    let _ = crate::logs::save(
        ctx,
        json!({
            "type": "virustotal",
            "status": status,
            "summary": summary,
            "details": details.join("\n"),
            // History never stores directories; the file name and hash identify the scan.
            "path": Value::Null,
            "file_name": path_from_wire(&result.file_path)
                .ok()
                .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned())),
            "sha256": (!result.sha256.is_empty()).then_some(&result.sha256),
            "duration": result.duration,
            "scheduled": false,
        }),
    );
}

/// Scheme, host and port of `url`, with the default port left out.
fn url_origin(url: &str) -> Option<String> {
    let origin = reqwest::Url::parse(url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

fn request_failure_result(file_path: &str, sha256: &str, failure: RequestFailure) -> VTScanResult {
    match failure {
        RequestFailure::RateLimited => {
            let mut result = VTScanResult::empty(VTScanStatus::RateLimited, file_path, sha256);
            result.error_message = Some("API rate limit exceeded".into());
            result
        }
        RequestFailure::DailyLimit => {
            let mut result = VTScanResult::empty(VTScanStatus::RateLimited, file_path, sha256);
            result.error_message = Some(DAILY_LIMIT_REACHED.into());
            result
        }
        RequestFailure::Cancelled => VTScanResult::error(file_path, sha256, "Scan cancelled"),
        RequestFailure::Authentication => VTScanResult::error(file_path, sha256, "Invalid API key"),
        RequestFailure::Permission => {
            VTScanResult::error(file_path, sha256, "API key lacks required permissions")
        }
        RequestFailure::Deadline | RequestFailure::Timeout => {
            VTScanResult::error(file_path, sha256, "Request timed out after retries")
        }
        RequestFailure::Connection => VTScanResult::error(file_path, sha256, CONNECTION_FAILED),
        RequestFailure::ProxyUnsupported => {
            VTScanResult::error(file_path, sha256, PROXY_UNSUPPORTED)
        }
        RequestFailure::Other => VTScanResult::error(file_path, sha256, "Request failed"),
    }
}

fn report_permalink(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

fn pending_upload(file_path: &str, sha256: &str) -> VTScanResult {
    let mut result = VTScanResult::empty(VTScanStatus::Pending, file_path, sha256);
    result.permalink = Some(report_permalink(sha256));
    result.error_message =
        Some("VirusTotal received the file. Check its analysis status on VirusTotal.".into());
    result
}

fn remaining_time(
    cancelled: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<Duration, RequestFailure> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(RequestFailure::Cancelled);
    }
    let remaining = deadline.map_or(Duration::MAX, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    if remaining.is_zero() {
        return Err(RequestFailure::Deadline);
    }
    Ok(remaining)
}

fn wait_with_deadline(
    duration: Duration,
    cancelled: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<(), RequestFailure> {
    // Use the absolute deadline so scheduling between computing and starting the wait
    // cannot extend the polling budget.
    let wake_at = Instant::now() + duration;
    let wake_at = deadline.map_or(wake_at, |deadline| wake_at.min(deadline));
    while Instant::now() < wake_at {
        let remaining = remaining_time(cancelled, deadline)?;
        let wait = wake_at
            .saturating_duration_since(Instant::now())
            .min(remaining);
        thread::sleep(wait.min(Duration::from_millis(100)));
    }
    remaining_time(cancelled, deadline)?;
    Ok(())
}

fn unix_timestamp_iso8601(timestamp: i64) -> Option<String> {
    if timestamp < 0 {
        return None;
    }
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    ))
}

fn required_string<'a>(args: &'a Value, key: &str) -> AppResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("Missing required argument: {key}"))
}

fn generated_id() -> String {
    let sequence = GENERATED_ID.fetch_add(1, Ordering::Relaxed);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("virustotal-{millis}-{sequence}")
}

/// Records a finished scan and announces it, unless it was cancelled.
///
/// Finishing and cancelling race through one compare-exchange: a response
/// that arrives after a successful cancel is reported as "Scan cancelled" and
/// emits no `virustotal-complete` (so no "Analysis Complete" notification);
/// a cancel that comes after the scan finished reports `cancelled: false`.
fn finish_scan(
    ctx: &Context,
    id: &str,
    path: &str,
    outcome: &ScanOutcome,
    mut result: VTScanResult,
) -> AppResult<Value> {
    let finished = outcome.finish();
    if !finished {
        let file_path = if result.file_path.is_empty() {
            path.to_owned()
        } else {
            result.file_path.clone()
        };
        result = VTScanResult::error(file_path, result.sha256.clone(), "Scan cancelled");
    }
    localize_result(ctx, &mut result);
    save_log(ctx, &result);
    let result_value =
        serde_json::to_value(&result).map_err(|_| "Unable to serialize VirusTotal result")?;
    if finished {
        ctx.emit(
            "virustotal-complete",
            json!({"id": id, "result": result_value.clone()}),
        );
    }
    Ok(result_value)
}

/// Dispatches only the VirusTotal UI operation contract. It intentionally
/// returns the full report to the caller but never a credential.
pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "key_status" => {
            let info = CredentialStore::new(ctx).status(Account::VirusTotalApiKey)?;
            serde_json::to_value(info).map_err(|_| "Unable to serialize key status".into())
        }
        "key_save" => {
            let key = required_string(&args, "key")?;
            let store = CredentialStore::new(ctx);
            let write = store.set(Account::VirusTotalApiKey, key)?;
            let info = store.status(Account::VirusTotalApiKey)?;
            Ok(json!({
                "present": info.present,
                "backend": info.backend,
                "status": info.status,
                "masked": info.masked,
                "message": write.warning.unwrap_or_else(|| {
                    tr(
                        ctx,
                        // Translators: Keep `API` unchanged as the abbreviation for application programming interface.
                        "API key saved",
                    )
                }),
            }))
        }
        "key_delete" => {
            let store = CredentialStore::new(ctx);
            let deleted = store.delete(Account::VirusTotalApiKey)?;
            let info = store.status(Account::VirusTotalApiKey)?;
            let message = if deleted {
                "API key deleted"
            } else if info.status == crate::credentials::CredentialStatus::Locked {
                "System keyring is locked; no keyring item was deleted"
            } else {
                "No API key was configured"
            };
            let message = tr(ctx, message);
            Ok(json!({
                "present": info.present,
                "backend": info.backend,
                "status": info.status,
                "masked": info.masked,
                "message": message,
            }))
        }
        "scan" => {
            let path = required_string(&args, "path")?;
            let allow_upload = match args.get("allow_upload") {
                None => false,
                Some(Value::Bool(value)) => *value,
                Some(_) => return Err("Invalid allow_upload argument".into()),
            };
            let expected_sha256 = match (allow_upload, args.get("expected_sha256")) {
                (false, None) => None,
                (true, Some(Value::String(hash)))
                    if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                {
                    Some(hash.as_str())
                }
                _ => return Err("Invalid expected_sha256 argument".into()),
            };
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(generated_id);
            let scan = register_scan(ctx, &id)?;
            let key = CredentialStore::new(ctx).get(Account::VirusTotalApiKey)?;
            let result = match key {
                Some(key) => {
                    let progress_ctx = ctx.clone();
                    let progress_id = id.clone();
                    let client =
                        VirusTotalClient::new_for_context(ctx, &key)?.with_progress(move |phase| {
                            progress_ctx.emit(
                                "virustotal-progress",
                                json!({"id": progress_id, "phase": phase}),
                            );
                        });
                    if let Some(expected_sha256) = expected_sha256 {
                        client.scan_file_with_upload(path, expected_sha256, &scan.job.cancelled)
                    } else {
                        client.scan_file(path, &scan.job.cancelled)
                    }
                }
                None => VTScanResult::error(path, "", "API key not configured"),
            };
            finish_scan(ctx, &id, path, &scan.outcome, result)
        }
        "cancel" => {
            let id = required_string(&args, "id")?;
            Ok(json!({"cancelled": cancel_scan(ctx, id)?}))
        }
        "can_scan" => {
            // VirusTotal hashes and uploads one regular file; the Scan page asks
            // before it offers the action, so a folder never reaches `scan`.
            // The scan opens the file without following a final symlink, so the
            // answer looks at the link itself. `file` is true for a regular
            // file, false only for a confirmed folder, and null when the target
            // is something else or cannot be read.
            let path = required_string(&args, "path")?;
            let file_type = path_from_wire(path)
                .ok()
                .and_then(|path| std::fs::symlink_metadata(path).ok())
                .map(|metadata| metadata.file_type());
            let file = match file_type {
                Some(file_type) if file_type.is_file() => json!(true),
                Some(file_type) if file_type.is_dir() => json!(false),
                _ => Value::Null,
            };
            Ok(json!({"file": file}))
        }
        _ => Err(format!("Unknown virustotal action: {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ReadWithInterruption<R, F> {
        reader: R,
        before_next_read: Option<F>,
        started: bool,
    }

    impl<R: Read, F: FnOnce()> Read for ReadWithInterruption<R, F> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.started {
                if let Some(interruption) = self.before_next_read.take() {
                    interruption();
                }
            }
            self.started = true;
            let limit = buffer.len().min(4);
            self.reader.read(&mut buffer[..limit])
        }
    }

    #[test]
    fn change_during_snapshot_fails_the_copy_hash_check() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source");
        let original = b"0123456789ab";
        std::fs::write(&path, original).unwrap();
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        let mut source = ReadWithInterruption {
            reader: File::open(&path).unwrap(),
            before_next_read: Some(move || writer.write_all_at(b"changed!", 4).unwrap()),
            started: false,
        };
        let mut snapshot = tempfile::tempfile_in(directory.path()).unwrap();

        let error = copy_confirmed_file(
            &mut source,
            &mut snapshot,
            original.len() as u64,
            &hex::encode(Sha256::digest(original)),
            &AtomicBool::new(false),
        )
        .unwrap_err();

        assert_eq!(error, "File changed before upload");
    }

    #[test]
    fn cancellation_during_snapshot_stops_before_writing_another_chunk() {
        let cancelled = AtomicBool::new(false);
        let original = b"0123456789ab";
        let mut source = ReadWithInterruption {
            reader: &original[..],
            before_next_read: Some(|| cancelled.store(true, Ordering::SeqCst)),
            started: false,
        };
        let mut snapshot = Vec::new();

        let error = copy_confirmed_file(
            &mut source,
            &mut snapshot,
            original.len() as u64,
            &hex::encode(Sha256::digest(original)),
            &cancelled,
        )
        .unwrap_err();

        assert_eq!(error, "Scan cancelled");
        assert_eq!(snapshot, b"0123");
    }

    #[test]
    fn upload_snapshot_is_private_and_unlinked() {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("cache");
        let path = directory.path().join("source");
        let original = b"secret";
        std::fs::write(&path, original).unwrap();

        let snapshot = PinnedFile::open(&path)
            .unwrap()
            .snapshot(
                &cache,
                &hex::encode(Sha256::digest(original)),
                &AtomicBool::new(false),
            )
            .unwrap();

        let metadata = snapshot.metadata().unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 0);
        assert!(std::fs::read_dir(cache).unwrap().next().is_none());
    }

    #[test]
    fn upload_snapshot_reports_storage_exhaustion_and_quotas() {
        for errno in [libc::ENOSPC, libc::EDQUOT] {
            assert_eq!(
                snapshot_io_error(io::Error::from_raw_os_error(errno)),
                "Not enough disk space for the private upload copy.",
            );
        }
    }

    #[derive(Default)]
    struct TimeoutTransport {
        timeouts: Mutex<Vec<Duration>>,
    }

    impl HttpTransport for TimeoutTransport {
        fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            self.timeouts.lock().unwrap().push(request.timeout);
            Err(TransportError::Timeout)
        }
    }

    struct CancelDuringPrepare {
        cancelled: Arc<AtomicBool>,
        sent: AtomicU64,
    }

    impl HttpTransport for CancelDuringPrepare {
        fn prepare(&self, _url: &str, _limit: Duration) -> Result<(), TransportError> {
            self.cancelled.store(true, Ordering::Relaxed);
            Ok(())
        }

        fn execute(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
            self.sent.fetch_add(1, Ordering::Relaxed);
            Ok(HttpResponse {
                status: 200,
                body: Vec::new(),
            })
        }
    }

    #[test]
    fn cancelling_during_the_proxy_lookup_sends_nothing() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let transport = Arc::new(CancelDuringPrepare {
            cancelled: Arc::clone(&cancelled),
            sent: AtomicU64::new(0),
        });
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport.clone())
                .unwrap();
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://fake/api/v3/files/x".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };

        let result = client.request(request, &cancelled);

        assert!(
            matches!(result, Err(RequestFailure::Cancelled)),
            "{result:?}"
        );
        assert_eq!(transport.sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn polling_deadline_caps_request_timeout_and_retry_wait() {
        let transport = Arc::new(TimeoutTransport::default());
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport.clone())
                .unwrap();
        let budget = Duration::from_millis(250);
        let start = Instant::now();

        let result = client.poll_analysis(
            "id",
            "file",
            "hash",
            &AtomicBool::new(false),
            start + budget,
        );

        assert_eq!(result.status, VTScanStatus::Pending);
        let timeouts = transport.timeouts.lock().unwrap();
        assert_eq!(timeouts.len(), 1);
        assert!(timeouts[0] <= budget);
        assert!(start.elapsed() < VT_RETRY_BASE_DELAY);
    }

    struct LateSuccessTransport {
        delay: Duration,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl HttpTransport for LateSuccessTransport {
        fn execute(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
            std::thread::sleep(self.delay);
            if let Some(cancelled) = &self.cancel {
                cancelled.store(true, Ordering::SeqCst);
            }
            Ok(HttpResponse {
                status: 200,
                body: b"{}".to_vec(),
            })
        }
    }

    #[test]
    fn response_arriving_after_the_deadline_is_kept() {
        let transport = Arc::new(LateSuccessTransport {
            delay: Duration::from_millis(60),
            cancel: None,
        });
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport).unwrap();
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://fake/api/v3/analyses/id".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };

        let response = client
            .request_with_deadline(
                request,
                &AtomicBool::new(false),
                Some(Instant::now() + Duration::from_millis(20)),
            )
            .unwrap();

        assert_eq!(response.status, 200);
    }

    #[test]
    fn response_arriving_after_cancel_is_kept() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let transport = Arc::new(LateSuccessTransport {
            delay: Duration::ZERO,
            cancel: Some(cancelled.clone()),
        });
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport).unwrap();
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://fake/api/v3/files".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };

        let response = client.request(request, &cancelled).unwrap();

        assert_eq!(response.status, 200);
    }

    #[test]
    fn polling_deadline_aborts_rate_limit_wait_before_sending() {
        let transport = Arc::new(TimeoutTransport::default());
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport.clone())
                .unwrap();
        let start = Instant::now();
        client.limiter.history.lock().unwrap().minute_requests =
            vec![start; VT_RATE_LIMIT_REQUESTS];

        let result = client.poll_analysis(
            "id",
            "file",
            "hash",
            &AtomicBool::new(false),
            start + Duration::from_millis(40),
        );

        assert_eq!(result.status, VTScanStatus::Pending);
        assert!(transport.timeouts.lock().unwrap().is_empty());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn zero_per_minute_limit_sends_without_waiting() {
        let client = VirusTotalClient::with_transport(
            "key",
            "http://fake/api/v3",
            Arc::new(TimeoutTransport::default()),
        )
        .unwrap()
        .with_rate_limits(
            VtRateLimits {
                per_minute: 0,
                per_day: 0,
            },
            None,
        );
        let start = Instant::now();
        for _ in 0..(VT_RATE_LIMIT_REQUESTS * 3) {
            client
                .wait_for_rate_limit(
                    &AtomicBool::new(false),
                    Some(start + Duration::from_secs(1)),
                )
                .unwrap();
        }
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn configured_per_minute_limit_replaces_the_free_tier() {
        let client = VirusTotalClient::with_transport(
            "key",
            "http://fake/api/v3",
            Arc::new(TimeoutTransport::default()),
        )
        .unwrap()
        .with_rate_limits(
            VtRateLimits {
                per_minute: 2,
                per_day: 0,
            },
            None,
        );
        let cancelled = AtomicBool::new(false);
        let start = Instant::now();
        client.wait_for_rate_limit(&cancelled, None).unwrap();
        client.wait_for_rate_limit(&cancelled, None).unwrap();
        let third = client.wait_for_rate_limit(&cancelled, Some(start + Duration::from_millis(40)));
        assert!(matches!(third, Err(RequestFailure::Deadline)));
    }

    #[test]
    fn daily_quota_file_is_shared_and_survives_a_new_client() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join("data").join(DAILY_QUOTA_FILE);
        let limits = VtRateLimits {
            per_minute: 0,
            per_day: 3,
        };
        let client = |quota: &Path| {
            VirusTotalClient::with_transport(
                "key",
                "http://fake/api/v3",
                Arc::new(TimeoutTransport::default()),
            )
            .unwrap()
            .with_rate_limits(limits, Some(quota.to_path_buf()))
        };
        let cancelled = AtomicBool::new(false);
        let first = client(&quota);
        first.wait_for_rate_limit(&cancelled, None).unwrap();
        first.wait_for_rate_limit(&cancelled, None).unwrap();
        drop(first);

        // A restart or a second process starts with an empty in-memory history.
        let second = client(&quota);
        second.wait_for_rate_limit(&cancelled, None).unwrap();
        assert!(matches!(
            second.wait_for_rate_limit(&cancelled, None),
            Err(RequestFailure::DailyLimit)
        ));
        assert_eq!(
            std::fs::metadata(&quota).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let result = request_failure_result("/tmp/a", "", RequestFailure::DailyLimit);
        assert_eq!(result.status, VTScanStatus::RateLimited);
        assert_eq!(result.error_message.as_deref(), Some(DAILY_LIMIT_REACHED));
    }

    #[test]
    fn daily_quota_forgets_requests_older_than_a_day_and_ignores_a_corrupt_file() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let minute = 1_800_000_000 / 60;
        let stale = DailyQuota {
            minutes: vec![(minute - 24 * 60, 5), (minute - 24 * 60 + 1, 1)],
        };
        std::fs::write(&quota, serde_json::to_vec(&stale).unwrap()).unwrap();

        let go = || Ok(());
        assert!(!daily_quota(&quota, 1, now, false, &go).unwrap());
        let later = now + Duration::from_secs(60);
        assert!(daily_quota(&quota, 1, later, true, &go).unwrap());
        assert!(!daily_quota(&quota, 1, later, true, &go).unwrap());

        std::fs::write(&quota, b"not json").unwrap();
        assert!(daily_quota(&quota, 1, later, true, &go).unwrap());
        assert!(daily_quota(&quota, 0, later, true, &go).unwrap());
    }

    #[test]
    fn unreadable_daily_quota_is_left_alone_and_falls_back_to_memory() {
        let directory = tempfile::tempdir().unwrap();
        // A directory in place of the file makes every read fail with an I/O error.
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        std::fs::create_dir(&quota).unwrap();
        assert!(matches!(
            daily_quota(&quota, 5, SystemTime::now(), true, &|| Ok(())),
            Err(QuotaError::Unavailable)
        ));
        assert!(quota.is_dir());

        let client = VirusTotalClient::with_transport(
            "key",
            "http://fake/api/v3",
            Arc::new(TimeoutTransport::default()),
        )
        .unwrap()
        .with_rate_limits(
            VtRateLimits {
                per_minute: 0,
                per_day: 1,
            },
            Some(quota.clone()),
        );
        let cancelled = AtomicBool::new(false);
        client.wait_for_rate_limit(&cancelled, None).unwrap();
        assert!(matches!(
            client.wait_for_rate_limit(&cancelled, None),
            Err(RequestFailure::DailyLimit)
        ));
    }

    #[test]
    fn a_locked_quota_file_does_not_outlast_cancellation_or_book_a_request() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.path().join(DAILY_QUOTA_LOCK_FILE))
            .unwrap();
        fs2::FileExt::lock_exclusive(&holder).unwrap();

        let client = VirusTotalClient::with_transport(
            "key",
            "http://fake/api/v3",
            Arc::new(TimeoutTransport::default()),
        )
        .unwrap()
        .with_rate_limits(
            VtRateLimits {
                per_minute: 4,
                per_day: 10,
            },
            Some(quota.clone()),
        );
        let start = Instant::now();
        let result = client.wait_for_rate_limit(
            &AtomicBool::new(false),
            Some(start + Duration::from_millis(60)),
        );
        assert!(
            matches!(result, Err(RequestFailure::Deadline)),
            "{result:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!quota.exists());
        assert!(client
            .limiter
            .history
            .lock()
            .unwrap()
            .minute_requests
            .is_empty());
    }

    #[test]
    fn a_minute_slot_stays_booked_while_the_daily_count_waits() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.path().join(DAILY_QUOTA_LOCK_FILE))
            .unwrap();
        fs2::FileExt::lock_exclusive(&holder).unwrap();

        let client = Arc::new(
            VirusTotalClient::with_transport(
                "key",
                "http://fake/api/v3",
                Arc::new(TimeoutTransport::default()),
            )
            .unwrap()
            .with_rate_limits(
                VtRateLimits {
                    per_minute: 1,
                    per_day: 10,
                },
                Some(quota),
            ),
        );
        let waiting = {
            let client = Arc::clone(&client);
            thread::spawn(move || client.wait_for_rate_limit(&AtomicBool::new(false), None))
        };
        let slots = || {
            client
                .limiter
                .history
                .lock()
                .unwrap()
                .minute_requests
                .clone()
        };
        let booked = Instant::now() + Duration::from_secs(5);
        while slots().is_empty() {
            assert!(Instant::now() < booked, "no minute slot was booked");
            thread::sleep(Duration::from_millis(5));
        }
        // Booked but not sent: it must outlive any minute window.
        assert!(slots()[0] > Instant::now() + VT_RATE_LIMIT_WINDOW);

        fs2::FileExt::unlock(&holder).unwrap();
        waiting.join().unwrap().unwrap();
        let sent = slots();
        assert_eq!(sent.len(), 1);
        assert!(sent[0] <= Instant::now());
    }

    struct TimeoutThenOk {
        calls: AtomicU64,
    }

    impl HttpTransport for TimeoutThenOk {
        fn execute(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(TransportError::Timeout)
            } else {
                Ok(HttpResponse {
                    status: 200,
                    body: Vec::new(),
                })
            }
        }
    }

    #[test]
    fn every_retry_counts_against_the_daily_budget() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        let transport = Arc::new(TimeoutThenOk {
            calls: AtomicU64::new(0),
        });
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport.clone())
                .unwrap()
                .with_rate_limits(
                    VtRateLimits {
                        per_minute: 0,
                        per_day: 10,
                    },
                    Some(quota.clone()),
                );
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://fake/api/v3/files/x".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };
        assert_eq!(
            client
                .request(request, &AtomicBool::new(false))
                .unwrap()
                .status,
            200
        );
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
        let stored: DailyQuota = serde_json::from_slice(&std::fs::read(&quota).unwrap()).unwrap();
        assert_eq!(
            stored.minutes.iter().map(|(_, count)| count).sum::<u64>(),
            2
        );
    }

    struct UnsupportedProxy {
        sent: AtomicU64,
    }

    impl HttpTransport for UnsupportedProxy {
        fn prepare(&self, _url: &str, _limit: Duration) -> Result<(), TransportError> {
            Err(TransportError::ProxyUnsupported)
        }

        fn execute(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            Err(TransportError::Other)
        }
    }

    #[test]
    fn a_failed_proxy_lookup_spends_no_quota() {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join(DAILY_QUOTA_FILE);
        let transport = Arc::new(UnsupportedProxy {
            sent: AtomicU64::new(0),
        });
        let client =
            VirusTotalClient::with_transport("key", "http://fake/api/v3", transport.clone())
                .unwrap()
                .with_rate_limits(
                    VtRateLimits {
                        per_minute: 1,
                        per_day: 10,
                    },
                    Some(quota.clone()),
                );
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "http://fake/api/v3/files/x".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };
        for _ in 0..2 {
            let result = client.request(request.clone(), &AtomicBool::new(false));
            assert!(
                matches!(result, Err(RequestFailure::ProxyUnsupported)),
                "{result:?}"
            );
        }
        assert_eq!(transport.sent.load(Ordering::SeqCst), 0);
        assert!(!quota.exists(), "the daily count must stay untouched");
    }

    #[test]
    fn context_client_uses_the_configured_limits_and_the_data_directory() {
        let directory = tempfile::tempdir().unwrap();
        let (ctx, _) = recording_context(&directory);
        ctx.update_settings(
            json!({"virustotal_requests_per_minute": 0, "virustotal_requests_per_day": 1}),
        )
        .unwrap();
        let client = VirusTotalClient::new_for_context(&ctx, "key").unwrap();
        assert_eq!(
            client.limits,
            VtRateLimits {
                per_minute: 0,
                per_day: 1
            }
        );
        assert_eq!(
            client.daily_quota_file.as_deref(),
            Some(
                directory
                    .path()
                    .join("data")
                    .join(DAILY_QUOTA_FILE)
                    .as_path()
            )
        );
    }

    use crate::common::{path_to_wire, Event, Paths};

    fn recording_context(directory: &tempfile::TempDir) -> (Context, Arc<Mutex<Vec<Event>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let context = Context::with_paths(Paths {
            home: directory.path().to_path_buf(),
            config_dir: directory.path().join("config"),
            data_dir: directory.path().join("data"),
        })
        .expect("context")
        .with_emitter(move |event| sink.lock().expect("events").push(event));
        (context, events)
    }

    #[test]
    fn can_scan_accepts_only_a_regular_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _) = recording_context(&directory);
        let file = directory.path().join("sample.bin");
        std::fs::write(&file, b"sample").expect("file");
        let can_scan = |path: &std::path::Path| {
            dispatch(&context, "can_scan", json!({"path": path_to_wire(path)})).expect("can_scan")
                ["file"]
                .clone()
        };
        assert_eq!(can_scan(&file), json!(true));
        assert_eq!(can_scan(directory.path()), json!(false));
        assert_eq!(can_scan(&directory.path().join("missing")), Value::Null);
        #[cfg(unix)]
        {
            let link = directory.path().join("link.bin");
            std::os::unix::fs::symlink(&file, &link).expect("file link");
            assert_eq!(can_scan(&link), Value::Null);
            let folder_link = directory.path().join("folder-link");
            std::os::unix::fs::symlink(directory.path(), &folder_link).expect("folder link");
            assert_eq!(can_scan(&folder_link), Value::Null);
        }
    }

    fn clean_result() -> VTScanResult {
        let mut result =
            VTScanResult::empty(VTScanStatus::Clean, "/tmp/sample.bin", "ab".repeat(32));
        result.total_engines = 70;
        result
    }

    fn completed(events: &Mutex<Vec<Event>>) -> bool {
        events
            .lock()
            .expect("events")
            .iter()
            .any(|event| event.event == "virustotal-complete")
    }

    fn cancel(context: &Context, id: &str) -> Value {
        dispatch(context, "cancel", json!({ "id": id })).expect("cancel")["cancelled"].clone()
    }

    #[test]
    fn history_entry_records_the_file_name_and_hash_but_not_the_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _events) = recording_context(&directory);
        let scan = register_scan(&context, "vt-history").expect("scan");
        let mut result = clean_result();
        // A file URI with an encoded separator must still yield only the file name.
        result.file_path = "file:///home/user/Down%2Floads%2Fsetup.exe".into();
        finish_scan(&context, "vt-history", "", &scan.outcome, result).expect("finish");

        let entries = crate::logs::dispatch(&context, "list", json!({})).expect("list");
        let entry = &entries[0];
        assert_eq!(entry["type"], "virustotal");
        assert_eq!(entry["file_name"], "setup.exe");
        assert_eq!(entry["sha256"], "ab".repeat(32));
        assert_eq!(entry["path"], Value::Null);
        assert!(!entry.to_string().contains("home/user"));
        assert!(!entry.to_string().contains("Down"));
    }

    #[test]
    fn desktop_proxy_answer_is_used_in_order_of_preference() {
        let http = |uri: &str| ProxyRoute::Http(uri.to_owned());
        assert_eq!(proxy_route(["direct://"]), ProxyRoute::Direct);
        assert_eq!(
            proxy_route(["http://proxy.example:3128", "direct://"]),
            http("http://proxy.example:3128")
        );
        assert_eq!(
            proxy_route(["socks5://proxy.example:1080", "https://proxy.example"]),
            http("https://proxy.example")
        );
        assert_eq!(
            proxy_route(["direct://", "http://proxy.example"]),
            ProxyRoute::Direct
        );
        assert_eq!(
            proxy_route(["garbage", "http://proxy"]),
            http("http://proxy")
        );
        assert_eq!(proxy_route(Vec::<&str>::new()), ProxyRoute::Direct);
    }

    #[test]
    fn a_socks_only_desktop_proxy_is_never_bypassed() {
        assert_eq!(
            proxy_route(["socks5://proxy.example:1080"]),
            ProxyRoute::Unsupported
        );
        assert_eq!(proxy_route(["garbage"]), ProxyRoute::Unsupported);

        let api_key = HeaderValue::from_static("key");
        let transport = ReqwestTransport {
            api_key,
            origin: VT_ORIGIN.to_owned(),
            environment_proxy: false,
            routes: Mutex::new(HashMap::from([(
                "https://www.virustotal.com".to_owned(),
                ProxyRoute::Unsupported,
            )])),
            clients: Mutex::new(HashMap::new()),
        };
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: "https://www.virustotal.com/api/v3/files/x".into(),
            timeout: Duration::from_secs(1),
            body: HttpBody::Empty,
        };
        assert_eq!(
            transport.execute(request).unwrap_err(),
            TransportError::ProxyUnsupported
        );
        assert!(transport.clients.lock().unwrap().is_empty());

        let result = request_failure_result("/tmp/a", "", RequestFailure::ProxyUnsupported);
        assert_eq!(result.error_message.as_deref(), Some(PROXY_UNSUPPORTED));
    }

    #[test]
    fn the_key_is_never_sent_to_another_origin() {
        let transport = ReqwestTransport {
            api_key: HeaderValue::from_static("key"),
            origin: VT_ORIGIN.to_owned(),
            environment_proxy: false,
            routes: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
        };
        // Plain HTTP has a different origin, so execute refuses it the same way.
        assert_ne!(
            url_origin(&format!("{}://www.virustotal.com/_ah/upload/x", "http")).as_deref(),
            Some(VT_ORIGIN)
        );
        for url in [
            "https://upload.example/_ah/upload/x",
            "https://www.virustotal.com:8443/_ah/upload/x",
            "not a url",
        ] {
            let request = HttpRequest {
                method: HttpMethod::Post,
                url: url.into(),
                timeout: Duration::from_secs(1),
                body: HttpBody::Empty,
            };
            assert_eq!(
                transport.execute(request).unwrap_err(),
                TransportError::Other
            );
        }
        assert!(transport.routes.lock().unwrap().is_empty());
        assert!(transport.clients.lock().unwrap().is_empty());
    }

    #[test]
    fn redirects_are_not_followed() {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            listener.set_nonblocking(false).unwrap();
            for stream in listener.incoming().take(1) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                requests.push(line);
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
            }
            requests
        });
        let origin = format!("http://{address}");
        let transport = ReqwestTransport {
            api_key: HeaderValue::from_static("key"),
            origin: origin.clone(),
            environment_proxy: false,
            routes: Mutex::new(HashMap::from([(origin.clone(), ProxyRoute::Direct)])),
            clients: Mutex::new(HashMap::new()),
        };
        let response = transport
            .execute(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{origin}/api/v3/files/x"),
                timeout: Duration::from_secs(5),
                body: HttpBody::Empty,
            })
            .unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn connection_failure_mentions_the_proxy() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _events) = recording_context(&directory);
        context
            .update_settings(json!({ "language": "en" }))
            .expect("language");
        let mut result = request_failure_result("/tmp/a", "", RequestFailure::Connection);
        localize_result(&context, &mut result);
        let message = result.error_message.expect("message");
        assert!(message.contains("proxy"), "{message}");
        assert!(message.contains("HTTPS_PROXY"), "{message}");
    }

    #[test]
    fn cancel_before_finish_reports_the_scan_as_cancelled() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, events) = recording_context(&directory);
        let scan = register_scan(&context, "vt-cancel-first").expect("scan");

        assert_eq!(cancel(&context, "vt-cancel-first"), true);
        assert!(scan.job.cancelled.load(Ordering::Acquire));
        let value = finish_scan(
            &context,
            "vt-cancel-first",
            "/tmp/sample.bin",
            &scan.outcome,
            clean_result(),
        )
        .expect("finish");

        assert_eq!(value["status"], "error");
        assert_eq!(value["error_message"], "Scan cancelled");
        assert_eq!(value["file_path"], "/tmp/sample.bin");
        assert!(!completed(&events));
    }

    #[test]
    fn cancel_after_finish_reports_false_and_keeps_the_result() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, events) = recording_context(&directory);
        let scan = register_scan(&context, "vt-finish-first").expect("scan");

        let value = finish_scan(
            &context,
            "vt-finish-first",
            "/tmp/sample.bin",
            &scan.outcome,
            clean_result(),
        )
        .expect("finish");
        assert_eq!(cancel(&context, "vt-finish-first"), false);
        assert!(!scan.job.cancelled.load(Ordering::Acquire));
        drop(scan);
        assert_eq!(cancel(&context, "vt-finish-first"), false);

        assert_eq!(value["status"], "clean");
        let events = events.lock().expect("events");
        let complete = events
            .iter()
            .find(|event| event.event == "virustotal-complete")
            .expect("complete event");
        assert_eq!(complete.data["id"], "vt-finish-first");
    }

    #[test]
    fn a_shutdown_cancel_also_counts_as_cancelled() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, events) = recording_context(&directory);
        let scan = register_scan(&context, "vt-shutdown").expect("scan");

        context.cancel_all();
        let value = finish_scan(
            &context,
            "vt-shutdown",
            "/tmp/sample.bin",
            &scan.outcome,
            clean_result(),
        )
        .expect("finish");

        assert_eq!(value["error_message"], "Scan cancelled");
        assert!(!completed(&events));
    }

    #[test]
    fn cancel_before_scan_registers_starts_the_scan_cancelled_once() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _) = recording_context(&directory);

        assert_eq!(cancel(&context, "vt-early"), true);
        let scan = register_scan(&context, "vt-early").expect("scan");
        assert!(scan.job.cancelled.load(Ordering::Acquire));
        drop(scan);

        let again = register_scan(&context, "vt-early").expect("scan reused id");
        assert!(!again.job.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn deferred_virustotal_cancel_leaves_other_job_types_alone() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _) = recording_context(&directory);

        assert_eq!(cancel(&context, "vt-x"), true);
        let scanner_job = context.job("vt-x").expect("scanner job");
        assert!(!scanner_job.cancelled.load(Ordering::Acquire));
        drop(scanner_job);

        let scan = register_scan(&context, "vt-x").expect("scan");
        assert!(scan.job.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn deferred_cancels_are_bounded() {
        let directory = tempfile::tempdir().expect("tempdir");
        let (context, _) = recording_context(&directory);
        for index in 0..=SCAN_MEMORY_LIMIT {
            assert_eq!(cancel(&context, &format!("vt-{index}")), true);
        }

        let oldest = register_scan(&context, "vt-0").expect("oldest");
        assert!(!oldest.job.cancelled.load(Ordering::Acquire));
        let newest = register_scan(&context, &format!("vt-{SCAN_MEMORY_LIMIT}")).expect("newest");
        assert!(newest.job.cancelled.load(Ordering::Acquire));
    }
}
