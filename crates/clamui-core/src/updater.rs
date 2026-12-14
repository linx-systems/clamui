use crate::common::{host_command, sanitize_line, sanitize_text, Context};
use crate::host::{
    check_tool, configured_freshclam_conf_path, database_status, database_status_in_dir,
    detect_freshclam_conf_path, freshclam_database_dir, host_binary, run_host, FRESHCLAM_CONFIGS,
};
use crate::host_probe::run_limited_command;
use crate::host_probe::{nixos_tool, system_tool_paths, ConfigOwner, NIX_STORE};
use crate::AppResult;
use jiff::{
    civil::{Date, Time},
    fmt::strtime::BrokenDownTime,
};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const TERMINATE_GRACE: Duration = Duration::from_secs(5);
const KILL_WAIT: Duration = Duration::from_secs(2);
const OUTPUT_DRAIN_GRACE: Duration = Duration::from_secs(2);
const CUSTOM_URL_FAILURE_PREFIXES: [&str; 2] = [
    "Update failed for custom database URL: ",
    "Unexpected error when attempting to update from custom database URL: ",
];
const PROMOTED_COUNT_PREFIX: &str = "ClamUI: promoted database files: ";
const CUSTOM_URL_ABORT: &str = "fc_download_url_databases: fc_download_url_database failed:";
static OUTPUT_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:https?|ftps?|file)://\S+").expect("valid URL pattern"));

static INLINE_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[^\s:/()<>]+:[^\s/()<>]*@").expect("valid inline credential pattern")
});
static FRESHCLAM_LOG_TIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z]{3} [A-Za-z]{3} [ 0-9][0-9] \d{2}:\d{2}:\d{2} \d{4} -> ")
        .expect("valid FreshClam log time pattern")
});

const SERVICE_NAMES: [&str; 2] = ["clamav-freshclam.service", "freshclam.service"];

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

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    Success,
    UpToDate,
    Warning,
    Error,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMethod {
    ServiceSignal,
    Manual,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FreshclamServiceStatus {
    Running,
    Stopped,
    NotFound,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateResult {
    pub status: UpdateStatus,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub databases_updated: usize,
    pub error_message: Option<String>,
    pub update_method: UpdateMethod,
    pub updated_databases: Vec<String>,
    pub up_to_date_databases: Vec<String>,
    pub rate_limited_databases: BTreeMap<String, Option<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    other_rate_limits: Vec<OtherRateLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_custom_source: Option<FailedCustomSource>,
    /// The freshclam service visibly replaced a database file after the
    /// wake-up signal. Without it, a service update is only requested.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    service_confirmed: bool,
}

#[derive(Clone, Debug, Serialize)]
struct OtherRateLimit {
    origin: Option<String>,
    cooldown: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct FailedCustomSource {
    origin: String,
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
}

impl UpdateResult {
    fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            status: UpdateStatus::Error,
            stdout: String::new(),
            stderr: message.clone(),
            exit_code: -1,
            databases_updated: 0,
            error_message: Some(message),
            update_method: UpdateMethod::Manual,
            updated_databases: Vec::new(),
            up_to_date_databases: Vec::new(),
            rate_limited_databases: BTreeMap::new(),
            other_rate_limits: Vec::new(),
            failed_custom_source: None,
            service_confirmed: false,
        }
    }

    fn service_requested(message: String) -> Self {
        Self {
            status: UpdateStatus::Success,
            stdout: message,
            stderr: String::new(),
            exit_code: 0,
            databases_updated: 0,
            error_message: None,
            update_method: UpdateMethod::ServiceSignal,
            updated_databases: Vec::new(),
            up_to_date_databases: Vec::new(),
            rate_limited_databases: BTreeMap::new(),
            other_rate_limits: Vec::new(),
            failed_custom_source: None,
            service_confirmed: false,
        }
    }

    fn cancelled(stdout: String, stderr: String, exit_code: i32) -> Self {
        Self {
            status: UpdateStatus::Cancelled,
            stdout: safe_output(&stdout),
            stderr: safe_output(&stderr),
            exit_code,
            databases_updated: 0,
            error_message: Some("Update cancelled by user".to_owned()),
            update_method: UpdateMethod::Manual,
            updated_databases: Vec::new(),
            up_to_date_databases: Vec::new(),
            rate_limited_databases: BTreeMap::new(),
            other_rate_limits: Vec::new(),
            failed_custom_source: None,
            service_confirmed: false,
        }
    }

    fn output_incomplete(stdout: String, stderr: String, exit_code: i32) -> Self {
        Self {
            status: UpdateStatus::Error,
            stdout: safe_output(&stdout),
            stderr: safe_output(&stderr),
            exit_code,
            databases_updated: 0,
            error_message: Some(
                "Update process output did not close after cleanup; result cannot be classified."
                    .to_owned(),
            ),
            update_method: UpdateMethod::Manual,
            updated_databases: Vec::new(),
            up_to_date_databases: Vec::new(),
            rate_limited_databases: BTreeMap::new(),
            other_rate_limits: Vec::new(),
            failed_custom_source: None,
            service_confirmed: false,
        }
    }
}

fn url_origin(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    match url.scheme() {
        "http" | "https" | "ftp" => Some(url.origin().ascii_serialization()),
        "ftps" => {
            let host = url.host()?;
            let port = url
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            Some(format!("ftps://{host}{port}"))
        }
        "file" => Some("file://".to_owned()),
        _ => None,
    }
}

#[derive(Default)]
struct CurlTrace {
    request_headers: bool,
}

impl CurlTrace {
    fn contains(&mut self, line: &str) -> bool {
        let line = line.trim_start();
        if line.starts_with("> ") {
            self.request_headers = true;
            return true;
        }
        if line.starts_with("* ") || line.starts_with("< ") {
            self.request_headers = false;
            return true;
        }
        if self.request_headers && !line.trim().is_empty() {
            return true;
        }
        self.request_headers = false;
        false
    }
}

fn diagnostic_message(line: &str) -> &str {
    let line = line.trim_start();
    let line = line
        .strip_prefix("ERROR: ")
        .or_else(|| line.strip_prefix("WARNING: "))
        .unwrap_or(line);
    FRESHCLAM_LOG_TIME
        .find(line)
        .map_or(line, |timestamp| &line[timestamp.end()..])
}

fn mask_output_line(line: &str) -> String {
    // Match message prefixes, so a path cannot be mistaken for a diagnostic.
    if let Some((prefix, value)) = cooldown_parts(line) {
        return format!(
            "{prefix} {}",
            validated_cooldown(value).as_deref().unwrap_or("[cooldown]")
        );
    }
    let message = diagnostic_message(line);
    let prefix = &line[..line.len() - message.len()];
    for marker in [
        "Using proxy:",
        "Connecting via ",
        "create_curl_handle: Failed to set CURLOPT_PROXY ",
        "create_curl_handle: Failed to set CURLOPT_PROXYUSERNAME ",
        "create_curl_handle: Failed to set CURLOPT_PROXYPASSWORD ",
    ] {
        if message.starts_with(marker) {
            return format!("{prefix}{} [proxy]", marker.trim_end());
        }
    }
    if let Some((diagnostic, _)) = line.split_once(" (Proxy: ") {
        return format!("{} (Proxy: [proxy])", mask_output_line(diagnostic));
    }
    for marker in CUSTOM_URL_FAILURE_PREFIXES
        .into_iter()
        .chain(["Retrieving ", "downloadFile: Download source:      "])
    {
        if let Some(source) = message.strip_prefix(marker) {
            return format!("{prefix}{marker}{}", masked_source(source));
        }
    }
    for marker in ["Can't download ", "downloadPatchAndApply: Can't download "] {
        if let Some((_, source)) = message
            .strip_prefix(marker)
            .and_then(|download| download.rsplit_once(" from "))
        {
            return format!("{prefix}{marker}[filename] from {}", masked_source(source));
        }
    }
    for marker in [
        "downloadFile: Download destination: ",
        "DatabaseCustomURL: file ",
        "DatabaseCustomURL: Can't copy file ",
        "Custom database update failed: Can't rename ",
        "Custom database update failed. Can't delete the old database ",
        "updatecustomdb: Can't rename ",
        "updatecustomdb: Can't parse new database ",
        "fc_download_url_database: ",
        "download_complete_callback: Download complete for database : ",
        "Testing database: ",
        "Loading signatures from ",
        "Stderr output from database load : ",
    ] {
        if message.starts_with(marker) {
            return format!("{prefix}{marker}[path]");
        }
    }
    if let Some((count, _)) = message
        .strip_prefix("Properly loaded ")
        .and_then(|loaded| loaded.split_once(" signatures from "))
    {
        if let Ok(count) = count.parse::<u64>() {
            return format!("{prefix}Properly loaded {count} signatures from [path]");
        }
    }
    if message.starts_with("Downloading ") && message.ends_with(" [100%]") {
        return format!("{prefix}Downloading [filename] [100%]");
    }
    if let Some((description, status)) = message.rsplit_once(" (version: custom database") {
        let action = if description.ends_with(" updated") {
            "updated"
        } else {
            "is up-to-date"
        };
        return format!(
            "[filename] {action} (version: custom database{}",
            mask_urls_and_userinfo(status)
        );
    }
    mask_urls_and_userinfo(line)
}

fn masked_source(source: &str) -> String {
    url_origin(source).map_or_else(|| "[URL]".to_owned(), |origin| format!("{origin} [URL]"))
}

fn mask_urls_and_userinfo(line: &str) -> String {
    let masked = OUTPUT_URL.replace_all(line, |captures: &regex::Captures<'_>| {
        let matched = &captures[0];
        let url = matched.trim_end_matches(['.', ',', ';', '!', ')']);
        let origin = url_origin(url).map_or_else(String::new, |origin| format!("{origin} "));
        format!("{origin}[URL]{}", &matched[url.len()..])
    });
    INLINE_USERINFO
        .replace_all(&masked, "[credentials]@")
        .into_owned()
}

fn safe_output(output: &str) -> String {
    let output = sanitize_text(output);
    let mut trace = CurlTrace::default();
    let mut redacted = String::new();
    for line in output.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if !trace.contains(text) {
            redacted.push_str(&mask_output_line(text));
            if line.ends_with('\n') {
                redacted.push('\n');
            }
        }
    }
    redacted
}

fn failed_custom_source(stdout: &str, stderr: &str) -> Option<FailedCustomSource> {
    let lines = || diagnostic_lines(stdout).chain(diagnostic_lines(stderr));
    // FreshClam can write the URL and the enclosing loop error to different streams.
    if !lines().any(|line| line.contains(CUSTOM_URL_ABORT)) {
        return None;
    }
    lines().find_map(|line| {
        let url = CUSTOM_URL_FAILURE_PREFIXES
            .iter()
            .find_map(|prefix| line.split_once(prefix).map(|(_, url)| url))?;
        Some(FailedCustomSource {
            origin: url_origin(url)?,
            fingerprint: hex::encode(Sha256::digest(url.as_bytes())),
            http_status: lines().find_map(|line| {
                let (status, source) = download_http_error(&line)?;
                let suffix = source.strip_prefix(url)?;
                (suffix.is_empty() || suffix.starts_with(" (Proxy: ")).then_some(status)
            }),
        })
    })
}

fn download_http_error(line: &str) -> Option<(u16, &str)> {
    if let Some((_, source)) = line.split_once("downloadFile: file not found: ") {
        return Some((404, source));
    }
    let (_, response) = line.split_once("downloadFile: Unexpected response (")?;
    let (status, source) = response.split_once(") from ")?;
    let code = status.parse().ok()?;
    (100..=599).contains(&code).then_some((code, source))
}

fn localize_result(ctx: &Context, result: &mut UpdateResult) {
    if let Some(source) = &result.failed_custom_source {
        result.error_message = Some(
            crate::i18n::translate(
                ctx,
                "FreshClam could not update a custom signature database from {origin}. It skipped the remaining custom sources.",
            )
            .replace("{origin}", &source.origin),
        );
        return;
    }
    // A specific note from the cancelling step (already translated) stays.
    if result.status == UpdateStatus::Cancelled && result.error_message.is_none() {
        result.error_message = Some(crate::i18n::translate(ctx, "Update cancelled by user"));
    }
    if let Some(message) = result.error_message.as_deref() {
        let translated = match message {
            "Update process output did not close after cleanup; result cannot be classified." => {
                Some(crate::i18n::translate(
                    ctx,
                    "Update process output did not close after cleanup; result cannot be classified.",
                ))
            }
            "Authentication cancelled. Database update requires administrator privileges."
            | "Authorization failed. You are not authorized to update the database."
            | "Update rate limited by mirror. Please wait a few minutes and try again."
            | "Update blocked by CDN. This may be due to rate limiting. Please wait and try again later."
            | "ClamAV mirror is currently unavailable. Please try again later."
            | "SSL/TLS certificate error. The mirror may have configuration issues."
            | "Connection timed out. Please check your network connection."
            | "Authorization failed. Please try again and enter your password."
            | "Database is locked. Another freshclam instance may be running."
            | "Permission denied. You may need elevated privileges to update the database."
            | "Connection error. Please check your network connection."
            | "DNS resolution failed. Please check your network settings."
            | "Update failed with an unknown error. Check the logs for details."
            | "Update cancelled by user" => Some(crate::i18n::translate(ctx, message)),
            _ => None,
        };
        if let Some(translated) = translated {
            result.error_message = Some(translated);
        }
    }
}

#[derive(Default)]
struct ParsedFreshclamOutput {
    updated: Vec<String>,
    custom_updates: usize,
    up_to_date: Vec<String>,
    rate_limited: BTreeMap<String, Option<String>>,
    other_rate_limits: BTreeMap<Option<String>, Option<String>>,
}

#[derive(Clone, PartialEq, Eq)]
enum DownloadScope {
    Official(String),
    Other(Option<String>),
}

impl DownloadScope {
    fn record(self, parsed: &mut ParsedFreshclamOutput, cooldown: Option<String>) {
        let entry = match self {
            Self::Official(database) => parsed.rate_limited.entry(database).or_default(),
            Self::Other(origin) => parsed.other_rate_limits.entry(origin).or_default(),
        };
        if cooldown.is_some() {
            *entry = cooldown;
        }
    }
}

fn append_unique(items: &mut Vec<String>, item: Option<String>) {
    if let Some(item) = item {
        if !items.contains(&item) {
            items.push(item);
        }
    }
}

fn database_in(line: &str) -> Option<String> {
    line.split_ascii_whitespace().find_map(|word| {
        let name = word.trim_matches(['(', ')', '[', ']', ':', ',', '.']);
        let lower = name.to_ascii_lowercase();
        (name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            && (lower.ends_with(".cvd") || lower.ends_with(".cld") || lower.ends_with(".cud")))
        .then(|| name.to_owned())
    })
}

fn official_database_name(name: &str) -> bool {
    // Custom feeds can put credentials in any path segment, including the filename.
    matches!(
        name,
        "daily.cvd" | "daily.cld" | "main.cvd" | "main.cld" | "bytecode.cvd" | "bytecode.cld"
    )
}

fn download_filename(source: &str) -> Option<String> {
    OUTPUT_URL.find_iter(source).find_map(|url| {
        let url = url::Url::parse(url.as_str().trim_end_matches(['.', ',', ';', '!', ')'])).ok()?;
        Some(url.path_segments()?.next_back()?.to_owned())
    })
}

fn official_database_in_url(line: &str) -> Option<String> {
    download_filename(line).filter(|name| official_database_name(name))
}

fn cooldown_parts(line: &str) -> Option<(&str, &str)> {
    let message = diagnostic_message(line);
    let lower = message.to_ascii_lowercase();
    let phrase = lower
        .strip_prefix("you are still on ")
        .or_else(|| lower.strip_prefix("you are on "))
        .unwrap_or(&lower);
    let value = ["cool-down until after:", "cooldown until after:"]
        .into_iter()
        .find_map(|term| phrase.strip_prefix(term))?;
    let (prefix, value) = line.split_at(line.len() - value.len());
    Some((prefix, value.trim()))
}

fn validated_cooldown(value: &str) -> Option<String> {
    // Keep the previous parser's field widths and whitespace rules. The output
    // is still a civil time, with no time-zone conversion or raw log text.
    const YEAR: &str = r"(?P<year>[+-][0-9]+|[0-9]{1,4})";
    const DAY: &str = r"(?P<day>[0-9]{1,2})";
    const CLOCK: &str = r"(?P<hour>[0-9]{1,2}):\s*(?P<minute>[0-9]{1,2}):\s*(?P<second>[0-9]{1,2})";
    static NUMERIC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"\A\s*{YEAR}-\s*(?P<month>[0-9]{{1,2}})-\s*{DAY}(?P<gap>\s*){CLOCK}\z"
        ))
        .expect("valid numeric cooldown pattern")
    });
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"\A(?P<weekday>[A-Za-z]{{3}})\s*(?P<month>[A-Za-z]{{3}})\s*{DAY}(?P<gap>\s*){CLOCK}(?P<year_gap>\s*){YEAR}\z"))
            .expect("valid named cooldown pattern")
    });
    let fields = NUMERIC.captures(value).or_else(|| NAMED.captures(value))?;
    // A numeric field consumed its full width before an adjacent digit field.
    if (fields["gap"].is_empty() && fields["day"].len() < 2)
        || (fields.name("year_gap").is_some_and(|gap| gap.is_empty())
            && fields["second"].len() < 2
            && fields["year"].as_bytes()[0].is_ascii_digit())
    {
        return None;
    }
    let year: i32 = fields["year"].parse().ok()?;
    if !(-262_143..=262_142).contains(&year) {
        return None;
    }
    let weekday = fields.name("weekday");
    let month = if weekday.is_some() {
        BrokenDownTime::parse("%b", &fields["month"])
            .ok()?
            .month()?
    } else {
        fields["month"].parse().ok()?
    };
    // Gregorian dates and weekdays repeat every 400 years. This lets Jiff
    // validate the full range accepted by the old parser.
    let date = Date::new(
        year.rem_euclid(400) as i16,
        month,
        fields["day"].parse().ok()?,
    )
    .ok()?;
    let second: i8 = fields["second"].parse().ok()?;
    let time = Time::new(
        fields["hour"].parse().ok()?,
        fields["minute"].parse().ok()?,
        if second == 60 { 59 } else { second },
        0,
    )
    .ok()?;
    let year = if (0..10_000).contains(&year) {
        format!("{year:04}")
    } else {
        format!("{year:+05}")
    };
    let clock = format!("{:02}:{:02}:{second:02}", time.hour(), time.minute());
    if let Some(weekday) = weekday {
        let parsed = BrokenDownTime::parse("%a", weekday.as_str())
            .ok()?
            .weekday()?;
        if parsed != date.weekday() {
            return None;
        }
        Some(format!("{} {clock} {year}", date.strftime("%a %b %e")))
    } else {
        Some(format!("{year}-{} {clock}", date.strftime("%m-%d")))
    }
}

fn diagnostic_lines(output: &str) -> impl Iterator<Item = String> + '_ {
    let mut trace = CurlTrace::default();
    output
        .lines()
        .map(sanitize_line)
        .filter(move |line| !trace.contains(line) && !line.trim().is_empty())
}

pub fn parse_output(
    stdout: &str,
    stderr: &str,
) -> (Vec<String>, Vec<String>, BTreeMap<String, Option<String>>) {
    let parsed = parse_freshclam_output(stdout, stderr);
    (parsed.updated, parsed.up_to_date, parsed.rate_limited)
}

fn full_official_download(message: &str) -> Option<String> {
    if let Some(filename) = message
        .strip_prefix("Incremental update failed, trying to download ")
        .or_else(|| {
            message.strip_prefix(
                "Empty CDIFF found. Skip incremental updates for this version and download ",
            )
        })
    {
        return official_database_name(filename).then(|| filename.to_owned());
    }
    let (name, detail) = message.split_once(" database available for ")?;
    if !matches!(
        detail.split_ascii_whitespace().next()?,
        "download" | "update"
    ) {
        return None;
    }
    let name = match name {
        "daily" => "daily.cvd",
        "main" => "main.cvd",
        "bytecode" => "bytecode.cvd",
        name => name,
    };
    official_database_name(name).then(|| name.to_owned())
}

fn parse_freshclam_output(stdout: &str, stderr: &str) -> ParsedFreshclamOutput {
    let mut parsed = ParsedFreshclamOutput::default();
    let mut official_sources = BTreeSet::new();
    let mut custom_sources = BTreeSet::new();
    for output in [stdout, stderr] {
        let mut announced = None;
        for line in diagnostic_lines(output) {
            let message = diagnostic_message(&line);
            if let Some(database) = full_official_download(message) {
                announced = Some(database);
            } else if let Some(source) = message.strip_prefix("Retrieving ") {
                let filename = download_filename(source);
                let database = announced
                    .as_deref()
                    .and_then(|name| name.split_once('.').map(|(stem, _)| stem));
                let Some((name, filename)) = database.zip(filename.as_deref()) else {
                    custom_sources.insert(source.to_owned());
                    announced = None;
                    continue;
                };
                if official_database_name(filename)
                    && filename
                        .split_once('.')
                        .is_some_and(|(stem, _)| stem == name)
                {
                    // Private mirrors can serve a CLD in place of a CVD.
                    official_sources.insert(source.to_owned());
                    announced = None;
                } else if !(filename
                    .split_once('-')
                    .is_some_and(|(stem, _)| stem == name)
                    && (filename.ends_with(".cdiff") || filename.ends_with(".cdiff.sign")))
                {
                    custom_sources.insert(source.to_owned());
                    announced = None;
                }
                // The CDIFF and its signature can precede a full download.
                // The fallback warning may be written to the other pipe.
            } else if message.starts_with("Current working dir is ")
                || message.contains(" updated (version:")
                || message.contains(" is up-to-date")
                || message.contains(" is up to date")
            {
                announced = None;
            }
        }
    }
    // Each pipe preserves its own line order. Only an exact URL can correlate
    // a retrieval in one pipe with a download error in the other.
    for output in [stdout, stderr] {
        parse_diagnostic_stream(output, &official_sources, &custom_sources, &mut parsed);
    }
    parsed
}

fn parse_diagnostic_stream(
    output: &str,
    official_sources: &BTreeSet<String>,
    custom_sources: &BTreeSet<String>,
    parsed: &mut ParsedFreshclamOutput,
) {
    let mut attempt = None;
    let mut rate_limit: Option<DownloadScope> = None;
    for raw_line in diagnostic_lines(output) {
        let raw_line = raw_line.trim();
        let message = diagnostic_message(raw_line);
        let message = message
            .split_once(" (Proxy: ")
            .map_or(message, |(diagnostic, _)| diagnostic);
        if let Some((_, value)) = cooldown_parts(raw_line) {
            rate_limit
                .take()
                .unwrap_or(DownloadScope::Other(None))
                .record(parsed, validated_cooldown(value));
            continue;
        }
        if let Some(database) = full_official_download(message) {
            attempt = Some(DownloadScope::Official(database));
            rate_limit = None;
            continue;
        }
        if let Some(source) = message.strip_prefix("Retrieving ") {
            let database = official_database_in_url(source)
                .filter(|_| official_sources.contains(source) && !custom_sources.contains(source));
            attempt = Some(database.map_or_else(
                || DownloadScope::Other(url_origin(source)),
                DownloadScope::Official,
            ));
            rate_limit = None;
            continue;
        }
        if message.starts_with("Trying to retrieve CVD header from ") {
            attempt = official_database_in_url(message).map(DownloadScope::Official);
            rate_limit = None;
            continue;
        }
        if let Some((code, source)) = download_http_error(message) {
            let database =
                official_database_in_url(source).filter(|_| !custom_sources.contains(source));
            let scope = database.map_or_else(
                || DownloadScope::Other(url_origin(source)),
                DownloadScope::Official,
            );
            rate_limit = (code == 429).then(|| {
                scope.clone().record(parsed, None);
                scope.clone()
            });
            attempt = Some(scope);
            continue;
        }
        if let Some(download) = message
            .strip_prefix("Can't download ")
            .or_else(|| message.strip_prefix("downloadPatchAndApply: Can't download "))
        {
            let (filename, source) = download.split_once(" from ").unwrap_or((download, ""));
            let is_official = !custom_sources.contains(source)
                && (matches!(&attempt, Some(DownloadScope::Official(database)) if database == filename)
                    || (official_sources.contains(source)
                        && official_database_in_url(source).as_deref() == Some(filename)));
            let scope = if is_official {
                DownloadScope::Official(filename.to_owned())
            } else {
                DownloadScope::Other(url_origin(source))
            };
            if attempt.as_ref() != Some(&scope) {
                rate_limit = None;
            }
            attempt = Some(scope);
            continue;
        }
        if message.starts_with("FreshClam received error code 429 ")
            || message.starts_with("FreshClam received error code 403 ")
        {
            let scope = attempt.clone().unwrap_or(DownloadScope::Other(None));
            scope.clone().record(parsed, None);
            rate_limit = Some(scope);
            continue;
        }
        if raw_line.contains(" updated (version: custom database, sigs: ") {
            parsed.custom_updates += 1;
        }
        let masked = mask_output_line(raw_line);
        let line = OUTPUT_URL.replace_all(&masked, "");
        let lower = line.to_ascii_lowercase();
        if lower.contains("custom database") || message.starts_with("Current working dir is ") {
            attempt = None;
            rate_limit = None;
            continue;
        }
        if let Some(database) = database_in(&line) {
            if lower.contains("updated (version:") {
                append_unique(&mut parsed.updated, Some(database.clone()));
            } else if lower.contains("is up-to-date") || lower.contains("is up to date") {
                append_unique(&mut parsed.up_to_date, Some(database.clone()));
            } else {
                continue;
            }
            if matches!(&attempt, Some(DownloadScope::Official(active)) if active == &database) {
                parsed.rate_limited.remove(&database);
            }
            attempt = None;
            rate_limit = None;
        }
    }
}

fn error_message(
    stdout: &str,
    stderr: &str,
    exit_code: i32,
    rate_limited: &BTreeMap<String, Option<String>>,
    updated: &[String],
    current: &[String],
) -> String {
    let output = format!("{stdout}\n{stderr}");
    let lower = output.to_ascii_lowercase();
    if exit_code == 126 {
        return "Authentication cancelled. Database update requires administrator privileges."
            .to_owned();
    }
    if exit_code == 127 && lower.contains("pkexec") {
        return "Authorization failed. You are not authorized to update the database.".to_owned();
    }
    if !rate_limited.is_empty() {
        let rates = rate_limited
            .iter()
            .map(|(database, cooldown)| {
                cooldown
                    .as_ref()
                    .map(|cooldown| format!("{database} until {cooldown}"))
                    .unwrap_or_else(|| database.clone())
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut progress = Vec::new();
        if !updated.is_empty() {
            progress.push(format!("Updated: {}", updated.join(", ")));
        }
        if !current.is_empty() {
            progress.push(format!("Already current: {}", current.join(", ")));
        }
        return if progress.is_empty() {
            format!("Update rate limited for: {rates}.")
        } else {
            format!(
                "Database update partially completed. {}. Rate limited: {rates}.",
                progress.join(". ")
            )
        };
    }
    let diagnostics = || diagnostic_lines(&output);
    if diagnostics().any(|line| {
        let message = diagnostic_message(line.trim());
        message == "Forbidden; Blocked by CDN"
            || message.ends_with(": Forbidden; Blocked by CDN")
            || message.starts_with("FreshClam received error code 403 ")
    }) {
        return "Update blocked by CDN. This may be due to rate limiting. Please wait and try again later.".to_owned();
    }
    if diagnostics().any(|line| {
        let message = diagnostic_message(line.trim());
        message == "Too many requests; Retry later"
            || message.ends_with(": Too many requests; Retry later")
            || message.starts_with("FreshClam received error code 429 ")
            || download_http_error(message).is_some_and(|(code, _)| code == 429)
    }) {
        return "Update rate limited by mirror. Please wait a few minutes and try again."
            .to_owned();
    }
    if lower.contains("mirror") && (lower.contains("down") || lower.contains("unavailable")) {
        return "ClamAV mirror is currently unavailable. Please try again later.".to_owned();
    }
    if ["certificate", "ssl error", "tls error", "verify failed"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return "SSL/TLS certificate error. The mirror may have configuration issues.".to_owned();
    }
    if lower.contains("timeout") || lower.contains("timed out") {
        return "Connection timed out. Please check your network connection.".to_owned();
    }
    if lower.contains("not authorized") || lower.contains("authorization") {
        return "Authorization failed. Please try again and enter your password.".to_owned();
    }
    if diagnostics().any(|line| {
        let message = diagnostic_message(line.trim());
        message.ends_with(" is locked by another process")
            || message.ends_with(" is locked by another process.")
            || message.starts_with("Failed to lock the log file ")
    }) {
        return "Database is locked. Another freshclam instance may be running.".to_owned();
    }
    if lower.contains("permission denied") {
        return "Permission denied. You may need elevated privileges to update the database."
            .to_owned();
    }
    if lower.contains("can't connect") || lower.contains("connection") {
        return "Connection error. Please check your network connection.".to_owned();
    }
    if lower.contains("can't resolve") || lower.contains("host not found") {
        return "DNS resolution failed. Please check your network settings.".to_owned();
    }
    if !stderr.trim().is_empty() {
        return stderr.trim().to_owned();
    }
    "Update failed with an unknown error. Check the logs for details.".to_owned()
}

pub fn interpret_result(stdout: String, stderr: String, exit_code: i32) -> UpdateResult {
    interpret_update_result(stdout, stderr, exit_code, false)
}

fn interpret_update_result(
    stdout: String,
    stderr: String,
    exit_code: i32,
    staged: bool,
) -> UpdateResult {
    let failed_custom_source = if exit_code == 0 {
        None
    } else {
        failed_custom_source(&stdout, &stderr)
    };
    let ParsedFreshclamOutput {
        updated: mut updated_databases,
        up_to_date: mut up_to_date_databases,
        rate_limited: rate_limited_databases,
        other_rate_limits,
        custom_updates,
    } = parse_freshclam_output(&stdout, &stderr);
    let databases_updated = if staged {
        if exit_code == 0 {
            stdout
                .lines()
                .next_back()
                .and_then(|line| line.strip_prefix(PROMOTED_COUNT_PREFIX))
                .and_then(|count| count.parse::<usize>().ok())
                .unwrap_or(0)
        } else {
            0
        }
    } else {
        updated_databases.len() + custom_updates
    };
    let stdout = safe_output(&stdout);
    let stderr = safe_output(&stderr);
    if staged && databases_updated == 0 {
        // No staged databases reached the live directory.
        updated_databases.clear();
        up_to_date_databases.clear();
    }
    let status = if exit_code == 0 {
        if !rate_limited_databases.is_empty() || !other_rate_limits.is_empty() {
            UpdateStatus::Warning
        } else if databases_updated == 0 {
            UpdateStatus::UpToDate
        } else {
            UpdateStatus::Success
        }
    } else {
        UpdateStatus::Error
    };
    let error_message = (status == UpdateStatus::Error).then(|| {
        error_message(
            &stdout,
            &stderr,
            exit_code,
            &rate_limited_databases,
            &updated_databases,
            &up_to_date_databases,
        )
    });
    UpdateResult {
        status,
        stdout,
        stderr,
        exit_code,
        databases_updated,
        error_message,
        update_method: UpdateMethod::Manual,
        updated_databases,
        up_to_date_databases,
        rate_limited_databases,
        other_rate_limits: other_rate_limits
            .into_iter()
            .map(|(origin, cooldown)| OtherRateLimit { origin, cooldown })
            .collect(),
        failed_custom_source,
        service_confirmed: false,
    }
}

fn systemd_unit_exists(name: &str) -> bool {
    run_host(
        "systemctl",
        &[
            "show".to_owned(),
            "-p".to_owned(),
            "LoadState".to_owned(),
            "--value".to_owned(),
            name.to_owned(),
        ],
        Some(5),
    )
    .map(|output| {
        output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "loaded"
    })
    .unwrap_or(false)
}

pub fn freshclam_service() -> (FreshclamServiceStatus, Option<String>) {
    let mut encountered_error = false;
    for name in SERVICE_NAMES {
        let output = run_host(
            "systemctl",
            &["is-active".to_owned(), name.to_owned()],
            Some(5),
        );
        let Ok(output) = output else {
            encountered_error = true;
            continue;
        };
        let state = String::from_utf8_lossy(&output.stdout)
            .trim()
            .to_ascii_lowercase();
        if output.status.success() && state == "active" {
            let pid = service_main_pid(name).or_else(pidof_freshclam);
            return (FreshclamServiceStatus::Running, pid);
        }
        if matches!(
            state.as_str(),
            "inactive" | "failed" | "activating" | "deactivating"
        ) && systemd_unit_exists(name)
        {
            return (FreshclamServiceStatus::Stopped, None);
        }
    }
    if encountered_error {
        (FreshclamServiceStatus::Unknown, None)
    } else {
        (FreshclamServiceStatus::NotFound, None)
    }
}

/// The main process of a systemd unit, shown as the service PID.
fn service_main_pid(unit: &str) -> Option<String> {
    run_host(
        "systemctl",
        &[
            "show".to_owned(),
            "--property=MainPID".to_owned(),
            "--value".to_owned(),
            unit.to_owned(),
        ],
        Some(5),
    )
    .ok()
    .filter(|output| output.status.success())
    .and_then(|output| {
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u32>()
            .ok()
    })
    .filter(|pid| *pid > 0)
    .map(|pid| pid.to_string())
}

fn pidof_freshclam() -> Option<String> {
    run_host("pidof", &["freshclam".to_owned()], Some(5))
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .next()
                .map(str::to_owned)
        })
}

/// The active freshclam unit, resolved right before the signal is sent.
fn active_service_unit() -> Option<&'static str> {
    SERVICE_NAMES.into_iter().find(|name| {
        run_host(
            "systemctl",
            &["is-active".to_owned(), (*name).to_owned()],
            Some(5),
        )
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "active"
        })
    })
}

const SIGNAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Covers the authorization dialog of the elevated attempt.
const SIGNAL_AUTH_TIMEOUT: Duration = Duration::from_secs(120);
const SIGNAL_OUTPUT_LIMIT: usize = 4096;

/// How long the service path waits for a stale database to change.
#[derive(Clone, Copy, Debug)]
struct ServiceWait {
    timeout: Duration,
    poll: Duration,
}

impl ServiceWait {
    const DEFAULT: Self = Self {
        timeout: Duration::from_secs(60),
        poll: Duration::from_secs(2),
    };
}

/// The audit still reports a database up to this many days old as current.
const STALE_DATABASE_DAYS: u64 = 3;
/// Upper bound for one header check, so a hung host command cannot stall the wait.
const DAILY_PROBE_MAX: Duration = Duration::from_secs(5);

/// Version and build time from the header of the daily signature database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DailySignatures {
    version: u64,
    built: std::time::SystemTime,
}

/// Reads the daily database header in `dir`, preferring the newer of
/// `daily.cld` and `daily.cvd`. Only a new header proves an update; a file
/// that was merely rewritten or touched keeps its version.
/// Both reads share `deadline`; none starts once it has passed.
fn read_daily_signatures(
    dir: &str,
    deadline: Instant,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Option<DailySignatures> {
    let dir = dir.trim_end_matches('/');
    ["daily.cld", "daily.cvd"]
        .into_iter()
        .filter_map(|name| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let path = format!("{dir}/{name}");
            let output = crate::host_probe::run_limited_command_cancellable(
                "head",
                &["-c", "512", "--", &path],
                remaining,
                1024,
                cancelled,
            );
            if output.code != Some(0) || output.timed_out || output.cancelled {
                return None;
            }
            crate::audit::parse_cvd_version(output.stdout.as_bytes())
                .map(|(version, built)| DailySignatures { version, built })
        })
        .max_by_key(|signatures| signatures.version)
}

/// Turns an accepted wake-up signal into an update result.
///
/// The service updates asynchronously, so the signal alone proves nothing.
/// A current database is reported as requested. A stale one must get a newer
/// daily signature version within the wait; otherwise the result is a
/// warning instead of a misleading success (#456).
fn await_service_update(
    ctx: &Context,
    id: &str,
    message: String,
    before: Option<DailySignatures>,
    mut probe: impl FnMut(Instant) -> Option<DailySignatures>,
    cancelled: &std::sync::atomic::AtomicBool,
    wait: ServiceWait,
) -> UpdateResult {
    let mut result = UpdateResult::service_requested(message);
    let Some(before) = before else {
        return result;
    };
    let age_days = std::time::SystemTime::now()
        .duration_since(before.built)
        .map_or(0, |age| age.as_secs() / 86_400);
    if age_days <= STALE_DATABASE_DAYS {
        return result;
    }
    let seconds = wait.timeout.as_secs().to_string();
    let waiting = crate::i18n::translate(
        ctx,
        // Translators: Keep `freshclam` unchanged; preserve `{seconds}`.
        "Waiting up to {seconds} seconds for the freshclam service to update the database…",
    )
    .replace("{seconds}", &seconds);
    ctx.emit("update-progress", json!({"id": id, "line": waiting}));
    let is_cancelled = || cancelled.load(std::sync::atomic::Ordering::Acquire);
    let cancel = |stdout: String| {
        let mut cancelled = UpdateResult::cancelled(stdout, String::new(), -1);
        cancelled.update_method = UpdateMethod::ServiceSignal;
        cancelled
    };
    let deadline = Instant::now() + wait.timeout;
    let mut next_probe = Instant::now() + wait.poll;
    loop {
        if is_cancelled() {
            return cancel(result.stdout);
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if now >= next_probe {
            let probe_deadline = deadline.min(now + DAILY_PROBE_MAX);
            let updated =
                probe(probe_deadline).is_some_and(|current| current.version > before.version);
            // A cancel during the read wins over its result.
            if is_cancelled() {
                return cancel(result.stdout);
            }
            if updated {
                result.service_confirmed = true;
                result.stdout.push('\n');
                result.stdout.push_str(&crate::i18n::translate(
                    ctx,
                    // Translators: Keep `freshclam` unchanged.
                    "The freshclam service updated the virus database.",
                ));
                return result;
            }
            next_probe = Instant::now() + wait.poll;
        }
        thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    let days = age_days.to_string();
    let message = trnf(
        ctx,
        // Translators: Keep `freshclam` and `sudo journalctl -u clamav-freshclam -n 50` unchanged; preserve `{days}` and `{seconds}`.
        "The freshclam service accepted the update request, but the virus database is still {days} day old after {seconds} seconds. The update may still be running, or the service is failing. Check its log, for example: sudo journalctl -u clamav-freshclam -n 50",
        // Translators: Keep `freshclam` and `sudo journalctl -u clamav-freshclam -n 50` unchanged; preserve `{days}` and `{seconds}`.
        "The freshclam service accepted the update request, but the virus database is still {days} days old after {seconds} seconds. The update may still be running, or the service is failing. Check its log, for example: sudo journalctl -u clamav-freshclam -n 50",
        age_days,
        &[("{days}", &days), ("{seconds}", &seconds)],
    );
    result.status = UpdateStatus::Warning;
    result.stderr = message.clone();
    result.error_message = Some(message);
    result
}

/// What became of the wake-up signal.
#[derive(Debug, PartialEq)]
enum ServiceSignal {
    Sent(String),
    Failed(String),
    /// The job was cancelled. Once the elevated command may already have
    /// reached systemd, the note says so instead of promising nothing was sent.
    Cancelled(String),
}

/// Wakes the running service for an update unless the job was cancelled.
///
/// systemd delivers the signal to the main process of the unit at the moment
/// of delivery, so a service that restarted meanwhile, even during the
/// authorization dialog, never gets it at a stale PID. `--kill-who` is the
/// systemd 249 spelling; newer releases accept it as a prefix of
/// `--kill-whom`. The direct attempt runs through `run`; the authorized one
/// through `elevate`, only with the verified paths from `elevation`. Both
/// stop on a cancel.
fn signal_current_service(
    ctx: &Context,
    cancelled: &std::sync::atomic::AtomicBool,
    resolve_unit: impl FnOnce() -> Option<&'static str>,
    elevation: impl FnOnce() -> Option<Result<Elevation, String>>,
    run: impl FnOnce(&[&str]) -> crate::host_probe::LimitedCommandOutput,
    elevate: impl FnOnce(Elevation, &[&str]) -> crate::host_probe::LimitedCommandOutput,
) -> ServiceSignal {
    let is_cancelled = || cancelled.load(std::sync::atomic::Ordering::Acquire);
    let nothing_sent = || ServiceSignal::Cancelled(String::new());
    if is_cancelled() {
        return nothing_sent();
    }
    let unit = resolve_unit();
    if is_cancelled() {
        return nothing_sent();
    }
    let Some(unit) = unit else {
        return ServiceSignal::Failed(crate::i18n::translate(
            ctx,
            // Translators: Keep `freshclam` unchanged.
            "Could not find the running freshclam service",
        ));
    };
    let sent = || {
        ServiceSignal::Sent(
            crate::i18n::translate(
                ctx,
                // Translators: Keep `freshclam` unchanged; preserve `{unit}` as the systemd service name.
                "Update signal sent to the freshclam service ({unit})",
            )
            .replace("{unit}", unit),
        )
    };
    let kill = ["kill", "--kill-who=main", "--signal=SIGUSR1", unit];
    let direct = run(&[&["--no-ask-password"], &kill[..]].concat());
    if direct.cancelled {
        return nothing_sent();
    }
    if direct.code == Some(0) {
        return sent();
    }
    let failed = |output: &crate::host_probe::LimitedCommandOutput| {
        ServiceSignal::Failed(match output.code {
            _ if output.timed_out => "Failed to send signal: timed out".to_owned(),
            Some(code) => format!("Failed to send signal: exit code {code}"),
            None => "Failed to send signal: the command did not finish".to_owned(),
        })
    };
    if is_cancelled() {
        return nothing_sent();
    }
    let elevation = elevation();
    if is_cancelled() {
        return nothing_sent();
    }
    let elevation = match elevation {
        None => return failed(&direct),
        Some(Err(message)) => return ServiceSignal::Failed(message),
        Some(Ok(elevation)) => elevation,
    };
    let elevated = elevate(elevation, &kill);
    if elevated.cancelled {
        // After authorization the command runs as root, beyond the reach of
        // the cancel; it may already have reached systemd.
        return ServiceSignal::Cancelled(crate::i18n::translate(
            ctx,
            // Translators: Keep `freshclam` unchanged.
            "Cancelled after administrator authorization was requested. The update signal may already have been sent to the freshclam service.",
        ));
    }
    if elevated.code == Some(0) {
        sent()
    } else {
        failed(&elevated)
    }
}

const TRUSTED_SYSTEMCTL_PATHS: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];

/// The verified absolute programs for the authorized `systemctl` call.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Elevation {
    pkexec: &'static str,
    systemctl: &'static str,
}

/// Picks the programs that run as root. Only `/usr/bin/pkexec` and a
/// `systemctl` in `/usr/bin` or `/bin` that pass `trusted` qualify; nothing
/// found on `PATH` does. `None` means pkexec is not installed at all, so
/// there is no authorization to ask for. An installed but unverified pkexec
/// or systemctl is an error: the call is not made.
fn resolve_elevation(
    ctx: &Context,
    trusted: impl Fn(&str) -> bool,
    pkexec_installed: impl FnOnce() -> bool,
) -> Option<Result<Elevation, String>> {
    use crate::host_probe::PKEXEC_PATH;
    let untrusted = || {
        Err(crate::i18n::translate(
            ctx,
            // Translators: Keep `pkexec`, `systemctl`, `/usr/bin` and `/bin` unchanged.
            "Administrator authorization was not requested: pkexec and systemctl must be trusted system programs in /usr/bin or /bin.",
        ))
    };
    if !trusted(PKEXEC_PATH) {
        return pkexec_installed().then(untrusted);
    }
    Some(
        system_tool_paths(&TRUSTED_SYSTEMCTL_PATHS, nixos_tool!("systemctl"))
            .into_iter()
            .find(|path| trusted(path))
            .map(|systemctl| Elevation {
                pkexec: PKEXEC_PATH,
                systemctl,
            })
            .map_or_else(untrusted, Ok),
    )
}

/// Runs `systemctl <args>` through pkexec with verified paths. Where a
/// trusted `timeout` exists, the privileged watchdog bounds the root process,
/// as for the other administrator probes. Without one (BusyBox, uutils
/// before 0.8) the command runs under plain pkexec, like the forced database
/// update.
fn elevated_systemctl(
    elevation: Elevation,
    args: &[&str],
    cancelled: &std::sync::atomic::AtomicBool,
) -> crate::host_probe::LimitedCommandOutput {
    use crate::host_probe::{
        run_limited_command_cancellable, run_privileged_probe, trusted_timeout_path,
    };
    // `run_privileged_probe` runs `/usr/bin/pkexec`, the only pkexec
    // `resolve_elevation` accepts.
    if let Some(timeout) = trusted_timeout_path(Some(cancelled)) {
        return run_privileged_probe(
            timeout,
            elevation.systemctl,
            args,
            SIGNAL_OUTPUT_LIMIT,
            cancelled,
        );
    }
    run_limited_command_cancellable(
        elevation.pkexec,
        &[&[elevation.systemctl], args].concat(),
        SIGNAL_AUTH_TIMEOUT,
        SIGNAL_OUTPUT_LIMIT,
        cancelled,
    )
}

/// Whether a FreshClam configuration, or the file a link of it resolves to,
/// belongs to the detected installation. Distribution installs use the
/// system config directories; NixOS links the generated files there from
/// /nix/store. Other installs keep their configuration below their prefix.
fn config_belongs_to_installation(
    path: &Path,
    prefix: &str,
    distro_installation: bool,
    nixos_installation: bool,
) -> bool {
    if distro_installation {
        path.starts_with("/etc")
            || path.starts_with("/usr/etc")
            || (nixos_installation && path.starts_with(NIX_STORE))
    } else {
        path.starts_with(prefix)
    }
}

/// The search path of the elevated update script. NixOS links its system
/// tools from the current system generation instead of /usr/bin.
fn update_script_path(nixos_host: bool) -> &'static str {
    if nixos_host {
        "/usr/bin:/usr/sbin:/bin:/sbin:/run/current-system/sw/bin"
    } else {
        "/usr/bin:/usr/sbin:/bin:/sbin"
    }
}

pub fn force_update_script() -> &'static str {
    include_str!("freshclam-update.sh")
}

// Resolve on the host so symlinks and Flatpak find the same installation.
fn resolved_host_path(readlink: &str, path: &str) -> Option<String> {
    let resolved = run_limited_command(readlink, &["-f", "--", path], Duration::from_secs(2), 4096);
    let executable = resolved
        .stdout
        .strip_suffix('\n')
        .unwrap_or(&resolved.stdout);
    (resolved.code == Some(0)
        && !resolved.truncated
        && !resolved.invalid_utf8
        && !executable.contains(['\n', '\r', '\0'])
        && Path::new(executable).is_absolute())
    .then(|| executable.to_owned())
}

fn clamconf_config_path(clamconf: &str) -> Option<String> {
    let report = run_limited_command(clamconf, &[], Duration::from_secs(3), 256 * 1024);
    // Only use the heading. The report can contain proxy credentials,
    // and an unreadable config appears as missing in its body.
    let dir = Path::new(
        report
            .stdout
            .lines()
            .next()?
            .strip_prefix("Checking configuration files in ")?,
    );
    if report.code != Some(0) || !dir.is_absolute() {
        return None;
    }
    dir.join("freshclam.conf").to_str().map(str::to_owned)
}

fn clamconf_database_default(clamconf: &str) -> Option<String> {
    // The generated example reports the compiled default without opening
    // the installed config.
    let example = run_limited_command(
        clamconf,
        &["--generate-config=freshclam.conf"],
        Duration::from_secs(3),
        256 * 1024,
    );
    if example.code != Some(0) || example.truncated || example.invalid_utf8 {
        return None;
    }
    example
        .stdout
        .lines()
        .zip(example.stdout.lines().skip(1))
        .find_map(|(default, setting)| {
            setting.strip_prefix("#DatabaseDirectory ")?;
            let path = default.strip_prefix("# Default: ")?;
            (Path::new(path).is_absolute() && !path.contains(['\r', '\0'])).then(|| path.to_owned())
        })
}

fn freshclam_update_args(freshclam: &str, force: bool, config_path: Option<&str>) -> Vec<String> {
    freshclam_command_args(freshclam, if force { "1" } else { "0" }, config_path)
}

fn freshclam_prefix(executable: &Path) -> &str {
    executable
        .parent()
        .filter(|bin| {
            matches!(
                bin.file_name().and_then(|name| name.to_str()),
                Some("bin" | "sbin")
            )
        })
        .and_then(Path::parent)
        .and_then(Path::to_str)
        .unwrap_or_default()
}

fn freshclam_command_args(freshclam: &str, mode: &str, config_path: Option<&str>) -> Vec<String> {
    let resolved = resolved_host_path("readlink", freshclam);
    let executable = Path::new(resolved.as_deref().unwrap_or(freshclam));
    let prefix = freshclam_prefix(executable);
    let clamconf = executable.with_file_name("clamconf");
    let reported_config = if config_path.is_none() {
        clamconf.to_str().and_then(clamconf_config_path)
    } else {
        None
    };
    let database_default = if mode != "0" {
        clamconf
            .to_str()
            .and_then(clamconf_database_default)
            .or_else(|| {
                // Debian splits the companion into a separate package. Retain
                // the system database default for distro FreshClam installs.
                matches!(prefix, "/usr" | "/").then(|| freshclam_database_dir(None))
            })
    } else {
        None
    };

    let prefix = prefix.to_owned();
    let mut args = vec![
        "-c".to_owned(),
        force_update_script().to_owned(),
        "clamui-freshclam".to_owned(),
        mode.to_owned(),
        freshclam.to_owned(),
        config_path.unwrap_or_default().to_owned(),
        reported_config.unwrap_or_default(),
        prefix,
        database_default.unwrap_or_default(),
    ];
    args.extend(FRESHCLAM_CONFIGS.map(str::to_owned));
    args
}

fn update_command(freshclam: &str, force: bool, config_path: Option<&str>) -> AppResult<Command> {
    use crate::host_probe::{trusted_host_config, trusted_host_executable, PKEXEC_PATH};
    let trusted = |path: &str| trusted_host_executable(path, None);
    if !trusted(PKEXEC_PATH) {
        if host_binary("pkexec").is_some() {
            return Err("Administrator authorization requires a trusted system pkexec".into());
        }
        return Ok(host_command(
            "sh",
            &freshclam_update_args(freshclam, force, config_path),
        ));
    }

    trusted_update_command(freshclam, force, config_path, trusted, trusted_host_config)
}

fn trusted_update_command(
    detected: &str,
    force: bool,
    config_path: Option<&str>,
    trusted: impl Fn(&str) -> bool,
    trusted_host_config: impl Fn(&str) -> Option<ConfigOwner>,
) -> AppResult<Command> {
    let shell = system_tool_paths(&["/usr/bin/sh", "/bin/sh"], nixos_tool!("sh"))
        .into_iter()
        .find(|path| trusted(path))
        .ok_or("Administrator authorization requires a trusted system shell")?;
    if !trusted(detected) {
        return Err("Administrator authorization requires a trusted FreshClam executable".into());
    }
    elevated_update_command(
        shell,
        detected,
        config_path,
        force,
        trusted,
        trusted_host_config,
    )
}

fn elevated_update_command(
    shell: &str,
    freshclam: &str,
    config: Option<&str>,
    force: bool,
    trusted: impl Fn(&str) -> bool,
    trusted_config: impl Fn(&str) -> Option<ConfigOwner>,
) -> AppResult<Command> {
    use crate::host_probe::PKEXEC_PATH;

    let readlink = system_tool_paths(&["/usr/bin/readlink"], nixos_tool!("readlink"))
        .into_iter()
        .find(|path| trusted(path));
    let explicit_owner = config
        .map(|path| {
            trusted_config(path)
                .ok_or("Administrator authorization requires a trusted FreshClam configuration")
        })
        .transpose()?;
    let resolved = readlink.and_then(|readlink| resolved_host_path(readlink, freshclam));
    if resolved.as_deref().is_some_and(|path| !trusted(path)) {
        return Err("Administrator authorization requires a trusted FreshClam executable".into());
    }
    let freshclam = resolved.as_deref().unwrap_or(freshclam);
    let executable = Path::new(freshclam);
    let prefix = freshclam_prefix(executable);
    let is_distro_prefix = |prefix: &str| matches!(prefix, "/" | "/usr");
    // A resolved store path only passed `trusted` as the FreshClam of the
    // NixOS system generation, whose configuration lives in /etc.
    let nixos_installation = resolved.is_some() && prefix.starts_with(NIX_STORE);
    let distro_installation =
        resolved.is_some() && (is_distro_prefix(prefix) || nixos_installation);
    let companion = (resolved.is_some() && (force || config.is_none()))
        .then(|| executable.with_file_name("clamconf"));

    let companion = companion
        .as_deref()
        .and_then(Path::to_str)
        .filter(|path| trusted(path));
    let companion = if let Some(companion) = companion {
        let target = readlink
            .and_then(|readlink| resolved_host_path(readlink, companion))
            .filter(|path| trusted(path));
        let target = target.filter(|path| {
            let path = Path::new(path);
            let target_prefix = freshclam_prefix(path);
            // The system tool directories can resolve through /usr on merged-/usr systems.
            path.parent() == executable.parent()
                || (!prefix.is_empty() && prefix == target_prefix)
                || (is_distro_prefix(prefix) && is_distro_prefix(target_prefix))
        });
        Some(target.ok_or("Cannot verify the matching clamconf for this FreshClam installation.")?)
    } else {
        None
    };
    let companion = companion.as_deref();
    let database_default = if force {
        companion.and_then(clamconf_database_default)
    } else {
        None
    };
    let belongs_to_installation = |path: &Path| {
        config_belongs_to_installation(path, prefix, distro_installation, nixos_installation)
    };
    let matching_config = |path: &str| {
        if resolved.is_none()
            || prefix.is_empty()
            || !belongs_to_installation(Path::new(path))
            || !readlink
                .and_then(|readlink| resolved_host_path(readlink, path))
                .is_some_and(|target| belongs_to_installation(Path::new(&target)))
        {
            return None;
        }
        trusted_config(path)
    };
    let reported_config = if config.is_none() {
        companion
            .and_then(clamconf_config_path)
            .and_then(|path| matching_config(&path).map(|owner| (path, owner)))
    } else {
        None
    };
    let mut candidates = Vec::new();
    if config.is_none() {
        if distro_installation {
            candidates.extend(
                FRESHCLAM_CONFIGS
                    .into_iter()
                    .filter_map(|path| matching_config(path).map(|owner| (path.to_owned(), owner))),
            );
        }
        if !prefix.is_empty() {
            for suffix in ["etc/freshclam.conf", "etc/clamav/freshclam.conf"] {
                let path = format!("{}/{suffix}", prefix.trim_end_matches('/'));
                if !candidates.iter().any(|(candidate, _)| candidate == &path) {
                    if let Some(owner) = matching_config(&path) {
                        candidates.push((path, owner));
                    }
                }
            }
        }
        if reported_config.is_none() && candidates.is_empty() {
            return Err("No trusted configuration was found for this FreshClam installation. Select the FreshClam configuration file explicitly.".into());
        }
    }
    let script = format!(
        "PATH={}; export PATH\n{}",
        update_script_path(crate::host::nixos_host()),
        force_update_script()
    );
    let script_args = |mode, config: Option<&str>| {
        [
            "-c",
            script.as_str(),
            "clamui-freshclam",
            mode,
            freshclam,
            config.unwrap_or_default(),
            reported_config
                .as_ref()
                .map(|(path, _)| path.as_str())
                .unwrap_or_default(),
            prefix,
            database_default.as_deref().unwrap_or_default(),
            "--trusted-configs",
        ]
        .into_iter()
        .chain(candidates.iter().map(|(path, _)| path.as_str()))
        .map(str::to_owned)
        .collect::<Vec<_>>()
    };
    // If any automatic choice needs a privilege drop, resolve the exact
    // config using the same shell selector before building the root command.
    // Selection only inspects paths; the service account opens the file.
    let automatic_configs = || reported_config.iter().chain(candidates.iter());
    let selected = if automatic_configs().any(|(_, owner)| *owner != ConfigOwner::Root) {
        let selection_args = script_args("select", None);
        let selection = run_limited_command(
            shell,
            &selection_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            Duration::from_secs(5),
            4096,
        );
        if selection.code == Some(4) {
            return Err("Multiple FreshClam configuration files were found. Select the FreshClam configuration file explicitly.".into());
        }
        let path = selection
            .stdout
            .strip_suffix('\n')
            .unwrap_or(&selection.stdout);
        let selected = automatic_configs().find(|(candidate, _)| candidate == path);
        if selection.code != Some(0)
            || selection.truncated
            || selection.invalid_utf8
            || selected.is_none()
        {
            return Err("Cannot locate the FreshClam configuration file. Select the FreshClam configuration file explicitly.".into());
        }
        selected
    } else {
        None
    };
    let config = config.or_else(|| selected.map(|(path, _)| path.as_str()));
    let owner = explicit_owner.or_else(|| selected.map(|(_, owner)| *owner));
    let mut args = Vec::new();
    if let Some(ConfigOwner::Service { uid, gid }) = owner {
        let setpriv = system_tool_paths(&["/usr/bin/setpriv", "/bin/setpriv"], nixos_tool!("setpriv"))
            .into_iter()
            .find(|path| trusted(path))
            .ok_or("Administrator authorization requires a trusted setpriv for a service-owned FreshClam configuration")?;
        args.extend([
            setpriv.to_owned(),
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--clear-groups".to_owned(),
            "--no-new-privs".to_owned(),
            "--inh-caps=-all".to_owned(),
            "--ambient-caps=-all".to_owned(),
            "--bounding-set=-all".to_owned(),
            "--reset-env".to_owned(),
            "--".to_owned(),
        ]);
    } else if force && database_default.is_none() {
        // Use the same parser as the privileged script, in read-only status mode.
        let status_args = script_args("status", config);
        let status_args = status_args.iter().map(String::as_str).collect::<Vec<_>>();
        match read_freshclam_status_database_dir(shell, &status_args) {
            // The authorized process can read a trusted config that the desktop user cannot.
            Ok(_) | Err(Some(CONFIG_UNREADABLE)) => {}
            Err(Some(AMBIGUOUS_CONFIG)) => {
                return Err("Multiple FreshClam configuration files were found. Select the FreshClam configuration file explicitly.".into());
            }
            Err(_) => {
                return Err("Cannot determine the FreshClam database directory before authorization. Set an absolute DatabaseDirectory or install the matching clamconf.".into());
            }
        }
    }
    args.push(shell.to_owned());
    args.extend(script_args(if force { "1" } else { "0" }, config));
    Ok(host_command(PKEXEC_PATH, &args))
}

#[cfg(unix)]
fn isolate_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
}
#[cfg(not(unix))]
fn isolate_process_group(_command: &mut Command) {}

fn terminate_group(pid: u32, signal: &str) {
    let _ = run_host(
        "kill",
        &[
            "-s".to_owned(),
            signal.to_owned(),
            "--".to_owned(),
            format!("-{pid}"),
        ],
        Some(5),
    );
}

enum UpdateOutput {
    Bytes(bool, Vec<u8>),
    End(bool),
}

fn pipe_output<R: Read + Send + 'static>(
    mut reader: R,
    stderr: bool,
    sender: mpsc::Sender<UpdateOutput>,
    last_activity: Arc<Mutex<Instant>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buffer = [0; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    *last_activity
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                    if sender
                        .send(UpdateOutput::Bytes(stderr, buffer[..count].to_vec()))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = sender.send(UpdateOutput::End(stderr));
    })
}

#[derive(Default)]
struct UpdateOutputBuffer {
    stdout: String,
    stderr: String,
    stdout_pending: Vec<u8>,
    stdout_trace: CurlTrace,
    stderr_trace: CurlTrace,
    stderr_pending: Vec<u8>,
}

impl UpdateOutputBuffer {
    fn receive(&mut self, ctx: &Context, id: &str, output: UpdateOutput) {
        let (is_stderr, bytes, finished) = match output {
            UpdateOutput::Bytes(is_stderr, bytes) => (is_stderr, bytes, false),
            UpdateOutput::End(is_stderr) => (is_stderr, Vec::new(), true),
        };
        let (pending, trace, target) = if is_stderr {
            (
                &mut self.stderr_pending,
                &mut self.stderr_trace,
                &mut self.stderr,
            )
        } else {
            (
                &mut self.stdout_pending,
                &mut self.stdout_trace,
                &mut self.stdout,
            )
        };
        let search_from = pending.len();
        pending.extend_from_slice(&bytes);
        let mut start = 0;
        for (index, byte) in pending.iter().enumerate().skip(search_from) {
            if *byte == b'\n' {
                let mut line = &pending[start..index];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                append_update_line(
                    ctx,
                    id,
                    target,
                    trace,
                    String::from_utf8_lossy(line).as_ref(),
                );
                start = index + 1;
            }
        }
        if start != 0 {
            pending.drain(..start);
        }
        if finished && !pending.is_empty() {
            let line = String::from_utf8_lossy(pending);
            append_update_line(ctx, id, target, trace, line.as_ref());
            pending.clear();
        }
    }

    fn finish(&mut self, ctx: &Context, id: &str) {
        self.receive(ctx, id, UpdateOutput::End(false));
        self.receive(ctx, id, UpdateOutput::End(true));
    }
}

fn append_update_line(
    ctx: &Context,
    id: &str,
    target: &mut String,
    trace: &mut CurlTrace,
    line: &str,
) {
    let sanitized = sanitize_line(line);
    if !trace.contains(&sanitized) {
        ctx.emit(
            "update-progress",
            json!({"id": id, "line": mask_output_line(&sanitized)}),
        );
    }
    target.push_str(line);
    target.push('\n');
}

fn drain_update_output(
    ctx: &Context,
    id: &str,
    receiver: &mpsc::Receiver<UpdateOutput>,
    output: &mut UpdateOutputBuffer,
    wait: Duration,
) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(chunk) => output.receive(ctx, id, chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => return true,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

fn join_readers(readers: Vec<thread::JoinHandle<()>>) {
    for reader in readers {
        let _ = reader.join();
    }
}

fn run_manual(
    ctx: &Context,
    id: &str,
    freshclam: Option<&str>,
    force: bool,
    config_path: Option<&str>,
    cancelled: &std::sync::atomic::AtomicBool,
) -> UpdateResult {
    if let Some(pid) = pidof_freshclam() {
        return UpdateResult::error(
            crate::i18n::translate(
                ctx,
                // Translators: Keep `freshclam`, `PID`, and `sudo systemctl stop clamav-freshclam` unchanged; preserve `{pid}` as the process identifier.
                "Another freshclam instance is running (PID {pid}). Stop it first: sudo systemctl stop clamav-freshclam",
            )
            .replace("{pid}", &pid),
        );
    }
    let Some(freshclam) = freshclam else {
        return UpdateResult::error("freshclam executable not found".to_owned());
    };
    let command = match update_command(freshclam, force, config_path) {
        Ok(command) => command,
        Err(error) => return UpdateResult::error(error),
    };
    let settings = ctx.settings().unwrap_or(Value::Null);
    let minutes = crate::settings::update_inactivity_timeout_minutes(&settings);
    run_update_command(
        ctx,
        id,
        command,
        cancelled,
        force,
        Duration::from_secs(minutes * 60),
        minutes,
    )
}

fn timeout_result(
    ctx: &Context,
    output: UpdateOutputBuffer,
    exit_code: i32,
    minutes: u64,
) -> UpdateResult {
    let message = trnf(
        ctx,
        "Update timed out after {minutes} minute without output",
        "Update timed out after {minutes} minutes without output",
        minutes,
        &[("{minutes}", &minutes.to_string())],
    );
    let mut result = UpdateResult::error(message);
    result.stdout = safe_output(&output.stdout);
    result.stderr = safe_output(&output.stderr);
    result.exit_code = exit_code;
    result
}

fn run_update_command(
    ctx: &Context,
    id: &str,
    mut command: Command,
    cancelled: &std::sync::atomic::AtomicBool,
    staged: bool,
    inactivity_timeout: Duration,
    timeout_minutes: u64,
) -> UpdateResult {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    isolate_process_group(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return UpdateResult::error(format!("Update failed: {error}")),
    };
    let (sender, receiver) = mpsc::channel();
    let mut readers = Vec::new();
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    if let Some(stdout) = child.stdout.take() {
        readers.push(pipe_output(
            stdout,
            false,
            sender.clone(),
            Arc::clone(&last_activity),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(pipe_output(
            stderr,
            true,
            sender.clone(),
            Arc::clone(&last_activity),
        ));
    }
    drop(sender);
    let mut output = UpdateOutputBuffer::default();
    let mut terminated = None;
    let mut killed = false;
    let mut timed_out = false;
    loop {
        for _ in 0..256 {
            match receiver.try_recv() {
                Ok(chunk) => output.receive(ctx, id, chunk),
                Err(_) => break,
            }
        }
        let should_terminate = cancelled.load(std::sync::atomic::Ordering::Acquire)
            || last_activity
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .elapsed()
                >= inactivity_timeout;
        if should_terminate && terminated.is_none() {
            timed_out = !cancelled.load(std::sync::atomic::Ordering::Acquire);
            terminate_group(child.id(), "TERM");
            terminated = Some(Instant::now());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let output_complete = if let Some(terminated_at) = terminated {
                    if !killed {
                        let remaining = TERMINATE_GRACE.saturating_sub(terminated_at.elapsed());
                        if !remaining.is_zero() {
                            thread::sleep(remaining);
                        }
                        terminate_group(child.id(), "KILL");
                    }
                    drain_update_output(ctx, id, &receiver, &mut output, KILL_WAIT)
                } else {
                    let drained =
                        drain_update_output(ctx, id, &receiver, &mut output, OUTPUT_DRAIN_GRACE);
                    if drained {
                        true
                    } else {
                        terminate_group(child.id(), "KILL");
                        drain_update_output(ctx, id, &receiver, &mut output, KILL_WAIT)
                    }
                };
                if output_complete {
                    join_readers(readers);
                }
                output.finish(ctx, id);
                let code = status.code().unwrap_or(-1);
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return UpdateResult::cancelled(output.stdout, output.stderr, code);
                }
                if timed_out {
                    return timeout_result(ctx, output, code, timeout_minutes);
                }
                if !output_complete {
                    return UpdateResult::output_incomplete(output.stdout, output.stderr, code);
                }
                return interpret_update_result(output.stdout, output.stderr, code, staged);
            }
            Ok(None) if terminated.is_some_and(|at| at.elapsed() >= TERMINATE_GRACE) && !killed => {
                terminate_group(child.id(), "KILL");
                killed = true;
                thread::sleep(KILL_WAIT);
                if child.try_wait().ok().flatten().is_none() {
                    if drain_update_output(ctx, id, &receiver, &mut output, KILL_WAIT) {
                        join_readers(readers);
                    }
                    output.finish(ctx, id);
                    return if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                        UpdateResult::cancelled(output.stdout, output.stderr, -1)
                    } else {
                        timeout_result(ctx, output, -1, timeout_minutes)
                    };
                }
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                terminate_group(child.id(), "KILL");
                if drain_update_output(ctx, id, &receiver, &mut output, KILL_WAIT) {
                    join_readers(readers);
                }
                return UpdateResult::error(format!("Update failed: {error}"));
            }
        }
    }
}

fn log_summary(ctx: &Context, result: &UpdateResult) -> String {
    match result.status {
        UpdateStatus::Warning if result.update_method == UpdateMethod::ServiceSignal => {
            crate::i18n::translate(
                ctx,
                // Translators: Keep `freshclam` unchanged.
                "Database update requested from the freshclam service, but not confirmed",
            )
        }
        UpdateStatus::Success if result.update_method == UpdateMethod::ServiceSignal => {
            if result.service_confirmed {
                crate::i18n::translate(
                    ctx,
                    // Translators: Keep `freshclam` unchanged.
                    "Database updated by the freshclam service",
                )
            } else {
                crate::i18n::translate(
                    ctx,
                    // Translators: Keep `freshclam` unchanged.
                    "Database update requested from the freshclam service",
                )
            }
        }
        UpdateStatus::Success => {
            let count = result.databases_updated.to_string();
            trnf(
                ctx,
                // Translators: The em dash separates the completion state from the count; preserve `{count}`.
                "Database update completed — {count} database updated",
                // Translators: The em dash separates the completion state from the count; preserve `{count}`.
                "Database update completed — {count} databases updated",
                result.databases_updated as u64,
                &[("{count}", &count)],
            )
        }
        UpdateStatus::UpToDate => crate::i18n::translate(
            ctx,
            // Translators: The em dash separates the completion state from the result.
            "Database update completed — Already up to date",
        ),
        UpdateStatus::Warning => {
            crate::i18n::translate(ctx, "Database update completed with rate limit warnings")
        }
        UpdateStatus::Cancelled => "Database update cancelled".to_owned(),
        UpdateStatus::Error => format!(
            "Database update failed: {}",
            result.error_message.as_deref().unwrap_or("Unknown error")
        ),
    }
}

fn save_log(ctx: &Context, result: &UpdateResult, duration: Duration) {
    let summary = log_summary(ctx, result);
    let details = match (result.stdout.is_empty(), result.stderr.is_empty()) {
        (true, true) => "(No output)".to_owned(),
        (false, true) => result.stdout.clone(),
        (true, false) => format!("--- Errors ---\n{}", result.stderr),
        (false, false) => format!("{}\n--- Errors ---\n{}", result.stdout, result.stderr),
    };
    let _ = crate::logs::save(
        ctx,
        json!({"type":"update","status":result.status,"summary":sanitize_line(&summary),"details":sanitize_text(&details),"duration":duration.as_secs_f64(),"scheduled":false}),
    );
}

fn selected_config(ctx: &Context, requested: Option<&str>) -> Option<String> {
    if let Some(requested) = requested {
        return Some(requested.to_owned());
    }
    let configured = ctx.settings().ok().and_then(|settings| {
        settings
            .get("freshclam_conf_path")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
    });
    configured_freshclam_conf_path(configured.as_deref()).map(str::to_owned)
}

fn complete_update(
    ctx: &Context,
    id: &str,
    mut result: UpdateResult,
    duration: Duration,
) -> AppResult<Value> {
    localize_result(ctx, &mut result);
    save_log(ctx, &result, duration);
    let value = serde_json::to_value(&result)
        .map_err(|error| format!("Cannot serialize update result: {error}"))?;
    ctx.emit(
        "update-complete",
        json!({"id": id, "result": value.clone()}),
    );
    Ok(value)
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "status" => {
            let config = selected_config(ctx, args.get("config_path").and_then(Value::as_str));
            let probe = check_tool("freshclam");
            let database = match probe.path.as_deref() {
                Some(freshclam) => freshclam_database_status(
                    ctx,
                    &freshclam_command_args(freshclam, "status", config.as_deref()),
                ),
                None => database_status(config.or_else(detect_freshclam_conf_path).as_deref()),
            };
            let (status, pid) = freshclam_service();
            Ok(json!({
                "freshclam":{"installed":probe.available,"version_or_error":probe.detail,"path":probe.path},
                "service":{"status":status,"pid":pid},
                "database":database
            }))
        }
        "cancel" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("update");
            Ok(json!({"id":id,"cancelled":ctx.cancel(id)}))
        }
        "update" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("update")
                .to_owned();
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let prefer_service = args
                .get("prefer_service")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let config = selected_config(ctx, args.get("config_path").and_then(Value::as_str));
            if let Some(path) = config.as_deref() {
                if !Path::new(path).is_absolute() || path.contains('\0') {
                    return Err(crate::i18n::translate(
                        ctx,
                        "Selected freshclam config does not exist: {path}",
                    )
                    .replace("{path}", &sanitize_line(path)));
                }
            }
            let job = ctx.job(&id)?;
            let started = Instant::now();
            let availability = check_tool("freshclam");
            if !availability.available {
                let result = UpdateResult::error(
                    availability
                        .detail
                        .unwrap_or_else(|| "freshclam not installed".to_owned()),
                );
                return complete_update(ctx, &id, result, started.elapsed());
            }
            let use_service = !force
                && prefer_service
                && config
                    .as_deref()
                    .is_none_or(|path| detect_freshclam_conf_path().as_deref() == Some(path));
            let mut result = if use_service {
                let (service, _) = freshclam_service();
                if service == FreshclamServiceStatus::Running {
                    // Resolved once; the daily header is read before the
                    // signal so a newer version from the service is visible.
                    // A distro default directory is only a guess at where the
                    // service writes, so it cannot confirm an update.
                    let database_dir = availability.path.as_deref().and_then(|freshclam| {
                        let args = freshclam_command_args(freshclam, "status", config.as_deref());
                        freshclam_status_database_dir(&args)
                            .ok()
                            .filter(|(_, distro_fallback)| !distro_fallback)
                            .map(|(dir, _)| dir)
                    });
                    let before = database_dir.as_deref().and_then(|dir| {
                        read_daily_signatures(dir, Instant::now() + DAILY_PROBE_MAX, &job.cancelled)
                    });
                    let run = |args: &[&str]| {
                        crate::host_probe::run_limited_command_cancellable(
                            "systemctl",
                            args,
                            SIGNAL_TIMEOUT,
                            SIGNAL_OUTPUT_LIMIT,
                            &job.cancelled,
                        )
                    };
                    let elevation = || {
                        resolve_elevation(
                            ctx,
                            |path| {
                                crate::host_probe::trusted_host_executable(
                                    path,
                                    Some(&job.cancelled),
                                )
                            },
                            || host_binary("pkexec").is_some(),
                        )
                    };
                    let elevate = |elevation: Elevation, args: &[&str]| {
                        elevated_systemctl(elevation, args, &job.cancelled)
                    };
                    match signal_current_service(
                        ctx,
                        &job.cancelled,
                        active_service_unit,
                        elevation,
                        run,
                        elevate,
                    ) {
                        ServiceSignal::Cancelled(note) => {
                            let mut cancelled =
                                UpdateResult::cancelled(String::new(), note.clone(), -1);
                            cancelled.update_method = UpdateMethod::ServiceSignal;
                            // The notification shows that the signal may
                            // already have been sent.
                            if !note.is_empty() {
                                cancelled.error_message = Some(note);
                            }
                            cancelled
                        }
                        ServiceSignal::Sent(message) => {
                            let probe = |deadline| {
                                database_dir.as_deref().and_then(|dir| {
                                    read_daily_signatures(dir, deadline, &job.cancelled)
                                })
                            };
                            await_service_update(
                                ctx,
                                &id,
                                message,
                                before,
                                probe,
                                &job.cancelled,
                                ServiceWait::DEFAULT,
                            )
                        }
                        ServiceSignal::Failed(error) => UpdateResult::error(
                            crate::i18n::translate(
                                ctx,
                                // Translators: Keep `sudo systemctl restart clamav-freshclam` unchanged and preserve `{error}` as the raw diagnostic.
                                "Could not trigger freshclam service update. Try restarting the service: sudo systemctl restart clamav-freshclam ({error})",
                            )
                            .replace("{error}", &error),
                        ),
                    }
                } else {
                    run_manual(
                        ctx,
                        &id,
                        availability.path.as_deref(),
                        force,
                        config.as_deref(),
                        &job.cancelled,
                    )
                }
            } else {
                run_manual(
                    ctx,
                    &id,
                    availability.path.as_deref(),
                    force,
                    config.as_deref(),
                    &job.cancelled,
                )
            };
            if result.update_method == UpdateMethod::ServiceSignal {
                result.databases_updated = 0;
            }
            complete_update(ctx, &id, result, started.elapsed())
        }
        _ => Err(format!("Unknown updater action: {action}")),
    }
}

// Status exit codes from freshclam-update.sh.
const CONFIG_UNREADABLE: i32 = 2;
const DISTRO_CONFIG_UNREADABLE: i32 = 3;
const AMBIGUOUS_CONFIG: i32 = 4;

/// The database directory freshclam-update.sh reports in status mode, and
/// whether it is only the distro default. `Err` carries the exit code.
fn freshclam_status_database_dir(args: &[String]) -> Result<(String, bool), Option<i32>> {
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    read_freshclam_status_database_dir("sh", &args)
}

fn read_freshclam_status_database_dir(
    shell: &str,
    args: &[&str],
) -> Result<(String, bool), Option<i32>> {
    let output = run_limited_command(shell, args, Duration::from_secs(5), 4096);
    let code = if output.timed_out || output.truncated || output.invalid_utf8 {
        None
    } else {
        output.code
    };
    let distro_fallback = code == Some(DISTRO_CONFIG_UNREADABLE);
    let dir = output.stdout.strip_suffix('\n').unwrap_or(&output.stdout);
    let dir = if distro_fallback && dir.is_empty() {
        freshclam_database_dir(None)
    } else {
        dir.to_owned()
    };
    if (code == Some(0) || distro_fallback) && Path::new(&dir).is_absolute() && !dir.contains('\0')
    {
        Ok((dir, distro_fallback))
    } else {
        Err(code)
    }
}

fn freshclam_database_status(ctx: &Context, args: &[String]) -> Value {
    let unreadable = match freshclam_status_database_dir(args) {
        Ok((dir, distro_fallback)) => {
            let mut database = database_status_in_dir(&dir);
            if !distro_fallback || database["available"] == true {
                for field in ["detail", "path"] {
                    if let Some(text) = database[field].as_str() {
                        database[field] = Value::String(sanitize_line(text));
                    }
                }
                return database;
            }
            true
        }
        Err(code) => matches!(code, Some(CONFIG_UNREADABLE | DISTRO_CONFIG_UNREADABLE)),
    };
    let detail = unreadable
        .then(|| crate::i18n::translate(ctx, "Cannot read the FreshClam configuration file."));
    json!({"available": false, "detail": detail, "path": Value::Null, "age_days": Value::Null, "updated_at": Value::Null})
}

#[cfg(test)]
mod tests {
    use super::{
        await_service_update, interpret_result, localize_result, log_summary, pipe_output,
        read_daily_signatures, resolve_elevation, run_update_command, signal_current_service,
        validated_cooldown, DailySignatures, Elevation, ServiceSignal, ServiceWait, UpdateMethod,
        UpdateOutputBuffer, UpdateResult, UpdateStatus, DAILY_PROBE_MAX,
    };
    use crate::{Context, Paths};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "requires an isolated root-owned fixture mount and a clamav account"]
    fn regression_elevated_update_supports_service_owned_configuration() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let fixture = tempfile::tempdir_in("/fixture").unwrap();
        let root = fixture.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        let config = root.join("etc/clamav/freshclam.conf");
        let binary = root.join("bin/freshclam");
        let database = root.join("database");
        let protected = root.join("protected");
        for dir in [
            config.parent().unwrap(),
            binary.parent().unwrap(),
            &database,
            &protected,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        let status = |program: &str, args: &[&std::ffi::OsStr]| {
            assert!(Command::new(program).args(args).status().unwrap().success());
        };
        fs::write(
            &binary,
            r#"#!/bin/sh
set -eu
[ "$(id -u)" = 900 ]
[ "$(id -g)" = 900 ]
[ "$(id -G)" = 900 ]
grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status
case "$2" in --datadir=*) printf staged > "${2#--datadir=}/daily.cvd" ;; esac
"#,
        )
        .unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let set_config = |db: &std::path::Path, owner: &str, mode| {
            fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).ok();
            fs::write(&config, format!("DatabaseDirectory {}\n", db.display())).unwrap();
            status("/usr/bin/chown", &[owner.as_ref(), config.as_os_str()]);
            fs::set_permissions(&config, fs::Permissions::from_mode(mode)).unwrap();
        };
        status(
            "/usr/bin/chown",
            &["900:900".as_ref(), database.as_os_str()],
        );
        let build = |force, explicit| {
            super::trusted_update_command(
                binary.to_str().unwrap(),
                force,
                explicit,
                |path| crate::host_probe::trusted_host_executable(path, None),
                crate::host_probe::trusted_host_config,
            )
        };
        let run = |cmd: Command| {
            // Exercise the post-authorization command as root in the test container.
            let mut args = cmd.get_args();
            Command::new(args.next().unwrap())
                .args(args)
                .output()
                .unwrap()
        };
        set_config(&database, "900:4", 0o444);
        for explicit in [None, config.to_str()] {
            for force in [false, true] {
                let cmd = build(force, explicit).expect("Ubuntu config should be accepted");
                let output = run(cmd);
                assert!(output.status.success(), "{output:?}");
            }
        }
        assert_eq!(fs::read(database.join("daily.cvd")).unwrap(), b"staged");

        for (owner, mode) in [("900:4", 0o464), ("1000:4", 0o444)] {
            set_config(&database, owner, mode);
            for force in [false, true] {
                assert!(build(force, None).is_err());
                assert!(build(force, config.to_str()).is_err());
            }
        }

        fs::write(protected.join("daily.cvd"), "original").unwrap();
        set_config(&protected, "900:4", 0o444);
        let output = run(build(true, None).expect("safe to attempt as service account"));
        assert!(!output.status.success());
        assert_eq!(fs::read(protected.join("daily.cvd")).unwrap(), b"original");
        assert_eq!(fs::read_dir(protected).unwrap().count(), 1);
    }

    fn root_config(trusted: impl Fn(&str) -> bool) -> impl Fn(&str) -> Option<super::ConfigOwner> {
        move |path| trusted(path).then_some(super::ConfigOwner::Root)
    }

    #[test]
    fn nixos_configuration_links_into_the_store_belong_to_the_system_installation() {
        use super::config_belongs_to_installation as belongs;
        use std::path::Path;
        let store = "/nix/store/aaa-clamav-1.4.3";
        let etc = Path::new("/etc/clamav/freshclam.conf");
        let generated = Path::new("/nix/store/bbb-freshclam.conf");
        assert!(belongs(etc, store, true, true));
        assert!(belongs(generated, store, true, true));
        // Only the NixOS system installation accepts store targets.
        assert!(!belongs(generated, "/usr", true, false));
        assert!(belongs(etc, "/usr", true, false));
        assert!(!belongs(etc, "/opt/clamav", false, false));
        assert!(belongs(
            Path::new("/opt/clamav/etc/freshclam.conf"),
            "/opt/clamav",
            false,
            false
        ));
    }

    #[test]
    fn the_elevated_update_script_finds_nixos_system_tools() {
        assert_eq!(
            super::update_script_path(false),
            "/usr/bin:/usr/sbin:/bin:/sbin"
        );
        assert!(super::update_script_path(true)
            .ends_with(&format!(":{}", crate::host_probe::NIXOS_SYSTEM_BIN)));
    }

    #[test]
    fn regression_elevated_distro_update_requires_a_config_for_its_installation() {
        let freshclam = "/usr/bin/freshclam";
        let local_config = "/usr/local/etc/freshclam.conf";
        let trusted_program = |path: &str| {
            matches!(
                path,
                "/usr/bin/sh" | "/usr/bin/readlink" | "/usr/bin/freshclam"
            )
        };
        let trusted_config = |path: &str| path == local_config;
        let command = |force, config| {
            super::trusted_update_command(
                freshclam,
                force,
                config,
                trusted_program,
                root_config(trusted_config),
            )
        };

        // This checks the command builder without relying on what is installed in /etc.
        for force in [false, true] {
            let error = command(force, None).expect_err("automatic configuration must be refused");
            assert!(
                error.contains("Select the FreshClam configuration file explicitly"),
                "{error}"
            );
        }

        let explicit =
            command(false, Some(local_config)).expect("an explicit trusted choice is allowed");
        assert_eq!(explicit.get_args().nth(6).unwrap(), local_config);
    }

    #[test]
    fn regression_elevated_update_requires_config_for_custom_prefix() {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };

        let fixture = tempfile::tempdir().unwrap();
        let custom = fixture.path().join("custom");
        let bin = custom.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let freshclam = bin.join("freshclam");
        let clamconf = bin.join("clamconf");
        fs::write(&freshclam, "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(
            &clamconf,
            r#"#!/bin/sh
if [ "$#" -eq 0 ]; then
    printf '%s\n' 'Checking configuration files in /etc/clamav'
else
    printf '%s\n' '# Default: /custom/database' '#DatabaseDirectory /custom/database'
fi
"#,
        )
        .unwrap();
        for program in [&freshclam, &clamconf] {
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let detected = freshclam.to_str().unwrap();
        let distro_config = "/etc/clamav/freshclam.conf";
        let trusted_program = |path: &str| {
            matches!(
                path,
                "/usr/bin/sh" | "/usr/bin/readlink" | "/usr/bin/freshclam"
            ) || path == detected
                || std::path::Path::new(path) == clamconf
        };
        let trusted_config = |path: &str| path == distro_config;
        let command = |config| {
            super::trusted_update_command(
                detected,
                true,
                config,
                trusted_program,
                root_config(trusted_config),
            )
        };

        let error = command(None).expect_err("custom FreshClam needs its own configuration");
        assert!(
            error.contains("Select the FreshClam configuration file explicitly"),
            "{error}"
        );

        let local_config = custom.join("etc/freshclam.conf");
        let external_config = fixture.path().join("distribution.conf");
        fs::write(
            &external_config,
            "DatabaseDirectory /distribution/database\n",
        )
        .unwrap();
        fs::create_dir(custom.join("etc")).unwrap();
        symlink(&external_config, &local_config).unwrap();
        let trust_local_name =
            |path: &str| trusted_config(path) || std::path::Path::new(path) == local_config;
        let error = super::trusted_update_command(
            detected,
            true,
            None,
            trusted_program,
            root_config(trust_local_name),
        )
        .unwrap_err();
        assert!(
            error.contains("Select the FreshClam configuration file explicitly"),
            "{error}"
        );

        let explicit = command(Some(distro_config)).expect("an explicit trusted choice is allowed");
        assert_eq!(explicit.get_args().nth(6).unwrap(), distro_config);
    }

    #[test]
    fn regression_elevated_update_uses_the_detected_installation() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        let etc = fixture.path().join("etc");
        fs::create_dir(&bin).unwrap();
        fs::create_dir_all(etc.join("clamav")).unwrap();
        let freshclam = bin.join("freshclam");
        let clamconf = bin.join("clamconf");
        let primary = etc.join("freshclam.conf");
        let secondary = etc.join("clamav/freshclam.conf");
        fs::write(&freshclam, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&freshclam, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&primary, "DatabaseDirectory /primary\n").unwrap();
        fs::write(&secondary, "DatabaseDirectory /secondary\n").unwrap();
        let detected = freshclam.to_str().unwrap();
        let trusted_program = |path: &str| {
            matches!(
                path,
                "/usr/bin/sh" | "/usr/bin/readlink" | "/usr/bin/freshclam"
            ) || path == detected
                || std::path::Path::new(path) == clamconf
        };
        let trusted_config = |path: &str| {
            let path = std::path::Path::new(path);
            path == primary
                || path == secondary
                || path == std::path::Path::new("/etc/clamav/freshclam.conf")
        };

        let command = super::trusted_update_command(
            detected,
            false,
            None,
            trusted_program,
            root_config(trusted_config),
        )
        .unwrap();
        let status = |args: &[&std::ffi::OsStr]| {
            Command::new(args[0])
                .args(&args[1..4])
                .arg("status")
                .args(&args[5..])
                .output()
                .unwrap()
        };
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[5], freshclam.as_os_str());
        assert!(args.contains(&primary.as_os_str()));
        assert!(args.contains(&secondary.as_os_str()));
        let ambiguous = status(&args);
        assert!(!ambiguous.status.success());
        assert!(String::from_utf8_lossy(&ambiguous.stderr)
            .contains("Multiple FreshClam configuration files"));

        let only_secondary = |path: &str| std::path::Path::new(path) == secondary;
        let command = super::trusted_update_command(
            detected,
            true,
            None,
            trusted_program,
            root_config(only_secondary),
        )
        .unwrap();
        let args: Vec<_> = command.get_args().collect();
        assert!(!args.contains(&primary.as_os_str()));
        let selected = status(&args);
        assert!(selected.status.success(), "{selected:?}");
        assert_eq!(selected.stdout, b"/secondary\n");

        fs::write(
            &clamconf,
            format!(
                "#!/bin/sh\nprintf '%s\\n' 'Checking configuration files in {}'\n",
                etc.join("clamav").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&clamconf, fs::Permissions::from_mode(0o700)).unwrap();
        let command = super::trusted_update_command(
            detected,
            false,
            None,
            trusted_program,
            root_config(trusted_config),
        )
        .unwrap();
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[7], secondary.as_os_str());
        let selected = status(&args);
        assert!(selected.status.success(), "{selected:?}");
        assert_eq!(selected.stdout, b"/secondary\n");

        let error = super::trusted_update_command(
            "/untrusted/freshclam",
            false,
            None,
            trusted_program,
            root_config(trusted_config),
        )
        .unwrap_err();
        assert!(error.contains("trusted FreshClam executable"), "{error}");
    }

    #[test]
    fn regression_elevated_force_update_uses_compiled_database_directory() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let fixture = tempfile::tempdir().unwrap();
        let freshclam = fixture.path().join("freshclam");
        let clamconf = fixture.path().join("clamconf");
        fs::write(&freshclam, "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(
            &clamconf,
            "#!/bin/sh\n[ \"$1\" = --generate-config=freshclam.conf ] || exit 1\nprintf '# Default: /custom/clamav database\\n#DatabaseDirectory /custom/clamav database\\n'\n",
        )
        .unwrap();
        for program in [&freshclam, &clamconf] {
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let command = super::elevated_update_command(
            "/usr/bin/sh",
            freshclam.to_str().unwrap(),
            Some("/etc/clamav/freshclam.conf"),
            true,
            |path| {
                std::path::Path::new(path) == clamconf
                    || std::path::Path::new(path) == freshclam
                    || path == "/usr/bin/readlink"
            },
            root_config(|_| true),
        )
        .unwrap();
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(command.get_program(), crate::host_probe::PKEXEC_PATH);
        assert_eq!(args[0], "/usr/bin/sh");
        assert_eq!(args[5], freshclam.as_os_str());
        assert_eq!(args[6], "/etc/clamav/freshclam.conf");
        assert_eq!(args[9], "/custom/clamav database");
    }

    #[test]
    fn regression_elevated_update_rejects_companion_from_another_installation() {
        use std::{
            fs,
            os::unix::fs::{symlink, PermissionsExt},
        };

        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        let other_bin = fixture.path().join("other/bin");
        let etc = fixture.path().join("etc");
        for dir in [&bin, &other_bin, &etc] {
            fs::create_dir_all(dir).unwrap();
        }
        let freshclam = bin.join("freshclam");
        let clamconf = bin.join("clamconf");
        let other_clamconf = other_bin.join("clamconf");
        let config = etc.join("freshclam.conf");
        fs::write(&freshclam, "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(&config, "# Use the compiled default\n").unwrap();
        fs::write(
            &other_clamconf,
            "#!/bin/sh\nprintf '%s\\n' '# Default: /fixture/database' '#DatabaseDirectory /fixture/database'\n",
        )
        .unwrap();
        for program in [&freshclam, &other_clamconf] {
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        symlink(&other_clamconf, &clamconf).unwrap();
        let command = |force, explicit| {
            super::trusted_update_command(
                freshclam.to_str().unwrap(),
                force,
                explicit,
                |path| {
                    matches!(path, "/usr/bin/sh" | "/usr/bin/readlink")
                        || [&freshclam, &clamconf, &other_clamconf]
                            .iter()
                            .any(|program| std::path::Path::new(path) == program.as_path())
                },
                root_config(|path| std::path::Path::new(path) == config),
            )
        };

        for force in [true, false] {
            let error = command(force, None)
                .expect_err("companion must belong to the selected installation");
            assert!(error.contains("matching clamconf"), "{error}");
        }

        assert!(
            command(false, config.to_str()).is_ok(),
            "a regular update with an explicit config does not need clamconf"
        );

        fs::remove_file(&clamconf).unwrap();
        fs::rename(&other_clamconf, &clamconf).unwrap();
        let authorized = command(true, None).expect("a matching companion can supply the default");
        assert_eq!(authorized.get_args().nth(9).unwrap(), "/fixture/database");
    }

    #[test]
    fn regression_elevated_force_update_requires_database_directory_before_authorization() {
        let fixture = tempfile::tempdir().unwrap();
        let config = fixture.path().join("freshclam.conf");
        let config_path = config.to_str().unwrap();
        let command = |force| {
            super::elevated_update_command(
                "/bin/sh",
                "/usr/bin/freshclam",
                Some(config_path),
                force,
                |_| false,
                root_config(|_| true),
            )
        };

        std::fs::write(&config, "#DatabaseDirectory /var/lib/clamav\n").unwrap();
        assert!(command(false).is_ok());
        let error = command(true).expect_err("force update must fail before invoking pkexec");
        assert!(error.contains("DatabaseDirectory"), "{error}");

        std::fs::write(&config, "datadir \"/custom/clamav database\" # comment\n").unwrap();
        let authorized_command = command(true).expect("an explicit directory needs no clamconf");
        assert_eq!(
            authorized_command.get_program(),
            crate::host_probe::PKEXEC_PATH
        );
    }

    #[test]
    fn regression_elevated_force_update_defers_unreadable_config_to_authorized_process() {
        use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt};

        // Root can read mode-000 fixtures. The preflight runs as the desktop user.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let fixture = tempfile::tempdir().unwrap();
        let config = fixture.path().join("freshclam.conf");
        fs::write(&config, "DatabaseDirectory /custom/clamav\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(
            fs::File::open(&config).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );

        // update_command checks config ownership before reaching this function.
        let command = super::elevated_update_command(
            "/bin/sh",
            "/usr/bin/freshclam",
            config.to_str(),
            true,
            |_| false,
            root_config(|_| true),
        )
        .expect("an unreadable trusted config must be left to the authorized process");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(command.get_program(), crate::host_probe::PKEXEC_PATH);
        assert_eq!(args[4], "1");
        assert_eq!(args[6], config.as_os_str());
        assert_eq!(args[9], "");
    }

    #[test]
    fn regression_elevated_update_uses_system_programs() {
        use std::{env, fs, os::unix::fs::PermissionsExt};

        if let Some(fixture) = env::var_os("CLAMUI_UPDATE_PATH_FIXTURE") {
            let detected = super::host_binary("freshclam").unwrap();
            if let Ok(command) = super::update_command(&detected, false, None) {
                let fixture_path = std::path::Path::new(&fixture);
                let mut arguments = command.get_args();
                assert!(!std::path::Path::new(command.get_program()).starts_with(fixture_path));
                assert!(!arguments.any(|arg| std::path::Path::new(arg).starts_with(fixture_path)));
            }
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        let executable = fixture.path().join("which");
        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s/%s\\n' \"$CLAMUI_UPDATE_PATH_FIXTURE\" \"$1\"\n",
        )
        .unwrap();
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
        let output = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "updater::tests::regression_elevated_update_uses_system_programs",
                "--nocapture",
            ])
            .env("PATH", fixture.path())
            .env("CLAMUI_UPDATE_PATH_FIXTURE", fixture.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn validated_cooldowns_preserve_freshclam_display_formats() {
        for (input, expected) in [
            ("2026-11-30 17:53:31", "2026-11-30 17:53:31"),
            ("2026- 3- 9\u{2003}1: 2: 3", "2026-03-09 01:02:03"),
            ("mon mar  9 1:02:03 2026", "Mon Mar  9 01:02:03 2026"),
            ("2016-12-31 23:59:60", "2016-12-31 23:59:60"),
            ("Sat Dec 31 23:59:60 2016", "Sat Dec 31 23:59:60 2016"),
            ("+12000-02-29 00:00:00", "+12000-02-29 00:00:00"),
            ("-1-1-1 0:0:0", "-0001-01-01 00:00:00"),
        ] {
            assert_eq!(validated_cooldown(input).as_deref(), Some(expected));
        }
        for input in [
            "Sun Mar  9 01:02:03 2026",
            "2026-02-29 01:02:03",
            "2026-03-09 01:02:61",
            "2026-03-09 01:02:03 UTC",
            "2026-03-12:00:00",
            "+262143-01-01 00:00:00",
        ] {
            assert_eq!(validated_cooldown(input), None, "{input:?}");
        }
    }

    fn context(root: &std::path::Path) -> Context {
        Context::with_paths(Paths {
            home: root.join("home"),
            config_dir: root.join("config"),
            data_dir: root.join("data"),
        })
        .unwrap()
    }

    /// Writes a daily database whose header carries `version` and a build
    /// time `days` days ago, like freshclam does after an update.
    fn write_daily(dir: &std::path::Path, name: &str, version: u64, days: u64) {
        let built = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - days * 86_400;
        let mut bytes = format!(
            "ClamAV-VDB:23 Nov 2026 06-24 +0000:{version}:2077049:90:0123456789abcdef:sig:builder:{built}"
        )
        .into_bytes();
        bytes.resize(512, b' ');
        bytes.extend_from_slice(b"signature payload");
        std::fs::write(dir.join(name), bytes).unwrap();
    }

    fn daily(dir: &std::path::Path) -> Option<DailySignatures> {
        read_daily_signatures(
            dir.to_str().unwrap(),
            Instant::now() + DAILY_PROBE_MAX,
            &AtomicBool::new(false),
        )
    }

    const QUICK_WAIT: ServiceWait = ServiceWait {
        timeout: Duration::from_millis(400),
        poll: Duration::from_millis(20),
    };

    #[test]
    fn service_wait_reads_the_daily_header_from_the_configured_database_directory() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let databases = root.path().join("db");
        std::fs::create_dir(&databases).unwrap();
        write_daily(&databases, "daily.cld", 27_400, 9);
        let config = root.path().join("freshclam.conf");
        std::fs::write(
            &config,
            format!("DatabaseDirectory {}\n", databases.display()),
        )
        .unwrap();
        let freshclam = root.path().join("freshclam");
        std::fs::write(&freshclam, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&freshclam, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut args =
            super::freshclam_command_args(freshclam.to_str().unwrap(), "status", config.to_str());
        args.truncate(args.len() - super::FRESHCLAM_CONFIGS.len());
        // The status names the newest file; the wait needs its directory.
        let status = super::freshclam_database_status(&ctx, &args);
        assert_eq!(
            status["path"],
            databases.join("daily.cld").to_str().unwrap(),
            "{status}"
        );
        let (dir, distro_fallback) = super::freshclam_status_database_dir(&args).unwrap();
        assert_eq!(dir, databases.to_str().unwrap());
        assert!(!distro_fallback);
        assert_eq!(daily(std::path::Path::new(&dir)).unwrap().version, 27_400);
    }

    #[test]
    fn daily_signatures_are_not_read_after_the_deadline() {
        let root = tempfile::tempdir().unwrap();
        write_daily(root.path(), "daily.cld", 27_400, 9);
        let passed = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            read_daily_signatures(
                root.path().to_str().unwrap(),
                passed,
                &AtomicBool::new(false)
            ),
            None
        );
    }

    #[test]
    fn service_wait_never_checks_past_its_deadline() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let databases = tempfile::tempdir().unwrap();
        write_daily(databases.path(), "daily.cld", 27_400, 9);
        let started = Instant::now();
        let mut calls = Vec::new();
        let result = await_service_update(
            &ctx,
            "update",
            "Update signal sent".to_owned(),
            daily(databases.path()),
            |deadline| {
                calls.push((Instant::now(), deadline));
                daily(databases.path())
            },
            &AtomicBool::new(false),
            QUICK_WAIT,
        );
        assert_eq!(result.status, UpdateStatus::Warning);
        // The wait is shorter than one check may take, so every check is
        // bounded by the wait's own deadline and starts before it.
        let deadline = calls.first().expect("at least one check").1;
        assert!(deadline >= started + QUICK_WAIT.timeout);
        for (called, bound) in calls {
            assert_eq!(bound, deadline, "a check may run past the deadline");
            assert!(called < deadline, "a check started after the deadline");
        }
    }

    fn limited(code: Option<i32>, cancelled: bool) -> crate::host_probe::LimitedCommandOutput {
        crate::host_probe::LimitedCommandOutput {
            code,
            stdout: String::new(),
            timed_out: false,
            cancelled,
            truncated: false,
            invalid_utf8: false,
            signal: None,
        }
    }

    #[test]
    fn service_signal_goes_to_the_unit_main_process_and_never_after_a_cancel() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let unit = || Some("clamav-freshclam.service");
        let trusted = Elevation {
            pkexec: "/usr/bin/pkexec",
            systemctl: "/usr/bin/systemctl",
        };
        let pkexec = || Some(Ok(trusted));
        let denied = |_: &[&str]| limited(Some(1), false);
        let no_run = |_: &[&str]| -> crate::host_probe::LimitedCommandOutput {
            panic!("a cancelled job sends no signal")
        };
        let no_elevate = |_: Elevation, _: &[&str]| -> crate::host_probe::LimitedCommandOutput {
            panic!("no authorization dialog")
        };
        let nothing_sent = ServiceSignal::Cancelled(String::new());

        let cancelled = AtomicBool::new(true);
        let sent = signal_current_service(
            &ctx,
            &cancelled,
            || panic!("a cancelled job resolves no unit"),
            pkexec,
            no_run,
            no_elevate,
        );
        assert_eq!(sent, nothing_sent);

        // Cancelled while the unit was being resolved.
        let cancelled = AtomicBool::new(false);
        let sent = signal_current_service(
            &ctx,
            &cancelled,
            || {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
                unit()
            },
            pkexec,
            no_run,
            no_elevate,
        );
        assert_eq!(sent, nothing_sent);

        // systemd picks the main process itself; no PID is ever passed, and
        // the option spelling is the one systemd 249 knows.
        let calls = std::cell::RefCell::new(Vec::new());
        let sent = signal_current_service(
            &ctx,
            &AtomicBool::new(false),
            unit,
            pkexec,
            |args| {
                calls
                    .borrow_mut()
                    .push(format!("systemctl {}", args.join(" ")));
                limited(Some(1), false)
            },
            |elevation, args| {
                calls.borrow_mut().push(format!(
                    "{} {} {}",
                    elevation.pkexec,
                    elevation.systemctl,
                    args.join(" ")
                ));
                limited(Some(0), false)
            },
        );
        assert_eq!(
            sent,
            ServiceSignal::Sent(
                "Update signal sent to the freshclam service (clamav-freshclam.service)".to_owned()
            )
        );
        assert_eq!(
            calls.into_inner(),
            [
                "systemctl --no-ask-password kill --kill-who=main --signal=SIGUSR1 clamav-freshclam.service",
                "/usr/bin/pkexec /usr/bin/systemctl kill --kill-who=main --signal=SIGUSR1 clamav-freshclam.service",
            ]
        );

        // Cancelled during the elevated command: it may already run as root,
        // so the result does not promise that nothing was sent.
        let cancelled = AtomicBool::new(false);
        let sent = signal_current_service(&ctx, &cancelled, unit, pkexec, denied, |_, _| {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
            limited(None, true)
        });
        let ServiceSignal::Cancelled(note) = sent else {
            panic!("expected a cancel, got {sent:?}");
        };
        assert!(note.contains("may already have been sent"), "{note}");

        // Cancelled after the direct attempt failed: no dialog is opened.
        let cancelled = AtomicBool::new(false);
        let sent = signal_current_service(
            &ctx,
            &cancelled,
            unit,
            pkexec,
            |_| {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
                limited(Some(1), false)
            },
            no_elevate,
        );
        assert_eq!(sent, nothing_sent);

        let sent = signal_current_service(
            &ctx,
            &AtomicBool::new(false),
            unit,
            pkexec,
            denied,
            |_, _| limited(Some(126), false),
        );
        assert_eq!(
            sent,
            ServiceSignal::Failed("Failed to send signal: exit code 126".to_owned())
        );

        let sent = signal_current_service(
            &ctx,
            &AtomicBool::new(false),
            unit,
            || None,
            denied,
            no_elevate,
        );
        assert_eq!(
            sent,
            ServiceSignal::Failed("Failed to send signal: exit code 1".to_owned())
        );

        // Unverified programs: nothing runs as root, the reason is reported.
        let sent = signal_current_service(
            &ctx,
            &AtomicBool::new(false),
            unit,
            || Some(Err("untrusted".to_owned())),
            denied,
            no_elevate,
        );
        assert_eq!(sent, ServiceSignal::Failed("untrusted".to_owned()));

        // Cancelled while the programs were being verified: no dialog.
        let cancelled = AtomicBool::new(false);
        let sent = signal_current_service(
            &ctx,
            &cancelled,
            unit,
            || {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
                Some(Ok(trusted))
            },
            denied,
            no_elevate,
        );
        assert_eq!(sent, nothing_sent);

        let sent = signal_current_service(
            &ctx,
            &AtomicBool::new(false),
            || None,
            pkexec,
            no_run,
            no_elevate,
        );
        assert_eq!(
            sent,
            ServiceSignal::Failed("Could not find the running freshclam service".to_owned())
        );
    }

    #[test]
    fn only_verified_absolute_programs_run_as_root() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let untrusted = Some(Err(
            "Administrator authorization was not requested: pkexec and systemctl must be trusted system programs in /usr/bin or /bin.".to_owned(),
        ));
        let resolve = |trusted: &[&str], installed: bool| {
            resolve_elevation(&ctx, |path| trusted.contains(&path), || installed)
        };

        assert_eq!(
            resolve(
                &[
                    crate::host_probe::PKEXEC_PATH,
                    "/usr/bin/systemctl",
                    "/bin/systemctl"
                ],
                true
            ),
            Some(Ok(Elevation {
                pkexec: crate::host_probe::PKEXEC_PATH,
                systemctl: "/usr/bin/systemctl",
            }))
        );
        // A /usr/bin/systemctl that fails the check is skipped, not used.
        assert_eq!(
            resolve(&[crate::host_probe::PKEXEC_PATH, "/bin/systemctl"], true),
            Some(Ok(Elevation {
                pkexec: crate::host_probe::PKEXEC_PATH,
                systemctl: "/bin/systemctl",
            }))
        );
        // No verified systemctl: no fallback to PATH, the call is refused.
        assert_eq!(resolve(&[crate::host_probe::PKEXEC_PATH], true), untrusted);
        // pkexec installed elsewhere or failing the check: refused as well.
        assert_eq!(resolve(&["/usr/bin/systemctl"], true), untrusted);
        assert_eq!(resolve(&[], true), untrusted);
        // No pkexec at all: there is nothing to ask for.
        assert_eq!(resolve(&["/usr/bin/systemctl"], false), None);
    }

    #[test]
    fn localization_keeps_a_specific_cancel_note() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let note = "Cancelled after administrator authorization was requested. The update signal may already have been sent to the freshclam service.";

        let mut result = UpdateResult::cancelled(String::new(), note.to_owned(), -1);
        result.update_method = UpdateMethod::ServiceSignal;
        result.error_message = Some(note.to_owned());
        localize_result(&ctx, &mut result);
        assert_eq!(result.error_message.as_deref(), Some(note));

        let mut result = UpdateResult::cancelled(String::new(), String::new(), -1);
        localize_result(&ctx, &mut result);
        assert_eq!(
            result.error_message.as_deref(),
            Some("Update cancelled by user")
        );
    }

    #[test]
    fn daily_signatures_come_from_the_newest_daily_header() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(daily(root.path()), None);
        std::fs::write(root.path().join("daily.cld"), b"not a database").unwrap();
        assert_eq!(daily(root.path()), None);
        write_daily(root.path(), "daily.cvd", 27_400, 9);
        assert_eq!(daily(root.path()).unwrap().version, 27_400);
        write_daily(root.path(), "daily.cld", 27_409, 0);
        assert_eq!(daily(root.path()).unwrap().version, 27_409);
    }

    #[test]
    fn service_signal_on_a_stale_database_that_is_only_rewritten_is_a_warning() {
        // #456: the service accepted SIGUSR1 but failed to update for days,
        // while ClamUI logged "Database update completed" as a success. A
        // rewritten file with a new mtime but the same header is no update.
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let databases = tempfile::tempdir().unwrap();
        write_daily(databases.path(), "daily.cld", 27_400, 9);
        let before = daily(databases.path());
        let mut probes = 0;
        let result = await_service_update(
            &ctx,
            "update",
            "Update signal sent to the freshclam service (clamav-freshclam.service)".to_owned(),
            before,
            |_| {
                probes += 1;
                write_daily(databases.path(), "daily.cld", 27_400, 9);
                daily(databases.path())
            },
            &AtomicBool::new(false),
            QUICK_WAIT,
        );
        assert!(probes > 1, "the database is checked more than once");
        assert_eq!(result.status, UpdateStatus::Warning);
        assert!(!result.service_confirmed);
        assert_eq!(result.update_method, UpdateMethod::ServiceSignal);
        assert!(result.stdout.contains("(clamav-freshclam.service)"));
        let message = result.error_message.as_deref().unwrap();
        assert!(message.contains("still 9 days old"), "{message}");
        assert!(
            message.contains("journalctl -u clamav-freshclam"),
            "{message}"
        );
        let summary = log_summary(&ctx, &result);
        assert_eq!(
            summary,
            "Database update requested from the freshclam service, but not confirmed"
        );
    }

    #[test]
    fn service_signal_confirms_an_update_once_the_daily_version_rises() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let databases = tempfile::tempdir().unwrap();
        write_daily(databases.path(), "daily.cld", 27_400, 9);
        let before = daily(databases.path());
        let mut probes = 0;
        let result = await_service_update(
            &ctx,
            "update",
            "Update signal sent".to_owned(),
            before,
            |deadline| {
                assert!(deadline <= Instant::now() + DAILY_PROBE_MAX);
                probes += 1;
                if probes == 3 {
                    write_daily(databases.path(), "daily.cld", 27_409, 0);
                }
                daily(databases.path())
            },
            &AtomicBool::new(false),
            ServiceWait {
                timeout: Duration::from_secs(30),
                poll: Duration::from_millis(10),
            },
        );
        assert_eq!(probes, 3);
        assert_eq!(result.status, UpdateStatus::Success);
        assert!(result.service_confirmed);
        assert!(result
            .stdout
            .ends_with("The freshclam service updated the virus database."));
        assert_eq!(
            log_summary(&ctx, &result),
            "Database updated by the freshclam service"
        );
    }

    #[test]
    fn service_signal_on_a_current_or_unknown_database_is_only_a_request() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let current = tempfile::tempdir().unwrap();
        write_daily(current.path(), "daily.cvd", 27_408, 1);
        let unknown = tempfile::tempdir().unwrap();
        for before in [daily(current.path()), daily(unknown.path())] {
            let started = Instant::now();
            let result = await_service_update(
                &ctx,
                "update",
                "Update signal sent".to_owned(),
                before,
                |_| panic!("a current or unknown database is not polled"),
                &AtomicBool::new(false),
                ServiceWait::DEFAULT,
            );
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(result.status, UpdateStatus::Success);
            assert!(!result.service_confirmed);
            let summary = log_summary(&ctx, &result);
            assert_eq!(
                summary,
                "Database update requested from the freshclam service"
            );
            assert!(!summary.contains("completed"));
        }
    }

    #[test]
    fn cancelling_during_a_database_read_wins_over_its_result() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let databases = tempfile::tempdir().unwrap();
        write_daily(databases.path(), "daily.cld", 27_400, 9);
        let before = daily(databases.path());
        let cancelled = AtomicBool::new(false);
        let started = Instant::now();
        let result = await_service_update(
            &ctx,
            "update",
            "Update signal sent".to_owned(),
            before,
            |_| {
                cancelled.store(true, std::sync::atomic::Ordering::Release);
                write_daily(databases.path(), "daily.cld", 27_409, 0);
                daily(databases.path())
            },
            &cancelled,
            ServiceWait {
                timeout: Duration::from_secs(30),
                poll: Duration::from_millis(10),
            },
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(result.status, UpdateStatus::Cancelled);
        assert!(!result.service_confirmed);
        assert_eq!(result.update_method, UpdateMethod::ServiceSignal);
    }

    const CUSTOM_URL_GONE: &str = include_str!("../tests/fixtures/freshclam-custom-url-gone.txt");

    #[test]
    fn custom_url_abort_identifies_source_across_streams_and_localizes_it() {
        let (url_line, abort_line) = CUSTOM_URL_GONE.split_once('\n').unwrap();
        let mut result = interpret_result(url_line.to_owned(), abort_line.to_owned(), 11);
        assert_eq!(result.status, UpdateStatus::Error);
        let source = result.failed_custom_source.as_ref().unwrap();
        assert_eq!(
            source.fingerprint,
            hex::encode(Sha256::digest(
                b"https://urlhaus.abuse.ch/downloads/urlhaus.ndb"
            ))
        );

        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        for (language, expected) in [
            ("en", "FreshClam could not update a custom signature database from https://urlhaus.abuse.ch. It skipped the remaining custom sources."),
            ("de", "FreshClam konnte eine benutzerdefinierte Signaturdatenbank von https://urlhaus.abuse.ch nicht aktualisieren. Die übrigen benutzerdefinierten Quellen wurden übersprungen."),
        ] {
            ctx.update_settings(json!({"language": language})).unwrap();
            localize_result(&ctx, &mut result);
            assert_eq!(result.error_message.as_deref(), Some(expected));
        }
    }

    #[test]
    fn custom_url_diagnostic_requires_the_loop_abort_and_failed_exit() {
        let (url_line, abort_line) = CUSTOM_URL_GONE.split_once('\n').unwrap();
        for (stdout, stderr, code) in [
            (url_line, "", 11),
            ("", abort_line, 11),
            (url_line, abort_line, 0),
        ] {
            let result = interpret_result(stdout.to_owned(), stderr.to_owned(), code);
            assert!(result.failed_custom_source.is_none());
        }
    }

    #[test]
    fn custom_url_credentials_stay_out_of_progress_and_results() {
        let root = tempfile::tempdir().unwrap();
        let progress = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::clone(&progress);
        let ctx =
            context(root.path()).with_emitter(move |event| events.lock().unwrap().push(event));
        let url = "https://user:secret@example.test/private-key/custom.ndb?token=query-secret";
        let output = CUSTOM_URL_GONE.replace("https://urlhaus.abuse.ch/downloads/urlhaus.ndb", url);
        let mut command = Command::new("sh");
        command.args(["-c", "printf '%s' \"$1\" >&2; exit 11", "sh", &output]);
        let mut result = run_update_command(
            &ctx,
            "custom",
            command,
            &AtomicBool::new(false),
            false,
            Duration::from_secs(10),
            1,
        );
        localize_result(&ctx, &mut result);
        let serialized = serde_json::to_string(&result).unwrap();
        let events = progress.lock().unwrap();
        let progress = serde_json::to_string(&*events).unwrap();
        for text in [&serialized, &progress] {
            assert!(text.contains("https://example.test"));
            for secret in ["user:secret", "private-key", "query-secret"] {
                assert!(!text.contains(secret), "unexpected credential in {text}");
            }
        }
    }

    #[test]
    fn proxy_credentials_are_removed_from_progress_result_and_history() {
        let root = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured_events = Arc::clone(&events);
        let ctx = context(root.path())
            .with_emitter(move |event| captured_events.lock().unwrap().push(event));
        // FreshClam 1.5.4 --verbose with LogTime yes through an authenticated
        // loopback proxy. The CVD header returns 206 and the full download 502.
        let stdout = concat!(
            include_str!("../tests/fixtures/freshclam-1.5.4-proxy-502.stdout"),
            "Using proxy: http://scheme-user:scheme-password@proxy.example:3128\n",
            "Using proxy: bare-user:bare-password@proxy.example:3128\n",
        );
        let stderr = concat!(
            include_str!("../tests/fixtures/freshclam-1.5.4-proxy-502.stderr"),
            "ERROR: Another proxy diagnostic (generic-user:generic-pass@proxy.example)\n",
            "ERROR: create_curl_handle: Failed to set CURLOPT_PROXYPASSWORD (separate pass)!\n",
            "WARNING: Using proxy: ipv6-user:ipv6-password@[2001:db8::1]:3128\n",
            "Using proxy: special-user:special-p@ss%2F!?# @[2001:db8::2]:3128\n",
            "ERROR: downloadFile: Unexpected response (502) from https://mirror.example/daily.cvd (Proxy: inline-user:inline-password@proxy.example:3128)\n",
        );
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s' \"$1\"; printf '%s' \"$2\" >&2; exit 1",
            "sh",
            stdout,
            stderr,
        ]);
        let result = run_update_command(
            &ctx,
            "proxy",
            command,
            &AtomicBool::new(false),
            false,
            Duration::from_secs(10),
            1,
        );
        let result = super::complete_update(&ctx, "proxy", result, Duration::ZERO).unwrap();
        assert!(result["error_message"].is_string());
        let history = crate::logs::dispatch(&ctx, "list", json!({})).unwrap();
        let details = crate::logs::dispatch(&ctx, "get", json!({"id": history[0]["id"]})).unwrap();
        let events = events.lock().unwrap();
        assert!(events.iter().any(|event| {
            event.event == "update-progress" && event.data["line"] == "Connecting via [proxy]"
        }));
        let completed = events.last().unwrap();
        assert_eq!(completed.event, "update-complete");
        assert_eq!(completed.data["result"], result);
        for text in [
            serde_json::to_string(&*events).unwrap(),
            serde_json::to_string(&result).unwrap(),
            serde_json::to_string(&details).unwrap(),
        ] {
            assert!(text.matches("Using proxy: [proxy]").count() >= 4);
            assert!(text.contains("(Proxy: [proxy])"));
            assert!(text.contains("Connecting via [proxy]"));
            for secret in [
                "test-proxy-user",
                "test-proxy-pass",
                "dGVzdC1wcm94eS11c2VyOnRlc3QtcHJveHktcGFzcw==",
                "generic-user",
                "generic-pass",
                "separate pass",
                "scheme-user",
                "scheme-password",
                "bare-user",
                "bare-password",
                "ipv6-user",
                "ipv6-password",
                "special-user",
                "special-p@ss",
                "inline-user",
                "inline-password",
            ] {
                assert!(!text.contains(secret));
            }
        }
    }

    #[test]
    fn proxy_connection_diagnostic_is_redacted_in_fallback_error_message() {
        let connecting = include_str!("../tests/fixtures/freshclam-1.5.4-proxy-502.stdout")
            .lines()
            .next()
            .unwrap();
        let result = interpret_result(String::new(), connecting.to_owned(), 11);
        assert_eq!(
            result.error_message.as_deref(),
            Some("Connecting via [proxy]")
        );
    }

    #[test]
    fn a_custom_rate_limit_is_saved_as_a_warning_in_history() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let result = interpret_result(
            "daily.cvd database is up-to-date (version: 1)".to_owned(),
            include_str!("../tests/fixtures/freshclam-1.5.4-custom-429.stderr").to_owned(),
            0,
        );
        super::save_log(&ctx, &result, Duration::ZERO);
        let history = crate::logs::dispatch(&ctx, "list", json!({})).unwrap();
        let entry = &history[0];
        assert_eq!(entry["status"], "warning");
        assert!(!entry["summary"].as_str().unwrap().is_empty());
        let details = crate::logs::dispatch(&ctx, "get", json!({"id": entry["id"]})).unwrap();
        assert!(details["details"]
            .as_str()
            .unwrap()
            .contains("2026-11-30 17:53:31"));
    }

    // Extracted from FreshClam 1.5.4 --verbose against a loopback HTTP 410 server.
    const CUSTOM_410_STDOUT: &str =
        include_str!("../tests/fixtures/freshclam-1.5.4-custom-410.stdout");
    const CUSTOM_410_STDERR: &str =
        include_str!("../tests/fixtures/freshclam-1.5.4-custom-410.stderr");

    #[test]
    fn verbose_custom_failure_redacts_both_streams_for_all_completion_paths() {
        let root = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured_events = Arc::clone(&events);
        let ctx = context(root.path())
            .with_emitter(move |event| captured_events.lock().unwrap().push(event));
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s' \"$1\"; printf '%s' \"$2\" >&2; exit 11",
            "sh",
            CUSTOM_410_STDOUT,
            CUSTOM_410_STDERR,
        ]);
        let result = run_update_command(
            &ctx,
            "custom-410",
            command,
            &AtomicBool::new(false),
            false,
            Duration::from_secs(10),
            1,
        );
        assert_eq!(
            result.failed_custom_source.as_ref().unwrap().http_status,
            Some(410)
        );
        assert!(result.stderr.contains("Unexpected response (410)"));
        let unrelated_404 = CUSTOM_410_STDERR.replace(
            "Unexpected response (410) from http://127.0.0.1:44177/test-path-key/test-filename.ndb?token=test-query-token",
            "Unexpected response (404) from http://127.0.0.1:44177/other.ndb",
        );
        assert_eq!(
            interpret_result(CUSTOM_410_STDOUT.to_owned(), unrelated_404, 11)
                .failed_custom_source
                .unwrap()
                .http_status,
            None
        );

        super::save_log(&ctx, &result, Duration::ZERO);
        let history = crate::logs::dispatch(&ctx, "list", json!({})).unwrap();
        let entry = &history[0];
        let detail = crate::logs::dispatch(&ctx, "get", json!({"id": entry["id"]})).unwrap();
        assert!(detail["details"]
            .as_str()
            .unwrap()
            .contains("Unexpected response (410)"));

        let cancelled = super::UpdateResult::cancelled(
            CUSTOM_410_STDOUT.to_owned(),
            CUSTOM_410_STDERR.to_owned(),
            130,
        );
        let incomplete = super::UpdateResult::output_incomplete(
            CUSTOM_410_STDOUT.to_owned(),
            CUSTOM_410_STDERR.to_owned(),
            11,
        );
        let timed_out = super::timeout_result(
            &ctx,
            UpdateOutputBuffer {
                stdout: CUSTOM_410_STDOUT.to_owned(),
                stderr: CUSTOM_410_STDERR.to_owned(),
                ..Default::default()
            },
            -1,
            1,
        );
        for text in [
            serde_json::to_string(&*events.lock().unwrap()).unwrap(),
            serde_json::to_string(&[result, cancelled, timed_out, incomplete]).unwrap(),
            serde_json::to_string(&detail).unwrap(),
        ] {
            for private in [
                "test-path-key",
                "test-filename",
                "test-query-token",
                "GET /",
                "User-Agent:",
            ] {
                assert!(
                    !text.contains(private),
                    "unexpected trace or URL data in {text}"
                );
            }
        }
    }

    #[test]
    fn missing_local_source_and_rename_paths_stay_out_of_progress_and_history() {
        let root = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured_events = Arc::clone(&events);
        let ctx = context(root.path())
            .with_emitter(move |event| captured_events.lock().unwrap().push(event));
        let output = concat!(
            "DatabaseCustomURL: file /tmp/private folder/local-token.ndb missing\n",
            "Unexpected error when attempting to update from custom database URL: file:///tmp/private folder/local-token.ndb\n",
            "DatabaseCustomURL: Can't copy file /tmp/private folder/local-token.ndb into database directory\n",
            "ERROR: updatecustomdb: Can't rename /tmp/temporary-file to rename-secret.ndb Retrieving marker: Permission denied\n",
            "ERROR: Custom database update failed: Can't rename /tmp/temporary-file to /tmp/temporary-file-rename-secret.ndb cool-down until after: File name too long\n",
            "Properly loaded 12 signatures from /tmp/temporary-file-rename-secret.ndb\n",
            "WARNING: Stderr output from database load : /tmp/temporary-file-rename-secret.ndb: malformed database\n",
            "WARNING: fc_download_url_databases: fc_download_url_database failed: Failed to update database (14)\n",
        );
        let mut command = Command::new("sh");
        command.args(["-c", "printf '%s' \"$1\" >&2; exit 14", "sh", output]);
        let result = run_update_command(
            &ctx,
            "custom-file",
            command,
            &AtomicBool::new(false),
            false,
            Duration::from_secs(10),
            1,
        );
        assert_eq!(
            result.failed_custom_source.as_ref().unwrap().origin,
            "file://"
        );
        super::save_log(&ctx, &result, Duration::ZERO);
        let history = crate::logs::dispatch(&ctx, "list", json!({})).unwrap();
        let detail = crate::logs::dispatch(&ctx, "get", json!({"id": history[0]["id"]})).unwrap();
        for text in [
            serde_json::to_string(&*events.lock().unwrap()).unwrap(),
            serde_json::to_string(&result).unwrap(),
            serde_json::to_string(&detail).unwrap(),
        ] {
            assert!(text.contains("DatabaseCustomURL"));
            for private in [
                "private folder",
                "local-token.ndb",
                "temporary-file",
                "rename-secret.ndb",
            ] {
                assert!(
                    !text.contains(private),
                    "unexpected custom database path in {text}"
                );
            }
        }
    }

    #[test]
    fn custom_404_uses_the_status_for_the_reported_source_only() {
        // FreshClam 1.5.4 --verbose with a loopback HTTP 404 response.
        let stdout = include_str!("../tests/fixtures/freshclam-1.5.4-custom-404.stdout");
        let stderr = include_str!("../tests/fixtures/freshclam-1.5.4-custom-404.stderr");
        for (stderr, expected) in [
            (stderr.to_owned(), Some(404)),
            (
                stderr.replace(
                    "downloadFile: file not found:",
                    "remote_cvdhead: file not found:",
                ),
                None,
            ),
            (stderr.replace("test-path-key", "another-directory"), None),
            (
                stderr.replacen(
                    "?token=test-query-token\n",
                    "?token=test-query-token (Proxy: 127.0.0.1:3128)\n",
                    1,
                ),
                Some(404),
            ),
        ] {
            let result = interpret_result(stdout.to_owned(), stderr, 11);
            assert_eq!(result.failed_custom_source.unwrap().http_status, expected);
        }
    }

    #[test]
    fn url_masking_keeps_diagnostic_punctuation() {
        assert_eq!(
            super::safe_output("See cvdupdate (https://example.test/private)."),
            "See cvdupdate (https://example.test [URL])."
        );
    }

    #[test]
    fn staged_updates_count_only_after_successful_promotion() {
        let stdout = "daily.cvd updated (version: 1)\nsecret.cvd updated (version: custom database, sigs: 4)\nsecret.cvd updated (version: custom database, sigs: 5)\nsecret.ndb updated (version: custom database, sigs: 1)\nClamUI: promoted database files: 2\n";
        let stderr = "WARNING: Can't download main.cvd: rate limited";
        for (staged, code, count, names) in [
            (false, 11, 4, vec!["daily.cvd"]),
            (true, 11, 0, vec![]),
            (true, 0, 2, vec!["daily.cvd"]),
        ] {
            let result =
                super::interpret_update_result(stdout.to_owned(), stderr.to_owned(), code, staged);
            assert_eq!(result.databases_updated, count);
            assert_eq!(result.updated_databases, names);
            assert!(!result.stdout.contains("secret.cvd"));
            if staged && code != 0 {
                assert!(!result.error_message.unwrap().contains("Updated:"));
            }
        }
    }

    #[test]
    fn staged_updates_report_no_databases_when_rate_limit_prevents_promotion() {
        let result = super::interpret_update_result(
            "daily.cvd updated (version: 1)\nClamUI: promoted database files: 0\n".to_owned(),
            include_str!("../tests/fixtures/freshclam-1.5.4-custom-429.stderr").to_owned(),
            0,
            true,
        );
        assert_eq!(result.status, UpdateStatus::Warning);
        assert_eq!(result.databases_updated, 0);
        assert!(result.updated_databases.is_empty());
    }

    #[test]
    fn manual_and_forced_updates_use_the_installed_default_config() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        let config_dir = root.path().join("custom etc");
        let database_dir = root.path().join("custom database");
        for dir in [&bin, &config_dir, &database_dir] {
            fs::create_dir(dir).unwrap();
        }
        let config = config_dir.join("freshclam.conf");
        let original =
            "LogSyslog yes\nUpdateLogFile /tmp/native.log\nDatabaseMirror example.test\n";
        fs::write(&config, original).unwrap();
        let clamconf = bin.join("clamconf");
        fs::write(
            &clamconf,
            r#"#!/bin/sh
set -eu
prefix=${0%/bin/clamconf}
if [ "${1:-}" = --generate-config=freshclam.conf ]; then
  printf '# Default: %s/custom database\n#DatabaseDirectory /var/lib/clamav\n' "$prefix"
  exit 0
fi
printf 'Checking configuration files in %s/custom etc\n\n' "$prefix"
if [ ! -r "$prefix/custom etc/freshclam.conf" ]; then
  printf 'freshclam.conf not found\n'
else
  printf 'Config file: freshclam.conf\nDatabaseDirectory = "%s/custom database"\n\n' "$prefix"
fi
"#,
        )
        .unwrap();
        let freshclam = bin.join("freshclam");
        fs::write(
            &freshclam,
            r#"#!/bin/sh
set -eu
config=${1#--config-file=}
[ "$(stat -c '%a' "$config")" = 600 ]
[ "$(sed '/^[[:blank:]]*datadir[[:blank:]]/d' "$config")" = "$(printf 'DatabaseMirror example.test\nLogSyslog no')" ]
case "$2" in
  --verbose) printf 'manual update\n' ;;
  --datadir=*) printf staged > "${2#--datadir=}/daily.cvd" ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        for executable in [&clamconf, &freshclam] {
            fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let entrypoint = root.path().join("freshclam");
        symlink(freshclam, &entrypoint).unwrap();

        for force in [false, true] {
            let args = super::freshclam_update_args(entrypoint.to_str().unwrap(), force, None);
            let output = Command::new("sh").args(args).output().unwrap();
            assert!(output.status.success(), "{output:?}");
            if force {
                assert_eq!(fs::read(database_dir.join("daily.cvd")).unwrap(), b"staged");
                assert_eq!(output.stdout, b"ClamUI: promoted database files: 1\n");
            } else {
                assert_eq!(output.stdout, b"manual update\n");
                assert!(!database_dir.join("daily.cvd").exists());
            }
            assert_eq!(fs::read_to_string(&config).unwrap(), original);
        }

        // Model a root-only config and an authorization boundary without
        // prompting for administrator credentials during the test.
        let protected_database = root.path().join("protected database");
        fs::create_dir(&protected_database).unwrap();
        let protected_config = format!(
            "{original}  datadir \"{}\" # preferred directory\ndatadir {}\n",
            protected_database.display(),
            database_dir.display()
        );
        fs::write(&config, &protected_config).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
        let args = super::freshclam_update_args(entrypoint.to_str().unwrap(), true, None);
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        fs::write(database_dir.join("daily.cvd"), b"leave the default alone").unwrap();
        let output = Command::new("sh").args(args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            fs::read(protected_database.join("daily.cvd")).unwrap(),
            b"staged"
        );
        assert_eq!(
            fs::read(database_dir.join("daily.cvd")).unwrap(),
            b"leave the default alone"
        );
        assert_eq!(fs::read_to_string(&config).unwrap(), protected_config);
    }

    #[test]
    fn database_status_and_update_prefer_prefix_config_and_reject_ambiguity() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let installation = root.path().join("custom prefix");
        let bin = installation.join("sbin");
        let etc = installation.join("etc");
        let config_dir = etc.join("clamav");
        let database_dir = installation.join("database");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir(&database_dir).unwrap();
        let config = config_dir.join("freshclam.conf");
        fs::write(
            &config,
            format!(
                "DatabaseMirror selected.example.test\nDatabaseDirectory {}\n",
                database_dir.display()
            ),
        )
        .unwrap();
        let distro_dir = root.path().join("distro-database");
        fs::create_dir(&distro_dir).unwrap();
        let distro_db = distro_dir.join("daily.cvd");
        fs::write(&distro_db, "distro database").unwrap();
        let fallback = root.path().join("freshclam.conf");
        fs::write(
            &fallback,
            format!(
                "DatabaseMirror distro.example.test\nDatabaseDirectory {}\n",
                distro_dir.display()
            ),
        )
        .unwrap();
        let freshclam = bin.join("freshclam");
        fs::write(
            &freshclam,
            r#"#!/bin/sh
set -eu
grep -Fx 'DatabaseMirror selected.example.test' "${1#--config-file=}"
case "$2" in --datadir=*) printf staged > "${2#--datadir=}/daily.cvd" ;; esac
"#,
        )
        .unwrap();
        fs::set_permissions(&freshclam, fs::Permissions::from_mode(0o755)).unwrap();
        let entrypoint = root.path().join("freshclam");
        symlink(freshclam, &entrypoint).unwrap();

        let ctx = context(root.path());
        let args = |mode, requested| {
            let selected = super::selected_config(&ctx, requested);
            let mut args = super::freshclam_command_args(
                entrypoint.to_str().unwrap(),
                mode,
                selected.as_deref(),
            );
            // Replace the system candidates to keep the test independent of the host.
            args.truncate(args.len() - super::FRESHCLAM_CONFIGS.len());
            args.push(fallback.to_str().unwrap().to_owned());
            args
        };
        let update = |mode, requested| {
            Command::new("sh")
                .args(args(mode, requested))
                .output()
                .unwrap()
        };
        let status = |requested| super::freshclam_database_status(&ctx, &args("status", requested));
        let output = update("0", None);
        assert!(output.status.success(), "{output:?}");
        let output = update("1", None);
        assert!(output.status.success(), "{output:?}");
        let updated_db = database_dir.join("daily.cvd");
        assert_eq!(fs::read(&updated_db).unwrap(), b"staged");
        assert_eq!(fs::read(&distro_db).unwrap(), b"distro database");
        assert_eq!(status(None)["path"], updated_db.to_str().unwrap());

        fs::copy(&fallback, etc.join("freshclam.conf")).unwrap();
        let output = update("0", None);
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(status(None)["available"], false);
        assert_eq!(
            status(fallback.to_str())["path"],
            distro_db.to_str().unwrap()
        );
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim(),
            "Multiple FreshClam configuration files were found. Select the FreshClam configuration file explicitly."
        );

        let output = update("0", config.to_str());
        assert!(output.status.success(), "{output:?}");
        fs::remove_file(&config).unwrap();
        fs::remove_file(etc.join("freshclam.conf")).unwrap();
        assert_eq!(status(None)["path"], distro_db.to_str().unwrap());
    }

    #[test]
    fn database_status_checks_default_when_distribution_config_is_unreadable() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files, unlike the desktop user in this case.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let config = root.path().join("freshclam.conf");
        fs::write(&config, "DatabaseMirror example.test\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
        let database_dir = root.path().join("database");
        fs::create_dir(&database_dir).unwrap();
        let daily = database_dir.join("daily.cvd");
        fs::write(&daily, "database").unwrap();

        let args = [
            "-c",
            super::force_update_script(),
            "clamui-freshclam",
            "status",
            "/bin/false",
            "",
            "",
            "",
            database_dir.to_str().unwrap(),
            config.to_str().unwrap(),
        ]
        .map(str::to_owned);
        let status = super::freshclam_database_status(&ctx, &args);
        assert_eq!(status["available"], true, "{status}");
        assert_eq!(status["path"], daily.to_str().unwrap());
        fs::remove_file(daily).unwrap();
        let status = super::freshclam_database_status(&ctx, &args);
        assert_eq!(status["available"], false, "{status}");
        assert_eq!(
            status["detail"],
            "Cannot read the FreshClam configuration file."
        );
    }

    #[test]
    fn database_status_checks_default_when_saved_distribution_config_is_unreadable() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files, unlike the desktop user in this case.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let configured_database = root.path().join("custom-database");
        let default_database = root.path().join("var/lib/clamav");
        fs::create_dir(&configured_database).unwrap();
        fs::create_dir_all(&default_database).unwrap();
        fs::write(configured_database.join("daily.cvd"), "configured database").unwrap();
        let daily = default_database.join("daily.cvd");
        fs::write(&daily, "default database").unwrap();
        let distro_config = root.path().join("etc/freshclam.conf");
        let custom_config = root.path().join("custom/freshclam.conf");
        for config in [&distro_config, &custom_config] {
            fs::create_dir_all(config.parent().unwrap()).unwrap();
            fs::write(
                config,
                format!("DatabaseDirectory {}\n", configured_database.display()),
            )
            .unwrap();
            fs::set_permissions(config, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let distro_config = distro_config.to_str().unwrap();
        let status = |saved: &str| {
            // A path saved in the settings that is also a distro candidate.
            let args = [
                "-c",
                super::force_update_script(),
                "clamui-freshclam",
                "status",
                "/bin/false",
                saved,
                "",
                "/usr",
                default_database.to_str().unwrap(),
                distro_config,
            ]
            .map(str::to_owned);
            super::freshclam_database_status(&ctx, &args)
        };
        let saved_distro = status(distro_config);
        assert_eq!(saved_distro["available"], true, "{saved_distro}");
        assert_eq!(saved_distro["path"], daily.to_str().unwrap());

        // Only the built-in default is checked, never a directory from a
        // custom config that cannot be read.
        let saved_custom = status(custom_config.to_str().unwrap());
        assert_eq!(saved_custom["available"], false, "{saved_custom}");
        assert_eq!(
            saved_custom["detail"],
            "Cannot read the FreshClam configuration file."
        );
        assert!(saved_custom["path"].is_null(), "{saved_custom}");
    }

    #[test]
    fn database_status_checks_default_when_clamconf_reports_unreadable_distribution_config() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files, unlike the desktop user in this case.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let bin = root.path().join("usr/bin");
        let config_dir = root.path().join("etc/clamav");
        let database_dir = root.path().join("var/lib/clamav");
        for dir in [&bin, &config_dir, &database_dir] {
            fs::create_dir_all(dir).unwrap();
        }
        let config = config_dir.join("freshclam.conf");
        fs::write(&config, "DatabaseMirror example.test\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
        let daily = database_dir.join("daily.cvd");
        fs::write(&daily, "database").unwrap();

        let freshclam = bin.join("freshclam");
        fs::write(&freshclam, "#!/bin/sh\nexit 1\n").unwrap();
        let clamconf = bin.join("clamconf");
        fs::write(
            &clamconf,
            r#"#!/bin/sh
root=${0%/usr/bin/clamconf}
if [ "${1:-}" = --generate-config=freshclam.conf ]; then
  printf '# Default: %s/var/lib/clamav\n#DatabaseDirectory /var/lib/clamav\n' "$root"
else
  printf 'Checking configuration files in %s/etc/clamav\n\nfreshclam.conf not found\n' "$root"
fi
"#,
        )
        .unwrap();
        for executable in [&freshclam, &clamconf] {
            fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut args = super::freshclam_command_args(freshclam.to_str().unwrap(), "status", None);
        // Replace the system candidates with an isolated distro config.
        args.truncate(args.len() - super::FRESHCLAM_CONFIGS.len());
        args.push(config.to_str().unwrap().to_owned());
        let status = super::freshclam_database_status(&ctx, &args);
        assert_eq!(status["available"], true, "{status}");
        assert_eq!(status["path"], daily.to_str().unwrap());
    }

    #[test]
    fn database_status_reports_unreadable_selected_config_even_when_listed_as_distro_candidate() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files, unlike the desktop user in this case.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        ctx.update_settings(json!({"language": "en"})).unwrap();
        let prefix = root.path().join("usr/local");
        let etc = prefix.join("etc");
        fs::create_dir_all(&etc).unwrap();
        let configured_database = root.path().join("custom-database");
        let default_database = root.path().join("var/lib/clamav");
        fs::create_dir(&configured_database).unwrap();
        fs::create_dir_all(&default_database).unwrap();
        fs::write(default_database.join("daily.cvd"), "default database").unwrap();
        let config = etc.join("freshclam.conf");
        fs::write(
            &config,
            format!("DatabaseDirectory {}\n", configured_database.display()),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();

        let config = config.to_str().unwrap();
        for (source, explicit, reported) in [
            ("prefix", "", ""),
            ("explicit", config, ""),
            ("clamconf", "", config),
        ] {
            // /usr/local/etc/freshclam.conf can be both a match from the
            // installation and an entry in the distro candidate list.
            let args = [
                "-c",
                super::force_update_script(),
                "clamui-freshclam",
                "status",
                "/bin/false",
                explicit,
                reported,
                prefix.to_str().unwrap(),
                default_database.to_str().unwrap(),
                config,
            ]
            .map(str::to_owned);
            let status = super::freshclam_database_status(&ctx, &args);
            assert_eq!(status["available"], false, "{source}: {status}");
            assert_eq!(
                status["detail"], "Cannot read the FreshClam configuration file.",
                "{source}: {status}"
            );
            assert!(status["path"].is_null(), "{source}: {status}");
        }
    }

    #[test]
    fn force_update_counts_promoted_files_when_custom_sources_share_a_destination() {
        let root = tempfile::tempdir().unwrap();
        let freshclam = root.path().join("freshclam");
        std::fs::write(
            &freshclam,
            concat!(
                "#!/bin/sh\n",
                "dir=${2#--datadir=}\n",
                "printf first > \"$dir/shared.cud\"\n",
                "printf '%s\\n' 'shared.cud updated (version: custom database, sigs: 1)'\n",
                "printf second > \"$dir/shared.cud\"\n",
                "printf '%s\\n' 'shared.cud updated (version: custom database, sigs: 2)'\n",
                "printf unpromoted > \"$dir/other.ndb\"\n",
                "printf '%s\\n' 'other.ndb updated (version: custom database, sigs: 1)'\n",
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&freshclam, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = root.path().join("freshclam.conf");
        std::fs::write(
            &config,
            format!("DatabaseDirectory {}\n", root.path().display()),
        )
        .unwrap();
        let mut command = Command::new("sh");
        command.args(super::freshclam_update_args(
            freshclam.to_str().unwrap(),
            true,
            config.to_str(),
        ));
        let result = run_update_command(
            &context(root.path()),
            "force-update",
            command,
            &AtomicBool::new(false),
            true,
            Duration::from_secs(10),
            1,
        );
        assert_eq!(result.status, UpdateStatus::Success, "{}", result.stderr);
        assert_eq!(result.databases_updated, 1);
        assert_eq!(
            std::fs::read(root.path().join("shared.cud")).unwrap(),
            b"second"
        );
        assert!(!root.path().join("other.ndb").exists());
    }

    #[test]
    fn pipe_reader_delivers_final_line_before_eof() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let (sender, receiver) = mpsc::channel();
        let reader = pipe_output(
            Cursor::new(b"final update marker\n".to_vec()),
            false,
            sender,
            Arc::new(Mutex::new(Instant::now())),
        );
        let mut output = UpdateOutputBuffer::default();
        while let Ok(chunk) = receiver.recv() {
            output.receive(&ctx, "test", chunk);
        }
        reader.join().unwrap();
        assert_eq!(output.stdout, "final update marker\n");
    }

    #[test]
    fn raw_partial_stdout_and_stderr_keep_long_updates_alive() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        for (script, is_stderr) in [
            (
                "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do printf 'part\\r'; sleep 0.1; done",
                false,
            ),
            (
                "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do printf 'part\\r' >&2; sleep 0.1; done",
                true,
            ),
        ] {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            let started = Instant::now();
            let result = run_update_command(
                &ctx,
                "active",
                command,
                &AtomicBool::new(false),
                false,
                Duration::from_secs(1),
                1,
            );
            assert_eq!(result.status, UpdateStatus::UpToDate, "{result:?}");
            assert!(started.elapsed() > Duration::from_secs(1));
            let stream = if is_stderr {
                &result.stderr
            } else {
                &result.stdout
            };
            assert_eq!(stream, &format!("{}\n", "part\r".repeat(15)));
        }
    }

    #[test]
    fn inactivity_after_streams_close_stops_process_and_preserves_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '\\033[31mpartial\\033[0m'; printf '\\033[31merror\\033[0m' >&2; exec 1>&- 2>&-; sleep 30",
        ]);
        let started = Instant::now();
        let result = run_update_command(
            &ctx,
            "idle",
            command,
            &AtomicBool::new(false),
            false,
            Duration::from_millis(300),
            2,
        );
        assert_eq!(result.status, UpdateStatus::Error);
        assert_ne!(result.exit_code, 0);
        assert!(started.elapsed() < Duration::from_secs(15));
        assert!(result.error_message.is_some());
        assert_eq!(result.stdout, "partial\n");
        assert_eq!(result.stderr, "error\n");
    }

    #[test]
    fn cancellation_is_scoped_and_kills_stubborn_process_group() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path());
        let job = ctx.job("cancelled").unwrap();
        let other = ctx.job("other").unwrap();
        let marker = root.path().join("survived");
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("trap '' TERM; (sleep 7; printf leaked > \"$1\") & wait")
            .arg("sh")
            .arg(&marker);
        let cancelling = ctx.clone();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            assert!(cancelling.cancel("cancelled"));
        });
        let result = run_update_command(
            &ctx,
            "cancelled",
            command,
            &job.cancelled,
            false,
            Duration::from_secs(20),
            1,
        );
        worker.join().unwrap();
        assert_eq!(result.status, UpdateStatus::Cancelled);
        assert!(!other.cancelled.load(std::sync::atomic::Ordering::Acquire));
        assert!(!marker.exists());
    }

    #[test]
    fn incomplete_output_is_an_error_with_partial_diagnostics() {
        let result = super::UpdateResult::output_incomplete(
            "final marker was not observed".to_owned(),
            "reader remained open".to_owned(),
            0,
        );

        assert_eq!(result.status, super::UpdateStatus::Error);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "final marker was not observed");
        assert_eq!(result.stderr, "reader remained open");
        assert!(result
            .error_message
            .as_deref()
            .is_some_and(|message| message.contains("cannot be classified")));
    }
}
