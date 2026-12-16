//! Optional second scan engine: YARA-X with a YARA Forge rule package (#655).
//!
//! The engine is off by default. When it is on, ClamUI downloads one YARA Forge
//! package (core, extended or full) from the project's GitHub releases, checks
//! the SHA-256 digest GitHub publishes for the asset, compiles the rules with
//! YARA-X and keeps the compiled set next to the source. Rules that YARA-X
//! cannot compile are skipped one by one instead of rejecting the package.
//! Matches are reported as ordinary threats whose `engine` is `yara`.

use crate::{
    common::{atomic_write, path_to_wire},
    scanner::ThreatDetail,
    AppResult, Context,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{Cursor, Read},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const ENGINE: &str = "yara";
pub const THREAT_PREFIX: &str = "YARA.";
pub const CATEGORY: &str = "YARA";

const ENABLED_KEY: &str = "yara_enabled";
const TIER_KEY: &str = "yara_tier";
const RELEASES_URL: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
const DOWNLOAD_PREFIX: &str = "https://github.com/YARAHQ/yara-forge/releases/download/";
const UPDATE_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_RELEASE_JSON: usize = 1024 * 1024;
const MAX_PACKAGE_ZIP: usize = 32 * 1024 * 1024;
const MAX_RULES_SOURCE: u64 = 64 * 1024 * 1024;
/// Files above this size are not given to YARA-X; YARA Forge rules almost all
/// bound `filesize` far below it.
pub const MAX_SCAN_FILE: u64 = 64 * 1024 * 1024;
const SCAN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SKIPPED_REPORTED: usize = 200;
/// Upper bound for YARA worker threads; ClamAV may still be busy elsewhere.
const MAX_SCAN_THREADS: usize = 4;
/// How many unreadable files a scan reports by name.
const MAX_FAILURES_REPORTED: usize = 50;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Core,
    Extended,
    Full,
}

impl Tier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Extended => "extended",
            Self::Full => "full",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "core" => Some(Self::Core),
            "extended" => Some(Self::Extended),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    fn asset_name(self) -> String {
        format!("yara-forge-rules-{}.zip", self.as_str())
    }
}

/// What the settings ask for. Unknown tiers fall back to core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    pub enabled: bool,
    pub tier: Tier,
}

pub fn selection(settings: &Value) -> Selection {
    Selection {
        enabled: settings
            .get(ENABLED_KEY)
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tier: settings
            .get(TIER_KEY)
            .and_then(Value::as_str)
            .and_then(Tier::parse)
            .unwrap_or(Tier::Core),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SkippedRule {
    pub rule: String,
    pub reason: String,
}

/// Persisted next to the rules in `$XDG_DATA_HOME/clamui/yara/state.json`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RuleState {
    pub tier: Option<Tier>,
    pub release: Option<String>,
    pub sha256: Option<String>,
    /// Whether GitHub published a digest and the download matched it.
    pub digest_verified: bool,
    /// Names the installed source and compiled files. The state file is
    /// replaced last, so it always points at one complete generation.
    #[serde(default)]
    pub generation: Option<String>,
    pub checked_at: Option<u64>,
    pub updated_at: Option<u64>,
    pub rules_total: usize,
    pub rules_compiled: usize,
    pub skipped: Vec<SkippedRule>,
    pub skipped_total: usize,
    pub compile_seconds: f64,
}

pub fn dispatch(ctx: &Context, action: &str, args: Value) -> AppResult<Value> {
    match action {
        "status" => status(ctx),
        "update" => {
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let tier = match args.get("tier").and_then(Value::as_str) {
                Some(value) => {
                    Some(Tier::parse(value).ok_or("tier must be core, extended, or full")?)
                }
                None => None,
            };
            update(ctx, tier, force)
        }
        "auto_update" => auto_update(ctx),
        _ => Err(format!("Unknown yara action: {action}")),
    }
}

fn rules_dir(ctx: &Context) -> PathBuf {
    ctx.paths.data_dir.join("yara")
}

fn state_path(ctx: &Context) -> PathBuf {
    rules_dir(ctx).join("state.json")
}

fn source_path(ctx: &Context, tier: Tier, generation: &str) -> PathBuf {
    rules_dir(ctx).join(format!("rules-{}-{generation}.yar", tier.as_str()))
}

fn compiled_path(ctx: &Context, tier: Tier, generation: &str) -> PathBuf {
    rules_dir(ctx).join(format!("rules-{}-{generation}.yarc", tier.as_str()))
}

/// The compiled file of the generation `state` points at, if it is `tier`'s
/// and present.
fn installed_compiled(ctx: &Context, state: &RuleState, tier: Tier) -> Option<PathBuf> {
    if state.tier != Some(tier) {
        return None;
    }
    let path = compiled_path(ctx, tier, state.generation.as_deref()?);
    path.is_file().then_some(path)
}

pub fn read_state(ctx: &Context) -> RuleState {
    fs::read(state_path(ctx))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn write_state(ctx: &Context, state: &RuleState) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|error| error.to_string())?;
    atomic_write(&state_path(ctx), &bytes, 0o600)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn status(ctx: &Context) -> AppResult<Value> {
    let selection = selection(&ctx.settings()?);
    let state = read_state(ctx);
    let installed = installed_compiled(ctx, &state, selection.tier).is_some();
    Ok(json!({
        "available": true,
        "enabled": selection.enabled,
        "tier": selection.tier.as_str(),
        "installed": installed,
        "update_due": update_due(&state, selection.tier, now()),
        "engine_version": yara_x::VERSION,
        "state": state,
    }))
}

/// Whether the weekly check is due for `tier` at `now` (Unix seconds).
pub fn update_due(state: &RuleState, tier: Tier, now: u64) -> bool {
    if state.tier != Some(tier) {
        return true;
    }
    match state.checked_at {
        Some(checked) => now.saturating_sub(checked) >= UPDATE_INTERVAL.as_secs() || checked > now,
        None => true,
    }
}

/// Runs the weekly update when the engine is on and the last check is older than
/// a week (or the tier changed). Does nothing otherwise.
pub fn auto_update(ctx: &Context) -> AppResult<Value> {
    let selection = selection(&ctx.settings()?);
    if !selection.enabled {
        return Ok(json!({"updated": false, "reason": "disabled"}));
    }
    let state = read_state(ctx);
    if !update_due(&state, selection.tier, now())
        && installed_compiled(ctx, &state, selection.tier).is_some()
    {
        return Ok(json!({"updated": false, "reason": "not_due"}));
    }
    let Some(_lock) = try_update_lock(ctx)? else {
        return Ok(json!({"updated": false, "reason": "busy"}));
    };
    update_locked(ctx, Some(selection.tier), false)
}

/// Takes the per-user rule update lock, or `None` when another process (the
/// app, a second window or the CLI) is already updating. Released on drop.
fn try_update_lock(ctx: &Context) -> AppResult<Option<fs::File>> {
    let dir = rules_dir(ctx);
    fs::create_dir_all(&dir)
        .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
    let path = dir.join("update.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(None)
        }
        Err(error) => Err(format!("failed to lock {}: {error}", path.display())),
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

fn http_client() -> AppResult<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|error| format!("cannot configure rule download: {error}"))
}

fn fetch_bounded(
    client: &reqwest::blocking::Client,
    url: &str,
    limit: usize,
) -> AppResult<Vec<u8>> {
    let response = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            concat!("ClamUI/", env!("CARGO_PKG_VERSION")),
        )
        .header(
            reqwest::header::ACCEPT,
            "application/vnd.github+json, application/octet-stream",
        )
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("cannot download YARA rules: {error}"))?;
    let mut bytes = Vec::new();
    response
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read YARA rule download: {error}"))?;
    if bytes.len() > limit {
        return Err("YARA rule download is larger than expected".into());
    }
    Ok(bytes)
}

/// Downloads the selected package when GitHub has a newer release (or `force`),
/// verifies it, compiles it and swaps it in.
pub fn update(ctx: &Context, tier: Option<Tier>, force: bool) -> AppResult<Value> {
    let Some(_lock) = try_update_lock(ctx)? else {
        return Err("A YARA rule update is already running".into());
    };
    let result = update_locked(ctx, tier, force)?;
    // Only one tier stays installed; an update for another tier also selects
    // it, under the same lock, so the setting and the installed rules agree.
    if let Some(tier) = tier {
        if selection(&ctx.settings()?).tier != tier {
            ctx.update_settings(json!({ TIER_KEY: tier.as_str() }))?;
        }
    }
    Ok(result)
}

fn update_locked(ctx: &Context, tier: Option<Tier>, force: bool) -> AppResult<Value> {
    let tier = match tier {
        Some(tier) => tier,
        None => selection(&ctx.settings()?).tier,
    };
    let client = http_client()?;
    let release: Release =
        serde_json::from_slice(&fetch_bounded(&client, RELEASES_URL, MAX_RELEASE_JSON)?)
            .map_err(|error| format!("unexpected YARA Forge release data: {error}"))?;
    let asset_name = tier.asset_name();
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == asset_name)
        .ok_or_else(|| {
            format!(
                "YARA Forge release {} has no {asset_name}",
                release.tag_name
            )
        })?;
    if !asset.browser_download_url.starts_with(DOWNLOAD_PREFIX) {
        return Err("YARA Forge asset points outside the release downloads".into());
    }
    if asset.size > MAX_PACKAGE_ZIP as u64 {
        return Err("YARA Forge package is larger than expected".into());
    }
    let mut state = read_state(ctx);
    let current = state.tier == Some(tier)
        && state.release.as_deref() == Some(release.tag_name.as_str())
        && installed_compiled(ctx, &state, tier).is_some();
    if current && !force {
        state.checked_at = Some(now());
        write_state(ctx, &state)?;
        return Ok(json!({"updated": false, "reason": "current", "release": release.tag_name}));
    }

    let zip = fetch_bounded(&client, &asset.browser_download_url, MAX_PACKAGE_ZIP)?;
    let sha256 = hex::encode(Sha256::digest(&zip));
    // Without a published digest the download cannot be checked; keep the
    // installed rules and report the failed update instead.
    let expected = asset
        .digest
        .as_deref()
        .ok_or("YARA Forge release publishes no SHA-256 for this package")?
        .strip_prefix("sha256:")
        .ok_or("YARA Forge asset digest is not SHA-256")?;
    if !expected.eq_ignore_ascii_case(&sha256) {
        return Err("YARA Forge package does not match its published SHA-256".into());
    }
    let source = extract_rules(&zip)?;
    let state = install_source(ctx, tier, &release.tag_name, &source, sha256, true)?;
    Ok(json!({"updated": true, "release": release.tag_name, "state": state}))
}

/// Compiles `source` and stores it as the installed `tier` package. Public for
/// tests that need rules without a download.
#[doc(hidden)]
pub fn install_source(
    ctx: &Context,
    tier: Tier,
    release: &str,
    source: &str,
    sha256: String,
    digest_verified: bool,
) -> AppResult<RuleState> {
    let compiled = compile_tolerant(source);
    if compiled.rules_compiled == 0 {
        return Err("no YARA Forge rule could be compiled".into());
    }
    let serialized = compiled
        .rules
        .serialize()
        .map_err(|error| format!("cannot store compiled YARA rules: {error}"))?;
    // Write the new generation next to the old one and switch over by
    // replacing the state file, so a failed write leaves the old rules active.
    let generation = hex::encode(&Sha256::digest(source.as_bytes())[..8]);
    atomic_write(
        &source_path(ctx, tier, &generation),
        source.as_bytes(),
        0o600,
    )?;
    atomic_write(&compiled_path(ctx, tier, &generation), &serialized, 0o600)?;
    let timestamp = now();
    let skipped_total = compiled.skipped.len();
    let state = RuleState {
        tier: Some(tier),
        release: Some(release.to_owned()),
        sha256: Some(sha256),
        digest_verified,
        generation: Some(generation.clone()),
        checked_at: Some(timestamp),
        updated_at: Some(timestamp),
        rules_total: compiled.rules_total,
        rules_compiled: compiled.rules_compiled,
        skipped: compiled
            .skipped
            .into_iter()
            .take(MAX_SKIPPED_REPORTED)
            .collect(),
        skipped_total,
        compile_seconds: compiled.seconds,
    };
    write_state(ctx, &state)?;
    remove_other_generations(ctx, tier, &generation);
    invalidate_cache(ctx);
    ctx.emit(
        "yara-rules-updated",
        json!({"tier": tier.as_str(), "release": release}),
    );
    Ok(state)
}

/// Deletes rule files of every tier and generation except the active one.
fn remove_other_generations(ctx: &Context, tier: Tier, generation: &str) {
    let keep = [
        source_path(ctx, tier, generation),
        compiled_path(ctx, tier, generation),
    ];
    let Ok(entries) = fs::read_dir(rules_dir(ctx)) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let rule_file =
            name.starts_with("rules-") && (name.ends_with(".yar") || name.ends_with(".yarc"));
        if rule_file && !keep.contains(&path) {
            let _ = fs::remove_file(path);
        }
    }
}

/// Returns the single `.yar` file from a YARA Forge package.
pub fn extract_rules(zip: &[u8]) -> AppResult<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip))
        .map_err(|error| format!("YARA Forge package is not a ZIP archive: {error}"))?;
    let mut found = None;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|error| format!("cannot read YARA Forge package: {error}"))?;
        if entry.is_file() && entry.name().is_ok_and(|name| name.ends_with(".yar")) {
            if found.is_some() {
                return Err("YARA Forge package has more than one rule file".into());
            }
            found = Some(index);
        }
    }
    let index = found.ok_or("YARA Forge package has no rule file")?;
    let entry = archive
        .by_index(index)
        .map_err(|error| format!("cannot read YARA Forge package: {error}"))?;
    if entry.size() > MAX_RULES_SOURCE {
        return Err("YARA Forge rule file is larger than expected".into());
    }
    let mut source = String::new();
    entry
        .take(MAX_RULES_SOURCE + 1)
        .read_to_string(&mut source)
        .map_err(|error| format!("YARA Forge rule file is not UTF-8 text: {error}"))?;
    if source.len() as u64 > MAX_RULES_SOURCE {
        return Err("YARA Forge rule file is larger than expected".into());
    }
    Ok(source)
}

pub struct CompiledRules {
    pub rules: yara_x::Rules,
    pub rules_total: usize,
    pub rules_compiled: usize,
    pub skipped: Vec<SkippedRule>,
    pub seconds: f64,
}

/// One rule's text and name, split from a package at top-level `rule` lines.
struct RuleChunk<'a> {
    name: &'a str,
    text: &'a str,
}

fn rule_header(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    let mut word = words.next()?;
    while matches!(word, "private" | "global") {
        word = words.next()?;
    }
    if word != "rule" {
        return None;
    }
    let name = words.next()?;
    let end = name
        .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .unwrap_or(name.len());
    let name = &name[..end];
    (!name.is_empty() && !name.starts_with(|character: char| character.is_ascii_digit()))
        .then_some(name)
}

/// Splits a package into its import lines and its rules. YARA Forge writes one
/// rule per block with `rule` at the start of a line, which is all this needs.
fn split_rules(source: &str) -> (String, Vec<RuleChunk<'_>>) {
    let mut imports = String::new();
    let mut starts = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("import ") && starts.is_empty() {
            imports.push_str(trimmed.trim_end());
            imports.push('\n');
        } else if line.starts_with(|character: char| !character.is_whitespace()) {
            if let Some(name) = rule_header(line) {
                starts.push((offset, name));
            }
        }
        offset += line.len();
    }
    let chunks = starts
        .iter()
        .enumerate()
        .map(|(index, (start, name))| {
            let end = starts
                .get(index + 1)
                .map_or(source.len(), |(next, _)| *next);
            RuleChunk {
                name,
                text: &source[*start..end],
            }
        })
        .collect();
    (imports, chunks)
}

fn new_compiler<'a>() -> yara_x::Compiler<'a> {
    let mut compiler = yara_x::Compiler::new();
    // YARA accepts some regular expressions that YARA-X rejects by default
    // (for example unescaped `{` and `\R`). Rule feeds are written for YARA.
    compiler.relaxed_re_syntax(true);
    compiler
}

/// Compiles a package, skipping each rule YARA-X rejects. Tries the whole
/// package first and falls back to one rule at a time only when that fails.
pub fn compile_tolerant(source: &str) -> CompiledRules {
    let started = Instant::now();
    let (imports, chunks) = split_rules(source);
    let rules_total = chunks.len();
    let mut compiler = new_compiler();
    if compiler.add_source(source).is_ok() {
        return CompiledRules {
            rules: compiler.build(),
            rules_total,
            rules_compiled: rules_total,
            skipped: Vec::new(),
            seconds: started.elapsed().as_secs_f64(),
        };
    }
    let mut compiler = new_compiler();
    let mut skipped = Vec::new();
    let mut compiled = 0;
    let mut text = String::new();
    for chunk in &chunks {
        text.clear();
        text.push_str(&imports);
        text.push_str(chunk.text);
        match compiler.add_source(text.as_str()) {
            Ok(_) => compiled += 1,
            Err(error) => skipped.push(SkippedRule {
                rule: chunk.name.to_owned(),
                reason: first_line(&error.to_string()),
            }),
        }
    }
    CompiledRules {
        rules: compiler.build(),
        rules_total,
        rules_compiled: compiled,
        skipped,
        seconds: started.elapsed().as_secs_f64(),
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("error")
        .trim_start_matches([':', ' '])
        .chars()
        .take(200)
        .collect()
}

type RuleCache = Mutex<Option<(String, Arc<yara_x::Rules>)>>;

fn cache(ctx: &Context) -> AppResult<Arc<RuleCache>> {
    ctx.shared_state(|| Mutex::new(None))
}

fn invalidate_cache(ctx: &Context) {
    if let Ok(cache) = cache(ctx) {
        if let Ok(mut slot) = cache.lock() {
            *slot = None;
        }
    }
}

/// The compiled rules for the configured tier when the engine is on and its
/// rules are installed. `Ok(None)` means the engine is off.
pub fn active_rules(ctx: &Context) -> AppResult<Option<Arc<yara_x::Rules>>> {
    let selection = selection(&ctx.settings()?);
    if !selection.enabled {
        return Ok(None);
    }
    installed_rules(ctx, selection.tier).map(Some)
}

/// The downloaded rules for `tier`, whether or not the engine is switched on.
pub fn installed_rules(ctx: &Context, tier: Tier) -> AppResult<Arc<yara_x::Rules>> {
    let cache = cache(ctx)?;
    let mut slot = cache.lock().map_err(|_| "YARA rule cache is poisoned")?;
    // An update in another process can replace the generation between reading
    // the state and opening its files; read the state again once then.
    let mut attempt = 0;
    loop {
        let state = read_state(ctx);
        let Some(generation) = state
            .generation
            .clone()
            .filter(|_| state.tier == Some(tier))
        else {
            return Err("YARA rules are not downloaded yet".into());
        };
        let key = format!("{}:{generation}", tier.as_str());
        if let Some((cached, rules)) = slot.as_ref() {
            if *cached == key {
                return Ok(rules.clone());
            }
        }
        match load_compiled(ctx, tier, &generation) {
            Ok(rules) => {
                let rules = Arc::new(rules);
                *slot = Some((key, rules.clone()));
                return Ok(rules);
            }
            Err(_)
                if attempt == 0 && read_state(ctx).generation.as_deref() != Some(&generation) =>
            {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Regular files below `path` (or `path` itself), without following symlinks.
/// Used by the CLI; the desktop scan reuses the ClamAV target walk instead.
/// Directories that cannot be read land in `errors`, so a scan that could not
/// look at them is not reported as clean. Entries that vanish during the walk
/// and unreadable parts of kernel pseudo filesystems are not errors.
pub fn collect_files(
    path: &Path,
    recursive: bool,
    cancelled: &AtomicBool,
    files: &mut Vec<PathBuf>,
    errors: &mut Vec<String>,
) {
    if cancelled.load(Ordering::Acquire) {
        return;
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            report_walk_error(path, &error, errors);
            return;
        }
    };
    if metadata.is_file() {
        files.push(path.to_path_buf());
        return;
    }
    if !metadata.is_dir() {
        return;
    }
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            report_walk_error(path, &error, errors);
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                report_walk_error(path, &error, errors);
                continue;
            }
        };
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                report_walk_error(&entry.path(), &error, errors);
                continue;
            }
        };
        if kind.is_file() {
            files.push(entry.path());
        } else if kind.is_dir() && recursive {
            collect_files(&entry.path(), recursive, cancelled, files, errors);
        }
    }
}

fn report_walk_error(path: &Path, error: &std::io::Error, errors: &mut Vec<String>) {
    if error.kind() == std::io::ErrorKind::NotFound || expected_pseudo_fs_error(path, error) {
        return;
    }
    if errors.len() < MAX_FAILURES_REPORTED {
        errors.push(format!("{}: {error}", path_to_wire(path)));
    }
}

/// Pseudo filesystems refuse files only root may open and drop /proc entries
/// with their process (ENOENT, or ESRCH for kernel threads). Only those errors
/// are expected there; anything
/// else (out of descriptors, an I/O error) still counts as a failure. The
/// parent decides only when the path itself is gone or cannot be looked at.
fn expected_pseudo_fs_error(path: &Path, error: &std::io::Error) -> bool {
    if !matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::ENOENT | libc::ESRCH)
    ) {
        return false;
    }
    match statfs_type(path) {
        Some(magic) => PSEUDO_FS_MAGIC.contains(&magic),
        None => path
            .parent()
            .and_then(statfs_type)
            .is_some_and(|magic| PSEUDO_FS_MAGIC.contains(&magic)),
    }
}

fn statfs_type(path: &Path) -> Option<u64> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut buffer = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated path and `buffer` is a
    // writable `statfs` that is only read after success.
    if unsafe { libc::statfs(c_path.as_ptr(), buffer.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statfs returned 0, so the buffer is initialised.
    let buffer = unsafe { buffer.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    Some(buffer.f_type as u64)
}

fn load_compiled(ctx: &Context, tier: Tier, generation: &str) -> AppResult<yara_x::Rules> {
    let bytes = fs::read(compiled_path(ctx, tier, generation))
        .map_err(|error| format!("cannot read compiled YARA rules: {error}"))?;
    match yara_x::Rules::deserialize(&bytes) {
        Ok(rules) => Ok(rules),
        // Compiled rules are tied to the YARA-X version; rebuild from source
        // after an upgrade.
        Err(_) => {
            let source = fs::read_to_string(source_path(ctx, tier, generation))
                .map_err(|error| format!("cannot read YARA rules: {error}"))?;
            let compiled = compile_tolerant(&source);
            // Store the rebuild only under the update lock and only while this
            // generation is still the active one.
            if let Ok(Some(_lock)) = try_update_lock(ctx) {
                if read_state(ctx).generation.as_deref() == Some(generation) {
                    if let Ok(serialized) = compiled.rules.serialize() {
                        let _ =
                            atomic_write(&compiled_path(ctx, tier, generation), &serialized, 0o600);
                    }
                }
            }
            Ok(compiled.rules)
        }
    }
}

/// Result of a YARA pass over a set of files.
#[derive(Debug, Default)]
pub struct ScanOutcome {
    /// One entry per matching file, named after its highest-scoring rule.
    pub threats: Vec<ThreatDetail>,
    /// Every rule that matched, per file, for the scan log.
    pub matches: Vec<(String, Vec<String>)>,
    pub scanned: u64,
    pub skipped_large: u64,
    /// Files on kernel pseudo filesystems such as /proc and /sys.
    pub skipped_virtual: u64,
    pub errors: u64,
    /// The first unreadable files with the reason, for reports.
    pub failures: Vec<(String, String)>,
}

/// Maps a YARA Forge `score` (0-100) to ClamUI severity.
pub fn severity_for_score(score: Option<i64>) -> &'static str {
    match score {
        Some(score) if score >= 90 => "high",
        Some(score) if score >= 70 => "medium",
        Some(_) => "low",
        None => "medium",
    }
}

fn rule_score(rule: &yara_x::Rule<'_, '_>) -> Option<i64> {
    rule.metadata()
        .find_map(|(name, value)| match (name, value) {
            ("score", yara_x::MetaValue::Integer(score)) => Some(score),
            _ => None,
        })
}

/// What one worker found in one file.
enum FileResult {
    Scanned(Vec<(String, Option<i64>)>),
    TooLarge,
    Virtual,
    Failed(String),
}

/// `statfs` magic numbers of kernel pseudo filesystems. Their files are
/// generated on read (some never end, some block), so a root scan skips them.
const PSEUDO_FS_MAGIC: [u64; 15] = [
    0x9fa0,      // proc
    0x6265_6572, // sysfs
    0x0027_e0eb, // cgroup
    0x6367_7270, // cgroup2
    0x6462_6720, // debugfs
    0x7472_6163, // tracefs
    0x7363_6673, // securityfs
    0xcafe_4a11, // bpf
    0x6165_676c, // pstore
    0xde5e_81e4, // efivarfs
    0x6265_6570, // configfs
    0x4249_4e4d, // binfmt_misc
    0x6573_5543, // fusectl
    0x1cd1,      // devpts
    0x1980_0202, // mqueue
];

fn fstatfs_magic(file: &fs::File) -> Option<u64> {
    let mut buffer = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: the descriptor belongs to `file`, which outlives the call, and
    // `buffer` is a writable `statfs` that is only read after success.
    let status = unsafe { libc::fstatfs(file.as_raw_fd(), buffer.as_mut_ptr()) };
    if status != 0 {
        return None;
    }
    // SAFETY: statfs returned 0, so the buffer is initialised.
    let buffer = unsafe { buffer.assume_init() };
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    Some(buffer.f_type as u64)
}

/// Opens `path` once and runs every check and the scan on that descriptor, so
/// a file swapped in after the walk cannot dodge the type, filesystem or size
/// checks. Symlinks are not followed and FIFOs do not block the open.
fn scan_one(
    scanner: &mut yara_x::Scanner<'_>,
    pseudo_devices: &mut HashMap<u64, bool>,
    buffer: &mut Vec<u8>,
    path: &Path,
) -> FileResult {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        // Kernel pseudo filesystems hold files only root may open, and /proc
        // entries vanish with their process; neither is a failed scan.
        Err(error) if expected_pseudo_fs_error(path, &error) => return FileResult::Virtual,
        Err(error) => return FileResult::Failed(error.to_string()),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return FileResult::Failed(error.to_string()),
    };
    if !metadata.is_file() {
        return FileResult::Failed("not a regular file".into());
    }
    let pseudo = *pseudo_devices.entry(metadata.dev()).or_insert_with(|| {
        fstatfs_magic(&file).is_some_and(|magic| PSEUDO_FS_MAGIC.contains(&magic))
    });
    if pseudo {
        return FileResult::Virtual;
    }
    if metadata.len() > MAX_SCAN_FILE {
        return FileResult::TooLarge;
    }
    buffer.clear();
    if let Err(error) = (&file).take(MAX_SCAN_FILE + 1).read_to_end(buffer) {
        return FileResult::Failed(error.to_string());
    }
    if buffer.len() as u64 > MAX_SCAN_FILE {
        return FileResult::TooLarge;
    }
    match scanner.scan(buffer) {
        Ok(results) => FileResult::Scanned(
            results
                .matching_rules()
                .map(|rule| (rule.identifier().to_owned(), rule_score(&rule)))
                .collect(),
        ),
        Err(error) => FileResult::Failed(error.to_string()),
    }
}

/// Scans `files` with `rules` on a few worker threads and stops early when
/// `cancelled` is set. `on_file` runs on the calling thread once per finished
/// file with that file's threat (if any), so callers can report progress.
pub fn scan_files(
    rules: &yara_x::Rules,
    files: &[PathBuf],
    cancelled: &AtomicBool,
    mut on_file: impl FnMut(&Path, Option<&ThreatDetail>),
) -> ScanOutcome {
    let mut outcome = ScanOutcome::default();
    if files.is_empty() {
        return outcome;
    }
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, MAX_SCAN_THREADS)
        .min(files.len());
    let next = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel::<(usize, FileResult)>();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let sender = sender.clone();
            let next = &next;
            scope.spawn(move || {
                let mut scanner = yara_x::Scanner::new(rules);
                scanner.set_timeout(SCAN_TIMEOUT);
                let mut pseudo_devices = HashMap::new();
                let mut buffer = Vec::new();
                loop {
                    if cancelled.load(Ordering::Acquire) {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files.get(index) else {
                        break;
                    };
                    let result = scan_one(&mut scanner, &mut pseudo_devices, &mut buffer, path);
                    if sender.send((index, result)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sender);
        for (index, result) in receiver {
            let path = &files[index];
            let threat = match result {
                FileResult::Scanned(matched) => {
                    outcome.scanned += 1;
                    record_matches(&mut outcome, path, matched)
                }
                FileResult::TooLarge => {
                    outcome.skipped_large += 1;
                    None
                }
                FileResult::Virtual => {
                    outcome.skipped_virtual += 1;
                    None
                }
                FileResult::Failed(reason) => {
                    outcome.errors += 1;
                    if outcome.failures.len() < MAX_FAILURES_REPORTED {
                        outcome.failures.push((path_to_wire(path), reason));
                    }
                    None
                }
            };
            on_file(path, threat.map(|index| &outcome.threats[index]));
        }
    });
    outcome
}

/// Adds one threat for `path`, named after the highest-scoring matched rule,
/// and returns its index in `outcome.threats`.
fn record_matches(
    outcome: &mut ScanOutcome,
    path: &Path,
    matched: Vec<(String, Option<i64>)>,
) -> Option<usize> {
    let (name, score) = matched
        .iter()
        .max_by_key(|(_, score)| score.unwrap_or(i64::MIN))?
        .clone();
    let file_path = path_to_wire(path);
    outcome.matches.push((
        file_path.clone(),
        matched.into_iter().map(|(name, _)| name).collect(),
    ));
    outcome.threats.push(ThreatDetail {
        file_path,
        threat_name: format!("{THREAT_PREFIX}{name}"),
        category: CATEGORY.into(),
        severity: severity_for_score(score).into(),
        engine: ENGINE.into(),
    });
    Some(outcome.threats.len() - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    const PACKAGE: &str = r#"/*
 * YARA-Forge YARA Rule Package
 */

import "pe"
import "hash"

rule CLAMUI_TEST_MARKER : FILE
{
	meta:
		score = 95
	strings:
		$a = "clamui-yara-prototype-marker"
	condition:
		$a
}

private rule CLAMUI_PRIVATE_HELPER
{
	condition:
		filesize < 10MB
}

rule CLAMUI_BROKEN
{
	strings:
		$a = "x"
	condition:
		$a and undefined_identifier
}

rule CLAMUI_USES_PE
{
	meta:
		score = 60
	condition:
		pe.is_pe and CLAMUI_PRIVATE_HELPER
}
"#;

    #[test]
    fn splits_rules_and_keeps_imports() {
        let (imports, chunks) = split_rules(PACKAGE);
        assert_eq!(imports, "import \"pe\"\nimport \"hash\"\n");
        let names = chunks.iter().map(|chunk| chunk.name).collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "CLAMUI_TEST_MARKER",
                "CLAMUI_PRIVATE_HELPER",
                "CLAMUI_BROKEN",
                "CLAMUI_USES_PE"
            ]
        );
        assert!(chunks[2].text.contains("undefined_identifier"));
    }

    #[test]
    fn skips_rules_that_do_not_compile() {
        let compiled = compile_tolerant(PACKAGE);
        assert_eq!(compiled.rules_total, 4);
        assert_eq!(compiled.rules_compiled, 3);
        assert_eq!(compiled.skipped.len(), 1);
        assert_eq!(compiled.skipped[0].rule, "CLAMUI_BROKEN");
        assert!(!compiled.skipped[0].reason.is_empty());
    }

    #[test]
    fn reports_matches_as_yara_threats() {
        let compiled = compile_tolerant(PACKAGE);
        let dir = tempfile::tempdir().unwrap();
        let hit = dir.path().join("hit.bin");
        let clean = dir.path().join("clean.bin");
        fs::write(&hit, b"prefix clamui-yara-prototype-marker suffix").unwrap();
        fs::write(&clean, b"nothing to see").unwrap();
        let outcome = scan_files(
            &compiled.rules,
            &[hit.clone(), clean],
            &AtomicBool::new(false),
            |_, _| {},
        );
        assert_eq!(outcome.scanned, 2);
        assert_eq!(outcome.errors, 0);
        assert_eq!(outcome.threats.len(), 1);
        let threat = &outcome.threats[0];
        assert_eq!(threat.file_path, path_to_wire(&hit));
        assert_eq!(threat.threat_name, "YARA.CLAMUI_TEST_MARKER");
        assert_eq!(threat.engine, ENGINE);
        assert_eq!(threat.category, CATEGORY);
        assert_eq!(threat.severity, "high");
    }

    #[test]
    fn stops_when_cancelled() {
        let compiled = compile_tolerant(PACKAGE);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a");
        fs::write(&file, b"clamui-yara-prototype-marker").unwrap();
        let outcome = scan_files(&compiled.rules, &[file], &AtomicBool::new(true), |_, _| {});
        assert_eq!(outcome.scanned, 0);
        assert!(outcome.threats.is_empty());
    }

    #[test]
    fn reports_one_threat_per_file_named_after_the_top_score() {
        let compiled = compile_tolerant(
            r#"
rule LOW_SCORE { meta: score = 40 strings: $a = "marker" condition: $a }
rule HIGH_SCORE { meta: score = 80 strings: $a = "marker" condition: $a }
rule NO_SCORE { strings: $a = "marker" condition: $a }
"#,
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hit.txt");
        fs::write(&file, "marker").unwrap();
        let mut seen = Vec::new();
        let outcome = scan_files(
            &compiled.rules,
            std::slice::from_ref(&file),
            &AtomicBool::new(false),
            |path, threat| seen.push((path.to_path_buf(), threat.cloned())),
        );
        assert_eq!(outcome.threats.len(), 1);
        assert_eq!(outcome.threats[0].threat_name, "YARA.HIGH_SCORE");
        assert_eq!(outcome.threats[0].severity, "medium");
        assert_eq!(outcome.matches[0].1.len(), 3);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1.as_ref().unwrap().threat_name, "YARA.HIGH_SCORE");
    }

    #[test]
    fn scans_many_files_in_parallel_and_reports_each_once() {
        let compiled = compile_tolerant(PACKAGE);
        let dir = tempfile::tempdir().unwrap();
        let files = (0..40)
            .map(|index| {
                let path = dir.path().join(format!("file-{index}.txt"));
                let body = if index % 10 == 0 {
                    "clamui-yara-prototype-marker"
                } else {
                    "clean"
                };
                fs::write(&path, body).unwrap();
                path
            })
            .collect::<Vec<_>>();
        let mut reported = 0;
        let outcome = scan_files(&compiled.rules, &files, &AtomicBool::new(false), |_, _| {
            reported += 1
        });
        assert_eq!(reported, 40);
        assert_eq!(outcome.scanned, 40);
        assert_eq!(outcome.threats.len(), 4);
    }

    #[test]
    fn skips_files_on_kernel_pseudo_filesystems() {
        let compiled = compile_tolerant(PACKAGE);
        let file = PathBuf::from("/proc/self/status");
        if !file.is_file() {
            return;
        }
        let outcome = scan_files(&compiled.rules, &[file], &AtomicBool::new(false), |_, _| {});
        assert_eq!(outcome.skipped_virtual, 1);
        assert_eq!(outcome.scanned, 0);
    }

    #[test]
    fn a_second_rule_update_waits_for_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        let first = try_update_lock(&ctx).unwrap();
        assert!(first.is_some());
        assert!(try_update_lock(&ctx).unwrap().is_none());
        drop(first);
        assert!(try_update_lock(&ctx).unwrap().is_some());
    }

    fn test_context(dir: &Path) -> Context {
        Context::with_paths(crate::common::Paths {
            home: dir.join("home"),
            config_dir: dir.join("config"),
            data_dir: dir.join("data"),
        })
        .unwrap()
    }

    #[test]
    fn does_not_follow_symlinks_or_block_on_fifos() {
        let compiled = compile_tolerant(PACKAGE);
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"clamui-yara-prototype-marker").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let fifo = dir.path().join("fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let outcome = scan_files(
            &compiled.rules,
            &[link, fifo],
            &AtomicBool::new(false),
            |_, _| {},
        );
        assert!(outcome.threats.is_empty());
        assert_eq!(outcome.scanned, 0);
        assert_eq!(outcome.errors, 2);
        assert_eq!(outcome.failures.len(), 2);
    }

    #[test]
    fn reports_directories_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("readable"), b"x").unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("hidden"), b"x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let probe = fs::read_dir(&locked).is_ok();
        let mut files = Vec::new();
        let mut errors = Vec::new();
        collect_files(
            dir.path(),
            true,
            &AtomicBool::new(false),
            &mut files,
            &mut errors,
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        if probe {
            // Running as root: the directory stays readable.
            return;
        }
        assert_eq!(files, vec![dir.path().join("readable")]);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("locked"));
    }

    #[test]
    fn a_new_rule_generation_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        let first = install_source(&ctx, Tier::Core, "one", PACKAGE, "a".into(), true).unwrap();
        let second = install_source(
            &ctx,
            Tier::Extended,
            "two",
            "rule SECOND { strings: $a = \"second\" condition: $a }\n",
            "b".into(),
            true,
        )
        .unwrap();
        assert_ne!(first.generation, second.generation);
        let state = read_state(&ctx);
        assert_eq!(state.generation, second.generation);
        assert!(installed_compiled(&ctx, &state, Tier::Extended).is_some());
        assert!(installed_compiled(&ctx, &state, Tier::Core).is_none());
        let mut names = fs::read_dir(rules_dir(&ctx))
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("rules-"))
            .collect::<Vec<_>>();
        names.sort();
        let generation = second.generation.unwrap();
        assert_eq!(
            names,
            [
                format!("rules-extended-{generation}.yar"),
                format!("rules-extended-{generation}.yarc"),
            ]
        );
        assert!(installed_rules(&ctx, Tier::Extended).is_ok());
    }

    #[test]
    fn extracts_the_single_rule_file() {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default();
            writer.add_directory("packages/core/", options).unwrap();
            writer
                .start_file("packages/core/yara-rules-core.yar", options)
                .unwrap();
            writer.write_all(PACKAGE.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        assert_eq!(extract_rules(buffer.get_ref()).unwrap(), PACKAGE);
    }

    #[test]
    fn rejects_packages_with_several_rule_files() {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options = zip::write::SimpleFileOptions::default();
            for name in ["a.yar", "b.yar"] {
                writer.start_file(name, options).unwrap();
                writer.write_all(b"rule a { condition: true }").unwrap();
            }
            writer.finish().unwrap();
        }
        assert!(extract_rules(buffer.get_ref()).is_err());
    }

    #[test]
    fn weekly_update_is_due_after_seven_days_or_tier_change() {
        let state = RuleState {
            tier: Some(Tier::Core),
            checked_at: Some(1_000_000),
            ..RuleState::default()
        };
        assert!(!update_due(&state, Tier::Core, 1_000_000 + 6 * 86_400));
        assert!(update_due(&state, Tier::Core, 1_000_000 + 7 * 86_400));
        assert!(update_due(&state, Tier::Full, 1_000_001));
        // A clock that went backwards must not postpone updates forever.
        assert!(update_due(&state, Tier::Core, 999_000));
        assert!(update_due(&RuleState::default(), Tier::Core, 0));
    }

    #[test]
    fn selection_defaults_to_off_and_core() {
        assert_eq!(
            selection(&json!({})),
            Selection {
                enabled: false,
                tier: Tier::Core
            }
        );
        assert_eq!(
            selection(&json!({"yara_enabled": true, "yara_tier": "bogus"})).tier,
            Tier::Core
        );
        assert_eq!(selection(&json!({"yara_tier": "full"})).tier, Tier::Full);
    }

    #[test]
    fn maps_scores_to_severity() {
        assert_eq!(severity_for_score(Some(100)), "high");
        assert_eq!(severity_for_score(Some(75)), "medium");
        assert_eq!(severity_for_score(Some(40)), "low");
        assert_eq!(severity_for_score(None), "medium");
    }

    #[test]
    fn compiled_rules_survive_serialization() {
        let compiled = compile_tolerant(PACKAGE);
        let bytes = compiled.rules.serialize().unwrap();
        let rules = yara_x::Rules::deserialize(&bytes).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        let results = scanner.scan(b"clamui-yara-prototype-marker").unwrap();
        assert_eq!(results.matching_rules().len(), 1);
    }
}
