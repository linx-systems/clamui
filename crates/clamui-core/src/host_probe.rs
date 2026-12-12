//! Bounded, read-only host command execution shared by core probes.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::common::{watched_host_command, Context};
use crate::i18n::translate;

#[derive(Debug)]
pub(crate) struct LimitedCommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub timed_out: bool,
    pub cancelled: bool,
    pub truncated: bool,
    pub invalid_utf8: bool,
    /// The signal that ended a completely captured run, if any.
    pub signal: Option<i32>,
}

/// Build-time override for distributions without `/usr/bin/pkexec`, such as
/// NixOS (`CLAMUI_PKEXEC_PATH=/run/wrappers/bin/pkexec`).
pub(crate) const PKEXEC_OVERRIDE: Option<&str> = option_env!("CLAMUI_PKEXEC_PATH");
pub(crate) const PKEXEC_PATH: &str = match PKEXEC_OVERRIDE {
    Some(path) => path,
    None => "/usr/bin/pkexec",
};
const _: () = assert!(
    !PKEXEC_PATH.is_empty() && PKEXEC_PATH.as_bytes()[0] == b'/',
    "CLAMUI_PKEXEC_PATH must be an absolute path"
);
const AUTH_TIMEOUT: Duration = Duration::from_secs(120);
const TRUST_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const TRUST_PROBE_OUTPUT_LIMIT: usize = 4096;
const TRUSTED_TIMEOUT_PATHS: [&str; 2] = ["/usr/bin/timeout", "/bin/timeout"];

/// NixOS has no system tools in `/usr/bin` or `/bin` (apart from `/bin/sh`
/// and `/usr/bin/env`). The current system generation links them here, and
/// root owns the whole chain from this directory into `/nix/store`. The
/// path walk in [`trusted_path_owner_with`] checks that chain like any
/// other link.
pub(crate) const NIXOS_SYSTEM_BIN: &str = "/run/current-system/sw/bin";
macro_rules! nixos_tool {
    ($name:literal) => {
        concat!("/run/current-system/sw/bin/", $name)
    };
}
pub(crate) use nixos_tool;

/// The fixed system paths for a tool, followed on NixOS hosts by the tool in
/// the current system generation. Callers still check every candidate with
/// [`trusted_host_executable`] before running it as root.
pub(crate) fn system_tool_paths(
    standard: &[&'static str],
    nixos: &'static str,
) -> Vec<&'static str> {
    system_tool_paths_on(standard, nixos, crate::host::nixos_host())
}

fn system_tool_paths_on(
    standard: &[&'static str],
    nixos: &'static str,
    nixos_host: bool,
) -> Vec<&'static str> {
    let mut paths = standard.to_vec();
    if nixos_host {
        paths.push(nixos);
    }
    paths
}

/// The first candidate that passes the trust walk.
pub(crate) fn trusted_system_tool(
    standard: &[&'static str],
    nixos: &'static str,
    cancelled: Option<&AtomicBool>,
) -> Option<&'static str> {
    system_tool_paths(standard, nixos)
        .into_iter()
        .find(|path| trusted_host_executable(path, cancelled))
}

/// `stat` and `readlink` are where the trust walk starts, so they are not
/// checked by it: the fixed `/usr/bin` path, or the NixOS system generation.
fn trust_probe_tool(standard: &'static str, nixos: &'static str) -> &'static str {
    trust_probe_tool_on(standard, nixos, crate::host::nixos_host())
}

fn trust_probe_tool_on(
    standard: &'static str,
    nixos: &'static str,
    nixos_host: bool,
) -> &'static str {
    if nixos_host {
        nixos
    } else {
        standard
    }
}

const LIMITED_READ_CHUNK: usize = 8192;
const LIMITED_POLL_INTERVAL: Duration = Duration::from_millis(25);

pub(crate) fn run_limited_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    output_limit: usize,
) -> LimitedCommandOutput {
    run_host_probe(program, args, timeout, output_limit, None)
}

pub(crate) fn run_limited_command_cancellable(
    program: &str,
    args: &[&str],
    timeout: Duration,
    output_limit: usize,
    cancelled: &AtomicBool,
) -> LimitedCommandOutput {
    run_host_probe(program, args, timeout, output_limit, Some(cancelled))
}

pub(crate) fn trusted_timeout_path(cancelled: Option<&AtomicBool>) -> Option<&'static str> {
    let escalation_probe = kill_escalation_probe(crate::host::nixos_host());
    system_tool_paths(&TRUSTED_TIMEOUT_PATHS, nixos_tool!("timeout"))
        .into_iter()
        .find(|path| {
            let probe = |args: &[&str]| {
                run_host_probe(
                    path,
                    args,
                    TRUST_PROBE_TIMEOUT,
                    TRUST_PROBE_OUTPUT_LIMIT,
                    cancelled,
                )
            };
            trusted_host_executable(path, cancelled)
                && reports_supported_timeout(&probe(&["--version"]))
                && escalates_to_kill(&probe(&escalation_probe))
        })
}

/// A child that ignores SIGTERM and would sleep past the probe limit, so only
/// a working `--kill-after` escalation ends it in time.
const KILL_ESCALATION_PROBE: [&str; 5] = [
    "--kill-after=0.2",
    "0.1",
    "/bin/sh",
    "-c",
    "trap '' TERM; exec /bin/sleep 3",
];

/// NixOS keeps `/bin/sh` but has no `/bin/sleep`.
const NIXOS_KILL_ESCALATION_PROBE: [&str; 5] = [
    "--kill-after=0.2",
    "0.1",
    "/bin/sh",
    "-c",
    concat!("trap '' TERM; exec ", nixos_tool!("sleep"), " 3"),
];

fn kill_escalation_probe(nixos_host: bool) -> [&'static str; 5] {
    if nixos_host {
        NIXOS_KILL_ESCALATION_PROBE
    } else {
        KILL_ESCALATION_PROBE
    }
}

/// The privileged call relies on SIGKILL to stop a root process that ignores
/// SIGTERM. BusyBox rejects `--kill-after`, and uutils before 0.8 (Ubuntu
/// 25.10) accepts it but never sends SIGKILL, so check the behaviour itself.
/// GNU timeout is killed along with its child; uutils and flatpak-spawn
/// report 137. Anything else, including start failures, cut-off output and
/// other signals, does not prove the escalation.
fn escalates_to_kill(output: &LimitedCommandOutput) -> bool {
    !output.timed_out
        && !output.cancelled
        && !output.truncated
        && (output.code == Some(137) || output.signal == Some(libc::SIGKILL))
}

/// GNU coreutils and uutils coreutils (the default from Ubuntu 25.10) report
/// themselves this way; `escalates_to_kill` then checks the escalation.
fn reports_supported_timeout(output: &LimitedCommandOutput) -> bool {
    output.code == Some(0)
        && !output.invalid_utf8
        && ["timeout (GNU coreutils) ", "timeout (uutils coreutils) "]
            .iter()
            .any(|prefix| output.stdout.starts_with(prefix))
}

pub(crate) fn timeout_unavailable(ctx: &Context) -> String {
    translate(
        ctx,
        // Translators: Keep timeout, GNU coreutils and uutils coreutils unchanged.
        "Administrator access requires timeout from GNU coreutils or uutils coreutils 0.8 or later at a trusted system path.",
    )
}

pub(crate) fn run_privileged_probe(
    timeout_path: &str,
    program: &str,
    args: &[&str],
    output_limit: usize,
    cancelled: &AtomicBool,
) -> LimitedCommandOutput {
    // Start the watchdog as root so it can signal the host process group
    // after elevation, even if the unprivileged launcher has disconnected.
    let mut arguments = vec![
        "--disable-internal-agent",
        timeout_path,
        "--kill-after=5s",
        "30s",
        program,
    ];
    arguments.extend_from_slice(args);
    run_limited_command_cancellable(
        PKEXEC_PATH,
        &arguments,
        AUTH_TIMEOUT,
        output_limit,
        cancelled,
    )
}

pub(crate) fn privileged_probe_error(
    ctx: &Context,
    output: &LimitedCommandOutput,
) -> Option<String> {
    if output.cancelled || output.timed_out || output.truncated || output.invalid_utf8 {
        return None;
    }
    match output.code {
        Some(124) => Some(translate(ctx, "The administrator command timed out.")),
        // A hard kill may surface as a signal (no exit code) or 137 through
        // the launcher. Neither distinguishes the deadline from another kill.
        Some(125 | 137) | None => Some(translate(
            ctx,
            "The administrator command failed or was stopped.",
        )),
        // pkexec and timeout both use 126 and 127. A 126 alone does not
        // distinguish dismissing the dialog from failure to execute the tool.
        // The callers report 127 as denied or unavailable, covering both origins.
        Some(126) => Some(translate(
            ctx,
            "Administrator authorization was cancelled or the system command could not start.",
        )),
        _ => None,
    }
}

fn run_host_probe(
    program: &str,
    args: &[&str],
    timeout: Duration,
    output_limit: usize,
    cancelled: Option<&AtomicBool>,
) -> LimitedCommandOutput {
    let arguments = args
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    run_limited(
        watched_host_command(program, &arguments),
        timeout,
        output_limit,
        cancelled,
    )
}

pub(crate) fn trusted_host_executable(path: &str, cancelled: Option<&AtomicBool>) -> bool {
    trusted_host_path_owner(path, cancelled, TrustedPath::Executable) == Some(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigOwner {
    Root,
    Service { uid: u32, gid: u32 },
}

pub(crate) fn trusted_host_config(path: &str) -> Option<ConfigOwner> {
    let uid = trusted_host_path_owner(path, None, TrustedPath::File)?;
    if uid == 0 {
        return Some(ConfigOwner::Root);
    }

    let id = trusted_system_tool(&["/usr/bin/id"], nixos_tool!("id"), None)?;
    let caller_uid = read_trusted_host_tool(id, &["-u"])?
        .trim()
        .parse::<u32>()
        .ok()?;
    let uid_min = host_login_uid_min()?;
    if uid == caller_uid || uid >= uid_min {
        return None;
    }

    let getent = trusted_system_tool(&["/usr/bin/getent"], nixos_tool!("getent"), None)?;
    ["clamav", "clamupdate"].into_iter().find_map(|name| {
        let passwd = read_trusted_host_tool(getent, &["passwd", name])?;
        let mut fields = passwd.trim_end().split(':');
        let account = fields.next()?;
        let account_uid = fields.nth(1)?.parse::<u32>().ok()?;
        let gid = fields.next()?.parse::<u32>().ok()?;
        (account == name && uid == account_uid && gid != 0)
            .then_some(ConfigOwner::Service { uid, gid })
    })
}

fn read_trusted_host_tool(program: &str, args: &[&str]) -> Option<String> {
    if !trusted_host_executable(program, None) {
        return None;
    }
    let output = run_host_probe(
        program,
        args,
        TRUST_PROBE_TIMEOUT,
        TRUST_PROBE_OUTPUT_LIMIT,
        None,
    );
    (output.code == Some(0) && !output.truncated && !output.invalid_utf8).then_some(output.stdout)
}

fn host_login_uid_min() -> Option<u32> {
    let find = trusted_system_tool(&["/usr/bin/find"], nixos_tool!("find"), None)?;
    let awk = trusted_system_tool(&["/usr/bin/awk"], nixos_tool!("awk"), None)?;

    let mut directories = vec!["/etc"];
    // A successful parent lookup distinguishes absence from a path that
    // exists but fails the trust or read check, including dangling links.
    if !read_trusted_host_tool(
        find,
        &["-H", "/usr", "-maxdepth", "1", "-name", "etc", "-print"],
    )?
    .is_empty()
    {
        directories.push("/usr/etc");
    }

    let mut limit = 1000;
    for directory in directories {
        if trusted_host_path_owner(directory, None, TrustedPath::Directory) != Some(0) {
            return None;
        }
        let entries = read_trusted_host_tool(
            find,
            &[
                "-H",
                directory,
                "-mindepth",
                "1",
                "-maxdepth",
                "1",
                "(",
                "-name",
                "login.defs",
                "-o",
                "-name",
                "login.defs.d",
                ")",
                "-print0",
            ],
        )?;
        let base = format!("{directory}/login.defs");
        let drop_ins = format!("{directory}/login.defs.d");
        let mut files = Vec::new();
        if entries.split_terminator('\0').any(|entry| entry == base) {
            files.push(base);
        }
        if entries
            .split_terminator('\0')
            .any(|entry| entry == drop_ins)
        {
            if trusted_host_path_owner(&drop_ins, None, TrustedPath::Directory) != Some(0) {
                return None;
            }
            let paths = read_trusted_host_tool(
                find,
                &[
                    "-H",
                    &drop_ins,
                    "-mindepth",
                    "1",
                    "-maxdepth",
                    "1",
                    "(",
                    "-type",
                    "f",
                    "-o",
                    "-type",
                    "l",
                    ")",
                    "-print0",
                ],
            )?;
            files.extend(paths.split_terminator('\0').map(str::to_owned));
        }

        for path in files {
            if trusted_host_path_owner(&path, None, TrustedPath::File) != Some(0) {
                return None;
            }
            // Only matching values cross the host probe's output boundary.
            let values = read_trusted_host_tool(
                awk,
                &[
                    r#"{ sub(/#.*/, "") } $1 == "UID_MIN" { if (NF != 2) exit 1; print $2 }"#,
                    &path,
                ],
            )?;
            for value in values.lines() {
                limit = limit.min(parse_login_uid(value)?);
            }
        }
    }
    Some(limit)
}

fn parse_login_uid(value: &str) -> Option<u32> {
    let value = value.strip_prefix('+').unwrap_or(value);
    let (digits, radix) = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        (hex, 16)
    } else if value.starts_with('0') {
        (value, 8)
    } else {
        (value, 10)
    };
    if digits.starts_with('+') {
        return None;
    }
    u32::from_str_radix(digits, radix).ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrustedPath {
    Directory,
    File,
    Executable,
}

fn trusted_host_path_owner(
    path: &str,
    cancelled: Option<&AtomicBool>,
    kind: TrustedPath,
) -> Option<u32> {
    if !Path::new(path).is_absolute() {
        return None;
    }
    let probe = |program, args: &[&str]| {
        let output = run_host_probe(
            program,
            args,
            TRUST_PROBE_TIMEOUT,
            TRUST_PROBE_OUTPUT_LIMIT,
            cancelled,
        );
        (output.code == Some(0) && !output.invalid_utf8).then_some(output.stdout)
    };
    let walk = |path: &str| {
        resolve_trusted_path_with(
            path,
            kind,
            |path| {
                let path = path.to_str()?;
                let stat = trust_probe_tool("/usr/bin/stat", nixos_tool!("stat"));
                let output = probe(stat, &["--format=%u:%f", "--", path])?;
                let (uid, mode) = output.trim().split_once(':')?;
                Some((
                    uid.parse::<u32>().ok()?,
                    u32::from_str_radix(mode, 16).ok()?,
                ))
            },
            |path| {
                let path = path.to_str()?;
                let readlink = trust_probe_tool("/usr/bin/readlink", nixos_tool!("readlink"));
                let output = probe(readlink, &["--", path])?;
                Some(output.strip_suffix('\n')?.to_owned())
            },
        )
    };
    trusted_owner_via_system_profile(path, kind, walk)
}

/// A path that names a `/nix/store` entry directly never passes the walk:
/// the Nix daemon adds root-owned paths there for any user. Such an executable, for
/// example the resolved FreshClam, counts only when it is exactly what the
/// system generation's link of the same name resolves to.
fn trusted_owner_via_system_profile(
    path: &str,
    kind: TrustedPath,
    walk: impl Fn(&str) -> Option<(u32, PathBuf)>,
) -> Option<u32> {
    match system_profile_link(path, kind) {
        Some(link) => {
            let (uid, resolved) = walk(&link)?;
            (resolved == Path::new(path)).then_some(uid)
        }
        None => walk(path).map(|(uid, _)| uid),
    }
}

fn system_profile_link(path: &str, kind: TrustedPath) -> Option<String> {
    if kind != TrustedPath::Executable || !Path::new(path).starts_with(NIX_STORE) {
        return None;
    }
    let name = Path::new(path).file_name()?.to_str()?;
    Some(format!("{NIXOS_SYSTEM_BIN}/{name}"))
}

pub(crate) const NIX_STORE: &str = "/nix/store/";

#[cfg(test)]
fn trusted_path_owner_with(
    path: &str,
    kind: TrustedPath,
    metadata: impl Fn(&Path) -> Option<(u32, u32)>,
    read_link: impl Fn(&Path) -> Option<String>,
) -> Option<u32> {
    resolve_trusted_path_with(path, kind, metadata, read_link).map(|(uid, _)| uid)
}

/// Walks `path` from `/`, following root-owned links, and returns the owner
/// and the resolved path when every step is trusted.
fn resolve_trusted_path_with(
    path: &str,
    kind: TrustedPath,
    metadata: impl Fn(&Path) -> Option<(u32, u32)>,
    read_link: impl Fn(&Path) -> Option<String>,
) -> Option<(u32, PathBuf)> {
    /// Each name remembers whether it came from a root-owned link target.
    fn components(path: &str, from_link: bool) -> Option<VecDeque<(String, bool)>> {
        Path::new(path)
            .components()
            .map(|part| {
                part.as_os_str()
                    .to_str()
                    .map(|part| (part.to_owned(), from_link))
            })
            .collect()
    }
    let mut pending = components(path, false)?;
    let Some((0, root_mode)) = metadata(Path::new("/")) else {
        return None;
    };
    if root_mode & 0o170000 != 0o040000 || root_mode & 0o022 != 0 {
        return None;
    }
    let mut current = PathBuf::from("/");
    // One entry per directory below `/` in `current`: whether it is shared
    // like `/nix/store`. Names in a shared directory must come from a
    // root-owned link, so neither a literal store path nor `..` from a
    // trusted link can pick an arbitrary entry there.
    let mut shared = Vec::<bool>::new();
    // Bound both symlink cycles and hostile host path lengths.
    for _ in 0..64 {
        let (part, from_link) = pending.pop_front()?;
        match part.as_str() {
            "/" => {
                current = PathBuf::from("/");
                shared.clear();
                continue;
            }
            "." => continue,
            ".." => {
                current.pop();
                shared.pop();
                continue;
            }
            _ => {
                if shared.last() == Some(&true) && !from_link {
                    return None;
                }
                current.push(part);
            }
        }
        let (uid, mode) = metadata(&current)?;
        match mode & 0o170000 {
            0o120000 if uid == 0 => {
                let target = read_link(&current)?;
                let mut target_parts = components(&target, true)?;
                if target_parts.is_empty() {
                    return None;
                }
                current.pop();
                target_parts.append(&mut pending);
                pending = target_parts;
            }
            0o040000 if uid == 0 && trusted_directory_mode(mode) => {
                if pending.is_empty() {
                    return (kind == TrustedPath::Directory).then_some((uid, current));
                }
                // The store is shared whatever its mode: with 0755 or a
                // read-only mount the daemon still adds entries for users.
                shared.push(mode & 0o022 != 0 || current == Path::new(NIX_STORE));
            }
            0o100000
                if pending.is_empty()
                    && mode & 0o022 == 0
                    && kind != TrustedPath::Directory
                    && (kind != TrustedPath::Executable || (uid == 0 && mode & 0o100 != 0)) =>
            {
                return Some((uid, current));
            }
            _ => return None,
        }
    }
    None
}

/// A root-owned directory nobody else can change, or one like `/nix/store`
/// (`root:nixbld`, mode 1775): there the sticky bit stops build users from
/// renaming or removing root's entries, and the walk only continues to
/// entries named by a root-owned link. World-writable directories such as
/// `/tmp` stay refused.
fn trusted_directory_mode(mode: u32) -> bool {
    mode & 0o022 == 0 || (mode & 0o1000 != 0 && mode & 0o002 == 0)
}

/// Collect stdout only when the command exits successfully with complete UTF-8
/// output. Both streams are drained and bounded for the duration of the call.
pub fn capture_bounded_stdout(
    command: Command,
    timeout: Duration,
    output_limit: usize,
) -> Option<String> {
    let output = run_limited(command, timeout, output_limit, None);
    (output.code == Some(0) && !output.invalid_utf8).then_some(output.stdout)
}

fn run_limited(
    mut command: Command,
    timeout: Duration,
    output_limit: usize,
    cancellation_flag: Option<&AtomicBool>,
) -> LimitedCommandOutput {
    let is_cancelled = || cancellation_flag.is_some_and(|flag| flag.load(Ordering::Acquire));
    if is_cancelled() {
        return LimitedCommandOutput {
            cancelled: true,
            truncated: false,
            ..incomplete_limited_output()
        };
    }
    command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = command.spawn() else {
        return incomplete_limited_output();
    };
    let Some(mut stdout_reader) = child.stdout.take() else {
        terminate_limited_process_group(child);
        return incomplete_limited_output();
    };
    let Some(mut stderr_reader) = child.stderr.take() else {
        drop(stdout_reader);
        terminate_limited_process_group(child);
        return incomplete_limited_output();
    };
    if set_limited_nonblocking(&stdout_reader).is_err()
        || set_limited_nonblocking(&stderr_reader).is_err()
    {
        drop(stdout_reader);
        drop(stderr_reader);
        terminate_limited_process_group(child);
        return incomplete_limited_output();
    }

    let started = Instant::now();
    let mut stdout = Vec::with_capacity(output_limit.min(LIMITED_READ_CHUNK));
    let mut stderr = Vec::with_capacity(output_limit.min(LIMITED_READ_CHUNK));
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut status = None;
    let mut timed_out = false;
    let mut truncated = false;
    let mut incomplete = false;

    let mut cancelled = false;

    loop {
        if is_cancelled() {
            cancelled = true;
            break;
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            break;
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(current) => status = current,
                Err(_) => {
                    incomplete = true;
                    break;
                }
            }
        }
        if stdout_closed && stderr_closed {
            if status.is_some() {
                break;
            }
            std::thread::sleep(LIMITED_POLL_INTERVAL);
            continue;
        }

        let remaining = timeout.saturating_sub(started.elapsed());
        let (stdout_ready, stderr_ready) = match poll_limited_output(
            &stdout_reader,
            &stderr_reader,
            stdout_closed,
            stderr_closed,
            remaining.min(LIMITED_POLL_INTERVAL),
        ) {
            Ok(ready) => ready,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                incomplete = true;
                break;
            }
        };
        if stdout_ready && !stdout_closed {
            match drain_limited_pipe(&mut stdout_reader, &mut stdout, output_limit) {
                Ok(closed) => stdout_closed = closed,
                Err(LimitedPipeError::ExceededLimit) => {
                    truncated = true;
                    break;
                }
                Err(LimitedPipeError::Io) => {
                    incomplete = true;
                    break;
                }
            }
        }
        if stderr_ready && !stderr_closed {
            match drain_limited_pipe(&mut stderr_reader, &mut stderr, output_limit) {
                Ok(closed) => stderr_closed = closed,
                Err(LimitedPipeError::ExceededLimit) => {
                    truncated = true;
                    break;
                }
                Err(LimitedPipeError::Io) => {
                    incomplete = true;
                    break;
                }
            }
        }
    }

    let complete = !cancelled && !timed_out && !truncated && !incomplete && status.is_some();
    drop(stdout_reader);
    drop(stderr_reader);
    if !complete {
        terminate_limited_process_group(child);
    }
    let (stdout, stdout_invalid_utf8) = limited_output_text(stdout);
    let stderr_invalid_utf8 = std::str::from_utf8(&stderr).is_err();
    LimitedCommandOutput {
        code: complete
            .then(|| status.as_ref().and_then(ExitStatus::code))
            .flatten(),
        stdout,
        timed_out,
        cancelled,
        truncated: truncated || incomplete,
        invalid_utf8: stdout_invalid_utf8 || stderr_invalid_utf8,
        signal: complete
            .then(|| status.as_ref().and_then(ExitStatus::signal))
            .flatten(),
    }
}

fn incomplete_limited_output() -> LimitedCommandOutput {
    LimitedCommandOutput {
        code: None,
        stdout: String::new(),
        timed_out: false,
        cancelled: false,
        truncated: true,
        invalid_utf8: false,
        signal: None,
    }
}

fn set_limited_nonblocking<R: AsRawFd>(reader: &R) -> io::Result<()> {
    let descriptor = reader.as_raw_fd();
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn poll_limited_output(
    stdout: &ChildStdout,
    stderr: &ChildStderr,
    stdout_closed: bool,
    stderr_closed: bool,
    timeout: Duration,
) -> io::Result<(bool, bool)> {
    let mut descriptors = [
        libc::pollfd {
            fd: if !stdout_closed {
                stdout.as_raw_fd()
            } else {
                -1
            },
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: if !stderr_closed {
                stderr.as_raw_fd()
            } else {
                -1
            },
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let milliseconds = timeout.as_millis().min(i32::MAX as u128) as i32;
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as libc::nfds_t,
            milliseconds,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let ready = libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
    Ok((
        !stdout_closed && descriptors[0].revents & ready != 0,
        !stderr_closed && descriptors[1].revents & ready != 0,
    ))
}

enum LimitedPipeError {
    ExceededLimit,
    Io,
}

fn drain_limited_pipe<R: Read>(
    reader: &mut R,
    output: &mut Vec<u8>,
    output_limit: usize,
) -> Result<bool, LimitedPipeError> {
    let mut buffer = [0_u8; LIMITED_READ_CHUNK];
    match reader.read(&mut buffer) {
        Ok(0) => Ok(true),
        Ok(read) if read > output_limit.saturating_sub(output.len()) => {
            let retained = output_limit.saturating_sub(output.len());
            output.extend_from_slice(&buffer[..retained]);
            Err(LimitedPipeError::ExceededLimit)
        }
        Ok(read) => {
            output.extend_from_slice(&buffer[..read]);
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(_) => Err(LimitedPipeError::Io),
    }
}

fn terminate_limited_process_group(mut child: Child) {
    let group = child.id() as libc::pid_t;
    let _ = unsafe { libc::kill(-group, libc::SIGKILL) };
    let _ = child.kill();
    reap_limited_child(child);
}

fn reap_limited_child(mut child: Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    // An elevated or uninterruptible child may outlive both kill attempts.
    // Never wait for it on the request thread after the probe deadline.
    let _ = std::thread::Builder::new()
        .name("clamui-probe-reaper".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });
}

pub(crate) fn limited_output_text(bytes: Vec<u8>) -> (String, bool) {
    match String::from_utf8(bytes) {
        Ok(text) => (text, false),
        Err(_) => (String::new(), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_successful_gnu_or_uutils_timeout_version_output() {
        for (code, stdout, invalid_utf8, expected) in [
            (
                Some(0),
                "timeout (GNU coreutils) 9.4\nCopyright",
                false,
                true,
            ),
            (Some(0), "BusyBox v1.37.0\nUsage: timeout", false, false),
            (Some(0), "timeout (uutils coreutils) 0.2.2", false, true),
            (Some(0), "timeout (uutils coreutils) 0.10.0", false, true),
            (
                Some(0),
                "Wrapper output\ntimeout (uutils coreutils) 0.10.0",
                false,
                false,
            ),
            (
                Some(0),
                "Wrapper output\ntimeout (GNU coreutils) 9.4",
                false,
                false,
            ),
            (Some(1), "timeout (GNU coreutils) 9.4", false, false),
            (None, "timeout (GNU coreutils) 9.4", false, false),
            (Some(0), "timeout (GNU coreutils) 9.4", true, false),
        ] {
            let output = LimitedCommandOutput {
                code,
                stdout: stdout.to_owned(),
                timed_out: code.is_none(),
                cancelled: false,
                truncated: false,
                invalid_utf8,
                signal: None,
            };
            assert_eq!(
                reports_supported_timeout(&output),
                expected,
                "{code:?} {stdout}"
            );
        }
    }

    #[test]
    #[ignore = "requires an isolated root-owned /fixture and login.defs sources with UID_MIN at or below 900"]
    fn service_owned_config_respects_effective_uid_min() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let fixture = tempfile::tempdir_in("/fixture").unwrap();
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let config = fixture.path().join("freshclam.conf");
        fs::write(&config, "# Configuration fixture\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(Command::new("/usr/bin/chown")
            .arg("900:4")
            .arg(&config)
            .status()
            .unwrap()
            .success());
        assert!(
            trusted_host_config(config.to_str().unwrap()).is_none(),
            "a clamav account at the configured UID_MIN must be refused"
        );
    }

    #[test]
    fn trusted_host_path_rejects_unsafe_owners_modes_and_symlink_resolution() {
        use std::collections::BTreeMap;

        let mut entries = BTreeMap::from([
            ("/", (0, 0o040755)),
            ("/usr", (0, 0o040755)),
            ("/usr/sbin", (0, 0o040755)),
            ("/usr/sbin/ufw", (0, 0o120777)),
            ("/usr/lib", (0, 0o040755)),
            ("/usr/lib/ufw", (0, 0o100755)),
            ("/tmp", (0, 0o041777)),
        ]);
        let trusted = |entries: &BTreeMap<&str, (u32, u32)>, target: &str| {
            trusted_path_owner_with(
                "/usr/sbin/ufw",
                TrustedPath::Executable,
                |path| entries.get(path.to_str()?).copied(),
                |_| Some(target.to_owned()),
            ) == Some(0)
        };
        assert!(trusted(&entries, "../lib/ufw"));
        assert!(!trusted(&entries, "/tmp/ufw"));
        assert!(!trusted(&entries, "/usr/sbin/ufw"));
        entries.insert("/usr/lib/ufw", (1000, 0o100755));
        assert!(!trusted(&entries, "../lib/ufw"));
        entries.insert("/usr/lib/ufw", (0, 0o100775));
        assert!(!trusted(&entries, "../lib/ufw"));
        entries.insert("/usr/lib/ufw", (0, 0o100757));
        assert!(!trusted(&entries, "../lib/ufw"));
        entries.insert("/usr/lib/ufw", (0, 0o100644));
        assert!(!trusted(&entries, "../lib/ufw"));
        entries.insert("/usr/lib/ufw", (0, 0o100755));
        entries.insert("/usr/lib", (0, 0o040775));
        assert!(!trusted(&entries, "../lib/ufw"));
        entries.insert("/usr/lib", (0, 0o040755));
        entries.insert("/usr/sbin/ufw", (1000, 0o120777));
        assert!(!trusted(&entries, "../lib/ufw"));
    }

    fn nixos_entries() -> std::collections::BTreeMap<&'static str, (u32, u32)> {
        std::collections::BTreeMap::from([
            ("/", (0, 0o040755)),
            ("/run", (0, 0o040755)),
            ("/run/current-system", (0, 0o120777)),
            ("/nix", (0, 0o040755)),
            ("/nix/store", (0, 0o041775)),
            ("/nix/store/aaa-nixos-system", (0, 0o040555)),
            ("/nix/store/aaa-nixos-system/sw", (0, 0o120777)),
            ("/nix/store/bbb-system-path", (0, 0o040555)),
            ("/nix/store/bbb-system-path/bin", (0, 0o040555)),
            ("/nix/store/bbb-system-path/bin/ss", (0, 0o120777)),
            ("/nix/store/ccc-iproute2", (0, 0o040555)),
            ("/nix/store/ccc-iproute2/bin", (0, 0o040555)),
            ("/nix/store/ccc-iproute2/bin/ss", (0, 0o100555)),
            // Any Nix user can add a root-owned path like this one.
            ("/nix/store/evil", (0, 0o040555)),
            ("/nix/store/evil/bin", (0, 0o040555)),
            ("/nix/store/evil/bin/ss", (0, 0o100555)),
        ])
    }

    fn nixos_link(path: &Path) -> Option<String> {
        Some(
            match path.to_str()? {
                "/run/current-system" => "/nix/store/aaa-nixos-system",
                "/nix/store/aaa-nixos-system/sw" => "/nix/store/bbb-system-path",
                "/nix/store/bbb-system-path/bin/ss" => "/nix/store/ccc-iproute2/bin/ss",
                _ => return None,
            }
            .to_owned(),
        )
    }

    fn nixos_walk(
        entries: &std::collections::BTreeMap<&str, (u32, u32)>,
        path: &str,
        kind: TrustedPath,
    ) -> Option<(u32, PathBuf)> {
        resolve_trusted_path_with(
            path,
            kind,
            |path| entries.get(path.to_str()?).copied(),
            nixos_link,
        )
    }

    #[test]
    fn nixos_system_tools_resolve_through_root_owned_links_into_the_store() {
        let entries = nixos_entries();
        let walk = |path| nixos_walk(&entries, path, TrustedPath::Executable);
        assert_eq!(
            walk(nixos_tool!("ss")),
            Some((0, PathBuf::from("/nix/store/ccc-iproute2/bin/ss")))
        );
        // A store path named directly, or reached with `..` from a trusted
        // link, is not something root chose.
        assert_eq!(walk("/nix/store/ccc-iproute2/bin/ss"), None);
        assert_eq!(walk("/nix/store/evil/bin/ss"), None);
        assert_eq!(walk("/run/current-system/../evil/bin/ss"), None);
        assert_eq!(walk("/run/current-system/sw/bin/../../evil/bin/ss"), None);

        let mut world_writable = entries.clone();
        world_writable.insert("/nix/store", (0, 0o041777));
        assert_eq!(
            nixos_walk(&world_writable, nixos_tool!("ss"), TrustedPath::Executable),
            None
        );
        let mut not_sticky = entries.clone();
        not_sticky.insert("/nix/store", (0, 0o040775));
        assert_eq!(
            nixos_walk(&not_sticky, nixos_tool!("ss"), TrustedPath::Executable),
            None
        );
        let mut daemon_only = entries.clone();
        daemon_only.insert("/nix/store", (0, 0o040755));
        let walk = |path| nixos_walk(&daemon_only, path, TrustedPath::Executable);
        assert_eq!(
            walk(nixos_tool!("ss")),
            Some((0, PathBuf::from("/nix/store/ccc-iproute2/bin/ss")))
        );
        assert_eq!(walk("/nix/store/evil/bin/ss"), None);
        assert_eq!(walk("/nix//store/./evil/bin/ss"), None);
        assert_eq!(walk("/run/current-system/../evil/bin/ss"), None);
        let mut foreign_link = entries.clone();
        foreign_link.insert("/nix/store/bbb-system-path/bin/ss", (1000, 0o120777));
        assert_eq!(
            nixos_walk(&foreign_link, nixos_tool!("ss"), TrustedPath::Executable),
            None
        );
    }

    #[test]
    fn a_store_executable_counts_only_as_the_system_generation_tool() {
        let entries = nixos_entries();
        let owner = |path, kind| {
            trusted_owner_via_system_profile(path, kind, |path| nixos_walk(&entries, path, kind))
        };
        assert_eq!(
            owner("/nix/store/ccc-iproute2/bin/ss", TrustedPath::Executable),
            Some(0)
        );
        assert_eq!(
            owner("/nix/store/evil/bin/ss", TrustedPath::Executable),
            None
        );
        assert_eq!(
            owner("/nix/store/ccc-iproute2/bin/ss", TrustedPath::File),
            None
        );
        assert_eq!(owner(nixos_tool!("ss"), TrustedPath::Executable), Some(0));
        assert_eq!(
            owner("/nix//store/./ccc-iproute2/bin/ss", TrustedPath::Executable),
            Some(0)
        );
        assert_eq!(
            owner("/nix//store/./evil/bin/ss", TrustedPath::Executable),
            None
        );
    }

    #[test]
    fn a_configuration_named_inside_the_store_is_never_trusted() {
        // An explicitly selected FreshClam configuration is read by the
        // elevated update. A store entry any user could have added must not
        // pass, whatever mode the store directory has.
        for store_mode in [0o041775, 0o040755, 0o040555] {
            let mut entries = nixos_entries();
            entries.insert("/nix/store", (0, store_mode));
            entries.insert("/nix/store/evil/freshclam.conf", (0, 0o100444));
            let owner = |path| {
                trusted_owner_via_system_profile(path, TrustedPath::File, |path| {
                    nixos_walk(&entries, path, TrustedPath::File)
                })
            };
            assert_eq!(owner("/nix/store/evil/freshclam.conf"), None);
            assert_eq!(owner("/nix//store/evil/freshclam.conf"), None);
            assert_eq!(owner("/run/current-system/../evil/freshclam.conf"), None);
        }
    }

    #[test]
    fn nixos_candidates_follow_the_fixed_system_paths() {
        assert_eq!(NIXOS_SYSTEM_BIN, "/run/current-system/sw/bin");
        assert_eq!(nixos_tool!("ss"), format!("{NIXOS_SYSTEM_BIN}/ss"));
        let standard = ["/usr/bin/ss", "/usr/sbin/ss"];
        assert_eq!(
            system_tool_paths_on(&standard, nixos_tool!("ss"), false),
            standard
        );
        assert_eq!(
            system_tool_paths_on(&standard, nixos_tool!("ss"), true),
            [
                "/usr/bin/ss",
                "/usr/sbin/ss",
                "/run/current-system/sw/bin/ss"
            ]
        );
        assert_eq!(
            trust_probe_tool_on("/usr/bin/stat", nixos_tool!("stat"), false),
            "/usr/bin/stat"
        );
        assert_eq!(
            trust_probe_tool_on("/usr/bin/stat", nixos_tool!("stat"), true),
            "/run/current-system/sw/bin/stat"
        );
        assert_eq!(kill_escalation_probe(false), KILL_ESCALATION_PROBE);
        assert_eq!(
            kill_escalation_probe(true)[4],
            "trap '' TERM; exec /run/current-system/sw/bin/sleep 3"
        );
    }

    #[test]
    fn still_running_child_is_reaped_off_thread_without_blocking_cleanup() {
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start controlled child");
        let pid = child.id() as libc::pid_t;
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            reap_limited_child(child);
            let _ = sent.send(());
        });

        let returned_promptly = received.recv_timeout(Duration::from_millis(500)).is_ok();
        // Always release the controlled child, including when cleanup regresses.
        let killed = unsafe { libc::kill(pid, libc::SIGKILL) } == 0;
        let returned_after_release =
            returned_promptly || received.recv_timeout(Duration::from_secs(3)).is_ok();
        if returned_after_release {
            worker.join().expect("cleanup worker");
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut reaped = false;
        while Instant::now() < deadline {
            if unsafe { libc::kill(pid, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(killed, "controlled child must be released");
        assert!(
            returned_after_release,
            "cleanup did not finish after release"
        );
        assert!(reaped, "controlled child was not reaped");
        assert!(returned_promptly, "cleanup blocked on a running child");
    }

    #[test]
    fn accepts_only_a_timeout_that_escalated_to_kill() {
        let output = |code, signal| LimitedCommandOutput {
            code,
            stdout: String::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
            invalid_utf8: false,
            signal,
        };
        assert!(escalates_to_kill(&output(None, Some(libc::SIGKILL))));
        assert!(escalates_to_kill(&output(Some(137), None)));
        // Start failures and other signals leave no proof of SIGKILL.
        assert!(!escalates_to_kill(&output(None, None)));
        assert!(!escalates_to_kill(&output(None, Some(libc::SIGTERM))));
        assert!(!escalates_to_kill(&output(Some(1), None)));
        assert!(!escalates_to_kill(&output(Some(124), None)));
        assert!(!escalates_to_kill(&output(Some(126), None)));
        assert!(!escalates_to_kill(&output(Some(127), None)));
        // Incomplete runs never count, even when a status looks right.
        for incomplete in [
            LimitedCommandOutput {
                timed_out: true,
                ..output(Some(137), Some(libc::SIGKILL))
            },
            LimitedCommandOutput {
                cancelled: true,
                ..output(Some(137), Some(libc::SIGKILL))
            },
            LimitedCommandOutput {
                truncated: true,
                ..output(Some(137), Some(libc::SIGKILL))
            },
        ] {
            assert!(!escalates_to_kill(&incomplete));
        }
    }

    #[test]
    fn escalation_probe_rejects_a_timeout_that_never_sends_kill() {
        let probe = |program: &str| {
            escalates_to_kill(&run_host_probe(
                program,
                &KILL_ESCALATION_PROBE,
                TRUST_PROBE_TIMEOUT,
                TRUST_PROBE_OUTPUT_LIMIT,
                None,
            ))
        };
        // Stands in for uutils 0.2.2: accepts the options, then only waits.
        let temp = tempfile::tempdir().expect("temporary directory");
        let fake = temp.path().join("timeout");
        std::fs::write(&fake, "#!/bin/sh\nshift 2\nexec \"$@\"\n").expect("fake timeout");
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("executable");
        assert!(!probe(fake.to_str().unwrap()));
        assert!(!probe("/bin/false"));
        // A program that cannot start leaves no exit code behind.
        assert!(!probe(temp.path().join("missing").to_str().unwrap()));
        // Ends by a signal other than SIGKILL.
        let terminated = temp.path().join("terminated");
        std::fs::write(&terminated, "#!/bin/sh\nkill -TERM $$\n").expect("terminated");
        std::fs::set_permissions(
            &terminated,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("executable");
        assert!(!probe(terminated.to_str().unwrap()));
        // Floods its output past the limit.
        let flood = temp.path().join("flood");
        std::fs::write(&flood, "#!/bin/sh\nexec /usr/bin/yes\n").expect("flood");
        std::fs::set_permissions(&flood, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("executable");
        assert!(!probe(flood.to_str().unwrap()));

        let gnu = std::process::Command::new("/usr/bin/timeout")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.stdout.starts_with(b"timeout (GNU coreutils) "));
        if gnu {
            assert!(probe("/usr/bin/timeout"));
        }
    }

    #[test]
    fn cancelling_a_running_probe_terminates_and_reaps_its_child() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let pid_file = temp.path().join("pid");
        let flag = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                run_limited_command_cancellable(
                    "/bin/sh",
                    &[
                        "-c",
                        r#"printf '%s\n' "$$" > "$1"; exec /bin/sleep 30"#,
                        "clamui-probe-test",
                        pid_file.to_str().unwrap(),
                    ],
                    Duration::from_secs(8),
                    1024,
                    &flag,
                )
            });

            let deadline = Instant::now() + Duration::from_secs(3);
            let pid = loop {
                let pid = std::fs::read_to_string(&pid_file)
                    .ok()
                    .and_then(|text| text.strip_suffix('\n')?.parse::<libc::pid_t>().ok());
                if pid.is_some() || Instant::now() >= deadline {
                    break pid;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let started = Instant::now();
            flag.store(true, Ordering::Release);
            let result = probe.join().expect("probe worker");
            let pid = pid.expect("child wrote its PID before cancellation");
            assert!(result.cancelled);
            assert!(!result.timed_out);
            assert!(result.code.is_none());
            assert!(started.elapsed() < Duration::from_secs(2));

            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if unsafe { libc::kill(pid, 0) } != 0
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                {
                    break;
                }
                assert!(Instant::now() < deadline, "cancelled child was not reaped");
                std::thread::sleep(Duration::from_millis(10));
            }
        });
    }

    #[test]
    fn limited_runner_times_out_when_a_descendant_holds_the_pipe() {
        let started = Instant::now();
        let output = run_limited_command(
            "/bin/sh",
            &["-c", "(/bin/sleep 2) &"],
            Duration::from_millis(150),
            1024,
        );

        assert!(output.timed_out);
        assert!(output.code.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the inherited pipe must not outlive the bounded deadline"
        );
    }

    #[test]
    fn limited_runner_rejects_oversized_streams_without_retaining_them() {
        let output = run_limited_command(
            "/bin/sh",
            &[
                "-c",
                "printf '0123456789012345678901234567890123456789012345678901234567890123456789'",
            ],
            Duration::from_secs(1),
            32,
        );

        assert!(output.truncated);
        assert!(output.code.is_none());
        assert!(output.stdout.len() <= 32);
    }
}
