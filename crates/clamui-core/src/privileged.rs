//! Privileged ClamAV configuration boundary.
//!
//! This module owns both sides of the versioned pkexec protocol.  The caller
//! only ever invokes the canonical helper path; the helper independently
//! authenticates every staged descriptor before it replaces a destination.

use crate::{AppResult, Context};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod cli_install;

pub(crate) fn install_cli_helper(ctx: &Context, prefix: &Path) -> AppResult<String> {
    cli_install::install_cli_helper(ctx, prefix)
}

pub const PROTOCOL_VERSION: u8 = 4;
pub const MAX_CONFIG_READ_BYTES: usize = 1024 * 1024;
/// The helper and polkit policy live in /usr unless the build sets
/// `CLAMUI_HELPER_PATH` and `CLAMUI_POLICY_PATH`, as the Nix package does with
/// its immutable store paths. The protocol, `PKEXEC_UID` check and allowlists
/// are the same for every path.
pub const HELPER_PATH: &str = match option_env!("CLAMUI_HELPER_PATH") {
    Some(path) => path,
    None => "/usr/bin/clamui-apply-preferences",
};
pub const POLICY_PATH: &str = match option_env!("CLAMUI_POLICY_PATH") {
    Some(path) => path,
    None => "/usr/share/polkit-1/actions/io.github.linx_systems.ClamUI.policy",
};
/// True when the helper path comes from the build, not the FHS default.
pub const HELPER_PATH_OVERRIDDEN: bool = option_env!("CLAMUI_HELPER_PATH").is_some();
const _: () = assert!(
    !HELPER_PATH.is_empty() && HELPER_PATH.as_bytes()[0] == b'/',
    "CLAMUI_HELPER_PATH must be an absolute path"
);
const _: () = assert!(
    !POLICY_PATH.is_empty() && POLICY_PATH.as_bytes()[0] == b'/',
    "CLAMUI_POLICY_PATH must be an absolute path"
);
pub const POLICY_ACTION: &str = "io.github.linx_systems.clamui.apply-preferences";
pub const HELPER_PACKAGE: &str = "clamui-privileged-helper";
/// Arch Linux's own application package, which includes the helper.
const ARCH_APP_PACKAGE: &str = "clamui";

const ALLOWED_DEST_DIRS: [&str; 3] = ["/etc/clamav", "/etc/clamd.d", "/etc/clamav-unofficial-sigs"];
const ALLOWED_DEST_FILE: &str = "/etc/freshclam.conf";
const LEGACY_HELPER_LIB_DIR: &str = "/usr/lib/clamui";
const LEGACY_HELPER_MODULES: [&str; 2] = [
    "/usr/lib/clamui/clamui_apply_preferences.py",
    "/usr/lib/clamui/clamui_privileged_paths.py",
];
const PINNED_SIGNING_KEY: &[u8] = include_bytes!("../../../signing-key.asc");
const PINNED_SIGNING_FINGERPRINT: &str = "037273A518BE90BA6EA27B3CDEF2A3E473DE1E26";
const MAX_HELPER_METADATA_BYTES: usize = 256 * 1024;
const MAX_HELPER_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
const O_NOFOLLOW: i32 = 0o400000;
const O_DIRECTORY: i32 = 0o200000;
const O_NONBLOCK: i32 = 0o4000;
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);
const GETENT_CANDIDATES: [&str; 2] = ["/usr/bin/getent", "/bin/getent"];
static GPG_CANDIDATES: [&str; 2] = ["/usr/bin/gpg2", "/usr/bin/gpg"];
const HOST_STAT: &str = "/usr/bin/stat";
// argument-only POSIX shell transaction runs under pkexec using trusted host
// tools. It never evaluates user data and copies through GNU dd with
// O_NOFOLLOW before apt receives a root-owned package path.
const FIRST_INSTALL_SCRIPT: &str = r#"set -efu
src=$1 size=$2 digest=$3 version=$4 arch=$5
case "$size" in ''|*[!0-9]*) exit 2;; esac
case "$digest" in *[!0123456789abcdef]*) exit 2;; esac
[ "${#digest}" -eq 64 ] || exit 2
case "$version" in ''|*[!0-9A-Za-z.+:~_-]*) exit 2;; esac
case "$arch" in ''|*[!0-9A-Za-z-]*) exit 2;; esac
uid=${PKEXEC_UID-}
case "$uid" in ''|0|*[!0-9]*) exit 2;; esac
[ "$size" -gt 0 ] && [ "$size" -le 67108864 ] || exit 2
[ -f "$src" ] && [ ! -L "$src" ] || exit 3
[ "$(/usr/bin/stat -c %u -- "$src")" = "$uid" ] || exit 3
mode=$(/usr/bin/stat -c %a -- "$src")
case "$mode" in ???) writable=${mode#?};; ????) writable=${mode#??};; *) exit 3;; esac
case "$writable" in *[2367]*) exit 3;; esac
[ "$(/usr/bin/stat -c %s -- "$src")" = "$size" ] || exit 3
stage=$(/usr/bin/mktemp -d /var/tmp/clamui-helper.XXXXXX) || exit 4
trap '/usr/bin/rm -rf -- "$stage"' EXIT HUP INT TERM
/usr/bin/chmod 700 -- "$stage"
target=$stage/helper.deb
# dd's nofollow/nonblock open is the root-side descriptor trust boundary.
/usr/bin/timeout 300 /usr/bin/dd if="$src" of="$target" bs=1 count="$size" iflag=nofollow,nonblock conv=fsync status=none || exit 4
[ "$(/usr/bin/stat -c %s -- "$target")" = "$size" ] || exit 4
[ "$(/usr/bin/sha256sum -- "$target" | /usr/bin/cut -d' ' -f1)" = "$digest" ] || exit 4
fields=$(/usr/bin/timeout 300 /usr/bin/dpkg-deb --show '--showformat=${Package}\n${Version}\n${Architecture}\n' -- "$target") || exit 5
[ "$fields" = "clamui-privileged-helper
$version
$arch" ] || exit 5
set +e
/usr/bin/timeout 300 /usr/bin/apt-get install -y -- "$target"
status=$?
exit "$status"
"#;

// Shell fragments shared by the root installers for packages with a detached
// signature (RPM and Arch Linux). Each expands to a literal for `concat!`.
//
// Checks both caller-owned downloads and creates the private root stage.
macro_rules! signed_package_stage_script {
    () => {
        r#"uid=${PKEXEC_UID-}
case "$uid" in ''|0|*[!0-9]*) exit 2;; esac
[ "$size" -gt 0 ] && [ "$size" -le 67108864 ] || exit 2
[ "$signature_size" -gt 0 ] && [ "$signature_size" -le 262144 ] || exit 2
for source in "$src" "$signature"; do
  [ -f "$source" ] && [ ! -L "$source" ] || exit 3
  [ "$(/usr/bin/stat -c %u -- "$source")" = "$uid" ] || exit 3
  mode=$(/usr/bin/stat -c %a -- "$source")
  case "$mode" in ???) writable=${mode#?};; ????) writable=${mode#??};; *) exit 3;; esac
  case "$writable" in *[2367]*) exit 3;; esac
done
[ "$(/usr/bin/stat -c %s -- "$src")" = "$size" ] || exit 3
[ "$(/usr/bin/stat -c %s -- "$signature")" = "$signature_size" ] || exit 3
stage=$(/usr/bin/mktemp -d /var/tmp/clamui-helper.XXXXXX) || exit 4
trap '/usr/bin/rm -rf -- "$stage"' EXIT HUP INT TERM
/usr/bin/chmod 700 -- "$stage"
"#
    };
}

// Copies the package to `$target` and its signature to `$target_signature`,
// both inside the root stage, and compares size and digest there.
macro_rules! signed_package_copy_script {
    () => {
        r#"# dd's nofollow/nonblock open is the root-side descriptor trust boundary.
/usr/bin/timeout 300 /usr/bin/dd if="$src" of="$target" bs=1 count="$size" iflag=nofollow,nonblock conv=fsync status=none || exit 4
/usr/bin/timeout 300 /usr/bin/dd if="$signature" of="$target_signature" bs=1 count="$signature_size" iflag=nofollow,nonblock conv=fsync status=none || exit 4
[ "$(/usr/bin/stat -c %s -- "$target")" = "$size" ] || exit 4
[ "$(/usr/bin/stat -c %s -- "$target_signature")" = "$signature_size" ] || exit 4
[ "$(/usr/bin/sha256sum -- "$target" | /usr/bin/cut -d' ' -f1)" = "$digest" ] || exit 4
[ "$(/usr/bin/sha256sum -- "$target_signature" | /usr/bin/cut -d' ' -f1)" = "$signature_digest" ] || exit 4
"#
    };
}

// Verifies `$target_signature` with the compiled key in a private keyring.
macro_rules! signed_package_verify_script {
    () => {
        concat!(
            r#"gnupg=$stage/gnupg
/usr/bin/mkdir -m 700 -- "$gnupg"
key=$stage/clamui-signing-key.asc
/usr/bin/cat > "$key" <<'CLAMUI_PINNED_KEY'
"#,
            include_str!("../../../signing-key.asc"),
            r#"
CLAMUI_PINNED_KEY
gpg=
for candidate in /usr/bin/gpg2 /usr/bin/gpg; do
  if [ -f "$candidate" ] && [ ! -L "$candidate" ] && [ -x "$candidate" ] && [ "$(/usr/bin/stat -c %u -- "$candidate")" = 0 ]; then
    gpg=$candidate
    break
  fi
done
[ -n "$gpg" ] || exit 6
key_listing=$("$gpg" --batch --no-options --homedir "$gnupg" --with-colons --import-options show-only --dry-run --import "$key") || exit 6
key_count=0
primary_fingerprint=
while IFS=: read -r kind _ _ _ _ _ _ _ _ fingerprint _; do
  case "$kind" in
    pub) key_count=$((key_count + 1));;
    fpr) [ -n "$primary_fingerprint" ] || primary_fingerprint=$fingerprint;;
  esac
done <<CLAMUI_KEY_LISTING
$key_listing
CLAMUI_KEY_LISTING
[ "$key_count" -eq 1 ] && [ "$primary_fingerprint" = 037273A518BE90BA6EA27B3CDEF2A3E473DE1E26 ] || exit 6
"$gpg" --batch --no-options --homedir "$gnupg" --import "$key" || exit 6
status=$("$gpg" --batch --no-options --homedir "$gnupg" --status-fd=1 --verify "$target_signature" "$target" 2>/dev/null) || exit 6
case "$status" in *"[GNUPG:] VALIDSIG 037273A518BE90BA6EA27B3CDEF2A3E473DE1E26 "*) ;; *) exit 6;; esac
"#
        )
    };
}

// RPM helper packages have an embedded RPM signature and an independently
// published detached signature. The latter is verified against this compiled
// key before the RPM key is imported or either installer is invoked.
const FIRST_RPM_INSTALL_SCRIPT: &str = concat!(
    r#"set -efu
src=$1 size=$2 digest=$3 version=$4 arch=$5 signature=$6 signature_size=$7 signature_digest=$8 backend=$9
case "$size:$signature_size" in *[!0-9:]*|:*|*::*) exit 2;; esac
case "$digest:$signature_digest" in *[!0123456789abcdef:]*|:*|*::*) exit 2;; esac
[ "${#digest}" -eq 64 ] && [ "${#signature_digest}" -eq 64 ] || exit 2
case "$version" in ''|*[!0-9A-Za-z.+:~_-]*) exit 2;; esac
case "$arch" in x86_64|aarch64) ;; *) exit 2;; esac
case "$backend" in dnf|atomic) ;; *) exit 2;; esac
"#,
    signed_package_stage_script!(),
    r#"target=$stage/helper.rpm
target_signature=$stage/helper.rpm.asc
"#,
    signed_package_copy_script!(),
    r#"fields=$(/usr/bin/timeout 300 /usr/bin/rpm --query --queryformat '%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n' --package "$target") || exit 5
[ "$fields" = "clamui-privileged-helper
0
$version
1
$arch" ] || exit 5
"#,
    signed_package_verify_script!(),
    r#"rpmdb=$stage/rpmdb
/usr/bin/mkdir -m 700 -- "$rpmdb"
/usr/bin/rpmkeys --dbpath "$rpmdb" --define '_keyring rpmdb' --define '_pkgverify_level all' --import "$key" || exit 6
/usr/bin/rpmkeys --dbpath "$rpmdb" --define '_keyring rpmdb' --define '_pkgverify_level all' --checksig -- "$target" || exit 6
case "$backend" in
  dnf)
    /usr/bin/rpm --import "$key" || exit 7
    set +e
    /usr/bin/timeout 300 /usr/bin/dnf --setopt=localpkg_gpgcheck=1 install -y "$target"
    status=$?
    ;;
  atomic)
    /usr/bin/timeout 30 /usr/bin/rpm-ostree status --pending-exit-77 >/dev/null || exit 8
    set +e
    /usr/bin/rpm --query -- clamui-privileged-helper >/dev/null 2>&1
    package_status=$?
    set -e
    [ "$package_status" -eq 1 ] || exit 8
    set +e
    /usr/bin/timeout 300 /usr/bin/rpm-ostree install -y --apply-live "$target"
    status=$?
    [ "$status" -eq 0 ] || exit "$status"
    /usr/bin/timeout 30 /usr/bin/systemctl try-restart polkit.service || exit 9
    /usr/bin/timeout 30 /usr/bin/pkaction --action-id io.github.linx_systems.clamui.apply-preferences >/dev/null || exit 9
    status=0
    ;;
esac
exit "$status"
"#,
);

// The Arch Linux package has only the detached signature: a local pacman -U
// does not require one, so this script checks it with the compiled key before
// anything reads the package as root.
const FIRST_ARCH_INSTALL_SCRIPT: &str = concat!(
    r#"set -efu
src=$1 size=$2 digest=$3 version=$4 arch=$5 signature=$6 signature_size=$7 signature_digest=$8 backend=$9
case "$size:$signature_size" in *[!0-9:]*|:*|*::*) exit 2;; esac
case "$digest:$signature_digest" in *[!0123456789abcdef:]*|:*|*::*) exit 2;; esac
[ "${#digest}" -eq 64 ] && [ "${#signature_digest}" -eq 64 ] || exit 2
case "$version" in ''|*[!0-9A-Za-z.+_]*) exit 2;; esac
[ "$arch" = x86_64 ] || exit 2
[ "$backend" = pacman ] || exit 2
"#,
    signed_package_stage_script!(),
    r#"target=$stage/helper.pkg.tar.zst
target_signature=$stage/helper.pkg.tar.zst.asc
"#,
    signed_package_copy_script!(),
    signed_package_verify_script!(),
    r#"pkginfo=$(/usr/bin/timeout 300 /usr/bin/bsdtar -xOqf "$target" .PKGINFO) || exit 5
fields=$(printf '%s\n' "$pkginfo" | /usr/bin/grep -E '^(pkgname|pkgver|arch) = ') || exit 5
[ "$fields" = "pkgname = clamui-privileged-helper
pkgver = $version-1
arch = $arch" ] || exit 5
set +e
LC_ALL=C /usr/bin/timeout 300 /usr/bin/pacman -U --noconfirm -- "$target"
status=$?
exit "$status"
"#,
);

// The only low-level operations here are scoped nonblocking pipe setup and
// polling for owned child output. The passwd database is queried through the
// system `getent` tool rather than FFI; root helper paths are always absolute
// and checked for immutable root ownership before execution.

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StagedConfig {
    pub staged_source: PathBuf,
    pub destination: PathBuf,
}

impl StagedConfig {
    pub fn destination(&self) -> &Path {
        &self.destination
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivilegedWriteFailure {
    pub destination: PathBuf,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PrivilegedWriteResult {
    pub applied_paths: Vec<PathBuf>,
    pub failures: Vec<PrivilegedWriteFailure>,
}

impl PrivilegedWriteResult {
    pub fn is_success(&self) -> bool {
        self.failures.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivilegedHelperStatus {
    pub state: String,
    pub package_name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatched_installed_version: Option<String>,
    pub detail: Option<String>,
    pub installed: bool,
    pub installable: bool,
    pub needs_onboarding: bool,
}

fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn flatpak() -> bool {
    env::var_os("FLATPAK_ID").is_some() || Path::new("/.flatpak-info").is_file()
}

fn current_uid() -> u32 {
    // The passwd lookup below is authoritative for all security decisions. UID
    // is obtained from /proc to avoid trusting an environment variable.
    std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

fn host_metadata_is_trusted(metadata: &[u8], executable: bool) -> bool {
    let Ok(metadata) = std::str::from_utf8(metadata) else {
        return false;
    };
    let Some(line) = metadata.strip_suffix('\n') else {
        return false;
    };
    let Some((mode, uid)) = line.split_once(':') else {
        return false;
    };
    if mode.is_empty()
        || uid.is_empty()
        || line.contains('\n')
        || line.contains('\r')
        || uid.contains(':')
        || !mode.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !uid.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    let (Ok(mode), Ok(uid)) = (u32::from_str_radix(mode, 16), uid.parse::<u32>()) else {
        return false;
    };
    mode & 0o170000 == 0o100000
        && uid == 0
        && mode & 0o022 == 0
        && (!executable || mode & 0o100 != 0)
}

// Host tools may be root-provided symlinks, so inspect the resolved executable.
// Its fixed format makes any extra or malformed host output fail closed.
fn trusted_host_program(path: &str, executable: bool, flatpak: bool) -> bool {
    host_command_in_environment(
        HOST_STAT,
        &["--dereference", "--format=%f:%u", "--", path],
        flatpak,
    )
    .is_ok_and(|output| {
        output.status.success() && host_metadata_is_trusted(&output.stdout, executable)
    })
}

fn trusted_tool_in_environment(candidates: &[&str], flatpak: bool) -> AppResult<String> {
    if !flatpak {
        return canonical_local_tool(candidates);
    }
    candidates
        .iter()
        .find(|path| trusted_host_program(path, true, flatpak))
        .map(|path| (*path).to_owned())
        .ok_or_else(|| {
            format!(
                "required trusted tool is unavailable: {}",
                candidates.join(" or ")
            )
        })
}

fn canonical_local_tool(candidates: &[&str]) -> AppResult<String> {
    let mut failures = Vec::new();
    for candidate in candidates {
        match resolved_local_tool(Path::new(candidate)) {
            Ok(path) => return Ok(path),
            Err(error) => failures.push(format!("{candidate}: {error}")),
        }
    }
    Err(format!(
        "required trusted tool is unavailable: {}",
        failures.join("; ")
    ))
}

fn resolved_local_tool(candidate: &Path) -> AppResult<String> {
    let resolved = fs::canonicalize(candidate)
        .map_err(|error| format!("cannot resolve {}: {error}", candidate.display()))?;
    // Execute this resolved path, never the original symlink. Validate from the
    // root down so an unprivileged user cannot replace any checked component
    // between inspection and execution. A concurrent root change is trusted.
    let ancestors: Vec<_> = resolved.ancestors().skip(1).collect();
    for directory in ancestors.into_iter().rev() {
        validate_local_tool_metadata(directory, &safe_metadata(directory)?, true)?;
    }
    validate_local_tool_metadata(&resolved, &safe_metadata(&resolved)?, false)?;
    resolved.into_os_string().into_string().map_err(|path| {
        format!(
            "resolved tool path is not UTF-8: {}",
            path.to_string_lossy()
        )
    })
}

fn validate_local_tool_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    directory: bool,
) -> AppResult<()> {
    match local_tool_metadata_failure(metadata.mode(), metadata.uid(), directory) {
        Some(reason) => Err(format!("{}: {reason}", path.display())),
        None => Ok(()),
    }
}

fn local_tool_metadata_failure(mode: u32, uid: u32, directory: bool) -> Option<&'static str> {
    if directory && mode & libc::S_IFMT != libc::S_IFDIR {
        Some("not a directory")
    } else if !directory && mode & libc::S_IFMT != libc::S_IFREG {
        Some("not a regular file")
    } else if uid != 0 {
        Some("not owned by root")
    } else if mode & 0o022 != 0 {
        Some("group or world writable")
    } else if !directory && mode & 0o100 == 0 {
        Some("not executable by root")
    } else {
        None
    }
}

fn command_in_environment(program: &str, flatpak: bool) -> Command {
    if flatpak {
        let mut command = Command::new("flatpak-spawn");
        command.arg("--host").arg(program);
        command
    } else {
        Command::new(program)
    }
}

fn bounded_output_in_environment(
    program: &str,
    args: &[&str],
    max: usize,
    deadline: Duration,
    flatpak: bool,
) -> AppResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut command = command_in_environment(program, flatpak);
    command.args(args);
    bounded_child_output(command, max, deadline)
}

fn host_bounded_output_in_environment(
    program: &str,
    args: &[&str],
    max: usize,
    deadline: Duration,
    flatpak: bool,
) -> AppResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    bounded_output_in_environment(program, args, max, deadline, flatpak)
}

fn passwd_home(uid: u32) -> AppResult<PathBuf> {
    let flatpak = flatpak();
    let getent = trusted_tool_in_environment(&GETENT_CANDIDATES, flatpak)
        .map_err(|_| "trusted getent is unavailable for passwd lookup".to_owned())?;
    let uid = uid.to_string();
    let output = command_in_environment(&getent, flatpak)
        .args(["passwd", &uid])
        .output()
        .map_err(|error| format!("cannot query passwd entry for uid {uid}: {error}"))?;
    if !output.status.success() {
        return Err(format!("no passwd home is available for uid {uid}"));
    }
    let entry = String::from_utf8(output.stdout)
        .map_err(|_| format!("passwd home for uid {uid} is not UTF-8"))?;
    let home = entry.trim_end().split(':').nth(5).unwrap_or_default();
    if home.is_empty() || !Path::new(home).is_absolute() {
        return Err(format!("passwd home for uid {uid} is not an absolute path"));
    }
    Ok(PathBuf::from(home))
}

/// The only staging root accepted by both caller and helper. It never reads
/// HOME, XDG_CACHE_HOME, or a Flatpak-specific environment variable.
pub fn staging_root_for_uid(uid: u32) -> AppResult<PathBuf> {
    Ok(passwd_home(uid)?.join(".cache/clamui/privileged-staging"))
}

fn helper_download_root_for_uid(uid: u32) -> AppResult<PathBuf> {
    Ok(passwd_home(uid)?.join(".cache/clamui/privileged-helper"))
}

fn canonical_parent(path: &Path) -> AppResult<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("destination has no parent: {}", path.display()))?;
    match parent.canonicalize() {
        Ok(parent) => Ok(parent),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && ALLOWED_DEST_DIRS
                    .iter()
                    .any(|allowed| parent == Path::new(allowed)) =>
        {
            // An optional ClamAV configuration directory may be absent on a
            // fresh host. It is safe to create only this exact allowlisted
            // direct parent; no missing nested path is accepted.
            Ok(parent.to_owned())
        }
        Err(error) => Err(format!(
            "cannot resolve destination parent {}: {error}",
            path.display()
        )),
    }
}

/// Canonicalize and enforce the narrow ClamAV configuration destination list.
pub fn validate_destination(destination: &Path) -> AppResult<PathBuf> {
    if destination.file_name().is_none() {
        return Err(format!(
            "destination has no file name: {}",
            destination.display()
        ));
    }
    let parent = canonical_parent(destination)?;
    let name = destination.file_name().expect("checked above");
    let candidate = parent.join(name);
    match allowlisted_destination(&candidate) {
        Ok(()) => Ok(candidate),
        Err(DestinationRejection::NotNamedConf) => Err(format!(
            "destination must be a named .conf file: {}",
            destination.display()
        )),
        Err(DestinationRejection::NotAllowedDirectory) => Err(format!(
            "destination is not an allowed ClamAV config path: {}",
            destination.display()
        )),
    }
}

enum DestinationRejection {
    NotNamedConf,
    NotAllowedDirectory,
}

/// The write and read allowlist for an already canonical destination.
fn allowlisted_destination(candidate: &Path) -> Result<(), DestinationRejection> {
    if candidate == Path::new(ALLOWED_DEST_FILE) {
        return Ok(());
    }
    let stem = candidate
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default();
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        != Some("conf")
        || stem.is_empty()
    {
        return Err(DestinationRejection::NotNamedConf);
    }
    if !ALLOWED_DEST_DIRS
        .iter()
        .any(|allowed| candidate.parent() == Some(Path::new(allowed)))
    {
        return Err(DestinationRejection::NotAllowedDirectory);
    }
    Ok(())
}

fn safe_metadata(path: &Path) -> AppResult<std::fs::Metadata> {
    fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootOwnedRegularError {
    Missing,
    Untrusted,
}

fn root_owned_regular_trust(path: &Path, executable: bool) -> Result<(), RootOwnedRegularError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(RootOwnedRegularError::Missing);
        }
        Err(_) => return Err(RootOwnedRegularError::Untrusted),
    };
    if metadata.file_type().is_file()
        && metadata.uid() == 0
        && metadata.mode() & 0o022 == 0
        && (!executable || metadata.mode() & 0o100 != 0)
    {
        Ok(())
    } else {
        Err(RootOwnedRegularError::Untrusted)
    }
}

/// A directory on the way to a build-time helper path: a real directory owned
/// by root that only root can change. Group- or world-writable directories are
/// accepted only with the sticky bit (the Nix store is `root:nixbld 1775`), so
/// other users cannot rename or replace the root-owned entry below them.
fn trusted_helper_ancestor(mode: u32, uid: u32) -> bool {
    mode & libc::S_IFMT == libc::S_IFDIR
        && uid == 0
        && (mode & 0o022 == 0 || mode & libc::S_ISVTX != 0)
}

/// Trust for a helper path set at build time, such as
/// `/nix/store/<hash>-clamui-<version>/bin/clamui-apply-preferences`. No
/// component may be a symbolic link and every directory above the helper must
/// pass [`trusted_helper_ancestor`], so the checked file is the one pkexec runs.
fn immutable_helper_path_trust(path: &Path) -> Result<(), RootOwnedRegularError> {
    // components() drops inner "." and repeated slashes, so the raw path is
    // checked for them as well.
    let raw = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || raw.windows(2).any(|pair| pair == b"//")
        || raw.windows(3).any(|triple| triple == b"/./")
        || raw.ends_with(b"/.")
        || raw.ends_with(b"/")
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(RootOwnedRegularError::Untrusted);
    }
    let ancestors: Vec<_> = path.ancestors().skip(1).collect();
    for directory in ancestors.into_iter().rev() {
        let metadata = match fs::symlink_metadata(directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(RootOwnedRegularError::Missing);
            }
            Err(_) => return Err(RootOwnedRegularError::Untrusted),
        };
        if !trusted_helper_ancestor(metadata.mode(), metadata.uid()) {
            return Err(RootOwnedRegularError::Untrusted);
        }
    }
    root_owned_regular_trust(path, true)
}

fn root_owned_regular(path: &Path, executable: bool) -> bool {
    root_owned_regular_trust(path, executable).is_ok()
}

fn root_owned_directory(path: &Path) -> bool {
    let Ok(metadata) = safe_metadata(path) else {
        return false;
    };
    metadata.file_type().is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

fn has_elf_magic(path: &Path) -> bool {
    let Ok(mut file) = open_read_nofollow(path) else {
        return false;
    };
    let mut magic = [0; 4];
    file.read_exact(&mut magic).is_ok() && magic == [0x7f, b'E', b'L', b'F']
}

/// On Flatpak, probe the exact host path that will be passed to pkexec.
///
/// PATH is deliberately not consulted: a pyenv, conda, or venv executable
/// earlier in the host PATH must not change whether the canonical helper is
/// available.
fn canonical_host_helper_exists() -> bool {
    host_command(
        "/usr/bin/test",
        &["-f", HELPER_PATH, "-a", "-x", HELPER_PATH],
    )
    .is_ok_and(|output| output.status.success())
}

/// Return the only executable that may be handed to pkexec. New native helpers
/// are trusted directly; legacy v4 Python wrappers remain accepted only when
/// every imported module is immutable and root-owned.
pub fn trusted_helper_path() -> AppResult<PathBuf> {
    let canonical = PathBuf::from(HELPER_PATH);
    if flatpak() {
        if HELPER_PATH_OVERRIDDEN {
            // The sandbox cannot run the ownership and symlink checks a
            // build-time helper path needs on the host.
            return Err(
                "a Flatpak build cannot use a build-time privileged helper path".to_owned(),
            );
        }
        if canonical_host_helper_exists() {
            return Ok(canonical);
        }
        return Err("the canonical host privileged helper is unavailable".to_owned());
    }
    if HELPER_PATH_OVERRIDDEN {
        // A build-time path is a native helper from the same build; the
        // legacy Python wrapper is never accepted there.
        return match immutable_helper_path_trust(&canonical) {
            Ok(()) if has_elf_magic(&canonical) => Ok(canonical),
            Err(RootOwnedRegularError::Missing) => {
                Err("the canonical privileged helper is missing".to_owned())
            }
            Ok(()) | Err(RootOwnedRegularError::Untrusted) => Err(
                "the canonical privileged helper is not a root-owned immutable executable"
                    .to_owned(),
            ),
        };
    }
    match root_owned_regular_trust(&canonical, true) {
        Ok(()) => {}
        Err(RootOwnedRegularError::Missing) => {
            return Err("the canonical privileged helper is missing".to_owned());
        }
        Err(RootOwnedRegularError::Untrusted) => {
            return Err(
                "the canonical privileged helper is not a root-owned immutable executable"
                    .to_owned(),
            );
        }
    }
    if has_elf_magic(&canonical) {
        return Ok(canonical);
    }
    if !root_owned_directory(Path::new(LEGACY_HELPER_LIB_DIR))
        || !LEGACY_HELPER_MODULES
            .iter()
            .all(|path| root_owned_regular(Path::new(path), false))
    {
        return Err(
            "legacy privileged helper libraries are not root-owned and immutable".to_owned(),
        );
    }
    Ok(canonical)
}

#[cfg(test)]
mod helper_trust_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn build_time_helper_ancestors_must_be_root_controlled() {
        assert!(trusted_helper_ancestor(libc::S_IFDIR | 0o755, 0));
        assert!(trusted_helper_ancestor(libc::S_IFDIR | 0o555, 0));
        // The Nix store directory is root:nixbld 1775.
        assert!(trusted_helper_ancestor(libc::S_IFDIR | 0o1775, 0));
        assert!(!trusted_helper_ancestor(libc::S_IFDIR | 0o775, 0));
        assert!(!trusted_helper_ancestor(libc::S_IFDIR | 0o757, 0));
        assert!(!trusted_helper_ancestor(libc::S_IFDIR | 0o755, 1000));
        assert!(!trusted_helper_ancestor(libc::S_IFDIR | 0o1777, 1000));
        assert!(!trusted_helper_ancestor(libc::S_IFLNK | 0o777, 0));
        assert!(!trusted_helper_ancestor(libc::S_IFREG | 0o755, 0));
    }

    #[test]
    fn build_time_helper_path_accepts_a_root_owned_executable() {
        let tool = fs::canonicalize("/usr/bin/chown").unwrap();
        assert_eq!(immutable_helper_path_trust(&tool), Ok(()));
    }

    #[test]
    fn build_time_helper_path_rejects_links_and_relative_parts() {
        let tool = fs::canonicalize("/usr/bin/chown").unwrap();
        let parent = tool.parent().unwrap();
        let name = tool.file_name().unwrap();
        let dotted = parent
            .join("..")
            .join(parent.file_name().unwrap())
            .join(name);
        assert_eq!(
            immutable_helper_path_trust(&dotted),
            Err(RootOwnedRegularError::Untrusted)
        );
        assert_eq!(
            immutable_helper_path_trust(Path::new("usr/bin/chown")),
            Err(RootOwnedRegularError::Untrusted)
        );
        for spelling in [
            format!("{}/./{}", parent.display(), name.to_string_lossy()),
            format!("{}//{}", parent.display(), name.to_string_lossy()),
            format!("{}/", tool.display()),
        ] {
            assert_eq!(
                immutable_helper_path_trust(Path::new(&spelling)),
                Err(RootOwnedRegularError::Untrusted),
                "{spelling}"
            );
        }

        let directory = TempDir::new().unwrap();
        let link = directory.path().join("helper");
        std::os::unix::fs::symlink(&tool, &link).unwrap();
        assert_eq!(
            immutable_helper_path_trust(&link),
            Err(RootOwnedRegularError::Untrusted)
        );
    }

    #[test]
    fn build_time_helper_path_rejects_user_owned_directories() {
        // A user directory below a sticky, world-writable root directory is
        // the shape an attacker could create next to a store path.
        let directory = TempDir::new().unwrap();
        let helper = directory.path().join("clamui-apply-preferences");
        fs::copy("/usr/bin/chown", &helper).unwrap();
        assert_eq!(
            immutable_helper_path_trust(&helper),
            Err(RootOwnedRegularError::Untrusted)
        );
    }

    #[test]
    fn build_time_helper_path_reports_missing_paths() {
        assert_eq!(
            immutable_helper_path_trust(Path::new(
                "/nonexistent-clamui-store/bin/clamui-apply-preferences"
            )),
            Err(RootOwnedRegularError::Missing)
        );
    }

    #[test]
    fn helper_writes_only_on_identified_non_nixos_hosts() {
        assert_eq!(config_writes_allowed_on(crate::host::HostOs::Other), Ok(()));
        assert!(config_writes_allowed_on(crate::host::HostOs::NixOs)
            .unwrap_err()
            .contains("NixOS"));
        assert!(config_writes_allowed_on(crate::host::HostOs::Unknown)
            .unwrap_err()
            .contains("os-release"));
    }

    #[test]
    fn clamav_config_destinations_match_the_write_allowlist() {
        assert!(is_clamav_config_destination(Path::new(
            "/etc/clamav/clamd.conf"
        )));
        assert!(is_clamav_config_destination(Path::new(
            "/etc/clamd.d/scan.conf"
        )));
        assert!(is_clamav_config_destination(Path::new(
            "/etc/freshclam.conf"
        )));
        assert!(!is_clamav_config_destination(Path::new(
            "/opt/clamav/clamd.conf"
        )));
        assert!(!is_clamav_config_destination(Path::new(
            "/etc/clamav/sub/clamd.conf"
        )));
        assert!(!is_clamav_config_destination(Path::new("/etc/clamd.conf")));
        assert!(!is_clamav_config_destination(Path::new(
            "/etc/clamav/README"
        )));
        assert!(!is_clamav_config_destination(Path::new(
            "/etc/clamav/.conf"
        )));
    }

    #[test]
    fn helper_accepts_only_its_own_protocol_version() {
        assert!(protocol_argument_matches(Some(&format!(
            "--protocol={PROTOCOL_VERSION}"
        ))));
        assert!(!protocol_argument_matches(Some(&format!(
            "--protocol={}",
            PROTOCOL_VERSION - 1
        ))));
        assert!(!protocol_argument_matches(Some(&format!(
            "--protocol={}",
            PROTOCOL_VERSION + 1
        ))));
        assert!(!protocol_argument_matches(Some(&format!(
            "--protocol={PROTOCOL_VERSION}0"
        ))));
        assert!(!protocol_argument_matches(Some("--read-config")));
        assert!(!protocol_argument_matches(None));
    }

    #[test]
    fn nixos_status_offers_no_installation_or_onboarding() {
        let status = nixos_helper_status("1.2.3".to_owned());
        assert_eq!(status.state, "nixos");
        assert!(!status.installed);
        assert!(!status.installable);
        assert!(!status.needs_onboarding);
        assert!(status
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("programs.clamui.enable")));
    }

    #[test]
    fn status_value_reports_the_build_helper_path() {
        let value = status_value(nixos_helper_status("1.2.3".to_owned())).unwrap();
        assert_eq!(value["helper_path"], HELPER_PATH);
    }

    fn host_stat_metadata(mode: u32, uid: u32) -> String {
        format!("{mode:x}:{uid}\n")
    }

    #[test]
    fn host_metadata_accepts_trusted_regular_executable() {
        assert!(host_metadata_is_trusted(
            host_stat_metadata(0o100755, 0).as_bytes(),
            true
        ));
    }

    #[test]
    fn host_metadata_rejects_symlink_and_nonregular_entries() {
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o120755, 0).as_bytes(),
            true
        ));
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o040755, 0).as_bytes(),
            true
        ));
    }

    #[test]
    fn host_metadata_rejects_wrong_owner_writable_and_nonexecutable_entries() {
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o100755, 1).as_bytes(),
            true
        ));
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o100775, 0).as_bytes(),
            true
        ));
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o100757, 0).as_bytes(),
            true
        ));
        assert!(!host_metadata_is_trusted(
            host_stat_metadata(0o100644, 0).as_bytes(),
            true
        ));
    }

    #[test]
    fn host_metadata_rejects_malformed_and_ambiguous_output() {
        assert!(!host_metadata_is_trusted(b"81ed:0", true));
        assert!(!host_metadata_is_trusted(b"not-a-mode:0\n", true));
        assert!(!host_metadata_is_trusted(b"81ed:0\n81ed:0\n", true));
    }

    #[test]
    fn trusted_host_program_dereferences_host_checksum_symlink_for_execution() {
        let root = TempDir::new().expect("create host tool trust root");
        let host_tool = root.path().join("host-sha256sum");
        let candidate = root.path().join("sha256sum");
        let input = root.path().join("input");
        std::os::unix::fs::symlink("/usr/bin/sha256sum", &host_tool)
            .expect("link host checksum tool");
        std::os::unix::fs::symlink(&host_tool, &candidate).expect("link checksum candidate");
        std::fs::write(&input, b"abc").expect("write checksum input");

        let flatpak = flatpak();
        let candidate = candidate.to_str().expect("checksum candidate is UTF-8");
        let candidates = [candidate];
        assert!(trusted_host_program(candidate, true, flatpak));
        let selected =
            trusted_tool_in_environment(&candidates, flatpak).expect("select checksum candidate");
        if flatpak {
            assert_eq!(selected, candidate);
        } else {
            assert_eq!(Path::new(&selected), fs::canonicalize(candidate).unwrap());
        }

        let output = command_in_environment(&selected, flatpak)
            .arg(&input)
            .output()
            .expect("run selected checksum candidate");
        assert!(output.status.success());
        let output = std::str::from_utf8(&output.stdout).expect("checksum output is UTF-8");
        let digest = output
            .split_whitespace()
            .next()
            .expect("checksum output has a digest");
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn trusted_host_program_rejects_broken_symlink_chains() {
        let root = TempDir::new().expect("create host tool trust root");
        let dangling = root.path().join("dangling");
        let cycle_a = root.path().join("cycle-a");
        let cycle_b = root.path().join("cycle-b");
        std::os::unix::fs::symlink(root.path().join("missing"), &dangling)
            .expect("create dangling link");
        std::os::unix::fs::symlink(&cycle_b, &cycle_a).expect("create first cycle link");
        std::os::unix::fs::symlink(&cycle_a, &cycle_b).expect("create second cycle link");

        let flatpak = flatpak();
        assert!(!trusted_host_program(
            dangling.to_str().expect("dangling path is UTF-8"),
            true,
            flatpak
        ));
        assert!(!trusted_host_program(
            cycle_a.to_str().expect("cyclic path is UTF-8"),
            true,
            flatpak
        ));
    }

    #[test]
    fn local_tool_resolves_symlink_chain_and_executes_validated_checksum() {
        let root = TempDir::new().unwrap();
        let intermediate = root.path().join("host-sha256sum");
        let candidate = root.path().join("sha256sum");
        std::os::unix::fs::symlink("/usr/bin/sha256sum", &intermediate).unwrap();
        std::os::unix::fs::symlink(&intermediate, &candidate).unwrap();
        let selected = canonical_local_tool(&[candidate.to_str().unwrap()]).unwrap();
        assert_eq!(Path::new(&selected), fs::canonicalize(&candidate).unwrap());
        // Replacing the original link after validation must not change execution.
        fs::remove_file(&candidate).unwrap();
        std::os::unix::fs::symlink("/missing-tool", &candidate).unwrap();
        assert_eq!(
            hash_bytes(&selected, b"abc", false).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn local_tool_accepts_chown_symlink_for_on_access_configuration() {
        let root = TempDir::new().unwrap();
        let candidate = root.path().join("chown");
        std::os::unix::fs::symlink("/usr/bin/chown", &candidate).unwrap();
        let selected = canonical_local_tool(&[candidate.to_str().unwrap()]).unwrap();
        assert_eq!(
            Path::new(&selected),
            fs::canonicalize("/usr/bin/chown").unwrap()
        );
        assert!(Command::new(selected)
            .arg("--version")
            .output()
            .unwrap()
            .status
            .success());
        // The helper executable itself must still reject symlinks.
        assert!(!root_owned_regular(&candidate, true));
    }

    #[test]
    fn local_tool_rejects_symlink_to_writable_target() {
        let root = TempDir::new().unwrap();
        let target = root.path().join("untrusted-tool");
        let candidate = root.path().join("link");
        fs::write(&target, b"untrusted executable").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink(&target, &candidate).unwrap();
        assert!(canonical_local_tool(&[candidate.to_str().unwrap()]).is_err());
        let metadata = fs::symlink_metadata(&target).unwrap();
        assert!(validate_local_tool_metadata(&target, &metadata, false).is_err());
    }

    #[test]
    fn local_tool_rejects_dangling_and_cyclic_symlinks_with_path_diagnostics() {
        let root = TempDir::new().unwrap();
        let dangling = root.path().join("dangling");
        let cycle = root.path().join("cycle");
        std::os::unix::fs::symlink(root.path().join("missing"), &dangling).unwrap();
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();
        let error = canonical_local_tool(&[dangling.to_str().unwrap(), cycle.to_str().unwrap()])
            .unwrap_err();
        assert!(error.contains("cannot resolve"));
        assert!(error.contains(dangling.to_str().unwrap()));
        assert!(error.contains(cycle.to_str().unwrap()));
    }

    #[test]
    fn local_tool_falls_back_to_next_trusted_candidate() {
        let selected = canonical_local_tool(&["/missing-tool", "/usr/bin/chown"]).unwrap();
        assert_eq!(
            Path::new(&selected),
            fs::canonicalize("/usr/bin/chown").unwrap()
        );
    }

    #[test]
    fn local_tool_rejects_target_below_writable_directory() {
        // /tmp is root-owned but writable even when the fixture itself is 0755.
        let root = TempDir::new_in("/tmp").unwrap();
        let target = root.path().join("tool");
        let candidate = root.path().join("link");
        fs::write(&target, b"untrusted executable").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&target, &candidate).unwrap();
        let error = resolved_local_tool(&candidate).unwrap_err();
        assert!(error.contains("/tmp: group or world writable"), "{error}");
    }

    #[test]
    fn local_tool_metadata_rejects_untrusted_file_and_directory_properties() {
        for (mode, uid, directory, reason) in [
            (0o100755, 1000, false, "not owned by root"),
            (0o100775, 0, false, "group or world writable"),
            (0o100757, 0, false, "group or world writable"),
            (0o100644, 0, false, "not executable by root"),
            (0o040755, 0, false, "not a regular file"),
            (0o120755, 0, false, "not a regular file"),
            (0o040755, 1000, true, "not owned by root"),
            (0o040775, 0, true, "group or world writable"),
            (0o041777, 0, true, "group or world writable"),
            (0o120755, 0, true, "not a directory"),
        ] {
            assert_eq!(
                local_tool_metadata_failure(mode, uid, directory),
                Some(reason)
            );
        }
        assert_eq!(local_tool_metadata_failure(0o100755, 0, false), None);
        assert_eq!(local_tool_metadata_failure(0o040755, 0, true), None);
    }

    #[test]
    fn root_owned_regular_trust_distinguishes_missing_path() {
        let root = TempDir::new().expect("create helper trust root");
        let helper = root.path().join("clamui-apply-preferences");

        assert_eq!(
            root_owned_regular_trust(&helper, true),
            Err(RootOwnedRegularError::Missing)
        );
        assert!(!root_owned_regular(&helper, true));
    }

    #[test]
    fn root_owned_regular_trust_rejects_dangling_symlink() {
        let root = TempDir::new().expect("create helper trust root");
        let helper = root.path().join("clamui-apply-preferences");
        std::os::unix::fs::symlink(root.path().join("missing-target"), &helper)
            .expect("create dangling helper link");

        assert_eq!(
            root_owned_regular_trust(&helper, true),
            Err(RootOwnedRegularError::Untrusted)
        );
        assert!(!root_owned_regular(&helper, true));
    }

    #[test]
    fn root_owned_regular_trust_rejects_group_writable_file() {
        let root = TempDir::new().expect("create helper trust root");
        let helper = root.path().join("clamui-apply-preferences");
        std::fs::write(&helper, b"helper").expect("create helper fixture");
        std::fs::set_permissions(
            &helper,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o720),
        )
        .expect("make helper group writable");

        assert_eq!(
            root_owned_regular_trust(&helper, true),
            Err(RootOwnedRegularError::Untrusted)
        );
        assert!(!root_owned_regular(&helper, true));
    }

    #[test]
    fn root_owned_regular_trust_rejects_non_executable_file() {
        let root = TempDir::new().expect("create helper trust root");
        let helper = root.path().join("clamui-apply-preferences");
        std::fs::write(&helper, b"helper").expect("create helper fixture");
        std::fs::set_permissions(
            &helper,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("remove helper execute bit");

        assert_eq!(
            root_owned_regular_trust(&helper, true),
            Err(RootOwnedRegularError::Untrusted)
        );
        assert!(!root_owned_regular(&helper, true));
    }

    const EMPTY_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
    const EMPTY_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";

    fn signed_member_fixture() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("_gpgbuilder".to_owned(), b"signature".to_vec()),
            ("control.tar.zst".to_owned(), Vec::new()),
            ("data.tar.zst".to_owned(), Vec::new()),
            ("debian-binary".to_owned(), Vec::new()),
        ])
    }

    fn signed_member_line(name: &str) -> String {
        format!("{EMPTY_MD5} {EMPTY_SHA1} 0 {name}\n")
    }

    fn valid_signed_member_signature() -> String {
        format!(
            "Version: 4\nRole: builder\nFiles:\n{}{}{}",
            signed_member_line("debian-binary"),
            signed_member_line("control.tar.zst"),
            signed_member_line("data.tar.zst"),
        )
    }

    #[test]
    fn signed_members_accept_matching_md5_and_sha1_digests() {
        signed_members_match(&valid_signed_member_signature(), &signed_member_fixture())
            .expect("known MD5 and SHA-1 digests must validate every signed member");
    }

    #[test]
    fn signed_members_reject_modified_md5_sha1_and_size() {
        let members = signed_member_fixture();
        let signature = valid_signed_member_signature();

        let invalid_md5 = signature.replacen(EMPTY_MD5, "041d8cd98f00b204e9800998ecf8427e", 1);
        assert!(signed_members_match(&invalid_md5, &members).is_err());

        let invalid_sha1 =
            signature.replacen(EMPTY_SHA1, "0a39a3ee5e6b4b0d3255bfef95601890afd80709", 1);
        assert!(signed_members_match(&invalid_sha1, &members).is_err());

        let invalid_size = signature.replacen(" 0 data.tar.zst\n", " 1 data.tar.zst\n", 1);
        assert!(signed_members_match(&invalid_size, &members).is_err());
    }

    #[test]
    fn signed_members_reject_modified_member_and_incomplete_coverage() {
        let signature = valid_signed_member_signature();
        let mut modified_members = signed_member_fixture();
        modified_members.insert("data.tar.zst".to_owned(), b"changed".to_vec());
        assert!(signed_members_match(&signature, &modified_members).is_err());

        let incomplete = signature.replace(&signed_member_line("data.tar.zst"), "");
        assert!(signed_members_match(&incomplete, &signed_member_fixture()).is_err());

        let mut extra_member = signed_member_fixture();
        extra_member.insert("unexpected".to_owned(), Vec::new());
        assert!(signed_members_match(&signature, &extra_member).is_err());
    }
}

fn open_read_nofollow(path: &Path) -> AppResult<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot safely open {}: {error}", path.display()))
}

fn verify_owned_tight_directory(file: &File, expected_uid: u32, label: &Path) -> AppResult<()> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", label.display()))?;
    if !metadata.is_dir() {
        return Err(format!(
            "staging path is not a directory: {}",
            label.display()
        ));
    }
    if metadata.uid() != expected_uid || metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "staging path is not private and caller-owned: {}",
            label.display()
        ));
    }
    Ok(())
}

/// Verify the root with an O_NOFOLLOW descriptor. Config callers use this to
/// fail before spawning pkexec, while the helper repeats the check as root.
pub fn verify_staging_root(root: &Path, expected_uid: u32) -> AppResult<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY)
        .open(root)
        .map_err(|error| {
            format!(
                "cannot safely open staging root {}: {error}",
                root.display()
            )
        })?;
    verify_owned_tight_directory(&file, expected_uid, root)
}

/// Open and authenticate a staged source. O_NOFOLLOW binds the returned
/// descriptor to a regular non-symlink file; canonical containment is checked
/// against the independently verified private root before the descriptor is
/// used for any write.
pub fn open_verified_staged_source(
    source: &Path,
    expected_uid: u32,
    root: &Path,
) -> AppResult<File> {
    verify_staging_root(root, expected_uid)?;
    let relative = source.strip_prefix(root).map_err(|_| {
        format!(
            "staged source is outside the caller staging root: {}",
            source.display()
        )
    })?;
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(format!(
            "staged source has an unsafe path component: {}",
            source.display()
        ));
    }
    let file = open_read_nofollow(source)?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect staged source {}: {error}", source.display()))?;
    if !metadata.is_file() || metadata.uid() != expected_uid || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "staged source is not a private regular caller-owned file: {}",
            source.display()
        ));
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|error| format!("cannot resolve staging root {}: {error}", root.display()))?;
    let canonical_source = source
        .canonicalize()
        .map_err(|error| format!("cannot resolve staged source {}: {error}", source.display()))?;
    canonical_source
        .strip_prefix(&canonical_root)
        .map_err(|_| {
            format!(
                "staged source is outside the caller staging root: {}",
                source.display()
            )
        })?;
    Ok(file)
}

fn private_directory(path: &Path, uid: u32) -> AppResult<()> {
    let existed = path.exists();
    fs::create_dir_all(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    let metadata = safe_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.uid() != uid {
        return Err(format!(
            "refusing unsafe private directory {}",
            path.display()
        ));
    }
    if existed && metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "refusing unsafe private directory {}",
            path.display()
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("cannot secure {}: {error}", path.display()))
}

fn unique_directory(parent: &Path, prefix: &str) -> AppResult<PathBuf> {
    for _ in 0..32 {
        let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_nanos());
        let candidate = parent.join(format!(
            "{prefix}-{}-{nonce:x}-{counter:x}",
            std::process::id()
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700))
                    .map_err(|error| format!("cannot secure {}: {error}", candidate.display()))?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot create {}: {error}", candidate.display())),
        }
    }
    Err("could not allocate a private staging directory".to_owned())
}

/// Stage one already-validated config in a passwd-home derived private path.
pub fn stage_config(bytes: &[u8], destination: &Path) -> AppResult<StagedConfig> {
    let destination = validate_destination(destination)?;
    let uid = current_uid();
    if uid == u32::MAX {
        return Err("cannot determine caller uid".to_owned());
    }
    let root = staging_root_for_uid(uid)?;
    private_directory(&root, uid)?;
    let directory = unique_directory(&root, "write")?;
    let source = directory.join("config.conf");
    let write_result = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&source)
            .map_err(|error| format!("cannot stage {}: {error}", source.display()))?;
        file.write_all(bytes)
            .map_err(|error| format!("cannot stage config: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot sync staged config: {error}"))?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot secure staged config: {error}"))?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&directory);
        return Err(error);
    }
    Ok(StagedConfig {
        staged_source: source,
        destination,
    })
}

fn helper_command(helper: &Path) -> Command {
    if flatpak() {
        let mut command = Command::new("flatpak-spawn");
        command
            .arg("--host")
            .arg(crate::host_probe::PKEXEC_OVERRIDE.unwrap_or("pkexec"))
            .arg(helper);
        command
    } else {
        let mut command = Command::new(crate::host_probe::PKEXEC_OVERRIDE.unwrap_or("pkexec"));
        command.arg(helper);
        command
    }
}

fn host_command(program: &str, args: &[&str]) -> AppResult<std::process::Output> {
    host_command_in_environment(program, args, flatpak())
}

fn host_command_in_environment(
    program: &str,
    args: &[&str],
    flatpak: bool,
) -> AppResult<std::process::Output> {
    let mut command = command_in_environment(program, flatpak);
    command.args(args);
    command
        .output()
        .map_err(|error| format!("cannot run {program}: {error}"))
}

fn host_bounded_output(
    program: &str,
    args: &[&str],
    max: usize,
    deadline: Duration,
) -> AppResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    host_bounded_output_in_environment(program, args, max, deadline, flatpak())
}

fn sanitized_helper_stderr(stderr: &[u8]) -> String {
    let mut detail = crate::common::sanitize_line(&String::from_utf8_lossy(stderr));
    crate::logs::redact_secrets(&mut detail);
    detail.truncate(detail.trim_end().len());
    let leading = detail.len() - detail.trim_start().len();
    if leading > 0 {
        detail.drain(..leading);
    }
    detail
}

fn helper_failure(return_code: Option<i32>, stderr: &[u8], operation: &str) -> String {
    let detail = sanitized_helper_stderr(stderr);
    match return_code {
        Some(126) => format!("authorization was cancelled while {operation}"),
        Some(127) => format!("the privileged helper is unavailable while {operation}"),
        Some(3) => format!("the privileged helper rejected PKEXEC_UID while {operation}"),
        Some(4) => format!("the privileged helper reported a protocol mismatch while {operation}"),
        Some(code) if !detail.is_empty() => {
            format!("privileged helper failed while {operation} (exit {code}): {detail}")
        }
        Some(code) => format!("privileged helper failed while {operation} (exit {code})"),
        None => format!("privileged helper was terminated while {operation}"),
    }
}

fn client_helper_failure(
    ctx: &Context,
    return_code: Option<i32>,
    stderr: &[u8],
    operation: &str,
) -> String {
    let detail = sanitized_helper_stderr(stderr);
    match return_code {
        Some(126) => crate::i18n::translate(
            ctx,
            // Translators: keep the {operation} placeholder; it is a localized operation name.
            "Authorization was cancelled while {operation}.",
        )
        .replace("{operation}", operation),
        Some(127) => crate::i18n::translate(
            ctx,
            // Translators: keep the {operation} placeholder; it is a localized operation name.
            "The privileged helper is unavailable while {operation}.",
        )
        .replace("{operation}", operation),
        Some(3) => crate::i18n::translate(
            ctx,
            // Translators: PKEXEC_UID is a technical environment-variable name; keep it unchanged.
            "The privileged helper rejected PKEXEC_UID while {operation}.",
        )
        .replace("{operation}", operation),
        Some(4) => crate::i18n::translate(
            ctx,
            // Translators: keep the {operation} placeholder; it is a localized operation name.
            "The privileged helper reported a protocol mismatch while {operation}.",
        )
        .replace("{operation}", operation),
        Some(code) if detail.starts_with("Error: required trusted tool is unavailable:") => {
            crate::i18n::translate(
                ctx,
                // Translators: keep {operation}, numeric {code}, and sanitized diagnostic {detail}.
                "The privileged helper could not use a required system tool while {operation}. Exit code: {code}. Details: {detail}",
            )
            .replace("{operation}", operation)
            .replace("{code}", &code.to_string())
            .replace("{detail}", &detail)
        }
        Some(code) if !detail.is_empty() => crate::i18n::translate(
            ctx,
            // Translators: keep {operation}, numeric {code}, and sanitized diagnostic {detail}.
            "The privileged helper failed while {operation} (exit {code}): {detail}.",
        )
        .replace("{operation}", operation)
        .replace("{code}", &code.to_string())
        .replace("{detail}", &detail),
        Some(code) => crate::i18n::translate(
            ctx,
            // Translators: keep the {operation} and numeric {code} placeholders.
            "The privileged helper failed while {operation} (exit {code}).",
        )
        .replace("{operation}", operation)
        .replace("{code}", &code.to_string()),
        None => crate::i18n::translate(
            ctx,
            // Translators: keep the {operation} placeholder; it is a localized operation name.
            "The privileged helper was terminated while {operation}.",
        )
        .replace("{operation}", operation),
    }
}

fn preflight_staged(config: &StagedConfig, uid: u32, root: &Path) -> AppResult<()> {
    validate_destination(&config.destination)?;
    let _source = open_verified_staged_source(&config.staged_source, uid, root)?;
    Ok(())
}

fn cleanup_staged(configs: &[StagedConfig]) {
    for config in configs {
        let _ = fs::remove_file(&config.staged_source);
        if let Some(parent) = config.staged_source.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Submit all protected writes through exactly one v4 pkexec request. A helper
/// error after preflight is intentionally reported as *possibly partial*: a
/// restart or later replace may fail after an earlier destination changed.
pub fn write_staged_configs(
    ctx: &Context,
    configs: &[StagedConfig],
) -> AppResult<PrivilegedWriteResult> {
    if configs.is_empty() {
        return Ok(PrivilegedWriteResult::default());
    }
    let uid = current_uid();
    let root = staging_root_for_uid(uid)?;
    let result = (|| -> AppResult<PrivilegedWriteResult> {
        verify_staging_root(&root, uid)?;
        for config in configs {
            preflight_staged(config, uid, &root)?;
        }
        let helper = trusted_helper_path()?;
        let mut command = helper_command(&helper);
        command.arg(format!("--protocol={PROTOCOL_VERSION}"));
        for config in configs {
            command.arg(&config.staged_source).arg(&config.destination);
        }
        let output = command
            .output()
            .map_err(|error| format!("cannot start privileged helper: {error}"))?;
        if output.status.success() {
            return Ok(PrivilegedWriteResult {
                applied_paths: configs
                    .iter()
                    .map(|config| config.destination.clone())
                    .collect(),
                failures: Vec::new(),
            });
        }
        let operation = crate::i18n::translate(ctx, "Applying configuration");
        let message = client_helper_failure(ctx, output.status.code(), &output.stderr, &operation);
        let partial_message = crate::i18n::translate(
            ctx,
            // Translators: keep {message}; it is the complete preceding helper error.
            "{message} One or more earlier replacements may have succeeded.",
        )
        .replace("{message}", &message);
        Ok(PrivilegedWriteResult {
            applied_paths: Vec::new(),
            failures: configs
                .iter()
                .map(|config| PrivilegedWriteFailure {
                    destination: config.destination.clone(),
                    message: partial_message.clone(),
                })
                .collect(),
        })
    })();
    cleanup_staged(configs);
    result
}

fn set_nonblocking<R: AsRawFd>(reader: &R) -> AppResult<()> {
    let descriptor = reader.as_raw_fd();
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "cannot inspect helper output descriptor: {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!(
            "cannot make helper output descriptor nonblocking: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn drain_stdout(reader: &mut ChildStdout, output: &mut Vec<u8>, max: usize) -> AppResult<bool> {
    let mut buffer = [0u8; 8192];
    match reader.read(&mut buffer) {
        Ok(0) => Ok(true),
        Ok(read) if read > max.saturating_sub(output.len()) => {
            Err(format!("helper output exceeds the {max} byte limit"))
        }
        Ok(read) => {
            output.extend_from_slice(&buffer[..read]);
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(format!("cannot read helper stdout: {error}")),
    }
}

fn drain_stderr(reader: &mut ChildStderr, output: &mut Vec<u8>) -> AppResult<bool> {
    let mut buffer = [0u8; 8192];
    match reader.read(&mut buffer) {
        Ok(0) => Ok(true),
        Ok(read) => {
            let retained = (64 * 1024usize).saturating_sub(output.len()).min(read);
            output.extend_from_slice(&buffer[..retained]);
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(format!("cannot read helper stderr: {error}")),
    }
}

fn poll_output(
    stdout: &ChildStdout,
    stderr: &ChildStderr,
    stdout_closed: bool,
    stderr_closed: bool,
    timeout: Duration,
) -> AppResult<(bool, bool)> {
    let mut descriptors = [
        libc::pollfd {
            fd: if stdout_closed {
                -1
            } else {
                stdout.as_raw_fd()
            },
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: if stderr_closed {
                -1
            } else {
                stderr.as_raw_fd()
            },
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let milliseconds = timeout.as_millis().min(i32::MAX as u128) as i32;
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as _,
            milliseconds,
        )
    };
    if result < 0 {
        return Err(format!(
            "cannot poll helper output: {}",
            io::Error::last_os_error()
        ));
    }
    let readable = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
    Ok((
        !stdout_closed && descriptors[0].revents & readable != 0,
        !stderr_closed && descriptors[1].revents & readable != 0,
    ))
}

fn terminate_owned_process_group(child: &mut Child) {
    let group = format!("-{}", child.id());
    let _ = Command::new("/bin/kill")
        .args(["-TERM", "--", &group])
        .status();
    let _ = child.kill();
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &group])
        .status();

    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() >= deadline => return,
            Ok(None) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn bounded_child_output(
    mut command: Command,
    max: usize,
    deadline: Duration,
) -> AppResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot start command: {error}"))?;
    let mut stdout_reader = match child.stdout.take() {
        Some(reader) => reader,
        None => {
            terminate_owned_process_group(&mut child);
            return Err("helper stdout was not captured".to_owned());
        }
    };
    let mut stderr_reader = match child.stderr.take() {
        Some(reader) => reader,
        None => {
            terminate_owned_process_group(&mut child);
            return Err("helper stderr was not captured".to_owned());
        }
    };
    if let Err(error) =
        set_nonblocking(&stdout_reader).and_then(|()| set_nonblocking(&stderr_reader))
    {
        drop(stdout_reader);
        drop(stderr_reader);
        terminate_owned_process_group(&mut child);
        return Err(error);
    }

    let started = Instant::now();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_closed = false;
    let mut stderr_closed = false;
    let mut status = None;
    let outcome = loop {
        if started.elapsed() >= deadline {
            break Err("helper command exceeded its deadline".to_owned());
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(current) => status = current,
                Err(error) => break Err(format!("cannot inspect helper command: {error}")),
            }
        }
        if stdout_closed && stderr_closed {
            if let Some(status) = status {
                break Ok((status, stdout, stderr));
            }
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        let remaining = deadline.saturating_sub(started.elapsed());
        let (stdout_ready, stderr_ready) = match poll_output(
            &stdout_reader,
            &stderr_reader,
            stdout_closed,
            stderr_closed,
            remaining.min(Duration::from_millis(100)),
        ) {
            Ok(ready) => ready,
            Err(error) => break Err(error),
        };
        if stdout_ready && !stdout_closed {
            match drain_stdout(&mut stdout_reader, &mut stdout, max) {
                Ok(closed) => stdout_closed = closed,
                Err(error) => break Err(error),
            }
        }
        if stderr_ready && !stderr_closed {
            match drain_stderr(&mut stderr_reader, &mut stderr) {
                Ok(closed) => stderr_closed = closed,
                Err(error) => break Err(error),
            }
        }
    };
    drop(stdout_reader);
    drop(stderr_reader);
    if outcome.is_err() {
        terminate_owned_process_group(&mut child);
    }
    outcome
}

/// Explicit-only protected read. The helper's output is bounded again here so
/// an old or compromised helper cannot make the UI retain unbounded root data.
pub fn read_config(ctx: &Context, path: &Path) -> AppResult<Vec<u8>> {
    let path = validate_destination(path)?;
    let helper = trusted_helper_path()?;
    let mut command = helper_command(&helper);
    command
        .arg(format!("--protocol={PROTOCOL_VERSION}"))
        .arg("--read-config")
        .arg(path);
    let (status, stdout, stderr) =
        bounded_child_output(command, MAX_CONFIG_READ_BYTES, Duration::from_secs(300))?;
    if status.success() {
        Ok(stdout)
    } else {
        let operation = crate::i18n::translate(ctx, "Reading configuration");
        Err(client_helper_failure(
            ctx,
            status.code(),
            &stderr,
            &operation,
        ))
    }
}

fn existing_destination_metadata(destination: &Path) -> AppResult<Option<(u32, u32, u32)>> {
    match open_read_nofollow(destination) {
        Ok(file) => {
            let metadata = file
                .metadata()
                .map_err(|error| format!("cannot inspect {}: {error}", destination.display()))?;
            if !metadata.is_file() {
                return Err(format!(
                    "destination is not a regular file: {}",
                    destination.display()
                ));
            }
            Ok(Some((
                metadata.uid(),
                metadata.gid(),
                metadata.mode() & 0o777,
            )))
        }
        Err(_) if !destination.exists() => Ok(None),
        Err(error) => Err(error),
    }
}

fn ensure_destination_parent(parent: &Path) -> AppResult<()> {
    match fs::create_dir(parent) {
        Ok(()) => {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).map_err(|error| {
                format!(
                    "cannot secure destination directory {}: {error}",
                    parent.display()
                )
            })?
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(format!(
                "cannot create destination directory {}: {error}",
                parent.display()
            ));
        }
    }
    if !root_owned_directory(parent) {
        return Err(format!(
            "destination directory is not root-owned and immutable: {}",
            parent.display()
        ));
    }
    Ok(())
}

fn fsync_directory(directory: &Path) -> AppResult<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY)
        .open(directory)
        .map_err(|error| {
            format!(
                "cannot open destination directory {}: {error}",
                directory.display()
            )
        })?;
    file.sync_all().map_err(|error| {
        format!(
            "cannot sync destination directory {}: {error}",
            directory.display()
        )
    })
}

fn atomic_replace(source: &[u8], destination: &Path) -> AppResult<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| format!("destination has no parent: {}", destination.display()))?;
    ensure_destination_parent(parent)?;
    let metadata = existing_destination_metadata(destination)?;
    let temporary = unique_file(
        parent,
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("clamui"),
    )?;
    let outcome = (|| -> AppResult<()> {
        let mut target = OpenOptions::new()
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&temporary)
            .map_err(|error| format!("cannot open replacement {}: {error}", temporary.display()))?;
        target
            .write_all(source)
            .map_err(|error| format!("cannot copy config: {error}"))?;
        target
            .sync_all()
            .map_err(|error| format!("cannot sync replacement: {error}"))?;
        if let Some((uid, gid, mode)) = metadata {
            let chown = canonical_local_tool(&["/usr/bin/chown", "/bin/chown"])?;
            let ownership = format!("{uid}:{gid}");
            let output = Command::new(chown)
                .arg(ownership)
                .arg(&temporary)
                .output()
                .map_err(|error| format!("cannot preserve destination ownership: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "cannot preserve destination ownership: {}",
                    sanitized_helper_stderr(&output.stderr)
                ));
            }
            target
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|error| format!("cannot preserve destination mode: {error}"))?;
        } else {
            target
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| format!("cannot secure new destination: {error}"))?;
        }
        target
            .sync_all()
            .map_err(|error| format!("cannot sync destination metadata: {error}"))?;
        fs::rename(&temporary, destination).map_err(|error| {
            format!(
                "cannot atomically replace {}: {error}",
                destination.display()
            )
        })?;
        fsync_directory(parent)?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    outcome
}

fn unique_file(parent: &Path, name: &str) -> AppResult<PathBuf> {
    for _ in 0..32 {
        let counter = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_nanos());
        let candidate = parent.join(format!(".{name}.clamui-{nonce:x}-{counter:x}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(file) => {
                drop(file);
                return Ok(candidate);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create temporary replacement {}: {error}",
                    candidate.display()
                ))
            }
        }
    }
    Err("could not allocate replacement file".to_owned())
}

fn read_allowlisted_config(path: &Path) -> AppResult<Vec<u8>> {
    let path = validate_destination(path)?;
    let file = open_read_nofollow(&path)?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "configuration is not a regular file: {}",
            path.display()
        ));
    }
    if metadata.len() > MAX_CONFIG_READ_BYTES as u64 {
        return Err(format!(
            "configuration exceeds {MAX_CONFIG_READ_BYTES} byte read limit: {}",
            path.display()
        ));
    }
    let mut content = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_CONFIG_READ_BYTES + 1) as u64)
        .read_to_end(&mut content)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if content.len() > MAX_CONFIG_READ_BYTES {
        return Err(format!(
            "configuration exceeds {MAX_CONFIG_READ_BYTES} byte read limit: {}",
            path.display()
        ));
    }
    Ok(content)
}

fn service_path() -> Option<String> {
    canonical_local_tool(&["/usr/bin/systemctl", "/bin/systemctl"]).ok()
}

fn restart_services(destinations: &[PathBuf]) -> AppResult<()> {
    let Some(systemctl) = service_path() else {
        return Ok(());
    };
    let mut units = BTreeSet::new();
    for destination in destinations {
        if destination.file_name().and_then(|name| name.to_str()) == Some("freshclam.conf") {
            units.extend(["clamav-freshclam.service", "freshclam.service"]);
        } else if destination.file_name().and_then(|name| name.to_str()) == Some("clamd.conf")
            || destination.parent() == Some(Path::new("/etc/clamd.d"))
        {
            units.extend([
                "clamav-daemon.service",
                "clamd.service",
                "clamd@scan.service",
                "clamav-clamonacc.service",
            ]);
        }
    }
    for unit in units {
        let active = Command::new(&systemctl)
            .args(["is-active", "--quiet", unit])
            .status()
            .map_err(|error| format!("cannot check {unit}: {error}"))?;
        if active.success() {
            let restarted = Command::new(&systemctl)
                .args(["restart", unit])
                .output()
                .map_err(|error| format!("cannot restart {unit}: {error}"))?;
            if !restarted.status.success() {
                let detail = sanitized_helper_stderr(&restarted.stderr);
                return Err(format!("failed to restart {unit}: {detail}"));
            }
        }
    }
    Ok(())
}

fn parse_pkexec_uid() -> AppResult<u32> {
    let raw = env::var("PKEXEC_UID").map_err(|_| "PKEXEC_UID is missing".to_owned())?;
    let uid = raw
        .parse::<u32>()
        .map_err(|_| "PKEXEC_UID is invalid".to_owned())?;
    if uid == 0 {
        Err("PKEXEC_UID must be a non-root caller".to_owned())
    } else {
        Ok(uid)
    }
}

fn run_config_helper(args: &[String], uid: u32) -> AppResult<()> {
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return Err("expected one or more staged-source/destination pairs".to_owned());
    }
    config_writes_allowed_on(crate::host::host_os())?;
    let root = staging_root_for_uid(uid)?;
    verify_staging_root(&root, uid)?;
    let mut pairs = Vec::with_capacity(args.len() / 2);
    for chunk in args.chunks(2) {
        pairs.push((
            PathBuf::from(&chunk[0]),
            validate_destination(Path::new(&chunk[1]))?,
        ));
    }
    let mut prepared = Vec::with_capacity(pairs.len());
    let mut remaining = 4 * MAX_CONFIG_READ_BYTES;
    for (source, destination) in pairs {
        let file = open_verified_staged_source(&source, uid, &root)?;
        let limit = remaining.min(MAX_CONFIG_READ_BYTES);
        let mut content = Vec::new();
        file.take((limit + 1) as u64)
            .read_to_end(&mut content)
            .map_err(|error| format!("cannot read staged configuration: {error}"))?;
        if content.len() > limit {
            return Err("staged configuration exceeds size limit".into());
        }
        remaining -= content.len();
        // This protocol receives complete documents. LF and CRLF delimit
        // physical lines, so only NUL and bare CR are invalid at this layer.
        if content.iter().enumerate().any(|(index, byte)| {
            *byte == 0 || (*byte == b'\r' && content.get(index + 1) != Some(&b'\n'))
        }) {
            return Err("staged configuration contains invalid control characters".into());
        }
        prepared.push((content, destination));
    }
    let mut replaced = Vec::new();
    for (source, destination) in prepared {
        atomic_replace(&source, &destination)?;
        replaced.push(destination);
    }
    restart_services(&replaced)
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sha256_file(path: &Path) -> AppResult<String> {
    let flatpak = flatpak();
    let tool = trusted_tool_in_environment(&["/usr/bin/sha256sum", "/bin/sha256sum"], flatpak)?;
    let output = command_in_environment(&tool, flatpak)
        .arg(path)
        .output()
        .map_err(|error| format!("cannot hash helper package: {error}"))?;
    if !output.status.success() {
        return Err("cannot hash helper package".to_owned());
    }
    let digest = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    if !hex_digest(&digest) {
        return Err("sha256sum returned an invalid digest".to_owned());
    }
    Ok(digest)
}

fn dpkg_architecture() -> AppResult<String> {
    let output = host_command("/usr/bin/dpkg", &["--print-architecture"])?;
    if !output.status.success() {
        return Err("cannot determine Debian architecture".to_owned());
    }
    let architecture = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if architecture.is_empty()
        || !architecture
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err("dpkg returned an invalid architecture".to_owned());
    }
    Ok(architecture)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HelperBackend {
    Debian,
    FedoraDnf,
    FedoraAtomic,
    Arch,
}

impl HelperBackend {
    fn package_extension(self) -> &'static str {
        match self {
            Self::Debian => "deb",
            Self::FedoraDnf | Self::FedoraAtomic => "rpm",
            Self::Arch => "pkg.tar.zst",
        }
    }

    /// Every package except the .deb, which embeds its signature, is
    /// published with a detached `.asc` signature.
    fn detached_signature(self) -> bool {
        !matches!(self, Self::Debian)
    }

    fn root_installer(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::FedoraDnf => "dnf",
            Self::FedoraAtomic => "atomic",
            Self::Arch => "pacman",
        }
    }
}

fn debian_host() -> bool {
    host_command("/usr/bin/dpkg", &["--version"]).is_ok_and(|output| output.status.success())
}

fn helper_backend() -> Option<HelperBackend> {
    match crate::host::distro() {
        Some(crate::host::Distro::Debian) => Some(HelperBackend::Debian),
        Some(crate::host::Distro::Fedora) => Some(HelperBackend::FedoraDnf),
        Some(crate::host::Distro::FedoraAtomic) => Some(HelperBackend::FedoraAtomic),
        Some(crate::host::Distro::Arch) => Some(HelperBackend::Arch),
        Some(crate::host::Distro::Suse) => None,
        None => debian_host().then_some(HelperBackend::Debian),
    }
}

fn backend_available(backend: HelperBackend) -> bool {
    let (program, args): (&str, &[&str]) = match backend {
        HelperBackend::Debian => ("/usr/bin/dpkg", &["--version"]),
        HelperBackend::FedoraDnf => ("/usr/bin/dnf", &["--version"]),
        HelperBackend::FedoraAtomic => ("/usr/bin/rpm-ostree", &["--version"]),
        HelperBackend::Arch => ("/usr/bin/pacman", &["--version"]),
    };
    host_command(program, args).is_ok_and(|output| output.status.success())
}

fn rpm_architecture() -> AppResult<String> {
    let output = host_command("/usr/bin/rpm", &["--eval", "%{_arch}"])?;
    if !output.status.success() {
        return Err("cannot determine RPM architecture".to_owned());
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        "x86_64" => Ok("x86_64".to_owned()),
        "aarch64" => Ok("aarch64".to_owned()),
        _ => Err("RPM architecture is unsupported for the privileged helper".to_owned()),
    }
}

fn backend_architecture(backend: HelperBackend) -> AppResult<String> {
    match backend {
        HelperBackend::Debian => dpkg_architecture(),
        HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => rpm_architecture(),
        HelperBackend::Arch => pacman_architecture(std::env::consts::ARCH),
    }
}

/// Arch Linux itself is x86_64 only, and so is the published helper package.
fn pacman_architecture(architecture: &str) -> AppResult<String> {
    if architecture == "x86_64" {
        Ok(architecture.to_owned())
    } else {
        Err("the Arch Linux helper package exists only for x86_64".to_owned())
    }
}

fn package_identity_matches(fields: &[&str], architecture: &str) -> bool {
    let version = app_version();
    fields == [HELPER_PACKAGE, version.as_str(), architecture]
}

fn verify_deb_identity(path: &Path, architecture: &str) -> AppResult<()> {
    let path_text = path.to_string_lossy().into_owned();
    let output = host_command(
        "/usr/bin/dpkg-deb",
        &[
            "--show",
            "--showformat=${Package}\n${Version}\n${Architecture}\n",
            &path_text,
        ],
    )?;
    if !output.status.success() {
        return Err("cannot inspect helper package identity".to_owned());
    }
    let decoded = String::from_utf8_lossy(&output.stdout);
    let fields: Vec<_> = decoded.lines().collect();
    if !package_identity_matches(&fields, architecture) {
        return Err("helper package identity, version, or architecture is unexpected".to_owned());
    }
    Ok(())
}

fn rpm_package_identity_matches(fields: &[&str], architecture: &str) -> bool {
    let version = app_version();
    fields == [HELPER_PACKAGE, "0", version.as_str(), "1", architecture]
}

fn verify_rpm_identity(path: &Path, architecture: &str) -> AppResult<()> {
    let path_text = path.to_string_lossy().into_owned();
    let output = host_command(
        "/usr/bin/rpm",
        &[
            "--query",
            "--queryformat",
            "%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",
            "--package",
            &path_text,
        ],
    )?;
    if !output.status.success() {
        return Err("cannot inspect helper RPM identity".to_owned());
    }
    let decoded = String::from_utf8_lossy(&output.stdout);
    let fields: Vec<_> = decoded.lines().collect();
    if !rpm_package_identity_matches(&fields, architecture) {
        return Err(
            "helper RPM identity, epoch, version, release, or architecture is unexpected"
                .to_owned(),
        );
    }
    Ok(())
}

fn arch_package_identity_matches(pkginfo: &str, architecture: &str) -> bool {
    let fields: Vec<_> = pkginfo
        .lines()
        .filter_map(|line| line.split_once(" = "))
        .filter(|(key, _)| matches!(*key, "pkgname" | "pkgver" | "arch"))
        .collect();
    let version = format!("{}-1", app_version());
    fields
        == [
            ("pkgname", HELPER_PACKAGE),
            ("pkgver", version.as_str()),
            ("arch", architecture),
        ]
}

fn verify_arch_identity(path: &Path, architecture: &str) -> AppResult<()> {
    let path_text = path.to_string_lossy().into_owned();
    // pacman depends on libarchive, which provides bsdtar.
    let (status, stdout, _) = host_bounded_output(
        "/usr/bin/bsdtar",
        &["-xOqf", &path_text, ".PKGINFO"],
        MAX_HELPER_METADATA_BYTES,
        Duration::from_secs(30),
    )?;
    if !status.success() {
        return Err("cannot inspect helper package identity".to_owned());
    }
    if !arch_package_identity_matches(&String::from_utf8_lossy(&stdout), architecture) {
        return Err("helper package identity, version, or architecture is unexpected".to_owned());
    }
    Ok(())
}

fn read_deb_members(path: &Path) -> AppResult<BTreeMap<String, Vec<u8>>> {
    let mut file = open_read_nofollow(path)?;
    let size = file
        .metadata()
        .map_err(|error| format!("cannot inspect package: {error}"))?
        .len();
    if size > MAX_HELPER_PACKAGE_BYTES {
        return Err("helper package exceeds size limit".to_owned());
    }
    let mut raw = Vec::with_capacity(size as usize);
    file.read_to_end(&mut raw)
        .map_err(|error| format!("cannot read helper package: {error}"))?;
    if !raw.starts_with(b"!<arch>\n") {
        return Err("helper package is not a Debian ar archive".to_owned());
    }
    let mut offset = 8usize;
    let mut members = BTreeMap::new();
    while offset < raw.len() {
        if raw.len() - offset < 60 || &raw[offset + 58..offset + 60] != b"`\n" {
            return Err("helper package has an invalid ar member".to_owned());
        }
        let raw_name = std::str::from_utf8(&raw[offset..offset + 16])
            .map_err(|_| "helper package member name is invalid".to_owned())?
            .trim();
        let name = raw_name.strip_suffix('/').unwrap_or(raw_name);
        let raw_size = std::str::from_utf8(&raw[offset + 48..offset + 58])
            .map_err(|_| "helper package member size is invalid".to_owned())?
            .trim();
        if name.is_empty()
            || name.contains('/')
            || name.starts_with("#1/")
            || !raw_size.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err("helper package has an unsafe ar member".to_owned());
        }
        let length = raw_size
            .parse::<usize>()
            .map_err(|_| "helper package member size overflows".to_owned())?;
        let start = offset + 60;
        let end = start
            .checked_add(length)
            .ok_or_else(|| "helper package member length overflows".to_owned())?;
        if end > raw.len()
            || members
                .insert(name.to_owned(), raw[start..end].to_vec())
                .is_some()
        {
            return Err("helper package contains duplicate or truncated members".to_owned());
        }
        if length % 2 == 1 && (end == raw.len() || raw[end] != b'\n') {
            return Err("helper package has an invalid ar padding byte".to_owned());
        }
        offset = end + length % 2;
        if offset > raw.len() {
            return Err("helper package has an invalid ar padding byte".to_owned());
        }
    }
    Ok(members)
}

fn hash_bytes(program: &str, bytes: &[u8], flatpak: bool) -> AppResult<String> {
    let mut child = command_in_environment(program, flatpak)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot start digest tool: {error}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "digest stdin unavailable".to_owned())?
        .write_all(bytes)
        .map_err(|error| format!("cannot feed digest tool: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("cannot read digest tool: {error}"))?;
    if !output.status.success() {
        return Err("digest tool failed".to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned())
}

fn signed_members_match(signature: &str, members: &BTreeMap<String, Vec<u8>>) -> AppResult<()> {
    let lines: Vec<_> = signature.lines().collect();
    if lines.iter().filter(|line| **line == "Version: 4").count() != 1
        || lines
            .iter()
            .filter(|line| **line == "Role: builder")
            .count()
            != 1
    {
        return Err("helper signature is not a dpkg-sig v4 builder signature".to_owned());
    }
    let start = lines
        .iter()
        .position(|line| *line == "Files:")
        .ok_or_else(|| "helper signature lacks signed members".to_owned())?
        + 1;
    let flatpak = flatpak();
    let md5 = trusted_tool_in_environment(&["/usr/bin/md5sum", "/bin/md5sum"], flatpak)?;
    let sha1 = trusted_tool_in_environment(&["/usr/bin/sha1sum", "/bin/sha1sum"], flatpak)?;
    let mut signed = BTreeSet::new();
    for line in &lines[start..] {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 4 || !signed.insert(fields[3].to_owned()) {
            return Err("helper signature has malformed signed members".to_owned());
        }
        let bytes = members
            .get(fields[3])
            .ok_or_else(|| "helper signature names a missing member".to_owned())?;
        if fields[2].parse::<usize>().ok() != Some(bytes.len())
            || hash_bytes(&md5, bytes, flatpak)? != fields[0]
            || hash_bytes(&sha1, bytes, flatpak)? != fields[1]
        {
            return Err("helper signature does not match archive members".to_owned());
        }
    }
    let control = members
        .keys()
        .filter(|name| name.starts_with("control.tar."))
        .collect::<Vec<_>>();
    let data = members
        .keys()
        .filter(|name| name.starts_with("data.tar."))
        .collect::<Vec<_>>();
    if control.len() != 1
        || data.len() != 1
        || members.len() != 4
        || !members.contains_key("_gpgbuilder")
    {
        return Err("helper package has an unexpected signed member set".to_owned());
    }
    let expected = BTreeSet::from([
        "debian-binary".to_owned(),
        (*control[0]).to_owned(),
        (*data[0]).to_owned(),
    ]);
    if signed != expected {
        return Err("helper package has an unexpected signed member set".to_owned());
    }
    Ok(())
}

fn has_pinned_signature(status: &[u8]) -> bool {
    String::from_utf8_lossy(status).lines().any(|line| {
        line.starts_with("[GNUPG:] VALIDSIG ")
            && line.split_whitespace().nth(2) == Some(PINNED_SIGNING_FINGERPRINT)
    })
}

fn verify_deb_signature(path: &Path) -> AppResult<()> {
    let members = read_deb_members(path)?;
    let signature = members
        .get("_gpgbuilder")
        .ok_or_else(|| "helper package has no builder signature".to_owned())?;
    let flatpak = flatpak();
    let gpg = host_gpg(flatpak)?;
    let temporary_root = path
        .parent()
        .ok_or_else(|| "helper package has no parent directory".to_owned())?;
    let home = unique_directory(temporary_root, "clamui-gpg")?;
    let signature_path = home.join("builder.asc");
    let key_path = home.join("clamui-signing-key.asc");
    let outcome = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&signature_path)
            .map_err(|error| format!("cannot create signature file: {error}"))?;
        file.write_all(signature)
            .map_err(|error| format!("cannot write signature file: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot sync signature file: {error}"))?;
        let mut key_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&key_path)
            .map_err(|error| format!("cannot create pinned signing key file: {error}"))?;
        key_file
            .write_all(PINNED_SIGNING_KEY)
            .map_err(|error| format!("cannot write pinned signing key: {error}"))?;
        key_file
            .sync_all()
            .map_err(|error| format!("cannot sync pinned signing key: {error}"))?;
        let home_text = home.to_string_lossy().into_owned();
        let signature_text = signature_path.to_string_lossy().into_owned();
        let key_text = key_path.to_string_lossy().into_owned();
        let (import_status, _, _) = host_bounded_output_in_environment(
            &gpg,
            &[
                "--batch",
                "--no-options",
                "--homedir",
                &home_text,
                "--import",
                &key_text,
            ],
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
            flatpak,
        )?;
        if !import_status.success() {
            return Err("cannot import ClamUI signing key".to_owned());
        }
        let (verify_status, verified_stdout, verified_stderr) = host_bounded_output_in_environment(
            &gpg,
            &[
                "--batch",
                "--no-options",
                "--homedir",
                &home_text,
                "--status-fd=2",
                "--decrypt",
                &signature_text,
            ],
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
            flatpak,
        )?;
        if !verify_status.success() {
            return Err("helper package signature is invalid".to_owned());
        }
        if !has_pinned_signature(&verified_stderr) {
            return Err("helper package signature uses an unexpected signing key".to_owned());
        }
        signed_members_match(&String::from_utf8_lossy(&verified_stdout), &members)
    })();
    let _ = fs::remove_dir_all(home);
    outcome
}

fn write_pinned_signing_key(path: &Path) -> AppResult<()> {
    let mut key_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|error| format!("cannot create pinned signing key file: {error}"))?;
    key_file
        .write_all(PINNED_SIGNING_KEY)
        .map_err(|error| format!("cannot write pinned signing key: {error}"))?;
    key_file
        .sync_all()
        .map_err(|error| format!("cannot sync pinned signing key: {error}"))
}

fn host_gpg(flatpak: bool) -> AppResult<String> {
    trusted_tool_in_environment(&GPG_CANDIDATES, flatpak)
        .map_err(|_| "GnuPG is unavailable for helper signature verification".to_owned())
}

fn verify_pinned_key_material(gpg: &str, key_path: &Path, flatpak: bool) -> AppResult<()> {
    let home = key_path
        .parent()
        .ok_or_else(|| "compiled signing key has no private keyring parent".to_owned())?
        .to_string_lossy()
        .into_owned();
    let key_text = key_path.to_string_lossy().into_owned();
    let (status, output, _) = host_bounded_output_in_environment(
        gpg,
        &[
            "--batch",
            "--no-options",
            "--homedir",
            &home,
            "--with-colons",
            "--import-options",
            "show-only",
            "--dry-run",
            "--import",
            &key_text,
        ],
        MAX_HELPER_METADATA_BYTES,
        Duration::from_secs(30),
        flatpak,
    )?;
    let decoded = String::from_utf8_lossy(&output);
    let mut primary = None;
    let mut public_keys = 0usize;
    let mut awaiting_primary_fingerprint = false;
    for line in decoded.lines() {
        let fields: Vec<_> = line.split(':').collect();
        match fields.first().copied() {
            Some("pub") => {
                public_keys += 1;
                awaiting_primary_fingerprint = true;
            }
            Some("fpr") if awaiting_primary_fingerprint => {
                primary = fields.get(9).copied();
                awaiting_primary_fingerprint = false;
            }
            _ => {}
        }
    }
    if !status.success() || public_keys != 1 || primary != Some(PINNED_SIGNING_FINGERPRINT) {
        return Err(
            "compiled ClamUI signing key does not have the pinned primary fingerprint".to_owned(),
        );
    }
    Ok(())
}

fn verify_detached_signature(package: &Path, signature: &Path) -> AppResult<()> {
    let flatpak = flatpak();
    let gpg = host_gpg(flatpak)?;
    let temporary_root = package
        .parent()
        .ok_or_else(|| "helper package has no parent directory".to_owned())?;
    let home = unique_directory(temporary_root, "clamui-package-gpg")?;
    let key_path = home.join("clamui-signing-key.asc");
    let outcome = (|| -> AppResult<()> {
        write_pinned_signing_key(&key_path)?;
        verify_pinned_key_material(&gpg, &key_path, flatpak)?;
        let home_text = home.to_string_lossy().into_owned();
        let key_text = key_path.to_string_lossy().into_owned();
        let signature_text = signature.to_string_lossy().into_owned();
        let package_text = package.to_string_lossy().into_owned();
        let (import_status, _, _) = host_bounded_output_in_environment(
            &gpg,
            &[
                "--batch",
                "--no-options",
                "--homedir",
                &home_text,
                "--import",
                &key_text,
            ],
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
            flatpak,
        )?;
        if !import_status.success() {
            return Err("cannot import ClamUI signing key".to_owned());
        }
        let (verify_status, _, verified_stderr) = host_bounded_output_in_environment(
            &gpg,
            &[
                "--batch",
                "--no-options",
                "--homedir",
                &home_text,
                "--status-fd=2",
                "--verify",
                &signature_text,
                &package_text,
            ],
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
            flatpak,
        )?;
        if !verify_status.success() {
            return Err("helper package detached signature is invalid".to_owned());
        }
        if !has_pinned_signature(&verified_stderr) {
            return Err(
                "helper package detached signature uses an unexpected signing key".to_owned(),
            );
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(home);
    outcome
}

fn verify_rpm_embedded_signature(package: &Path) -> AppResult<()> {
    let temporary_root = package
        .parent()
        .ok_or_else(|| "helper RPM has no parent directory".to_owned())?;
    let database = unique_directory(temporary_root, "clamui-rpmdb")?;
    let key_path = database.join("clamui-signing-key.asc");
    let outcome = (|| -> AppResult<()> {
        write_pinned_signing_key(&key_path)?;
        let database_text = database.to_string_lossy().into_owned();
        let key_text = key_path.to_string_lossy().into_owned();
        let package_text = package.to_string_lossy().into_owned();
        let options = [
            "--dbpath",
            &database_text,
            "--define",
            "_keyring rpmdb",
            "--define",
            "_pkgverify_level all",
        ];
        let mut import = options.to_vec();
        import.extend(["--import", &key_text]);
        let (import_status, _, _) = host_bounded_output(
            "/usr/bin/rpmkeys",
            &import,
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
        )?;
        if !import_status.success() {
            return Err(
                "cannot import the pinned signing key into the private RPM keyring".to_owned(),
            );
        }
        let mut check = options.to_vec();
        check.extend(["--checksig", "--", &package_text]);
        let (check_status, _, _) = host_bounded_output(
            "/usr/bin/rpmkeys",
            &check,
            MAX_HELPER_METADATA_BYTES,
            Duration::from_secs(30),
        )?;
        if !check_status.success() {
            return Err("helper RPM embedded signature or digest is invalid".to_owned());
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(database);
    outcome
}

/// Core binary entry point for `/usr/bin/clamui-apply-preferences`.
/// Exit values preserve the installed Python helper's v4 contract.
/// Root writes ClamAV files only on an identified host other than NixOS. On
/// NixOS the next system activation would undo the change, because
/// services.clamav in the NixOS configuration owns these files. Without a
/// readable os-release the helper cannot tell, so it refuses as well.
fn config_writes_allowed_on(host: crate::host::HostOs) -> AppResult<()> {
    match host {
        crate::host::HostOs::Other => Ok(()),
        crate::host::HostOs::NixOs => {
            Err("NixOS manages the ClamAV configuration declaratively".to_owned())
        }
        crate::host::HostOs::Unknown => Err(
            "cannot identify the host system from os-release; refusing to change the ClamAV configuration"
                .to_owned(),
        ),
    }
}

/// True when the path is one of the ClamAV configuration files the helper
/// may write. On NixOS exactly these come from services.clamav.
pub(crate) fn is_clamav_config_destination(path: &Path) -> bool {
    allowlisted_destination(path).is_ok()
}

/// The GUI and the helper must come from the same protocol version. A Nix
/// build ships both in one derivation; other packages can drift, and then the
/// helper refuses the request before touching anything.
fn protocol_argument_matches(argument: Option<&str>) -> bool {
    argument.is_some_and(|argument| argument == format!("--protocol={PROTOCOL_VERSION}"))
}

pub fn run_helper(args: &[String]) -> i32 {
    let uid = match parse_pkexec_uid() {
        Ok(uid) => uid,
        Err(error) => {
            eprintln!("Error: {error}");
            return 3;
        }
    };
    if !protocol_argument_matches(args.first().map(String::as_str)) {
        eprintln!("Error: missing --protocol=4");
        return 4;
    }
    let rest = &args[1..];
    let result = match rest.first().map(String::as_str) {
        Some("--read-config") if rest.len() == 2 => read_allowlisted_config(Path::new(&rest[1]))
            .and_then(|content| {
                io::stdout()
                    .write_all(&content)
                    .map_err(|error| format!("cannot write configuration: {error}"))
            }),
        Some("--read-config") => Err("expected exactly one configuration path to read".to_owned()),
        _ => run_config_helper(rest, uid),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Error: {error}");
            if rest.first().map(String::as_str) == Some("--read-config") && rest.len() != 2
                || (rest.first().map(String::as_str) != Some("--read-config")
                    && (rest.is_empty() || !rest.len().is_multiple_of(2)))
            {
                2
            } else {
                1
            }
        }
    }
}

fn installed_deb_version_matches(expected: &str, installed: &str) -> bool {
    if installed == expected {
        return true;
    }
    let Some(revision) = installed
        .strip_prefix(expected)
        .and_then(|suffix| suffix.strip_prefix('-'))
    else {
        return false;
    };
    let mut bytes = revision.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_digit())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'~'))
}

#[derive(Default)]
struct InstalledPackageCheck {
    matches: bool,
    mismatched_version: Option<String>,
    /// The helper belongs to the distribution's `clamui` package, which only
    /// the package manager may update.
    from_app_package: bool,
}

fn reported_package_version(version: &str) -> bool {
    version.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-' | b'~' | b':')
        })
}

fn installed_deb_package_check(fields: &[&str], host_architecture: &str) -> InstalledPackageCheck {
    let ["ii ", version, architecture] = fields else {
        return InstalledPackageCheck::default();
    };
    if *architecture != host_architecture && *architecture != "all" {
        return InstalledPackageCheck::default();
    }
    let matches = installed_deb_version_matches(env!("CARGO_PKG_VERSION"), version);
    InstalledPackageCheck {
        matches,
        mismatched_version: (!matches && reported_package_version(version))
            .then(|| (*version).to_owned()),
        from_app_package: false,
    }
}

fn installed_rpm_package_check(fields: &[&str], host_architecture: &str) -> InstalledPackageCheck {
    let [HELPER_PACKAGE, epoch, version, release, architecture] = fields else {
        return InstalledPackageCheck::default();
    };
    if *architecture != host_architecture {
        return InstalledPackageCheck::default();
    }
    let matches = rpm_package_identity_matches(fields, host_architecture);
    let mismatched_version = (!matches
        && !epoch.is_empty()
        && epoch.bytes().all(|byte| byte.is_ascii_digit())
        && reported_package_version(version)
        && reported_package_version(release))
    .then(|| {
        if *epoch == "0" {
            format!("{version}-{release}")
        } else {
            format!("{epoch}:{version}-{release}")
        }
    });
    InstalledPackageCheck {
        matches,
        mismatched_version,
        from_app_package: false,
    }
}

/// Compares the pacman package that owns the helper with this build. Arch
/// Linux ships the helper inside its own `clamui` package, and any package
/// release (`-2`, `-1.1`) of the same version is the same helper.
fn installed_arch_package_check(package: &str, query: &str) -> AppResult<InstalledPackageCheck> {
    // An unreadable answer must stay an error: a default result would lose
    // the known owner and could offer to replace the distribution package.
    let (version, installed) = query
        .trim_end()
        .split_once(' ')
        .filter(|(name, installed)| *name == package && reported_package_version(installed))
        .and_then(|(_, installed)| {
            let (version, release) = installed.rsplit_once('-')?;
            release
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some((version, installed))
        })
        .ok_or_else(|| "pacman returned an invalid package version".to_owned())?;
    let matches = version == app_version();
    Ok(InstalledPackageCheck {
        matches,
        mismatched_version: (!matches).then(|| installed.to_owned()),
        from_app_package: package == ARCH_APP_PACKAGE,
    })
}

/// The distribution package contains the same files, so the helper package is
/// never offered next to it, even when its helper is missing. pacman also
/// answers for packages that provide `clamui`.
fn arch_app_package_absent() -> AppResult<bool> {
    let output = host_command("/usr/bin/pacman", &["-Q", "--", ARCH_APP_PACKAGE])?;
    match output.status.code() {
        Some(1) => Ok(true),
        Some(0) => Ok(false),
        _ => Err("cannot determine whether the clamui package is installed".to_owned()),
    }
}

/// A helper from a source install or a third-party package has no version to
/// compare, so it is an error here and keeps the status of an unverifiable
/// helper.
fn query_arch_helper_package() -> AppResult<InstalledPackageCheck> {
    let owner = host_command("/usr/bin/pacman", &["-Qqo", "--", HELPER_PATH])?;
    let owner_name = String::from_utf8_lossy(&owner.stdout).trim().to_owned();
    if !owner.status.success() || ![HELPER_PACKAGE, ARCH_APP_PACKAGE].contains(&owner_name.as_str())
    {
        return Err("no known pacman package owns the privileged helper".to_owned());
    }
    let installed = host_command("/usr/bin/pacman", &["-Q", "--", &owner_name])?;
    if !installed.status.success() {
        return Err("cannot read the installed privileged-helper package version".to_owned());
    }
    installed_arch_package_check(&owner_name, &String::from_utf8_lossy(&installed.stdout))
}

fn installed_backend_package_check(
    backend: HelperBackend,
    host_architecture: &str,
) -> AppResult<InstalledPackageCheck> {
    type Check = fn(&[&str], &str) -> InstalledPackageCheck;
    let (program, args, check): (_, &[&str], Check) = match backend {
        HelperBackend::Debian => (
            "/usr/bin/dpkg-query",
            &[
                "--show",
                "--showformat=${db:Status-Abbrev}\n${Version}\n${Architecture}\n",
                HELPER_PACKAGE,
            ],
            installed_deb_package_check,
        ),
        HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => (
            "/usr/bin/rpm",
            &[
                "--query",
                "--queryformat",
                "%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",
                HELPER_PACKAGE,
            ],
            installed_rpm_package_check,
        ),
        HelperBackend::Arch => return query_arch_helper_package(),
    };
    let output = host_command(program, args)?;
    if !output.status.success() {
        return Ok(InstalledPackageCheck::default());
    }
    let decoded = String::from_utf8_lossy(&output.stdout);
    let fields: Vec<_> = decoded.lines().collect();
    Ok(check(&fields, host_architecture))
}

fn atomic_deployments_ready(deployments: &[Value]) -> bool {
    deployments
        .first()
        .and_then(|deployment| deployment.get("booted"))
        .and_then(Value::as_bool)
        == Some(true)
        && !deployments.iter().any(|deployment| {
            deployment.get("staged").and_then(Value::as_bool) == Some(true)
                || deployment
                    .get("pending-base-checksum")
                    .and_then(Value::as_str)
                    .is_some_and(|checksum| !checksum.is_empty())
        })
}

fn atomic_host_ready() -> AppResult<bool> {
    let (status, stdout, _) = host_bounded_output(
        "/usr/bin/rpm-ostree",
        &["status", "--json", "--pending-exit-77"],
        MAX_HELPER_METADATA_BYTES,
        Duration::from_secs(30),
    )?;
    if status.code() == Some(77) {
        return Ok(false);
    }
    if !status.success() {
        return Err("cannot inspect rpm-ostree deployment state".to_owned());
    }
    let deployment_status: Value = serde_json::from_slice(&stdout)
        .map_err(|_| "rpm-ostree returned invalid deployment status".to_owned())?;
    let deployments = deployment_status
        .get("deployments")
        .and_then(Value::as_array)
        .ok_or_else(|| "rpm-ostree returned invalid deployment status".to_owned())?;
    Ok(atomic_deployments_ready(deployments))
}

fn atomic_helper_package_absent() -> AppResult<bool> {
    let output = host_command("/usr/bin/rpm", &["--query", HELPER_PACKAGE])?;
    match output.status.code() {
        Some(1) => Ok(true),
        Some(0) => Ok(false),
        _ => Err("cannot determine whether the Atomic helper package is installed".to_owned()),
    }
}

fn helper_backend_available(backend: HelperBackend) -> bool {
    backend_available(backend)
        && (backend != HelperBackend::Arch
            || (backend_architecture(backend).is_ok()
                && arch_app_package_absent().is_ok_and(|absent| absent)))
        && (backend != HelperBackend::FedoraAtomic
            || (atomic_host_ready().is_ok_and(|ready| ready)
                && atomic_helper_package_absent().is_ok_and(|absent| absent)))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CanonicalHelperState {
    Missing,
    Untrusted,
}

fn missing_native_helper_state() -> CanonicalHelperState {
    match root_owned_regular_trust(Path::new(HELPER_PATH), true) {
        Err(RootOwnedRegularError::Missing) => CanonicalHelperState::Missing,
        Ok(()) | Err(RootOwnedRegularError::Untrusted) => CanonicalHelperState::Untrusted,
    }
}

fn helper_install_policy(
    flatpak_host: bool,
    backend: Option<HelperBackend>,
    state: CanonicalHelperState,
) -> bool {
    backend.is_some() && (flatpak_host || state == CanonicalHelperState::Missing)
}

fn helper_installable(
    flatpak_host: bool,
    backend: Option<HelperBackend>,
    state: CanonicalHelperState,
) -> bool {
    // A build with its own helper path never uses a packaged FHS helper.
    !HELPER_PATH_OVERRIDDEN
        && helper_install_policy(flatpak_host, backend, state)
        && backend.is_some_and(helper_backend_available)
}

fn unavailable_helper_status(
    version: String,
    state: CanonicalHelperState,
    detail: String,
) -> PrivilegedHelperStatus {
    PrivilegedHelperStatus {
        state: if state == CanonicalHelperState::Missing {
            "unsupported".to_owned()
        } else {
            "untrusted".to_owned()
        },
        package_name: HELPER_PACKAGE.to_owned(),
        version,
        mismatched_installed_version: None,
        detail: Some(detail),
        installed: false,
        installable: false,
        needs_onboarding: true,
    }
}

fn installed_helper_status(version: String) -> PrivilegedHelperStatus {
    PrivilegedHelperStatus {
        state: "installed".to_owned(),
        package_name: HELPER_PACKAGE.to_owned(),
        version,
        mismatched_installed_version: None,
        detail: None,
        installed: true,
        installable: false,
        needs_onboarding: false,
    }
}

fn trusted_helper_status(
    version: String,
    flatpak_host: bool,
    backend_installable: bool,
    package_check: AppResult<InstalledPackageCheck>,
) -> PrivilegedHelperStatus {
    match package_check {
        Ok(check) if check.matches => installed_helper_status(version),
        Ok(check) if flatpak_host && backend_installable => PrivilegedHelperStatus {
            state: "installable".to_owned(),
            package_name: HELPER_PACKAGE.to_owned(),
            version,
            mismatched_installed_version: check.mismatched_version,
            detail: None,
            installed: false,
            installable: true,
            needs_onboarding: true,
        },
        Ok(check) => PrivilegedHelperStatus {
            state: "outdated".to_owned(),
            package_name: HELPER_PACKAGE.to_owned(),
            version,
            mismatched_installed_version: check.mismatched_version,
            detail: Some(
                "The host helper package version does not match this ClamUI version.".to_owned(),
            ),
            installed: false,
            installable: false,
            needs_onboarding: true,
        },
        Err(_) if !flatpak_host => installed_helper_status(version),
        Err(_) => PrivilegedHelperStatus {
            state: "unsupported".to_owned(),
            package_name: HELPER_PACKAGE.to_owned(),
            version,
            mismatched_installed_version: None,
            detail: Some(
                "The host helper was found, but its installed package version could not be verified."
                    .to_owned(),
            ),
            installed: false,
            installable: false,
            needs_onboarding: true,
        },
    }
}

/// NixOS gets neither an install offer nor onboarding: the ClamUI NixOS module
/// provides the helper, and services.clamav owns the configuration it would
/// write. This also covers the Flatpak, which cannot see a Nix store helper.
fn nixos_helper_status(version: String) -> PrivilegedHelperStatus {
    PrivilegedHelperStatus {
        state: "nixos".to_owned(),
        package_name: HELPER_PACKAGE.to_owned(),
        version,
        mismatched_installed_version: None,
        detail: Some(
            "On NixOS, services.clamav in the system configuration manages the ClamAV settings, and the ClamUI NixOS module (programs.clamui.enable) provides the privileged helper.".to_owned(),
        ),
        installed: false,
        installable: false,
        needs_onboarding: false,
    }
}

pub fn status() -> PrivilegedHelperStatus {
    let version = app_version();
    let flatpak_host = flatpak();
    let backend = helper_backend();
    match trusted_helper_path() {
        Ok(_) => {
            let package_check = backend
                .filter(|backend| backend_available(*backend))
                .ok_or_else(|| "the host package manager is unavailable".to_owned())
                .and_then(|backend| {
                    backend_architecture(backend).and_then(|architecture| {
                        installed_backend_package_check(backend, &architecture)
                    })
                });
            let backend_installable = flatpak_host
                && package_check
                    .as_ref()
                    .is_ok_and(|check| !check.matches && !check.from_app_package)
                && backend.is_some_and(helper_backend_available);
            trusted_helper_status(version, flatpak_host, backend_installable, package_check)
        }
        Err(_) if crate::host::nixos_host() => nixos_helper_status(version),
        Err(detail) => {
            let state = if flatpak_host {
                CanonicalHelperState::Missing
            } else {
                missing_native_helper_state()
            };
            if HELPER_PATH_OVERRIDDEN {
                // Only the build-time helper counts; package diagnostics
                // would hide why it was rejected.
                unavailable_helper_status(version, state, detail)
            } else if helper_installable(flatpak_host, backend, state) {
                PrivilegedHelperStatus {
                    state: "installable".to_owned(),
                    package_name: HELPER_PACKAGE.to_owned(),
                    version,
                    mismatched_installed_version: None,
                    detail: None,
                    installed: false,
                    installable: true,
                    needs_onboarding: true,
                }
            } else if backend == Some(HelperBackend::FedoraAtomic)
                && !atomic_host_ready().is_ok_and(|ready| ready)
            {
                unavailable_helper_status(
                    version,
                    state,
                    "The Atomic host has pending deployment changes or cannot be inspected. Complete or repair them manually before installing the privileged helper.".to_owned(),
                )
            } else if backend == Some(HelperBackend::FedoraAtomic)
                && atomic_helper_package_absent().is_ok_and(|absent| !absent)
            {
                unavailable_helper_status(
                    version,
                    state,
                    "The Atomic host already has a privileged-helper RPM. Repair or upgrade it manually; ClamUI only performs new add-only live installations.".to_owned(),
                )
            } else if backend == Some(HelperBackend::Arch)
                && state == CanonicalHelperState::Missing
                && arch_app_package_absent().is_ok_and(|absent| !absent)
            {
                unavailable_helper_status(
                    version,
                    state,
                    "The clamui package is installed, but its privileged helper is missing. Reinstall the package with pacman.".to_owned(),
                )
            } else if backend.is_none() && state == CanonicalHelperState::Missing {
                unavailable_helper_status(
                    version,
                    state,
                    "Automatic privileged-helper installation is currently supported only on Debian, Fedora, and Arch Linux hosts.".to_owned(),
                )
            } else {
                unavailable_helper_status(version, state, detail)
            }
        }
    }
}

fn download_bounded(url: &str, destination: &Path, limit: usize) -> AppResult<()> {
    let result = (|| -> AppResult<()> {
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| format!("cannot configure helper download: {error}"))?;
        let mut response = client
            .get(url)
            .header(
                reqwest::header::USER_AGENT,
                concat!("ClamUI/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .map_err(|error| format!("cannot download helper package: {error}"))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(destination)
            .map_err(|error| format!("cannot create download destination: {error}"))?;
        let mut remaining = limit;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let bytes = response
                .read(&mut buffer)
                .map_err(|error| format!("cannot read helper download: {error}"))?;
            if bytes == 0 {
                break;
            }
            if bytes > remaining {
                return Err("helper download exceeds its verified bound".to_owned());
            }
            file.write_all(&buffer[..bytes])
                .map_err(|error| format!("cannot save helper download: {error}"))?;
            remaining -= bytes;
        }
        file.sync_all()
            .map_err(|error| format!("cannot sync helper download: {error}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(destination);
    }
    result
}

#[derive(Debug)]
struct HelperSignature {
    size: u64,
    digest: String,
    url: String,
}

#[derive(Debug)]
struct HelperAsset {
    size: u64,
    digest: String,
    url: String,
    architecture: String,
    signature: Option<HelperSignature>,
}

fn unique_asset_named<'a>(assets: &'a [Value], name: &str) -> AppResult<Option<&'a Value>> {
    let mut matched = assets
        .iter()
        .filter(|asset| asset.get("name").and_then(Value::as_str) == Some(name));
    let first = matched.next();
    if matched.next().is_some() {
        return Err("release metadata has ambiguous matching helper assets".to_owned());
    }
    Ok(first)
}

fn release_asset_metadata(
    asset: &Value,
    expected_name: &str,
    max_size: u64,
    content_types: &[&str],
) -> AppResult<(u64, String, String)> {
    let expected_url = format!(
        "https://github.com/linx-systems/clamui/releases/download/v{}/{expected_name}",
        app_version()
    );
    let size = asset
        .get("size")
        .and_then(Value::as_u64)
        .filter(|size| *size > 0 && *size <= max_size)
        .ok_or_else(|| "matching helper asset has invalid size".to_owned())?;
    if asset.get("state").and_then(Value::as_str) != Some("uploaded")
        || !content_types.contains(
            &asset
                .get("content_type")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
        || asset.get("browser_download_url").and_then(Value::as_str) != Some(expected_url.as_str())
    {
        return Err("matching helper asset metadata is invalid".to_owned());
    }
    let digest = asset
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| hex_digest(digest))
        .ok_or_else(|| "matching helper asset has no SHA-256 digest".to_owned())?
        .to_owned();
    Ok((size, digest, expected_url))
}

fn rpm_asset_name(version: &str, architecture: &str) -> String {
    format!("{HELPER_PACKAGE}-{version}-1.{architecture}.rpm")
}

fn arch_asset_name(version: &str, architecture: &str) -> String {
    format!("{HELPER_PACKAGE}-{version}-1-{architecture}.pkg.tar.zst")
}

fn helper_asset_name(backend: HelperBackend, version: &str, architecture: &str) -> String {
    match backend {
        HelperBackend::Debian => format!("{HELPER_PACKAGE}_{version}_{architecture}.deb"),
        HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => {
            rpm_asset_name(version, architecture)
        }
        HelperBackend::Arch => arch_asset_name(version, architecture),
    }
}

fn valid_release_asset(
    asset: &Value,
    backend: HelperBackend,
    architecture: &str,
) -> AppResult<HelperAsset> {
    let version = app_version();
    let expected_name = helper_asset_name(backend, &version, architecture);
    let content_types = match backend {
        HelperBackend::Debian => &["application/x-debian-package"][..],
        HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => &[
            "application/x-rpm",
            "application/x-redhat-package-manager",
            "application/octet-stream",
        ][..],
        HelperBackend::Arch => &[
            "application/zstd",
            "application/x-zstd",
            "application/octet-stream",
        ][..],
    };
    let (size, digest, url) = release_asset_metadata(
        asset,
        &expected_name,
        MAX_HELPER_PACKAGE_BYTES,
        content_types,
    )?;
    Ok(HelperAsset {
        size,
        digest,
        url,
        architecture: architecture.to_owned(),
        signature: None,
    })
}

fn select_release_asset(
    release: &Value,
    backend: HelperBackend,
    host_architecture: &str,
) -> AppResult<HelperAsset> {
    let version = app_version();
    if release.get("tag_name").and_then(Value::as_str) != Some(&format!("v{version}"))
        || release.get("draft").and_then(Value::as_bool) != Some(false)
        || release.get("prerelease").and_then(Value::as_bool) != Some(false)
        || release
            .get("published_at")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .is_none()
    {
        return Err("release metadata does not describe the exact published version".to_owned());
    }
    let assets = release
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "release metadata has no assets".to_owned())?;
    let exact_name = helper_asset_name(backend, &version, host_architecture);
    if let Some(asset) = unique_asset_named(assets, &exact_name)? {
        let mut selected = valid_release_asset(asset, backend, host_architecture)?;
        if backend.detached_signature() {
            let signature_name = format!("{exact_name}.asc");
            let signature_asset = unique_asset_named(assets, &signature_name)?
                .ok_or_else(|| "release metadata has no detached package signature".to_owned())?;
            let (size, digest, url) = release_asset_metadata(
                signature_asset,
                &signature_name,
                MAX_HELPER_METADATA_BYTES as u64,
                &[
                    "application/pgp-signature",
                    "application/pgp-keys",
                    "application/octet-stream",
                ],
            )?;
            selected.signature = Some(HelperSignature { size, digest, url });
        }
        return Ok(selected);
    }
    if backend != HelperBackend::Debian {
        return Err("release metadata has no exact helper asset".to_owned());
    }
    let all_name = format!("{HELPER_PACKAGE}_{version}_all.deb");
    let asset = unique_asset_named(assets, &all_name)?
        .ok_or_else(|| "release metadata has no compatible helper asset".to_owned())?;
    valid_release_asset(asset, backend, "all")
}

fn release_asset(backend: HelperBackend) -> AppResult<HelperAsset> {
    let version = app_version();
    let release =
        format!("https://api.github.com/repos/linx-systems/clamui/releases/tags/v{version}");
    let directory = unique_directory(&env::temp_dir(), "clamui-release")?;
    let temp = directory.join("release.json");
    let result = (|| -> AppResult<HelperAsset> {
        download_bounded(&release, &temp, MAX_HELPER_METADATA_BYTES)?;
        let metadata =
            fs::read(&temp).map_err(|error| format!("cannot read release metadata: {error}"))?;
        let release: Value = serde_json::from_slice(&metadata)
            .map_err(|_| "release metadata is not valid JSON".to_owned())?;
        let architecture = backend_architecture(backend)?;
        select_release_asset(&release, backend, &architecture)
    })();
    let _ = fs::remove_dir_all(directory);
    result
}

fn first_install_command(backend: HelperBackend) -> Command {
    let mut command = if flatpak() {
        let mut command = Command::new("flatpak-spawn");
        command.args(["--host", crate::host_probe::PKEXEC_PATH]);
        command
    } else {
        Command::new(crate::host_probe::PKEXEC_PATH)
    };
    let script = match backend {
        HelperBackend::Debian => FIRST_INSTALL_SCRIPT,
        HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => FIRST_RPM_INSTALL_SCRIPT,
        HelperBackend::Arch => FIRST_ARCH_INSTALL_SCRIPT,
    };
    command.args(["/bin/sh", "-c", script, "clamui-first-install"]);
    command
}

fn download_verified_asset(
    url: &str,
    destination: &Path,
    size: u64,
    digest: &str,
) -> AppResult<()> {
    download_bounded(url, destination, size as usize)?;
    if fs::metadata(destination)
        .map_err(|error| format!("cannot inspect helper package: {error}"))?
        .len()
        != size
        || sha256_file(destination)? != digest
    {
        return Err("downloaded helper package did not pass digest verification".to_owned());
    }
    Ok(())
}

fn install_matching_helper() -> AppResult<PrivilegedHelperStatus> {
    let current = status();
    if current.installed {
        return Ok(current);
    }
    if !current.installable {
        return Err(current.detail.unwrap_or_else(|| {
            "the privileged helper cannot be installed automatically here".to_owned()
        }));
    }
    let backend = helper_backend()
        .filter(|backend| helper_backend_available(*backend))
        .ok_or_else(|| "the selected helper installer is unavailable".to_owned())?;
    let asset = release_asset(backend)?;
    let uid = current_uid();
    let root = helper_download_root_for_uid(uid)?;
    private_directory(&root, uid)?;
    let directory = unique_directory(&root, "install")?;
    let package = directory.join(format!("helper.{}", backend.package_extension()));
    let signature = directory.join(format!("helper.{}.asc", backend.package_extension()));
    let result = (|| -> AppResult<PrivilegedHelperStatus> {
        download_verified_asset(&asset.url, &package, asset.size, &asset.digest)?;
        if let Some(signature_asset) = asset.signature.as_ref() {
            download_verified_asset(
                &signature_asset.url,
                &signature,
                signature_asset.size,
                &signature_asset.digest,
            )?;
        }
        match backend {
            HelperBackend::Debian => {
                verify_deb_identity(&package, &asset.architecture)?;
                verify_deb_signature(&package)?;
            }
            HelperBackend::FedoraDnf | HelperBackend::FedoraAtomic => {
                verify_rpm_identity(&package, &asset.architecture)?;
                verify_detached_signature(&package, &signature)?;
                verify_rpm_embedded_signature(&package)?;
            }
            HelperBackend::Arch => {
                verify_detached_signature(&package, &signature)?;
                verify_arch_identity(&package, &asset.architecture)?;
            }
        }
        // v4 helpers intentionally know only config reads/writes. Every
        // first-install and version-mismatch package upgrade therefore uses
        // the same fixed, authenticated bootstrap rather than inventing an
        // incompatible helper subprotocol.
        let mut command = first_install_command(backend);
        command
            .arg(&package)
            .arg(asset.size.to_string())
            .arg(&asset.digest)
            .arg(app_version())
            .arg(&asset.architecture);
        if let Some(signature_asset) = asset.signature.as_ref() {
            command
                .arg(&signature)
                .arg(signature_asset.size.to_string())
                .arg(&signature_asset.digest)
                .arg(backend.root_installer());
        }
        let output = command
            .output()
            .map_err(|error| format!("cannot launch root package installer: {error}"))?;
        if !output.status.success() {
            return Err(helper_failure(
                output.status.code(),
                &output.stderr,
                "installing the privileged helper",
            ));
        }
        let checked = status();
        if !checked.installed {
            return Err("the privileged helper was installed but cannot be verified".to_owned());
        }
        Ok(checked)
    })();
    let _ = fs::remove_dir_all(directory);
    result
}

/// The status plus the helper path of this build, which the repair dialog shows.
fn status_value(status: PrivilegedHelperStatus) -> AppResult<Value> {
    let mut value = serde_json::to_value(status).map_err(|error| error.to_string())?;
    if let Value::Object(object) = &mut value {
        object.insert("helper_path".to_owned(), Value::from(HELPER_PATH));
    }
    Ok(value)
}

pub fn dispatch(ctx: &Context, action: &str, _args: Value) -> AppResult<Value> {
    match action {
        "status" => status_value(status()),
        "install" => {
            let status = install_matching_helper().map_err(|error| {
                format!(
                    "{}: {error}",
                    crate::i18n::translate(
                        ctx,
                        // Translators: "privileged-helper" identifies the ClamUI helper component.
                        "The privileged-helper installation failed. Try again or install it manually.",
                    )
                )
            })?;
            status_value(status)
        }
        _ => Err(format!("unknown privileged action: {action}")),
    }
}

#[cfg(test)]
mod rpm_bootstrap_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::process::Command;
    use tempfile::TempDir;

    #[test]
    #[ignore = "requires a built signed helper RPM and Fedora rpm/gpg tools"]
    fn rpm_bootstrap_rejects_invalid_signature() {
        let uid = current_uid();
        assert_ne!(uid, 0, "RPM bootstrap rejection test must run unprivileged");
        let built_rpm = env::var_os("CLAMUI_TEST_HELPER_RPM")
            .expect("CLAMUI_TEST_HELPER_RPM must identify the built helper RPM");
        let root = TempDir::new().expect("create private RPM bootstrap test directory");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
            .expect("secure RPM bootstrap test directory");
        let package = root.path().join("helper.rpm");
        fs::copy(&built_rpm, &package).expect("stage built helper RPM read-only");
        fs::set_permissions(&package, fs::Permissions::from_mode(0o600))
            .expect("secure staged helper RPM");
        let signature = root.path().join("helper.rpm.asc");
        fs::write(&signature, b"not a detached ClamUI helper RPM signature\n")
            .expect("write invalid detached signature");
        fs::set_permissions(&signature, fs::Permissions::from_mode(0o600))
            .expect("secure invalid detached signature");

        let package_metadata = fs::metadata(&package).expect("inspect staged helper RPM");
        let signature_metadata = fs::metadata(&signature).expect("inspect invalid signature");
        assert_eq!(
            package_metadata.uid(),
            uid,
            "staged RPM must be caller-owned"
        );
        assert_eq!(
            package_metadata.mode() & 0o777,
            0o600,
            "staged RPM must pass the root bootstrap mode gate"
        );
        assert_eq!(
            signature_metadata.uid(),
            uid,
            "invalid signature must be caller-owned"
        );
        assert_eq!(
            signature_metadata.mode() & 0o777,
            0o600,
            "invalid signature must pass the root bootstrap mode gate"
        );

        let architecture = rpm_architecture().expect("determine RPM architecture");
        verify_rpm_identity(&package, &architecture)
            .expect("CI-provided helper RPM must match this build identity");
        let package_size = package_metadata.len();
        let signature_size = signature_metadata.len();
        let package_digest = sha256_file(&package).expect("hash staged helper RPM");
        let signature_digest = sha256_file(&signature).expect("hash invalid signature");
        let status = Command::new("/bin/sh")
            .args(["-c", FIRST_RPM_INSTALL_SCRIPT, "clamui-rpm-bootstrap-test"])
            .arg(&package)
            .arg(package_size.to_string())
            .arg(&package_digest)
            .arg(app_version())
            .arg(&architecture)
            .arg(&signature)
            .arg(signature_size.to_string())
            .arg(&signature_digest)
            .arg("dnf")
            .env("PKEXEC_UID", uid.to_string())
            .status()
            .expect("run production RPM bootstrap transaction");
        assert_eq!(
            status.code(),
            Some(6),
            "an invalid detached signature must fail before RPM key import or installation"
        );
    }
}

#[cfg(test)]
mod arch_bootstrap_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    #[ignore = "requires a built helper package plus gpg and bsdtar"]
    fn arch_bootstrap_rejects_invalid_signature() {
        let uid = current_uid();
        assert_ne!(uid, 0, "bootstrap rejection test must run unprivileged");
        let built_package = env::var_os("CLAMUI_TEST_HELPER_PKG")
            .expect("CLAMUI_TEST_HELPER_PKG must identify the built helper package");
        let root = TempDir::new().expect("create private bootstrap test directory");
        let package = root.path().join("helper.pkg.tar.zst");
        fs::copy(&built_package, &package).expect("stage built helper package");
        let signature = root.path().join("helper.pkg.tar.zst.asc");
        fs::write(&signature, b"not a detached ClamUI signature\n")
            .expect("write invalid detached signature");
        for path in [&package, &signature] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .expect("secure staged download");
        }
        verify_arch_identity(&package, "x86_64")
            .expect("the built helper package must match this build identity");
        assert!(verify_detached_signature(&package, &signature).is_err());

        let run = |digest: &str| {
            Command::new("/bin/sh")
                .args([
                    "-c",
                    FIRST_ARCH_INSTALL_SCRIPT,
                    "clamui-arch-bootstrap-test",
                ])
                .arg(&package)
                .arg(fs::metadata(&package).unwrap().len().to_string())
                .arg(digest)
                .arg(app_version())
                .arg("x86_64")
                .arg(&signature)
                .arg(fs::metadata(&signature).unwrap().len().to_string())
                .arg(sha256_file(&signature).expect("hash invalid signature"))
                .arg(HelperBackend::Arch.root_installer())
                .env("PKEXEC_UID", uid.to_string())
                .status()
                .expect("run production bootstrap transaction")
                .code()
        };
        let digest = sha256_file(&package).expect("hash staged helper package");
        assert_eq!(
            run(&digest),
            Some(6),
            "an invalid detached signature must fail before pacman runs"
        );
        assert_eq!(run(&"0".repeat(64)), Some(4), "a changed package must fail");
    }
}

#[cfg(test)]
mod helper_install_policy_tests {
    use super::*;
    use serde_json::json;

    fn release(assets: Vec<Value>) -> Value {
        json!({
            "tag_name": format!("v{}", app_version()),
            "draft": false,
            "prerelease": false,
            "published_at": "2026-10-20T00:00:00Z",
            "assets": assets,
        })
    }

    fn asset(name: String, content_type: &str) -> Value {
        let version = app_version();
        json!({
            "name": name.clone(),
            "size": 10_446,
            "state": "uploaded",
            "content_type": content_type,
            "browser_download_url":
                format!("https://github.com/linx-systems/clamui/releases/download/v{version}/{}", name),
            "digest": format!("sha256:{}", "a".repeat(64)),
        })
    }

    fn deb_asset(architecture: &str) -> Value {
        asset(
            format!("{HELPER_PACKAGE}_{}_{architecture}.deb", app_version()),
            "application/x-debian-package",
        )
    }

    fn rpm_asset(architecture: &str) -> Value {
        asset(
            rpm_asset_name(&app_version(), architecture),
            "application/x-rpm",
        )
    }

    fn rpm_signature(architecture: &str) -> Value {
        asset(
            format!("{}.asc", rpm_asset_name(&app_version(), architecture)),
            "application/pgp-signature",
        )
    }

    #[test]
    fn automatic_install_policy_allows_only_supported_missing_or_flatpak_helpers() {
        for backend in [
            HelperBackend::Debian,
            HelperBackend::FedoraDnf,
            HelperBackend::FedoraAtomic,
            HelperBackend::Arch,
        ] {
            assert!(helper_install_policy(
                false,
                Some(backend),
                CanonicalHelperState::Missing
            ));
            assert!(helper_install_policy(
                true,
                Some(backend),
                CanonicalHelperState::Untrusted
            ));
            assert!(!helper_install_policy(
                false,
                Some(backend),
                CanonicalHelperState::Untrusted
            ));
        }
        assert!(!helper_install_policy(
            false,
            None,
            CanonicalHelperState::Missing
        ));
    }

    fn arch_asset() -> Value {
        asset(
            arch_asset_name(&app_version(), "x86_64"),
            "application/octet-stream",
        )
    }

    #[test]
    fn selects_arch_package_only_with_its_detached_signature() {
        let signature = asset(
            format!("{}.asc", arch_asset_name(&app_version(), "x86_64")),
            "application/pgp-signature",
        );
        let selected = select_release_asset(
            &release(vec![rpm_asset("x86_64"), arch_asset(), signature.clone()]),
            HelperBackend::Arch,
            "x86_64",
        )
        .expect("select the Arch Linux helper package");
        assert!(selected.url.ends_with("-1-x86_64.pkg.tar.zst"));
        assert!(selected
            .signature
            .expect("detached signature")
            .url
            .ends_with("-1-x86_64.pkg.tar.zst.asc"));

        assert!(
            select_release_asset(&release(vec![arch_asset()]), HelperBackend::Arch, "x86_64")
                .is_err()
        );
        assert!(select_release_asset(
            &release(vec![rpm_asset("x86_64"), signature]),
            HelperBackend::Arch,
            "x86_64"
        )
        .is_err());
    }

    #[test]
    fn arch_helper_package_is_x86_64_only() {
        assert_eq!(pacman_architecture("x86_64").as_deref(), Ok("x86_64"));
        assert!(pacman_architecture("aarch64").is_err());
    }

    #[test]
    fn arch_package_identity_requires_exact_name_version_and_architecture() {
        let version = app_version();
        let pkginfo = |name: &str, version: &str, architecture: &str| {
            format!(
                "# Generated by makepkg\npkgname = {name}\npkgbase = {name}\npkgver = {version}\npkgdesc = helper\narch = {architecture}\n"
            )
        };
        let matches = |info: &str| arch_package_identity_matches(info, "x86_64");
        let exact = pkginfo(HELPER_PACKAGE, &format!("{version}-1"), "x86_64");
        assert!(matches(&exact));
        assert!(!matches(&format!("{exact}pkgname = other\n")));
        assert!(!matches(&pkginfo(
            "clamui",
            &format!("{version}-1"),
            "x86_64"
        )));
        assert!(!matches(&pkginfo(
            HELPER_PACKAGE,
            &format!("{version}-2"),
            "x86_64"
        )));
        assert!(!matches(&pkginfo(
            HELPER_PACKAGE,
            &format!("{version}-1"),
            "any"
        )));
        assert!(!matches(""));
    }

    #[test]
    fn installed_arch_package_accepts_the_helper_and_the_distribution_package() {
        let version = app_version();
        for package in [HELPER_PACKAGE, ARCH_APP_PACKAGE] {
            for release in ["1", "2", "1.1"] {
                let check = installed_arch_package_check(
                    package,
                    &format!("{package} {version}-{release}\n"),
                )
                .expect("read the installed package version");
                assert!(check.matches, "{package} release {release}");
                assert!(check.mismatched_version.is_none());
            }
            let other = format!("{version}0-1");
            let check = installed_arch_package_check(package, &format!("{package} {other}\n"))
                .expect("read the installed package version");
            assert!(!check.matches);
            assert_eq!(check.mismatched_version.as_deref(), Some(other.as_str()));
            // Only the package manager may replace the distribution package.
            assert_eq!(check.from_app_package, package == ARCH_APP_PACKAGE);
        }
        for query in [
            "",
            "clamui",
            "clamui 0.6.2",
            "clamui 0.6.2-",
            "clamui 0.6.2-1.",
            "other 0.6.2-1",
            "clamui \u{1b}[1m-1",
        ] {
            // An error, not a mismatch: that could offer to replace the owner.
            assert!(
                installed_arch_package_check("clamui", query).is_err(),
                "{query:?}"
            );
        }
    }

    #[test]
    fn selects_exact_debian_asset_before_compatible_all_asset() {
        let selected = select_release_asset(
            &release(vec![deb_asset("all"), deb_asset("amd64")]),
            HelperBackend::Debian,
            "amd64",
        )
        .expect("select exact asset");

        assert_eq!(selected.architecture, "amd64");
        assert!(selected.url.ends_with("_amd64.deb"));
    }

    #[test]
    fn retains_debian_all_compatibility_when_exact_asset_is_absent() {
        let selected = select_release_asset(
            &release(vec![deb_asset("all")]),
            HelperBackend::Debian,
            "amd64",
        )
        .expect("select all asset");

        assert_eq!(selected.architecture, "all");
        assert!(selected.url.ends_with("_all.deb"));
    }

    #[test]
    fn rejects_invalid_preferred_debian_asset_without_falling_back_to_all() {
        let mut invalid_exact = deb_asset("amd64");
        invalid_exact["digest"] = json!("sha256:not-a-digest");
        let error = select_release_asset(
            &release(vec![invalid_exact, deb_asset("all")]),
            HelperBackend::Debian,
            "amd64",
        )
        .expect_err("invalid preferred asset must not fall back");

        assert!(error.contains("SHA-256"));
    }

    #[test]
    fn selects_rpm_only_with_exact_asset_and_detached_signature() {
        let selected = select_release_asset(
            &release(vec![rpm_asset("x86_64"), rpm_signature("x86_64")]),
            HelperBackend::FedoraDnf,
            "x86_64",
        )
        .expect("select RPM and detached signature");

        assert_eq!(selected.architecture, "x86_64");
        assert!(selected.url.ends_with("-1.x86_64.rpm"));
        assert!(selected
            .signature
            .as_ref()
            .expect("detached signature")
            .url
            .ends_with("-1.x86_64.rpm.asc"));
    }

    #[test]
    fn accepts_the_release_uploader_detached_signature_mime_type() {
        let mut signature = rpm_signature("x86_64");
        signature["content_type"] = json!("application/pgp-keys");
        assert!(
            select_release_asset(
                &release(vec![rpm_asset("x86_64"), signature]),
                HelperBackend::FedoraDnf,
                "x86_64",
            )
            .is_ok(),
            "the release uploader labels .asc assets as application/pgp-keys"
        );
    }

    #[test]
    fn rejects_wrong_architecture_or_unsigned_rpm_without_fallback() {
        let foreign = select_release_asset(
            &release(vec![rpm_asset("aarch64"), rpm_signature("aarch64")]),
            HelperBackend::FedoraDnf,
            "x86_64",
        )
        .expect_err("foreign architecture must not be selected");
        assert!(foreign.contains("exact helper asset"));

        let unsigned = select_release_asset(
            &release(vec![rpm_asset("x86_64")]),
            HelperBackend::FedoraAtomic,
            "x86_64",
        )
        .expect_err("unsigned RPM must not be selected");
        assert!(unsigned.contains("detached package signature"));
    }

    #[test]
    fn rejects_ambiguous_or_mismatched_rpm_metadata() {
        let ambiguous = select_release_asset(
            &release(vec![
                rpm_asset("x86_64"),
                rpm_asset("x86_64"),
                rpm_signature("x86_64"),
            ]),
            HelperBackend::FedoraDnf,
            "x86_64",
        )
        .expect_err("duplicate RPM must fail closed");
        assert!(ambiguous.contains("ambiguous"));

        let mut invalid_signature = rpm_signature("x86_64");
        invalid_signature["content_type"] = json!("text/plain");
        assert!(
            select_release_asset(
                &release(vec![rpm_asset("x86_64"), invalid_signature]),
                HelperBackend::FedoraDnf,
                "x86_64",
            )
            .is_err(),
            "unexpected detached-signature MIME type must not be selectable"
        );
    }

    #[test]
    fn atomic_add_only_policy_accepts_healthy_history_and_rejects_pending_or_unknown_state() {
        assert!(atomic_deployments_ready(&[
            json!({"booted": true}),
            json!({"booted": false}),
        ]));
        assert!(!atomic_deployments_ready(&[
            json!({"booted": false}),
            json!({"booted": true}),
        ]));
        assert!(!atomic_deployments_ready(&[json!({
            "booted": true,
            "staged": true,
        })]));
        assert!(!atomic_deployments_ready(&[]));
        assert!(!atomic_deployments_ready(&[json!({})]));
    }

    #[test]
    fn package_identity_requires_exact_rpm_nevra() {
        let version = app_version();
        assert!(rpm_package_identity_matches(
            &[HELPER_PACKAGE, "0", version.as_str(), "1", "x86_64"],
            "x86_64"
        ));
        assert!(!rpm_package_identity_matches(
            &[HELPER_PACKAGE, "0", version.as_str(), "2", "x86_64"],
            "x86_64"
        ));
        assert!(!rpm_package_identity_matches(
            &[HELPER_PACKAGE, "1", version.as_str(), "1", "x86_64"],
            "x86_64"
        ));
        assert!(!rpm_package_identity_matches(
            &[HELPER_PACKAGE, "0", version.as_str(), "1", "aarch64"],
            "x86_64"
        ));
    }
}

#[cfg(test)]
mod installed_deb_package_tests {
    use super::*;

    #[test]
    fn installed_debian_package_identity_accepts_native_and_all_architectures() {
        let version = app_version();
        assert!(installed_deb_package_check(&["ii ", version.as_str(), "amd64"], "amd64").matches);
        assert!(installed_deb_package_check(&["ii ", version.as_str(), "all"], "amd64").matches);
    }

    #[test]
    fn installed_debian_package_identity_accepts_conventional_revisions() {
        let version = app_version();
        for revision in ["1", "1ubuntu1", "1~noble1", "1+deb12u1", "1.2"] {
            let installed = format!("{version}-{revision}");
            assert!(
                installed_deb_package_check(&["ii ", installed.as_str(), "amd64"], "amd64").matches
            );
        }
    }

    #[test]
    fn installed_debian_version_rejects_other_upstream_versions_and_malformed_revisions() {
        for installed in [
            "0.5.0",
            "0.5.10",
            "0.5.1-rc1",
            "0.5.1-",
            "0.5.1-ubuntu1",
            "0.5.1-~noble1",
            "0.5.1-1-ubuntu1",
            "0.5.1-1_ubuntu1",
            "0.5.1-1é",
        ] {
            assert!(
                !installed_deb_version_matches("0.5.1", installed),
                "must reject {installed}"
            );
        }
        assert!(installed_deb_version_matches("0.5.1-rc1", "0.5.1-rc1"));
        assert!(installed_deb_version_matches("0.5.1-rc1", "0.5.1-rc1-1"));
    }

    #[test]
    fn installed_debian_package_identity_rejects_invalid_status_version_or_architecture() {
        let version = app_version();
        assert!(
            !installed_deb_package_check(&["ii ", "unexpected-version", "amd64"], "amd64").matches
        );
        assert!(
            !installed_deb_package_check(&["ii ", version.as_str(), "aarch64"], "amd64").matches
        );
        assert!(!installed_deb_package_check(&["rc ", version.as_str(), "amd64"], "amd64").matches);
        assert!(!installed_deb_package_check(&["ii ", version.as_str()], "amd64").matches);
        assert!(
            !installed_deb_package_check(
                &["ii ", version.as_str(), "amd64", "unexpected-field"],
                "amd64"
            )
            .matches
        );
    }
}

#[cfg(test)]
mod helper_status_tests {
    use super::*;

    fn assert_status(
        status: PrivilegedHelperStatus,
        state: &str,
        installed: bool,
        installable: bool,
        needs_onboarding: bool,
    ) {
        assert_eq!(status.state, state);
        assert_eq!(status.installed, installed);
        assert_eq!(status.installable, installable);
        assert_eq!(status.needs_onboarding, needs_onboarding);
    }

    #[test]
    fn trusted_native_helper_is_installed_without_an_install_backend() {
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                false,
                false,
                Err("the host package manager is unavailable".to_owned()),
            ),
            "installed",
            true,
            false,
            false,
        );
    }

    #[test]
    fn known_native_helper_mismatch_remains_outdated() {
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                false,
                true,
                Ok(InstalledPackageCheck::default()),
            ),
            "outdated",
            false,
            false,
            true,
        );
    }

    #[test]
    fn verified_flatpak_helper_match_is_installed() {
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                true,
                true,
                Ok(InstalledPackageCheck {
                    matches: true,
                    mismatched_version: None,
                    from_app_package: false,
                }),
            ),
            "installed",
            true,
            false,
            false,
        );
    }

    #[test]
    fn flatpak_package_checks_remain_strict() {
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                true,
                true,
                Ok(InstalledPackageCheck::default()),
            ),
            "installable",
            false,
            true,
            true,
        );
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                true,
                false,
                Ok(InstalledPackageCheck::default()),
            ),
            "outdated",
            false,
            false,
            true,
        );
        assert_status(
            trusted_helper_status(
                "0.5.1".to_owned(),
                true,
                true,
                Err("cannot inspect host package metadata".to_owned()),
            ),
            "unsupported",
            false,
            false,
            true,
        );
    }

    #[test]
    fn verified_package_mismatch_reports_the_installed_version() {
        let expected = app_version();
        let installed = format!("{expected}0");
        let package = installed_deb_package_check(&["ii ", &installed, "amd64"], "amd64");
        let status = trusted_helper_status(expected.clone(), true, true, Ok(package));
        assert_eq!(status.version, expected);
        assert_eq!(
            status.mismatched_installed_version.as_deref(),
            Some(installed.as_str())
        );
        assert!(status.installable);

        let package = installed_deb_package_check(&["rc ", &installed, "amd64"], "amd64");
        let status = trusted_helper_status(expected, true, true, Ok(package));
        assert!(status.mismatched_installed_version.is_none());
    }

    #[test]
    fn unavailable_native_helpers_remain_unavailable() {
        for (state, expected_state) in [
            (CanonicalHelperState::Missing, "unsupported"),
            (CanonicalHelperState::Untrusted, "untrusted"),
        ] {
            assert_status(
                unavailable_helper_status("0.5.1".to_owned(), state, "unavailable".to_owned()),
                expected_state,
                false,
                false,
                true,
            );
        }
    }
}

#[cfg(test)]
mod helper_failure_tests {
    use super::*;
    use crate::Paths;
    use tempfile::TempDir;

    struct TestContext {
        context: Context,
        _root: TempDir,
    }

    fn context() -> TestContext {
        let root = TempDir::new().expect("create formatter root");
        let context = Context::with_paths(Paths {
            home: root.path().join("home"),
            config_dir: root.path().join("config/clamui"),
            data_dir: root.path().join("data/clamui"),
        })
        .expect("create formatter context");
        TestContext {
            context,
            _root: root,
        }
    }

    #[test]
    fn tool_failure_keeps_resolved_path_and_check_in_localized_error() {
        let fixture = context();
        fixture
            .context
            .update_settings(serde_json::json!({"language": "de"}))
            .unwrap();
        let diagnostic = b"Error: required trusted tool is unavailable: /usr/bin/chown: /usr/lib/chown: not owned by root";
        let message = client_helper_failure(&fixture.context, Some(1), diagnostic, "Anwenden");
        assert!(message.contains("Systemwerkzeug"), "{message}");
        assert!(message.contains("Anwenden"));
        assert!(message.contains("1"));
        assert!(message.contains("/usr/lib/chown: not owned by root"));
    }

    #[test]
    fn helper_failure_formatters_sanitize_and_redact_credentials() {
        let fixture = context();
        let cases = [
            (
                "\u{1b}[31mE: token=untrusted-token diagnostics\u{1b}[0m\r\n\u{202e}",
                Some("untrusted-token"),
                "E: token=[REDACTED_SECRET] diagnostics",
            ),
            (
                "E: Bearer untrusted-bearer diagnostics",
                Some("untrusted-bearer"),
                "E: Bearer [REDACTED_SECRET] diagnostics",
            ),
            (
                "E: Authorization: Bearer untrusted-auth diagnostics",
                Some("untrusted-auth"),
                "E: Authorization: Bearer [REDACTED_SECRET] diagnostics",
            ),
            (
                "E: authorization: Basic untrusted-basic diagnostics",
                Some("untrusted-basic"),
                "E: authorization: Basic [REDACTED_SECRET] diagnostics",
            ),
            ("E: bearer ", None, "E: bearer"),
            ("E: Authorization: ", None, "E: Authorization:"),
        ];

        for (stderr, credential, useful_detail) in cases {
            let helper = helper_failure(Some(100), stderr.as_bytes(), "installing the helper");
            let client = client_helper_failure(
                &fixture.context,
                Some(100),
                stderr.as_bytes(),
                "Applying configuration",
            );
            for formatted in [helper, client] {
                assert!(
                    formatted.contains(useful_detail),
                    "useful diagnostic was lost: {formatted:?}"
                );
                if let Some(credential) = credential {
                    assert!(
                        !formatted.contains(credential),
                        "credential leaked: {formatted:?}"
                    );
                }
                assert!(!formatted.contains('\u{1b}'), "ANSI leaked: {formatted:?}");
                assert!(
                    !formatted.contains('\u{202e}'),
                    "bidi control leaked: {formatted:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod bounded_output_tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};

    const SLEEP_PATH: &[u8] = b"/bin/sleep\0";
    const SLEEP_ARG0: &[u8] = b"sleep\0";
    const SLEEP_ARG1: &[u8] = b"5\0";

    type CapturedOutput = AppResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)>;

    struct EscapedWriter {
        pid: libc::pid_t,
    }

    impl Drop for EscapedWriter {
        fn drop(&mut self) {
            // SAFETY: pid is the escaped fixture process created below.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
            }
        }
    }

    impl EscapedWriter {
        fn holds_output_pipes_in_own_session(&self) -> bool {
            let Ok(stdout) = fs::read_link(format!("/proc/{}/fd/1", self.pid)) else {
                return false;
            };
            let Ok(stderr) = fs::read_link(format!("/proc/{}/fd/2", self.pid)) else {
                return false;
            };
            // SAFETY: getsid only reads session metadata for the owned fixture PID.
            let in_own_session = unsafe { libc::getsid(self.pid) == self.pid };
            in_own_session
                && stdout != stderr
                && stdout.to_string_lossy().starts_with("pipe:[")
                && stderr.to_string_lossy().starts_with("pipe:[")
        }
    }

    struct EscapedWriterFixture {
        command: Command,
        ready_read: OwnedFd,
        ready_write: OwnedFd,
        pid_read: OwnedFd,
        pid_write: OwnedFd,
    }

    impl EscapedWriterFixture {
        fn new(startup_delay: Duration) -> io::Result<Self> {
            let (ready_read, ready_write) = pipe()?;
            let (pid_read, pid_write) = pipe()?;
            let ready_read_fd = ready_read.as_raw_fd();
            let ready_write_fd = ready_write.as_raw_fd();
            let pid_read_fd = pid_read.as_raw_fd();
            let pid_write_fd = pid_write.as_raw_fd();
            let startup_delay = libc::timespec {
                tv_sec: startup_delay.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                tv_nsec: startup_delay.subsec_nanos().into(),
            };
            let mut command = shell("exec >/dev/null 2>&1; sleep 5");

            // SAFETY: The callback captures only raw file descriptors and a prepared timespec.
            // After fork it uses only async-signal-safe libc calls, without Rust allocation or locks.
            unsafe {
                command.pre_exec(move || {
                    let escaped = libc::fork();
                    if escaped < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if escaped == 0 {
                        libc::close(ready_read_fd);
                        libc::close(pid_read_fd);
                        if !sleep_after_fork(startup_delay) {
                            let _ = write_all_after_fork(ready_write_fd, &[2]);
                            libc::_exit(127);
                        }
                        if libc::setsid() == -1 {
                            let _ = write_all_after_fork(ready_write_fd, &[2]);
                            libc::_exit(127);
                        }

                        let pid = libc::getpid();
                        if !write_all_after_fork(pid_write_fd, &pid.to_ne_bytes())
                            || !write_all_after_fork(ready_write_fd, &[1])
                        {
                            libc::_exit(127);
                        }
                        libc::close(ready_write_fd);
                        libc::close(pid_write_fd);
                        libc::execl(
                            SLEEP_PATH.as_ptr().cast::<libc::c_char>(),
                            SLEEP_ARG0.as_ptr().cast::<libc::c_char>(),
                            SLEEP_ARG1.as_ptr().cast::<libc::c_char>(),
                            std::ptr::null::<libc::c_char>(),
                        );
                        libc::_exit(127);
                    }

                    libc::close(ready_write_fd);
                    libc::close(pid_read_fd);
                    libc::close(pid_write_fd);
                    let mut state = 0_u8;
                    loop {
                        let read = libc::read(ready_read_fd, (&mut state as *mut u8).cast(), 1);
                        if read == 1 {
                            break;
                        }
                        if read < 0 && was_interrupted_after_fork() {
                            continue;
                        }
                        libc::close(ready_read_fd);
                        return Err(io::Error::from_raw_os_error(libc::EIO));
                    }
                    libc::close(ready_read_fd);
                    if state == 1 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(libc::EIO))
                    }
                });
            }

            Ok(Self {
                command,
                ready_read,
                ready_write,
                pid_read,
                pid_write,
            })
        }

        fn run(
            self,
            max: usize,
            deadline: Duration,
        ) -> (CapturedOutput, io::Result<EscapedWriter>) {
            let Self {
                command,
                ready_read,
                ready_write,
                pid_read,
                pid_write,
            } = self;
            let output = bounded_child_output(command, max, deadline);
            drop(ready_read);
            drop(ready_write);
            drop(pid_write);

            let mut pid_reader = File::from(pid_read);
            let mut pid = [0_u8; std::mem::size_of::<libc::pid_t>()];
            let escaped_writer = pid_reader.read_exact(&mut pid).map(|()| EscapedWriter {
                pid: libc::pid_t::from_ne_bytes(pid),
            });
            (output, escaped_writer)
        }
    }

    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1; 2];
        // SAFETY: fds points to two valid c_int slots and pipe2 atomically marks them close-on-exec.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 returned two newly owned file descriptors.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    unsafe fn write_all_after_fork(fd: libc::c_int, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            // SAFETY: fd is an inherited pipe descriptor and bytes is valid for its length.
            let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if written > 0 {
                bytes = &bytes[written as usize..];
                continue;
            }
            if written < 0 && unsafe { was_interrupted_after_fork() } {
                continue;
            }
            return false;
        }
        true
    }

    unsafe fn sleep_after_fork(mut remaining: libc::timespec) -> bool {
        loop {
            let mut interrupted = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: both pointers refer to initialized stack values for nanosleep to read/write.
            if unsafe { libc::nanosleep(&remaining, &mut interrupted) } == 0 {
                return true;
            }
            if unsafe { was_interrupted_after_fork() } {
                remaining = interrupted;
                continue;
            }
            return false;
        }
    }

    unsafe fn was_interrupted_after_fork() -> bool {
        // SAFETY: Linux exposes this thread-local errno accessor without allocating or locking.
        unsafe { *libc::__errno_location() == libc::EINTR }
    }

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn drains_stderr_while_waiting_for_stdout() {
        let started = Instant::now();
        let result = bounded_child_output(
            shell("dd if=/dev/zero bs=1024 count=256 1>&2; printf done"),
            1024,
            Duration::from_secs(2),
        );

        assert!(result.is_ok(), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn terminates_and_reaps_stdout_overflow() {
        let started = Instant::now();
        let result = bounded_child_output(
            shell("dd if=/dev/zero bs=1024 count=2 2>/dev/null"),
            1024,
            Duration::from_secs(2),
        );

        assert!(matches!(result, Err(error) if error.contains("exceeds")));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn terminates_and_reaps_stalled_child_at_deadline() {
        let started = Instant::now();
        let result = bounded_child_output(shell("sleep 5"), 1024, Duration::from_millis(100));

        assert!(matches!(result, Err(error) if error.contains("deadline")));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn enforces_deadline_after_both_output_streams_close() {
        let started = Instant::now();
        let result = bounded_child_output(
            shell("exec >/dev/null 2>&1; sleep 5"),
            1024,
            Duration::from_millis(100),
        );

        assert!(matches!(result, Err(error) if error.contains("deadline")));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn returns_after_deadline_when_an_escaped_silent_writer_keeps_pipes_open() {
        // This exceeds the command deadline, so a test that races escaped-writer startup fails
        // reliably while the handshake establishes the writer before that deadline begins.
        let fixture = EscapedWriterFixture::new(Duration::from_millis(150))
            .expect("create escaped writer fixture");
        let started = Instant::now();
        let (result, escaped_writer) = fixture.run(1024, Duration::from_millis(100));
        let escaped_writer = escaped_writer.expect("escaped pipe writer did not start");
        assert!(
            escaped_writer.holds_output_pipes_in_own_session(),
            "escaped writer did not retain both output pipes in its own session"
        );

        assert!(matches!(result, Err(error) if error.contains("deadline")));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
