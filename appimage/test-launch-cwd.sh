#!/usr/bin/env bash
# Starts a built AppImage from a directory other than the AppDir and checks that
# a relative `scan` path is resolved against the caller's working directory.
# Usage: appimage/test-launch-cwd.sh ClamUI-<version>-<arch>.AppImage
set -uo pipefail

appimage="${1:?usage: $0 PATH_TO_APPIMAGE}"
appimage="$(readlink -f "$appimage")"
[ -x "$appimage" ] || { echo "error: $appimage is not executable" >&2; exit 2; }

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
mkdir -p "$workdir/caller" "$workdir/home"
: >"$workdir/caller/probe.txt"
expected="$(readlink -f "$workdir/caller/probe.txt")"
failed=0

run_mode() {
    local label="$1"
    shift
    local out="$workdir/$label.out" err="$workdir/$label.err" rc
    (
        cd "$workdir/caller" &&
            env HOME="$workdir/home" XDG_CONFIG_HOME="$workdir/home/.config" \
                XDG_DATA_HOME="$workdir/home/.local/share" "$@" \
                "$appimage" scan --json probe.txt >"$out" 2>"$err"
    )
    rc=$?
    if grep -q "Path not found" "$err"; then
        echo "FAIL [$label]: relative path not resolved against the caller's directory (rc=$rc)"
        sed 's/^/  /' "$err"
        failed=1
    elif [ "$rc" -eq 0 ] && ! grep -qF "\"$expected\"" "$out"; then
        echo "FAIL [$label]: rc=0 but JSON does not contain target $expected"
        sed 's/^/  /' "$out"
        failed=1
    else
        # rc 0: scanned. Other rc without "Path not found" (for example no ClamAV
        # on the machine): the path was accepted, which is what this checks.
        echo "ok   [$label]: rc=$rc, path resolved against $workdir/caller"
    fi
}

run_mode extract-and-run APPIMAGE_EXTRACT_AND_RUN=1
if [ -e /dev/fuse ] && { command -v fusermount >/dev/null || command -v fusermount3 >/dev/null; }; then
    run_mode mounted env -u APPIMAGE_EXTRACT_AND_RUN
else
    echo "skip [mounted]: FUSE is not available"
fi
exit "$failed"
