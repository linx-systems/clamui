#!/usr/bin/env bash
# Starts a built AppImage from a directory other than the AppDir and checks that
# a relative `scan` path is resolved against the caller's working directory:
# exit 0 and the absolute path in the JSON targets, in both start modes.
# Usage: appimage/test-launch-cwd.sh ClamUI-<version>-<arch>.AppImage
set -uo pipefail

appimage="${1:?usage: $0 PATH_TO_APPIMAGE}"
appimage="$(readlink -f "$appimage")"
[ -x "$appimage" ] || { echo "error: $appimage is not executable" >&2; exit 2; }

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
mkdir -p "$workdir/caller" "$workdir/home" "$workdir/bin"
: >"$workdir/caller/probe.txt"
# A scanner stub that reports every target as clean, so the run needs no ClamAV
# and a successful exit proves the relative path was accepted.
cat >"$workdir/bin/clamscan" <<'STUB'
#!/bin/sh
case "${1:-}" in
    --version) echo "ClamAV 1.4.0/27000/Mon Dec  1 00:00:00 2025"; exit 0 ;;
esac
for last; do :; done
echo "$last: OK"
printf '\n----------- SCAN SUMMARY -----------\nScanned directories: 0\nScanned files: 1\nInfected files: 0\n'
STUB
chmod +x "$workdir/bin/clamscan"
expected="$(readlink -f "$workdir/caller/probe.txt")"
failed=0

run_mode() {
    local label="$1"
    shift
    local out="$workdir/$label.out" err="$workdir/$label.err" rc
    (
        cd "$workdir/caller" &&
            env HOME="$workdir/home" XDG_CONFIG_HOME="$workdir/home/.config" \
                XDG_DATA_HOME="$workdir/home/.local/share" \
                PATH="$workdir/bin:$PATH" "$@" \
                "$appimage" scan --json probe.txt >"$out" 2>"$err"
    )
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL [$label]: expected exit 0, got $rc"
        sed 's/^/  /' "$err"
        failed=1
    elif ! grep -qF "\"$expected\"" "$out"; then
        echo "FAIL [$label]: exit 0 but the JSON targets do not contain $expected"
        sed 's/^/  /' "$out"
        failed=1
    else
        echo "ok   [$label]: exit 0, target $expected"
    fi
}

run_mode extract-and-run APPIMAGE_EXTRACT_AND_RUN=1
if [ -e /dev/fuse ] && { command -v fusermount >/dev/null || command -v fusermount3 >/dev/null; }; then
    run_mode mounted env -u APPIMAGE_EXTRACT_AND_RUN
else
    echo "skip [mounted]: FUSE is not available"
fi
exit "$failed"
