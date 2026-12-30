#!/usr/bin/env bash
# Starts the window of a built AppImage under Xvfb from a directory other than
# the AppDir and waits until the interface is mounted. The bundled WebKitGTK starts
# its helper processes through relative paths, so a wrong working directory
# ends the app before the window appears.
# Usage: appimage/test-gui-start.sh ClamUI-<version>-<arch>.AppImage
set -uo pipefail

appimage="${1:?usage: $0 PATH_TO_APPIMAGE}"
appimage="$(readlink -f "$appimage")"
[ -x "$appimage" ] || { echo "error: $appimage is not executable" >&2; exit 2; }
for tool in xvfb-run dbus-run-session; do
    command -v "$tool" >/dev/null || { echo "error: $tool is not installed" >&2; exit 2; }
done

workdir="$(mktemp -d)"
pid=""
# Ends the whole process group and waits for it: the AppImage runtime removes its
# extracted files only after the app has ended.
stop() {
    [ -n "$pid" ] || return 0
    local waited=0
    kill -- "-$pid" 2>/dev/null
    while kill -0 -- "-$pid" 2>/dev/null; do
        if [ "$waited" -ge 20 ]; then
            kill -KILL -- "-$pid" 2>/dev/null
            break
        fi
        sleep 0.5
        waited=$((waited + 1))
    done
    wait "$pid" 2>/dev/null
    pid=""
}
trap 'stop; rm -rf "$workdir"' EXIT
mkdir -p "$workdir/caller"
: >"$workdir/caller/probe.txt"
# A name that is not valid UTF-8 makes ClamUI start itself again.
raw_name="$(printf 'probe-\377.txt')"
: >"$workdir/caller/$raw_name"
failed=0

run_case() {
    local label="$1" home="$workdir/home-$1" tmp="$workdir/tmp-$1" log="$workdir/$1.log" waited=0
    shift
    mkdir -p "$home" "$tmp"
    cd "$workdir/caller" || exit 2
    setsid env HOME="$home" TMPDIR="$tmp" XDG_CONFIG_HOME="$home/.config" \
        XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" \
        APPIMAGE_EXTRACT_AND_RUN=1 CLAMUI_STARTUP_TRACE=1 \
        xvfb-run -a dbus-run-session -- "$appimage" "$@" >"$log" 2>&1 &
    pid=$!
    while [ "$waited" -lt 60 ] && kill -0 "$pid" 2>/dev/null; do
        grep -q 'frontend mounted' "$log" && break
        sleep 1
        waited=$((waited + 1))
    done
    if grep -q 'frontend mounted' "$log" && kill -0 "$pid" 2>/dev/null; then
        echo "ok   [$label]: interface mounted after ${waited}s"
    else
        echo "FAIL [$label]: the interface did not mount"
        tail -n 20 "$log" | sed 's/^/  /'
        failed=1
    fi
    stop
}

run_case plain
run_case relative-file --open probe.txt
run_case raw-file-name --open "$raw_name"
exit "$failed"
