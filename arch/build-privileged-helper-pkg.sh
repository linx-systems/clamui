#!/usr/bin/env bash
# Build the version-matched native ClamUI privileged-helper Arch Linux package.
# Usage: ./arch/build-privileged-helper-pkg.sh [OUTPUT_DIR]

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PACKAGE_ARCH="x86_64"
BUILD_DIR=""

log_info() { printf '[INFO] %s\n' "$1"; }
log_error() { printf '[ERROR] %s\n' "$1" >&2; }

show_help() {
    cat <<'HELP'
Usage: ./arch/build-privileged-helper-pkg.sh [OUTPUT_DIR]

Builds the x86_64 clamui-privileged-helper package with makepkg. OUTPUT_DIR
defaults to the project root. Set CLAMUI_ARTIFACT_DIR to an existing directory
containing clamui-apply-preferences to package a prebuilt native helper.
Otherwise the script runs the locked clamui-core helper-only Cargo build.

CARGO_TARGET_DIR and CARGO_BUILD_TARGET select the normal Cargo artifact
location. makepkg refuses to run as root.
HELP
}

if [ "$#" -gt 1 ]; then
    log_error "Expected at most one output directory."
    exit 2
fi
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    show_help
    exit 0
fi

RAW_OUTPUT_DIR="${1:-$PROJECT_ROOT}"
mkdir -p "$RAW_OUTPUT_DIR"
OUTPUT_DIR="$(cd "$RAW_OUTPUT_DIR" && pwd)"

cleanup() {
    if [ -n "$BUILD_DIR" ] && [ -d "$BUILD_DIR" ]; then
        rm -rf "$BUILD_DIR"
    fi
}

extract_version() {
    local cargo_toml="$PROJECT_ROOT/Cargo.toml"
    if [ ! -f "$cargo_toml" ]; then
        log_error "Cargo.toml not found: $cargo_toml"
        return 1
    fi

    VERSION="$(grep -E '^version[[:space:]]*=' "$cargo_toml" | head -n 1)"
    VERSION="${VERSION#*=}"
    VERSION="${VERSION//[[:space:]]/}"
    VERSION="${VERSION#\"}"
    VERSION="${VERSION%\"}"
    if [ -z "$VERSION" ]; then
        log_error "Could not extract a workspace version from Cargo.toml"
        return 1
    fi
}

artifact_dir() {
    local target_root
    if [ -n "${CARGO_TARGET_DIR:-}" ]; then
        case "$CARGO_TARGET_DIR" in
            /*) target_root="$CARGO_TARGET_DIR" ;;
            *) target_root="$PROJECT_ROOT/$CARGO_TARGET_DIR" ;;
        esac
    else
        target_root="$PROJECT_ROOT/target"
    fi

    if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
        printf '%s/%s/release' "$target_root" "$CARGO_BUILD_TARGET"
    else
        printf '%s/release' "$target_root"
    fi
}

check_prerequisites() {
    local command
    for command in bsdtar install makepkg readelf; do
        if ! command -v "$command" >/dev/null 2>&1; then
            log_error "Required command not found: $command"
            return 1
        fi
    done
}

build_helper() {
    if [ -n "${CLAMUI_ARTIFACT_DIR:-}" ]; then
        ARTIFACT_DIR="${CLAMUI_ARTIFACT_DIR%/}"
        log_info "Using prebuilt native helper from $ARTIFACT_DIR"
    else
        if ! command -v cargo >/dev/null 2>&1; then
            log_error "Required command not found: cargo"
            return 1
        fi
        (
            cd "$PROJECT_ROOT"
            cargo build --locked --release -p clamui-core --bin clamui-apply-preferences
        )
        ARTIFACT_DIR="$(artifact_dir)"
    fi

    HELPER="$ARTIFACT_DIR/clamui-apply-preferences"
    if [ ! -x "$HELPER" ]; then
        log_error "Expected compiled helper is missing or not executable: $HELPER"
        return 1
    fi
    case "$(LC_ALL=C readelf -h "$HELPER")" in
        *"Class:"*"ELF64"*"Machine:"*"Advanced Micro Devices X86-64"*) ;;
        *)
            log_error "Helper must be an x86_64 ELF binary: $HELPER"
            return 1
            ;;
    esac
}

stage_sources() {
    BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/clamui-helper-pkg.XXXXXX")"
    trap cleanup EXIT
    install -m 0644 "$SCRIPT_DIR/PKGBUILD" "$PROJECT_ROOT/LICENSE" \
        "$PROJECT_ROOT/data/io.github.linx_systems.ClamUI.policy" "$BUILD_DIR/"
    install -m 0755 "$HELPER" "$BUILD_DIR/clamui-apply-preferences"
    install -d -m 0755 "$BUILD_DIR/out"
}

verify_package_metadata() {
    local fields
    fields="$(bsdtar -xOqf "$1" .PKGINFO | grep -E '^(pkgname|pkgver|arch) = ')"
    if [ "$fields" != "pkgname = clamui-privileged-helper
pkgver = $VERSION-1
arch = $PACKAGE_ARCH" ]; then
        log_error "Built package metadata does not match the helper package contract."
        return 1
    fi
}

build_package() {
    local name="clamui-privileged-helper-${VERSION}-1-${PACKAGE_ARCH}.pkg.tar.zst"

    # The explicit variables override the caller's makepkg.conf. polkit is a
    # runtime dependency only, so the build host does not need it.
    (
        cd "$BUILD_DIR"
        CLAMUI_VERSION="$VERSION" CARCH="$PACKAGE_ARCH" PKGEXT=".pkg.tar.zst" \
            BUILDDIR="$BUILD_DIR/work" PKGDEST="$BUILD_DIR/out" SRCDEST="$BUILD_DIR" \
            PACKAGER="ClamUI Contributors <security@clamui.com>" \
            makepkg --nodeps --nosign --noconfirm
    )

    if [ ! -f "$BUILD_DIR/out/$name" ]; then
        log_error "makepkg did not produce the expected package: $name"
        return 1
    fi
    verify_package_metadata "$BUILD_DIR/out/$name"
    rm -f "$OUTPUT_DIR/$name"
    install -m 0644 "$BUILD_DIR/out/$name" "$OUTPUT_DIR/$name"
    log_info "Built $OUTPUT_DIR/$name"
}

main() {
    extract_version
    check_prerequisites
    build_helper
    stage_sources
    build_package
}

main
