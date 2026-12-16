#!/usr/bin/env python3
"""Write the release dependency inventory (dependencies.txt).

The prose comes from scripts/dependencies.txt.in. The version comes from the
workspace Cargo.toml, the direct dependencies from the crate manifests and
desktop/package.json, and their exact versions from Cargo.lock and
desktop/bun.lock. The date defaults to the HEAD commit date, so the same
commit always gives the same file.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "scripts" / "dependencies.txt.in"
CORE_MANIFEST = ROOT / "crates" / "clamui-core" / "Cargo.toml"
DESKTOP_MANIFEST = ROOT / "desktop" / "src-tauri" / "Cargo.toml"
LEFT_COLUMN = 31


def load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def package_name(name: str, spec: object, workspace_deps: dict) -> str:
    """Return the crates.io package name behind a dependency key."""
    if isinstance(spec, dict):
        if spec.get("workspace"):
            spec = workspace_deps[name]
        if isinstance(spec, dict) and "package" in spec:
            return spec["package"]
    return name


def resolve_spec(name: str, spec: object, workspace_deps: dict) -> object:
    if isinstance(spec, dict) and spec.get("workspace"):
        return workspace_deps[name]
    return spec


def direct_dependencies(
    manifest: dict, section: str, workspace_deps: dict
) -> dict[str, list[str]]:
    """Map each direct registry dependency to its version requirements."""
    tables = [manifest.get(section, {})]
    if section == "dependencies":
        for target in manifest.get("target", {}).values():
            tables.append(target.get(section, {}))
    deps: dict[str, list[str]] = {}
    for table in tables:
        for key, spec in table.items():
            spec = resolve_spec(key, spec, workspace_deps)
            if isinstance(spec, dict) and "path" in spec:
                continue
            name = package_name(key, spec, workspace_deps)
            requirement = spec if isinstance(spec, str) else spec.get("version", "*")
            deps.setdefault(name, []).append(requirement)
    return deps


def compatible(requirement: str, version: str) -> bool:
    """Cargo default (caret) compatibility, enough to tell majors apart."""
    requirement = requirement.lstrip("^=~ ")
    if requirement in ("", "*"):
        return True
    wanted = requirement.split(".")
    have = version.split(".")
    significant = 1
    for part in wanted:
        if part != "0":
            break
        significant += 1
    significant = min(significant, len(wanted))
    return have[:significant] == wanted[:significant]


def lock_versions(
    lock: dict, member: str, deps: dict[str, list[str]]
) -> dict[str, list[str]]:
    """Resolve each direct dependency of a workspace member to its locked versions."""
    packages = lock["package"]
    by_name: dict[str, list[str]] = {}
    for package in packages:
        by_name.setdefault(package["name"], []).append(package["version"])
    entry = next((p for p in packages if p["name"] == member and "source" not in p), None)
    if entry is None:
        sys.exit(f"Cargo.lock has no workspace entry for {member}")
    listed: dict[str, list[str]] = {}
    for item in entry.get("dependencies", []):
        parts = item.split(" ")
        if len(parts) > 1:
            listed.setdefault(parts[0], []).append(parts[1])
        else:
            candidates = by_name.get(parts[0], [])
            if len(candidates) != 1:
                sys.exit(f"{member}: cannot resolve the {parts[0]} version in Cargo.lock")
            listed.setdefault(parts[0], []).append(candidates[0])
    versions = {}
    for name, requirements in deps.items():
        if name not in listed:
            sys.exit(f"{member}: {name} is not in the Cargo.lock entry")
        matches = sorted(
            {v for v in listed[name] if any(compatible(r, v) for r in requirements)}
        )
        if not matches:
            sys.exit(f"{member}: no locked {name} version matches {', '.join(requirements)}")
        versions[name] = matches
    return versions


def columns(items: list[str]) -> list[str]:
    """Two columns; an item too wide for the left column gets its own line."""
    lines = []
    index = 0
    while index < len(items):
        left = items[index]
        index += 1
        if len(left) >= LEFT_COLUMN or index == len(items):
            lines.append(f"  {left}")
            continue
        lines.append(f"  {left.ljust(LEFT_COLUMN)}{items[index]}")
        index += 1
    return lines


def underline(title: str) -> list[str]:
    return [title, "-" * len(title)]


def rust_section(version: str) -> str:
    workspace = load_toml(ROOT / "Cargo.toml")
    workspace_deps = workspace["workspace"]["dependencies"]
    lock = load_toml(ROOT / "Cargo.lock")
    core = load_toml(CORE_MANIFEST)
    desktop = load_toml(DESKTOP_MANIFEST)
    core_name = core["package"]["name"]
    desktop_name = desktop["package"]["name"]

    core_deps = direct_dependencies(core, "dependencies", workspace_deps)
    core_dev = direct_dependencies(core, "dev-dependencies", workspace_deps)
    desktop_deps = direct_dependencies(desktop, "dependencies", workspace_deps)
    desktop_build = direct_dependencies(desktop, "build-dependencies", workspace_deps)

    core_versions = lock_versions(lock, core_name, core_deps)
    desktop_versions = lock_versions(lock, desktop_name, desktop_deps)
    build_versions = lock_versions(lock, desktop_name, desktop_build)

    def entries(versions: dict[str, list[str]]) -> list[str]:
        return [f"{name} {v}" for name in sorted(versions) for v in versions[name]]

    also_dev = sorted(core_deps.keys() & core_dev.keys())
    core_heading = f"{core_name} runtime/direct"
    if also_dev:
        verb = "is" if len(also_dev) == 1 else "are"
        noun = "a dev dependency" if len(also_dev) == 1 else "dev dependencies"
        core_heading += f" ({', '.join(also_dev)} {verb} also {noun})"

    lines = underline("Direct Rust dependencies - resolved Cargo.lock versions")
    lines.append(f"{core_heading}:")
    lines += columns(entries(core_versions))
    lines.append("")
    lines.append(
        f"clamui desktop runtime/direct (in addition to local {core_name} {version}):"
    )
    lines += columns(entries(desktop_versions))
    build_entries = entries(build_versions)
    build = ", ".join(build_entries)
    noun = "dependency" if len(build_entries) == 1 else "dependencies"
    lines.append(f"Desktop build {noun}: {build}.")
    return "\n".join(lines)


def bun_versions(text: str) -> dict[str, str]:
    """Read the top-level package entries of a bun.lock file."""
    versions = {}
    pattern = re.compile(r'^    "([^"]+)": \["((?:@[^@"/]+/)?[^@"]+)@([^"]+)"', re.M)
    for key, name, version in pattern.findall(text):
        if key == name:
            versions[name] = version
    return versions


def frontend_section() -> str:
    package = json.loads((ROOT / "desktop" / "package.json").read_text())
    locked = bun_versions((ROOT / "desktop" / "bun.lock").read_text())

    def listing(names: list[str]) -> list[str]:
        missing = [name for name in names if name not in locked]
        if missing:
            sys.exit(f"desktop/bun.lock has no entry for {', '.join(missing)}")
        return [f"  {name} {locked[name]}" for name in sorted(names)]

    lines = underline("Direct desktop frontend dependencies - resolved desktop/bun.lock versions")
    lines.append("Application dependencies:")
    lines += listing(list(package.get("dependencies", {})))
    lines.append("Build/development dependencies:")
    lines += listing(list(package.get("devDependencies", {})))
    return "\n".join(lines)


def release_date(explicit: str | None) -> str:
    if explicit:
        return explicit
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        moment = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
        return moment.date().isoformat()
    result = subprocess.run(
        ["git", "-C", str(ROOT), "log", "-1", "--format=%cd", "--date=short"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def iso_date(value: str) -> str:
    try:
        return datetime.date.fromisoformat(value).isoformat()
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not a YYYY-MM-DD date: {value}") from error


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--date", type=iso_date, help="date in the header (YYYY-MM-DD); default: HEAD commit date")
    parser.add_argument("--output", type=Path, help="write here instead of stdout")
    args = parser.parse_args()

    version = load_toml(ROOT / "Cargo.toml")["workspace"]["package"]["version"]
    text = TEMPLATE.read_text()
    replacements = {
        "@VERSION@": version,
        "@DATE@": release_date(args.date),
        "@RUST_DEPENDENCIES@": rust_section(version),
        "@FRONTEND_DEPENDENCIES@": frontend_section(),
    }
    for placeholder, value in replacements.items():
        if placeholder not in text:
            sys.exit(f"{TEMPLATE.name} has no {placeholder}")
        text = text.replace(placeholder, value)

    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
