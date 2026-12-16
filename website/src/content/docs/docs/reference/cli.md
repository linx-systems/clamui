---
title: Command-line reference
description: Run ClamUI from a terminal or pass files and folders to the graphical scanner.
---

## Open files in the graphical interface

Put `--open` or `--` first to treat all following arguments as paths, including names that start with a dash.

```bash
clamui --open ./scan "$HOME/Downloads"
clamui -- --example.txt
```

A bare subcommand name also opens the graphical interface when a file or directory with that name exists in the current directory. For example, `clamui scan` opens a local folder named `scan`. Run the CLI from a directory without that name to use the subcommand. The global options `--help`, `-h`, `--version`, and `-V` always run headlessly.

## Run headless commands

```bash
clamui --help
clamui scan --help
clamui scan /path/to/target
clamui status --json
```

| Command | What it does |
| --- | --- |
| `scan` | Scan one or more [files or directories](/docs/guides/scanning/) |
| `quarantine` | List, restore, or delete [quarantined files](/docs/guides/quarantine/) |
| `profile` | List, show, export, or import [scan profiles](/docs/guides/profiles/) |
| `status` | Check ClamAV and its signature database |
| `history` | Read recent [activity](/docs/guides/history/) |
| `yara` | Show the status of the [YARA-X rules](/docs/guides/yara/), update them, or scan with them |
| `help` | Show usage for a specific command, for example `clamui help scan` |
| `install-privileged-helper` | [Install the helper](/docs/contributing/development/#work-on-the-app) on a supported native or source installation |

To scan a filename that starts with a dash **headlessly**, put the delimiter after the subcommand, as in `clamui scan -- --example.txt`.

## Run the Flatpak CLI from scripts

With the Flatpak, a signal sent to the outer `flatpak run` process, for example by `timeout`, can stop only the launcher. The sandbox and the ClamAV scan on the host keep running until the scan ends. Add `--die-with-parent` so the sandbox and the scan stop together with the launcher:

```bash
timeout 1h flatpak run --die-with-parent io.github.linx_systems.ClamUI scan "$HOME/Downloads"
```
