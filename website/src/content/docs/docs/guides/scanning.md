---
title: Scan files and folders
description: Select targets, interpret results, and test detection safely.
---

## Start a scan

In **Scan**, choose **File** or **Folder** in the header to add a target, select a saved profile, or drag local targets into the window. Choose **Quick Scan** there to scan `~/Downloads`; the application menu contains the window's common actions. Folders scan recursively. Invalid, missing, inaccessible, or protected targets are rejected before the scan begins.

For one-off integrations, launch with paths:

```bash
clamui /path/to/file /path/to/folder
flatpak run io.github.linx_systems.ClamUI /path/to/file /path/to/folder
```

For headless scans, run `clamui scan /path/to/target`. See the [command-line reference](/docs/reference/cli/) for scan options and how to open scan targets in the graphical interface. Headless scans return `0` for clean, `1` for infected, or `2` for error. Most ClamUI subcommands accept `--json` for scripts.

## Select the right scan

| Need | Best choice |
| --- | --- |
| New download | Scan the file or use **Quick Scan** |
| Personal files | **Home Folder** profile |
| System-wide review | **Full Scan** when the machine is idle |
| Recurring work | [Scheduled scan](/docs/guides/scheduling/) |
| New removable media | Scan its mount point, or enable device auto-scan |

**Quick Scan** targets `~/Downloads`. **Full Scan** targets `/` and excludes `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var/cache`, and `/var/tmp`. **Home Folder** targets `~` and excludes `~/.cache` and `~/.local/share/Trash`.

## Scan progress

For scans with multiple targets, **Target i/n** identifies the target shown by the progress bar. The overall files scanned count is cumulative and does not restart for each target.

Flatpak standalone scans estimate files on the host, including hidden app data. Estimates count candidates, not guaranteed results: filesystem conditions and ClamAV filtering can change the actual count. If an estimate is unavailable or exceeded, progress is shown as approximate or indeterminate while the scan continues. Root-level targets may intentionally use indeterminate progress. These estimates do not change what native or daemon scans cover or the inputs they use.

## Results and detections

ClamUI displays clean, infected, error, or cancelled results with a file path and ClamAV detection name. A cancelled scan keeps the partial result collected before cancellation. Severity badges are guidance derived from detection names, not proof of actual malware behavior. Treat critical/high detections urgently; for uncertain, low, or heuristic detections, quarantine first and investigate.

**Quarantine** copies the file to owner-only storage, hashes it with SHA-256, and verifies that hash when restoring. It is safer than deleting immediately. See [quarantine](/docs/guides/quarantine/).

Open **Scan Details** for an expanded result view. Choose **Copy** to place the displayed details on the clipboard.

The **Scan Details** dialog keeps focus inside it: use `Tab` and `Shift+Tab` to move between **Copy** and **Close**. `Escape` closes it and returns focus to its **Fullscreen** opener.

When notifications are enabled and permitted by the desktop, a completed scan sends a native notification. Use its **Show Scan** action to return to the scan results.

## Test with EICAR

Use the built-in **EICAR Test** button after installation. It creates a harmless, standard detection test; delete or quarantine the resulting EICAR item when finished. Do not test with real malware.

## Removable and network storage

Enable **Preferences → Device Scan** to scan `removable`, `external`, and optionally `network` mounts. Set a maximum size (`0` means unlimited), a post-mount delay, notifications, optional auto-quarantine, and battery skipping. Review targets and results before opening files; never disconnect a device during its scan.

## Speed and safety

A daemon keeps signatures in memory and is better for repeated scans. Exclusions can reduce work, but never exclude the whole target, Downloads, or documents just to make a scan finish faster. Archive limits protect against resource-exhaustion archives; configure them in [Configuration](/docs/reference/configuration/).