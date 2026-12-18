---
title: Scan with YARA rules
description: Add YARA-X and community rules from YARA Forge as a second engine next to ClamAV.
---

ClamUI can check files with [YARA-X](https://virustotal.github.io/yara-x/) and a rule package from [YARA Forge](https://yarahq.github.io/) after ClamAV has scanned them. It is off by default. Turn it on in **Preferences → YARA-X → Enable YARA-X Rules**; ClamUI then downloads the selected package.

## Rule packages

| Package | What it contains |
| --- | --- |
| **Core** (default) | High-confidence rules with the fewest false positives |
| **Extended** | More rules, some with a higher false-positive rate |
| **Full** | All rules, including noisy ones; expect false positives on ordinary files |

ClamUI downloads the package from the YARA Forge releases on GitHub, checks it against the SHA-256 checksum GitHub publishes for the release asset and compiles it. A package without a published checksum, or one that does not match, is not installed; the rules you have stay active. Rules that YARA-X cannot compile are skipped one by one and counted on the settings page. While ClamUI runs it checks for a new release once a week; **Update Rules Now** checks right away. Only one update runs at a time, also across windows and the CLI.

The rules live in the data folder:

| Native | Flatpak |
| --- | --- |
| `~/.local/share/clamui/yara/` | `~/.var/app/io.github.linx_systems.ClamUI/data/clamui/yara/` |

## What gets scanned

- Scans you start in ClamUI and device scans run YARA-X after ClamAV on the same files, with the same exclusions.
- Scheduled scans use ClamAV only. They do not load YARA rules and do not update them.
- Files larger than 64 MiB and files on kernel pseudo filesystems such as `/proc` and `/sys` are skipped, so a scan of `/` does not hang on them.
- Matching the rules against one file stops after 30 seconds. Reading the file before that has no separate limit; the 64 MiB cap keeps it short.

## Rule matches

A match shows up in the threat list with a **Rule match (YARA)** badge, named `YARA.<rule name>` after the highest-scoring rule that matched. The scan log lists every rule that matched a file.

A rule match is an indicator, not confirmed malware. Even the core package flags legitimate tools now and then, and extended and full flag more. Check the file before you act on it, for example with VirusTotal or by looking up the rule in the package.

- **Quarantine All**, quarantine before shutting down, device scans with automatic quarantine and `clamui scan --quarantine` leave rule matches in place; `clamui scan --quarantine` says how many it left. Move a matched file to quarantine with its own **Quarantine** button.
- **Exclude** adds the file to the exclusions, which apply to ClamAV and YARA-X alike.

## Licenses

The rules are not part of ClamUI. YARA Forge collects them from many public repositories, and each rule keeps the license of its source, for example the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License), CC BY-SA 4.0, BSD or Apache 2.0. The downloaded `.yar` rule file in the data folder names every source repository with its license, and every rule names its author in its metadata. If you share rules or matches, credit the authors as their license requires.

## Command line

```bash
clamui yara status
clamui yara update --tier extended
clamui yara scan ~/Downloads
clamui yara scan --rules my-rules.yar --json file.bin
```

`clamui yara update --tier` also makes that tier the selected one, as choosing it in Preferences does. `clamui yara scan` uses the installed package, or the file given with `--rules`. It exits with 0 when nothing matched, 1 when a file matched, 2 when it could not check everything (no usable rules, a missing path, an unreadable file or folder) and 130 when it was cancelled. See the [CLI reference](/docs/reference/cli/).

## Builds without YARA-X

The engine is a build option of the desktop app. In a build without it the settings page says so and `clamui yara` reports that the engine is not included; ClamAV scans work as before.
