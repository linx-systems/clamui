---
title: How to scan a USB stick or a downloaded file on Linux
description: A step-by-step guide to checking removable drives and downloads with ClamAV and ClamUI, what a clean result means, and what to do when something is flagged.
date: 2026-12-16
authors: pdzly
cover:
  alt: "A USB stick next to a check mark, below the ClamUI logo"
  image: ../../../assets/blog/scan-usb-and-downloads.svg
tags:
  - clamav
  - linux
  - usb
  - security
excerpt: "A USB stick from a colleague or a file from a site you do not know: here is how to check it before you open it, with and without a graphical app."
---

Your distribution's repositories rarely hand you malware. A USB stick someone gave you, an installer from a vendor site or an attachment can. This guide shows how to check those with ClamAV, and where the check stops being useful.

## Before you start

- **ClamAV and its signature database must be current.** In ClamUI, open **Database** and click update, or run `freshclam` on the host.
- **Prove the scanner works first.** Click **Run EICAR Test**. It scans a harmless test file and should report exactly one detection. If it does not, fix that before you trust any "clean" result.

## Scan a downloaded file

1. Open **Scan** (`Ctrl+2`).
2. Drop the file into the window, or use **Add Files**.
3. Click **Start Scan**.

To check everything in your download folder, use **Quick Scan** on the Dashboard. It scans `~/Downloads` right away.

On the command line:

```bash
clamui scan ~/Downloads/installer.AppImage
```

The exit code is `0` for clean and `1` for infected, so scripts can react to the result.

## Scan a USB stick

### Once, by hand

1. Plug in the stick and let your file manager mount it.
2. In ClamUI, add the mount point as a folder (usually under `/run/media/<user>/` or `/media/<user>/`).
3. Start the scan and **do not unplug the stick until it finishes.**

### Automatically, every time

Turn on **Preferences → Device Scan**. ClamUI then scans new mounts on its own.

| Option | Default | Why you might change it |
| --- | --- | --- |
| Device types | removable, external | Add `network` for shares, `internal` for extra disks |
| Max device size | 32 GB | Raise it, or set `0` for no limit |
| Delay after mount | 3 seconds | Raise it for slow sticks |
| Notify | on | Keep it on, you want to know |
| Auto-quarantine | off | Leave it off until you trust the setup |
| Skip on battery | on | Scans of large drives drain a laptop quickly |

If a device is skipped, the debug log names the first reason, without mount paths, volume names or UUIDs.

## Read the result

The result page starts with a verdict: clean, threats found, error or cancelled. Each detection shows its path and the ClamAV signature name.

- **Clean** means ClamAV found no known signature. It does not mean the file is safe (see below).
- **Threats found:** do not open the file. Look at the signature name. A `Win.Trojan...` name on a Linux-only tool is suspicious. A `PUA.` prefix means "potentially unwanted application" and is usually less severe.
- **Error:** an unreadable file, or an archive over the configured limits. Treat the file as unchecked, not as clean.

Severity badges in ClamUI come from the signature name. They are a hint, not proof.

## When something is flagged

1. **Quarantine** the file. It moves to owner-only storage, and ClamUI records its original path, detection name and SHA-256. It can no longer run from where it was.
2. If you think it is a false positive, get a second opinion, for example by checking the file's hash on [VirusTotal](https://www.virustotal.com/). Only upload files you are allowed to share.
3. If it is a false positive, **Restore** it. ClamUI verifies the hash and never overwrites an existing file.
4. If it is real, **Delete** it. This cannot be undone.

Quarantine is isolation, not a backup. Do not quarantine a file you need and then forget about it.

## What a clean scan does not tell you

- ClamAV matches **known** signatures. New or targeted malware passes.
- A scan does not show that a download came from the real vendor. Compare the checksum or signature the vendor publishes.
- Encrypted archives cannot be inspected.
- A scan on your Linux machine mostly protects **other people**. A Windows macro document or `.exe` cannot hurt you here, but it can hurt the colleague you forward it to.

## A habit that helps

1. Download from the vendor's own site.
2. Verify the published checksum or signature.
3. Scan.
4. Only then open or run it.

Scanning is the third step, not the first. For where a scanner fits in the bigger picture, read [Do you need antivirus on Linux?](/blog/do-you-need-antivirus-on-linux/).

## Try it

ClamUI is free and open source. See [Install](/docs/installation/) and the [scanning guide](/docs/guides/scanning/).
