---
title: "Real-time protection on Linux: how ClamAV on-access scanning works, and its limits"
description: How clamonacc and fanotify scan files when they are opened, what that covers, what it costs, and what ClamUI does and does not do for it today.
date: 2026-12-28
authors: pdzly
cover:
  alt: "ClamUI logo next to the on-access flow: a program opens a file, clamonacc holds the open, clamd returns the verdict"
  image: ../../../assets/blog/real-time-protection.svg
tags:
  - clamav
  - linux
  - security
excerpt: ClamAV can scan files the moment a program opens them, and even block the open. This post explains how clamonacc does that with the kernel's fanotify interface, where it stops, what it costs, and which parts ClamUI sets up for you.
---

On Windows, "real-time protection" is a switch that is on by default. On Linux with ClamAV, it is a separate program, `clamonacc`, that you configure and start yourself. It works well for a few folders. It is not built to guard a whole desktop. This post explains why, and where ClamUI helps.

For the basics of `clamd`, `freshclam` and the signature database, read [How ClamAV actually works on your desktop](/blog/how-clamav-works-on-your-desktop/) first. This post goes deeper into the on-access part.

## What happens when a file is opened

On-access scanning has three parts:

1. **The kernel.** Linux has an interface called fanotify. A program can ask the kernel to be told when files in certain places are opened, and, with the right permissions, to make the opening program wait for an answer.
2. **clamonacc.** The on-access client. It runs as root, because only root may register for these events. It does not scan anything itself.
3. **clamd.** The ClamAV daemon. clamonacc hands each file to clamd, clamd checks it against the signatures and returns a verdict.

So when a program opens a file in a watched folder, the kernel reports it to clamonacc, clamonacc asks clamd, and clamd answers "clean" or "infected". What happens next depends on the mode.

### Notify-only and prevention

- **Notify-only** (the default): the program opens the file right away. The scan runs alongside, and an infected file is reported, not stopped.
- **Prevention** (`OnAccessPrevention yes`): the program waits until clamd has answered. If the file is infected, the open fails with "Operation not permitted".

Prevention needs a kernel built with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. ClamAV's documentation notes that some distributions turn it off. You can check yours:

```bash
grep FANOTIFY /boot/config-$(uname -r)
```

If `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` is not set, clamonacc still scans and reports, but it cannot block.

### Which folders are watched

You list folders with `OnAccessIncludePath` in `clamd.conf`. clamonacc watches them recursively. To follow new subfolders as they appear, it uses a second kernel interface, inotify. ClamAV calls this Dynamic Directory Determination (DDD).

`OnAccessExtraScanning` uses inotify as well: it also scans files when they are created or moved into a watched folder, not only when they are opened.

inotify has a per-user limit on how many folders it can watch. ClamAV's documentation names 8192 as the default and shows how to raise it. A large tree such as a whole home folder with source checkouts can hit that limit. If it does, either raise the limit, watch fewer folders, or turn off DDD (`OnAccessDisableDDD`) so that only the top level of each path is watched.

ClamAV refuses `/` as an include path. With prevention on, system processes would wait for scans of their own files, and the documentation warns that this can lock up the system.

## What it covers, and what it does not

On-access scanning checks a file when a program on this machine opens it in a watched folder. That is useful for a narrow set of cases: a browser saves a download, an archive is unpacked, a file is copied from a USB stick into a watched folder.

It does not:

- **watch folders you did not list.** A file saved somewhere else is not checked until you scan it on demand.
- **watch running programs.** ClamAV checks files against signatures. It does not observe what a program does after it starts.
- **catch malware without a signature.** The same limit as an on-demand scan. New or targeted malware passes.
- **scan files above the size limit.** `OnAccessMaxFileSize` sets an upper bound, 5 MB by default in ClamAV's sample configuration. Larger files are not scanned.
- **tell you much by itself.** ClamAV's documentation says clamonacc "will operate silently" unless you pass `--log`. In notify-only mode, a detection you do not log is a detection nobody sees.

## What it costs

We have not benchmarked clamonacc, so here are the costs in kind rather than in numbers:

- **Memory.** On-access scanning always needs clamd, and clamd keeps the whole signature database in RAM while it runs. The [earlier post](/blog/how-clamav-works-on-your-desktop/) quotes ClamAV's own figure for that.
- **Waiting on file opens.** In prevention mode, every open in a watched folder waits for clamd. In a Downloads folder that is rarely noticeable. In a folder that build tools, an IDE or a browser profile touch thousands of times a minute, it can be. Keep busy folders out of the include paths.
- **Failures become blocked files.** With prevention and `OnAccessDenyOnError` both on, a file is also blocked when its scan fails or clamonacc cannot reach clamd. That is the strict choice, and it means a stopped daemon can make files in watched folders unreadable. ClamAV defaults it to off for that reason.

## A setup that is worth it

For most desktops, on-access scanning makes sense for one or two folders where new files arrive:

```text
OnAccessIncludePath /home/<user>/Downloads
OnAccessExcludeUname clamav
OnAccessPrevention yes
```

`OnAccessExcludeUname` matters: clamd opens the file to scan it, and without this line that open would trigger another scan of the same file. Use the account your clamd actually runs as. On Fedora it is not `clamav`.

Then start clamonacc with root rights. Many distributions ship a systemd unit for it, but names and defaults differ. Check what yours provides and whether it passes `--log`. To test, download the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) into the watched folder and run `cat` on it. With prevention on, you get "Operation not permitted".

Everything else on the machine stays with on-demand and scheduled scans.

## What ClamUI does for on-access scanning today

ClamUI does not have its own real-time scanner. It configures ClamAV's.

**What it does:**

- **Preferences → On-Access** edits the on-access options in the host's `clamd.conf`: include and exclude paths, prevention, extra scanning, deny on error, DDD, threads, maximum file size, timeout, retry attempts, and the excluded user name, user ID or root user.
- It refuses to save include paths unless at least one loop-prevention exclusion is set (user name, user ID or root).
- It writes the file through a small privileged helper that you approve once through polkit, also from the Flatpak. The helper accepts only allowlisted options.
- After saving, it restarts the ClamAV daemon and the `clamav-clamonacc` service if they are already running, so the new settings take effect.
- On NixOS, where `clamd.conf` is managed by the system configuration, ClamUI shows the settings read-only and points to the NixOS option instead.

**What it does not do (yet):**

- It does not install, enable or start clamonacc. If clamonacc is not running, saving these settings changes the file and nothing else.
- It does not show clamonacc's detections. They go to clamonacc's log or to wherever your distribution's service sends them, not to ClamUI's history or notifications.
- It does not expose `OnAccessMountPath`, the alternative mode that watches whole mounts in notify-only mode.

Everything else in ClamUI, such as scheduled scans, Device Scan and Quick Scan, is on-demand scanning. If you want a file checked as it arrives, on-access scanning is the tool. If you want to know whether anything bad is already on the disk, a scheduled scan is.

## Sources

- [ClamAV documentation: On-Access Scanning](https://docs.clamav.net/manual/OnAccess.html)
- [ClamAV documentation: clamd.conf](https://docs.clamav.net/manual/Usage/Configuration.html#clamdconf)
- [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)
- [ClamUI settings guide](/docs/guides/settings/)
