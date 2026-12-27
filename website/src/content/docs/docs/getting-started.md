---
title: Getting started
description: Launch ClamUI, update definitions, run a first scan, and handle a detection.
---

## 1. Launch ClamUI

Open **ClamUI** from your application menu, or run the command for your package:

```bash
flatpak run io.github.linx_systems.ClamUI
clamui
# Replace VERSION with the downloaded release version.
./ClamUI-VERSION-$(uname -m).AppImage
```

Pass a file or folder to pre-load it as a scan target:

```bash
flatpak run io.github.linx_systems.ClamUI /path/to/file-or-folder
clamui /path/to/file-or-folder
```

## 2. Update definitions

Open **Database** and click update, or run host `freshclam`:

```bash title="Update ClamAV definitions"
sudo freshclam
```

:::note
On Debian and Ubuntu the `clamav-freshclam` service already updates in the background. A manual `freshclam` then reports a locked log file. That is expected.
:::

## 3. Run the first scan

1. Open **Scan** (`Ctrl+2`).
2. Click **Quick Scan** to scan `~/Downloads`, or use **Add Files** / **Add Folders**. You can also drop files into the window.
3. Click **Start Scan** and wait for the verdict banner.
4. Click **Run EICAR Test** once to confirm detection works. [EICAR](https://www.eicar.org/download-anti-malware-testfile/) is a harmless test pattern.

Exit codes match ClamAV: `0` clean, `1` threat found, `2` error.

## 4. If a threat is found

:::caution[Do not open the file]
Quarantine first. It is reversible and ClamUI checks the SHA-256 hash before any restore. Restore only a confirmed false positive.
:::

Read [quarantine](/docs/guides/quarantine/) and [false positives](/docs/guides/faq/#are-false-positives-possible) next.

## Views and shortcuts

ClamUI opens on the **Dashboard**. The sidebar shows Dashboard, Scan, Database, and Quarantine; the other views sit under **More**, which opens by itself when you reach one of them by shortcut or link. **Documentation** at the bottom of the sidebar opens these docs in your browser.

| Shortcut | View | Shortcut | View |
| --- | --- | --- | --- |
| `Ctrl+1` | Dashboard | `Ctrl+6` | Quarantine |
| `Ctrl+2` | Scan | `Ctrl+7` | Statistics |
| `Ctrl+3` | Database | `Ctrl+8` | Audit |
| `Ctrl+4` | Logs | `Ctrl+9` | Network |
| `Ctrl+5` | Components | `Ctrl+,` | Preferences |

Next: [scan targets and results](/docs/guides/scanning/), [profiles](/docs/guides/profiles/), [scheduled scans](/docs/guides/scheduling/).
