# Changelog

## [Unreleased]

### Fixed

- The window no longer comes out of the tray when the computer goes to standby or the screen locks on GNOME-based desktops such as Zorin OS. GNOME stops its tray extension on the lock screen, and ClamUI took that as a lost tray. If the tray stays away, starting ClamUI again shows the window. (#711)

## [0.7.0] - 2026-12-30

### Added

- Optional second scan engine: **Preferences > YARA-X** adds YARA-X with a community rule package from YARA Forge (core, extended or full). ClamUI verifies the download against its published SHA-256, updates it weekly, and checks files after ClamAV in scans you start and in device scans; scheduled scans stay ClamAV only. Matches appear as rule matches with a false-positive notice and are never quarantined automatically. `clamui yara status|update|scan` covers the same from the command line. See the [YARA guide](https://clamui.com/docs/guides/yara/). (#655, #656)
- **Behavior > Appearance** has a theme choice: System, Light, Dark, High Contrast and Sepia, plus your own `.css` themes from the `themes` folder in the configuration directory. An optional `custom.css` in the configuration directory itself is loaded after the theme and applied as soon as it is saved. `CLAMUI_NO_CUSTOM_CSS=1` skips both for one start. The variables themes can set are listed in the [appearance guide](https://clamui.com/docs/guides/appearance/). (#559, #560)
- A running scan has an option to shut down the computer when it finishes, off by default and per scan. It asks the system for permission when you turn it on, starts a 60-second countdown you can cancel, and never shuts down after a cancelled or failed scan. Threats can be moved to quarantine first. The Flatpak needs access to `org.freedesktop.login1` for this. (#216, #525)
- **Behavior > Window Behavior > Start at Login** starts ClamUI in the tray when you log in. Native packages and the AppImage write an XDG autostart entry; the Flatpak asks the desktop through the Background portal. A login start goes to the tray even when **Start in System Tray** is off and leaves an already running ClamUI alone. (#651)
- VirusTotal request limits can be set under **Preferences > VirusTotal > Request Limits** (default 4 per minute and 500 per day, 0 for no limit). The daily count survives restarts and is shared by the app and the command line. (#484, #492)
- A running VirusTotal scan shows its current phase and can be cancelled. (#480, #488)
- An AppImage for 64-bit ARM (`ClamUI-<version>-aarch64.AppImage`) with its own update channel. (#195, #524)
- Native NixOS support: a flake with the package, a NixOS module and a Home Manager module. ClamUI detects NixOS, shows ClamAV settings managed by NixOS read-only and finds administrator tools in the system generation. (#561, #562, #563, #565, #703)
- A privileged-helper package for Arch Linux and Manjaro (`clamui-privileged-helper-<version>-1-x86_64.pkg.tar.zst`), so the Flatpak and the AppImage can change protected ClamAV settings there. **Install Helper** installs it with pacman after checking its signature. The official `clamui` package still includes the helper and needs nothing extra. (#705, #706)
- ClamUI remembers the size and maximized state of the main window. (#499, #508)
- The sidebar has a **Documentation** button that opens the ClamUI documentation in the browser. (#688)
- The ClamAV Daemon log tab shows a countdown to the next refresh. (#672)
- Swedish, Japanese and Turkish translations. Japanese was contributed by WhiteRaven777, Turkish by umitsolmz. (#489, #657, #685, #686)

### Changed

- VirusTotal looks up the SHA-256 hash first and asks for permission before it uploads an unknown file. The dialog explains that VirusTotal shares uploaded files. Unknown files and unfinished analyses are no longer shown as clean. (#478, #479, #487)
- VirusTotal requests respect `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, and otherwise the desktop proxy settings. SOCKS proxies are not supported and are reported as such. (#486, #493)
- The sidebar shows Dashboard, Scan, Database and Quarantine; the other views are in a **More** group. The `Ctrl+1` to `Ctrl+9` shortcuts are unchanged. (#688)
- **Clear Old Items** in Quarantine is now **Delete Items Older Than 30 Days** and asks before it deletes, naming the number of items. (#542, #639)
- **Quit** in the tray menu asks for confirmation while a scan runs. (#581, #638)
- Acknowledged audit warnings and deep scan results are kept across restarts. An acknowledged warning returns after the check has passed, or when it fails or warns for another reason. (#501, #510)
- The VirusTotal button is available only for a single file, with the reason shown otherwise. (#648)
- Statistics show dates, times and numbers in the language chosen in ClamUI. (#657)
- Clicking the selected log entry again closes its details. (#502, #511)
- The main scan buttons keep their labels in the default window size, wide dashboards show one Quick Scan button, and narrow windows no longer have empty space under page titles, and the Quarantine page no longer repeats its title and labels. (#640, #645, #646, #647)

### Fixed

- **Keyring in the Flatpak:** the keyring works again on hosts with an older `xdg-dbus-proxy`, such as Debian 12. ClamUI 0.6.2 reported it as unavailable there; stored VirusTotal keys are found again. (#494, #495)
- **Scheduled scans:**
  - Wireless mice and keyboards no longer count as a laptop battery, which made desktops skip scheduled scans. (#570, #582)
  - After an AppImage update, the schedule is repaired the next time ClamUI starts if the old file is gone. Paths with quotes, backslashes or `%` are passed on correctly. (#572, #574, #585, #635)
  - Changing between systemd and cron removes the old schedule, and turning scheduled scans off clears both. An unreadable crontab is left untouched. (#529, #571, #584)
  - Each scheduled scan writes one history entry that includes the quarantine outcome. (#537)
- **Scanning:**
  - Folder name exclusions such as `build` apply only below the scan target. A target inside a folder with such a name was reported as clean with 0 files scanned. (#588, #636)
  - Exact path exclusions are matched literally, and files with names that are not valid UTF-8 are no longer dropped from scan targets. (#579, #596, #599, #603)
  - Several scans in the Flatpak no longer interfere with each other's file list. (#624, #626)
  - The Scan page says when the ClamAV scanner is not installed and how to install it, instead of failing with "No such file or directory (os error 2)." (#544, #671)
  - A scanner that is killed by a signal is reported with the signal and a hint about low memory. (#595, #632)
  - Incomplete daemon scans are reported as incomplete, and results stay available when the history cannot be written. (#529)
  - Quick Scan stays on `~/Downloads` when no download folder is configured, instead of scanning the whole home folder. (#622, #623)
- **Quarantine:**
  - Files can be restored into home folders below `/var/home`, as on Fedora Silverblue, Kinoite and Bazzite. (#568, #569)
  - Files with very long names can be quarantined, and a failed move no longer leaves a stale entry. (#589, #590, #601, #602)
  - Entries whose stored file is gone can be deleted when ClamUI can confirm that the quarantine folder is still the original one. Entries stored by 0.6.2 or earlier are kept in that case. (#591, #633, #641)
  - The Quarantine page updates after files are moved there from Results. (#547)
- **Database updates:**
  - Manual updates restart the freshclam service, because a signal during a download could end it. (#576, #634)
  - The Database page works again when the configured `freshclam.conf` is readable only by root, as on Fedora. (#549, #550)
  - Version numbers in FreshClam output are no longer mistaken for rate limits or locks. (#575, #587)
  - The tray shows Protected after an update request when the database is already current. (#668)
- **Configuration:** saving ClamAV settings keeps the file's encoding and line endings. Concurrent changes to profiles from the app and the command line are both kept. (#573, #580, #583, #586)
- **Privileged helper:** a missing helper is explained in plain words with a link to the repair instructions, and hosts without a helper installer get a notice instead of a dialog that leads nowhere. The authorization prompt describes both reading and writing. (#613, #614, #615, #617, #618, #637)
- **Audit:** a missing ClamAV installation counts as an essential check, so the summary no longer says Protected. (#539)
- **Window:** starting ClamUI again shows a hidden or minimized window, "Cancel Scan and Close" closes without asking twice, and the window no longer flashes the default colors at startup. (#500, #509, #577, #578, #597, #598, #625, #627)
- **File managers:** the Dolphin, Nemo and Nautilus integrations install on systems where `/home` is a symlink. (#566, #567)
- **Command line:**
  - Relative paths work in the AppImage. (#628, #629)
  - Missing scan targets are reported and end with a scan error, cancelled scans say so, and `SIGTERM` and `SIGHUP` stop the scanner too. In scripts, start the Flatpak with `flatpak run --die-with-parent` so that the scan stops with it. (#594, #609, #610, #612, #616, #620, #621, #631)
  - Global options work before a subcommand, paths that are not valid UTF-8 are accepted, and exit codes stay correct when stderr cannot be written. (#548, #558, #592, #604, #608, #611)
  - History and quarantine lists use the local time zone. (#593, #630)
- VirusTotal history entries name the file and its SHA-256, notifications state the result, engine totals count only engines that returned a verdict, and the "When API key is missing" preference is honored. (#481, #482, #483, #485, #488, #491)
- Preferences no longer show a clamd connection error when ClamUI uses `clamscan` instead. (#619, #673)
- Error messages no longer start with "Error:", a "Cancelling scan…" notice no longer stays after the scan has ended, longer translations fit on the Results, Database and Network pages, window buttons show their hover state, and red buttons have a visible focus ring. (#517, #520, #528, #547, #644)

### Security

- The VirusTotal API key is sent only to `https://www.virustotal.com`, also for large files, and Preferences show only its first four characters. (#696, #697, #698, #699)
- ClamUI reads and writes ClamAV configuration only at known ClamAV locations, in the configured file, or in a `.conf` file you picked in the file dialog. If a path saved by an earlier version is a link to a file elsewhere, select the file the link points to instead. (#694, #701)
- The interface can only open ClamUI's own folders and files in other applications. (#695, #700)
- Restored files are verified before they are written back, database updates with administrator rights use trusted system programs only, and configuration values are checked before they are saved. (#530, #538)
- Debug log exports include only ClamUI's own log files. (#538)
- Updated `serde_json` for RUSTSEC-2026-0649 and RUSTSEC-2026-0650. (#514)
- Updated `zbus` and `zvariant` for RUSTSEC-2026-0724, RUSTSEC-2026-0740 and RUSTSEC-2026-0741. D-Bus messages from other programs could cut ClamUI off from the bus or use up its memory. (#708)

### Maintenance

- Releases include the Flatpak bundles, snaps, both AppImages, the Flathub sources and checksums built in CI, following a written release checklist. (#654)
- CI runs the native desktop tests, mutation tests for changed core code, a check of the Nix dependency hash, and checks for pull request titles and DCO sign-off. (#527, #662, #663, #704)
- Added CODEOWNERS, audited runner egress and dependency audits for the fuzzing and website lockfiles. (#536, #661)
- Languages that are not fully translated stay out of the language picker as drafts; Estonian is the first. (#507, #515, #516, #521)
- Updated Tauri to 2.13 and the other Rust and npm dependencies. (#504, #505, #553, #554, #660, #681, #689)
- Removed unused crates, scripts and test screenshots. (#532, #533, #653)
- Website: an accessibility statement, refreshed screenshots, and blog posts on scanning USB sticks and downloads, scan targets, on-access scanning and other ClamAV interfaces. (#523, #540, #650, #687, #702)

## [0.6.2] - 2026-12-04

### Added

- The notification shown after changing the language now has a **Restart Now** button that restarts ClamUI and applies the new language. The old window stays open until the restarted ClamUI confirms its start, a failed start leaves it untouched, and a restart is refused while a scan, a virus definition update, or a privileged-helper installation is running. The notice shown after toggling the system title bar offers the same button. (#400, #428, #432)
- The tray icon now shows a busy state while a scan or a database update runs: a spinner badge (static when the desktop disables animations), a tooltip with the operation, target and progress, and a "Scanning..." or "Updating..." menu entry that opens the matching page. A later failure never hides a reported threat. (#411, #454)
- ClamUI now draws its own minimize, maximize and close buttons in the header bar, and a right-click on an empty header bar opens the window manager menu. **Behavior > Window Behavior > Use System Title Bar** switches back to the system title bar; it is on by default on KDE Plasma and tiling window managers. (#397, #409)
- The Network page has two selectable layouts, a table and a view grouped by program, with plain-language reachability and service names, the interface scope, the capture time, and VirusTotal lookups for public IPs only. **Show all processes (administrator)** takes one authorized snapshot of the sockets. (#448)
- Added Device Auto-Scan diagnostics to the debug log: mount signals and the first reason a device was skipped, without mount paths, volume names or UUIDs. (#405, #412)
- Added a CLI reference with examples to the documentation.

### Fixed

- The Flatpak window no longer stays blank on hosts with WOFF/WOFF2 fonts (for example `fonts-katex`). fontconfig 2.17 in the GNOME 51 runtime lists them without a family name, which hangs WebKitGTK 2.54 (WebKit bug 325185); the Flatpak now hides them from fontconfig. (#361, #475)
- Existing files and folders named like CLI subcommands now open in the graphical scan view. Use `clamui --open` or `clamui --` to pass paths explicitly. (#379)
- Flatpak daemon scans no longer fail with "Not a regular file" for files whose names contain line breaks or whose paths are very long on systems where AppArmor confines clamd (Debian, Ubuntu). ClamUI retries such files as a stream and reports files larger than `StreamMaxLength` as skipped instead of scanning them only partly. In daemon scans, exclusion rules copied from a `file://` path that ClamUI shows for names that are not valid UTF-8 now exclude that file or folder. (#451, #455)
- Standalone scans with an unreadable ClamAV database now say so and point to read access through the system's ClamAV configuration or the daemon backend, instead of ending with "No files could be scanned." (#172, #426)
- A failed FreshClam custom signature update now names the failing source and links to its row in the configuration editor, with URL credentials, paths, query parameters and proxy secrets redacted. Manual and forced updates no longer write to the host log, and a rate limit no longer discards the live databases. (#306, #427)
- FreshClam configuration discovery now looks under the FreshClam installation prefix before distribution paths when `clamconf` is unavailable, and forced updates read `DatabaseDirectory` after authorization so root-only configurations work. (#430)
- Updates through the running freshclam service are no longer reported as completed when the service did not update the database. A stale database (older than three days) waits up to 60 seconds for a newer daily version and otherwise shows a warning with the database age and a pointer to the service log. (#458)
- After a failed or partial protected save, ClamUI checks the helper version again and, when the installed helper does not match the application, offers the existing installer. (#401, #404)
- Host commands whose output ClamUI parses now run with a neutral locale that `LANGUAGE` cannot override, also from the Flatpak. German desktops no longer see the UFW status reported as "could not be inspected safely". (#421, #424)
- Direct `TZ` rules that end on day 365 in common years, or use signed or over-24-hour transition times, resolve like before the move to `jiff`. History and statistics timestamps keep their local time. (#431, #429, #453)
- Selection lists and number fields no longer use the grey native WebKitGTK look, and focus outlines appear only around text entry and for keyboard focus, so closely spaced controls no longer show overlapping rings and buttons no longer keep a ring after mouse use. (#396, #399, #402, #406, #410)
- The app and the website share one brand palette that follows the icon colors, with WCAG AA contrast for text and focus rings and the system accent color on the active sidebar item. (#457)

### Changed

- Replaced the header bar's menu button with an About button that opens the About dialog directly. Preferences stay in the sidebar, and `Ctrl+,` and `Ctrl+Q` keep working. (#398, #403)
- `clamui-core` now uses `jiff` instead of `chrono`. Stored and displayed dates stay byte-identical; only hand-edited timestamps differ (leap seconds fold to `:59`, years are limited to -9999..9999). (#415, #425)
- Updated `secret-service` to 6.0.0, `@babel/parser` to 8.1.3, and `@astrojs/starlight` on the website. (#417, #449, #462)
- Flatpak recipes remove the build-only Node and Rust SDK extensions after the build, so Flathub installs no longer download them (about 2 GB). (#395)

### Removed

- Removed the unused tray-minimize preference. Use **When closing window** or **Start in System Tray** to configure tray behavior. (#379, #393)

### Maintenance

- Added CI checks: cargo-fuzz for the ClamAV parsers, `cargo-deny` for Cargo dependencies, gitleaks for secrets in the git history, zizmor for workflows, axe-core accessibility checks for the website and the desktop UI, and Lighthouse budgets for the website. (#391, #440, #443, #445, #446, #442)
- Every release now publishes a CycloneDX SBOM, and the repository is REUSE compliant. (#441, #444)
- Isolated frontend test mocks and pinned the language used by firewall tests. (#422, #423)
- Website: added a blog with comments, share buttons and SEO basics, a Weblate link for translators, a README screenshot with Flathub badges and Arch Linux install instructions, and improved contrast on small screens. (#460, #461, #465, #459, #452)

## [0.6.1] - 2026-11-28

### Added

- Modernized the desktop with a dashboard layout: a new Dashboard start page with Quick Scan hand-off to its own Scan page, refreshed navigation, and a results page that leads with a clear verdict banner and scan target. (#351, #340)
- Added a clear security overview to Audit with a Protected / Action recommended summary derived from essential checks (virus database freshness, ClamAV daemon, firewall), optional hardening collapsed by default, and no UFW warning while another firewall manager protects the system. (#322)
- Added acknowledgements for security audit warnings: acknowledge a warning for an unchanged check, review acknowledged checks in their own section, and revoke at any time. An unreadable acknowledgement store never aborts the audit. (#329)
- Expanded the Audit Open Ports details with listener addresses, binding scope, and available process information.
- Added an explicit administrator-authorized UFW status check for unknown Audit results without changing firewall settings.
- Added an Audit checkbox to hide missing optional items without changing audit totals.
- Added independent OpenSnitch service and graphical-interface checks to the application-firewall audit, with an explicit GUI launch action when available; Portmaster remains a separate check. (#241)
- Added startup diagnostics for a blank or gray window: the app now shows a JavaScript or render error in the window instead of leaving it blank, records its native startup stages, writes one `startup-watchdog` warning to the debug log when the interface has not appeared after ten seconds (naming whether native startup, the UI thread, or the web page is stuck), and ships `scripts/inspect-blank-window.py` to inspect the web view of a blank window (the WebKit inspector can itself freeze the start on some systems, so the script and the troubleshooting page say to compare with a start without it). Set `CLAMUI_STARTUP_TRACE=1` to print the stages. (#361)
- The desktop app now follows the system accent color from the XDG desktop portal (`org.freedesktop.appearance` `accent-color`), including live changes without a restart, and keeps the built-in blue when no accent is set. (#325)
- Added openSUSE Tumbleweed and Leap to the distro-aware install commands (zypper) and Audit checks (automatic updates via `os-update.timer`, pending reboot via `/run/reboot-needed`). (#367)
- Added a classic-confinement snap package build. (#357)
- Added descriptive notes and code term formatting to the On-Access Behavior settings. (#362)

### Changed

- Preferences now save automatically instead of requiring a separate Save section: non-privileged changes save when you leave a settings section, and all pending changes save when you close the Preferences window or click the new persistent Save button in its header (enabled only while changes are pending). Changes needing the privileged helper are batched into a single authorization prompt rather than one per section; a failed privileged save keeps your edits pending and shows a persistent error, while a successful save shows a brief confirmation toast. (#346)
- Editable path lists (On-Access include and exclude lists, scheduled scan targets) now show new entries first, span the full width, and support reordering by dragging, with arrow keys on the handle, or with up and down buttons. (#342)
- Improved the signature database editor and provider list with full-width URLs, clearer actions, and external-link indicators.
- Removed the unavailable URLhaus database recommendation; existing custom databases are unchanged.
- The header bar now blends into the main content. (#330)
- Added an icon to the About menu item.
- Updated Rust dependencies, including `tauri` 2.12.7, `gio` and `glib` 0.22.11, `sha2` 0.11, `rfd` 0.18, `rusqlite` 0.43, `zbus` 6, `uuid` 1.29.3, and `zip` 9.8.2, with a refresh of all compatible Cargo, desktop, and website dependencies; preserved existing lowercase SHA-256 hashes for quarantine records and VirusTotal lookups.
- Updated desktop tooling to Vite 8.4.0, `@vitejs/plugin-react` 6.3.0, `@babel/parser` 8.1.2, and `@tauri-apps/cli` 2.12.6, refreshed Flatpak dependency sources, and updated website dependencies with a matching Node.js 22.23.4 minimum.
- Refreshed compatible website transitive dependencies to address security advisories without forcing unsupported dependency major versions.

### Fixed

- Fixed a blank window in the Flatpak: the WebKit transport default now forces shared-memory rendering instead of fully disabling DMA-BUF, which left some WebKit versions without any usable buffer transport, while the Wayland `Error 71` mitigation is preserved. Users on the already released 0.6.0 Flatpak can follow the new troubleshooting steps. (#315, #282)
- Daemon scans of files on FUSE mounts (squashfuse, AppImage `/tmp/.mount_*`, sshfs, rclone) no longer fail with "Not a regular file ERROR": clamd cannot `fstat` descriptors from a user-owned FUSE mount, so those files are now sent with `--stream`. Pathless `fd[N]: ... ERROR` lines from clamdscan are attributed to the scanned file instead of being shown raw. (#369)
- "View Results" no longer shows "No results yet" after very large scans: the latest result is kept in memory, and only a size-bounded copy goes to session storage. (#369)
- Fixed the On-Access **Authorize read** action discarding unsaved paths and options: it now only refreshes the baseline it just read with elevated privileges, keeping pending form edits when there are any, instead of always replacing them. (#343)
- Fixed On-Access configuration failing with trusted system-tool symlinks such as Ubuntu uutils `chown`; local tool execution now resolves symlinks, checks root ownership and safe permissions for the executable and every resolved parent directory, and reports the failing path and check. (#341)
- Fixed copying Fail2ban installation commands and other text in native Wayland Flatpak sessions by using the application's GTK clipboard connection. (#328)
- Fixed Lynis audits waiting for ENTER after Homebrew ownership warnings by closing stdin while retaining cron mode. (#317)
- Daemon (clamd) scans now use clamd's thread pool instead of a single scanning thread: ClamUI splits its file list across up to 16 concurrent `clamdscan` workers, bounded by clamd's `MaxThreads`, the CPU count and the number of files. Exclusions, per-file progress, threat reporting and cancellation are unchanged, and the workers' output is combined into one scan report with a single summary and whole-scan warnings. (#225)
- Fixed Flatpak standalone scan progress estimates to count host files, including hidden app data, while retaining valid partial counts when subdirectories are unreadable. Multi-target scans now label each target and preserve cumulative file and threat counters, incomplete or exceeded estimates remain approximate and indeterminate, and genuine estimate warnings and final per-target results are preserved. (#304)
- Fixed active manual and forced database updates timing out after a fixed total duration; a configurable output-inactivity limit now stops stalled updates instead. (#307)
- Fixed SELinux detection when `getenforce` is not on the user's PATH (openSUSE, Flatpak host calls), and Audit no longer flags the inactive Linux security module when another one is active. (#368)
- Fixed host binary lookup on systems without `which`, such as minimal openSUSE images, by also probing `/usr/sbin`, `/usr/bin`, `/sbin`, and `/bin`; the automatic-updates audit check no longer reports an unknown status in that case. (#371)
- Fixed the AppImage shipping an unreadable AppDir and outdated AppStream screenshots. (#378)
- Fixed the Preferences clamd.conf section losing its card styling, sidebar labels clipping descenders, scan profile descriptions overlapping the profile dropdown, and the long "Latest scan" path overflowing its card.
- Updated `cookie` to 0.18.3 and `url` to 2.5.9, resolving RUSTSEC-2026-0594 and RUSTSEC-2026-0592. (#365)

### Maintenance

- Package builds on pull requests and pushes to master now run only when package-relevant paths change or the `build-packages` label is set; added concurrency groups, Rust caching, and job timeouts across CI. (#363)
- Brought the v0.6.0 native release mirror access fix (authenticated HTTPS Ubuntu Jammy mirrors for the Debian, RPM, and AppImage builds) back to master, which had diverged from the release branch.
- Scoped the frontend audit exception to the build-only picomatch advisory. (#339)

## [0.6.0] - 2026-11-11

### Added

- Added a Vietnamese (`vi`) translation.

### Changed

- Reduced historical-log loading to the requested entries using a validated, recoverable metadata index, retaining legacy JSON history, privacy migration, corruption recovery, external-file changes, and stable ordering; statistics now reuse parsed timestamps and aggregate trend buckets in one pass.
- Inactive log, quarantine, and statistics views now defer completion-triggered refreshes until shown, keeping retained page state and coalescing pending refreshes without losing invalidations received during an in-flight request.
- Coalesced ordinary desktop scan-progress snapshots at the native bridge while preserving every threat delta, the latest pending snapshot, terminal events, and operation-scoped cleanup; core and CLI progress remain unchanged.
- Standalone ClamAV scans now count files without retaining unused file-path lists; daemon scan inputs, pre-counted totals, and progress estimates are unchanged.
- Desktop quarantine browsing now retrieves bounded date/ID cursor pages with locale-aware literal Unicode search, stable insertion anchors, and stale-response guards; storage totals remain global and the headless CLI retains its complete legacy list.
- Updated Rust dependencies: `glib` to 0.22.10, bundled `rusqlite` to 0.41.1, `base64` to 0.23.1, `rfd` to 0.17.2, `signal-hook` to 0.4.6, `globset` to 0.4.21, `icu_locale_core` to 2.4.0, `ksni` to 0.3.7, `log` to 0.4.35, `open` to 5.4.5, `tauri-plugin-notification` to 2.8.0, `tauri-plugin-single-instance` to 2.5.5, `uuid` to 1.29.1, `zip` to 9.4.1, and the locked `tauri` resolution to 2.12.5. The `rfd` update removes its `ashpd` portal chain (`async-fs`, `async-net`, and `urlencoding`) without altering existing `zbus` consumers, Flatpak permissions, or the native GTK 3/WebKitGTK 4.1 dependency boundary.
- Updated desktop tooling: `@tauri-apps/cli` to 2.12.4, `@babel/parser` to 8.1.0, `@vitejs/plugin-react` to 6.2.1, TypeScript to 7.0.2, and Vite to 8.3.5; refreshed the Bun, Yarn, and Flatpak dependency sources. Gettext extraction uses the locked Babel parser because TypeScript 7 does not provide its former compiler API, and the desktop configuration declares Vite client types so stylesheet side-effect imports remain type-checkable.

### Fixed

- Fixed trusted native privileged helpers being marked unavailable when automatic installation or installed-package metadata is unavailable; accepted conventional numeric-leading Debian revisions after the exact application upstream version while retaining strict Flatpak package checks and signed-download and trusted-helper verification. (#278)
- Fixed Flatpak scans being blocked by a false missing-virus-database warning when definitions are present on the host; scan preflight now inspects host-side database files while preserving configured directories and metadata. (#279)
- Fixed Flatpak helper installation to support trusted system-tool symlinks, such as Ubuntu's uutils `sha256sum` wrapper, while retaining resolved-target regular-file, root-ownership, safe-write-permission, and execute checks. (#280)
- Fixed Flatpak Wayland startup compatibility by disabling WebKitGTK's DMA-BUF renderer path by default while preserving explicit environment overrides. (#282)
- Fixed large scans losing threats, skipped files, warnings, and summary counts after the 64 MiB output limit; final results and history now retain complete scan evidence for both ClamAV backends while keeping displayed output bounded, preserving exact filename identities, and preventing the CLI from reporting an infected scan as clean. (#285)
- Fixed daemon scans splitting long file-list paths or reporting spurious errors by routing paths of 1,023 bytes or more through the existing protected stdin transport; preserved shorter-path batching, exact filenames, exclusions, progress, and cancellation. (#286)
- Rejected VirusTotal uploads when the original pathname is substituted after lookup, retaining no-follow descriptor identity checks.
- Fixed CodeQL Rust analysis configuration to use no manual build mode.
- Regenerated the stale gettext template used by translation validation.
- Restored Clippy by using a Clippy-compatible chunking form and building the frozen Bun frontend before linting so production `generate_context!` can embed `desktop/dist`.
- Preserved native tray pixel ordering while updating its zero-copy chunk iteration for Rust 1.99 Clippy.
- Fixed ordinary AppImage CI builds passing empty update metadata to `linuxdeploy`; release update information and `.zsync` sidecars remain intact.

### Maintenance

- Switched native Debian, RPM, and AppImage CI to authenticated HTTPS Ubuntu Jammy mirrors and made repository update errors fatal, retaining the Ubuntu 22.04 build baseline, dependencies, and package signing.
- Updated GitHub Actions artifact upload to 7.0.2 and artifact download to 8.0.2.
- Added concise GitHub bug report, feature request, and pull request templates.
- Switched Dependabot's JavaScript projects to Bun, grouped weekly minor and patch updates, and automated the related Bun/Yarn and Flatpak dependency source refresh.
- Enabled verbose Tauri AppImage logs to keep `linuxdeploy` failures actionable.
- Made the escaped-writer deadline regression fixture wait for process readiness, eliminating a CI startup race without relaxing the deadline.

## [0.5.1] - 2026-11-01
### Fixed

- Fixed Flatpak helper-installation and configuration-staging lookups to validate and run the host's trusted `getent`, retaining authoritative passwd homes and executable ownership and permission checks.
- Fixed Flatpak helper-package verification to resolve and execute trusted checksum and GnuPG tools on the host, preserving pinned signatures and signed archive-member checks.
- Fixed helper-installation errors clipping long diagnostics and unbroken paths; complete messages now wrap and remain selectable within the scrolling dialog.
- Fixed Flathub manifest lint compatibility by relying on Flatpak's default application D-Bus permissions instead of redundantly declaring ClamUI's own bus name.

### Maintenance

- Fixed GitHub Actions release-note output framing when `RELEASE_NOTES.md` lacks a final newline; this is post-tag CI maintenance and not part of the immutable v0.5.0 runtime release.
- Corrected website copy to describe the native Rust/Tauri desktop runtime and its system GTK 3 and WebKitGTK 4.1 dependencies.

## [0.5.0] - 2026-11-01

### Changed

- Updated the release documentation for the v0.5.0 Rust/Tauri package set and its deployment boundaries: GitHub release assets and the separate Flathub store rollout remain distinct.

- Updated `ctutils` to 0.4.4, `rustls-webpki` to 0.103.16, `webpki-roots` to 1.0.10, `zip` to 9.2.1, and Vite to 6.4.5 for identified dependency advisories; removed the unused archive-codec/zstd dependency chain. This does not assert prior application exploitability, ZIP-extraction reachability, or complete audit coverage.

- Added a separate snapshot-only **Network** sidebar for current TCP/UDP listeners and connections, endpoint copying, filtering, and permission-aware process attribution; it neither monitors traffic nor changes the advisory Audit or deep-scan workflows.
- Added explicit browser-only VirusTotal IP-report confirmation with a conservative public-IP policy; private, special-purpose, scoped, and wildcard endpoints stay disabled and no port or process data is shared.
- Expanded the advisory firewall audit with independent UFW, firewalld, nftables, IPv4/IPv6 iptables, and supported management-interface inventory while keeping host inspection read-only and non-interactive.
- Moved Save & Apply proposal validation and persistence into a GTK-free workflow, with click-time snapshots and explicit durable outcomes for partial failures.
- Added **See Configuration** to failed **Save & Apply** reports. It displays the frozen exact native ClamAV configuration attempted for each full target path, with separate copy actions for safe manual recovery; it never applies files or bypasses helper trust, and warns that a helper failure can follow partial writes.
- Added an explicit **Install Helper** offer for a missing privileged helper on supported Debian-family native, source, AppImage, and Flatpak installs; it verifies the matching signed release package before graphical Polkit authorization, preserves safe manual repair for untrusted or unsupported cases, and requires an explicit Save retry after installation.
- Added Fedora helper-only RPM support for explicit native and Flatpak-host recovery: matching signed published RPM and `.asc` assets are required, with DNF handling mutable hosts and guarded `rpm-ostree` handling Atomic desktops.
- Consolidated standalone and daemon scan-result interpretation while retaining backend-specific counting and error semantics.
- Strengthened property-based tests for log redaction, Unicode preservation, filesystem and symlink validation, scheduled-command quoting, and threat-classification precedence.
- Rendered website Mermaid diagrams into accessible light and dark SVGs at build time, removing the Mermaid JavaScript payload from documentation pages.
- Replaced cumulative threat snapshots in standalone and daemon scan progress with ordered detection deltas, avoiding quadratic copying while preserving complete final results.
- Batched live threat rows into bounded UI update turns, retained findings while the scan view is hidden, and throttled only scalar progress updates.
- Cached the selected gettext catalog so building scan-result rows no longer repeats translation-file discovery; language changes still take effect after restarting.
- Restored the nine live gettext locales (`de`, `en`, `es`, `fr`, `hu`, `it`, `nb`, `pt_BR`, and `zh_CN`), retaining bounded localized historical scan-summary recognition without shipping archived catalogs.
- Refreshed Norwegian Bokmål translations from upstream PR #251, including translator-credit labels, for the Rust/Tauri UI.
- Embedded the canonical root `AUTHORS` list in Rust packages so About shows contributors in canonical order offline, alongside genuine per-locale translator credits.
- Localized built-in scan-profile labels and unchanged preset descriptions without rewriting stored names, custom descriptions, or CLI lookup identifiers.
- Enforced exact gettext source/context/plural keys, complete plural forms, English source identity, and interpolation-placeholder preservation in translation validation.
- Applied the current translation-authoring rules to Rust and TypeScript messages and all active catalogs, preserving translator notes in extracted gettext templates.
- Migrated the application from Python/PyGObject to a headless Rust core and Tauri/WebKitGTK React desktop, retaining the native CLI, XDG JSON/SQLite data, host ClamAV boundary, pure-Rust SNI tray, and protocol-v4 protected-host helper.
- Restored a compact GTK-like desktop organization: a single Preferences navigation, grouped controls with visible keyboard and disabled states, header file/folder selection, Quick Scan, an application menu, profile-started scans, expanded scan details with Copy, localized display timestamps, and secondary-button and tab selected, hover, and pressed states in light and dark themes.

- Compacted Audit totals into icon-led issue, warning, pass, and unavailable counters; removed the summary checked timestamp; made disclosure chevrons keyboard-operable; and localized **Learn more** with an external-link arrow.
- Removed decorative middle dots from application metadata and enabled canonical Linux GTK application identity opt-in, preserving the official logo and desktop association.
- Made the normal system-tray icon carry ClamUI's bundled official logo, so SNI hosts do not need a matching icon theme asset; warning, scanning, and threat indicators remain themed status icons.
- Improved the exclusions preferences with left-aligned checkboxes, icon-led actions, and native multiple-file and multiple-folder selection while preserving manual patterns and immediate saving.
- Compacted historical-log and selected-detail actions into accessible icons with distinct CSV and JSON symbols, and clarified local pagination with a visible loaded-record count and separate Load More and Show All actions.

- Replaced historical-log status badges with fixed-size overview icons while preserving status colors, localized tooltips, accessible names, and row selection.

### Verified

- Exercised 125 Rust workspace tests and strict Clippy; exercised host-bridge EICAR scans through the Tauri desktop, AppImage, and Flatpak.
- Exercised prior XDG JSON, SQLite, and keyring compatibility plus the desktop's 1.114 MB copy and 18.55 MB ZIP-export paths. These results do not claim zero regressions or coverage of protected host writes, VirusTotal uploads, physical-device hardware, Wayland, or aarch64 CI.
- Compared the public CLI against an exact legacy Python revision in an isolated HOME/XDG environment, and exercised a native Nemo action plus native Nautilus scripts against the running application. Nautilus and Dolphin GUIs were unavailable.

### Fixed
- Fixed native Debian package compatibility with standard `dpkg-sig` 0.13 verification by uniformly compressing control and data archives with xz instead of the unsupported default zstd.
- Fixed generation of immutable Flatpak release manifests when the checkout source block contains `skip:` entries.
- Fixed pending Clamd size-unit repairs being omitted when normalized values matched the displayed baseline; reads and startup remain non-writing and do not request elevation.
- Restored persisted debug-log size and backup-retention settings on every write, with safe fallbacks for unusable values.
- Fixed locked Bun dependency installation in local source, Debian, and AppImage package builds with Bun 1.3.14; clean Debian CI runners now install the gettext catalog tools required by the package builder.
- Fixed inconsistent button padding and spacing in the debug-log deletion confirmation dialog.
- Fixed daemon scans aborting on filenames containing carriage returns or newlines; these files are scanned separately through open file descriptors while retaining exclusions, original detection paths, progress, and partial results. (#264)
- Fixed uneven spacing between linked and plain-text contributor names in About.

- Consolidated known privileged-helper trust failures into one localized, actionable recovery dialog instead of duplicate raw error notifications.
- Checked Flatpak helper availability at the canonical host path and sanitized privileged-helper diagnostics before presentation while preserving useful paths and redacting secrets.
- Distinguished a missing canonical system helper from an existing untrusted helper and provided actionable supported recovery; blocked protected writes remain unapplied and pending settings drafts can be retried after repair.
- Fixed Flatpak recognition of a trusted, same-version protocol-v4 Debian `all` helper already installed at the canonical path; it no longer treats it as missing or requests a nonexistent architecture-specific release asset.
- Wrapped settings-save diagnostics and toast messages so long errors remain readable without horizontal overflow.

- Prevented delayed Save & Apply completion from replacing a newly selected configuration file with the previous save target.
- Preserved literal backslashes before percent signs in cron scan targets and command arguments instead of letting cron interpret them as an input separator.
- Registered the website's English UI dictionary and added a custom 404 page with documentation and homepage recovery links without duplicate routes.
- Fixed the completed-scan/close-confirmation race so close continues its original exit path rather than restoring a stale scan button after completion.
- Fixed gettext extraction for multiline and static-branch Rust messages so CLI and deep-audit text remains localized.
- Serialized concurrent quarantine startup access to prevent locking conflicts.
- Corrected statistics totals from localized historical scan records so files scanned and detections reflect the completed scans.
- Fixed **Scan Details** keyboard focus wrapping for WebKitGTK Tab events, including reverse navigation, and restored focus to its opener after Escape.
- Added a read-only startup check for notification permission while retaining the existing permission request and native-notification dispatch capabilities.
- Corrected light-theme warning and error emphasis; made Scanner and On-Access labels static gettext messages while preserving stored configuration IDs, values, and the English catalog fallback; separated the **Detected Threats** heading from grouped rows; and aligned quarantine metadata.
- Extracted static TypeScript and TSX gettext calls for the desktop without treating dynamic expressions as translatable message IDs.
- Removed duplicated aggregate/per-target scan text from results, clipboard copies, and exports while preserving per-target diagnostics and aggregate-only fallback output.
- Reported individual-check audit totals, the database build timestamp, and the actual Tauri runtime major version in system information.
- Made enabled unchecked checkbox boundaries readable in both themes while preserving checked, keyboard-focus, disabled, and switch-control states.
- Made locally generated quarantine validation errors and history-detail failure messages statically extractable for gettext while preserving external diagnostics.
- Removed the redundant upper separator from side-by-side quarantine and statistics summaries while retaining vertical list dividers.
- Removed the duplicate application heading below the native titlebar and refined the file/folder and Quick Scan toolbar vector icons while preserving native window controls.
- Compacted scan-result metrics and actions, replaced duplicate per-target output cards with one scrollable Scan Details view, and limited log rendering to 50 rows at a time while retaining all captured output for scrolling, copying, and export.
- Restored compatible CLI flag aliases and bundled forms, attached history arguments, safe handling of very large positive history limits, and invalid or missing quarantine-ID exit semantics.
- Restored native local helper staging with the co-bundled compiled helper and canonical policy, while keeping the real host installation root-gated and the Flatpak signed-package path separate.
- Restored profile export/import compatibility: public JSON remains the nine-field shape, unknown stored metadata survives, legacy non-string descriptions normalize to strings, and CLI profile FILE paths are literal rather than `~`-expanded.
- Fixed scan-profile layouts on small screens with full-width text, expandable untruncated paths, wrapping icon actions, and responsive editing and deletion dialogs.
- Stacked database update progress and result metadata vertically, wrapped long lines, and separated freshclam output into a plain theme-aware terminal surface.
- Replaced scan-target and scan action text buttons with right-aligned accessible icons and localized tooltips while preserving disabled and running states.
- Replaced audit category and check status badges with shared overview icons while preserving severity colors, translated tooltips, accessible names, and native disclosures.
- Restored `--` end-of-options handling in the GUI so literal option-like filenames, including `--virustotal`, are scanned rather than opening the VirusTotal dialog.

## [0.4.1] - 2026-10-12

### Added

- Added a **Start in System Tray** preference for login/autostart workflows while keeping explicit file and folder scans visible. (#221)
- Added Hungarian localization.
- Added an in-app Flatpak flow for installing the matching `clamui-privileged-helper` on supported Debian-family hosts; it validates the release asset before requesting administrator authorization.
- Added regression coverage for privileged configuration read failures, mixed direct/elevated saves, staging cleanup, and direct-write filesystem rejection.

### Changed

- Moved project documentation into the Starlight site at `/docs/`, retaining root release notes as canonical sources.
- Updated Flatpak to GNOME 51/Python 3.14 and replaced the tray's CairoSVG dependency with GdkPixbuf/librsvg rasterization.
- Simplified scanner output handling, daemon target counting, and ClamAV configuration parsing while preserving cancellation, exclusion scope, and explicit read-authorization behavior.
- Simplified preference configuration saving/loading, tray shutdown, scan-output streaming, and symlink safety checks while preserving their existing behavior.
- Clarified privileged-helper release asset validation without changing accepted metadata or security checks.
- Separated modern and legacy About dialog setup and removed redundant GTK setter checks while retaining GTK 4.6/libadwaita 1.1 compatibility and presentation behavior.
- Flattened daemon scan result parsing while preserving detection priority, skipped-file warnings, and error-message precedence.
- Simplified daemon log discovery while preserving common-location priority, configured log fallback, and Flatpak host access.
- Separated file-count exclusion preparation from traversal while preserving cancellation, partial counts, and symlink handling.
- Separated daemon scan-input preparation and temporary file-list ownership from execution while preserving exclusions, progress, cancellation, and cleanup.
- Consolidated scanner preference boolean collection without changing directive order, size units, or missing-widget handling.
- Extracted stateless clamscan result parsing from the scanner lifecycle while preserving summary precedence, threat detection, and warning classification.

### Fixed

- Bundled GLib's desktop-launch helper in the AppImage so audit documentation links open on KDE and other non-Ubuntu host layouts. (#194)
- Prevented large standalone full scans from being reported as failed when capped verbose output hid the final summary and only nonfatal ClamAV warnings remained. (#217)
- Corrected Fedora `freshclam` installation guidance and made the availability probe independent of Fedora's root-only default configuration.
- Preserved raw POSIX filename bytes for `clamscan`, daemon scans, and quarantine restore; reject newline-containing daemon file-list targets.
- Used the installed scheduled-scan module path when generating Debian jobs.
- Used the selected custom `freshclam.conf` for manual database updates.
- Corrected tray-availability, VirusTotal setup, scan selection, and result-scroller behavior.
- Kept Configuration File paths readable by using compact configuration-file actions in Scanner and Database preferences.
- Rendered Mermaid diagrams in the documentation with light/dark theme support and a mobile-friendly tray architecture layout.
- Fixed scanner-test package isolation so later Flatpak configuration tests patch the restored modules rather than stale package references.

### Security

- Hardened trusted helper discovery in system `sbin` directories and atomic configuration writes, with administrator reads and `0600` custom configs.

## [0.4.0] - 2026-08-23

### Added

- Added distro-aware security-audit install advice for Debian, Fedora, and Arch families; unknown distributions show no guessed command. (#184)
- Added French and Simplified Chinese translation updates and additional translatable UI strings.

### Changed

- Restored the GTK 4.6 / libadwaita 1.1 compatibility baseline.
- Made preference saves safer, retained standalone Flatpak scanner settings without a host helper, shipped the version-matched Flatpak host-helper companion package, and added Python 3.10 / 3.14 compatibility. (#170)
- Refreshed Python, Flatpak, CI, and runtime dependencies, including cryptography 50.0.0.

### Fixed

- Improved scan result handling for concurrent multi-target scans, partial output, nonfatal warnings, and all-failed scans.
- Staged forced database updates before activation.
- Added quarantine restore/delete confirmations, Escape-to-close dialogs, and short-write detection for quarantine copies.

### Security

- Hardened privileged configuration writes with canonical helper and destination validation that fails closed.
- Built scheduled scan commands from tokens and sanitized AppImage environments for every host helper.

[Unreleased]: https://github.com/linx-systems/clamui/compare/v0.7.0...HEAD

[0.7.0]: https://github.com/linx-systems/clamui/compare/v0.6.2...v0.7.0

[0.6.2]: https://github.com/linx-systems/clamui/compare/v0.6.1...v0.6.2

[0.6.1]: https://github.com/linx-systems/clamui/compare/v0.6.0...v0.6.1

[0.6.0]: https://github.com/linx-systems/clamui/compare/v0.5.1...v0.6.0

[0.5.1]: https://github.com/linx-systems/clamui/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/linx-systems/clamui/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/linx-systems/clamui/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/linx-systems/clamui/compare/v0.3.0...v0.4.0
## [0.3.0] - 2026-06-26

### Added

- Added `clamui install-privileged-helper` for installing the privileged ClamAV configuration helper and polkit policy. (#143)
- Added a real-GTK construction smoke test covering all views, preference pages, and dialogs.

### Changed

- Flatpak ClamAV configuration preferences now persist through the host helper. (#136)
- CLI and scheduled scans now honor saved backend/exclusion settings consistently.
- Python, Flatpak, website, and translation assets were refreshed.

### Fixed

- Fixed one-shot CLI scans so every CLI-provided path is scanned.
- Fixed benign ClamAV size-limit warnings causing scan failures.
- Fixed CVD/CLD database age parsing when binary compressed payload bytes follow the text header.
- Fixed VirusTotal retry, large-upload, and engine-result counting behavior.
- Fixed VirusTotal UI result flow, stuck spinners, tray resynchronization, and deliberate tray shutdown behavior.
- Fixed AppImage host-tool execution by stripping bundled Python/GI environment variables. (#155)
- Fixed Debian package dependency compatibility with Debian 13 by accepting `pkexec | policykit-1`.

### Security

- Hardened terminal/log output sanitization, scheduler quoting, profile import handling, ClamAV config parsing, quarantine cleanup, exclusion matching, and audit verdict handling.

[0.3.0]: https://github.com/linx-systems/clamui/compare/v0.2.0...v0.3.0
