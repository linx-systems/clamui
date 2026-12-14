# Accessibility and UI flow checks

`bun run a11y` (from `desktop/a11y/`) builds the real frontend with a mocked native
bridge and runs [axe-core](https://github.com/dequelabs/axe-core) on it in
Chromium. The rules are WCAG 2.0 to 2.2 level A and AA. Any violation that is
not listed in `axe-exemptions.json` fails the run.

CI: `.github/workflows/a11y-desktop.yml` runs on pull requests that touch
`desktop/` (not `desktop/src-tauri/`) and once a week.

`a11y/` has its own `package.json` and `bun.lock` for axe-core and Playwright.
Keep them out of `desktop/package.json`: Playwright adds browser downloads
(about 570 MB) to the Flatpak sources, which the Flatpak build never uses.
Run `bun install` in `desktop/` and in `desktop/a11y/` first.

How it works:

- `vite.a11y.config.ts` builds `a11y/index.html` into `.a11y-dist` (outside `dist/`, which Tauri packages). Its entry
  `a11y/main.ts` installs `mockIPC` from `@tauri-apps/api/mocks`, then loads the
  unchanged `src/main.tsx`.
- `a11y/mock-ipc.ts` answers every native request with fixed sample data.
- `a11y/axe.mjs` serves the build, opens each page and dialog and runs axe in
  light and dark mode.

## UI flows

`bun run flows` (from `desktop/a11y/`) uses the same build and drives the paths a
user depends on with Playwright: a scan with its result, a failed and a
cancelled scan, restoring and deleting a quarantine entry, a database update and
its failure, saving preferences (direct, with authorization, partly applied) and
saving the VirusTotal key without it showing up in the page. Each check can make
single native requests answer differently through `window.__mockOverrides` and
reads the requests the page sent from `window.__ipcCalls`. CI runs it after the
axe check.

## Covered by axe

Dashboard, Scan, Database, Logs, Components, Quarantine, Statistics, Audit,
Network, Results, Profiles, all Preferences categories, a finished scan with its
Results page (one threat), the New Profile dialog, the About dialog, the
privileged helper onboarding dialog and the notice that replaces it on hosts
where ClamUI cannot install the helper.

## Not covered

- Real data and error states (the UI flows cover a few failures). Pages show the sample data of `mock-ipc.ts`:
  one scan, one quarantine entry, one profile, no long lists, no failures.
- Dialogs and notices that need a native event or a failing operation: close
  and quit prompts, restart notices, configuration recovery, the helper trust
  error, VirusTotal results, Audit deep scans, update progress.
- The native window: title bar, window menu, file pickers, tray, notifications.
  The check renders in Chromium, the app ships in WebKitGTK.
- Rules axe cannot decide automatically: reading order, focus order, screen
  reader wording, and zoom or text spacing. These need a manual pass.
- Languages other than English.

## Exemptions

`axe-exemptions.json` lists each exempt rule with a reason and an optional
selector fragment. It is empty: the check found no violations when it was added.
