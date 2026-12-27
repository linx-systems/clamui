# Accessibility

ClamUI should be usable by everyone, including people who use a keyboard only, a screen reader, high contrast, zoom or other assistive technology. This document describes what we aim for, how we check it, what is not covered yet and how to report a barrier.

## Priorities

- **Target:** [WCAG 2.2](https://www.w3.org/TR/WCAG22/) Level AA. This is a goal. It is not a claim of verified conformance, and no manual evaluation by an accessibility specialist has been done.
- **Keyboard:** every control can be reached and used with the keyboard, with a visible focus indicator and a logical focus order.
- **Screen readers:** controls have names, roles and states. Icon-only buttons have an accessible name and a tooltip. Status changes are announced where they matter.
- **Readable interface:** enough color contrast in light and dark mode, and meaning is never carried by color alone.
- **Translations:** the interface is translated on [Weblate](https://hosted.weblate.org/engage/clamui/). Accessible names and tooltips are translated with it.

## What is checked automatically

- **Desktop app:** `bun run a11y` in `desktop/a11y/` runs [axe-core](https://github.com/dequelabs/axe-core) (WCAG 2.0 to 2.2, A and AA) on every page and dialog in light and dark mode. CI runs it on pull requests that touch `desktop/` and once a week. Any violation fails the run unless it is listed with a reason in `desktop/a11y/axe-exemptions.json`, which is currently empty. Details: [desktop/a11y/README.md](desktop/a11y/README.md).
- **Website:** `bun run a11y` in `website/` runs axe-core on the built site, also in light and dark mode. See [website/README.md](website/README.md).

Automated checks find only part of the barriers. They do not judge reading order, focus order, screen reader wording, zoom or text spacing.

## Contributor expectations

For any change to the UI or the website:

- Use native elements (`button`, `a`, `input`, `details`) before custom controls. A custom control needs a role, a name and its state exposed.
- Give every icon-only control an accessible name and keep it translatable.
- Do one keyboard-only pass: Tab and Shift+Tab reach every control in a sensible order, Enter and Space work, there is no keyboard trap, and focus stays visible. Dialogs trap focus while open and return it when closed.
- Check new or changed text and states in light and dark mode, and do not use color as the only signal.
- Announce results that appear without a page change (scan finished, error, saved) in a live region.
- For documentation: keep the heading order, use real lists and tables, write descriptive link text and add alternative text to images.
- Run `bun run a11y` before opening the pull request. Fix what it reports, or add an exemption with a reason and explain it in the pull request description.
- Mention in the pull request which manual checks you did, as CI cannot show them.

## Reporting an accessibility barrier

Open a [bug report](https://github.com/linx-systems/clamui/issues/new?template=bug_report.yml) and put "Accessibility" at the start of the title. Please include:

- What you tried to do and what stopped you.
- The page or dialog in ClamUI, or the URL on the website.
- Your ClamUI version, installation method, Linux distribution, desktop environment and assistive technology with versions (for example Orca).
- A screenshot or recording, only if you want to share one.

You do not have to disclose a disability or a diagnosis. Reports about barriers are welcome and treated as input, not complaints.

Do not report security vulnerabilities this way. Use [SECURITY.md](SECURITY.md).

### Severity

The maintainers assign the severity while triaging. You do not need to.

- **Critical:** a core task, such as running a scan, cannot be completed.
- **Serious:** the task is very hard to complete, but a workaround exists.
- **Moderate:** the task works, but with an annoying or inconsistent experience.
- **Minor:** small issue with little effect on use.

### What to expect

- We acknowledge the report and explain the next step.
- We name a workaround where one exists.
- We link the tracking issue or pull request and post an update when the status changes.
- We may ask you to confirm that a fix works before the issue is closed.

ClamUI is maintained by a small team, so we set no fixed resolution times. Critical and serious barriers are handled before other work.

## Ownership

[@Pdzly](https://github.com/Pdzly) owns accessibility for ClamUI: triage of reports, the list of known limitations below and this document.

## Supported environments

ClamUI is a Tauri application. On Linux it renders its interface with WebKitGTK, so assistive technology reaches it through the GTK accessibility bridge (AT-SPI), for example Orca.

The automated checks run in Chromium, not in WebKitGTK. We have not tested every combination of distribution, desktop environment and assistive technology. If a combination fails for you, please report it.

## Known limitations

- Pages are checked with sample data. Long lists, real error states and some dialogs that need a native event (close and quit prompts, restart notices, update progress) are not covered by the automated checks.
- The native window parts (title bar, file pickers, system tray, notifications) are not covered by the automated checks and depend on the desktop environment.
- Languages other than English are not checked automatically.
- Reading order, focus order and screen reader wording have had no systematic manual pass yet.

Please open an issue if you find more.

## Feedback

Suggestions for this document or our practices are welcome as an issue or a pull request.
