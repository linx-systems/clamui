---
title: Change the look
description: Pick a theme, add your own themes, and restyle ClamUI with a custom stylesheet.
---

Everything on this page is in **Preferences → Behavior → Appearance** and applies right away, without a restart.

## Themes

| Theme | Colors | Accent color |
| --- | --- | --- |
| **System** (default) | Light or dark, following the desktop | Desktop accent, if the desktop has one |
| **Light** | Always light | Desktop accent |
| **Dark** | Always dark | Desktop accent |
| **High Contrast** | Black with white text, at least 7:1 for body text | Its own yellow |
| **Sepia** | Warm paper tones | Its own brown |

The built-in themes are checked for WCAG contrast in ClamUI's test suite. Themes with their own accent ignore the desktop accent, so their contrast holds.

## Your own themes

A theme is a `.css` file in the `themes` folder next to `settings.json`:

| Native | Flatpak |
| --- | --- |
| `~/.config/clamui/themes/` | `~/.var/app/io.github.linx_systems.ClamUI/config/clamui/themes/` |

**Open Themes Folder** creates the folder and opens it. Each file shows up under **Your Themes** with its file name (`nord.css` becomes "nord"). A theme sets the [variables](#variables) in a `:root` rule:

```css title="themes/nord.css"
:root {
  color-scheme: dark;
  --bg: #2e3440;
  --sidebar-bg: #3b4252;
  --surface: #3b4252;
  --group-bg: #434c5e;
  --control-bg: #434c5e;
  --fg: #eceff4;
  --muted: #d8dee9;
  --accent: #88c0d0;
  --accent-fg: #2e3440;
}
```

A user theme sits on top of the system palette, so variables it leaves out keep the light or dark default. It keeps its own accent color. Set `color-scheme: light` or `color-scheme: dark` when the theme is only light or only dark: ClamUI then uses that scheme for `data-scheme` and for the variables the theme leaves out. Without it, or with `light dark`, the theme follows the desktop. If the file is missing or cannot be read, ClamUI shows the System theme and says why under the theme list.

Files larger than 256 KB, files that are not UTF-8, and more than 200 themes are skipped.

## Custom CSS

**Custom CSS** loads `custom.css` from the same folder as `settings.json` after the theme, so its rules win over both. It is off by default. The first time you turn it on, ClamUI writes a commented template that lists every variable with its default.

- **Open File** and **Open Folder** open the file or its folder.
- Saved changes apply within about a second. **Reload** reads the file right away.
- **Reset** replaces the file with the template and keeps the old one as `custom.css.bak`.

`custom.css` can change anything, so ClamUI can no longer keep text readable or focus rings visible. If a change makes something hard to read, turn **Custom CSS** off.

### Target one theme

ClamUI sets two attributes on the root element:

- `data-theme`: the theme id (`system`, `light`, `dark`, `high-contrast`, `sepia`, or `user:NAME` for your own themes).
- `data-scheme`: `light` or `dark`, the scheme in use: the theme's own, or the desktop's for System and user themes without a single `color-scheme`.

```css title="custom.css"
/* Rounder corners everywhere */
:root {
  --radius-group: 20px;
  --radius-control: 14px;
}

/* A darker background only in dark themes */
:root[data-scheme="dark"] {
  --bg: #0a0d12;
}
```

### What is blocked

The stylesheets run under ClamUI's content security policy: no scripts, and no fonts, images or `@import` from the network. Use fonts installed on your system and `data:` URLs for images.

## If ClamUI becomes unusable

Start ClamUI once with `CLAMUI_NO_CUSTOM_CSS=1`. It then skips `custom.css` and your own themes, so you can fix the file or turn the option off:

```bash
CLAMUI_NO_CUSTOM_CSS=1 clamui
flatpak run --env=CLAMUI_NO_CUSTOM_CSS=1 io.github.linx_systems.ClamUI
```

## Variables

These variables are the interface for themes and `custom.css`. New ones may be added in any release. Renaming or removing one is listed in the [changelog](/docs/reference/changelog/). Class names and the page structure are not part of this interface and can change in any release.

### Colors

| Variable | Light | Dark |
| --- | --- | --- |
| `--bg` | `#f3f5f8` | `#0e141b` |
| `--sidebar-bg` | `#ffffff` | `#161c24` |
| `--surface` | `#ffffff` | `#1b212a` |
| `--group-bg` | `#f5f7f9` | `#232a34` |
| `--control-bg` | `#ffffff` | `#232a34` |
| `--fg` | `#131820` | `#eef2f6` |
| `--muted` | `#57616b` | `#a2adb9` |
| `--border` | `#dee3e8` | `#333c48` |
| `--control-border` | `#828c97` | `#76808f` |
| `--hover-bg` | `#eef1f5` | `#2b3440` |
| `--accent` | `#1d6ea5` | `#5ba8dc` |
| `--accent-hover` | `#175a87` | `#74b6e2` |
| `--accent-fg` | `#ffffff` | `#0e141b` |
| `--accent-hover-fg` | `#ffffff` | `#0e141b` |
| `--selected-bg` | `color-mix(in srgb, var(--accent) 13%, var(--surface))` | `color-mix(in srgb, var(--accent) 22%, var(--surface))` |
| `--link-color` | `#1d6ea5` | `#7bbeea` |
| `--focus` | `#1d6ea5` | `#7bbeea` |
| `--danger` | `#b82946` | `#ff8198` |
| `--danger-hover` | `#951f39` | `#ffa3b3` |
| `--danger-fg` | `#ffffff` | `#0e141b` |
| `--success` | `#137a56` | `#3fd99a` |
| `--warning` | `#885800` | `#f0b245` |
| `--reach-network` | `#a34800` | `#ffa35c` |
| `--reach-local` | `#137a56` | `#3fd99a` |
| `--reach-connection` | `#1d5fb4` | `#82b8ff` |
| `--info-bg` | `#e9f2fa` | `#213446` |
| `--info-border` | `#9ec3e3` | `#4f7fa8` |
| `--success-bg` | `#e6f5ec` | `#1d3a2f` |
| `--success-border` | `#92c7a4` | `#548568` |
| `--warning-bg` | `#fff6d8` | `#40391f` |
| `--warning-border` | `#d8b867` | `#927a42` |
| `--danger-bg` | `#fdf0f1` | `#482b2f` |
| `--danger-border` | `#e6adb3` | `#9e555b` |
| `--on-fill` | `#ffffff` | `#ffffff` |
| `--terminal-bg` | `#e9edf1` | `#0b1016` |
| `--pressed-shadow` | `none` | `inset 0 1px 2px rgb(0 0 0 / 32%)` |
| `--card-shadow` | `0 1px 2px rgb(19 24 32 / 4%)` | `none` |
| `--menu-shadow` | `0 4px 14px rgb(0 0 0 / 16%)` | `0 4px 14px rgb(0 0 0 / 16%)` |
| `--toast-shadow` | `0 4px 16px rgb(0 0 0 / 18%)` | `0 4px 16px rgb(0 0 0 / 18%)` |
| `--dialog-shadow` | `0 12px 32px rgb(0 0 0 / 28%)` | `0 12px 32px rgb(0 0 0 / 28%)` |
| `--backdrop` | `rgb(0 0 0 / 42%)` | `rgb(0 0 0 / 42%)` |

`--selected-bg` and other `color-mix()` values follow `--accent` and `--surface`, so they usually need no change.

### Type, size and shape

| Variable | Default |
| --- | --- |
| `--font-sans` | `Inter, "Adwaita Sans", "Noto Sans", Cantarell, system-ui, -apple-system, "Segoe UI", sans-serif` |
| `--font-mono` | `"JetBrains Mono", ui-monospace, "Cascadia Mono", "Noto Sans Mono", SFMono-Regular, Menlo, Consolas, monospace` |
| `--text-label` | `12px` |
| `--text-body` | `14px` |
| `--text-hero` | `16px` |
| `--text-title` | `18px` |
| `--text-metric` | `20px` |
| `--sidebar-width` | `220px` |
| `--header-height` | `60px` |
| `--radius-group` | `14px` |
| `--radius-control` | `10px` |
