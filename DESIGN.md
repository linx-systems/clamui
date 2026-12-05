---
name: ClamUI
description: Linux desktop front end for host-installed ClamAV, plus its website clamui.com
colors:
  # Shared brand (app icon, favicon, social preview)
  brand-slate: "#2c3e50"
  brand-sky: "#3498db"
  brand-sky-deep: "#2980b9"
  brand-paper: "#ffffff"
  # Desktop app, light theme (desktop/src/styles.css :root)
  app-bg: "#f3f5f8"
  app-sidebar-bg: "#ffffff"
  app-surface: "#ffffff"
  app-group-bg: "#f5f7f9"
  app-control-bg: "#ffffff"
  app-fg: "#131820"
  app-muted: "#57616b"
  app-border: "#dee3e8"
  app-control-border: "#828c97"
  app-hover-bg: "#eef1f5"
  app-selected-bg: "color-mix(in srgb, #1d6ea5 13%, #ffffff)"
  app-accent: "#1d6ea5"
  app-accent-hover: "#175a87"
  app-accent-fg: "#ffffff"
  app-link: "#1d6ea5"
  app-focus: "#1d6ea5"
  app-danger: "#b82946"
  app-danger-hover: "#951f39"
  app-success: "#137a56"
  app-warning: "#885800"
  app-reach-network: "#a34800"
  app-reach-local: "#137a56"
  app-reach-connection: "#1d5fb4"
  app-info-bg: "#e9f2fa"
  app-info-border: "#9ec3e3"
  app-success-bg: "#e6f5ec"
  app-success-border: "#92c7a4"
  app-warning-bg: "#fff6d8"
  app-warning-border: "#d8b867"
  app-danger-bg: "#fdf0f1"
  app-danger-border: "#e6adb3"
  app-terminal-bg: "#e9edf1"
  # Desktop app, dark theme (desktop/src/styles.css @media (prefers-color-scheme: dark))
  app-bg-dark: "#0e141b"
  app-sidebar-bg-dark: "#161c24"
  app-surface-dark: "#1b212a"
  app-group-bg-dark: "#232a34"
  app-fg-dark: "#eef2f6"
  app-muted-dark: "#a2adb9"
  app-border-dark: "#333c48"
  app-control-border-dark: "#76808f"
  app-hover-bg-dark: "#2b3440"
  app-selected-bg-dark: "color-mix(in srgb, #5ba8dc 22%, #1b212a)"
  app-accent-dark: "#5ba8dc"
  app-accent-hover-dark: "#74b6e2"
  app-accent-fg-dark: "#0e141b"
  app-link-dark: "#7bbeea"
  app-focus-dark: "#7bbeea"
  app-danger-dark: "#ff8198"
  app-danger-hover-dark: "#ffa3b3"
  app-success-dark: "#3fd99a"
  app-warning-dark: "#f0b245"
  app-info-bg-dark: "#213446"
  app-info-border-dark: "#4f7fa8"
  app-success-bg-dark: "#1d3a2f"
  app-success-border-dark: "#548568"
  app-warning-bg-dark: "#40391f"
  app-warning-border-dark: "#927a42"
  app-danger-bg-dark: "#482b2f"
  app-danger-border-dark: "#9e555b"
  app-terminal-bg-dark: "#0b1016"
  # Website (website/src/styles/global.css @theme)
  web-accent: "#1d6ea5"
  web-accent-deep: "#175a87"
  web-mist: "#9cc8ea"
  web-mist-pale: "#e2edf6"
  web-slate: "#2c3e50"
  web-slate-deep: "#1a2634"
  web-slate-ink: "#0f1721"
  web-sky: "#3498db"
  web-sky-deep: "#2980b9"
  web-amber: "#e0b657"
  web-ok: "#3fd99a"
  web-paper: "#f8fafc"
  web-terminal: "#0d1320"
typography:
  app-title:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 700
    lineHeight: 1.3
  app-heading:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 700
    lineHeight: 1.4
  app-body:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  app-nav:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "13.5px"
    fontWeight: 600
    lineHeight: 1.6
  app-label:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.45
  app-metric:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 700
    fontFeature: "tnum"
  app-hero:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 700
    lineHeight: 1.3
  app-mono:
    fontFamily: "JetBrains Mono, ui-monospace, Cascadia Mono, Noto Sans Mono, monospace"
    fontSize: "12px"
    lineHeight: 1.45
  web-display:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "3.75rem"
    fontWeight: 600
    lineHeight: 1.05
    letterSpacing: "-0.025em"
  web-headline:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "2.25rem"
    fontWeight: 600
    letterSpacing: "-0.025em"
  web-lede:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 400
    lineHeight: 1.625
  web-body:
    fontFamily: "Inter, Adwaita Sans, Noto Sans, Cantarell, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
  web-eyebrow:
    fontFamily: "JetBrains Mono, ui-monospace, Cascadia Mono, Noto Sans Mono, monospace"
    fontSize: "11px"
    fontWeight: 400
    letterSpacing: "0.18em"
  web-mono:
    fontFamily: "JetBrains Mono, ui-monospace, Cascadia Mono, Noto Sans Mono, monospace"
    fontSize: "13px"
    lineHeight: 1.55
rounded:
  app-checkbox: "3px"
  app-brand-mark: "9px"
  app-control: "10px"
  app-group: "14px"
  pill: "999px"
  web-button: "8px"
  web-card: "12px"
  icon-tile: "24px"
spacing:
  app-row-y: "9px"
  app-row-x: "12px"
  app-card: "12px"
  app-stack: "12px"
  app-header-x: "22px"
  app-sidebar-width: "220px"
  app-header-height: "60px"
  web-card: "20px"
  web-gutter-sm: "20px"
  web-gutter: "32px"
components:
  app-button:
    backgroundColor: "{colors.app-control-bg}"
    textColor: "{colors.app-fg}"
    rounded: "{rounded.app-control}"
    padding: "5px 10px"
    height: "32px"
  app-button-hover:
    backgroundColor: "{colors.app-hover-bg}"
  app-button-primary:
    backgroundColor: "{colors.app-accent}"
    textColor: "{colors.app-accent-fg}"
    rounded: "{rounded.app-control}"
    padding: "5px 10px"
    height: "32px"
  app-button-primary-hover:
    backgroundColor: "{colors.app-accent-hover}"
  app-button-danger:
    backgroundColor: "{colors.app-danger}"
    textColor: "{colors.brand-paper}"
    rounded: "{rounded.app-control}"
    padding: "5px 10px"
    height: "32px"
  app-input:
    backgroundColor: "{colors.app-control-bg}"
    textColor: "{colors.app-fg}"
    rounded: "{rounded.app-control}"
    padding: "5px 8px"
    height: "32px"
  app-nav-item:
    textColor: "{colors.app-muted}"
    typography: "{typography.app-nav}"
    rounded: "{rounded.app-control}"
    padding: "9px 11px"
    height: "36px"
  app-nav-item-active:
    backgroundColor: "{colors.app-accent}"
    textColor: "{colors.app-accent-fg}"
  app-card:
    backgroundColor: "{colors.app-surface}"
    rounded: "{rounded.app-group}"
    padding: "{spacing.app-card}"
  app-group-row:
    padding: "9px 12px"
    height: "54px"
  app-status-badge:
    backgroundColor: "{colors.app-group-bg}"
    textColor: "{colors.app-fg}"
    rounded: "{rounded.app-control}"
    padding: "2px 6px"
    height: "22px"
  app-switch:
    backgroundColor: "{colors.app-control-border}"
    rounded: "{rounded.app-control}"
    width: "36px"
    height: "20px"
  app-switch-on:
    backgroundColor: "{colors.app-accent}"
  web-button-primary:
    backgroundColor: "{colors.web-accent}"
    textColor: "{colors.brand-paper}"
    rounded: "{rounded.web-button}"
    padding: "10px 16px"
  web-button-primary-hover:
    backgroundColor: "{colors.web-accent-deep}"
  web-button-ghost:
    textColor: "{colors.web-mist-pale}"
    rounded: "{rounded.web-button}"
    padding: "10px 16px"
  web-card:
    rounded: "{rounded.web-card}"
    padding: "{spacing.web-card}"
  web-terminal:
    backgroundColor: "{colors.web-terminal}"
    textColor: "{colors.web-mist-pale}"
    typography: "{typography.web-mono}"
    rounded: "{rounded.web-card}"
---

# Design System: ClamUI

This file covers two surfaces that live in one repository:

- **Desktop app**: Tauri 2 window rendering React in WebKitGTK. All styling is one stylesheet, `desktop/src/styles.css`, with tokens on `:root` and a dark override block. Visual rules for contributors are in `AGENTS.md` ("Visual design"). The app is not GTK/libadwaita any more (Python/GTK was replaced in v0.5.0); it borrows GNOME conventions but no libadwaita widgets or stylesheet.
- **Website**: clamui.com, an Astro 7 + Starlight site in `website/` (separate Bun project). Marketing pages use Tailwind 4 with tokens in `website/src/styles/global.css`; docs pages use Starlight with overrides in `website/src/styles/starlight.css`.

Token keys in the frontmatter are prefixed: `brand-` for the shared identity, `app-` for the desktop app, `web-` for the website. Values are copied from the files named in each section; when code and this file disagree, the code is the truth and this file is stale.

## Overview

**Creative North Star: "The Calm Instrument"**

ClamUI is a tool people open when something might be wrong. The app answers with a quiet, dense, native-feeling instrument panel: flat surfaces, one accent, one clear verdict per screen, and color only where it carries meaning (clean, threat, warning). It follows the desktop rather than fighting it: light and dark from the system, the system accent where the desktop exposes one, GNOME-like header and sidebar proportions.

The website is the same instrument seen after dark: a slate-ink night canvas, a terminal demo, real app screenshots, and a single sky-blue call to action. It is more atmospheric than the app (soft radial glow, a one-time scan sweep, fade-up on entry), but it shows the product rather than decorating around it.

The shared brand basis is small and lives in the app icon (`icons/io.github.linx_systems.ClamUI.svg`): a midnight slate rounded tile (24px radius on a 128 grid), a white shield, a sky-blue clam with darker sky growth lines. The same file is copied into the website as favicon and Starlight logo (`website/scripts/copy-assets.mjs`, `website/src/assets/logo.svg`) and drives the social preview (`screenshots/social-preview.svg`). The app sidebar uses a byte-identical copy (`desktop/src/assets/clamui-logo.svg`, guarded by `desktop/tests/accentColor.test.ts`).

The North Star and descriptive names here were inferred from the code; no design interview took place. Treat them as proposals to confirm.

**Key Characteristics:**
- Flat, tonal surfaces; depth from a background step, hairlines and a whisper shadow, never from stacked bands.
- One brand accent everywhere: the icon's sky, darkened or lightened per theme for AA. The app swaps it for the system accent when the desktop has one.
- Status is always color plus icon or words, never color alone.
- Light and dark are first-class on both surfaces.
- Compact type: the app runs at 14px body with an 18px page title.

## Colors

Both surfaces use one palette taken from the app icon: slate-tinted neutrals and a sky accent (`#1d6ea5` on light, `#5ba8dc` on dark in the app; `#1d6ea5` for the website button in both themes).

### Brand (shared)
- **Midnight Slate** (`brand-slate`): icon tile background, social preview background, and the website's slate family root (`web-slate`).
- **Clam Sky** (`brand-sky`) and **Deep Sky** (`brand-sky-deep`): the clam and its growth lines in the icon; the root of every accent tone below (the raw sky is too light for white text, 3.15:1). On the website also the terminal user color, glows and the hero stroke.
- **Shield White** (`brand-paper`): shield fill; also text on filled accent and danger buttons in the light theme (the dark theme uses `#0e141b`).

### Desktop app

**Primary**
- **Clam Blue** (`app-accent`, dark `app-accent-dark`): active sidebar item, primary buttons, switch on, checkbox checked, range and `<progress>` fill, focus edge on inputs, selected wash (`--selected-bg`, 13% / 22% accent on surface). Replaced at runtime by the desktop accent when the XDG portal reports one (`desktop/src/accentColor.ts`): hover darkens 14% on light and lightens 18% on dark, foreground is black or white by luminance, and `--focus` / `--link-color` are stepped towards black (light) or white (dark) until they reach 3:1 / 4.5:1 on `--bg` and `--surface`. A theme switch re-derives all of it (`followColorScheme`).

**Status**
- **Threat Crimson** (`app-danger`, dark `app-danger-dark`): infected/fail badges, threat metrics and trend bars, danger buttons (Cancel scan, delete), result hero for findings, close-window hover.
- **Clean Jade** (`app-success`, dark `app-success-dark`): clean/pass/protected badges, clean result hero, audit "protected".
- **Caution Ochre** (`app-warning`, dark `app-warning-dark`): at-risk badges, audit "attention", warning result hero.
- **Reachability set** (`app-reach-network`, `app-reach-local`, `app-reach-connection`): network page pills only.

Status tints use `color-mix(in srgb, <status> 12%, transparent)` on a 1px status border (`.result-hero.*`, `.audit-hero.*`). Notices and toasts use the `--info-*`, `--success-*`, `--warning-*` and `--danger-*` bg/border token pairs (values in the frontmatter); dark mode only redefines the tokens. Danger buttons use `--danger-fg` and `--danger-hover`.

**Neutral**
- **Cool Mist** (`app-bg`): window background, header shares it.
- **Paper** (`app-surface`, `app-sidebar-bg`, `app-control-bg`): cards, grouped lists, sidebar, controls.
- **Group Wash** (`app-group-bg`): badges, scope chips, nested groups.
- **Ink** (`app-fg`) and **Slate Gray** (`app-muted`): text and secondary text, also inactive nav items.
- **Hairline** (`app-border`): card and table borders, scrolled-header divider.
- **Control Edge** (`app-control-border`): 1px border on every control, switch off state (3.41:1 on white, meets non-text 3:1).
- **Hover Wash** (`app-hover-bg`) and **Selected Wash** (`app-selected-bg`): hover and pressed/selected backgrounds. Pressed default buttons add `--pressed-shadow` (inset in dark, none in light).
- **Log Well** (`app-terminal-bg`): database update log.

Dark mode keeps the same roles on slate-black tonal steps (`app-bg-dark` < `app-sidebar-bg-dark` < `app-surface-dark` < `app-group-bg-dark`) and lifts the accent to a lighter sky with dark text. There are no hardcoded colors left in the dark block except the select chevron, which cannot read a variable inside a data URL.

**The Token-Only Rule.** Components reference `var(--token)`; new colors become tokens in `desktop/src/styles.css` first (AGENTS.md).

**The Follow-the-Desktop Rule.** Never assume sky: anything accent-colored must read `--accent`, `--focus` or `--link-color` so the system accent can replace it. This includes the active sidebar item.

### Website

**Primary**
- **Clam Blue** (`web-accent`, hover `web-accent-deep`): primary download button in both themes (5.49:1, hover 7.37:1), light-theme links and accents. Glows and the radial background use the raw sky at low alpha.
- **Mist** (`web-mist`) and **Pale Mist** (`web-mist-pale`): body text on dark (15.18:1 pale, 10.18:1 mist), eyebrows, terminal prompt, focus ring at 60%; Starlight accent in dark docs (`--sl-color-accent: #9cc8ea` on low `#15324a`), light docs `#1d6ea5` / high `#175a87`.

**Neutral**
- **Slate Ink** (`web-slate-ink`): default dark canvas, with a gradient to `#0c1219`.
- **Slate Deep** (`web-slate-deep`): light-theme body text.
- **Morning Paper** (`web-paper`): light-theme canvas, with a gradient to `#edf1f5`.
- White at 2 to 10% alpha for cards, hairlines and ghost buttons on dark; black at 8 to 12% on light.

**Accents in the terminal only**
- **Amber** (`web-amber`): terminal warnings. **Sky** (`web-sky`): terminal user name. **OK Green** (`web-ok`, same as the app's dark success): terminal OK lines, a status color, not a brand color.

**The One Accent Rule.** Clam blue fill is reserved for the primary call to action; everything else is mist, white alpha or slate.

## Typography

### Desktop app
**Body Font:** Inter, then Adwaita Sans, Noto Sans, Cantarell, system-ui (`--font-sans`). **Mono Font:** JetBrains Mono, then ui-monospace, Cascadia Mono, Noto Sans Mono (`--font-mono`). The website uses the same two stacks. No font file is bundled (package size, licensing, Flatpak), so the host decides which entry renders.

**Character:** compact and utilitarian; weight, not size, carries hierarchy.

- **Title** (700, 18px, 1.3): page title in the header (`h1`).
- **Heading** (700, 14px, 1.4): section and row titles (`h2`, `h3`, `.section-heading`); same size as body.
- **Body** (400, 14px, 1.45): everything else. Buttons are 600 at line-height 1.3; inputs stay 400.
- **Navigation** (600, 13.5px): sidebar items; active item 600 on accent, preferences navigation active 700.
- **Label** (400, 12px, muted): descriptions, page subtitles, `small`. Metric labels are 700, 12px, uppercase, 0.04em tracking.
- **Hero** (700, 16px, `--text-hero`): scan result and audit verdict headings.
- **Metric** (700, 20px, `--text-metric`, tabular numerals): result metrics.

The scale is `--text-label` 12, `--text-body` 14, `--text-hero` 16, `--text-title` 18, `--text-metric` 20px. Sizes outside it (nav 13.5px, scope chips 11px) stay as px.
- **Mono** (12px, 1.45): logs, paths in reports, network ports (tabular numerals), scope chips at 11px.

**The Weight-Not-Size Rule.** Inside a page, hierarchy steps by weight (400/600/700) and color (fg/muted), not by new font sizes.

### Website
**Display/Body Font:** the app's `--font-sans` stack. **Mono:** the app's `--font-mono` stack. Neither is bundled; they render where installed.

- **Display** (600, 2.25rem / 3rem / 3.75rem by breakpoint, line-height 1.05, tight tracking, balanced): hero `h1`.
- **Headline** (600, 1.875rem to 2.25rem, tight tracking): `.section-title`.
- **Lede** (400, 1rem to 1.125rem, relaxed): `.lede`, 70% white on dark.
- **Eyebrow** (mono, 11px, uppercase, 0.18em): section kickers in mist.
- **Button** (500, 0.875rem).
- **Terminal** (mono, 13px, 1.55).

Docs pages use Starlight's own scale with `--sl-font` / `--sl-font-mono` set to the same stacks.

## Layout

### Desktop app
- **Shell:** CSS grid, 220px sidebar plus content; 60px header row over the content only (`.app-shell`). Header padding 10px 22px; sidebar padding 18px 14px.
- **Rhythm:** a 12px base. Cards and sections stack with 12px margins and 12px padding; grouped rows are at least 54px high with 9px 12px padding and 12px gaps; banners 8px 10px.
- **Density:** desktop-dense. Controls are 32px high, nav items 36px, icon buttons 32px square, row actions 28px.
- **Responsive:** breakpoints at 1100, 720, 560, 520, 480, 400 and 359px. No CSS minimum width; the native window keeps 360 CSS px where the screen allows. Result metrics use `repeat(auto-fit, minmax(140px, 1fr))`.
- Coarse pointers without hover keep row actions visible (`@media (hover: none) and (pointer: coarse)`).

### Website
- Container `max-w-6xl` (72rem) with 20px gutters, 32px from `sm`.
- Marketing sections alternate copy and real screenshots (`FeatureRow`, `ValuePillars`); docs use Starlight's three-column layout.
- A 32px grid backdrop (`.grid-bg`, 4% white lines) appears behind selected sections.

## Elevation & Depth

### Desktop app
Mostly flat. Depth comes from the background step (`app-bg` behind `app-surface`), hairline borders, and a whisper shadow in light mode that disappears in dark mode (`--card-shadow: none`).

- **Card whisper** (`--card-shadow`, `0 1px 2px rgb(19 24 32 / 4%)`): cards, grouped lists, tables, active preferences tab.
- **Menu** (`--menu-shadow`, `0 4px 14px rgb(0 0 0 / 16%)`): popovers.
- **Toast** (`--toast-shadow`, `0 4px 16px rgb(0 0 0 / 18%)`): toasts only.
- **Dialog** (`--dialog-shadow`, `0 12px 32px rgb(0 0 0 / 28%)`) over `--backdrop` (42% black).

**The Flat Header Rule.** Header and content share one surface; the header divider appears only once content scrolls under it (`.content-scrolled > .headerbar`).

### Website
Layered and atmospheric on dark: a radial sky glow behind the page, translucent white cards, and a three-layer window shadow (`--shadow-window`) under screenshots and terminals. A sky glow shadow (`--shadow-glow`) exists for emphasis. Light theme swaps translucent cards for white cards with a 4% shadow.

## Shapes

Gently rounded and consistent per surface.

- **App:** controls, banners, badges, reachability pills and nav items 10px (`--radius-control`); cards, groups, toasts, dialogs and tables 14px; checkboxes 3px; switch track 10px with a round thumb; window controls fully round. Sidebar logo mark 9px.
- **Website:** buttons 8px (`rounded-lg`), cards, screenshots and terminals 12px (`rounded-xl`).
- **Icon:** 24px radius on a 128px tile, a shield silhouette, organic clam curves.
- **UI icons:** single-path line icons on a 24 grid, 1.75 stroke, round caps and joins, `currentColor`, 16px by default, 18px in icon buttons, 28 to 32px in hero verdicts (`desktop/src/Icon.tsx`).

## Components

### Buttons (app)
*Quiet by default, filled only when it matters.*
- **Default:** paper fill, 1px control-edge border, 32px high, 600 weight, 10px radius. Hover takes the hover wash, active the selected wash plus `--pressed-shadow`.
- **Primary (`.primary`):** accent fill and border, accent foreground; hover to accent-hover. Keyboard focus adds an inset 2px ring in the accent foreground so the outline stays visible on the fill.
- **Danger (`.danger`/`.destructive`):** `--danger` fill with `--danger-fg` text, hover `--danger-hover` (light: white on `#b82946`, hover `#951f39`; dark: ink on `#ff8198`, hover `#ffa3b3`). Used for Cancel scan and destructive actions.
- **Link button:** no chrome, link color, underlined.
- **Disabled:** 58% opacity, `not-allowed` cursor.

### Inputs and selects (app)
- Paper fill, 1px control-edge border, 10px radius, 32px high, 5px 8px padding. Selects draw their own chevron (muted stroke) and flip it in RTL.
- **Focus:** accent border plus a 1px accent ring, staying within 1px of the field; a transparent outline becomes visible in forced-colors mode.
- Number fields use a stepper with 32px buttons (`NumberStepper.tsx`).

### Switches and checkboxes (app)
- Switch: 36 by 20px track, 14px `--on-fill` thumb, control-edge when off, accent when on.
- Checkbox: 16px, 3px radius, muted border; checked is an accent fill with an `--accent-fg` tick.

### Navigation (app)
- Sidebar items: transparent, muted text, 600 weight, 36px high. Hover wash on hover. Active page: solid `--accent` with `--accent-fg`, so it follows the system accent.
- Tabs and segmented controls: one bordered strip with internal dividers; selected tab or segment takes the selected wash, 700 weight and a 2px bottom bar in the text color (contrast on the wash holds for any system accent).
- Icons: every page has its own glyph; Components is a cube, Preferences the gear.

### Cards and grouped lists (app)
- 14px radius, 1px hairline, surface fill, card whisper. Rows inside are separated by hairlines, at least 54px high.

### Status badges and pills (app)
- **Badge:** 22px high, 10px radius, group-wash fill, 12px 600 text. Status variants change border and text color only: clean/pass/protected jade, infected/fail/unprotected crimson, at-risk ochre, unknown/checking/skipped muted.
- **Reachability pill:** 10px radius like badges, 12% tint fill, 55% tint border, always with a word.

### Scan states (app)
- **Scanning:** a grouped card titled "Scanning" with target path and a crimson Cancel button. With live progress on (the default) it also shows the current file, a native `<progress>` in the accent (indeterminate when the estimate is unknown), file and threat counts and the last ten live threats; with it off, a one-line note (`desktop/src/ScanProgressPanel.tsx`).
- **Result verdict:** `.result-hero`, a 32px status icon, 16px heading (`--text-hero`) and muted summary on a 12% status tint with a status border; success (clean), danger (threats found), warning (incomplete), neutral (no verdict). Followed by metric tiles.
- **Error:** `.notice.error` / `.error-banner` on `--danger-bg` / `--danger-border`; toasts with a status border bottom-right.
- **Audit:** `.audit-hero` protected / attention / checking, same tint pattern at 10px radius.

### Dialogs and toasts (app)
- Dialog: up to 680px wide, 14px radius, 14px padding, 16px title, actions right-aligned. Mouse-opened dialogs do not paint focus on the first button.
- Toasts: bottom-right stack, 360px wide, 14px radius, status color on the border.

### Window controls (app)
- Client-side decorations: 24px round buttons on the hover wash, 14px glyphs; close turns `--danger` with `--danger-fg` on hover.

### Forced colors (app)
- Selected nav, tab and segment items and checked checkboxes use `Highlight` / `HighlightText`, also on hover and press; switches use `ButtonText` / `Highlight`; badges, notices, toasts and verdict heroes get a `CanvasText` border so status surfaces keep an edge.

### Buttons (website)
- **Primary:** clam-blue fill, white 500 text, 8px radius, 10px 16px padding, a faint inner top highlight; hover accent-deep. Same colors in both themes.
- **Ghost:** 3% white fill, 10% white border, pale mist text; light theme 3.5% black fill, 12% black border.
- **Focus:** 2px mist ring at 60% on dark, clam blue at 85% on light; `CanvasText` outline in forced colors.

### Cards (website)
- 12px radius, 8% white border, 2% white fill, 20px padding; light theme white with a clam-blue border tint on hover.

### Terminal demo (website)
- Always dark in both themes (`#0d1320`), 12px radius, window shadow, a GNOME-style headerbar, mist prompt, sky user, green OK lines, amber warnings, 55% white dim lines. Copy buttons stay light-on-dark in both themes.

### Theme toggle (website)
- One preference for the whole site: Starlight's `starlight-theme` key (`light`, `dark`, or empty for auto). Without a saved choice the site follows the system and reacts to system changes. Marketing pages set `.light` / `.dark` and `data-theme` on `<html>` (`website/src/layouts/Base.astro`, also on view-transition swaps); an old `clamui-theme` value is migrated once, on marketing and docs pages (Starlight `head`, before ThemeProvider).
- Two controls write that key: the marketing toggle button (`ThemeToggle.astro`, stores auto when the choice equals the system) and Starlight's select on docs pages.
- Without JavaScript the marketing pages stay dark.
- `bun run check` runs `scripts/check-light-theme.mjs`, which fails when a `text-white/NN`, `bg-white/[..]` or `border-white/..` utility has no `html.light` override in `global.css`.

## Do's and Don'ts

### Do:
- **Do** use the tokens in `desktop/src/styles.css` (`--bg`, `--surface`, `--control-bg`, `--control-border`, `--accent`, `--focus`, `--radius-control`, `--radius-group`) and add new ones there.
- **Do** give every control of one type the same height (32px), radius (10px), weight and spacing.
- **Do** pair every status color with an icon or a word (badges, pills, verdict heroes).
- **Do** show focus: accent edge on text fields at `:focus`, a 2px hugging ring on buttons at `:focus-visible` only, never clipped by scroll containers, still visible in `forced-colors`.
- **Do** respect `prefers-reduced-motion` (the app drops header transitions; the website collapses all animation to 0.001ms).
- **Do** check light and dark screenshots for every UI change (AGENTS.md).
- **Do** keep website screenshots real app captures from `screenshots/`.

### Don't:
- **Don't** hard-code an accent; the system accent must be able to replace it.
- **Don't** separate header and content with a permanent border or a contrasting band.
- **Don't** add shadows to app surfaces in dark mode.
- **Don't** use more than one clam-blue primary call to action per website section.
- **Don't** add libadwaita or GTK-specific styling assumptions; the app renders in WebKitGTK through Tauri.

## Resolved and Open Issues

Inconsistencies found on origin/master `2b371132` (2026-12-02), addressed in PR #457 (`design/unify-brand-palette`):

1. **Three brand colors.** Resolved: one palette from the icon, slate neutrals and a sky accent, in app, website and Starlight docs.
2. **Active sidebar item ignored the system accent.** Resolved: it uses `--accent` / `--accent-fg`; `--brand-accent` and the unused `--brand-end` are gone.
3. **Theme-blind system accent.** Resolved: per-theme hover, contrast-checked `--focus` and `--link-color`, re-derived on theme change.
4. **Hardcoded colors.** Resolved: notice, toast, danger hover, pressed, selected and log colors are tokens; the dark block only redefines tokens (plus the select chevron).
5. **Two badge shapes.** Resolved: pills use the 10px control radius.
6. **Ad-hoc type sizes.** Partly: heroes, metrics, titles and labels use a five-step px scale. Open by choice: `h2` stays body size (weight, not size), and other one-off px sizes stay.
7. **Fonts.** Partly: app and website share one sans and one mono stack. Open by choice: no bundled fonts (size, licensing, Flatpak).
8. **Theme defaults and switches.** Resolved: the website follows the system and shares one preference with the docs. Open by choice: two controls remain (marketing button, Starlight select), because Starlight's ThemeSelect is not supported outside Starlight pages; no-JS stays dark.
9. **Logo drift.** Resolved: the sidebar logo is a byte-identical copy of the app icon, checked by a test.
10. **Same icon for two pages.** Resolved: Components is a cube.
11. **Light-theme override layer.** Mitigated: the layer stays, but `bun run check` fails on any white utility without an override. Variant classes (`hover:bg-white/…`, `sm:text-white/70`) are not checked and are only mapped where used (header).
12. **Forced colors.** Resolved for selected states, checkboxes, switches and status surfaces in the app and focus plus card edges on the website. Checked only as Chromium emulation (selected nav item at rest, hover and press), not in WebKitGTK.

Contrast after the change (WCAG ratio, computed from the token values):

| Pair | Light | Dark |
|---|---|---|
| Accent fill text (`--accent-fg` on `--accent`) | 5.49 | 7.12 |
| Accent hover fill text | 7.37 | 8.40 |
| Link / focus on `--bg` | 5.03 | 9.16 |
| Link / focus on `--surface` | 5.49 | 8.01 |
| Muted on `--bg` / `--surface` | 5.78 / 6.31 | 8.12 / 7.10 |
| Danger fill text | 6.10 | 7.80 |
| Control edge on surface (non-text) | 3.42 | 4.05 |
| Body text on `--bg` | 16.31 | 16.45 |
| Website primary button (hover) | 5.49 (7.37) | 5.49 (7.37) |
| Website body text (pale mist on ink / slate-deep on paper) | 14.64 | 15.18 |
| Website accent on paper | 5.25 | n/a |
| Starlight accent on accent-low | 4.62 | 7.48 |
| Starlight accent-high on accent-low | 6.21 | 11.14 |

`desktop/tests/accentColor.test.ts` checks the app rows except body text against the stylesheet, so a token change that drops below AA fails the tests.
