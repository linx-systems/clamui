import type { ColorScheme } from "./accentColor";
import { _ } from "./i18n";

/**
 * The CSS custom properties a theme sets. They are a semi-stable interface
 * for custom.css and user themes (see website/src/content/docs/docs/guides/appearance.md): add new ones freely,
 * rename or remove one only with a changelog entry.
 */
export const PALETTE_TOKENS = [
  "--bg",
  "--sidebar-bg",
  "--surface",
  "--group-bg",
  "--control-bg",
  "--fg",
  "--muted",
  "--border",
  "--control-border",
  "--hover-bg",
  "--accent",
  "--accent-hover",
  "--accent-fg",
  "--accent-hover-fg",
  "--selected-bg",
  "--link-color",
  "--focus",
  "--danger",
  "--danger-hover",
  "--danger-fg",
  "--success",
  "--warning",
  "--reach-network",
  "--reach-local",
  "--reach-connection",
  "--info-bg",
  "--info-border",
  "--success-bg",
  "--success-border",
  "--warning-bg",
  "--warning-border",
  "--danger-bg",
  "--danger-border",
  "--on-fill",
  "--terminal-bg",
  "--pressed-shadow",
  "--card-shadow",
  "--menu-shadow",
  "--toast-shadow",
  "--dialog-shadow",
  "--backdrop",
] as const;

/** Type, size and shape tokens. Themes leave them alone; custom.css may not. */
export const LAYOUT_TOKENS: Readonly<Record<string, string>> = {
  "--font-sans": 'Inter, "Adwaita Sans", "Noto Sans", Cantarell, system-ui, -apple-system, "Segoe UI", sans-serif',
  "--font-mono": '"JetBrains Mono", ui-monospace, "Cascadia Mono", "Noto Sans Mono", SFMono-Regular, Menlo, Consolas, monospace',
  "--text-label": "12px",
  "--text-body": "14px",
  "--text-hero": "16px",
  "--text-title": "18px",
  "--text-metric": "20px",
  "--sidebar-width": "220px",
  "--header-height": "60px",
  "--radius-group": "14px",
  "--radius-control": "10px",
};

export type PaletteToken = (typeof PALETTE_TOKENS)[number];
export type Palette = Readonly<Record<PaletteToken, string>>;

/** The stylesheet's light palette. tests/themes.test.ts keeps both in sync. */
export const LIGHT_PALETTE: Palette = {
  "--bg": "#f3f5f8",
  "--sidebar-bg": "#ffffff",
  "--surface": "#ffffff",
  "--group-bg": "#f5f7f9",
  "--control-bg": "#ffffff",
  "--fg": "#131820",
  "--muted": "#57616b",
  "--border": "#dee3e8",
  "--control-border": "#828c97",
  "--hover-bg": "#eef1f5",
  "--accent": "#1d6ea5",
  "--accent-hover": "#175a87",
  "--accent-fg": "#ffffff",
  "--accent-hover-fg": "#ffffff",
  "--selected-bg": "color-mix(in srgb, var(--accent) 13%, var(--surface))",
  "--link-color": "#1d6ea5",
  "--focus": "#1d6ea5",
  "--danger": "#b82946",
  "--danger-hover": "#951f39",
  "--danger-fg": "#ffffff",
  "--success": "#137a56",
  "--warning": "#885800",
  "--reach-network": "#a34800",
  "--reach-local": "#137a56",
  "--reach-connection": "#1d5fb4",
  "--info-bg": "#e9f2fa",
  "--info-border": "#9ec3e3",
  "--success-bg": "#e6f5ec",
  "--success-border": "#92c7a4",
  "--warning-bg": "#fff6d8",
  "--warning-border": "#d8b867",
  "--danger-bg": "#fdf0f1",
  "--danger-border": "#e6adb3",
  "--on-fill": "#ffffff",
  "--terminal-bg": "#e9edf1",
  "--pressed-shadow": "none",
  "--card-shadow": "0 1px 2px rgb(19 24 32 / 4%)",
  "--menu-shadow": "0 4px 14px rgb(0 0 0 / 16%)",
  "--toast-shadow": "0 4px 16px rgb(0 0 0 / 18%)",
  "--dialog-shadow": "0 12px 32px rgb(0 0 0 / 28%)",
  "--backdrop": "rgb(0 0 0 / 42%)",
};

/** The stylesheet's dark palette (`prefers-color-scheme: dark`). */
export const DARK_PALETTE: Palette = {
  ...LIGHT_PALETTE,
  "--bg": "#0e141b",
  "--sidebar-bg": "#161c24",
  "--surface": "#1b212a",
  "--group-bg": "#232a34",
  "--control-bg": "#232a34",
  "--fg": "#eef2f6",
  "--muted": "#a2adb9",
  "--border": "#333c48",
  "--control-border": "#76808f",
  "--hover-bg": "#2b3440",
  "--accent": "#5ba8dc",
  "--accent-hover": "#74b6e2",
  "--accent-fg": "#0e141b",
  "--accent-hover-fg": "#0e141b",
  "--selected-bg": "color-mix(in srgb, var(--accent) 22%, var(--surface))",
  "--link-color": "#7bbeea",
  "--focus": "#7bbeea",
  "--danger": "#ff8198",
  "--danger-hover": "#ffa3b3",
  "--danger-fg": "#0e141b",
  "--success": "#3fd99a",
  "--warning": "#f0b245",
  "--reach-network": "#ffa35c",
  "--reach-local": "#3fd99a",
  "--reach-connection": "#82b8ff",
  "--info-bg": "#213446",
  "--info-border": "#4f7fa8",
  "--success-bg": "#1d3a2f",
  "--success-border": "#548568",
  "--warning-bg": "#40391f",
  "--warning-border": "#927a42",
  "--danger-bg": "#482b2f",
  "--danger-border": "#9e555b",
  "--terminal-bg": "#0b1016",
  "--pressed-shadow": "inset 0 1px 2px rgb(0 0 0 / 32%)",
  "--card-shadow": "none",
};

/** Black and white with a yellow accent, for low vision and bright rooms. */
const HIGH_CONTRAST_PALETTE: Palette = {
  ...DARK_PALETTE,
  "--bg": "#000000",
  "--sidebar-bg": "#000000",
  "--surface": "#0f0f0f",
  "--group-bg": "#1a1a1a",
  "--control-bg": "#000000",
  "--fg": "#ffffff",
  "--muted": "#d6d6d6",
  "--border": "#8c8c8c",
  "--control-border": "#ffffff",
  "--hover-bg": "#2e2e2e",
  "--accent": "#ffd60a",
  "--accent-hover": "#ffe55c",
  "--accent-fg": "#000000",
  "--accent-hover-fg": "#000000",
  "--selected-bg": "color-mix(in srgb, var(--accent) 28%, var(--surface))",
  "--link-color": "#ffe55c",
  "--focus": "#ffd60a",
  "--danger": "#ff8fa3",
  "--danger-hover": "#ffb3c1",
  "--danger-fg": "#000000",
  "--success": "#5cf0b0",
  "--warning": "#ffc94d",
  "--reach-network": "#ffb380",
  "--reach-local": "#5cf0b0",
  "--reach-connection": "#99ccff",
  "--info-bg": "#0b2033",
  "--info-border": "#99ccff",
  "--success-bg": "#06281a",
  "--success-border": "#5cf0b0",
  "--warning-bg": "#2b2104",
  "--warning-border": "#ffc94d",
  "--danger-bg": "#330b14",
  "--danger-border": "#ff8fa3",
  "--terminal-bg": "#000000",
  "--pressed-shadow": "inset 0 1px 2px rgb(0 0 0 / 60%)",
  "--card-shadow": "none",
};

/** Warm paper tones with a brown accent, easier on the eyes in the evening. */
const SEPIA_PALETTE: Palette = {
  ...LIGHT_PALETTE,
  "--bg": "#f3ead6",
  "--sidebar-bg": "#faf4e6",
  "--surface": "#fdf8ee",
  "--group-bg": "#f6eedb",
  "--control-bg": "#fdf8ee",
  "--fg": "#2b2118",
  "--muted": "#5c4d3c",
  "--border": "#e0d2b6",
  "--control-border": "#87765e",
  "--hover-bg": "#efe4cc",
  "--accent": "#8a4b14",
  "--accent-hover": "#6f3c10",
  "--accent-fg": "#ffffff",
  "--accent-hover-fg": "#ffffff",
  "--link-color": "#8a4b14",
  "--focus": "#8a4b14",
  "--danger": "#a8243c",
  "--danger-hover": "#861c30",
  "--success": "#2e6a39",
  "--warning": "#7a5200",
  "--reach-network": "#974200",
  "--reach-local": "#2e6a39",
  "--reach-connection": "#2c5c99",
  "--info-bg": "#e6ecee",
  "--info-border": "#9bb3c3",
  "--success-bg": "#e4eedb",
  "--success-border": "#93b789",
  "--warning-bg": "#f7e8bf",
  "--warning-border": "#cdab5c",
  "--danger-bg": "#f7e4e0",
  "--danger-border": "#dba7a5",
  "--terminal-bg": "#efe5cf",
  "--card-shadow": "0 1px 2px rgb(43 33 24 / 6%)",
};

export type BuiltinTheme = {
  id: string;
  label: () => string;
  /** `null` follows the desktop's light or dark preference. */
  scheme: ColorScheme | null;
  /** `null` keeps the stylesheet's own palette. */
  palette: Palette | null;
  /** Whether the desktop accent color replaces the theme's accent. */
  systemAccent: boolean;
};

export const DEFAULT_THEME = "system";
export const USER_THEME_PREFIX = "user:";

export const BUILTIN_THEMES: readonly BuiltinTheme[] = [
  { id: DEFAULT_THEME, label: () => _("System"), scheme: null, palette: null, systemAccent: true },
  { id: "light", label: () => _("Light"), scheme: "light", palette: LIGHT_PALETTE, systemAccent: true },
  { id: "dark", label: () => _("Dark"), scheme: "dark", palette: DARK_PALETTE, systemAccent: true },
  { id: "high-contrast", label: () => _("High Contrast"), scheme: "dark", palette: HIGH_CONTRAST_PALETTE, systemAccent: false },
  { id: "sepia", label: () => _("Sepia"), scheme: "light", palette: SEPIA_PALETTE, systemAccent: false },
];

export function builtinTheme(id: string): BuiltinTheme | undefined {
  return BUILTIN_THEMES.find((theme) => theme.id === id);
}

/** The select arrow is an SVG image, so its color cannot come from a variable. */
export function selectChevron(color: string): string {
  const stroke = encodeURIComponent(color);
  return `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='${stroke}' stroke-width='1.75' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E")`;
}

/** The rule a built-in theme injects; empty for the stylesheet's own palette. */
export function themeStylesheet(theme: BuiltinTheme): string {
  if (!theme.palette) return "";
  const lines = [`  color-scheme: ${theme.scheme ?? "light dark"};`];
  for (const token of PALETTE_TOKENS) {
    lines.push(`  ${token}: ${theme.palette[token]};`);
  }
  lines.push(`  --select-chevron: ${selectChevron(theme.palette["--muted"])};`);
  return `:root {\n${lines.join("\n")}\n}\n`;
}

/** The commented starting point written when custom.css is first enabled. */
export function customCssTemplate(): string {
  const variables = (entries: Array<[string, string]>) =>
    entries.map(([name, value]) => `  /* ${name}: ${value}; */`).join("\n");
  return `/* ClamUI custom stylesheet
 *
 * ClamUI loads this file after the selected theme while "Custom CSS" is on
 * (Preferences > Behavior > Appearance). Saved changes apply right away.
 * Scripts, remote fonts and remote images are blocked.
 *
 * If a change makes the window unusable, start ClamUI once with
 * CLAMUI_NO_CUSTOM_CSS=1 to skip this file and your own themes.
 *
 * Remove the comment marks around a variable to change it. The values shown
 * are the light defaults. :root[data-scheme="dark"] targets every dark theme,
 * :root[data-theme="sepia"] one theme (user themes: data-theme="user:NAME").
 * The full list: https://clamui.com/docs/guides/appearance/
 */

:root {
  /* Colors */
${variables(PALETTE_TOKENS.map((token) => [token, LIGHT_PALETTE[token]]))}

  /* Type, size and shape */
${variables(Object.entries(LAYOUT_TOKENS))}
}
`;
}
