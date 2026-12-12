const HEX_PATTERN = /^#[0-9a-f]{6}$/i;
const ACCENT_PROPERTIES = [
  "--accent",
  "--accent-hover",
  "--accent-fg",
  "--accent-hover-fg",
  "--focus",
  "--link-color",
] as const;
const DARK_QUERY = "(prefers-color-scheme: dark)";

export type ColorScheme = "light" | "dark";

/**
 * Window background and card surface per theme. Focus rings and links must stay
 * readable on both. Keep in sync with `--bg` and `--surface` in styles.css
 * (tests/accentColor.test.ts checks this).
 */
export const THEME_BACKGROUNDS: Record<ColorScheme, readonly [bg: string, surface: string]> = {
  light: ["#f3f5f8", "#ffffff"],
  dark: ["#0e141b", "#1b212a"],
};

/** WCAG 2 minimums: 3:1 for focus indicators, 4.5:1 for link text. */
const FOCUS_CONTRAST = 3;
const LINK_CONTRAST = 4.5;

export type StyleTarget = { style: Pick<CSSStyleDeclaration, "setProperty" | "removeProperty"> };

function channels(hex: string): number[] {
  return [1, 3, 5].map((start) => parseInt(hex.slice(start, start + 2), 16));
}

function toHex(values: number[]): string {
  return `#${values.map((value) => Math.max(0, Math.min(255, Math.round(value))).toString(16).padStart(2, "0")).join("")}`;
}

/** Moves `hex` towards `target` by `amount` (0 to 1) in sRGB, like `color-mix`. */
function mix(hex: string, target: string, amount: number): string {
  const from = channels(hex);
  const to = channels(target);
  return toHex(from.map((value, index) => value + (to[index] - value) * amount));
}

function luminance(hex: string): number {
  const [red, green, blue] = channels(hex).map((value) => {
    const channel = value / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return red * 0.2126 + green * 0.7152 + blue * 0.0722;
}

export function contrastRatio(first: string, second: string): number {
  const [light, dark] = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (light + 0.05) / (dark + 0.05);
}

function foreground(hex: string): string {
  return luminance(hex) > 0.179 ? "#000000" : "#ffffff";
}

/**
 * Returns `hex`, or the closest step towards black (light theme) or white (dark
 * theme) that reaches `minimum` contrast against every background.
 */
function readableOn(hex: string, backgrounds: readonly string[], minimum: number, scheme: ColorScheme): string {
  const target = scheme === "dark" ? "#ffffff" : "#000000";
  for (let step = 0; step <= 20; step += 1) {
    const candidate = mix(hex, target, step / 20);
    if (backgrounds.every((background) => contrastRatio(candidate, background) >= minimum)) {
      return candidate;
    }
  }
  return target;
}

function systemScheme(): ColorScheme {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(DARK_QUERY).matches
    ? "dark"
    : "light";
}

/** The latest valid system accent, kept while a theme turns it off. */
let systemAccent: string | null = null;
let accentAllowed = true;
let forcedScheme: ColorScheme | null = null;
let defaultTarget: StyleTarget | null = null;

/** The light or dark scheme in use: the theme's, or else the desktop's. */
export function currentScheme(): ColorScheme {
  return forcedScheme ?? systemScheme();
}

function documentTarget(): StyleTarget {
  return defaultTarget ?? document.documentElement;
}

/**
 * Where the accent properties go when no target is passed. appearance.ts
 * points this at a stylesheet that sits before custom.css, so custom.css can
 * still override the system accent.
 */
export function setAccentTarget(target: StyleTarget | null): void {
  defaultTarget = target;
}

/**
 * Applies a theme's accent policy: `allowed` false keeps the theme's own
 * accent, `scheme` forces light or dark derivation (`null` follows the
 * desktop). The system accent is kept and reapplied once allowed again.
 */
export function setAccentPolicy(
  allowed: boolean,
  scheme: ColorScheme | null,
  root: StyleTarget = documentTarget(),
): void {
  accentAllowed = allowed;
  forcedScheme = scheme;
  writeAccent(allowed ? systemAccent : null, root, currentScheme());
}

/**
 * Applies the system accent color, or restores the stylesheet defaults when the
 * system reports no accent (`null`). Malformed values leave the current colors.
 * Hover darkens in the light theme and lightens in the dark theme, like the
 * built-in palette; focus ring and link color are adjusted until they meet WCAG
 * contrast on the theme's background and surface.
 */
export function applyAccentColor(
  accent: string | null,
  root: StyleTarget = documentTarget(),
  scheme: ColorScheme = currentScheme(),
): void {
  if (accent !== null && !HEX_PATTERN.test(accent)) {
    return;
  }
  systemAccent = accent === null ? null : accent.toLowerCase();
  writeAccent(accentAllowed ? systemAccent : null, root, scheme);
}

function writeAccent(color: string | null, root: StyleTarget, scheme: ColorScheme): void {
  if (color === null) {
    for (const property of ACCENT_PROPERTIES) {
      root.style.removeProperty(property);
    }
    return;
  }
  const hover = scheme === "dark" ? mix(color, "#ffffff", 0.18) : mix(color, "#000000", 0.14);
  const backgrounds = THEME_BACKGROUNDS[scheme];
  root.style.setProperty("--accent", color);
  root.style.setProperty("--accent-hover", hover);
  root.style.setProperty("--accent-fg", foreground(color));
  root.style.setProperty("--accent-hover-fg", foreground(hover));
  root.style.setProperty("--focus", readableOn(color, backgrounds, FOCUS_CONTRAST, scheme));
  root.style.setProperty("--link-color", readableOn(color, backgrounds, LINK_CONTRAST, scheme));
}

/**
 * Re-derives the system accent when the light/dark preference changes, so hover,
 * focus and link colors match the new theme. Returns a cleanup function.
 */
export function followColorScheme(root?: StyleTarget, onChange?: (scheme: ColorScheme) => void): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return () => undefined;
  }
  const query = window.matchMedia(DARK_QUERY);
  const reapply = () => {
    // A theme that forces light or dark ignores the desktop preference.
    if (forcedScheme !== null) return;
    const scheme = query.matches ? "dark" : "light";
    if (accentAllowed && systemAccent !== null) {
      writeAccent(systemAccent, root ?? documentTarget(), scheme);
    }
    onChange?.(scheme);
  };
  query.addEventListener("change", reapply);
  return () => query.removeEventListener("change", reapply);
}
