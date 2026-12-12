import { setAccentPolicy, setAccentTarget, type ColorScheme, type StyleTarget } from "./accentColor";
import { request } from "./api";
import { builtinTheme, customCssTemplate, DEFAULT_THEME, themeStylesheet, USER_THEME_PREFIX } from "./themes";

/**
 * Stylesheets are layered in document order after the bundled one:
 * theme, then system accent, then custom.css. All use `:root`, so the later
 * one wins and custom.css can override everything without `!important`.
 */
export type TextSlot = { textContent: string | null };
export type RootAttributes = { setAttribute(name: string, value: string): void };
export type AppearanceSlots = { theme: TextSlot; accent: TextSlot; custom: TextSlot; root: RootAttributes };

/** Why a stylesheet was not loaded; codes from crates/clamui-core/src/appearance.rs. */
export type StylesheetError = "missing" | "too_large" | "not_utf8" | "not_a_file" | "unreadable" | "disabled";
export type CustomCssState = {
  path: string;
  dir: string;
  css: string | null;
  error: StylesheetError | null;
  disabled: boolean;
};
export type ThemeFile = { css: string | null; error: StylesheetError | null };
export type UserThemes = { dir: string; themes: Array<{ id: string; name: string }>; disabled: boolean };

export type AppearanceLoader = {
  customCss(): Promise<CustomCssState>;
  theme(id: string): Promise<ThemeFile>;
};

export type AppearanceSettings = { theme?: unknown; custom_css_enabled?: unknown };

export type AppearanceStatus = {
  /** The theme the settings ask for. */
  theme: string;
  /** The theme in effect: the requested one, or the system theme as fallback. */
  appliedTheme: string;
  themeError: StylesheetError | null;
  customCssEnabled: boolean;
  customCss: CustomCssState | null;
  /** Counts file reloads, so views can list the themes folder again. */
  filesVersion: number;
};

type ResolvedTheme = {
  id: string;
  css: string;
  scheme: ColorScheme | null;
  systemAccent: boolean;
  error: StylesheetError | null;
};

export function themeSetting(settings: AppearanceSettings): string {
  const value = settings.theme;
  return typeof value === "string" && value.length > 0 ? value : DEFAULT_THEME;
}

export function customCssSetting(settings: AppearanceSettings): boolean {
  return settings.custom_css_enabled === true;
}

function errorCode(error: unknown): StylesheetError {
  return typeof error === "string" && ["missing", "too_large", "not_utf8", "not_a_file", "unreadable", "disabled"].includes(error)
    ? error as StylesheetError
    : "unreadable";
}

/** A StyleTarget that renders its properties as one `:root` rule into a slot. */
export function ruleTarget(slot: TextSlot): StyleTarget {
  const values = new Map<string, string>();
  const render = () => {
    const declarations = [...values].map(([name, value]) => `  ${name}: ${value};`);
    slot.textContent = declarations.length > 0 ? `:root {\n${declarations.join("\n")}\n}\n` : "";
  };
  return {
    style: {
      setProperty(name: string, value: string | null) {
        if (value === null || value === "") values.delete(name);
        else values.set(name, value);
        render();
      },
      removeProperty(name: string) {
        const previous = values.get(name) ?? "";
        values.delete(name);
        render();
        return previous;
      },
    },
  };
}

/**
 * Whether a `color-scheme` value parses: `normal`, keywords with at most one
 * `only`, or a value with `var()` or `env()`, which the browser accepts as is.
 */
function validColorScheme(value: string): boolean {
  if (dynamicValue(value)) return true;
  const words = value.trim().toLowerCase().split(/\s+/);
  if (words[0] === "" || !words.every((word) => /^-?[a-z_][a-z0-9_-]*$/.test(word))) return false;
  if (words.includes("normal")) return words.length === 1;
  const only = words.filter((word) => word === "only").length;
  return only <= 1 && words.length > only;
}

/** A value the browser only resolves at computed-value time. */
function dynamicValue(value: string): boolean {
  // A hyphen or underscore before the name makes it another function, such as not-var().
  return /(?:^|[^\w-])(?:var|env)\(/i.test(value);
}

/**
 * The scheme a user theme fixes with `color-scheme: light` or `dark` declared
 * directly in a top-level `:root` rule, or `null` when it follows the desktop.
 * Nested rules, other selectors and rules inside `@media` or other at-rules do
 * not count. As in CSS, an `!important` declaration beats normal ones and the
 * last declaration of equal priority wins. Invalid declarations are dropped
 * before that, as a browser does; a winning `var()` or `env()` value follows
 * the desktop.
 */
export function declaredScheme(css: string): ColorScheme | null {
  const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
  let scheme: ColorScheme | null = null;
  let important = false;
  let depth = 0;
  let selectorStart = 0;
  let rootRule = false;
  let body = "";
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "{") {
      if (depth === 0) {
        rootRule = text.slice(selectorStart, index).trim() === ":root";
        body = "";
      } else if (depth === 1) {
        // A nested rule starts; its selector and body are not :root declarations.
        body += ";";
      }
      depth += 1;
    } else if (char === "}") {
      depth = Math.max(0, depth - 1);
      if (depth === 1) {
        body += ";";
      } else if (depth === 0) {
        if (rootRule) {
          for (const declaration of body.split(";")) {
            const match = /^\s*color-scheme\s*:\s*([^!]*?)\s*(!\s*important)?\s*$/i.exec(declaration);
            if (!match || !validColorScheme(match[1])) continue;
            const isImportant = match[2] !== undefined;
            if (important && !isImportant) continue;
            important = isImportant;
            // A dynamic winner is unknown here, so the desktop decides.
            const value = match[1].toLowerCase();
            scheme = !dynamicValue(value) && (value === "light" || value === "dark") ? value : null;
          }
        }
        rootRule = false;
        selectorStart = index + 1;
      }
    } else if (depth === 1) {
      body += char;
    } else if (char === ";" && depth === 0) {
      // A top-level statement such as @import or @charset.
      selectorStart = index + 1;
    }
  }
  return scheme;
}

function systemPrefersDark(): boolean {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export class AppearanceController {
  private status: AppearanceStatus = {
    theme: DEFAULT_THEME,
    appliedTheme: DEFAULT_THEME,
    themeError: null,
    customCssEnabled: false,
    customCss: null,
    filesVersion: 0,
  };
  /** The latest requested choice; the status only shows what was applied. */
  private desired: { theme: string; customCssEnabled: boolean } | null = null;
  private generation = 0;
  private scheme: ColorScheme | null = null;
  private pendingFilesChange = false;
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly slots: AppearanceSlots,
    private readonly loader: AppearanceLoader,
    private readonly accentPolicy: (allowed: boolean, scheme: ColorScheme | null) => void = setAccentPolicy,
    private readonly systemScheme: () => ColorScheme = () => (systemPrefersDark() ? "dark" : "light"),
  ) {}

  readonly getStatus = (): AppearanceStatus => this.status;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  /** Applies the theme and custom.css the settings ask for. */
  async apply(settings: AppearanceSettings): Promise<void> {
    const theme = themeSetting(settings);
    const customCssEnabled = customCssSetting(settings);
    if (this.desired && theme === this.desired.theme && customCssEnabled === this.desired.customCssEnabled) return;
    this.desired = { theme, customCssEnabled };
    await this.load(false);
  }

  /** Reads the theme file and custom.css again, after they changed on disk. */
  async reloadFiles(): Promise<void> {
    await this.load(true);
  }

  /** The desktop switched between light and dark. */
  schemeChanged(scheme: ColorScheme): void {
    if (this.scheme === null) this.slots.root.setAttribute("data-scheme", scheme);
  }

  /** Loads the latest requested choice; a newer call supersedes an older one. */
  private async load(filesChanged: boolean): Promise<void> {
    const { theme, customCssEnabled } = this.desired ?? { theme: DEFAULT_THEME, customCssEnabled: false };
    // Noted before any await: whichever load finishes last reports the change,
    // so views list the themes folder again even when this one is superseded.
    if (filesChanged) this.pendingFilesChange = true;
    const generation = ++this.generation;
    const [resolved, customCss] = await Promise.all([
      this.resolveTheme(theme),
      customCssEnabled ? this.loadCustomCss() : Promise.resolve(null),
    ]);
    // A newer choice or reload arrived while the files were read. It reads
    // the latest choice itself, so this result is stale.
    if (generation !== this.generation) return;
    const filesVersion = this.status.filesVersion + (this.pendingFilesChange ? 1 : 0);
    this.pendingFilesChange = false;

    this.slots.theme.textContent = resolved.css;
    this.scheme = resolved.scheme;
    this.accentPolicy(resolved.systemAccent, resolved.scheme);
    this.slots.root.setAttribute("data-theme", resolved.id);
    this.slots.root.setAttribute("data-scheme", resolved.scheme ?? this.systemScheme());
    this.slots.custom.textContent = customCss?.css ?? "";
    this.status = {
      theme,
      appliedTheme: resolved.id,
      themeError: resolved.error,
      customCssEnabled,
      customCss,
      filesVersion,
    };
    for (const listener of this.listeners) listener();
  }

  private async loadCustomCss(): Promise<CustomCssState> {
    try {
      return await this.loader.customCss();
    } catch {
      return { path: "", dir: "", css: null, error: "unreadable", disabled: false };
    }
  }

  private async resolveTheme(id: string): Promise<ResolvedTheme> {
    const builtin = builtinTheme(id);
    if (builtin) {
      return { id, css: themeStylesheet(builtin), scheme: builtin.scheme, systemAccent: builtin.systemAccent, error: null };
    }
    const fallback = (error: StylesheetError | null): ResolvedTheme => ({
      id: DEFAULT_THEME,
      css: "",
      scheme: null,
      systemAccent: true,
      error,
    });
    if (!id.startsWith(USER_THEME_PREFIX)) return fallback(null);
    try {
      const file = await this.loader.theme(id.slice(USER_THEME_PREFIX.length));
      if (file.css === null) return fallback(errorCode(file.error));
      // A user theme owns its colors, including the accent and color-scheme.
      // With a fixed scheme, the built-in palette of that scheme goes under it,
      // so variables it leaves out match even when the desktop differs.
      const scheme = declaredScheme(file.css);
      const base = scheme ? builtinTheme(scheme) : undefined;
      const css = base ? `${themeStylesheet(base)}${file.css}` : file.css;
      return { id, css, scheme, systemAccent: false, error: null };
    } catch {
      return fallback("unreadable");
    }
  }
}

const tauriLoader: AppearanceLoader = {
  customCss: () => request<CustomCssState>("appearance.custom_css"),
  theme: (id) => request<ThemeFile>("appearance.theme", { id }),
};

export function listUserThemes(): Promise<UserThemes> {
  return request<UserThemes>("appearance.themes");
}

/** Writes the commented template unless custom.css exists. */
export function createCustomCss(): Promise<{ path: string; created: boolean }> {
  return request("appearance.create_custom_css", { template: customCssTemplate() });
}

/** Replaces custom.css with the template; the old file becomes custom.css.bak. */
export function resetCustomCss(): Promise<{ path: string; backup: string | null }> {
  return request("appearance.reset_custom_css", { template: customCssTemplate() });
}

export function ensureThemesDir(): Promise<{ dir: string }> {
  return request("appearance.ensure_themes_dir");
}

let installed: AppearanceController | null = null;

/** The window's controller, or `null` before installAppearance (and in tests). */
export function appearance(): AppearanceController | null {
  return installed;
}

/**
 * Adds the theme, accent and custom.css stylesheets after the bundled one and
 * routes the system accent into its slot. Call before the first render.
 */
export function installAppearance(doc: Document = document): AppearanceController {
  if (installed) return installed;
  const slot = (id: string) => {
    let element = doc.getElementById(id);
    if (!element) {
      element = doc.createElement("style");
      element.id = id;
      doc.head.append(element);
    }
    return element;
  };
  const theme = slot("clamui-theme");
  const accent = slot("clamui-accent");
  const custom = slot("user-css");
  setAccentTarget(ruleTarget(accent));
  installed = new AppearanceController({ theme, accent, custom, root: doc.documentElement }, tauriLoader);
  return installed;
}
