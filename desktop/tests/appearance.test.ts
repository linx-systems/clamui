import { describe, expect, test } from "bun:test";

import type { ColorScheme } from "../src/accentColor";
import {
  AppearanceController,
  declaredScheme,
  ruleTarget,
  type AppearanceLoader,
  type CustomCssState,
  type ThemeFile,
} from "../src/appearance";
import { builtinTheme, themeStylesheet } from "../src/themes";

function harness(options: { custom?: Partial<CustomCssState>; themes?: Record<string, ThemeFile>; scheme?: ColorScheme } = {}) {
  const slots = {
    theme: { textContent: "" as string | null },
    accent: { textContent: "" as string | null },
    custom: { textContent: "" as string | null },
    root: {
      attributes: new Map<string, string>(),
      setAttribute(name: string, value: string) {
        this.attributes.set(name, value);
      },
    },
  };
  const calls = { customCss: 0, theme: [] as string[] };
  const policies: Array<[boolean, ColorScheme | null]> = [];
  const loader: AppearanceLoader = {
    async customCss() {
      calls.customCss += 1;
      return { path: "/cfg/clamui/custom.css", dir: "/cfg/clamui", css: ":root { --bg: #111111; }", error: null, disabled: false, ...options.custom };
    },
    async theme(id) {
      calls.theme.push(id);
      return options.themes?.[id] ?? { css: null, error: "missing" };
    },
  };
  const controller = new AppearanceController(
    slots,
    loader,
    (allowed, scheme) => policies.push([allowed, scheme]),
    () => options.scheme ?? "light",
  );
  return { controller, slots, calls, policies };
}

describe("AppearanceController", () => {
  test("the system theme injects nothing and keeps the system accent", async () => {
    const { controller, slots, calls, policies } = harness({ scheme: "dark" });
    await controller.apply({});
    expect(slots.theme.textContent).toBe("");
    expect(slots.custom.textContent).toBe("");
    expect(calls.customCss).toBe(0);
    expect(policies).toEqual([[true, null]]);
    expect(Object.fromEntries(slots.root.attributes)).toEqual({ "data-theme": "system", "data-scheme": "dark" });
  });

  test("a built-in theme fills the theme slot and forces its scheme", async () => {
    const { controller, slots, policies } = harness();
    await controller.apply({ theme: "high-contrast" });
    expect(slots.theme.textContent).toBe(themeStylesheet(builtinTheme("high-contrast")!));
    expect(policies.at(-1)).toEqual([false, "dark"]);
    expect(slots.root.attributes.get("data-scheme")).toBe("dark");
    expect(controller.getStatus().appliedTheme).toBe("high-contrast");
  });

  test("custom.css goes into its own slot, after the theme", async () => {
    const { controller, slots } = harness();
    await controller.apply({ theme: "sepia", custom_css_enabled: true });
    expect(slots.theme.textContent).toContain("--bg: #f3ead6;");
    expect(slots.custom.textContent).toBe(":root { --bg: #111111; }");
    expect(controller.getStatus().customCss?.path).toBe("/cfg/clamui/custom.css");
  });

  test("turning custom.css off clears its slot", async () => {
    const { controller, slots } = harness();
    await controller.apply({ custom_css_enabled: true });
    await controller.apply({ custom_css_enabled: false });
    expect(slots.custom.textContent).toBe("");
    expect(controller.getStatus().customCss).toBeNull();
  });

  test("a file that is too large is reported and not injected", async () => {
    const { controller, slots } = harness({ custom: { css: null, error: "too_large" } });
    await controller.apply({ custom_css_enabled: true });
    expect(slots.custom.textContent).toBe("");
    expect(controller.getStatus().customCss?.error).toBe("too_large");
  });

  test("switching themes replaces the theme and the accent policy", async () => {
    const { controller, slots, policies } = harness();
    await controller.apply({ theme: "dark" });
    await controller.apply({ theme: "light" });
    expect(slots.theme.textContent).toContain("color-scheme: light;");
    expect(policies).toEqual([[true, "dark"], [true, "light"]]);
    await controller.apply({ theme: "system" });
    expect(slots.theme.textContent).toBe("");
    expect(policies.at(-1)).toEqual([true, null]);
  });

  test("a user theme with color-scheme: dark is a dark theme", async () => {
    const { controller, slots, policies } = harness({ themes: { Nord: { css: ":root {\n  color-scheme: dark;\n  --bg: #2e3440;\n}", error: null } } });
    await controller.apply({ theme: "user:Nord" });
    expect(policies.at(-1)).toEqual([false, "dark"]);
    expect(slots.root.attributes.get("data-scheme")).toBe("dark");
    // The dark palette goes under the theme, so its own rules still win.
    expect(slots.theme.textContent).toStartWith(themeStylesheet(builtinTheme("dark")!));
    expect(slots.theme.textContent).toEndWith("--bg: #2e3440;\n}");
  });

  test("a user theme owns its accent and follows the desktop scheme", async () => {
    const { controller, slots, calls, policies } = harness({ themes: { Nord: { css: ":root { --accent: #88c0d0; }", error: null } } });
    await controller.apply({ theme: "user:Nord" });
    expect(calls.theme).toEqual(["Nord"]);
    expect(slots.theme.textContent).toBe(":root { --accent: #88c0d0; }");
    expect(policies.at(-1)).toEqual([false, null]);
    expect(slots.root.attributes.get("data-theme")).toBe("user:Nord");
  });

  test("a missing user theme falls back to the system theme with an error", async () => {
    const { controller, slots } = harness();
    await controller.apply({ theme: "user:Gone" });
    expect(slots.theme.textContent).toBe("");
    expect(controller.getStatus()).toMatchObject({ theme: "user:Gone", appliedTheme: "system", themeError: "missing" });
  });

  test("an unknown theme id falls back quietly", async () => {
    const { controller } = harness();
    await controller.apply({ theme: "neon" });
    expect(controller.getStatus()).toMatchObject({ theme: "neon", appliedTheme: "system", themeError: null });
  });

  test("the same settings are applied once", async () => {
    const { controller, policies } = harness();
    await controller.apply({ theme: "dark" });
    await controller.apply({ theme: "dark" });
    expect(policies.length).toBe(1);
  });

  test("reloadFiles reads custom.css again and counts the reload", async () => {
    const { controller, calls } = harness();
    let notified = 0;
    controller.subscribe(() => (notified += 1));
    await controller.apply({ custom_css_enabled: true });
    await controller.reloadFiles();
    expect(calls.customCss).toBe(2);
    expect(controller.getStatus().filesVersion).toBe(1);
    expect(notified).toBe(2);
  });

  test("a slow earlier load does not overwrite a newer choice", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const { slots } = harness();
    const slow = new AppearanceController(slots, {
      async customCss() {
        await gate;
        return { path: "", dir: "", css: "/* old */", error: null, disabled: false };
      },
      async theme() {
        return { css: null, error: "missing" };
      },
    }, () => undefined, () => "light");
    const first = slow.apply({ theme: "dark", custom_css_enabled: true });
    await slow.apply({ theme: "light" });
    release();
    await first;
    expect(slots.theme.textContent).toContain("color-scheme: light;");
    expect(slots.custom.textContent).toBe("");
  });

  test("schemeChanged follows the desktop only while no scheme is forced", async () => {
    const { controller, slots } = harness();
    await controller.apply({});
    controller.schemeChanged("dark");
    expect(slots.root.attributes.get("data-scheme")).toBe("dark");
    await controller.apply({ theme: "sepia" });
    controller.schemeChanged("dark");
    expect(slots.root.attributes.get("data-scheme")).toBe("light");
  });
});

/** A loader whose reads wait until the test releases them, one gate per call. */
function gatedHarness(themes: Record<string, string> = {}) {
  const gates: Array<() => void> = [];
  const wait = () => new Promise<void>((resolve) => gates.push(resolve));
  const slots = {
    theme: { textContent: "" as string | null },
    accent: { textContent: "" as string | null },
    custom: { textContent: "" as string | null },
    root: { setAttribute: () => undefined },
  };
  const controller = new AppearanceController(slots, {
    async customCss() {
      await wait();
      return { path: "", dir: "", css: "/* custom */", error: null, disabled: false };
    },
    async theme(id) {
      await wait();
      return themes[id] === undefined ? { css: null, error: "missing" } : { css: themes[id], error: null };
    },
  }, () => undefined, () => "light");
  const releaseAll = async () => {
    while (gates.length > 0) {
      gates.shift()!();
      await Promise.resolve();
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  };
  return { controller, slots, releaseAll };
}

describe("AppearanceController with slow file reads", () => {
  test("a reload during a theme switch keeps the new theme", async () => {
    const { controller, slots, releaseAll } = gatedHarness({ Nord: ":root { --bg: #2e3440; }" });
    await controller.apply({ theme: "light" });
    const switching = controller.apply({ theme: "user:Nord" });
    const reloading = controller.reloadFiles();
    await releaseAll();
    await Promise.all([switching, reloading]);
    expect(slots.theme.textContent).toBe(":root { --bg: #2e3440; }");
    expect(controller.getStatus()).toMatchObject({ theme: "user:Nord", appliedTheme: "user:Nord", filesVersion: 1 });
  });

  test("switching back before a slow theme loaded keeps the earlier theme", async () => {
    const { controller, slots, releaseAll } = gatedHarness({ Nord: ":root { --bg: #2e3440; }" });
    await controller.apply({ theme: "sepia" });
    const slow = controller.apply({ theme: "user:Nord" });
    const back = controller.apply({ theme: "sepia" });
    await releaseAll();
    await Promise.all([slow, back]);
    expect(slots.theme.textContent).toContain("--bg: #f3ead6;");
    expect(controller.getStatus()).toMatchObject({ theme: "sepia", appliedTheme: "sepia" });
  });

  test("a reload that finishes after a newer theme switch still refreshes the theme list", async () => {
    let gate: (() => void) | null = null;
    const slots = { theme: { textContent: "" as string | null }, accent: { textContent: "" as string | null }, custom: { textContent: "" as string | null }, root: { setAttribute: () => undefined } };
    const controller = new AppearanceController(slots, {
      async customCss() {
        return { path: "", dir: "", css: "", error: null, disabled: false };
      },
      async theme() {
        // Only the reload's read waits; the user theme itself loads at once.
        if (gate === null) await new Promise<void>((resolve) => (gate = resolve));
        return { css: ":root { --bg: #2e3440; }", error: null };
      },
    }, () => undefined, () => "light");
    gate = () => undefined;
    await controller.apply({ theme: "user:Nord" });
    gate = null;
    const reload = controller.reloadFiles();
    await controller.apply({ theme: "sepia" });
    (gate as (() => void) | null)?.();
    await reload;
    expect(controller.getStatus()).toMatchObject({ appliedTheme: "sepia", filesVersion: 1 });
  });

  test("turning custom.css off during a slow read leaves it off", async () => {
    const { controller, slots, releaseAll } = gatedHarness();
    const on = controller.apply({ custom_css_enabled: true });
    const off = controller.apply({ custom_css_enabled: false });
    await releaseAll();
    await Promise.all([on, off]);
    expect(slots.custom.textContent).toBe("");
    expect(controller.getStatus().customCssEnabled).toBe(false);
  });
});

describe("declaredScheme", () => {
  test("reads a single light or dark value", () => {
    expect(declaredScheme(":root { color-scheme: dark; --bg: #000; }")).toBe("dark");
    expect(declaredScheme(":root{color-scheme:LIGHT}")).toBe("light");
  });

  test("follows the desktop for both values, none, or a commented one", () => {
    expect(declaredScheme(":root { color-scheme: light dark; }")).toBeNull();
    expect(declaredScheme(":root { --bg: #000; }")).toBeNull();
    expect(declaredScheme(":root { /* color-scheme: dark; */ --bg: #000; }")).toBeNull();
    expect(declaredScheme(":root { --not-color-scheme: dark; }")).toBeNull();
  });

  test("only counts unconditional :root rules", () => {
    expect(declaredScheme("button { color-scheme: dark; }")).toBeNull();
    expect(declaredScheme("@media print { :root { color-scheme: dark; } }")).toBeNull();
    expect(declaredScheme(":root .card { color-scheme: dark; }")).toBeNull();
    expect(declaredScheme("@import url(x.css);\n:root { color-scheme: dark; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark; }\n:root { color-scheme: light dark; }")).toBeNull();
  });

  test("ignores nested rules inside :root", () => {
    expect(declaredScheme(":root { .card { color-scheme: dark; } }")).toBeNull();
    expect(declaredScheme(":root { color-scheme: light; & button { color-scheme: dark } }")).toBe("light");
    expect(declaredScheme(":root { .card { color: red } color-scheme: dark }")).toBe("dark");
  });

  test("an !important declaration beats later normal ones", () => {
    expect(declaredScheme(":root { color-scheme: dark !important; }\n:root { color-scheme: light; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark !important; color-scheme: light !important; }")).toBe("light");
    expect(declaredScheme(":root { color-scheme: dark; color-scheme: light ! important }")).toBe("light");
  });

  test("an invalid declaration does not take part, even with !important", () => {
    expect(declaredScheme(":root { color-scheme: 42px !important; color-scheme: dark; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark; color-scheme: ; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark; color-scheme: only !important; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: light; color-scheme: normal dark; }")).toBe("light");
    expect(declaredScheme(":root { color-scheme: dark; color-scheme: normal; }")).toBeNull();
  });

  test("a winning var() or env() value follows the desktop", () => {
    expect(declaredScheme(":root { --scheme: light dark; color-scheme: dark; color-scheme: var(--scheme); }")).toBeNull();
    expect(declaredScheme(":root { color-scheme: var(--scheme) !important; color-scheme: dark; }")).toBeNull();
    expect(declaredScheme(":root { color-scheme: env(x); }")).toBeNull();
    expect(declaredScheme(":root { color-scheme: var(--scheme); color-scheme: light; }")).toBe("light");
    expect(declaredScheme(":root { color-scheme: dark !important; color-scheme: not-var(x) !important; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark !important; color-scheme: my_env(x) !important; }")).toBe("dark");
    expect(declaredScheme(":root { color-scheme: dark; color-scheme: var (--scheme); }")).toBe("dark");
  });
});

describe("ruleTarget", () => {
  test("renders properties as one :root rule and empties when cleared", () => {
    const slot = { textContent: null as string | null };
    const target = ruleTarget(slot);
    target.style.setProperty("--accent", "#3584e4");
    target.style.setProperty("--focus", "#3584e4");
    expect(slot.textContent).toBe(":root {\n  --accent: #3584e4;\n  --focus: #3584e4;\n}\n");
    target.style.removeProperty("--accent");
    target.style.removeProperty("--focus");
    expect(slot.textContent).toBe("");
  });
});
