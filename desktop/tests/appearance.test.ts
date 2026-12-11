import { describe, expect, test } from "bun:test";

import type { ColorScheme } from "../src/accentColor";
import {
  AppearanceController,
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
