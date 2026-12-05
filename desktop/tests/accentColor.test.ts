import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

import { applyAccentColor, contrastRatio, THEME_BACKGROUNDS } from "../src/accentColor";

function fakeRoot() {
  const values = new Map<string, string>();
  return {
    values,
    style: {
      setProperty: (name: string, value: string | null) => {
        values.set(name, value ?? "");
      },
      removeProperty: (name: string) => {
        const previous = values.get(name) ?? "";
        values.delete(name);
        return previous;
      },
    },
  };
}

const stylesheet = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");

function token(block: string, name: string): string | undefined {
  return block.match(new RegExp(`${name}:\\s*(#[0-9a-f]{6})`, "i"))?.[1].toLowerCase();
}

describe("applyAccentColor", () => {
  test("derives a darker hover in the light theme", () => {
    const root = fakeRoot();
    applyAccentColor("#9141ac", root, "light");
    expect(Object.fromEntries(root.values)).toEqual({
      "--accent": "#9141ac",
      "--accent-hover": "#7d3894",
      "--accent-fg": "#ffffff",
      "--accent-hover-fg": "#ffffff",
      "--focus": "#9141ac",
      "--link-color": "#9141ac",
    });
  });

  test("derives a lighter hover in the dark theme", () => {
    const root = fakeRoot();
    applyAccentColor("#3584e4", root, "dark");
    expect(root.values.get("--accent-hover")).toBe("#599ae9");
  });

  test("lifts focus and links to WCAG contrast on dark backgrounds", () => {
    const root = fakeRoot();
    applyAccentColor("#1c4a8f", root, "dark");
    const focus = root.values.get("--focus")!;
    const link = root.values.get("--link-color")!;
    for (const background of THEME_BACKGROUNDS.dark) {
      expect(contrastRatio(focus, background)).toBeGreaterThanOrEqual(3);
      expect(contrastRatio(link, background)).toBeGreaterThanOrEqual(4.5);
    }
    expect(root.values.get("--accent")).toBe("#1c4a8f");
  });

  test("darkens focus and links for pale accents in the light theme", () => {
    const root = fakeRoot();
    applyAccentColor("#f5c211", root, "light");
    for (const background of THEME_BACKGROUNDS.light) {
      expect(contrastRatio(root.values.get("--focus")!, background)).toBeGreaterThanOrEqual(3);
      expect(contrastRatio(root.values.get("--link-color")!, background)).toBeGreaterThanOrEqual(4.5);
    }
    expect(root.values.get("--accent-fg")).toBe("#000000");
  });

  test("keeps black and white within channel bounds", () => {
    const root = fakeRoot();
    applyAccentColor("#FFFFFF", root, "light");
    expect(root.values.get("--accent")).toBe("#ffffff");
    expect(root.values.get("--accent-hover")).toBe("#dbdbdb");
    expect(root.values.get("--accent-fg")).toBe("#000000");
    expect(root.values.get("--accent-hover-fg")).toBe("#000000");
    applyAccentColor("#000000", root, "light");
    expect(root.values.get("--accent-hover")).toBe("#000000");
    expect(root.values.get("--accent-fg")).toBe("#ffffff");
    applyAccentColor("#ffffff", root, "dark");
    expect(root.values.get("--accent-hover")).toBe("#ffffff");
  });

  test("ignores malformed values and keeps the current accent", () => {
    const root = fakeRoot();
    applyAccentColor("#e66100", root, "light");
    for (const invalid of ["", "e66100", "#e661", "#e66100ff", "#gggggg", "red", "#e66100;color:red"]) {
      applyAccentColor(invalid, root, "light");
    }
    expect(root.values.get("--accent")).toBe("#e66100");
  });

  test("keeps button text readable when hover crosses the luminance threshold", () => {
    const root = fakeRoot();
    applyAccentColor("#777777", root, "light");
    expect(root.values.get("--accent-fg")).toBe("#000000");
    expect(root.values.get("--accent-hover-fg")).toBe("#ffffff");
  });

  test("restores stylesheet defaults when the system accent is unset", () => {
    const root = fakeRoot();
    applyAccentColor("#e66100", root, "light");
    applyAccentColor(null, root, "light");
    expect(root.values.size).toBe(0);
  });
});

describe("stylesheet palette", () => {
  const darkStart = stylesheet.indexOf("@media (prefers-color-scheme: dark)");
  const light = stylesheet.slice(0, stylesheet.indexOf("}", stylesheet.indexOf(":root {")));
  const dark = stylesheet.slice(darkStart, stylesheet.indexOf("}", darkStart));

  test("matches the theme backgrounds accentColor.ts checks contrast against", () => {
    expect([token(light, "--bg"), token(light, "--surface")]).toEqual([...THEME_BACKGROUNDS.light]);
    expect([token(dark, "--bg"), token(dark, "--surface")]).toEqual([...THEME_BACKGROUNDS.dark]);
  });

  test("built-in accent, links and focus meet WCAG AA in both themes", () => {
    for (const block of [light, dark]) {
      const backgrounds = [token(block, "--bg")!, token(block, "--surface")!];
      expect(contrastRatio(token(block, "--accent")!, token(block, "--accent-fg")!)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(token(block, "--accent-hover")!, token(block, "--accent-hover-fg")!)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(token(block, "--danger")!, token(block, "--danger-fg") ?? "#ffffff")).toBeGreaterThanOrEqual(4.5);
      for (const background of backgrounds) {
        expect(contrastRatio(token(block, "--link-color")!, background)).toBeGreaterThanOrEqual(4.5);
        expect(contrastRatio(token(block, "--muted")!, background)).toBeGreaterThanOrEqual(4.5);
        expect(contrastRatio(token(block, "--focus")!, background)).toBeGreaterThanOrEqual(3);
      }
      expect(contrastRatio(token(block, "--control-border")!, token(block, "--surface")!)).toBeGreaterThanOrEqual(3);
    }
  });

  test("the sidebar logo is the application icon", () => {
    const logo = readFileSync(new URL("../src/assets/clamui-logo.svg", import.meta.url), "utf8");
    const icon = readFileSync(new URL("../../icons/io.github.linx_systems.ClamUI.svg", import.meta.url), "utf8");
    expect(logo).toBe(icon);
  });
});
