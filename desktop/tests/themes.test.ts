import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

import { contrastRatio } from "../src/accentColor";
import {
  BUILTIN_THEMES,
  customCssTemplate,
  DARK_PALETTE,
  LAYOUT_TOKENS,
  LIGHT_PALETTE,
  PALETTE_TOKENS,
  selectChevron,
  themeStylesheet,
  type Palette,
} from "../src/themes";

const stylesheet = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");

/** The declarations of the first `:root` block after `start`, by name. */
function declarations(start: number): Map<string, string> {
  const open = stylesheet.indexOf("{", stylesheet.indexOf(":root", start));
  const close = stylesheet.indexOf("\n}", open);
  const block = stylesheet.slice(open + 1, close).replace(/\/\*[\s\S]*?\*\//g, "");
  const values = new Map<string, string>();
  for (const match of block.matchAll(/(--[a-z-]+):\s*([^;]+);/g)) values.set(match[1], match[2].trim());
  return values;
}

const lightBlock = declarations(0);
const darkBlock = declarations(stylesheet.indexOf("@media (prefers-color-scheme: dark)"));

describe("built-in palettes", () => {
  test("Light matches the stylesheet's own palette", () => {
    for (const token of PALETTE_TOKENS) {
      expect(`${token}: ${LIGHT_PALETTE[token]}`).toBe(`${token}: ${lightBlock.get(token)}`);
    }
  });

  test("Dark matches the stylesheet's dark palette", () => {
    for (const token of PALETTE_TOKENS) {
      expect(`${token}: ${DARK_PALETTE[token]}`).toBe(`${token}: ${darkBlock.get(token) ?? lightBlock.get(token)}`);
    }
  });

  test("layout tokens match the stylesheet", () => {
    for (const [token, value] of Object.entries(LAYOUT_TOKENS)) {
      expect(`${token}: ${value}`).toBe(`${token}: ${lightBlock.get(token)}`);
    }
  });

  test("the select arrow uses the muted color of each scheme", () => {
    expect(lightBlock.get("--select-chevron")).toBe(selectChevron(LIGHT_PALETTE["--muted"]));
    expect(darkBlock.get("--select-chevron")).toBe(selectChevron(DARK_PALETTE["--muted"]));
  });
});

const paletteThemes = BUILTIN_THEMES.filter((theme): theme is typeof theme & { palette: Palette } => theme.palette !== null);

describe.each(paletteThemes.map((theme) => [theme.id, theme.palette] as const))("%s theme contrast", (id, palette) => {
  const text = id === "high-contrast" ? 7 : 4.5;
  const pairs: Array<[foreground: string, backgrounds: string[], minimum: number]> = [
    ["--fg", ["--bg", "--sidebar-bg", "--surface", "--group-bg", "--control-bg", "--hover-bg"], text],
    ["--muted", ["--bg", "--sidebar-bg", "--surface", "--group-bg"], 4.5],
    ["--accent-fg", ["--accent"], 4.5],
    ["--accent-hover-fg", ["--accent-hover"], 4.5],
    ["--danger-fg", ["--danger", "--danger-hover"], 4.5],
    ["--link-color", ["--bg", "--surface", "--group-bg"], 4.5],
    ["--danger", ["--surface", "--danger-bg"], 4.5],
    ["--success", ["--surface", "--success-bg"], 4.5],
    ["--warning", ["--surface", "--warning-bg"], 4.5],
    ["--fg", ["--info-bg", "--success-bg", "--warning-bg", "--danger-bg", "--terminal-bg"], 4.5],
    ["--focus", ["--bg", "--surface", "--group-bg"], 3],
    ["--control-border", ["--surface", "--control-bg"], 3],
  ];
  for (const [foreground, backgrounds, minimum] of pairs) {
    test(`${foreground} on ${backgrounds.join(", ")} reaches ${minimum}:1`, () => {
      for (const background of backgrounds) {
        const ratio = contrastRatio(palette[foreground as keyof Palette], palette[background as keyof Palette]);
        expect({ background, ratio: ratio >= minimum }).toEqual({ background, ratio: true });
      }
    });
  }
});

describe("themeStylesheet", () => {
  test("the system theme adds nothing", () => {
    expect(themeStylesheet(BUILTIN_THEMES[0])).toBe("");
  });

  test("palette themes set every token, the scheme and no gradients", () => {
    for (const theme of paletteThemes) {
      const css = themeStylesheet(theme);
      expect(css).toStartWith(":root {");
      expect(css).toContain(`color-scheme: ${theme.scheme};`);
      for (const token of PALETTE_TOKENS) expect(css).toContain(`${token}: `);
      expect(css).not.toMatch(/gradient/i);
    }
  });

  test("the bundled stylesheet has no gradients", () => {
    expect(stylesheet).not.toMatch(/gradient\s*\(/i);
  });
});

describe("customCssTemplate", () => {
  const template = customCssTemplate();

  test("lists every variable, commented out", () => {
    for (const token of [...PALETTE_TOKENS, ...Object.keys(LAYOUT_TOKENS)]) {
      expect(template).toContain(`/* ${token}: `);
    }
    expect(template.replace(/\/\*[\s\S]*?\*\//g, "")).toMatch(/^\s*:root \{\s*\}\s*$/);
  });

  test("names the escape hatch", () => {
    expect(template).toContain("CLAMUI_NO_CUSTOM_CSS=1");
  });
});

describe("appearance guide", () => {
  const guide = readFileSync(new URL("../../website/src/content/docs/docs/guides/appearance.md", import.meta.url), "utf8");

  test("documents every variable with its defaults", () => {
    for (const token of PALETTE_TOKENS) {
      expect(guide).toContain(`| \`${token}\` | \`${LIGHT_PALETTE[token]}\` | \`${DARK_PALETTE[token]}\` |`);
    }
    for (const [token, value] of Object.entries(LAYOUT_TOKENS)) {
      expect(guide).toContain(`| \`${token}\` | \`${value}\` |`);
    }
  });
});
