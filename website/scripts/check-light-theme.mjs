// The light theme remaps white-on-dark utilities (text-white/NN, bg-white/[..],
// border-white/..) in src/styles/global.css. A new alpha value used in markup
// would stay white on the light page, so fail until it has an override.
// Components that always render on the dark terminal are exempt.
// Variant classes (hover:text-white, sm:text-white/70, ...) are not checked:
// an override for the base class does not match them, so a page that uses only
// a variant needs its own html.light rule, which this script does not enforce.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const stripCssComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, "");
const stripMarkupComments = (text) => stripCssComments(text.replace(/<!--[\s\S]*?-->/g, ""));
// Only overrides that apply page-wide under html.light count, not ones scoped
// to the always-dark terminal (.term).
const overrides = stripCssComments(readFileSync(join(root, "src/styles/global.css"), "utf8"))
  .split("}")
  .map((rule) => rule.split("{").at(-2) ?? "")
  .flatMap((selectors) => selectors.split(","))
  .map((selector) => selector.trim())
  .filter((selector) => selector.startsWith("html.light") && !selector.includes(".term"));
const alwaysDark = new Set(["src/components/TerminalDemo.astro"]);
const utility = /(?<![\w:-])(?:text|bg|border(?:-[trblxy])?)-white(?:\/(?:\d+|\[[\d.]+\]))?(?![\w/[-])/g;

function astroFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return astroFiles(path);
    return entry.name.endsWith(".astro") ? [path] : [];
  });
}

const missing = new Map();
for (const file of astroFiles(join(root, "src"))) {
  const name = relative(root, file);
  if (alwaysDark.has(name)) continue;
  for (const [token] of stripMarkupComments(readFileSync(file, "utf8")).matchAll(utility)) {
    if (!overrides.some((selector) => selector.includes(`[class~="${token}"]`))) {
      missing.set(token, [...(missing.get(token) ?? []), name]);
    }
  }
}

if (missing.size > 0) {
  for (const [token, files] of missing) {
    console.error(`${token} has no html.light override in src/styles/global.css (used in ${[...new Set(files)].join(", ")})`);
  }
  process.exit(1);
}
console.log("light theme: every white utility has an override");
