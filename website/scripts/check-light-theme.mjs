// The light theme remaps white-on-dark utilities (text-white/NN, bg-white/[..],
// border-white/..) in src/styles/global.css. A new alpha value used in markup
// would stay white on the light page, so fail until it has an override.
// Components that always render on the dark terminal are exempt.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const css = readFileSync(join(root, "src/styles/global.css"), "utf8");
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
  for (const [token] of readFileSync(file, "utf8").matchAll(utility)) {
    if (!css.includes(`[class~="${token}"]`)) {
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
