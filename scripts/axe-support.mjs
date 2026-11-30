// Shared helpers for the axe-core checks of the website and the desktop UI.
// Uses Node built-ins only, so this file needs no package of its own.
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";

/** WCAG 2.0 to 2.2 level A and AA rules. Best-practice rules are not enforced. */
export const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

/**
 * An exemption names a rule, a reason and optionally a CSS selector fragment.
 * Without `selector` it covers every node of that rule. `pages` limits it to
 * the listed page names.
 *
 * @typedef {{ rule: string, reason: string, selector?: string, pages?: string[] }} Exemption
 */

/** Check that every exemption states a rule and a reason. */
export function validateExemptions(exemptions) {
  for (const entry of exemptions) {
    if (!entry.rule || !entry.reason || entry.reason.trim().length < 10) {
      throw new Error(`Exemption needs a rule and a reason: ${JSON.stringify(entry)}`);
    }
  }
}

function matches(entry, page, ruleId, node) {
  if (entry.rule !== ruleId) return false;
  if (entry.pages && !entry.pages.includes(page)) return false;
  if (entry.selector && !node.target.some((target) => String(target).includes(entry.selector))) return false;
  return true;
}

/**
 * Remove exempt nodes from axe violations.
 * Returns the remaining violations and the exemptions that matched something.
 */
export function applyExemptions(page, violations, exemptions) {
  const used = new Set();
  const remaining = [];
  for (const violation of violations) {
    const nodes = violation.nodes.filter((node) => {
      const entry = exemptions.find((candidate) => matches(candidate, page, violation.id, node));
      if (entry) used.add(entry);
      return !entry;
    });
    if (nodes.length > 0) remaining.push({ ...violation, nodes });
  }
  return { remaining, used };
}

/** Human readable text for the violations of one page. */
export function formatViolations(page, violations) {
  const lines = [];
  for (const violation of violations) {
    lines.push(`  [${violation.impact ?? "unknown"}] ${violation.id}: ${violation.help}`);
    lines.push(`    ${violation.helpUrl}`);
    for (const node of violation.nodes.slice(0, 5)) {
      lines.push(`    - ${node.target.join(" ")}`);
      lines.push(`      ${node.html.slice(0, 160).replace(/\s+/g, " ")}`);
    }
    if (violation.nodes.length > 5) lines.push(`    ... and ${violation.nodes.length - 5} more`);
  }
  return `${page}\n${lines.join("\n")}`;
}

/** Print GitHub Actions annotations when running in CI. */
export function annotate(page, violations) {
  if (process.env.GITHUB_ACTIONS !== "true") return;
  for (const violation of violations) {
    console.log(`::error title=axe ${violation.id}::${page}: ${violation.help} (${violation.nodes.length} nodes)`);
  }
}

const CONTENT_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

async function readInside(root, pathname) {
  const clean = normalize(decodeURIComponent(pathname)).replace(/^([/\\])+/, "");
  const target = resolve(root, clean);
  if (target !== root && !target.startsWith(root + sep)) return null;
  for (const candidate of [target, join(target, "index.html")]) {
    try {
      return { file: candidate, body: await readFile(candidate) };
    } catch {
      // Try the next candidate.
    }
  }
  return null;
}

/**
 * Serve a static build on 127.0.0.1 and a free port.
 * Unknown paths answer 404 with `notFoundFile` (relative to `root`) when given.
 * Returns the origin and a function that stops the server.
 */
export async function serveStatic(root, notFoundFile) {
  const base = resolve(root);
  const server = createServer(async (request, response) => {
    const found = await readInside(base, new URL(request.url ?? "/", "http://localhost").pathname);
    if (!found) {
      response.writeHead(404, { "content-type": CONTENT_TYPES[".html"] });
      response.end(notFoundFile ? await readFile(join(base, notFoundFile)) : "Not found");
      return;
    }
    response.writeHead(200, { "content-type": CONTENT_TYPES[extname(found.file)] ?? "application/octet-stream" });
    response.end(found.body);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}
