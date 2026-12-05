/* Updates the release version baked in at build time when GitHub has a newer
   one. Only touches elements marked with data-clamui-version: their text, and
   attributes such as href and the copy buttons' data-copy-text / data-code.
   One API call per browser session; on any failure the page stays as built. */

const API = "https://api.github.com/repos/linx-systems/clamui/releases/latest";
const CACHE_KEY = "clamui-latest-version";
const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)$/;

function parse(v: string): number[] | null {
  const m = SEMVER.exec(v);
  return m ? m.slice(1).map(Number) : null;
}

function isNewer(candidate: string, baked: string): boolean {
  const a = parse(candidate);
  const b = parse(baked);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

async function latestVersion(): Promise<string | null> {
  try {
    const cached = sessionStorage.getItem(CACHE_KEY);
    if (cached) return cached;
  } catch {
    /* storage blocked: fetch anyway */
  }
  try {
    const res = await fetch(API, { headers: { Accept: "application/vnd.github+json" } });
    if (!res.ok) return null;
    const { tag_name } = (await res.json()) as { tag_name?: unknown };
    if (typeof tag_name !== "string" || !parse(tag_name)) return null;
    const version = tag_name.replace(/^v/, "");
    try {
      sessionStorage.setItem(CACHE_KEY, version);
    } catch {
      /* ignore */
    }
    return version;
  } catch {
    return null;
  }
}

function rewrite(root: Element, from: string, to: string): void {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (n.nodeValue?.includes(from)) n.nodeValue = n.nodeValue.replaceAll(from, to);
  }
  for (const el of [root, ...root.querySelectorAll("*")]) {
    for (const attr of Array.from(el.attributes)) {
      if (attr.name !== "data-clamui-version" && attr.value.includes(from)) {
        el.setAttribute(attr.name, attr.value.replaceAll(from, to));
      }
    }
  }
  root.setAttribute("data-clamui-version", to);
}

async function refresh(): Promise<void> {
  const nodes = document.querySelectorAll<HTMLElement>("[data-clamui-version]");
  if (nodes.length === 0) return;
  const latest = await latestVersion();
  if (!latest) return;
  nodes.forEach((node) => {
    const baked = node.dataset.clamuiVersion ?? "";
    if (isNewer(latest, baked)) rewrite(node, baked, latest);
  });
}

void refresh();
