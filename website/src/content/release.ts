import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getLatestRelease } from "./latest-release";

/** Placeholder written in docs and components; replaced by the release version. */
export const VERSION_TOKEN = "@VERSION@";

const RELEASES_URL = "https://github.com/linx-systems/clamui/releases";
const SEMVER = /^v?(\d+\.\d+\.\d+)$/;

export interface Release {
  /** Plain version without the leading "v", e.g. "0.6.1". */
  version: string;
  tag: string;
  url: string;
}

/** Workspace version from Cargo.toml, used when GitHub is unreachable at build time. */
function cargoVersion(): string {
  const cargo = readFileSync(join(process.cwd(), "..", "Cargo.toml"), "utf8");
  const match = /^version\s*=\s*"(\d+\.\d+\.\d+)"/m.exec(cargo);
  if (!match) throw new Error("No workspace version in Cargo.toml");
  return match[1];
}

let cached: Promise<Release> | undefined;

/** Latest published release, resolved once per build. */
export function getRelease(): Promise<Release> {
  cached ??= (async () => {
    const latest = await getLatestRelease();
    const match = SEMVER.exec(latest.tag);
    if (match) return { version: match[1], tag: latest.tag, url: latest.url };
    const version = cargoVersion();
    return { version, tag: `v${version}`, url: `${RELEASES_URL}/tag/v${version}` };
  })();
  return cached;
}

export function withVersion(text: string, version: string): string {
  return text.replaceAll(VERSION_TOKEN, version);
}
