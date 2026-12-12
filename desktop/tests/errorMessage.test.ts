import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { errorMessage, request } from "../src/api";

describe("errorMessage", () => {
  test("shows an Error's message without the runtime's \"Error: \" prefix", () => {
    expect(errorMessage(new Error("clamscan was not found"))).toBe("clamscan was not found");
    expect(errorMessage(new TypeError("bad input"))).toBe("bad input");
  });

  test("shows a thrown string or other value as is", () => {
    expect(errorMessage("permission denied")).toBe("permission denied");
    expect(errorMessage(42)).toBe("42");
  });
});

describe("request", () => {
  test("rejects with the native runtime's message, which errorMessage shows unchanged", async () => {
    // Tauri rejects with a plain string. Stub only its bridge, only for this call.
    const stubbed = !("window" in globalThis);
    if (stubbed) Object.assign(globalThis, { window: {} });
    const bridge = window as unknown as { __TAURI_INTERNALS__?: unknown };
    const previous = bridge.__TAURI_INTERNALS__;
    bridge.__TAURI_INTERNALS__ = { invoke: () => Promise.reject("freshclam could not reach the mirror") };
    try {
      const failure = await request("updater.update").then(() => null, (error: unknown) => error);
      expect(failure).toBeInstanceOf(Error);
      expect(errorMessage(failure)).toBe("freshclam could not reach the mirror");
    } finally {
      bridge.__TAURI_INTERNALS__ = previous;
      if (stubbed) delete (globalThis as { window?: unknown }).window;
    }
  });
});

// request() rejects with an Error, so String(error) on a caught value shows "Error: ..." to the user.
describe("caught errors in the UI", () => {
  const sourceRoot = new URL("../src/", import.meta.url).pathname;
  // Startup code runs before api.ts may load and keeps its own formatting.
  const exempt = new Set(["api.ts", "startup.ts", "StartupBoundary.tsx"]);
  const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? files(join(dir, entry.name)) : /\.tsx?$/.test(entry.name) ? [join(dir, entry.name)] : []);

  test("are shown through errorMessage, never String(error)", () => {
    const offenders = files(sourceRoot)
      .filter((file) => !exempt.has(file.slice(file.lastIndexOf("/") + 1)))
      .flatMap((file) => readFileSync(file, "utf8").split("\n").flatMap((line, index) =>
        /String\((error|reason|err|e|[a-z]+Error)\)/.test(line) ? [`${file.slice(sourceRoot.length)}:${index + 1}`] : []));
    expect(offenders).toEqual([]);
  });
});
