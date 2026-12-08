import { afterEach, beforeEach, describe, expect, test } from "bun:test";

import { quarantineThreats, refreshesQuarantine } from "../src/quarantineThreats";

type Bridge = { __TAURI_INTERNALS__?: { invoke: (command: string, payload: { action: string; args: Record<string, unknown> }) => Promise<unknown> } };

const eicar = { file_path: "/home/user/Downloads/eicar.com", threat_name: "Win.Test.EICAR_HDB-1" };
const other = { file_path: "/home/user/Downloads/locked.bin", threat_name: "Win.Test.Other" };

let announced: string[];
let stubbed = false;
const record = (event: Event): void => {
  if (event instanceof CustomEvent) announced.push((event.detail as { event: string }).event);
};

beforeEach(() => {
  stubbed = !("window" in globalThis);
  if (stubbed) Object.assign(globalThis, { window: new EventTarget() });
  announced = [];
  window.addEventListener("clamui-event", record);
});

afterEach(() => {
  window.removeEventListener("clamui-event", record);
  delete (window as Bridge).__TAURI_INTERNALS__;
  if (stubbed) delete (globalThis as { window?: unknown }).window;
});

const answer = (byPath: Record<string, () => Promise<unknown>>): void => {
  (window as Bridge).__TAURI_INTERNALS__ = {
    invoke: async (_command, payload) => byPath[String(payload.args.path)]!(),
  };
};

describe("quarantining threats from the results view", () => {
  test("tells the Quarantine page to reload once something was moved", async () => {
    answer({ [eicar.file_path]: async () => ({ status: "success" }) });
    const outcome = await quarantineThreats([eicar]);
    expect(outcome).toEqual({ completed: [eicar.file_path], failures: [] });
    expect(announced).toEqual(["quarantine-changed"]);
  });

  test("still announces the moved files when another one fails", async () => {
    answer({
      [eicar.file_path]: async () => ({ status: "success" }),
      [other.file_path]: () => Promise.reject("permission denied"),
    });
    const outcome = await quarantineThreats([eicar, other]);
    expect(outcome.completed).toEqual([eicar.file_path]);
    expect(outcome.failures).toEqual([`${other.file_path}: permission denied`]);
    expect(announced).toEqual(["quarantine-changed"]);
  });

  test("stays quiet when nothing was moved", async () => {
    answer({ [eicar.file_path]: async () => ({ status: "error", error_message: "file is in use" }) });
    const outcome = await quarantineThreats([eicar]);
    expect(outcome).toEqual({ completed: [], failures: [`${eicar.file_path}: file is in use`] });
    expect(announced).toEqual([]);
  });
});

describe("Quarantine page refresh", () => {
  test("reloads after a scan or a move from the results view, not on unrelated events", () => {
    expect(refreshesQuarantine({ event: "scan-complete", data: {} })).toBe(true);
    expect(refreshesQuarantine({ event: "quarantine-changed", data: {} })).toBe(true);
    expect(refreshesQuarantine({ event: "update-complete", data: {} })).toBe(false);
  });
});

