import { describe, expect, test } from "bun:test";

import { createRequestGeneration, nextSelection } from "../src/pages/Logs";

const first = { id: "a" };
const second = { id: "b" };

describe("log entry selection", () => {
  test("selects a clicked entry when nothing is selected", () => {
    expect(nextSelection(null, first)).toBe(first);
  });

  test("clears the selection when the selected entry is clicked again", () => {
    expect(nextSelection(first, { id: "a" })).toBeNull();
  });

  test("switches to another entry", () => {
    expect(nextSelection(first, second)).toBe(second);
  });
});

describe("log detail requests", () => {
  test("only the latest request is current", () => {
    const requests = createRequestGeneration();
    const first = requests.start();
    expect(first()).toBe(true);
    // Deselecting or selecting another entry starts a new request.
    const second = requests.start();
    expect(first()).toBe(false);
    expect(second()).toBe(true);
  });

  test("clearing the logs ends the running request", () => {
    const requests = createRequestGeneration();
    const running = requests.start();
    requests.invalidate();
    expect(running()).toBe(false);
  });
});
