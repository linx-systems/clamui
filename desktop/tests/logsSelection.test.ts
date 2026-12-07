import { describe, expect, test } from "bun:test";

import { nextSelection } from "../src/pages/Logs";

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
