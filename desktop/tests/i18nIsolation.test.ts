import { describe, expect, test } from "bun:test";

import { activeCatalog } from "../src/i18n";

// Guards #419: i18n.test.ts loads test catalogs into module state that every file in the bun
// process shares. This file sorts after it, and no catalog may be active once it has finished.
describe("i18n test isolation", () => {
  test("no test catalog stays active for later files", () => {
    expect(activeCatalog()).toBeNull();
  });
});
