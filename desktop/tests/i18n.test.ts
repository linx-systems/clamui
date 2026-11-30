import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import { activeCatalog, loadCatalog, ngettext, resetCatalogForTests } from "../src/i18n";

// loadCatalog sets document.documentElement.lang and the module-wide catalog. Stub the document
// only for this file and undo both afterwards, because bun runs all test files in one process.
const hadDocument = "document" in globalThis;
const previousDocument = (globalThis as { document?: unknown }).document;

beforeAll(() => {
  expect(activeCatalog()).toBeNull();
  Object.assign(globalThis, { document: { documentElement: { lang: "" } } });
});

afterAll(() => {
  resetCatalogForTests();
  if (hadDocument) {
    Object.assign(globalThis, { document: previousDocument });
  } else {
    delete (globalThis as { document?: unknown }).document;
  }
});

async function loadPluralCatalog(plural_rule: string, forms: string[]): Promise<void> {
  await loadCatalog(async () => ({
    language: "test",
    languages: [],
    messages: { "file\u0000files": forms },
    plural_rule,
  }));
}

describe("ngettext", () => {
  test("uses n != 1 catalog forms", async () => {
    await loadPluralCatalog("nplurals=2; plural=(n != 1);", ["one {count} file", "{count} many files"]);
    expect(ngettext("file", "files", 0)).toBe("0 many files");
    expect(ngettext("file", "files", 1)).toBe("one 1 file");
    expect(ngettext("file", "files", 2)).toBe("2 many files");
  });

  test("uses n > 1 catalog forms", async () => {
    await loadPluralCatalog("nplurals=2; plural=(n > 1);", ["singular {count} file", "plural {count} files"]);
    expect(ngettext("file", "files", 0)).toBe("singular 0 file");
    expect(ngettext("file", "files", 1)).toBe("singular 1 file");
    expect(ngettext("file", "files", 2)).toBe("plural 2 files");
  });

  test("uses the only form in one-form catalogs", async () => {
    await loadPluralCatalog("nplurals=1; plural=0;", ["{count} file count"]);
    expect(ngettext("file", "files", 0)).toBe("0 file count");
    expect(ngettext("file", "files", 1)).toBe("1 file count");
    expect(ngettext("file", "files", 2)).toBe("2 file count");
  });
});
