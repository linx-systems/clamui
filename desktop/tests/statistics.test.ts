import { expect, test } from "bun:test";
import { loadCatalog, resetCatalogForTests } from "../src/i18n";
import { formatDate, formatDateTime } from "../src/pages/Statistics";

test("statistics dates stay zero-padded when the selected language changes", async () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.assign(globalThis, { document: { documentElement: { lang: "" } } });
  try {
    const timestamp = new Date(2026, 1, 3, 8, 4, 5).toISOString();
    for (const [language, expectedDate] of [["ja", "2026/02/03"], ["de", "03.02.2026"]]) {
      await loadCatalog(async () => ({ language, languages: [], messages: {} }));
      const dateTime = formatDateTime(timestamp);
      expect(dateTime).toContain(expectedDate);
      expect(dateTime).toContain("08:04:05");
      expect(formatDate("2026-02-03")).toBe(expectedDate);
      expect(formatDate(timestamp)).toBe(expectedDate);
    }
  } finally {
    resetCatalogForTests();
    if (previous) Object.defineProperty(globalThis, "document", previous);
    else Reflect.deleteProperty(globalThis, "document");
  }
});
