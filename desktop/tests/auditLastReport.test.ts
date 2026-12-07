import { describe, expect, test } from "bun:test";

import { parseLastReport } from "../src/pages/Audit";

const check = { id: "lynis", fingerprint: "[\"v2\",\"warning\"]", acknowledged: true, name: "Lynis", status: "warning", detail: "Score: 60/100" };
const section = (category: string) => ({ category, title: "Title", icon_name: "audit", checks: [check], overall_status: "pass" });

describe("parseLastReport", () => {
  test("restores valid sections in display order", () => {
    const sections = parseLastReport({ timestamp: 1, sections: [section("deep_scan_rootkit"), section("firewall"), section("deep_scan_lynis")] });
    expect(sections.map((entry) => entry.category)).toEqual(["firewall", "deep_scan_lynis", "deep_scan_rootkit"]);
    expect(sections[1].checks[0].acknowledged).toBe(true);
  });

  test("drops invalid sections and ignores a missing report", () => {
    expect(parseLastReport({ sections: [section("unknown_category"), { category: "firewall" }, section("deep_scan_lynis")] }).map((entry) => entry.category)).toEqual(["deep_scan_lynis"]);
    expect(parseLastReport(null)).toEqual([]);
    expect(parseLastReport({ sections: "nope" })).toEqual([]);
  });
});
