import { describe, expect, test } from "bun:test";

import { overallOf, parseLastReport } from "../src/pages/Audit";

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

describe("overallOf", () => {
  test("a saved earlier result never counts toward the status", () => {
    const current = { ...check, id: "ufw", acknowledged: false, status: "pass" as const };
    const previous = { ...check, id: "ufw_previous", acknowledged: false, status: "warning" as const, previous_result: true };
    expect(overallOf([current, previous])).toBe("pass");
    expect(overallOf([previous])).toBe("unknown");
    expect(parseLastReport({ sections: [{ ...section("firewall"), checks: [current, previous] }] })[0].checks[1].previous_result).toBe(true);
    expect(parseLastReport({ sections: [{ ...section("firewall"), checks: [{ ...previous, previous_result: "yes" }] }] })).toEqual([]);
  });
});
