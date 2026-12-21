import { describe, expect, test } from "bun:test";
import { missingScannerTool } from "../src/scannerTool";

const installed = { id: "clamscan", status: "installed", detail: "ClamAV 1.4.3" };
const noClamscan = { id: "clamscan", status: "missing", detail: "clamscan is not installed." };
const noClamdscan = { id: "clamdscan", status: "missing", detail: "clamdscan is not installed." };

describe("missing scanner tool", () => {
  test("names clamscan for the automatic and the standalone backend", () => {
    for (const configured_backend of ["auto", "clamscan"]) {
      expect(missingScannerTool({ available: false, configured_backend }, [noClamscan, noClamdscan])).toBe(noClamscan);
    }
  });

  test("names clamdscan when only the daemon may scan", () => {
    expect(missingScannerTool({ available: false, configured_backend: "daemon" }, [installed, noClamdscan])).toBe(noClamdscan);
  });

  test("does not report an installed daemon client whose daemon is stopped", () => {
    const client = { id: "clamdscan", status: "installed" };
    expect(missingScannerTool({ available: false, configured_backend: "daemon" }, [noClamscan, client])).toBeNull();
  });

  test("ignores a missing clamscan while the daemon scans", () => {
    expect(missingScannerTool({ available: true, configured_backend: "auto" }, [noClamscan])).toBeNull();
  });
});
