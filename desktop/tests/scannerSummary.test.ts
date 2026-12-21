import { describe, expect, test } from "bun:test";
import { scannerSummary, type ScannerStatus } from "../src/scannerSummary";

const error = "ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl";
const status = (overrides: Partial<ScannerStatus>): ScannerStatus => ({
  available: true,
  backend: "clamscan",
  configured_backend: "auto",
  daemon_status: { available: false, connected: false, clamdscan_available: true, message: error },
  ...overrides,
});

describe("scanner preferences daemon status", () => {
  test("says Auto fell back to clamscan instead of showing the clamd error", () => {
    expect(scannerSummary(status({}))).toBe("Using clamscan because the daemon is unavailable");
  });

  test("does not show the clamd error when clamscan was chosen", () => {
    expect(scannerSummary(status({ configured_backend: "clamscan" }))).toBe("Scanner available");
  });

  test("keeps the clamd error when the daemon was chosen", () => {
    expect(scannerSummary(status({ available: false, backend: "unavailable", configured_backend: "daemon" }))).toBe(error);
  });

  test("keeps the clamd error when clamscan cannot take over", () => {
    expect(scannerSummary(status({ available: false }))).toBe(error);
  });
});
