import { _ } from "./i18n";

export type ScannerStatus = {
  available: boolean;
  backend: "daemon" | "clamscan" | "unavailable";
  configured_backend: "auto" | "daemon" | "clamscan";
  daemon_status: {
    available: boolean;
    connected: boolean;
    clamdscan_available: boolean;
    message?: string;
  };
};

/** The Daemon Status line of the scanner preferences. */
export function scannerSummary(scanner: ScannerStatus | null): string {
  if (!scanner) return _("Checking scanner status…");
  if (scanner.daemon_status.connected) return _("Daemon connected");
  // A working clamscan makes the daemon error noise: only the daemon backend needs it.
  if (scanner.available && scanner.backend === "clamscan") {
    return scanner.configured_backend === "auto"
      ? _("Using clamscan because the daemon is unavailable")
      : _("Scanner available");
  }
  return scanner.daemon_status.message || (scanner.available ? _("Scanner available") : _("Scanner unavailable"));
}
