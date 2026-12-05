import type { NativeEvent } from "./api";
import { _ } from "./i18n";

/** Stages the core reports in `virustotal-progress` events. */
export type VirusTotalPhase = "hashing" | "lookup" | "rate_limit" | "uploading" | "analyzing";

/** What starting a VirusTotal scan does when no API key is stored. */
export type NoKeyAction = "dialog" | "open_website" | "notify";

const PHASES: readonly VirusTotalPhase[] = ["hashing", "lookup", "rate_limit", "uploading", "analyzing"];

/**
 * Maps the `virustotal_remember_no_key_action` setting to the start behavior.
 * A present key, or a missing or unknown setting, always shows the dialog.
 */
export function noKeyAction(keyPresent: boolean | undefined, setting: unknown): NoKeyAction {
  if (keyPresent === true) return "dialog";
  if (setting === "open_website") return "open_website";
  if (setting === "prompt") return "notify";
  return "dialog";
}

/** Returns the phase of a progress event for the scan `id`, or null for any other event. */
export function virusTotalPhase(event: NativeEvent, id: string | null): VirusTotalPhase | null {
  if (id === null || event.event !== "virustotal-progress") return null;
  const data = event.data;
  if (data === null || typeof data !== "object" || Array.isArray(data)) return null;
  const record = data as Record<string, unknown>;
  if (record.id !== id) return null;
  return PHASES.find((phase) => phase === record.phase) ?? null;
}

export function virusTotalPhaseLabel(phase: VirusTotalPhase | null): string {
  switch (phase) {
    case "hashing":
      return _("Calculating file hash…");
    case "lookup":
      return _("Looking up the file on VirusTotal…");
    case "rate_limit":
      return _("Waiting for the VirusTotal rate limit…");
    case "uploading":
      return _("Uploading the file to VirusTotal…");
    case "analyzing":
      return _("Waiting for the VirusTotal analysis…");
    default:
      return _("Starting VirusTotal scan…");
  }
}
