import { request, type NativeEvent } from "./api";

/** Local event sent after files were moved to quarantine outside the Quarantine page. */
export const QUARANTINE_CHANGED = "quarantine-changed";

type Threat = { file_path: string; threat_name: string };

export type QuarantineOutcome = { completed: string[]; failures: string[] };

/** Move each threat to quarantine and report which paths moved and which failed. */
export async function quarantineThreats(threats: Threat[]): Promise<QuarantineOutcome> {
  const completed: string[] = [];
  const failures: string[] = [];
  for (const threat of threats) {
    try {
      const response = await request<{ status: string; error_message?: string }>("quarantine.quarantine", { path: threat.file_path, threat_name: threat.threat_name });
      if (response.status === "success") completed.push(threat.file_path);
      else failures.push(`${threat.file_path}: ${response.error_message || response.status}`);
    } catch (failure) {
      failures.push(`${threat.file_path}: ${failure instanceof Error ? failure.message : String(failure)}`);
    }
  }
  // The Quarantine page stays mounted and would otherwise list the old entries until Refresh.
  if (completed.length > 0) {
    window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event: QUARANTINE_CHANGED, data: { paths: completed } } }));
  }
  return { completed, failures };
}

/** Whether a native or local event changes what the Quarantine page lists. */
export function refreshesQuarantine(event: NativeEvent): boolean {
  return event.event === "scan-complete" || event.event === QUARANTINE_CHANGED;
}
