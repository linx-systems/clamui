import { RESTART_BLOCKED_BY_SCAN } from "./api";
import { _ } from "./i18n";

/** User-facing text for a failed restart request. */
export function restartFailureMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error);
  if (detail === RESTART_BLOCKED_BY_SCAN) {
    return _("A scan is running. Restart ClamUI after it has finished.");
  }
  return _("Could not restart ClamUI: {error}", { error: detail });
}
