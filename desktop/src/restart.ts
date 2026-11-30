import {
  RESTART_BLOCKED_BY_HELPER_INSTALL,
  RESTART_BLOCKED_BY_JOBS,
  RESTART_BLOCKED_BY_SCAN,
  RESTART_BLOCKED_BY_UPDATE,
  RESTART_FLATPAK_TARGET_UNKNOWN,
  RESTART_UNCONFIRMED,
} from "./api";
import { _ } from "./i18n";

/** Whether a restart error is a refusal because a job is running, not a failure. */
export function isRestartRefusal(error: unknown): boolean {
  const detail = error instanceof Error ? error.message : String(error);
  return [
    RESTART_BLOCKED_BY_SCAN,
    RESTART_BLOCKED_BY_UPDATE,
    RESTART_BLOCKED_BY_HELPER_INSTALL,
    RESTART_BLOCKED_BY_JOBS,
  ].includes(detail);
}

/** User-facing text for a refused or failed restart request. */
export function restartFailureMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error);
  if (detail === RESTART_BLOCKED_BY_SCAN) {
    return _("A scan is running. Restart ClamUI after it has finished.");
  }
  if (detail === RESTART_BLOCKED_BY_UPDATE) {
    return _("A virus definition update is running. Restart ClamUI after it has finished.");
  }
  if (detail === RESTART_BLOCKED_BY_HELPER_INSTALL) {
    return _("The privileged helper is being installed. Restart ClamUI after the installation has finished.");
  }
  if (detail === RESTART_BLOCKED_BY_JOBS) {
    return _("ClamUI is still working. Try restarting again in a moment.");
  }
  if (detail === RESTART_UNCONFIRMED) {
    return _("The new ClamUI window did not report that it started, so this window stays open. Try again, or close and reopen ClamUI.");
  }
  if (detail === RESTART_FLATPAK_TARGET_UNKNOWN) {
    return _("ClamUI could not tell which Flatpak installation it runs from, so it did not restart. Close and reopen ClamUI to apply the change.");
  }
  return _("Could not restart ClamUI: {error}", { error: detail });
}
