import type { NativeEvent } from "./api";
import { _ } from "./i18n";

/** Stages the core reports in `virustotal-progress` events. */
export type VirusTotalPhase = "hashing" | "lookup" | "rate_limit" | "uploading" | "analyzing";

/** What starting a VirusTotal scan does when no API key is stored. */
export type NoKeyAction = "dialog" | "open_website" | "notify";

const PHASES: readonly VirusTotalPhase[] = ["hashing", "lookup", "rate_limit", "uploading", "analyzing"];

/**
 * Maps the `virustotal_remember_no_key_action` setting to the start behavior.
 * The setting only applies when no key is configured (`not_configured`); a
 * stored key, a locked or unavailable keyring, or an unknown setting shows the
 * dialog, which explains the key state itself.
 */
export function noKeyAction(keyStatus: unknown, setting: unknown): NoKeyAction {
  if (keyStatus !== "not_configured") return "dialog";
  if (setting === "open_website") return "open_website";
  if (setting === "prompt") return "notify";
  return "dialog";
}

/**
 * Saves the key, then starts the scan unless the dialog was closed meanwhile.
 * Returns whether the scan was started.
 */
export async function saveKeyThenScan(
  saveKey: () => Promise<unknown>,
  isClosed: () => boolean,
  start: () => Promise<void>,
): Promise<boolean> {
  await saveKey();
  if (isClosed()) return false;
  await start();
  return true;
}

/**
 * Waits until the progress listener is registered before the scan request goes
 * out, so the first phase the core reports is not lost. A listener that failed
 * to register does not block the scan; it only means no progress is shown.
 */
export async function afterListening(listening: Promise<unknown> | null): Promise<void> {
  await listening?.catch(() => undefined);
}

/**
 * Starts a scan at most once at a time. The lock is taken synchronously, before
 * waiting for the progress listener, so a second click during that wait cannot
 * start a second scan whose id would replace the first one's. Returns whether
 * `run` was called.
 */
export async function startOnce(
  lock: { current: boolean },
  listening: Promise<unknown> | null,
  isClosed: () => boolean,
  run: () => Promise<void>,
): Promise<boolean> {
  if (lock.current || isClosed()) return false;
  lock.current = true;
  try {
    await afterListening(listening);
    if (isClosed()) return false;
    await run();
    return true;
  } finally {
    lock.current = false;
  }
}

/**
 * Whether a scan result that arrived must be dropped because the user cancelled.
 * A cancel the core answered with `cancelled: false` lost the race against the
 * finished scan, so that result still counts.
 */
export async function discardAfterCancel(cancelled: boolean, cancelRequest: Promise<boolean> | null): Promise<boolean> {
  if (!cancelled) return false;
  return cancelRequest ?? true;
}

/**
 * Hands a finished scan result to the app, then closes the dialog only if it is
 * still open. After a cancel that lost the race the user already closed it, and
 * a second close would reset a dialog opened since.
 */
export function deliverScanResult<T>(result: T, isClosed: () => boolean, keep: (result: T) => void, close: () => void): void {
  keep(result);
  if (!isClosed()) close();
}

/** One file waiting for, or shown in, the VirusTotal dialog. */
export type VirusTotalRequest = { id: number; path: string };

/**
 * Queues a file for the VirusTotal dialog. The dialog shows the first entry; a
 * file requested while it is open waits its turn instead of taking over a
 * dialog whose scan and cancel still belong to the earlier file. A file that is
 * already queued is not added twice.
 */
export function enqueueVirusTotalPath(queue: readonly VirusTotalRequest[], path: string, id: number): VirusTotalRequest[] {
  return queue.some((entry) => entry.path === path) ? [...queue] : [...queue, { id, path }];
}

/**
 * Drops the entry whose dialog closed, so the next queued file opens. Removing
 * by id makes a repeated close of the same dialog harmless to later entries.
 */
export function removeVirusTotalRequest(queue: readonly VirusTotalRequest[], id: number): VirusTotalRequest[] {
  return queue.filter((entry) => entry.id !== id);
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
