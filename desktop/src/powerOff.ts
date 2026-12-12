import { invoke } from "@tauri-apps/api/core";
import { _ } from "./i18n";

/** Why the runtime refused to arm or to power off (see `power_off.rs`). */
export type PowerOffRefusal = { reason: "not_running" | "authentication_required" | "not_allowed" | "unavailable"; detail?: string };

export type PowerOffCountdown = {
  generation: number;
  remaining: number;
  total: number;
  quarantined: number;
  quarantineFailed: number;
  dryRun: boolean;
};

/** The per-run choice shown while a scan runs. It always starts off. */
export type PowerOffChoice = { enabled: boolean; quarantine: boolean };

const REASONS = new Set<PowerOffRefusal["reason"]>(["not_running", "authentication_required", "not_allowed", "unavailable"]);

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function powerOffRefusal(value: unknown): PowerOffRefusal {
  const data = record(value);
  const reason = data?.reason;
  if (typeof reason === "string" && REASONS.has(reason as PowerOffRefusal["reason"])) {
    return { reason: reason as PowerOffRefusal["reason"], detail: typeof data?.detail === "string" ? data.detail : undefined };
  }
  return { reason: "unavailable", detail: typeof value === "string" ? value : value instanceof Error ? value.message : undefined };
}

export function refusalMessage(refusal: PowerOffRefusal): string {
  switch (refusal.reason) {
    case "not_running":
      return _("The scan has already finished.");
    case "authentication_required":
      return _("This system asks for a password before shutting down, so ClamUI cannot shut it down unattended.");
    case "not_allowed":
      return _("This system does not allow ClamUI to shut it down.");
    default:
      return _("ClamUI could not reach the system service that shuts down the computer.");
  }
}

/** The message plus logind's own (sanitized) cause, when there is one. */
export function refusalText(refusal: PowerOffRefusal): string {
  const message = refusalMessage(refusal);
  return refusal.detail ? `${message} ${refusal.detail}` : message;
}

export function countdownEvent(value: unknown): PowerOffCountdown | null {
  const data = record(value);
  const generation = count(data?.generation);
  const remaining = count(data?.remaining);
  const total = count(data?.total);
  if (generation === null || remaining === null || total === null || remaining > total) return null;
  return {
    generation,
    remaining,
    total,
    quarantined: count(data?.quarantined) ?? 0,
    quarantineFailed: count(data?.quarantine_failed) ?? 0,
    dryRun: data?.dry_run === true,
  };
}

export function eventGeneration(value: unknown): number | null {
  return count(record(value)?.generation);
}

/** Arms or disarms the shutdown for one running scan. Rejects with a `PowerOffRefusal`. */
export async function setPowerOffAfterScan(id: string, choice: PowerOffChoice): Promise<void> {
  try {
    await invoke<void>("power_off_after_scan", { id, enabled: choice.enabled, quarantine: choice.quarantine });
  } catch (error) {
    throw powerOffRefusal(error);
  }
}

/** Confirms that the dialog shows this countdown; the runtime counts down only after that. */
export async function powerOffCountdownShown(generation: number): Promise<boolean> {
  return invoke<boolean>("power_off_countdown_shown", { generation });
}

/** Cancels the countdown the dialog shows. Resolves false when it was no longer running. */
export async function cancelPowerOff(generation: number): Promise<boolean> {
  return invoke<boolean>("cancel_power_off", { generation });
}
