import type { NotificationAction, NotificationType } from "./api";

export type ToastRequest = { message: string; type: NotificationType; action?: NotificationAction };

/** How long a plain toast stays visible. */
export const TOAST_TIMEOUT_MS = 6000;

const TOAST_TYPES: readonly string[] = ["success", "error", "info", "warning"];

/** Validates the detail of a `clamui-notify` event; null when it is malformed. */
export function toastRequestFrom(detail: unknown): ToastRequest | null {
  if (typeof detail !== "object" || detail === null || !("message" in detail) || !("type" in detail)) {
    return null;
  }
  const { message, type } = detail;
  if (typeof message !== "string" || typeof type !== "string" || !TOAST_TYPES.includes(type)) {
    return null;
  }
  const request: ToastRequest = { message, type: type as NotificationType };
  const action = "action" in detail ? detail.action : undefined;
  if (action !== undefined && action !== null) {
    if (
      typeof action !== "object" ||
      !("label" in action) ||
      typeof action.label !== "string" ||
      !action.label.trim() ||
      !("onClick" in action) ||
      typeof action.onClick !== "function"
    ) {
      return null;
    }
    const onClick = action.onClick as NotificationAction["onClick"];
    request.action = { label: action.label, onClick };
  }
  return request;
}

/** Milliseconds until a toast disappears by itself; null when it must be dismissed by the user. */
export function toastTimeout(request: ToastRequest): number | null {
  return request.action ? null : TOAST_TIMEOUT_MS;
}

/**
 * Runs a toast's action and reports whether the toast should close. An action
 * that resolves to `false` or throws keeps the toast so the user can retry.
 */
export async function runToastAction(action: NotificationAction): Promise<boolean> {
  try {
    return (await action.onClick()) !== false;
  } catch {
    return false;
  }
}
