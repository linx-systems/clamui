import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { _ } from "./i18n";
import { resultStore } from "./resultStore";


export type NotificationType = "success" | "error" | "info" | "warning";
export type FileFilter = { name: string; extensions: string[] };
export type NativeEvent = { event: string; data: unknown };
export type Credits = {
  contributors: string[];
  translator_credits: string | null;
};

type SaveResult = { saved: boolean; path?: string };
type PathsResult = { paths: string[] };

const MEBIBYTE = 1024 * 1024;
const LARGE_EXPORT_BYTES = 10 * MEBIBYTE;

function assertText(value: string, name: string): void {
  if (typeof value !== "string") {
    throw new TypeError(`${name} must be text`);
  }
}

function bytes(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

function isNativeEvent(value: unknown): value is NativeEvent {
  return (
    typeof value === "object" &&
    value !== null &&
    "event" in value &&
    typeof value.event === "string" &&
    "data" in value
  );
}

async function deferLargeOperation<T>(size: number, operation: () => Promise<T>): Promise<T> {
  if (size >= LARGE_EXPORT_BYTES) {
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
  }
  return operation();
}

/**
 * The text to show for a failed operation. `request` rejects with an Error, so
 * `String(error)` would prefix the runtime's message with an untranslated "Error: ".
 */
export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Invoke an allowlisted operation provided by the native runtime. */
export async function request<T = unknown>(
  operation: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  try {
    return await invoke<T>("request", { action: operation, args });
  } catch (error) {
    throw new Error(errorMessage(error));
  }
}

function isCredits(value: unknown): value is Credits {
  return (
    typeof value === "object" &&
    value !== null &&
    "contributors" in value &&
    Array.isArray(value.contributors) &&
    value.contributors.every((contributor) => typeof contributor === "string") &&
    "translator_credits" in value &&
    (typeof value.translator_credits === "string" || value.translator_credits === null)
  );
}

/** Load embedded contributor and locale translator credits through the core request path. */
export async function credits(): Promise<Credits> {
  const result = await request<unknown>("app.credits", {});
  if (!isCredits(result)) {
    throw new Error(_("The contributor credits response was invalid."));
  }
  return result;
}

/** Subscribe to the sole native event channel. Call the returned function on cleanup. */
export async function onEvent(
  handler: (event: NativeEvent) => void,
): Promise<() => void> {
  const localListener = (event: Event) => {
    if (event instanceof CustomEvent && isNativeEvent(event.detail)) {
      handler(event.detail);
    }
  };
  window.addEventListener("clamui-event", localListener);

  try {
    const unlistenNative = await listen<unknown>("clamui-event", ({ payload }) => {
      if (isNativeEvent(payload)) {
        handler(payload);
      }
    });
    return () => {
      unlistenNative();
      window.removeEventListener("clamui-event", localListener);
    };
  } catch (error) {
    window.removeEventListener("clamui-event", localListener);
    throw error;
  }
}

/**
 * An optional button on a notification, for example "Restart Now". An
 * asynchronous action keeps the notification, with its buttons disabled, until
 * it settles; it resolves to `false` when the notification should stay.
 */
export type NotificationAction = { label: string; onClick: () => void | Promise<boolean | void> };

/**
 * Show an in-app notification. Native OS delivery applies its own preferences.
 * A notification with an action stays until it is used or dismissed.
 */
export function notify(message: string, type: NotificationType = "info", action?: NotificationAction): void {
  if (!message.trim()) {
    return;
  }
  window.dispatchEvent(new CustomEvent("clamui-notify", { detail: { message, type, action } }));
}

/**
 * Ask the shell to restart ClamUI; it saves pending preferences first.
 * Resolves to `false` when the restart was refused or failed.
 */
export function requestRestart(): Promise<boolean> {
  return new Promise((resolve) => {
    window.dispatchEvent(new CustomEvent("clamui-restart-request", { detail: { settle: resolve } }));
  });
}

/** Errors the native runtime returns when a restart would interrupt a job. */
export const RESTART_BLOCKED_BY_SCAN = "scan_active";
export const RESTART_BLOCKED_BY_UPDATE = "update_active";
export const RESTART_BLOCKED_BY_HELPER_INSTALL = "helper_install_active";
export const RESTART_BLOCKED_BY_JOBS = "restart_jobs_active";
export const RESTART_UNCONFIRMED = "start_unconfirmed";
export const RESTART_FLATPAK_TARGET_UNKNOWN = "flatpak_target_unknown";

/** Start a fresh instance and exit this one. Refused while a scan, update or helper installation runs. */
export async function restartApplication(): Promise<void> {
  await invoke<void>("app_restart");
}

/** Ask the shell to switch pages without coupling pages to App. */
export function navigate(page: string, args: Record<string, unknown> = {}): void {
  // The Results page is mounted lazily and misses this event on first visit, so
  // the result travels through the store instead of only through the event.
  if (page === "results") {
    if (args.result) resultStore.remember("scan", args.result);
    if (args.virusTotal) resultStore.remember("virustotal", args.virusTotal);
  }
  window.dispatchEvent(new CustomEvent("clamui-navigate", { detail: { page, args } }));
}

export async function openPaths(
  options: { directory?: boolean; multiple?: boolean; clamavConfig?: boolean } = {},
): Promise<string[]> {
  const result = await invoke<PathsResult>("choose_paths", { options });
  return Array.isArray(result.paths) ? result.paths.filter((path): path is string => typeof path === "string") : [];
}

export async function saveText(
  content: string,
  defaultName: string,
  filters?: FileFilter[],
): Promise<boolean> {
  assertText(content, "content");
  return deferLargeOperation(bytes(content), async () => {
    const result = await invoke<SaveResult>("save_export", {
      content,
      defaultName,
      filters,
      encoding: "utf8",
    });
    return result.saved === true;
  });
}

export async function saveBinary(
  contentBase64: string,
  defaultName: string,
  filters?: FileFilter[],
): Promise<boolean> {
  assertText(contentBase64, "contentBase64");
  // Base64 is 4/3 the original payload; schedule very large native writes after paint.
  const estimatedBytes = Math.floor((contentBase64.length * 3) / 4);
  return deferLargeOperation(estimatedBytes, async () => {
    const result = await invoke<SaveResult>("save_export", {
      content: contentBase64,
      defaultName,
      filters,
      encoding: "base64",
    });
    return result.saved === true;
  });
}

export async function copyText(text: string): Promise<void> {
  assertText(text, "text");
  // Tauri invocation is async; explicitly yield before IPC for clipboard payloads over 1 MiB.
  if (bytes(text) > MEBIBYTE) {
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
  }
  await invoke<void>("copy_text", { text });
}

export async function openExternal(url: string): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(_("Enter a valid HTTP(S) address"));
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(_("Only HTTP(S) addresses may be opened externally"));
  }
  await invoke<void>("open_external", { url: parsed.toString() });
}

/** Open one of ClamUI's own folders or files (themes, custom.css, debug logs) in its native handler. */
export async function openPath(path: string): Promise<void> {
  assertText(path, "path");
  if (!path.trim()) {
    throw new Error(_("Choose a file or folder first"));
  }
  await invoke<void>("open_path", { path });
}

/**
 * What the runtime did with a close: "wait" holds a confirmed close until the
 * scan ends, "stale" refused an answer to a prompt that is no longer open.
 */
export type CloseAction = "hide" | "quit" | "prompt" | "wait" | "stale" | "none";

/**
 * Passes a close to the runtime. Answers to a close prompt ("minimize",
 * "quit", "confirm", "dismiss", "abort") name the prompt they answer.
 */
export async function closeApplication(
  choice?: "minimize" | "quit" | "quit-request" | "confirm" | "dismiss" | "abort",
  options: { prompt?: number; remember?: boolean } = {},
): Promise<{ action: CloseAction }> {
  return invoke<{ action: CloseAction }>("app_close", { choice, prompt: options.prompt, remember: options.remember });
}

export type StartupState = {
  paths: string[];
  virustotal: boolean;
  tray_available: boolean;
  version: string;
  active_jobs?: string[];
  accent?: string;
  system_titlebar: boolean;
  system_titlebar_default: boolean;
};

export function startupState(): Promise<StartupState> {
  return invoke<StartupState>("startup_state");
}

/**
 * Opens the window manager's menu for the secondary click at this position,
 * given as fractions of the viewport's width and height.
 */
export function showWindowMenu(x: number, y: number): Promise<void> {
  return invoke<void>("show_window_menu", { x, y });
}

export type NetworkEndpoint = {
  address: string;
  /** The bare IP address, without any `%scope` suffix. */
  ip: string;
  /** The interface scope (for example `lo` or `virbr0`), shown beside the IP. */
  scope: string | null;
  port: number | null;
  virustotal_url: string | null;
};

export type NetworkProcess = {
  name: string;
  pid: number;
};

export type NetworkSocket = {
  protocol: "tcp" | "udp";
  state: string;
  kind: "listener" | "connection";
  local: NetworkEndpoint;
  remote: NetworkEndpoint | null;
  processes: NetworkProcess[];
  /** Who can reach the socket: other hosts, only this computer, or an established peer. */
  reachability: NetworkReachability;
  /** A well-known service name such as "DNS"; never translated. */
  service: string | null;
  /**
   * Port that identifies the socket: the local port of a listener, and for a
   * connection the port that `service` names, otherwise the peer's port.
   */
  port: number | null;
};

export type NetworkReachability = "network" | "local" | "connection";

export type NetworkSnapshot = {
  status: "available" | "partial" | "unavailable";
  captured_at: string;
  sockets: NetworkSocket[];
  unparsed_lines: number;
  limited: boolean;
  message: string | null;
  /** Whether this snapshot was captured with administrator rights. */
  privileged: boolean;
  /** Whether an administrator snapshot can be requested on this system. */
  privileged_available: boolean;
  privileged_unavailable_reason: string | null;
};

/** Request one current local socket snapshot with no filters or process arguments. */
export function networkSnapshot(): Promise<unknown> {
  return request("network.snapshot", {});
}

/**
 * Request one socket snapshot with administrator rights. The system asks for
 * authorization; the response is `{cancelled: true}` when the person declines.
 */
export function networkSnapshotPrivileged(): Promise<unknown> {
  return request("network.snapshot_privileged", {});
}
