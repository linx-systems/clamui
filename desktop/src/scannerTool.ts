export type ScannerStatus = {
  available?: boolean;
  backend?: string;
  active_backend?: string;
  configured_backend?: string;
  database_available?: boolean;
  database_error?: string;
  error?: string;
};

type Component = { id: string; status: string; detail?: string | null };

/**
 * Finds the ClamAV command that scans need but the host does not have. The
 * result is the component whose `detail` says how to install it. A scanner that
 * is installed but unavailable, such as a stopped daemon, gives null.
 */
export function missingScannerTool(status: ScannerStatus, components: Component[]): Component | null {
  if (status.available !== false) return null;
  // "auto" falls back to clamscan when the daemon is not usable.
  const needed = status.configured_backend === "daemon" ? "clamdscan" : "clamscan";
  return components.find((component) => component.id === needed && component.status === "missing") ?? null;
}
