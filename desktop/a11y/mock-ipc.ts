// Fixed answers for the native bridge, so the real pages render with data.
// Unknown operations answer with an empty object and are listed in
// window.__a11yUnmocked, which the check prints.

import type { InvokeArgs } from "@tauri-apps/api/core";

import { rawSnapshot } from "../tests/fixtures/networkSnapshot";

type Payload = InvokeArgs | undefined;

declare global {
  interface Window {
    __a11yUnmocked?: string[];
    /** Every native request in order, for the UI flow checks (flows.mjs). */
    __ipcCalls?: Array<{ action: string; args: Record<string, unknown> }>;
    /** Per-operation answers a flow check installs before the app starts; they win over the defaults below; an override that returns undefined falls back to them. `app_close` answers the close command and `choose_paths` the file picker. */
    __mockOverrides?: Record<string, (args: Record<string, unknown>) => unknown>;
  }
}

const catalog = {
  language: "en",
  languages: [{ code: "en", name: "English" }],
  messages: {},
  plural_rule: "nplurals=2; plural=(n != 1);",
};

const startupState = {
  paths: [],
  virustotal: false,
  tray_available: true,
  version: "0.6.1",
  active_jobs: [],
  system_titlebar: false,
  system_titlebar_default: false,
};

// ?scenario=onboarding starts the app as if the privileged helper were not set up yet.
// ?scenario=helper-unavailable does the same on a host where ClamUI cannot install it.
const scenario = new URLSearchParams(window.location.search).get("scenario");
const onboarding = scenario === "onboarding" || scenario === "helper-unavailable";

const helperStatus = scenario === "helper-unavailable"
  ? {
    version: "0.6.1",
    detail: "Automatic privileged-helper installation is currently supported only on Debian, Fedora, and Arch Linux hosts.",
    installed: false,
    installable: false,
    needs_onboarding: true,
  }
  : {
    version: "0.6.1",
    installed: !onboarding,
    installable: true,
    needs_onboarding: onboarding,
  };

const NOW = Date.now();
const iso = (hoursAgo: number): string => new Date(NOW - hoursAgo * 3_600_000).toISOString();

const profile = {
  id: "quick",
  name: "Quick Scan",
  targets: ["/home/user/Downloads"],
  exclusions: { paths: ["/home/user/.cache"], patterns: ["*.iso"] },
  created_at: iso(500),
  updated_at: iso(400),
  is_default: true,
  description: "Scans the most common locations.",
  options: {},
};

const threats = [
  { file_path: "/home/user/Downloads/eicar.com", threat_name: "Win.Test.EICAR_HDB-1", category: "test", severity: "low" },
];

const scanResult = {
  id: "scan-1",
  status: "infected",
  path: "/home/user/Downloads",
  scanned_files: 1280,
  scanned_dirs: 96,
  infected_count: 1,
  threat_details: threats,
  skipped_files: [],
  skipped_count: 0,
};

const logEntries = [
  { id: "log-1", timestamp: iso(2), type: "scan", status: "infected", summary: "Scan of /home/user/Downloads: 1 threat", scanned_files: 1280, infected_count: 1, details: "Scanned 1280 files", path: "/home/user/Downloads", duration: 12.4, scheduled: false },
  { id: "log-2", timestamp: iso(30), type: "update", status: "success", summary: "Virus database updated", details: "main.cvd, daily.cld", duration: 8.1, scheduled: true },
];

const component = (id: string, name: string, status: string, version: string | null) => ({
  id,
  name,
  status,
  detail: null,
  version,
  install_command: null,
});

const auditCheck = (id: string, name: string, status: string, detail: string) => ({
  id,
  fingerprint: `${id}-fingerprint`,
  acknowledged: false,
  name,
  status,
  detail,
  recommendation: status === "pass" ? null : "Review this setting.",
  install_command: null,
  info_url: null,
  launch_command: null,
  launch_label: null,
  optional_missing: false,
  essential: true,
  listening_ports: null,
});


const operations: Record<string, (args: Record<string, unknown>) => unknown> = {
  "i18n.catalog": () => catalog,
  "app.credits": () => ({ contributors: ["Example Contributor https://github.com/example"], translator_credits: null }),
  "settings.get": () => ({}),
  "settings.update": (args) => args,
  "appearance.themes": () => ({ dir: "/home/user/.config/clamui/themes", themes: [{ id: "nord", name: "nord" }], disabled: false }),
  "appearance.theme": () => ({ css: null, error: "missing" }),
  "appearance.custom_css": () => ({ path: "/home/user/.config/clamui/custom.css", dir: "/home/user/.config/clamui", css: "", error: null, disabled: false }),
  "privileged.status": () => helperStatus,
  "platform.system_info": () => ({
    installation_type: "Native",
    distribution: "Ubuntu 24.04",
    desktop_environment: "GNOME",
    platform: "linux",
    architecture: "x86_64",
    is_flatpak: false,
    app_version: "0.6.1",
    rust_runtime: "1.90",
    tauri_runtime: "2",
  }),
  "autostart.status": () => ({ enabled: false, method: "desktop-entry", busy: false }),
  "autostart.set": (args) => ({ enabled: args.enabled === true, method: "desktop-entry", busy: false }),
  "platform.integrations_status": () => ({
    integrations: [
      { file_manager: "nautilus", display_name: "Files", description: "Adds a scan entry to the context menu.", status: "not_installed", is_available: true, missing_files: [] },
    ],
  }),
  "scanner.status": () => ({
    available: true,
    backend: "clamscan",
    active_backend: "clamscan",
    configured_backend: "auto",
    database_available: true,
    daemon_status: { available: false, connected: false, clamdscan_available: false },
  }),
  "scanner.scan": () => scanResult,
  "profiles.list": () => ({ profiles: [profile] }),
  "logs.list": (args) => (args.log_type === "scan" ? logEntries.slice(0, 1) : logEntries),
  "logs.get": () => logEntries[0],
  "logs.daemon": () => ({ success: true, content: "Mon Jan  1 10:00:00 2026 -> clamd started" }),
  "logs.debug_info": () => ({ log_dir: "/home/user/.local/share/clamui/logs", total_bytes: 2048, file_count: 1, files: ["clamui.log"], level: "info" }),
  "logs.statistics": () => ({
    total_scans: 14,
    files_scanned: 18250,
    threats_detected: 2,
    clean_scans: 12,
    average_duration: 9.5,
    trends: [
      { label: "2026-11-24", scans: 3, threats: 0 },
      { label: "2026-11-25", scans: 5, threats: 2 },
      { label: "2026-11-26", scans: 6, threats: 0 },
    ],
    protection: { level: "protected", message: "System is protected", last_scan_timestamp: iso(2), last_scan_age_hours: 2 },
  }),
  "updater.status": () => ({
    freshclam: { installed: true, version_or_error: "ClamAV 1.4.3", path: "/usr/bin/freshclam" },
    service: { status: "running", pid: "812" },
    database: { available: true, detail: null, path: "/var/lib/clamav", age_days: 0, updated_at: iso(6) },
  }),
  "components.status": () => ({
    components: [
      component("clamscan", "clamscan", "installed", "ClamAV 1.4.3"),
      component("freshclam", "freshclam", "installed", "ClamAV 1.4.3"),
      component("clamdscan", "clamdscan", "installed", "ClamAV 1.4.3"),
      component("clamd", "clamd", "running", "ClamAV 1.4.3"),
    ],
    database: { available: true, detail: null, path: "/var/lib/clamav" },
  }),
  "components.install_commands": () => ({ distro: "debian", commands: { clamscan: "sudo apt install clamav" } }),
  "quarantine.list": () => ({
    entries: [
      { id: 1, originalPath: "/home/user/Downloads/eicar.com", quarantinePath: "/home/user/.local/share/clamui/quarantine/1", threatName: "Win.Test.EICAR_HDB-1", detectionDate: iso(26), fileSize: 68, fileHash: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", originalPermissions: 420 },
    ],
    totalSize: 68,
    entryCount: 1,
    matchedCount: 1,
    cursor: null,
    nextCursor: null,
  }),
  "quarantine.count_old": () => ({ count: 1, ids: [1], unplaced: 0 }),
  "quarantine.cleanup": () => ({ removed: 1, failed: [] }),
  "audit.last": () => null,
  "audit.run": () => ({
    timestamp: Math.floor(NOW / 1000),
    sections: [
      { category: "clamav_health", title: "ClamAV Health", icon_name: "shield", overall_status: "pass", checks: [auditCheck("clamav-db", "Virus definitions", "pass", "Definitions are current.")] },
      { category: "firewall", title: "Firewall", icon_name: "network", overall_status: "warning", checks: [auditCheck("ufw", "UFW", "warning", "The firewall is inactive.")] },
    ],
  }),
  "network.snapshot": () => rawSnapshot(),
  "virustotal.key_status": () => ({ present: false, backend: "none", status: "not_configured" }),
  "virustotal.can_scan": (args) => ({ file: /\/[^/]+\.[^/]+$/.test(String(args.path)) }),
  "config.detect": (args) => ({ kind: args.kind, path: `/etc/clamav/${args.kind}.conf`, exists: true, readable: true }),
  "config.load": (args) => ({ kind: args.kind, path: `/etc/clamav/${args.kind}.conf`, readable: true, values: {} }),
  "config.needs_elevation": () => ({ needs_elevation: false }),
  "config.validate": () => ({ valid: true, errors: [] }),
};

function operation(payload: Payload): { action: string; args: Record<string, unknown> } {
  const fields: Record<string, unknown> = payload && !Array.isArray(payload) && !(payload instanceof ArrayBuffer) && !(payload instanceof Uint8Array) ? payload : {};
  const action = typeof fields.action === "string" ? fields.action : "";
  const args = typeof fields.args === "object" && fields.args !== null ? (fields.args as Record<string, unknown>) : {};
  return { action, args };
}

export async function mockInvoke(command: string, payload?: Payload): Promise<unknown> {
  switch (command) {
    case "startup_state":
      return startupState;
    case "frontend_ready":
    case "frontend_report":
      return null;
    case "request": {
      const { action, args } = operation(payload);
      (window.__ipcCalls ??= []).push({ action, args });
      const override = window.__mockOverrides?.[action];
      if (override) {
        const answer = await override(args);
        if (answer !== undefined) return answer;
      }
      const handler = operations[action];
      if (handler) return handler(args);
      (window.__a11yUnmocked ??= []).push(action);
      return {};
    }
    case "app_close": {
      // Recorded like a request, so a flow can check when the window closed.
      const args = payload && !Array.isArray(payload) && !(payload instanceof ArrayBuffer) && !(payload instanceof Uint8Array) ? payload : {};
      (window.__ipcCalls ??= []).push({ action: "app_close", args });
      const answer = await window.__mockOverrides?.app_close?.(args);
      return answer ?? { action: "quit" };
    }
    case "open_external": {
      // Recorded like a request, so a flow can check which page was opened.
      const args = payload && !Array.isArray(payload) && !(payload instanceof ArrayBuffer) && !(payload instanceof Uint8Array) ? payload : {};
      (window.__ipcCalls ??= []).push({ action: "open_external", args });
      return null;
    }
    case "choose_paths": {
      const options = payload && !Array.isArray(payload) && !(payload instanceof ArrayBuffer) && !(payload instanceof Uint8Array) ? payload : {};
      const answer = await window.__mockOverrides?.choose_paths?.(options);
      return answer ?? { paths: ["/home/user/Downloads"] };
    }
    case "plugin:window|is_maximized":
    case "plugin:window|is_fullscreen":
      return false;
    default:
      (window.__a11yUnmocked ??= []).push(command);
      return null;
  }
}
