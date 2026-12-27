import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from "react";

import { copyText, notify, openExternal, openPath, openPaths, request, requestRestart, saveBinary, errorMessage } from "../api";
import {
  appearance,
  createCustomCss,
  customCssSetting,
  ensureThemesDir,
  listUserThemes,
  resetCustomCss,
  themeSetting,
  type AppearanceStatus,
  type StylesheetError,
  type UserThemes,
} from "../appearance";
import { _, activeCatalog, ngettext } from "../i18n";
import { Icon } from "../Icon";
import { Modal } from "../Modal";
import { NumberStepper } from "../NumberStepper";
import { BUILTIN_THEMES, USER_THEME_PREFIX } from "../themes";
type Settings = Record<string, unknown>;
type SaveSetting = (key: string, value: unknown) => Promise<boolean>;
type Integration = {
  file_manager: "nemo" | "nautilus" | "dolphin";
  display_name: string;
  description: string;
  status: "installed" | "partial" | "not_installed";
  is_available: boolean;
  missing_files: string[];
};
type KeyStatus = {
  present: boolean;
  backend: "keyring" | "plaintext_fallback" | "none";
  status: "configured" | "not_configured" | "locked" | "unavailable";
  masked?: string;
  message?: string;
};
type AutostartStatus = { enabled: boolean; method: "desktop-entry" | "portal"; busy?: boolean; warning?: string };
// Outlives the page: the portal may keep a change open while the user moves
// to another settings page and back.
let pendingStartAtLogin: Promise<AutostartStatus> | null = null;
type DebugInfo = { log_dir: string; total_bytes: number; file_count: number; files: string[]; level: string };
type Exclusion = { pattern: string; type: "directory" | "file" | "pattern"; enabled: boolean };
type SystemInfo = {
  installation_type: string;
  distribution: string;
  desktop_environment: string;
  platform: string;
  architecture: string;
  is_flatpak: boolean;
  app_version: string;
  rust_runtime: string;
  tauri_runtime?: string;
};

type SettingsPreferencesProps = {
  selectedPage?: string;
  settings?: Settings;
  saveSetting?: SaveSetting;
  trayAvailable?: boolean;
  systemTitlebarDefault?: boolean;
  isFlatpak?: boolean;
};

const PRESETS: Array<{ pattern: string; description: () => string }> = [
  { pattern: "node_modules", description: () => _("Node.js dependencies") },
  { pattern: ".git", description: () => _("Git repository data") },
  { pattern: ".venv", description: () => _("Python virtual environment") },
  { pattern: "build", description: () => _("Build output directory") },
  { pattern: "dist", description: () => _("Distribution output directory") },
  { pattern: "__pycache__", description: () => _("Python bytecode cache") },
];
const PRESET_PATTERNS: Record<string, true> = Object.fromEntries(PRESETS.map(({ pattern }) => [pattern, true]));
const LANGUAGE_FALLBACK = [
  { code: "de", name: "Deutsch" },
  { code: "en", name: "English" },
  { code: "es", name: "Español" },
  { code: "fr", name: "Français" },
  { code: "hu", name: "Magyar" },
  { code: "it", name: "Italiano" },
  { code: "ja", name: "日本語" },
  { code: "nb", name: "Norsk bokmål" },
  { code: "pt_BR", name: "Português (Brasil)" },
  { code: "sv", name: "Svenska" },
  { code: "tr", name: "Türkçe" },
  { code: "vi", name: "Tiếng Việt" },
  { code: "zh_CN", name: "简体中文" },
];
const CLOSE_BEHAVIOR = ["minimize", "quit", "ask"] as const;
const DEVICE_TYPES = [
  { id: "removable", label: () => _("Removable Devices"), detail: () => _("USB flash drives, SD cards, and removable media") },
  { id: "external", label: () => _("External Drives"), detail: () => _("Ejectable external HDDs and SSDs") },
  { id: "network", label: () => _("Network Mounts"), detail: () => _("NFS, SMB/CIFS, and SSHFS mounts") },
  { id: "internal", label: () => _("Internal Volumes"), detail: () => _("Non-removable local storage") },
];

function valueString(settings: Settings, key: string, fallback: string): string {
  return typeof settings[key] === "string" ? settings[key] as string : fallback;
}

function valueBoolean(settings: Settings, key: string, fallback: boolean): boolean {
  return typeof settings[key] === "boolean" ? settings[key] as boolean : fallback;
}

function valueNumber(settings: Settings, key: string, fallback: number): number {
  return typeof settings[key] === "number" && Number.isFinite(settings[key]) ? settings[key] as number : fallback;
}

function formatBytes(value: number): string {
  if (value < 1024) return ngettext("{count} byte", "{count} bytes", value);
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function normalizedExclusions(value: unknown): Exclusion[] {
  const normalized: Exclusion[] = [];
  const known: Record<string, true> = {};
  if (Array.isArray(value)) {
    for (const item of value) {
      const raw = typeof item === "string" ? { pattern: item } : item;
      if (typeof raw !== "object" || raw === null) continue;
      const candidate = raw as { pattern?: unknown; type?: unknown; enabled?: unknown };
      if (typeof candidate.pattern !== "string" || candidate.pattern.length === 0 || known[candidate.pattern]) continue;
      const type = candidate.type === "directory" || candidate.type === "file" || candidate.type === "pattern"
        ? candidate.type
        : candidate.pattern.startsWith("/") ? "file" : "pattern";
      normalized.push({ pattern: candidate.pattern, type, enabled: candidate.enabled !== false });
      known[candidate.pattern] = true;
    }
  }
  for (const preset of PRESETS) {
    if (!known[preset.pattern]) normalized.push({ pattern: preset.pattern, type: "directory", enabled: true });
  }
  return normalized;
}

function addPickedExclusions(current: Exclusion[], paths: string[], type: "directory" | "file"): Exclusion[] {
  const known = new Set(current.map((entry) => entry.pattern));
  const additions: Exclusion[] = [];
  for (const pattern of paths) {
    if (!pattern || known.has(pattern)) continue;
    known.add(pattern);
    additions.push({ pattern, type, enabled: true });
  }
  return additions.length === 0 ? current : [...current, ...additions];
}

function Field({ label, children, detail }: { label: string; children: ReactNode; detail?: string }) {
  return <label className="preference-row setting-row"><span className="row-copy"><strong>{label}</strong>{detail && <small>{detail}</small>}</span><span className="field-control switch-control">{children}</span></label>;
}

function Section({ title, children, description }: { title: string; children?: ReactNode; description?: string }) {
  return <section className="preference-section form-section"><h2 className="section-heading">{title}</h2>{description && <p>{description}</p>}{children}</section>;
}

/** Auto-saved preference pages. Optional props allow the component to be mounted independently. */
export default function SettingsPreferences({
  selectedPage = "behavior",
  settings: suppliedSettings,
  saveSetting: suppliedSave,
  trayAvailable = false,
  systemTitlebarDefault = false,
  isFlatpak = false,
}: SettingsPreferencesProps) {
  const [ownedSettings, setOwnedSettings] = useState<Settings>({});
  const settings = suppliedSettings ?? ownedSettings;

  useEffect(() => {
    if (suppliedSettings) return;
    void request<Settings>("settings.get").then(setOwnedSettings).catch((error: unknown) => notify(_("Unable to load preferences: {error}", { error: errorMessage(error) }), "error"));
  }, [suppliedSettings]);

  const saveSetting = useCallback<SaveSetting>(async (key, value) => {
    if (suppliedSave) return suppliedSave(key, value);
    const before = ownedSettings[key];
    const optimistic = { ...ownedSettings, [key]: value };
    setOwnedSettings(optimistic);
    try {
      const saved = await request<Settings>("settings.update", { [key]: value });
      setOwnedSettings(saved);
      return true;
    } catch (error) {
      setOwnedSettings({ ...optimistic, [key]: before });
      notify(_("Could not save preference: {error}", { error: errorMessage(error) }), "error");
      return false;
    }
  }, [ownedSettings, suppliedSave]);

  if (selectedPage === "exclusions") return <ExclusionsPage settings={settings} saveSetting={saveSetting} />;
  if (selectedPage === "device_scan") return <DeviceScanPage settings={settings} saveSetting={saveSetting} />;
  if (selectedPage === "virustotal") return <VirusTotalPage settings={settings} saveSetting={saveSetting} />;
  if (selectedPage === "yara") return <YaraPage settings={settings} saveSetting={saveSetting} />;
  if (selectedPage === "debug") return <DebugPage settings={settings} saveSetting={saveSetting} />;
  return <BehaviorPage settings={settings} saveSetting={saveSetting} trayAvailable={trayAvailable} systemTitlebarDefault={systemTitlebarDefault} isFlatpak={isFlatpak} />;
}

function BehaviorPage({ settings, saveSetting, trayAvailable, systemTitlebarDefault, isFlatpak }: { settings: Settings; saveSetting: SaveSetting; trayAvailable: boolean; systemTitlebarDefault: boolean; isFlatpak: boolean }) {
  const [languages, setLanguages] = useState(LANGUAGE_FALLBACK);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [integrations, setIntegrations] = useState<Integration[]>([]);
  const [busyManager, setBusyManager] = useState<string | null>(null);
  const [timeoutDraft, setTimeoutDraft] = useState<string | null>(null);
  const [startAtLogin, setStartAtLogin] = useState<boolean | null>(null);
  const [startAtLoginBusy, setStartAtLoginBusy] = useState(false);
  const configuredTimeout = valueNumber(settings, "update_inactivity_timeout_minutes", 10);
  const timeoutMinutes = Number.isInteger(configuredTimeout) && configuredTimeout >= 1 && configuredTimeout <= 1440 ? configuredTimeout : 10;

  useEffect(() => {
    void request<{ languages?: Array<{ code: string; name: string }> }>("i18n.catalog")
      .then((catalog) => {
        if (catalog.languages?.length) setLanguages(catalog.languages);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    let current = true;
    const load = async () => {
      if (pendingStartAtLogin) {
        setStartAtLoginBusy(true);
        await pendingStartAtLogin.catch(() => undefined);
      }
      const status = await request<AutostartStatus>("autostart.status");
      if (!current) return;
      setStartAtLogin(status.enabled);
      setStartAtLoginBusy(status.busy === true);
    };
    void load().catch(() => {
      if (!current) return;
      setStartAtLogin(false);
      setStartAtLoginBusy(false);
    });
    return () => {
      current = false;
    };
  }, []);

  const changeStartAtLogin = async (enabled: boolean) => {
    setStartAtLoginBusy(true);
    const change = request<AutostartStatus>("autostart.set", { enabled });
    pendingStartAtLogin = change;
    try {
      const status = await change;
      setStartAtLogin(status.enabled);
      if (status.warning) notify(_("Start at login was changed, but the setting could not be saved: {error}", { error: status.warning }), "error");
    } catch (error) {
      notify(_("Unable to change start at login: {error}", { error: errorMessage(error) }), "error");
    } finally {
      if (pendingStartAtLogin === change) pendingStartAtLogin = null;
      setStartAtLoginBusy(false);
    }
  };

  const refreshIntegrations = useCallback(async () => {
    try {
      const result = await request<{ integrations: Integration[] }>("platform.integrations_status");
      setIntegrations(result.integrations);
    } catch (error) {
      notify(_("Unable to read file manager integrations: {error}", { error: errorMessage(error) }), "error");
    }
  }, []);

  useEffect(() => {
    if (dialogOpen) void refreshIntegrations();
  }, [dialogOpen, refreshIntegrations]);

  const changeIntegration = async (integration: Integration, action: "install" | "repair" | "remove") => {
    setBusyManager(integration.file_manager);
    try {
      if (action === "remove") {
        await request("platform.integrations_remove", { file_manager: integration.file_manager });
      } else {
        await request("platform.integrations_install", { file_manager: integration.file_manager, repair: action === "repair" });
      }
      notify(action === "remove"
        ? _("{name} integration removed", { name: integration.display_name })
        : action === "repair"
          ? _("{name} integration repaired", { name: integration.display_name })
          : _("{name} integration installed", { name: integration.display_name }), "success");
      await refreshIntegrations();
    } catch (error) {
      notify(_("Integration {action} failed: {error}", { action, error: errorMessage(error) }), "error");
    } finally {
      setBusyManager(null);
    }
  };

  const configuredLanguage = valueString(settings, "language", "auto") || "auto";
  const selectedLanguage = configuredLanguage === "auto" || languages.some((language) => language.code === configuredLanguage)
    ? configuredLanguage
    : activeCatalog()?.language ?? "en";

  return <div className="settings-preferences">
    <Section title={_("Language")} description={_("Override the application language. Restart ClamUI to apply a language change.")}>
      <Field label={_("Language")}><select value={selectedLanguage} onChange={async (event) => {
        if (await saveSetting("language", event.target.value)) notify(_("Restart ClamUI to apply the new language"), "info", { label: _("Restart Now"), onClick: requestRestart });
      }}><option value="auto">{_("Automatic (System)")}</option>{languages.map((language) => <option key={language.code} value={language.code}>{language.name}</option>)}</select></Field>
    </Section>
    <AppearanceSection settings={settings} saveSetting={saveSetting} />
    <Section title={_("Window Behavior")} description={trayAvailable ? _("Configure what happens when closing the main window.") : undefined}>
      <Field label={_("Use System Title Bar")} detail={_("Show the title bar and window buttons of your desktop instead of the buttons in the ClamUI header.")}><input type="checkbox" checked={valueBoolean(settings, "system_titlebar", systemTitlebarDefault)} onChange={async (event) => {
        if (await saveSetting("system_titlebar", event.target.checked)) notify(_("Restart ClamUI to apply the title bar change"), "info", { label: _("Restart Now"), onClick: requestRestart });
      }} /></Field>
      <Field label={_("Start at Login")} detail={trayAvailable ? _("Start ClamUI in the system tray when you log in.") : _("Start ClamUI when you log in.")}><input type="checkbox" checked={startAtLogin ?? false} disabled={startAtLogin === null || startAtLoginBusy} onChange={(event) => void changeStartAtLogin(event.target.checked)} /></Field>
      {trayAvailable ? <>
      <Field label={_("When closing window")}><select value={valueString(settings, "close_behavior", "ask")} onChange={(event) => void saveSetting("close_behavior", event.target.value)}>{CLOSE_BEHAVIOR.map((value) => <option key={value} value={value}>{_(value === "minimize" ? "Minimize to tray" : value === "quit" ? "Quit completely" : "Always ask")}</option>)}</select></Field>
      <Field label={_("Start in System Tray")} detail={_("Launch in the background and show only the tray icon.")}><input type="checkbox" checked={valueBoolean(settings, "start_minimized", false)} onChange={(event) => void saveSetting("start_minimized", event.target.checked)} /></Field>
      </> : <p>{_("System tray is not available. The options for closing the window and starting in the tray require an active system tray.")}</p>}
    </Section>
    <Section title={_("Scan Behavior")}>
      <Field label={_("Show Live Scan Progress")} detail={_("Display files being scanned in real time.")}><input type="checkbox" checked={valueBoolean(settings, "show_live_progress", true)} onChange={(event) => void saveSetting("show_live_progress", event.target.checked)} /></Field>
      <Field label={_("Desktop Notifications")} detail={_("Allow scan, update, device, and VirusTotal notifications.")}><input type="checkbox" checked={valueBoolean(settings, "notifications_enabled", true)} onChange={(event) => void saveSetting("notifications_enabled", event.target.checked)} /></Field>
    </Section>
    <Section title={_("Database Updates")}>
      <Field label={_("Update inactivity timeout (minutes)")} detail={_("Minutes without output before stopping a manual database update. Active updates have no total time limit.")}>
        <NumberStepper min={1} max={1440} step="1" value={timeoutDraft ?? String(timeoutMinutes)} onChange={(event) => setTimeoutDraft(event.target.value)} onKeyDown={(event) => {
          if (event.key === "Enter") event.currentTarget.blur();
        }} onBlur={(event) => {
          const raw = event.target.value;
          const minutes = Number(raw);
          if (/^\d+$/.test(raw) && Number.isSafeInteger(minutes) && minutes >= 1 && minutes <= 1440 && minutes !== timeoutMinutes) {
            void saveSetting("update_inactivity_timeout_minutes", minutes);
          }
          setTimeoutDraft(null);
        }} />
      </Field>
    </Section>
    {isFlatpak && <Section title={_("File Manager Integration")} description={_("Add context menu actions for supported file managers.")}><button type="button" onClick={() => setDialogOpen(true)}>{_("Configure Integration")}</button></Section>}
    {dialogOpen && <Modal title={_("File Manager Integration")} onClose={() => setDialogOpen(false)}>
      <p>{_(
        // Translators: 'Scan with ClamUI' is the installed file-manager menu label; keep it in English.
        "Install, repair, or remove 'Scan with ClamUI' context menu actions.",
      )}</p>
      {integrations.map((integration) => {
        const status = integration.status === "installed"
          ? _("Installed")
          : integration.status === "not_installed"
            ? _("Not installed")
            : _("Partially installed");
        return <article key={integration.file_manager} className="integration-row">
          <div><strong>{integration.display_name}</strong><p>{integration.description}</p><small>{integration.is_available ? status : _("Not available")}{integration.missing_files.length > 0 ? ` — ${_("missing")} ${integration.missing_files.join(", ")}` : ""}</small></div>
          <div>{integration.status === "installed" ? <><button type="button" disabled={busyManager === integration.file_manager} onClick={() => void changeIntegration(integration, "repair")}>{_("Repair")}</button><button type="button" disabled={busyManager === integration.file_manager} onClick={() => void changeIntegration(integration, "remove")}>{_("Remove")}</button></> : <button type="button" disabled={!integration.is_available || busyManager === integration.file_manager} onClick={() => void changeIntegration(integration, integration.status === "partial" ? "repair" : "install")}>{_(integration.status === "partial" ? "Repair" : "Install")}</button>}</div>
        </article>;
      })}
      <footer><button type="button" onClick={() => setDialogOpen(false)}>{_("Close")}</button></footer>
    </Modal>}
  </div>;
}

const NO_APPEARANCE: AppearanceStatus = {
  theme: "system",
  appliedTheme: "system",
  themeError: null,
  customCssEnabled: false,
  customCss: null,
  filesVersion: 0,
};
const subscribeNothing = () => () => undefined;

function customCssProblem(error: StylesheetError | null): string | null {
  switch (error) {
    case null:
    case "disabled":
      return null;
    case "missing":
      return _(
        // Translators: Keep custom.css unchanged; it is a file name.
        "custom.css does not exist. Reset creates it again.",
      );
    case "too_large":
      return _(
        // Translators: Keep custom.css unchanged; it is a file name.
        "custom.css is larger than 256 KB and was not loaded.",
      );
    case "not_utf8":
      return _(
        // Translators: Keep custom.css unchanged; it is a file name.
        "custom.css is not UTF-8 text and was not loaded.",
      );
    default:
      return _(
        // Translators: Keep custom.css unchanged; it is a file name.
        "custom.css could not be read.",
      );
  }
}

/** Theme choice and custom.css, applied live through appearance.ts. */
function AppearanceSection({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const controller = appearance();
  const status = useSyncExternalStore(controller?.subscribe ?? subscribeNothing, controller?.getStatus ?? (() => NO_APPEARANCE));
  const [userThemes, setUserThemes] = useState<UserThemes | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const theme = themeSetting(settings);
  const customCssEnabled = customCssSetting(settings);

  useEffect(() => {
    void controller?.apply({ theme, custom_css_enabled: customCssEnabled });
  }, [controller, theme, customCssEnabled]);

  useEffect(() => {
    let current = true;
    void listUserThemes().then((themes) => {
      if (current) setUserThemes(themes);
    }).catch(() => undefined);
    return () => {
      current = false;
    };
  }, [status.filesVersion]);

  const open = async (path: string) => {
    try {
      await openPath(path);
    } catch (error) {
      notify(_("Could not open {path}: {error}", { path, error: errorMessage(error) }), "error");
    }
  };
  const openThemesFolder = async () => {
    try {
      const { dir } = await ensureThemesDir();
      await open(dir);
    } catch (error) {
      notify(_("Could not open {path}: {error}", { path: userThemes?.dir ?? "themes", error: errorMessage(error) }), "error");
    }
  };
  const toggleCustomCss = async (enabled: boolean) => {
    if (enabled) {
      setBusy(true);
      try {
        await createCustomCss();
      } catch (error) {
        notify(_("Could not set up custom CSS: {error}", { error: errorMessage(error) }), "error");
        return;
      } finally {
        setBusy(false);
      }
    }
    await saveSetting("custom_css_enabled", enabled);
  };
  const reset = async () => {
    setBusy(true);
    try {
      await resetCustomCss();
      await controller?.reloadFiles();
      setResetOpen(false);
      notify(_(
        // Translators: Keep custom.css unchanged; it is a file name.
        "custom.css was reset.",
      ), "success");
    } catch (error) {
      notify(_("Could not set up custom CSS: {error}", { error: errorMessage(error) }), "error");
    } finally {
      setBusy(false);
    }
  };

  const disabled = userThemes?.disabled === true || status.customCss?.disabled === true;
  const themes = userThemes?.themes ?? [];
  const selectedUserTheme = theme.startsWith(USER_THEME_PREFIX) ? theme.slice(USER_THEME_PREFIX.length) : null;
  const listedUserThemes = selectedUserTheme && !themes.some((entry) => entry.id === selectedUserTheme)
    ? [...themes, { id: selectedUserTheme, name: selectedUserTheme }]
    : themes;
  const themeProblem = status.theme === theme && status.themeError !== null && status.themeError !== "disabled"
    ? _("The theme {name} could not be loaded. ClamUI shows the system theme instead.", { name: selectedUserTheme ?? theme })
    : null;
  const customCss = status.customCssEnabled ? status.customCss : null;
  const problem = customCss ? customCssProblem(customCss.error) : null;

  return <Section title={_("Appearance")}>
    {disabled && <p role="status">{_(
      // Translators: Keep CLAMUI_NO_CUSTOM_CSS unchanged; it is an environment variable.
      "CLAMUI_NO_CUSTOM_CSS is set, so custom CSS and your own themes are off.",
    )}</p>}
    <Field label={_("Theme")} detail={_("Your own themes are CSS files in the themes folder.")}>
      <select value={theme} onChange={(event) => void saveSetting("theme", event.target.value)}>
        <optgroup label={_("Built-in Themes")}>
          {BUILTIN_THEMES.map((entry) => <option key={entry.id} value={entry.id}>{entry.label()}</option>)}
        </optgroup>
        {listedUserThemes.length > 0 && <optgroup label={_("Your Themes")}>
          {listedUserThemes.map((entry) => <option key={entry.id} value={`${USER_THEME_PREFIX}${entry.id}`}>{entry.name}</option>)}
        </optgroup>}
      </select>
    </Field>
    {themeProblem && <p className="error" role="alert">{themeProblem}</p>}
    <div className="button-row">
      <button type="button" disabled={disabled} onClick={() => void openThemesFolder()}>{_("Open Themes Folder")}</button>
    </div>
    <Field label={_("Custom CSS")} detail={_(
      // Translators: Keep custom.css unchanged; it is a file name.
      "Load custom.css from the configuration folder after the theme. Saved changes apply right away.",
    )}>
      <input type="checkbox" checked={customCssEnabled} disabled={busy || disabled} onChange={(event) => void toggleCustomCss(event.target.checked)} />
    </Field>
    {customCssEnabled && !disabled && <>
      <p>{_("ClamUI cannot keep text readable with custom CSS. If something becomes hard to read, turn this off.")}</p>
      {customCss?.path && <p><code>{customCss.path}</code></p>}
      {problem && <p className="error" role="alert">{problem}</p>}
      <div className="button-row">
        <button type="button" disabled={!customCss?.path || customCss.error === "missing"} onClick={() => customCss && void open(customCss.path)}>{_("Open File")}</button>
        <button type="button" disabled={!customCss?.dir} onClick={() => customCss && void open(customCss.dir)}>{_("Open Folder")}</button>
        <button type="button" onClick={() => void controller?.reloadFiles()}>{_("Reload")}</button>
        <button type="button" className="destructive" disabled={busy} onClick={() => setResetOpen(true)}>{_("Reset")}</button>
      </div>
    </>}
    {resetOpen && <Modal title={_("Reset Custom CSS")} busy={busy} onClose={() => setResetOpen(false)}>
      <p>{_(
        // Translators: Keep custom.css and custom.css.bak unchanged; they are file names.
        "Replace custom.css with the template? The current file is kept as custom.css.bak.",
      )}</p>
      <footer><button type="button" onClick={() => setResetOpen(false)}>{_("Cancel")}</button><button type="button" className="destructive" disabled={busy} onClick={() => void reset()}>{_("Reset")}</button></footer>
    </Modal>}
  </Section>;
}

function ExclusionsPage({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const exclusions = useMemo(() => normalizedExclusions(settings.exclusion_patterns), [settings.exclusion_patterns]);
  const [newPattern, setNewPattern] = useState("");
  const [pickerPending, setPickerPending] = useState(false);
  const pendingExclusions = useRef(exclusions);
  const pickerPendingRef = useRef(false);
  useEffect(() => {
    pendingExclusions.current = exclusions;
  }, [exclusions]);

  const update = (change: (current: Exclusion[]) => Exclusion[]) => {
    const next = change(pendingExclusions.current);
    pendingExclusions.current = next;
    return saveSetting("exclusion_patterns", next);
  };
  const addCustomExclusion = async () => {
    const pattern = newPattern.trim();
    if (!pattern) return;
    if (pendingExclusions.current.some((entry) => entry.pattern === pattern)) {
      notify(_("This exclusion already exists"), "warning");
      return;
    }
    if (await update((current) => [...current, { pattern, type: pattern.startsWith("/") ? "file" : "pattern", enabled: true }])) {
      setNewPattern("");
    }
  };
  const chooseExclusions = async (directory: boolean) => {
    if (pickerPendingRef.current) return;
    pickerPendingRef.current = true;
    setPickerPending(true);
    try {
      const paths = await openPaths({ directory, multiple: true });
      const next = addPickedExclusions(pendingExclusions.current, paths, directory ? "directory" : "file");
      if (next !== pendingExclusions.current) void update(() => next);
    } catch (error) {
      notify(_("Unable to choose exclusions: {error}", { error: errorMessage(error) }), "error");
    } finally {
      pickerPendingRef.current = false;
      setPickerPending(false);
    }
  };
  const custom = exclusions.filter((entry) => !PRESET_PATTERNS[entry.pattern]);
  const toggle = (pattern: string, enabled: boolean) => void update((current) => current.map((item) => item.pattern === pattern ? { ...item, enabled } : item));
  return <div className="settings-preferences exclusions-preferences">
    <Section title={_("Preset Exclusions")} description={_("Common directories to exclude from scanning. Changes save immediately.")}>
      <div className="exclusion-list">{PRESETS.map((preset) => {
        const entry = exclusions.find((item) => item.pattern === preset.pattern) ?? { pattern: preset.pattern, type: "directory" as const, enabled: true };
        return <div className="exclusion-row" key={preset.pattern}>
          <label className="exclusion-toggle">
            <input type="checkbox" checked={entry.enabled} onChange={(event) => toggle(preset.pattern, event.target.checked)} />
            <span className="exclusion-copy"><strong>{preset.description()}</strong><small>{preset.pattern}</small></span>
          </label>
        </div>;
      })}</div>
    </Section>
    <Section title={_("Custom Exclusions")} description={_("Select files or folders, or enter an absolute file path or pattern. Changes save immediately.")}>
      <div className="actions exclusion-picker-actions">
        <button className="button" type="button" disabled={pickerPending} onClick={() => void chooseExclusions(false)}><Icon name="file" />{_("Add Files")}</button>
        <button className="button" type="button" disabled={pickerPending} onClick={() => void chooseExclusions(true)}><Icon name="folder" />{_("Add Folders")}</button>
      </div>
      <div className="inline-form">
        <input value={newPattern} placeholder={_("/path/to/exclude or *.tmp")} onChange={(event) => setNewPattern(event.target.value)} />
        <button className="button" type="button" onClick={() => void addCustomExclusion()}><Icon name="plus" />{_("Add")}</button>
      </div>
      <div className="exclusion-list">{custom.map((entry) => <div className="exclusion-row" key={entry.pattern}>
        <label className="exclusion-toggle">
          <input type="checkbox" checked={entry.enabled} onChange={(event) => toggle(entry.pattern, event.target.checked)} />
          <span className="exclusion-copy"><code className="path-value">{entry.pattern}</code><small>{entry.type}</small></span>
        </label>
        <button className="button danger icon-button exclusion-remove" type="button" aria-label={_("Remove {pattern}", { pattern: entry.pattern })} title={_("Remove {pattern}", { pattern: entry.pattern })} onClick={() => void update((current) => current.filter((item) => item.pattern !== entry.pattern))}><Icon name="trash" /></button>
      </div>)}</div>
    </Section>
  </div>;
}

function numberSaver(saveSetting: SaveSetting) {
  return (key: string, raw: string, lower: number, upper: number, fallback = lower) => {
    const parsed = Number.parseInt(raw, 10);
    void saveSetting(key, Number.isFinite(parsed) ? Math.max(lower, Math.min(upper, parsed)) : fallback);
  };
}

function DeviceScanPage({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const selectedTypes = Array.isArray(settings.device_auto_scan_types) ? settings.device_auto_scan_types.filter((type): type is string => typeof type === "string") : ["removable", "external"];
  const saveNumber = numberSaver(saveSetting);
  return <div className="settings-preferences"><Section title={_("General")} description={_("Automatically scan storage devices when they are connected.")}><Field label={_("Enable Device Auto-Scan")}><input type="checkbox" checked={valueBoolean(settings, "device_auto_scan_enabled", false)} onChange={(event) => void saveSetting("device_auto_scan_enabled", event.target.checked)} /></Field></Section><Section title={_("Device Types")} description={_("Select which kinds of mounted devices may be scanned.")}>{DEVICE_TYPES.map((type) => <Field key={type.id} label={type.label()} detail={type.detail()}><input type="checkbox" checked={selectedTypes.includes(type.id)} onChange={(event) => { const types = event.target.checked ? [...selectedTypes, type.id] : selectedTypes.filter((entry) => entry !== type.id); void saveSetting("device_auto_scan_types", types); }} /></Field>)}</Section><Section title={_("Options")}><Field label={_("Max Device Size (GB)")} detail={_("0 means no size limit; devices larger than 10,000 GB are not accepted.")}><NumberStepper min={0} max={10000} step="1" value={valueNumber(settings, "device_auto_scan_max_size_gb", 32)} onChange={(event) => saveNumber("device_auto_scan_max_size_gb", event.target.value, 0, 10000)} /></Field><Field label={_("Scan Delay (seconds)")} detail={_(
    // Translators: The en dash marks the inclusive 0–60-second delay range; use your language's usual range typography.
    "Wait after mounting before scanning (0–60 seconds).",
  )}><NumberStepper min={0} max={60} step="1" value={valueNumber(settings, "device_auto_scan_delay_seconds", 3)} onChange={(event) => saveNumber("device_auto_scan_delay_seconds", event.target.value, 0, 60)} /></Field><Field label={_("Auto-Quarantine Threats")}><input type="checkbox" checked={valueBoolean(settings, "device_auto_scan_auto_quarantine", false)} onChange={(event) => void saveSetting("device_auto_scan_auto_quarantine", event.target.checked)} /></Field><Field label={_("Notifications")} detail={_("Show desktop notifications for device scan events.")}><input type="checkbox" disabled={!valueBoolean(settings, "notifications_enabled", true)} checked={valueBoolean(settings, "device_auto_scan_notify", true)} onChange={(event) => void saveSetting("device_auto_scan_notify", event.target.checked)} /></Field>{!valueBoolean(settings, "notifications_enabled", true) && <p className="muted">{_("Desktop notifications are globally disabled in Behavior.")}</p>}<Field label={_("Skip on Battery")}><input type="checkbox" checked={valueBoolean(settings, "device_auto_scan_skip_on_battery", true)} onChange={(event) => void saveSetting("device_auto_scan_skip_on_battery", event.target.checked)} /></Field></Section></div>;
}

type YaraStatus = {
  available?: boolean;
  engine_version?: string;
  installed: boolean;
  update_due: boolean;
  state: {
    release?: string | null;
    rules_compiled?: number;
    skipped_total?: number;
    checked_at?: number | null;
    digest_verified?: boolean;
  };
};

const YARA_TIERS = [
  { id: "core", label: () => _("Core"), detail: () => _("High-confidence rules with the fewest false positives.") },
  { id: "extended", label: () => _("Extended"), detail: () => _("More rules, including some with a higher false-positive rate. Check every match before you act on it.") },
  { id: "full", label: () => _("Full"), detail: () => _("All rules, including noisy ones. Expect false positives on ordinary files and check every match before you act on it.") },
];

function YaraPage({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const [status, setStatus] = useState<YaraStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const enabled = valueBoolean(settings, "yara_enabled", false);
  const tier = valueString(settings, "yara_tier", "core");
  const tierInfo = YARA_TIERS.find((entry) => entry.id === tier) ?? YARA_TIERS[0];
  const refresh = useCallback(async () => {
    try { setStatus(await request<YaraStatus>("yara.status")); } catch { setStatus(null); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh, enabled, tier]);

  const update = async (selectedTier: string, force: boolean) => {
    setBusy(true);
    try {
      await request("yara.update", { tier: selectedTier, force });
      notify(_("YARA rules are up to date"), "success");
    } catch (error) {
      notify(_("Could not update YARA rules: {error}", { error: errorMessage(error) }), "error");
    } finally {
      setBusy(false);
      void refresh();
    }
  };
  const toggle = async (checked: boolean) => {
    if (await saveSetting("yara_enabled", checked) && checked) await update(tier, false);
  };
  const selectTier = async (next: string) => {
    if (await saveSetting("yara_tier", next) && enabled) await update(next, false);
  };

  const state = status?.state;
  const checked = state?.checked_at ? new Date(state.checked_at * 1000).toLocaleString() : null;
  const statusText = busy
    ? _("Downloading and compiling rules…")
    : status?.installed && state?.release
      ? ngettext("Release {release}, {count} rule", "Release {release}, {count} rules", state.rules_compiled ?? 0, { release: state.release, count: String(state.rules_compiled ?? 0) })
      : _("Not downloaded");

  const unavailable = status?.available === false;

  return <div className="settings-preferences">
    <Section title={_("YARA-X")} description={_("Also scan files with community YARA rules from YARA Forge. Matches appear in the threat list as rule matches and are never moved to quarantine automatically.")}>
      {unavailable && <p className="notice warning">{_("This build of ClamUI does not include the YARA-X engine.")}</p>}
      <Field label={_("Enable YARA-X Rules")} detail={_("The selected rule package is downloaded when you turn this on.")}><input type="checkbox" checked={enabled} disabled={busy || unavailable} onChange={(event) => void toggle(event.target.checked)} /></Field>
      <Field label={_("Rule Package")} detail={tierInfo.detail()}><select value={tier} disabled={busy || unavailable} onChange={(event) => void selectTier(event.target.value)}>{YARA_TIERS.map((entry) => <option key={entry.id} value={entry.id}>{entry.label()}</option>)}</select></Field>
      <p className="muted">{_("Scans you start in ClamUI and device scans use YARA-X. Scheduled scans use ClamAV only.")}</p>
    </Section>
    <Section title={_("Rules")} description={_("Rules are checked for updates once a week while ClamUI runs.")}>
      <Field label={_("Status")} detail={checked ? _("Last checked {date}", { date: checked }) : undefined}><span>{statusText}</span></Field>
      {state?.skipped_total ? <p>{ngettext("{count} rule could not be compiled and is skipped.", "{count} rules could not be compiled and are skipped.", state.skipped_total, { count: String(state.skipped_total) })}</p> : null}
      {status?.installed && state?.digest_verified === false ? <p>{_("The release did not publish a checksum, so the download could not be verified.")}</p> : null}
      <div className="button-row"><button type="button" disabled={busy || unavailable} onClick={() => void update(tier, true)}>{_("Update Rules Now")}</button></div>
    </Section>
    <Section title={_("Information")}>
      <p>{_("Rule packages come from the YARA Forge project, which collects rules from many public repositories. ClamUI downloads them from the YARA Forge releases on GitHub and checks them against the SHA-256 checksum published with each release; they are not part of ClamUI.")}</p>
      <p>{_("Each rule keeps the license of its source, for example the Detection Rule License (DRL) 1.1, CC BY-SA 4.0, BSD or Apache 2.0. The downloaded package names every source with its license, and every rule names its author. If you share rules or matches, credit the authors as their license requires.")}</p>
      {status?.engine_version && <p className="muted">{_("Engine: YARA-X {version}", { version: status.engine_version })}</p>}
      <div className="button-row"><button type="button" onClick={() => void openExternal("https://yarahq.github.io/")}>{_("About YARA Forge")}</button><button type="button" onClick={() => void openExternal("https://github.com/SigmaHQ/Detection-Rule-License")}>{_("Detection Rule License 1.1")}</button></div>
    </Section>
  </div>;
}

function VirusTotalPage({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const [status, setStatus] = useState<KeyStatus | null>(null);
  const [key, setKey] = useState("");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const refresh = useCallback(async () => {
    try { setStatus(await request<KeyStatus>("virustotal.key_status")); } catch { setStatus({ present: false, backend: "none", status: "unavailable" }); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  const saveKey = async () => {
    if (!/^[a-fA-F0-9]{64}$/.test(key)) { notify(_("VirusTotal API keys must be exactly 64 hexadecimal characters"), "error"); return; }
    setSaving(true);
    try { const saved = await request<KeyStatus>("virustotal.key_save", { key }); setStatus(saved); setKey(""); notify(saved.message ?? _("API key saved"), "success"); } catch { notify(_("Unable to save the API key"), "error"); } finally { setSaving(false); }
  };
  const deleteKey = async () => {
    setSaving(true);
    try { const deleted = await request<KeyStatus>("virustotal.key_delete"); setStatus(deleted); setDeleteOpen(false); notify(deleted.message ?? _("API key deleted"), "success"); } catch { notify(_("Unable to delete the API key"), "error"); } finally { setSaving(false); }
  };
  const noKeyAction = valueString(settings, "virustotal_remember_no_key_action", "none");
  const saveNumber = numberSaver(saveSetting);
  return <div className="settings-preferences"><Section title={_("API Key")} description={_("Keys are stored in the operating system keyring or the explicitly enabled compatibility fallback; they are never returned to the interface.")}><Field label={_("Status")} detail={status?.present ? _("Configured ({masked}) using {backend}", { masked: status.masked ?? _("masked"), backend: status.backend.replaceAll("_", " ") }) : status?.status === "locked" ? _("Keyring is locked") : status?.status === "unavailable" ? _("Keyring unavailable") : _("Not configured")}><button type="button" onClick={() => void refresh()}>{_("Refresh")}</button></Field><Field label={_("API Key")} detail={_("Exactly 64 hexadecimal characters.")}><input type="password" autoComplete="off" value={key} onChange={(event) => setKey(event.target.value)} /></Field><div className="button-row"><button type="button" disabled={saving || !/^[a-fA-F0-9]{64}$/.test(key)} onClick={() => void saveKey()}>{_("Save Key")}</button><button type="button" onClick={() => void openExternal("https://www.virustotal.com/gui/my-apikey")}>{_("Get a free API key")}</button><button type="button" className="destructive" disabled={saving || !status?.present} onClick={() => setDeleteOpen(true)}>{_("Delete Key")}</button></div></Section><Section title={_("Behavior")}><Field label={_("When API key is missing")}><select value={noKeyAction} onChange={(event) => void saveSetting("virustotal_remember_no_key_action", event.target.value)}><option value="none">{_("Always ask")}</option><option value="open_website">{_("Open VirusTotal website")}</option><option value="prompt">{_("Show notification only")}</option></select></Field></Section><Section title={_("Request Limits")} description={_("The defaults match the free tier. Raise them if your API key allows more requests; 0 turns a limit off and leaves throttling to VirusTotal.")}><Field label={_("Requests per Minute")}><NumberStepper min={0} max={10000} step="1" value={valueNumber(settings, "virustotal_requests_per_minute", 4)} onChange={(event) => saveNumber("virustotal_requests_per_minute", event.target.value, 0, 10000, 4)} /></Field><Field label={_("Requests per Day")} detail={_("Counted across restarts.")}><NumberStepper min={0} max={10000000} step="1" value={valueNumber(settings, "virustotal_requests_per_day", 500)} onChange={(event) => saveNumber("virustotal_requests_per_day", event.target.value, 0, 10000000, 500)} /></Field></Section><Section title={_("Information")}><p>{_("Free tier: 4 requests per minute, 500 per day. Files up to 650 MB can be scanned.")}</p></Section>{deleteOpen && <Modal title={_("Delete VirusTotal API key")} onClose={() => setDeleteOpen(false)}><p>{_("This removes the key from secure storage. You will need to enter it again to use VirusTotal scanning.")}</p><footer><button type="button" onClick={() => setDeleteOpen(false)}>{_("Cancel")}</button><button type="button" className="destructive" disabled={saving} onClick={() => void deleteKey()}>{_("Delete")}</button></footer></Modal>}</div>;
}

function DebugPage({ settings, saveSetting }: { settings: Settings; saveSetting: SaveSetting }) {
  const [debug, setDebug] = useState<DebugInfo | null>(null);
  const [system, setSystem] = useState<SystemInfo | null>(null);
  const [clearOpen, setClearOpen] = useState(false);
  const logFileSummary = debug
    ? ngettext("{count} file", "{count} files", debug.file_count, { count: debug.file_count })
    : "";

  const refresh = useCallback(async () => {
    try {
      setDebug(await request<DebugInfo>("logs.debug_info"));
    } catch (error) {
      notify(_("Unable to read debug logs: {error}", { error: errorMessage(error) }), "error");
    }
  }, []);

  useEffect(() => {
    void refresh();
    void request<SystemInfo>("platform.system_info")
      .then(setSystem)
      .catch((error: unknown) => notify(_("Unable to read system information: {error}", { error: errorMessage(error) }), "error"));
  }, [refresh]);

  const exportLogs = async () => {
    try {
      const archive = await request<{ content_base64: string; filename: string }>("logs.debug_export");
      const saved = await saveBinary(archive.content_base64, archive.filename, [
        { name: _("ZIP archives"), extensions: ["zip"] },
        { name: _("All files"), extensions: ["*"] },
      ]);
      if (saved) notify(_("Logs exported successfully"), "success");
    } catch (error) {
      notify(_("Unable to export logs: {error}", { error: errorMessage(error) }), "error");
    }
  };

  const clearLogs = async () => {
    try {
      const result = await request<{ cleared: number; message: string; success: boolean }>("logs.debug_clear");
      if (!result.success) {
        notify(result.message, "error");
        return;
      }
      setClearOpen(false);
      notify(result.message || ngettext("{count} log file cleared", "{count} log files cleared", result.cleared, { count: result.cleared }), "success");
      await refresh();
    } catch (error) {
      notify(_("Unable to clear logs: {error}", { error: errorMessage(error) }), "error");
    }
  };

  const copySystem = async () => {
    if (!system) return;
    const lines = [
      _("ClamUI System Information"),
      "=".repeat(40),
      _("Installation Type: {value}", { value: system.installation_type }),
      _("Distribution: {value}", { value: system.distribution }),
      _("Desktop Environment: {value}", { value: system.desktop_environment }),
      _("Rust Runtime: {value}", { value: system.rust_runtime }),
      _("Tauri Runtime: {value}", { value: system.tauri_runtime ?? _("Unknown") }),
      _("Platform: {value}", { value: system.platform }),
      _("Architecture: {value}", { value: system.architecture }),
      _("Version: {value}", { value: system.app_version }),
    ];
    try {
      await copyText(lines.join("\n"));
      notify(_("System information copied to clipboard"), "success");
    } catch (error) {
      notify(_("Unable to copy system information: {error}", { error: errorMessage(error) }), "error");
    }
  };

  return <div className="settings-preferences">
    <Section title={_("Logging Settings")} description={_("Higher levels produce more detailed logs and apply immediately.")}>
      <Field label={_("Log Level")}><select value={valueString(settings, "debug_log_level", "WARNING")} onChange={(event) => void saveSetting("debug_log_level", event.target.value)}>{["DEBUG", "INFO", "WARNING", "ERROR"].map((level) => <option key={level} value={level}>{level}</option>)}</select></Field>
      <Field label={_("Log File Location")} detail={debug?.log_dir ?? _("Loading…")}>{debug?.log_dir && <button type="button" onClick={() => void openPath(debug.log_dir)}>{_("Open")}</button>}</Field>
    </Section>
    <Section title={_("Log Management")} description={_("Export a ZIP archive for support or permanently clear the application logs.")}>
      <Field label={_("Current Log Size")} detail={debug ? `${formatBytes(debug.total_bytes)} (${logFileSummary})` : _("Loading…")}><button type="button" onClick={() => void refresh()}>{_("Refresh")}</button></Field>
      <Field label={_("Export Logs")} detail={_("Save all sanitized debug logs to a ZIP archive.")}><button type="button" disabled={!debug || debug.file_count === 0} onClick={() => void exportLogs()}>{_("Export")}</button></Field>
      <Field label={_("Clear Logs")} detail={_("This permanently deletes all debug log files.")}><button type="button" className="destructive" disabled={!debug || debug.file_count === 0} onClick={() => setClearOpen(true)}>{_("Clear")}</button></Field>
    </Section>
    <Section title={_("System Information")} description={_("Useful for troubleshooting and bug reports.")}>
      {system ? <><Field label={_("Installation Type")} detail={system.installation_type}><span /></Field><Field label={_("Distribution")} detail={system.distribution}><span /></Field><Field label={_("Desktop Environment")} detail={system.desktop_environment}><span /></Field><Field label={_("Rust Runtime")} detail={system.rust_runtime}><span /></Field><Field label={_("Tauri Runtime")} detail={system.tauri_runtime ?? _("Unknown")}><span /></Field><Field label={_("Platform")} detail={`${system.platform} (${system.architecture})`}><span /></Field><Field label={_("Copy System Info")} detail={_("Copy all system information to the clipboard.")}><button type="button" onClick={() => void copySystem()}>{_("Copy")}</button></Field></> : <p>{_("Loading system information…")}</p>}
    </Section>
    {clearOpen && <Modal title={_("Clear logs")} onClose={() => setClearOpen(false)}><p>{ngettext("This permanently deletes {count} log file totaling {size}. This action cannot be undone.", "This permanently deletes {count} log files totaling {size}. This action cannot be undone.", debug?.file_count ?? 0, { size: debug ? formatBytes(debug.total_bytes) : formatBytes(0) })}</p><div className="button-row"><button type="button" className="button" onClick={() => setClearOpen(false)}>{_("Cancel")}</button><button type="button" className="button destructive" onClick={() => void clearLogs()}>{_("Delete Logs")}</button></div></Modal>}
  </div>;
}
