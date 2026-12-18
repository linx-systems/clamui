import { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from "react";

import { notify, onEvent, request, startupState, errorMessage } from "../api";
import { type ManualConfiguration, useConfigurationRecovery } from "../ConfigurationRecovery";
import { _ } from "../i18n";
import ConfigPreferences, { type ConfigPreferencesHandle, type SaveReport } from "./ConfigPreferences";
import SettingsPreferences from "./SettingsPreferences";

type Settings = Record<string, unknown>;
type ConfigSection = "database" | "scanner" | "scheduled" | "onaccess";
type PreferencePage = "behavior" | "exclusions" | "database" | "scanner" | "scheduled" | "device_scan" | "onaccess" | "virustotal" | "yara" | "debug";

const NAVIGATION: Array<{ id: PreferencePage; label: () => string; config?: ConfigSection }> = [
  { id: "behavior", label: () => _("Behavior") },
  { id: "exclusions", label: () => _("Exclusions") },
  { id: "database", label: () => _("Database"), config: "database" },
  { id: "scanner", label: () => _("Scanner"), config: "scanner" },
  { id: "scheduled", label: () => _("Scheduled"), config: "scheduled" },
  { id: "device_scan", label: () => _("Device Scan") },
  { id: "onaccess", label: () => _("On-Access"), config: "onaccess" },
  { id: "virustotal", label: () => _("VirusTotal") },
  { id: "yara", label: () => _("YARA-X") },
  { id: "debug", label: () => _("Debug") },
];

export type PreferencesHandle = { flush: (mode: "direct" | "full") => Promise<void> };

export type PreferencesProps = {
  /** True while the Preferences page is the one the user is looking at. A
   * true -> false transition means the user left/closed Preferences. */
  active: boolean;
  customSourceRequest?: { fingerprint: string };
  onSaveStatusChange?: (status: { dirty: boolean; busy: boolean }) => void;
};

/** The ten-page preferences host. Config pages stay mounted to retain unsaved drafts. */
const Preferences = forwardRef<PreferencesHandle, PreferencesProps>(function Preferences({ active, customSourceRequest, onSaveStatusChange }, ref) {
  const { open: openConfigurationRecovery } = useConfigurationRecovery();
  const [settings, setSettings] = useState<Settings | null>(null);
  const settingsRef = useRef<Settings>({});
  const confirmedSettingsRef = useRef<Settings>({});
  const writes = useRef(new Map<string, number>());
  const writeQueues = useRef(new Map<string, Promise<boolean>>());
  const [selected, setSelected] = useState<PreferencePage>("behavior");
  const [configSection, setConfigSection] = useState<ConfigSection>("database");
  const [trayAvailable, setTrayAvailable] = useState(false);
  const [systemTitlebarDefault, setSystemTitlebarDefault] = useState(false);
  const [flatpak, setFlatpak] = useState(false);
  const [configDirty, setConfigDirty] = useState(false);
  const [configBusy, setConfigBusy] = useState(false);
  const [report, setReport] = useState<SaveReport>(null);
  const [manualConfigurations, setManualConfigurations] = useState<readonly ManualConfiguration[]>([]);
  const configRef = useRef<ConfigPreferencesHandle>(null);
  const wasActive = useRef(active);

  useEffect(() => {
    if (customSourceRequest) {
      setSelected("database");
      setConfigSection("database");
    }
  }, [customSourceRequest]);

  useEffect(() => {
    let active = true;
    void request<Settings>("settings.get")
      .then((loaded) => {
        if (!active) return;
        settingsRef.current = loaded;
        confirmedSettingsRef.current = loaded;
        setSettings(loaded);
      })
      .catch((error: unknown) => notify(_("Unable to load preferences: {error}", { error: errorMessage(error) }), "error"));
    void request<Record<string, unknown>>("platform.system_info")
      .then((info) => {
        if (!active) return;
        setFlatpak(info.is_flatpak === true || info.installation_type === "Flatpak");
      })
      .catch(() => undefined);
    void startupState().then((state) => {
      if (!active) return;
      setTrayAvailable(state.tray_available);
      setSystemTitlebarDefault(state.system_titlebar_default === true);
    }).catch(() => undefined);
    let unlisten: (() => void) | undefined;
    void onEvent((event) => {
      if (!active) return;
      if (event.event === "tray-availability" && typeof event.data === "object" && event.data !== null) {
        const data = event.data as { available?: unknown };
        if (typeof data.available === "boolean") setTrayAvailable(data.available);
      }
    }).then((stop) => {
      unlisten = stop;
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const saveSetting = useCallback(async (key: string, value: unknown): Promise<boolean> => {
    const serial = (writes.current.get(key) ?? 0) + 1;
    writes.current.set(key, serial);
    settingsRef.current = { ...settingsRef.current, [key]: value };
    setSettings(settingsRef.current);

    const previousWrite = writeQueues.current.get(key) ?? Promise.resolve(true);
    const persist = previousWrite.then(async () => {
      try {
        const saved = await request<Settings>("settings.update", { [key]: value });
        const durableValue = Object.prototype.hasOwnProperty.call(saved, key) ? saved[key] : value;
        confirmedSettingsRef.current = { ...confirmedSettingsRef.current, [key]: durableValue };
        if (writes.current.get(key) === serial && JSON.stringify(settingsRef.current[key]) === JSON.stringify(value)) {
          settingsRef.current = { ...settingsRef.current, [key]: durableValue };
          setSettings(settingsRef.current);
        }
        return true;
      } catch (error) {
        if (writes.current.get(key) === serial && JSON.stringify(settingsRef.current[key]) === JSON.stringify(value)) {
          const durableValue = confirmedSettingsRef.current[key];
          settingsRef.current = { ...settingsRef.current, [key]: durableValue };
          setSettings(settingsRef.current);
          notify(_("Could not save preference: {error}", { error: errorMessage(error) }), "error");
        }
        return false;
      }
    });
    writeQueues.current.set(key, persist);
    const saved = await persist;
    if (writeQueues.current.get(key) === persist) writeQueues.current.delete(key);
    return saved;
  }, []);

  const flush = useCallback(async (mode: "direct" | "full") => {
    await configRef.current?.flush(mode);
  }, []);

  useImperativeHandle(ref, () => ({ flush }), [flush]);

  // Autosave on leaving a settings section: everything that would not need
  // an authorization prompt is flushed immediately. Anything else (and the
  // full remaining queue) is only flushed by a batched "full" flush, below,
  // which runs when Preferences itself is closed, or by the header Save
  // button in App.tsx.
  const selectedRef = useRef(selected);
  useEffect(() => {
    if (selectedRef.current !== selected) {
      selectedRef.current = selected;
      void flush("direct");
    }
  }, [selected, flush]);

  // Closing Preferences (navigating away or the window closing) is the
  // signal for the batched, single-authorization-prompt "full" flush.
  useEffect(() => {
    if (wasActive.current && !active) {
      void flush("full");
    }
    wasActive.current = active;
  }, [active, flush]);

  useEffect(() => {
    onSaveStatusChange?.({ dirty: configDirty, busy: configBusy });
  }, [configDirty, configBusy, onSaveStatusChange]);

  const selectPage = (item: (typeof NAVIGATION)[number]) => {
    setSelected(item.id);
    if (item.config) setConfigSection(item.config);
  };

  if (settings === null) {
    return <main className="preferences-page" aria-busy="true"><p>{_("Loading preferences…")}</p></main>;
  }

  const showsConfig = NAVIGATION.find((item) => item.id === selected)?.config !== undefined;
  return (
    <main className="preferences-page" aria-label={_("Preferences")}>
      <div className="preferences-layout">
        <nav className="preferences-navigation" aria-label={_("Preference categories")}>
          {NAVIGATION.map((item) => (
            <button
              type="button"
              key={item.id}
              className={selected === item.id ? "active" : ""}
              aria-current={selected === item.id ? "page" : undefined}
              onClick={() => selectPage(item)}
            >{item.label()}</button>
          ))}
        </nav>
        <section className="preferences-content">
          {report && <section className={`notice ${report.tone} preferences-save-report`} aria-live="polite">
            <div className="preferences-save-report-content">
              <p className="preferences-save-report-message">{report.message}</p>
              {report.technicalDetails && <details className="preferences-save-report-details">
                <summary>{_("Technical details")}</summary>
                <pre>{report.technicalDetails}</pre>
              </details>}
              {manualConfigurations.length > 0 ? <div className="preferences-save-report-actions">
                <button className="button" type="button" onClick={() => openConfigurationRecovery(manualConfigurations)}>{_(
                  // Translators: This button opens the failed native configuration snapshot.
                  "See Configuration",
                )}</button>
              </div> : null}
            </div>
          </section>}
          <div hidden={showsConfig}>
            <SettingsPreferences
              selectedPage={selected}
              settings={settings}
              saveSetting={saveSetting}
              trayAvailable={trayAvailable}
              systemTitlebarDefault={systemTitlebarDefault}
              isFlatpak={flatpak}
            />
          </div>
          <div hidden={!showsConfig}>
            <ConfigPreferences
              ref={configRef}
              section={configSection}
              failedSourceFingerprint={customSourceRequest?.fingerprint}
              onDirtyChange={setConfigDirty}
              onBusyChange={setConfigBusy}
              onReportChange={(nextReport, nextManualConfigurations) => {
                setReport(nextReport);
                setManualConfigurations(nextManualConfigurations);
              }}
            />
          </div>
        </section>
      </div>
    </main>
  );
});

export default Preferences;
