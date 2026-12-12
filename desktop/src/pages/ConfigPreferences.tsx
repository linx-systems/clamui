import { forwardRef, type ReactNode, useCallback, useEffect, useId, useImperativeHandle, useMemo, useRef, useState } from "react";

import { notify, openExternal, openPaths, request, errorMessage } from "../api";
import { cloneValues, isConfigDirty, mergeAuthorizedConfig, type ConfigDocument, type ConfigValues, valuesEqual } from "../configAuthorize";
import { freshclamStringValue } from "../configDraft";
import { type ManualConfiguration, useConfigurationRecovery } from "../ConfigurationRecovery";
import { recheckHelperAfterSave } from "../helperTrustError";
import { Icon } from "../Icon";
import { _ } from "../i18n";
import { addNewestFirst, moveEntry, parseListDraft } from "../pathList";
import { NumberStepper } from "../NumberStepper";
import { type ConfigProposal, contentProposals, isDocumentPending, partitionByElevation, pendingProposals } from "../savePlan";

type ConfigKind = ConfigDocument["kind"];

type LoadResult = {
  kind?: ConfigKind;
  path?: string;
  values?: ConfigValues;
  needs_size_unit_migration?: boolean;
  readable?: boolean;
  error?: string;
  managed_by?: string;
};

type DetectResult = {
  path?: string;
  exists?: boolean;
  readable?: boolean;
  error?: string;
};

type ScannerStatus = {
  available: boolean;
  backend: "daemon" | "clamscan" | "unavailable";
  configured_backend: "auto" | "daemon" | "clamscan";
  daemon_status: {
    available: boolean;
    connected: boolean;
    clamdscan_available: boolean;
    message?: string;
  };
};

type Schedule = {
  scheduled_scans_enabled: boolean;
  schedule_frequency: "hourly" | "daily" | "weekly" | "monthly";
  schedule_time: string;
  schedule_targets: string[];
  schedule_skip_on_battery: boolean;
  schedule_auto_quarantine: boolean;
  schedule_day_of_week: number;
  schedule_day_of_month: number;
};

type ApplyResult = {
  status: "applied" | "partially_applied" | "failed" | "no_changes";
  manual_configurations: readonly ManualConfiguration[];
  privileged_write_failed?: boolean;
  durable_groups?: string[];
  failures?: Array<{ group: string; message: string; path?: string }>;
  configs?: Array<{ kind: ConfigKind; path: string; changed: boolean; written: boolean; error?: string }>;
  schedule?: { success?: boolean; written?: boolean; error?: string };
  config_paths?: { changed: boolean; durable: boolean; durable_keys: string[] };
};

export type ReportTone = "success" | "warning" | "error" | "info";
export type SaveReport = { tone: ReportTone; message: string; technicalDetails?: string } | null;

const EMPTY_VALUES: ConfigValues = {};
const DAY_LABELS = [
  () => _("Monday"),
  () => _("Tuesday"),
  () => _("Wednesday"),
  () => _("Thursday"),
  () => _("Friday"),
  () => _("Saturday"),
  () => _("Sunday"),
] as const;
const FREQUENCY_LABELS: Record<Schedule["schedule_frequency"], () => string> = {
  hourly: () => _("Hourly"),
  daily: () => _("Daily"),
  weekly: () => _("Weekly"),
  monthly: () => _("Monthly"),
};
const FREQUENCIES: Schedule["schedule_frequency"][] = ["hourly", "daily", "weekly", "monthly"];
const FILE_TYPE_FIELDS = ["ScanPE", "ScanELF", "ScanOLE2", "ScanPDF", "ScanHTML", "ScanArchive"] as const;
const SCANNER_BOOLEAN_FIELDS = ["LogVerbose", "LogSyslog"] as const;

const SUGGESTED_SIGNATURE_URLS = [
  "http://sigs.interserver.net/interserver256.hdb",
  "http://sigs.interserver.net/interservertopline.db",
  "http://sigs.interserver.net/shell.ldb",
] as const;

const defaultSchedule = (): Schedule => ({
  scheduled_scans_enabled: false,
  schedule_frequency: "weekly",
  schedule_time: "02:00",
  schedule_targets: [],
  schedule_skip_on_battery: true,
  schedule_auto_quarantine: false,
  schedule_day_of_week: 0,
  schedule_day_of_month: 1,
});

function schedulesEqual(left: Schedule, right: Schedule): boolean {
  return left.scheduled_scans_enabled === right.scheduled_scans_enabled
    && left.schedule_frequency === right.schedule_frequency
    && left.schedule_time === right.schedule_time
    && left.schedule_skip_on_battery === right.schedule_skip_on_battery
    && left.schedule_auto_quarantine === right.schedule_auto_quarantine
    && left.schedule_day_of_week === right.schedule_day_of_week
    && left.schedule_day_of_month === right.schedule_day_of_month
    && left.schedule_targets.length === right.schedule_targets.length
    && left.schedule_targets.every((target, index) => target === right.schedule_targets[index]);
}

function value(values: ConfigValues, key: string, fallback = ""): string {
  return values[key]?.[0] ?? fallback;
}

function enabled(values: ConfigValues, key: string, fallback = false): boolean {
  const configured = value(values, key);
  if (!configured) return fallback;
  return configured.toLowerCase() === "yes" || configured.toLowerCase() === "true" || configured === "1";
}

function valuesForSingle(values: ConfigValues, key: string, next: string): ConfigValues {
  const copied = cloneValues(values);
  if (next.trim()) copied[key] = [next];
  else delete copied[key];
  return copied;
}

function valuesForMany(values: ConfigValues, key: string, next: string[]): ConfigValues {
  const copied = cloneValues(values);
  if (next.length) copied[key] = next;
  else delete copied[key];
  return copied;
}

function numberValue(values: ConfigValues, key: string, fallback: number): number {
  const parsed = Number.parseInt(value(values, key), 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function sizeMbValue(values: ConfigValues, key: string): number {
  const raw = value(values, key).trim();
  if (!raw) return 0;
  if (/^\d+$/.test(raw)) return Number(raw);
  const match = /^(\d+)\s*([KMG])$/i.exec(raw);
  if (!match) return 0;
  const multiplier = match[2].toUpperCase() === "G" ? 1024 : match[2].toUpperCase() === "M" ? 1 : 1 / 1024;
  return Math.ceil(Number(match[1]) * multiplier);
}

function fieldId(key: string): string {
  return `config-${key.replaceAll(/[^a-zA-Z0-9]+/g, "-").toLowerCase()}`;
}

function ConfigLocation({
  label,
  kind,
  document,
  onDetect,
  onBrowse,
  onAuthorize,
}: {
  label: string;
  kind: ConfigKind;
  document: ConfigDocument | null;
  onDetect: (kind: ConfigKind) => Promise<void>;
  onBrowse: (kind: ConfigKind) => Promise<void>;
  onAuthorize: (kind: ConfigKind) => Promise<void>;
}) {
  const description = document?.path || _("No configuration file selected");
  return <section className="preference-section form-section">
    <div className="setting-row config-path-row">
      <div className="row-copy">
        <h3 className="section-heading">{label}</h3>
        <p className="muted monospace">{description}</p>
        {document?.error && <p className="warning">{document.error}</p>}
        {document && !document.readable && !document.error && <p className="warning">{_("The file is not currently readable.")}</p>}
      </div>
      <div className="toolbar actions">
        <button className="button" type="button" onClick={() => void onDetect(kind)}>{_("Detect")}</button>
        <button className="button" type="button" onClick={() => void onBrowse(kind)}>{_("Browse")}</button>
        {document?.path && <button className="button" type="button" onClick={() => void onAuthorize(kind)}>{_("Authorize read")}</button>}
      </div>
    </div>
    <p className="muted">{_(
      // Translators: Authorize read is a button label; use its translation.
      "Selecting a file keeps the path in this pending proposal, which is validated and saved automatically when you leave this section. Authorization is requested only when you explicitly choose Authorize read.",
    )}</p>
  </section>;
}

/**
 * Shown instead of editable controls when the host system owns the file. On
 * NixOS, services.clamav writes /etc/clamav and the next rebuild would undo
 * any change made here.
 */
function ManagedConfigNotice({ document, option }: { document: ConfigDocument | null; option: string }) {
  if (document?.managedBy !== "nixos") return null;
  return <section className="preference-section form-section managed-config-notice" role="note">
    <h3 className="section-heading">{_("Managed by NixOS")}</h3>
    <p>{formatCodeTerms(_(
      // Translators: Keep NixOS and {option} unchanged; {option} is a NixOS option name.
      "NixOS creates this file from {option}. Change the setting there and rebuild the system. ClamUI shows the current values read-only.",
      { option },
    ), [option])}</p>
  </section>;
}

function TextField({ label, field, value: currentValue, onChange, type = "text", placeholder }: {
  label: string;
  field: string;
  value: string;
  onChange: (next: string) => void;
  type?: "text" | "password" | "url" | "time";
  placeholder?: string;
}) {
  const id = fieldId(field);
  return <label className="field field-control" htmlFor={id}>
    <span>{label}</span>
    <input id={id} type={type} value={currentValue} placeholder={placeholder} onChange={(event) => onChange(event.target.value)} />
  </label>;
}

function NumberField({ label, field, value: currentValue, min, max, onChange, note }: {
  label: string;
  field: string;
  value: number;
  min: number;
  max: number;
  onChange: (next: number) => void;
  note?: string;
}) {
  const id = fieldId(field);
  return <label className="field field-control" htmlFor={id}>
    <span>{label}</span>
    <NumberStepper id={id} min={min} max={max} step="1" value={currentValue} onChange={(event) => onChange(Number(event.target.value))} />
    {note && <small className="muted">{note}</small>}
  </label>;
}

/**
 * Wrap exact literal technical terms (e.g. kernel API names kept untranslated
 * in gettext catalogs) in `<code className="monospace">` elements without
 * requiring HTML markup in translatable strings.
 */
function formatCodeTerms(text: string, terms: readonly string[]): ReactNode {
  if (terms.length === 0) return text;
  const escaped = terms.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const parts = text.split(new RegExp(`(${escaped.join("|")})`, "g"));
  return parts.map((part, index) => (
    terms.includes(part) ? <code key={index} className="monospace">{part}</code> : part
  ));
}

function BooleanField({ label, field, checked, onChange, note }: {
  label: string;
  field: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  note?: ReactNode;
}) {
  const id = fieldId(field);
  return <label className="preference-row setting-row switch-control" htmlFor={id}>
    <span className="row-copy"><strong>{label}</strong>{note && <small className="muted">{note}</small>}</span>
    <input id={id} type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
  </label>;
}


function StringListField({ label, field, values, onChange, placeholder }: {
  label: string;
  field: string;
  values: string[];
  onChange: (next: string[]) => void;
  placeholder: string;
}) {
  const [draft, setDraft] = useState("");
  const [dragging, setDragging] = useState<string | null>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const id = fieldId(field);
  const add = () => {
    const candidates = parseListDraft(draft);
    if (candidates.length === 0) return;
    onChange(addNewestFirst(values, candidates));
    setDraft("");
  };
  const move = (from: number, to: number) => {
    const next = moveEntry(values, from, to);
    if (next !== values) onChange(next);
  };
  const dragTo = (clientY: number) => {
    if (dragging === null || !listRef.current) return;
    const from = values.indexOf(dragging);
    const rows = Array.from(listRef.current.children);
    let to = rows.findIndex((row) => clientY < row.getBoundingClientRect().bottom);
    if (to < 0) to = rows.length - 1;
    move(from, to);
  };
  return <div className="form-grid string-list-field">
    <label className="field field-control" htmlFor={id}>{label}</label>
    <div className="inline-form">
      <input id={id} value={draft} placeholder={placeholder} onChange={(event) => setDraft(event.target.value)} onKeyDown={(event) => {
        if (event.key === "Enter") {
          event.preventDefault();
          add();
        }
      }} />
      <button className="button" type="button" onClick={add}>{_("Add")}</button>
    </div>
    {values.length > 0 && <ul className="table string-list" ref={listRef}>
      {values.map((item, index) => <li className={`row setting-row string-list-row${dragging === item ? " dragging" : ""}`} key={item}>
        <button
          className="button icon-button drag-handle"
          type="button"
          title={_("Drag to reorder")}
          aria-label={_("Drag to reorder")}
          onPointerDown={(event) => {
            if (event.button !== 0) return;
            event.preventDefault();
            event.currentTarget.setPointerCapture(event.pointerId);
            setDragging(item);
          }}
          onPointerMove={(event) => dragTo(event.clientY)}
          onPointerUp={() => setDragging(null)}
          onPointerCancel={() => setDragging(null)}
          onLostPointerCapture={() => setDragging(null)}
          onKeyDown={(event) => {
            if (event.key === "ArrowUp" || event.key === "ArrowDown") {
              event.preventDefault();
              move(index, index + (event.key === "ArrowUp" ? -1 : 1));
            }
          }}
        ><Icon name="grip" className="grip-icon" /></button>
        <code className="monospace">{item}</code>
        <div className="actions string-list-actions">
          <button className="button icon-button" type="button" title={_("Move up")} aria-label={_("Move up")} disabled={index === 0} onClick={() => move(index, index - 1)}><Icon name="chevron-up" /></button>
          <button className="button icon-button" type="button" title={_("Move down")} aria-label={_("Move down")} disabled={index === values.length - 1} onClick={() => move(index, index + 1)}><Icon name="chevron-down" /></button>
          <button className="button danger" type="button" onClick={() => onChange(values.filter((valueItem) => valueItem !== item))}>{_("Remove")}</button>
        </div>
      </li>)}
    </ul>}
  </div>;
}

function parseCustomUrls(raw: string): string[] {
  const allowedSchemes = ["http://", "https://", "ftp://", "ftps://", "file://"];
  const parsed: string[] = [];
  for (const line of raw.split("\n")) {
    let candidate = line.trim();
    if (!candidate || candidate.startsWith("#")) continue;
    if (candidate.toLowerCase().startsWith("databasecustomurl")) {
      candidate = candidate.slice("DatabaseCustomURL".length).trim();
    }
    if (allowedSchemes.some((scheme) => candidate.toLowerCase().startsWith(scheme))) {
      parsed.push(candidate);
    }
  }
  return parsed;
}

const NO_CUSTOM_URLS: string[] = [];

function CustomUrlListField({ values, onChange, failedSourceFingerprint }: {
  values: string[];
  onChange: (next: string[]) => void;
  failedSourceFingerprint?: string;
}) {
  const urlId = useId();
  const [draft, setDraft] = useState("");
  const [failedSource, setFailedSource] = useState<{ fingerprint: string; url: string }>();
  const failedSourceMark = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!failedSourceFingerprint || !globalThis.crypto?.subtle) return;
    let active = true;
    const encoder = new TextEncoder();
    void Promise.all(values.map(async (url) => {
      const source = freshclamStringValue(url);
      if (source === undefined) return undefined;
      const hash = await crypto.subtle.digest("SHA-256", encoder.encode(source));
      const fingerprint = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
      return fingerprint === failedSourceFingerprint ? { fingerprint, url } : undefined;
    })).then((sources) => {
      if (active) setFailedSource(sources.find((source) => source !== undefined));
    }).catch(() => undefined);
    return () => { active = false; };
  }, [failedSourceFingerprint, values]);

  useEffect(() => {
    failedSourceMark.current?.scrollIntoView({ block: "nearest" });
  }, [failedSource]);

  const add = () => {
    const candidates = parseCustomUrls(draft);
    if (candidates.length === 0) {
      notify(
        _(
          // Translators: Keep the URI schemes unchanged.
          "Enter an http, https, ftp, ftps, or file URL.",
        ),
        "warning",
      );
      return;
    }
    onChange([...values, ...candidates.filter((candidate) => !values.includes(candidate))]);
    setDraft("");
  };
  return <div className="signature-url-editor">
    {values.length > 0 && <ul className="signature-url-list" aria-label={_("Custom Signature Databases")}>
      {values.map((item, index) => <li className="signature-url-row" key={item}>
        <code id={`${urlId}-${index}`} className="monospace signature-url-value">{
          failedSource?.fingerprint === failedSourceFingerprint && failedSource?.url === item ? <mark ref={failedSourceMark}>{item}</mark> : item
        }</code>
        <button className="button signature-url-remove" type="button" aria-describedby={`${urlId}-${index}`} onClick={() => onChange(values.filter((valueItem) => valueItem !== item))}><Icon name="trash" />{_("Remove")}</button>
      </li>)}
    </ul>}
    <div className="signature-url-composer">
      <label className="field field-control" htmlFor="config-databasecustomurl">{_("Add URLs")}</label>
      <textarea className="signature-url-input" id="config-databasecustomurl" value={draft} rows={3} placeholder={"DatabaseCustomURL https://example.invalid/signatures.ndb"} aria-describedby="signature-url-help" onChange={(event) => setDraft(event.target.value)} />
      <div className="signature-url-footer">
        <p id="signature-url-help" className="muted signature-note">{_(
          // Translators: Keep the URI schemes unchanged.
          "Supported URL schemes: http, https, ftp, ftps, and file. Paste each provider URL as a separate entry.",
        )}</p>
        <button className="button primary" type="button" onClick={add}><Icon name="plus" />{_("Add")}</button>
      </div>
    </div>
  </div>;
}

export type ConfigPreferencesHandle = { flush: (mode: "direct" | "full") => Promise<void> };

export type ConfigPreferencesProps = {
  section: string;
  failedSourceFingerprint?: string;
  onDirtyChange?: (dirty: boolean) => void;
  onBusyChange?: (busy: boolean) => void;
  onReportChange?: (report: SaveReport, manualConfigurations: readonly ManualConfiguration[]) => void;
};

const ConfigPreferences = forwardRef<ConfigPreferencesHandle, ConfigPreferencesProps>(function ConfigPreferences({ section, failedSourceFingerprint, onDirtyChange, onBusyChange, onReportChange }, ref) {
  const { clear: clearConfigurationRecovery, helperFailed } = useConfigurationRecovery();
  const [freshclam, setFreshclam] = useState<ConfigDocument | null>(null);
  const [clamd, setClamd] = useState<ConfigDocument | null>(null);
  const [scanner, setScanner] = useState<ScannerStatus | null>(null);
  const [backend, setBackend] = useState<ScannerStatus["configured_backend"]>("auto");
  const [schedule, setSchedule] = useState<Schedule>(defaultSchedule);
  const [scheduleBaseline, setScheduleBaseline] = useState<Schedule>(defaultSchedule);
  const [report, setReport] = useState<SaveReport>(null);
  const [manualConfigurations, setManualConfigurations] = useState<readonly ManualConfiguration[]>([]);
  const [configLoadCount, setConfigLoadCount] = useState(0);
  const [busy, setBusy] = useState(false);
  const loadRequests = useRef<Record<ConfigKind, number>>({ freshclam: 0, clamd: 0 });
  const persistedConfigPaths = useRef<Record<ConfigKind, string>>({ freshclam: "", clamd: "" });
  const contextVersion = useRef(0);
  const saveAttempt = useRef(0);
  const clearRecovery = useCallback(() => {
    setManualConfigurations([]);
    clearConfigurationRecovery();
  }, [clearConfigurationRecovery]);
  const changeConfigContext = useCallback(() => {
    contextVersion.current += 1;
    saveAttempt.current += 1;
    clearRecovery();
  }, [clearRecovery]);
  const loadConfig = useCallback(async (kind: ConfigKind, path?: string, baselinePath?: string) => {
    const requestId = ++loadRequests.current[kind];
    setConfigLoadCount((count) => count + 1);
    try {
      const loaded = await request<LoadResult>("config.load", path ? { kind, path } : { kind });
      if (requestId !== loadRequests.current[kind]) {
        return;
      }
      const loadedPath = loaded.path ?? path ?? "";
      const loadedBaselinePath = baselinePath ?? loadedPath;
      if (!persistedConfigPaths.current[kind]) {
        persistedConfigPaths.current[kind] = loadedBaselinePath;
      }
      const next: ConfigDocument = {
        kind,
        path: loadedPath,
        baselinePath: persistedConfigPaths.current[kind],
        values: cloneValues(loaded.values ?? EMPTY_VALUES),
        baseline: cloneValues(loaded.values ?? EMPTY_VALUES),
        needsSizeUnitMigration: loaded.needs_size_unit_migration === true,
        readable: loaded.readable ?? false,
        error: loaded.error,
        ...(loaded.managed_by === "nixos" ? { managedBy: "nixos" as const } : {}),
      };
      changeConfigContext();
      if (kind === "freshclam") setFreshclam(next);
      else setClamd(next);
    } finally {
      setConfigLoadCount((count) => count - 1);
    }
  }, [changeConfigContext]);

  const refreshScanner = useCallback(async () => {
    try {
      const status = await request<ScannerStatus>("scanner.status");
      setScanner(status);
      setBackend(status.configured_backend);
    } catch (error) {
      notify(errorMessage(error), "error");
    }
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        await Promise.all([loadConfig("freshclam"), loadConfig("clamd"), refreshScanner()]);
        const settings = await request<Record<string, unknown>>("settings.get");
        const next = {
          scheduled_scans_enabled: settings.scheduled_scans_enabled === true,
          schedule_frequency: FREQUENCIES.includes(settings.schedule_frequency as Schedule["schedule_frequency"])
            ? settings.schedule_frequency as Schedule["schedule_frequency"] : "weekly",
          schedule_time: typeof settings.schedule_time === "string" ? settings.schedule_time : "02:00",
          schedule_targets: Array.isArray(settings.schedule_targets) ? settings.schedule_targets.filter((item): item is string => typeof item === "string") : [],
          schedule_skip_on_battery: settings.schedule_skip_on_battery !== false,
          schedule_auto_quarantine: settings.schedule_auto_quarantine === true,
          schedule_day_of_week: typeof settings.schedule_day_of_week === "number" ? settings.schedule_day_of_week : 0,
          schedule_day_of_month: typeof settings.schedule_day_of_month === "number" ? settings.schedule_day_of_month : 1,
        } satisfies Schedule;
        setSchedule(next);
        setScheduleBaseline(next);
      } catch (error) {
        notify(errorMessage(error), "error");
      }
    })();
  }, [loadConfig, refreshScanner]);

  const selectConfig = useCallback(async (kind: ConfigKind, path: string) => {
    const existing = kind === "freshclam" ? freshclam : clamd;
    changeConfigContext();
    await loadConfig(kind, path, existing?.baselinePath ?? "");
    notify(_("Configuration file selection is saved automatically when you leave this section."), "info");
  }, [changeConfigContext, clamd, freshclam, loadConfig]);

  const detectConfig = useCallback(async (kind: ConfigKind) => {
    try {
      const detected = await request<DetectResult>("config.detect", { kind });
      if (!detected.path || !detected.exists) {
        notify(detected.error || _("No configuration file was found."), "warning");
        return;
      }
      await selectConfig(kind, detected.path);
    } catch (error) {
      notify(errorMessage(error), "error");
    }
  }, [selectConfig]);

  const browseConfig = useCallback(async (kind: ConfigKind) => {
    try {
      const [path] = await openPaths({ multiple: false });
      if (!path) return;
      if (!path.endsWith(".conf")) {
        notify(_("Select a .conf configuration file."), "warning");
        return;
      }
      await selectConfig(kind, path);
    } catch (error) {
      notify(errorMessage(error), "error");
    }
  }, [selectConfig]);

  const authorizeRead = useCallback(async (kind: ConfigKind) => {
    const document = kind === "freshclam" ? freshclam : clamd;
    if (!document?.path) return;
    changeConfigContext();
    const requestId = ++loadRequests.current[kind];
    setConfigLoadCount((count) => count + 1);
    try {
      const loaded = await request<LoadResult>("config.read_authorized", { path: document.path });
      if (requestId !== loadRequests.current[kind]) {
        return;
      }
      if (!persistedConfigPaths.current[kind]) {
        persistedConfigPaths.current[kind] = document.baselinePath;
      }
      const dirty = isConfigDirty(document);
      const next = mergeAuthorizedConfig(document, loaded, persistedConfigPaths.current[kind]);
      changeConfigContext();
      if (kind === "freshclam") setFreshclam(next);
      else setClamd(next);
      notify(
        dirty
          ? _(
            // Translators: Save is the button label in the Preferences header; use its translation.
            "Configuration authorized. Your unsaved changes were kept; use Save to persist them.",
          )
          : _("Configuration loaded with administrator authorization."),
        "success",
      );
    } catch (error) {
      if (requestId === loadRequests.current[kind]) {
        notify(errorMessage(error), "error");
      }
    } finally {
      setConfigLoadCount((count) => count - 1);
    }
  }, [changeConfigContext, clamd, freshclam]);

  const updateConfig = useCallback((kind: ConfigKind, updater: (values: ConfigValues) => ConfigValues) => {
    const setDocument = kind === "freshclam" ? setFreshclam : setClamd;
    setDocument((current) => current ? { ...current, values: updater(current.values) } : current);
  }, []);

  const addSuggestedUrls = () => {
    updateConfig("freshclam", (values) => valuesForMany(
      values,
      "DatabaseCustomURL",
      [...(values.DatabaseCustomURL ?? []), ...SUGGESTED_SIGNATURE_URLS.filter((url) => !values.DatabaseCustomURL?.includes(url))],
    ));
  };

  const openReference = async (url: string) => {
    try {
      await openExternal(url);
    } catch (error) {
      notify(`${_("Could not open link")}: ${errorMessage(error)}`, "error");
    }
  };

  const saveBackend = useCallback(async (next: ScannerStatus["configured_backend"]) => {
    const previous = backend;
    setBackend(next);
    try {
      await request("settings.update", { scan_backend: next });
      await refreshScanner();
      notify(_("Scan backend saved."), "success");
    } catch (error) {
      setBackend(previous);
      notify(errorMessage(error), "error");
    }
  }, [backend, refreshScanner]);

  /**
   * Flushes pending edits. "direct" (triggered automatically when the user
   * leaves a settings section) only ever writes documents the backend
   * confirms are user-writable, so it can never trigger a pkexec/polkit
   * authorization prompt. Anything that would need elevation stays dirty and
   * is deferred to a "full" flush, which batches every remaining change into
   * a single `config.apply` call (and therefore at most one authorization
   * prompt) — triggered only by the explicit header Save button or by
   * leaving/closing the Preferences page entirely.
   */
  const flush = useCallback(async (mode: "direct" | "full") => {
    if (configLoadCount > 0) {
      return;
    }
    const attempt = ++saveAttempt.current;
    const saveContext = contextVersion.current;
    const isCurrentAttempt = (): boolean => attempt === saveAttempt.current && saveContext === contextVersion.current;
    const freshclamSnapshot = freshclam && {
      ...freshclam,
      values: cloneValues(freshclam.values),
      baseline: cloneValues(freshclam.baseline),
    };
    const clamdSnapshot = clamd && {
      ...clamd,
      values: cloneValues(clamd.values),
      baseline: cloneValues(clamd.baseline),
    };
    const scheduleSnapshot = { ...schedule, schedule_targets: [...schedule.schedule_targets] };
    const allProposals = pendingProposals([freshclamSnapshot, clamdSnapshot]);
    let changedConfigs: ConfigProposal[];
    if (mode === "direct") {
      const needsElevation = new Map<string, boolean>();
      for (const proposal of allProposals) {
        if (needsElevation.has(proposal.path)) continue;
        try {
          const probe = await request<{ needs_elevation: boolean }>("config.needs_elevation", { path: proposal.path });
          needsElevation.set(proposal.path, probe.needs_elevation);
        } catch {
          // If the probe itself fails, err on the side of deferring to a full,
          // explicit flush rather than risking a surprise authorization prompt.
          needsElevation.set(proposal.path, true);
        }
      }
      if (!isCurrentAttempt()) {
        return;
      }
      changedConfigs = partitionByElevation(allProposals, needsElevation).direct;
    } else {
      changedConfigs = allProposals;
    }
    const scheduleChanged = !schedulesEqual(scheduleSnapshot, scheduleBaseline);
    if (changedConfigs.length === 0 && !scheduleChanged) {
      return;
    }
    clearRecovery();
    const unselected = changedConfigs.find((proposal) => !proposal.path);
    if (unselected) {
      setReport({ tone: "error", message: _("Choose a configuration file before applying its changes.") });
      return;
    }
    const checkedConfigs = contentProposals(changedConfigs, [freshclamSnapshot, clamdSnapshot]);
    const clamdIncluded = checkedConfigs.some((proposal) => proposal.kind === "clamd");
    if (clamdIncluded) {
      const onAccessIncluded = (clamdSnapshot?.values.OnAccessIncludePath?.length ?? 0) > 0;
      const hasLoopPrevention = Boolean(
        value(clamdSnapshot?.values ?? EMPTY_VALUES, "OnAccessExcludeUname").trim()
        || value(clamdSnapshot?.values ?? EMPTY_VALUES, "OnAccessExcludeUID").trim()
        || enabled(clamdSnapshot?.values ?? EMPTY_VALUES, "OnAccessExcludeRootUID"),
      );
      if (onAccessIncluded && !hasLoopPrevention) {
        setReport({ tone: "error", message: _("On-Access scanning requires an excluded username, UID, or root user to prevent scan loops.") });
        return;
      }
    }

    setBusy(true);
    try {
      for (const config of checkedConfigs) {
        const validation = await request<{ valid: boolean; errors: string[] }>("config.validate", { kind: config.kind, values: config.values });
        if (!isCurrentAttempt()) {
          return;
        }
        if (!validation.valid) {
          const technicalDetails = validation.errors.join("\n");
          const message = _("Configuration validation failed.");
          setReport({ tone: "error", message, ...(technicalDetails ? { technicalDetails } : {}) });
          return;
        }
      }

      const result = await request<ApplyResult>("config.apply", {
        configs: changedConfigs,
        ...(scheduleChanged ? { schedule: scheduleSnapshot } : {}),
      });
      const written = new Set((result.configs ?? []).filter((config) => config.written).map((config) => config.kind));
      const persisted = new Set((result.configs ?? [])
        .filter((config) => config.changed && config.written)
        .map((config) => config.kind));
      const durablePathKeys = new Set(result.config_paths?.durable_keys ?? []);
      const freshclamPathDurable = durablePathKeys.has("freshclam_conf_path");
      const clamdPathDurable = durablePathKeys.has("clamd_conf_path");
      if (freshclamPathDurable && freshclamSnapshot) {
        persistedConfigPaths.current.freshclam = freshclamSnapshot.path;
      }
      if (clamdPathDurable && clamdSnapshot) {
        persistedConfigPaths.current.clamd = clamdSnapshot.path;
      }
      if (freshclamSnapshot && (written.has("freshclam") || freshclamPathDurable)) {
        setFreshclam((current) => {
          if (!current) return current;
          const wroteCurrentDocument = written.has("freshclam") && current.path === freshclamSnapshot.path;
          return {
            ...current,
            baselinePath: freshclamPathDurable ? freshclamSnapshot.path : current.baselinePath,
            baseline: wroteCurrentDocument ? cloneValues(freshclamSnapshot.values) : current.baseline,
          };
        });
      }
      if (clamdSnapshot && (written.has("clamd") || clamdPathDurable)) {
        setClamd((current) => {
          if (!current) return current;
          const wroteCurrentDocument = written.has("clamd") && current.path === clamdSnapshot.path;
          const persistedCurrentDocument = persisted.has("clamd") && current.path === clamdSnapshot.path;
          return {
            ...current,
            baselinePath: clamdPathDurable ? clamdSnapshot.path : current.baselinePath,
            baseline: wroteCurrentDocument ? cloneValues(clamdSnapshot.values) : current.baseline,
            needsSizeUnitMigration: persistedCurrentDocument ? false : current.needsSizeUnitMigration,
          };
        });
      }
      const scheduleWritten = result.schedule?.written === true || result.schedule?.success === true
        || (result.durable_groups ?? []).some((group) => group === "scheduled_preferences" || group === "schedule");
      if (scheduleChanged && scheduleWritten) setScheduleBaseline(scheduleSnapshot);
      if (!isCurrentAttempt()) {
        return;
      }

      const tone: ReportTone = result.status === "partially_applied" ? "warning" : result.status === "failed" ? "error" : "success";
      const diagnostics = [
        ...(result.failures ?? []).map((failure) => ({
          context: `${failure.group}${failure.path ? ` (${failure.path})` : ""}`,
          rawError: failure.message,
        })),
        ...(result.configs ?? [])
          .filter((config): config is typeof config & { error: string } => Boolean(config.error))
          .map((config) => ({ context: config.path, rawError: config.error })),
        ...(result.schedule?.error ? [{ context: "schedule", rawError: result.schedule.error }] : []),
      ];
      const technicalDetails = diagnostics
        .map(({ context, rawError }) => `${context}: ${rawError}`)
        .filter((failure, index, allFailures) => allFailures.indexOf(failure) === index)
        .join("\n");
      const hasUnconfirmedConfiguration = (result.configs ?? []).some((config) => config.changed && !config.written);
      const recoveryConfigurations = hasUnconfirmedConfiguration ? result.manual_configurations : [];
      if (tone === "success") {
        // Edits are durably saved: clear any earlier sticky error and show a
        // brief, auto-dismissing confirmation instead of a lingering banner.
        setManualConfigurations([]);
        setReport(null);
        notify(mode === "full" ? _("All settings saved.") : _("Changes saved."), "success");
      } else {
        // A failed or partially failed privileged apply must never silently
        // drop the user's edits: keep them pending (the baseline updates
        // above only applied to documents the backend actually wrote) and
        // surface a persistent, non-dismissing error instead of a toast.
        const message = _("Some changes could not be applied.");
        setManualConfigurations(recoveryConfigurations);
        setReport({ tone, message, ...(technicalDetails ? { technicalDetails } : {}) });
        const helperFailure = await recheckHelperAfterSave(
          result.privileged_write_failed === true,
          diagnostics.map(({ rawError }) => rawError),
          () => request("privileged.status"),
        );
        if (isCurrentAttempt() && helperFailure) {
          helperFailed(helperFailure, recoveryConfigurations);
        }
      }
    } catch (error) {
      if (!isCurrentAttempt()) {
        return;
      }
      const technicalDetails = errorMessage(error);
      setReport({ tone: "error", message: _("Some changes could not be applied."), technicalDetails });
    } finally {
      setBusy(false);
    }
  }, [clamd, clearRecovery, configLoadCount, freshclam, helperFailed, schedule, scheduleBaseline]);

  useImperativeHandle(ref, () => ({ flush }), [flush]);

  useEffect(() => {
    onBusyChange?.(busy);
  }, [busy, onBusyChange]);

  useEffect(() => {
    onReportChange?.(report, manualConfigurations);
  }, [report, manualConfigurations, onReportChange]);

  useEffect(() => {
    const scheduleSnapshot = { ...schedule, schedule_targets: [...schedule.schedule_targets] };
    const dirty = isDocumentPending(freshclam) || isDocumentPending(clamd) || !schedulesEqual(scheduleSnapshot, scheduleBaseline);
    onDirtyChange?.(dirty);
  }, [freshclam, clamd, schedule, scheduleBaseline, onDirtyChange]);

  const scannerSummary = useMemo(() => {
    if (!scanner) return _("Checking scanner status…");
    return scanner.daemon_status.connected
      ? _("Daemon connected")
      : scanner.daemon_status.message || (scanner.available ? _("Scanner available") : _("Scanner unavailable"));
  }, [scanner]);

  const freshclamValues = freshclam?.values ?? EMPTY_VALUES;
  const freshclamManaged = freshclam?.managedBy === "nixos";
  const clamdManaged = clamd?.managedBy === "nixos";
  const clamdValues = clamd?.values ?? EMPTY_VALUES;
  const setFreshclamField = (key: string, next: string) => updateConfig("freshclam", (values) => valuesForSingle(values, key, next));
  const setClamdField = (key: string, next: string) => updateConfig("clamd", (values) => valuesForSingle(values, key, next));
  const setClamdMany = (key: string, next: string[]) => updateConfig("clamd", (values) => valuesForMany(values, key, next));

  const fileTypeLabels: Record<(typeof FILE_TYPE_FIELDS)[number], string> = {
    ScanPE: _("Scan PE Files"),
    ScanELF: _("Scan ELF Files"),
    ScanOLE2: _("Scan OLE2 Files"),
    ScanPDF: _("Scan PDF Files"),
    ScanHTML: _("Scan HTML Files"),
    ScanArchive: _("Scan Archive Files"),
  };


  return <div className="settings-preferences">
    {section === "database" && <>
      <h2 className="section-heading">{_("Database Updates")}</h2>
      <ConfigLocation label={_(
        // Translators: Keep freshclam.conf unchanged; it is a configuration file name.
        "freshclam.conf",
      )} kind="freshclam" document={freshclam} onDetect={detectConfig} onBrowse={browseConfig} onAuthorize={authorizeRead} />
      <ManagedConfigNotice document={freshclam} option="services.clamav.updater.settings" />
      <fieldset className="config-fieldset" disabled={freshclamManaged}>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Paths")}</h3>
        <TextField label={_("Database Directory")} field="DatabaseDirectory" value={value(freshclamValues, "DatabaseDirectory")} onChange={(next) => setFreshclamField("DatabaseDirectory", next)} />
        <TextField label={_("Update Log File")} field="UpdateLogFile" value={value(freshclamValues, "UpdateLogFile")} onChange={(next) => setFreshclamField("UpdateLogFile", next)} />
        <TextField label={_("PID File")} field="PidFile" value={value(freshclamValues, "PidFile")} onChange={(next) => setFreshclamField("PidFile", next)} />
        <TextField label={_("Notify ClamD Config")} field="NotifyClamd" value={value(freshclamValues, "NotifyClamd")} onChange={(next) => setFreshclamField("NotifyClamd", next)} />
        <BooleanField label={_("Log timestamps")} field="LogTime" checked={enabled(freshclamValues, "LogTime")} onChange={(next) => setFreshclamField("LogTime", next ? "yes" : "no")} />
        <BooleanField label={_("Verbose logging")} field="freshclam-LogVerbose" checked={enabled(freshclamValues, "LogVerbose")} onChange={(next) => setFreshclamField("LogVerbose", next ? "yes" : "no")} />
        <BooleanField label={_("Syslog logging")} field="freshclam-LogSyslog" checked={enabled(freshclamValues, "LogSyslog")} onChange={(next) => setFreshclamField("LogSyslog", next ? "yes" : "no")} />
      </section>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Update Behavior")}</h3>
        <NumberField label={_("Checks per day")} field="Checks" value={numberValue(freshclamValues, "Checks", 0)} min={0} max={50} note={_("0 disables automatic checks.")} onChange={(next) => setFreshclamField("Checks", String(next))} />
        <TextField label={_("Database Mirror")} field="DatabaseMirror" value={value(freshclamValues, "DatabaseMirror")} onChange={(next) => setFreshclamField("DatabaseMirror", next)} />
      </section>
      <section className="preference-section form-section signature-databases" aria-labelledby="signature-databases-title">
        <div className="signature-section-heading">
          <h3 id="signature-databases-title" className="section-heading">{_("Custom Signature Databases")}</h3>
          <button className="button" type="button" aria-describedby="signature-suggestions-note" onClick={addSuggestedUrls}><Icon name="plus" />{_("Suggested")}</button>
        </div>
        <p id="signature-suggestions-note" className="muted signature-note">{_(
          // Translators: Suggested is a button label; use its translation. Keep InterServer unchanged.
          "Suggested adds three InterServer databases to this draft. They are saved automatically when you leave this section.",
        )}</p>
        <CustomUrlListField failedSourceFingerprint={failedSourceFingerprint} values={freshclamValues.DatabaseCustomURL ?? NO_CUSTOM_URLS} onChange={(next) => updateConfig("freshclam", (values) => valuesForMany(values, "DatabaseCustomURL", next))} />
      </section>
      </fieldset>
      <section className="preference-section form-section signature-providers" aria-labelledby="signature-providers-title">
        <h3 id="signature-providers-title" className="section-heading">{_("Signature Providers")}</h3>
        <ul className="signature-provider-list">
          <li className="signature-provider-row"><span className="row-copy signature-provider-copy"><strong id="signature-provider-securiteinfo">SecuriteInfo</strong><small className="muted">{_("Registration is required; URLs include your personal API key.")}</small></span><button className="button signature-provider-action" type="button" aria-describedby="signature-provider-securiteinfo" onClick={() => void openReference("https://www.securiteinfo.com/")}>{_("Open provider")}<Icon name="external-link" /></button></li>
          <li className="signature-provider-row"><span className="row-copy signature-provider-copy"><strong id="signature-provider-sanesecurity">SaneSecurity</strong><small className="muted">{_(
            // Translators: Keep fangfrisch and clamav-unofficial-sigs unchanged; they are tool names.
            "Use fangfrisch or clamav-unofficial-sigs; it is not a direct custom URL provider.",
          )}</small></span><button className="button signature-provider-action" type="button" aria-describedby="signature-provider-sanesecurity" onClick={() => void openReference("https://sanesecurity.com/")}>{_("Open provider")}<Icon name="external-link" /></button></li>
          <li className="signature-provider-row"><span className="row-copy signature-provider-copy"><strong id="signature-provider-interserver">InterServer</strong><small className="muted">{_("Community hash, web-shell, and general malware signature databases.")}</small></span><button className="button signature-provider-action" type="button" aria-describedby="signature-provider-interserver" onClick={() => void openReference("http://sigs.interserver.net/")}>{_("Open provider")}<Icon name="external-link" /></button></li>
        </ul>
      </section>
      <fieldset className="config-fieldset" disabled={freshclamManaged}>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Proxy Settings")}</h3>
        <TextField label={_("Proxy Server")} field="HTTPProxyServer" value={value(freshclamValues, "HTTPProxyServer")} onChange={(next) => setFreshclamField("HTTPProxyServer", next)} />
        <NumberField label={_("Proxy Port")} field="HTTPProxyPort" value={numberValue(freshclamValues, "HTTPProxyPort", 0)} min={0} max={65535} note={_("0 disables the proxy port.")} onChange={(next) => setFreshclamField("HTTPProxyPort", String(next))} />
        <TextField label={_("Proxy Username")} field="HTTPProxyUsername" value={value(freshclamValues, "HTTPProxyUsername")} onChange={(next) => setFreshclamField("HTTPProxyUsername", next)} />
        <TextField label={_("Proxy Password")} field="HTTPProxyPassword" type="password" value={value(freshclamValues, "HTTPProxyPassword")} onChange={(next) => setFreshclamField("HTTPProxyPassword", next)} />
      </section>
      </fieldset>
    </>}

    {section === "scanner" && <>
      <h2 className="section-heading">{_("Scanner Settings")}</h2>
      <section className="preference-section form-section">
        <label className="field field-control" htmlFor="config-scan-backend"><span>{_("Scan Backend")}</span><select id="config-scan-backend" value={backend} onChange={(event) => void saveBackend(event.target.value as ScannerStatus["configured_backend"])}><option value="auto">{_("Auto (prefer daemon)")}</option><option value="daemon">{_(
          // Translators: Keep clamd unchanged; it is the daemon command and service name.
          "ClamAV Daemon (clamd)",
        )}</option><option value="clamscan">{_(
          // Translators: Keep clamscan unchanged; it is the scanner command name.
          "Standalone Scanner (clamscan)",
        )}</option></select></label>
        <div className="setting-row"><span className="row-copy"><strong>{_("Daemon Status")}</strong><small className="muted">{scannerSummary}</small></span><button className="button" type="button" onClick={() => void refreshScanner()}>{_("Refresh Status")}</button></div>
        <button className="button" type="button" onClick={() => void openReference("https://clamui.com/docs/reference/scan-backends/")}>{_("Documentation")}</button>
      </section>
      <ConfigLocation label={_(
        // Translators: Keep clamd.conf unchanged; it is a configuration file name.
        "clamd.conf",
      )} kind="clamd" document={clamd} onDetect={detectConfig} onBrowse={browseConfig} onAuthorize={authorizeRead} />
      <ManagedConfigNotice document={clamd} option="services.clamav.daemon.settings" />
      <fieldset className="config-fieldset" disabled={clamdManaged}>
      <section className="preference-section form-section"><h3 className="section-heading">{_("File Type Scanning")}</h3>
        {FILE_TYPE_FIELDS.map((key) => <BooleanField key={key} label={fileTypeLabels[key]} field={key} checked={enabled(clamdValues, key, true)} onChange={(next) => setClamdField(key, next ? "yes" : "no")} />)}
      </section>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Performance and Limits")}</h3>
        <NumberField label={_("Max File Size (MB)")} field="MaxFileSize" value={sizeMbValue(clamdValues, "MaxFileSize")} min={0} max={4000} note={_("0 means unlimited.")} onChange={(next) => setClamdField("MaxFileSize", next === 0 ? "0" : `${next}M`)} />
        <NumberField label={_("Max Scan Size (MB)")} field="MaxScanSize" value={sizeMbValue(clamdValues, "MaxScanSize")} min={0} max={4000} note={_("0 means unlimited.")} onChange={(next) => setClamdField("MaxScanSize", next === 0 ? "0" : `${next}M`)} />
        <NumberField label={_("Max Archive Recursion")} field="MaxRecursion" value={numberValue(clamdValues, "MaxRecursion", 17)} min={1} max={100} onChange={(next) => setClamdField("MaxRecursion", String(next))} />
        <NumberField label={_("Max Files in Archive")} field="MaxFiles" value={numberValue(clamdValues, "MaxFiles", 0)} min={0} max={1000000} note={_("0 means unlimited.")} onChange={(next) => setClamdField("MaxFiles", String(next))} />
      </section>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Logging")}</h3>
        <TextField label={_("Log File Path")} field="clamd-LogFile" value={value(clamdValues, "LogFile")} onChange={(next) => setClamdField("LogFile", next)} />
        {SCANNER_BOOLEAN_FIELDS.map((key) => <BooleanField key={key} label={key === "LogVerbose" ? _("Verbose Logging") : _("Syslog Logging")} field={`clamd-${key}`} checked={enabled(clamdValues, key)} onChange={(next) => setClamdField(key, next ? "yes" : "no")} />)}
      </section>
      </fieldset>
    </>}

    {section === "onaccess" && <>
      <h2 className="section-heading">{_("On-Access Scanning")}</h2>
      <ConfigLocation label={_(
        // Translators: Keep clamd.conf unchanged; it is a configuration file name.
        "clamd.conf",
      )} kind="clamd" document={clamd} onDetect={detectConfig} onBrowse={browseConfig} onAuthorize={authorizeRead} />
      <ManagedConfigNotice document={clamd} option="services.clamav.daemon.settings" />
      <fieldset className="config-fieldset" disabled={clamdManaged}>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Monitored Paths")}</h3>
        <StringListField label={_("Include Paths")} field="OnAccessIncludePath" values={clamdValues.OnAccessIncludePath ?? []} placeholder="/home" onChange={(next) => setClamdMany("OnAccessIncludePath", next)} />
        <StringListField label={_("Exclude Paths")} field="OnAccessExcludePath" values={clamdValues.OnAccessExcludePath ?? []} placeholder="/proc" onChange={(next) => setClamdMany("OnAccessExcludePath", next)} />
      </section>
      <section className="preference-section form-section">
        <h3 className="section-heading">{_("Behavior Settings")}</h3>
        <BooleanField label={_("Prevention Mode")} field="OnAccessPrevention" checked={enabled(clamdValues, "OnAccessPrevention")} note={formatCodeTerms(_(
          // Translators: Keep fanotify unchanged; it is a Linux kernel API name.
          "Block access to infected files instead of only reporting them. Denies file opens via fanotify.",
        ), ["fanotify"])} onChange={(next) => setClamdField("OnAccessPrevention", next ? "yes" : "no")} />
        <BooleanField label={_("Extra Scanning")} field="OnAccessExtraScanning" checked={enabled(clamdValues, "OnAccessExtraScanning")} note={formatCodeTerms(_(
          // Translators: Keep inotify unchanged; it is a Linux kernel API name.
          "Also scan newly created or moved files in monitored directories via inotify.",
        ), ["inotify"])} onChange={(next) => setClamdField("OnAccessExtraScanning", next ? "yes" : "no")} />
        <BooleanField label={_("Deny on Error")} field="OnAccessDenyOnError" checked={enabled(clamdValues, "OnAccessDenyOnError")} note={_("Block file access if scanning fails or encounters an error.")} onChange={(next) => setClamdField("OnAccessDenyOnError", next ? "yes" : "no")} />
        <BooleanField label={_("Disable DDD")} field="OnAccessDisableDDD" checked={enabled(clamdValues, "OnAccessDisableDDD")} note={formatCodeTerms(_(
          // Translators: Keep inotify unchanged; it is a Linux kernel API name.
          "Disable Dynamic Directory Determination for recursive subdirectory tracking. Useful if large directory trees hit inotify watch limits.",
        ), ["inotify"])} onChange={(next) => setClamdField("OnAccessDisableDDD", next ? "yes" : "no")} />
      </section>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Performance Settings")}</h3>
        <NumberField label={_("Max Threads")} field="OnAccessMaxThreads" value={numberValue(clamdValues, "OnAccessMaxThreads", 1)} min={1} max={64} onChange={(next) => setClamdField("OnAccessMaxThreads", String(next))} />
        <NumberField label={_("Max File Size (MB)")} field="OnAccessMaxFileSize" value={numberValue(clamdValues, "OnAccessMaxFileSize", 0)} min={0} max={4000} note={_("0 means unlimited.")} onChange={(next) => setClamdField("OnAccessMaxFileSize", String(next))} />
        <NumberField label={_("Curl Timeout (seconds)")} field="OnAccessCurlTimeout" value={numberValue(clamdValues, "OnAccessCurlTimeout", 0)} min={0} max={3600} note={_("0 disables the timeout.")} onChange={(next) => setClamdField("OnAccessCurlTimeout", String(next))} />
        <NumberField label={_("Retry Attempts")} field="OnAccessRetryAttempts" value={numberValue(clamdValues, "OnAccessRetryAttempts", 0)} min={0} max={10} onChange={(next) => setClamdField("OnAccessRetryAttempts", String(next))} />
      </section>
      <section className="preference-section form-section warning"><h3 className="section-heading">{_("Scan Loop Prevention")}</h3>
        <p>{_("At least one loop-prevention exclusion is required. Exclude the clamav service account, its UID, or root to prevent recursive scans.")}</p>
        <TextField label={_("Exclude Username")} field="OnAccessExcludeUname" value={value(clamdValues, "OnAccessExcludeUname")} onChange={(next) => setClamdField("OnAccessExcludeUname", next)} />
        <NumberField label={_("Exclude User ID")} field="OnAccessExcludeUID" value={numberValue(clamdValues, "OnAccessExcludeUID", 0)} min={0} max={65534} onChange={(next) => setClamdField("OnAccessExcludeUID", String(next))} />
        <BooleanField label={_("Exclude Root User")} field="OnAccessExcludeRootUID" checked={enabled(clamdValues, "OnAccessExcludeRootUID")} onChange={(next) => setClamdField("OnAccessExcludeRootUID", next ? "yes" : "no")} />
      </section>
      </fieldset>
    </>}

    {section === "scheduled" && <>
      <h2 className="section-heading">{_("Scheduled Scans")}</h2>
      <section className="preference-section form-section"><h3 className="section-heading">{_("Schedule")}</h3>
        <BooleanField label={_("Enable Scheduled Scans")} field="scheduled_scans_enabled" checked={schedule.scheduled_scans_enabled} onChange={(next) => setSchedule((current) => ({ ...current, scheduled_scans_enabled: next }))} />
        <label className="field field-control" htmlFor="config-schedule-frequency"><span>{_("Scan Frequency")}</span><select id="config-schedule-frequency" value={schedule.schedule_frequency} onChange={(event) => setSchedule((current) => ({ ...current, schedule_frequency: event.target.value as Schedule["schedule_frequency"] }))}>{FREQUENCIES.map((frequency) => <option key={frequency} value={frequency}>{FREQUENCY_LABELS[frequency]()}</option>)}</select></label>
        <TextField label={_("Scan Time (24-hour)")} field="schedule_time" type="time" value={schedule.schedule_time} onChange={(next) => setSchedule((current) => ({ ...current, schedule_time: next }))} />
        <label className="field field-control" htmlFor="config-schedule-day-of-week"><span>{_("Day of Week")}</span><select id="config-schedule-day-of-week" value={schedule.schedule_day_of_week} onChange={(event) => setSchedule((current) => ({ ...current, schedule_day_of_week: Number(event.target.value) }))}>{DAY_LABELS.map((label, index) => <option key={index} value={index}>{label()}</option>)}</select><small className="muted">{_("Used for weekly scans.")}</small></label>
        <NumberField label={_("Day of Month")} field="schedule_day_of_month" value={schedule.schedule_day_of_month} min={1} max={28} note={_("Used for monthly scans.")} onChange={(next) => setSchedule((current) => ({ ...current, schedule_day_of_month: next }))} />
        <StringListField label={_("Scan Targets")} field="schedule_targets" values={schedule.schedule_targets} placeholder="/home/user" onChange={(next) => setSchedule((current) => ({ ...current, schedule_targets: next }))} />
        {schedule.schedule_targets.length === 0 && <p className="muted">{_("No targets are configured. The scheduled scan will use your home directory without saving it as an explicit target.")}</p>}
        <BooleanField label={_("Skip on Battery")} field="schedule_skip_on_battery" checked={schedule.schedule_skip_on_battery} note={_("Do not start scheduled scans while on battery power.")} onChange={(next) => setSchedule((current) => ({ ...current, schedule_skip_on_battery: next }))} />
        <BooleanField label={_("Auto-Quarantine")} field="schedule_auto_quarantine" checked={schedule.schedule_auto_quarantine} note={_("Automatically quarantine threats found by scheduled scans.")} onChange={(next) => setSchedule((current) => ({ ...current, schedule_auto_quarantine: next }))} />
      </section>
    </>}
  </div>;
});

export default ConfigPreferences;
