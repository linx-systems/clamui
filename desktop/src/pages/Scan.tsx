import { DragEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../Icon";
import { Modal } from "../Modal";
import { _, ngettext, scanStatusLabel } from "../i18n";
import { copyText, navigate, notify, onEvent, openExternal, openPaths, request, startupState, errorMessage } from "../api";
import { formatScanOutput } from "../scanOutput";
import { scanLogChunks } from "../scanLog";
import { ScanLogViewport } from "../ScanLogViewport";
import { resultStore } from "../resultStore";
import { missingScannerTool, type ScannerStatus } from "../scannerTool";
import { runScanRequest } from "../scanClose";
import { ScanProgressPanel } from "../ScanProgressPanel";
import { refusalText, setPowerOffAfterScan, type PowerOffChoice, type PowerOffRefusal } from "../powerOff";
import type { ScanProgress, Threat } from "../ScanProgressPanel";
import { localPath } from "../pathList";
import { profileDescription, profileLabel } from "../profilePresentation";
import { deliverScanResult, discardAfterCancel, enqueueVirusTotalPath, noKeyAction, removeVirusTotalRequest, saveKeyThenScan, startOnce, virusTotalPhase, virusTotalPhaseLabel, type NoKeyAction, type VirusTotalPhase, type VirusTotalRequest } from "../virusTotal";

function scanEnded(id: string): void {
  window.dispatchEvent(new CustomEvent("clamui-scan-state", { detail: { id, active: false } }));
}


type Profile = { id: string; name: string; targets: string[]; exclusions: { paths?: string[]; patterns?: string[] }; is_default: boolean; description: string; options: Record<string, unknown> };
type ScanResult = { status: string; path?: string; stdout?: string; stderr?: string; exit_code?: number; scanned_files?: number; scanned_dirs?: number; infected_count?: number; infected_files?: string[]; threat_details?: Threat[]; skipped_files?: string[]; skipped_count?: number; warning_message?: string; nonfatal_warnings?: string[]; error_message?: string | null; per_target_results?: ScanResult[] };
type StatusNotice = { kind: "success" | "warning" | "error" | "info"; message: string; detail?: string };
type EventRecord = Record<string, unknown>;
type ProgressEvent = ScanProgress & { id: string };
type PendingProfile = { id?: string; name?: string; start: boolean };

function eventRecord(value: unknown): EventRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as EventRecord : null;
}

function threatList(value: unknown): Threat[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.flatMap((item) => {
    const record = eventRecord(item);
    return record && typeof record.file_path === "string" && typeof record.threat_name === "string"
      ? [{ file_path: record.file_path, threat_name: record.threat_name, category: typeof record.category === "string" ? record.category : undefined, severity: typeof record.severity === "string" ? record.severity : undefined, engine: typeof record.engine === "string" ? record.engine : undefined }]
      : [];
  });
}

function progressEvent(value: unknown): ProgressEvent | null {
  const record = eventRecord(value);
  if (!record || typeof record.id !== "string") return null;
  return {
    id: record.id,
    path: typeof record.path === "string" ? record.path : undefined,
    target_index: typeof record.target_index === "number" ? record.target_index : undefined,
    target_count: typeof record.target_count === "number" ? record.target_count : undefined,
    files_scanned_total: typeof record.files_scanned_total === "number" ? record.files_scanned_total : undefined,
    total_estimate: typeof record.total_estimate === "number" ? record.total_estimate : null,
    estimate_approximate: record.estimate_approximate === true,
    percentage: typeof record.percentage === "number" ? record.percentage : record.percentage === null ? null : undefined,
    current_file: typeof record.current_file === "string" ? record.current_file : undefined,
    files_scanned: typeof record.files_scanned === "number" ? record.files_scanned : undefined,
    scanned_files: typeof record.scanned_files === "number" ? record.scanned_files : undefined,
    files_total: typeof record.files_total === "number" ? record.files_total : null,
    total_files: typeof record.total_files === "number" ? record.total_files : null,
    infected_count: typeof record.infected_count === "number" ? record.infected_count : undefined,
    yara_files_scanned: typeof record.yara_files_scanned === "number" ? record.yara_files_scanned : undefined,
    yara_files_total: typeof record.yara_files_total === "number" ? record.yara_files_total : undefined,
    new_threats: threatList(record.new_threats),
    bytes_scanned: typeof record.bytes_scanned === "number" ? record.bytes_scanned : undefined,
    estimate_exceeded: record.estimate_exceeded === true,
  };
}

function scanResultEvent(value: unknown): ScanResult | null {
  const record = eventRecord(value);
  return record && typeof record.status === "string" ? record as ScanResult : null;
}


const VT_UPLOAD_URL = "https://www.virustotal.com/gui/home/upload";

/**
 * Cancels a VirusTotal scan; the core also remembers a cancel that arrives before the scan registered.
 * Resolves false only when the scan had already finished, so its result still counts.
 */
function cancelVirusTotalScan(id: string): Promise<boolean> {
  return request<{ cancelled?: boolean }>("virustotal.cancel", { id })
    .then((response) => response.cancelled !== false)
    .catch(() => true);
}

async function virusTotalStartAction(): Promise<NoKeyAction> {
  try {
    const [status, settings] = await Promise.all([
      request<{ status?: string }>("virustotal.key_status"),
      request<Record<string, unknown>>("settings.get"),
    ]);
    return noKeyAction(status.status, settings.virustotal_remember_no_key_action);
  } catch {
    // The dialog reports key-status errors itself.
    return "dialog";
  }
}

function uniquePaths(paths: string[]): string[] {
  const seen = new Set<string>();
  return paths.filter((raw) => {
    const path = raw.trim();
    if (!path || path.includes("\0")) return false;
    const normalized = path.replace(/\/+$/, "") || "/";
    if (seen.has(normalized)) return false;
    seen.add(normalized);
    return true;
  });
}

function resultNotice(result: ScanResult): StatusNotice {
  const count = result.infected_count ?? result.threat_details?.length ?? 0;
  if (result.status === "clean") return {
    kind: "success",
    message: result.warning_message
      ? _("Scan complete with warnings")
      : _(
        // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
        "Scan complete — no threats found",
      ),
    detail: result.warning_message,
  };
  if (result.status === "infected") return {
    kind: "warning",
    message: ngettext(
      // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
      "Scan complete — {count} threat detected",
      "Scan complete — {count} threats detected",
      count,
      { count },
    ),
  };
  if (result.status === "cancelled") return {
    kind: "warning",
    message: _(
      // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
      "Scan cancelled — partial results are available",
    ),
  };
  return { kind: "error", message: _("Scan error"), detail: result.error_message || result.stderr || result.stdout || _("Unknown error") };
}

function VirusTotalDialog({ path, onClose }: { path: string; onClose: () => void }) {
  const [keyStatus, setKeyStatus] = useState<{ present?: boolean; masked?: string } | null>(null);
  const [key, setKey] = useState("");
  const [remember, setRemember] = useState(false);
  const [uploadHash, setUploadHash] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanId, setScanId] = useState<string | null>(null);
  const [phase, setPhase] = useState<VirusTotalPhase | null>(null);
  const scanIdRef = useRef<string | null>(null);
  const cancelledRef = useRef(false);
  const cancelRequestRef = useRef<Promise<boolean> | null>(null);
  const closedRef = useRef(false);
  const listeningRef = useRef<Promise<(() => void) | null> | null>(null);
  const startingRef = useRef(false);

  useEffect(() => {
    void request<{ present?: boolean; masked?: string }>("virustotal.key_status").then(setKeyStatus).catch((reason: unknown) => setError(errorMessage(reason)));
  }, []);

  // Subscribed once on mount; start() waits for it, so the first progress event of a scan is never missed.
  useEffect(() => {
    // A failed registration only means no progress is shown; it must not surface as an unhandled rejection.
    const unlisten = onEvent((event) => {
      const next = virusTotalPhase(event, scanIdRef.current);
      if (next && !cancelledRef.current) setPhase(next);
    }).catch(() => null);
    listeningRef.current = unlisten;
    return () => void unlisten.then((dispose) => dispose?.());
  }, []);

  const start = async (expectedSha256?: string) => {
    await startOnce(startingRef, listeningRef.current, () => closedRef.current, () => runScan(expectedSha256));
  };

  const runScan = async (expectedSha256?: string) => {
    const id = `vt-${crypto.randomUUID()}`;
    scanIdRef.current = id;
    cancelledRef.current = false;
    cancelRequestRef.current = null;
    setScanId(id);
    setPhase(null);
    setBusy(true);
    setError(null);
    try {
      const result = await request<{ status: string; sha256: string }>("virustotal.scan", {
        id,
        path,
        ...(expectedSha256 === undefined ? {} : { allow_upload: true, expected_sha256: expectedSha256 }),
      });
      // A cancel that lost the race against the finished scan keeps its result.
      if (await discardAfterCancel(cancelledRef.current, cancelRequestRef.current)) return;
      const keep = (kept: typeof result) => {
        resultStore.remember("virustotal", kept);
        window.dispatchEvent(new CustomEvent("clamui-vt-result", { detail: kept }));
      };
      // An unknown file is only uploaded after the user agrees in this dialog.
      if (result.status === "not_found" && !closedRef.current) {
        keep(result);
        setUploadHash(result.sha256);
        return;
      }
      deliverScanResult(result, () => closedRef.current, keep, close);
    } catch (reason) {
      if (!cancelledRef.current) setError(errorMessage(reason));
    } finally {
      if (scanIdRef.current === id) {
        scanIdRef.current = null;
        setScanId(null);
        setPhase(null);
      }
      setBusy(false);
    }
  };

  // Every close path goes through here, so the dialog closes at most once.
  function close() {
    if (closedRef.current) return;
    closedRef.current = true;
    onClose();
  }

  // Closing the dialog while a scan runs cancels it: the result would otherwise arrive with no dialog to show it.
  const cancelAndClose = () => {
    if (closedRef.current) return;
    const id = scanIdRef.current;
    if (id) {
      cancelledRef.current = true;
      cancelRequestRef.current = cancelVirusTotalScan(id);
    }
    close();
  };

  const saveAndStart = async () => {
    if (!/^[a-fA-F0-9]{64}$/.test(key)) {
      setError(_("API key must contain exactly 64 hexadecimal characters"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      // Closing the dialog during key_save must not start a scan afterwards.
      const started = await saveKeyThenScan(() => request("virustotal.key_save", { key }), () => closedRef.current, start);
      if (!started) setBusy(false);
    } catch (reason) {
      if (closedRef.current) return;
      setError(errorMessage(reason));
      setBusy(false);
    }
  };

  const openManualUpload = async () => {
    setBusy(true);
    setError(null);
    try {
      if (remember) await request("settings.update", { virustotal_remember_no_key_action: "open_website" });
      await openExternal(VT_UPLOAD_URL);
      close();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setBusy(false);
    }
  };

  return <Modal title={_("VirusTotal Scan")} onClose={cancelAndClose}>
    {uploadHash === null && <p>{_("ClamUI checks the file hash on VirusTotal first.")}</p>}
    <p className="monospace">{path}</p>
    {error && <p className="error" role="alert">{error}</p>}
    {scanId ? <>
      <p role="status" aria-live="polite">{virusTotalPhaseLabel(phase)}</p>
      <progress className="progress" aria-label={_("VirusTotal scan progress")} />
      <div className="dialog-actions"><button className="button danger" onClick={cancelAndClose}>{_("Cancel")}</button></div>
    </> : uploadHash !== null ? <>
      <p>{_("VirusTotal does not know this file. Upload it?")}</p>
      <p className="notice warning">{_("VirusTotal may share uploaded files with its premium customers.")}</p>
      <div className="dialog-actions">
        <button className="button primary" onClick={() => void start(uploadHash)} disabled={busy}>{busy ? _("Scanning…") : _("Upload")}</button>
        <button className="button" onClick={cancelAndClose} disabled={busy}>{_("Cancel")}</button>
      </div>
    </> : keyStatus?.present ? <>
      <p className="muted">{_("API key available")}{keyStatus.masked ? ` (${keyStatus.masked})` : ""}</p>
      <button className="button primary" onClick={() => void start()} disabled={busy}>{busy ? _("Scanning…") : _("Scan with VirusTotal")}</button>
    </> : <>
      <label className="field">{_("API Key")}<input type="password" autoComplete="off" spellCheck={false} value={key} onChange={(event) => setKey(event.target.value.trim())} /></label>
      <button className="button primary" onClick={() => void saveAndStart()} disabled={busy || !key}>{busy ? _("Saving…") : _("Save & Scan")}</button>
      <label className="check-row"><input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} /> {_("Remember my choice")}</label>
      <button className="button" onClick={() => void openManualUpload()} disabled={busy}>{_("Upload file manually")}</button>
    </>}
  </Modal>;
}


export default function Scan() {
  const [paths, setPaths] = useState<string[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [profileId, setProfileId] = useState("");
  const [scanner, setScanner] = useState<ScannerStatus | null>(null);
  // How to install the scanner; null while it is present or not checked yet.
  const [scannerMissing, setScannerMissing] = useState<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const activeIdRef = useRef<string | null>(null);
  const startAfterTargets = useRef(false);
  const [progress, setProgress] = useState<ScanProgress>({});
  const [liveThreats, setLiveThreats] = useState<Threat[]>([]);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [notice, setNotice] = useState<StatusNotice | null>(null);
  const [missingDatabase, setMissingDatabase] = useState(false);
  const [vtQueue, setVtQueue] = useState<VirusTotalRequest[]>([]);
  // A check answers for the selection it was asked for: choosing the same
  // path again is a new selection that waits for its own answer.
  const [vtTarget, setVtTarget] = useState<{ selection: string[]; file: boolean | null } | null>(null);
  const vtRequestId = useRef(0);
  const vtRequest = vtQueue[0] ?? null;
  const [fullscreenDetails, setFullscreenDetails] = useState(false);
  const openVirusTotal = useCallback(async (path: string) => {
    const action = await virusTotalStartAction();
    if (action === "dialog") {
      vtRequestId.current += 1;
      const id = vtRequestId.current;
      setVtQueue((queue) => enqueueVirusTotalPath(queue, path, id));
    } else if (action === "open_website") {
      try {
        await openExternal(VT_UPLOAD_URL);
        notify(_("No VirusTotal API key is configured. The VirusTotal website was opened for a manual upload."), "info");
      } catch (reason) {
        notify(errorMessage(reason), "error");
      }
    } else {
      notify(_("No VirusTotal API key is configured. Add one in Preferences to scan files with VirusTotal."), "warning");
    }
  }, []);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const scanning = activeId !== null;
  const onlyTarget = paths.length === 1 ? paths[0] : null;
  useEffect(() => {
    if (onlyTarget === null) return;
    let current = true;
    const selection = paths;
    request<{ file?: boolean | null }>("virustotal.can_scan", { path: onlyTarget })
      // An unknown answer keeps the button off without claiming the target is a folder.
      .then((answer) => typeof answer?.file === "boolean" ? answer.file : null, () => null)
      .then((file) => { if (current) setVtTarget({ selection, file }); });
    return () => { current = false; };
  }, [onlyTarget, paths]);
  const [powerOff, setPowerOff] = useState<PowerOffChoice>({ enabled: false, quarantine: false });
  const [powerOffBusy, setPowerOffBusy] = useState(false);
  const [powerOffError, setPowerOffError] = useState<string | null>(null);
  const defaultQuarantineRef = useRef(false);
  const changePowerOff = useCallback(async (next: PowerOffChoice) => {
    const id = activeIdRef.current;
    if (!id) return;
    // The quarantine choice starts from the existing setting for unattended scans.
    const choice = next.enabled && !powerOff.enabled ? { ...next, quarantine: defaultQuarantineRef.current } : next;
    setPowerOffBusy(true);
    setPowerOffError(null);
    try {
      await setPowerOffAfterScan(id, choice);
      if (activeIdRef.current === id) setPowerOff(choice);
    } catch (reason) {
      if (activeIdRef.current === id) setPowerOffError(refusalText(reason as PowerOffRefusal));
    } finally {
      setPowerOffBusy(false);
    }
  }, [powerOff.enabled]);

  useEffect(() => {
    if (!result) setDetailsOpen(false);
  }, [result]);

  const loadProfiles = useCallback(async () => {
    try {
      setProfiles((await request<{ profiles: Profile[] }>("profiles.list")).profiles);
    } catch (reason) {
      setNotice({ kind: "error", message: _("Unable to load scan profiles"), detail: errorMessage(reason) });
    }
  }, []);
  const refreshStatus = useCallback(async () => {
    try {
      const status = await request<ScannerStatus>("scanner.status");
      setScanner(status);
      const tool = status.available === false
        ? missingScannerTool(status, (await request<{ components: Parameters<typeof missingScannerTool>[1] }>("components.status")).components)
        : null;
      const missing = tool ? tool.detail || status.error || tool.id : null;
      setScannerMissing(missing);
      return { status, missing };
    } catch (reason) {
      setNotice({ kind: "error", message: _("Unable to check scanner status"), detail: errorMessage(reason) });
      return null;
    }
  }, []);
  const replacePaths = useCallback((incoming: string[]) => setPaths(uniquePaths(incoming)), []);
  const addPaths = useCallback((incoming: string[]) => setPaths((current) => uniquePaths([...current, ...incoming])), []);
  const finish = useCallback((scanResult: ScanResult) => {
    setResult(scanResult);
    setNotice(resultNotice(scanResult));
    setActiveId(null);
    activeIdRef.current = null;
    setProgress({});
    resultStore.remember("scan", scanResult);
    // The end of the scan is reported by runScanRequest once the request has returned.
    window.dispatchEvent(new CustomEvent("clamui-scan-result", { detail: scanResult }));
  }, []);

  const [showLiveProgress, setShowLiveProgress] = useState(true);
  const selectedProfile = useMemo(() => profiles.find((profile) => profile.id === profileId) ?? null, [profileId, profiles]);
  const refreshLiveProgress = useCallback(async (id: string) => {
    try {
      const settings = await request<Record<string, unknown>>("settings.get");
      defaultQuarantineRef.current = settings.schedule_auto_quarantine === true;
      if (activeIdRef.current === id && typeof settings.show_live_progress === "boolean") setShowLiveProgress(settings.show_live_progress);
    } catch {
      // Scans remain available if the preference cannot be refreshed.
    }
  }, []);
  const startScan = useCallback(async () => {
    if (activeIdRef.current) return;
    if (paths.length === 0) {
      setNotice({ kind: "warning", message: _("Please select a file or folder to scan") });
      return;
    }
    // Quick scans and shortcuts can start before the first check has answered,
    // or after the user has installed the missing scanner.
    let status = scanner;
    if (status?.available !== true) {
      const checked = await refreshStatus();
      // A failed check has already shown why.
      if (activeIdRef.current || !checked || checked.missing) return;
      status = checked.status;
    }
    if (status.database_available === false) {
      setMissingDatabase(true);
      return;
    }
    const id = `scan-${crypto.randomUUID()}`;
    activeIdRef.current = id;
    setActiveId(id);
    window.dispatchEvent(new CustomEvent("clamui-scan-state", { detail: { id, active: true } }));
    setPowerOff({ enabled: false, quarantine: false });
    setPowerOffError(null);
    setProgress({});
    setLiveThreats([]);
    setResult(null);
    setNotice({ kind: "info", message: _("Starting scan…") });
    await runScanRequest(id, async () => {
      await refreshLiveProgress(id);
      if (activeIdRef.current !== id) return;
      try {
        const response = await request<ScanResult>("scanner.scan", {
          id,
          paths,
          recursive: true,
          profile_id: selectedProfile?.id,
          profile_name: selectedProfile?.name,
          exclusions: selectedProfile?.exclusions,
        });
        if (activeIdRef.current === id) finish(response);
      } catch (reason) {
        if (activeIdRef.current === id) finish({ status: "error", error_message: errorMessage(reason), threat_details: [] });
      }
    }, scanEnded);
  }, [finish, paths, refreshLiveProgress, refreshStatus, scanner, selectedProfile]);

  const startScanRef = useRef(startScan);
  const startupConsumedRef = useRef(false);
  const profilesRef = useRef<Profile[]>([]);
  const pendingProfileRef = useRef<PendingProfile | null>(null);

  useEffect(() => {
    startScanRef.current = startScan;
  }, [startScan]);
  useEffect(() => {
    profilesRef.current = profiles;
  }, [profiles]);
  useEffect(() => {
    void request<Record<string, unknown>>("settings.get").then((settings) => {
      if (typeof settings.show_live_progress === "boolean") setShowLiveProgress(settings.show_live_progress);
    }).catch(() => undefined);
  }, []);
  useEffect(() => {
    if (startAfterTargets.current && paths.length > 0) {
      startAfterTargets.current = false;
      void startScan();
    }
  }, [paths, startScan]);
  useEffect(() => {
    void loadProfiles();
    void refreshStatus();
  }, [loadProfiles, refreshStatus]);

  const applyProfile = useCallback((pending: PendingProfile, reload = true) => {
    if (activeIdRef.current) {
      setNotice({
        kind: "warning",
        message: _(
          // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
          "Scan in progress — wait for it to finish before changing targets",
        ),
      });
      return;
    }
    const profile = profilesRef.current.find((candidate) => pending.id ? candidate.id === pending.id : candidate.name === pending.name);
    if (!profile) {
      pendingProfileRef.current = pending;
      if (reload) void loadProfiles();
      return;
    }
    pendingProfileRef.current = null;
    setProfileId(profile.id);
    replacePaths(profile.targets);
    if (pending.start) {
      if (profile.targets.length > 0) startAfterTargets.current = true;
      else setNotice({ kind: "warning", message: profile.name === "Quick Scan" ? _("Quick Scan profile has no valid targets") : _("Please select a file or folder to scan") });
    }
  }, [loadProfiles, replacePaths]);

  useEffect(() => {
    const pending = pendingProfileRef.current;
    if (pending) applyProfile(pending, false);
  }, [applyProfile, profiles]);

  useEffect(() => {
    let stopped = false;
    const rejectTargetChange = () => {
      setNotice({
        kind: "warning",
        message: _(
          // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
          "Scan in progress — wait for it to finish before adding targets",
        ),
      });
    };
    const openTargets = (data: unknown, startRequested = false) => {
      if (activeIdRef.current) {
        rejectTargetChange();
        return;
      }
      const payload = eventRecord(data);
      const requested = Array.isArray(payload?.paths)
        ? payload.paths.filter((path): path is string => typeof path === "string").map(localPath).filter((path): path is string => path !== null)
        : [];
      if (requested.length === 0) return;
      if (typeof payload?.profile_id === "string") setProfileId(payload.profile_id);
      replacePaths(requested);
      if (payload?.virustotal === true) {
        void openVirusTotal(requested[0]);
        if (requested.length > 1) notify(ngettext("VirusTotal scans one file at a time; {count} selection was ignored.", "VirusTotal scans one file at a time; {count} selections were ignored.", requested.length - 1, { count: requested.length - 1 }), "warning");
      } else if (payload?.start === true || startRequested) {
        startAfterTargets.current = true;
      }
    };
    const droppedTargets = (data: unknown) => {
      if (activeIdRef.current) {
        rejectTargetChange();
        return;
      }
      const payload = eventRecord(data);
      const requested = Array.isArray(payload?.paths)
        ? payload.paths.filter((path): path is string => typeof path === "string").map(localPath).filter((path): path is string => path !== null)
        : [];
      if (requested.length === 0) {
        setNotice({ kind: "error", message: _("Only local files and folders can be scanned") });
        return;
      }
      addPaths(requested);
    };
    const pageSelected = (event: Event) => {
      const detail = event instanceof CustomEvent ? eventRecord(event.detail) : null;
      if (detail?.page !== "scan") return;
      const args = eventRecord(detail.args);
      if (typeof args?.profile_id === "string") applyProfile({ id: args.profile_id, start: args.start === true });
      else if (args?.quickScan === true) applyProfile({ name: "Quick Scan", start: true });
    };

    if (!startupConsumedRef.current) {
      startupConsumedRef.current = true;
      void startupState().then((state) => {
        if (!stopped) openTargets(state, true);
      }).catch(() => undefined);
    }
    window.addEventListener("clamui-page-selected", pageSelected);
    const unlisten = onEvent((event) => {
      if (event.event === "scan-progress") {
        const data = progressEvent(event.data);
        if (data?.id === activeIdRef.current) {
          setProgress(data);
          if (data.new_threats?.length) setLiveThreats((current) => [...current, ...data.new_threats!]);
        }
      } else if (event.event === "scan-complete") {
        const data = eventRecord(event.data);
        const completed = scanResultEvent(data?.result);
        if (data?.id === activeIdRef.current && completed) finish(completed);
      } else if (event.event === "open-targets") {
        openTargets(event.data);
      } else if (event.event === "dropped-targets") {
        droppedTargets(event.data);
      } else if (event.event === "select-profile") {
        const payload = eventRecord(event.data);
        if (typeof payload?.profile_id === "string") applyProfile({ id: payload.profile_id, start: false });
      } else if (event.event === "start-scan" || (event.event === "shortcut" && eventRecord(event.data)?.action === "start-scan")) {
        void startScanRef.current();
      }
    });
    return () => {
      stopped = true;
      window.removeEventListener("clamui-page-selected", pageSelected);
      void unlisten.then((dispose) => dispose());
    };
  }, [addPaths, applyProfile, finish, openVirusTotal, replacePaths]);

  useEffect(() => {
    const reloadProfiles = () => {
      void loadProfiles();
    };
    const quickScan = () => applyProfile({ name: "Quick Scan", start: true });
    window.addEventListener("clamui-profiles-updated", reloadProfiles);
    window.addEventListener("clamui-quick-scan", quickScan);
    return () => {
      window.removeEventListener("clamui-profiles-updated", reloadProfiles);
      window.removeEventListener("clamui-quick-scan", quickScan);
    };
  }, [applyProfile, loadProfiles]);

  const choosePaths = async (directory: boolean) => {
    try {
      const selected = await openPaths({ directory, multiple: true });
      if (activeIdRef.current) {
        setNotice({
          kind: "warning",
          message: _(
            // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
            "Scan in progress — wait for it to finish before adding targets",
          ),
        });
        return;
      }
      addPaths(selected);
    } catch (reason) {
      setNotice({ kind: "error", message: _("Unable to choose scan targets"), detail: errorMessage(reason) });
    }
  };
  const cancel = async () => {
    const id = activeIdRef.current;
    if (!id) return;
    try {
      await request("scanner.cancel", { id });
      // The scan may have finished while the cancel was in flight; its outcome wins.
      if (activeIdRef.current === id) setNotice({ kind: "warning", message: _("Cancelling scan…") });
    } catch (reason) {
      // A cancel that fails because the scan already ended must not hide that scan's outcome.
      if (activeIdRef.current === id) {
        setNotice({ kind: "error", message: _("Unable to cancel scan"), detail: errorMessage(reason) });
      }
    }
  };
  const runEicar = async () => {
    if (activeIdRef.current) return;
    if (scanner?.database_available === false) {
      setMissingDatabase(true);
      return;
    }
    const id = `eicar-${crypto.randomUUID()}`;
    activeIdRef.current = id;
    setActiveId(id);
    window.dispatchEvent(new CustomEvent("clamui-scan-state", { detail: { id, active: true } }));
    setProgress({});
    setLiveThreats([]);
    setResult(null);
    setNotice({ kind: "info", message: _("Running EICAR test…") });
    await runScanRequest(id, async () => {
      await refreshLiveProgress(id);
      if (activeIdRef.current !== id) return;
      try {
        const response = await request<ScanResult>("scanner.eicar", scanner?.backend === "daemon" || scanner?.active_backend === "daemon"
          ? { id, backend_override: "daemon", force_stream: true }
          : { id });
        if (activeIdRef.current === id) finish(response);
      } catch (reason) {
        if (activeIdRef.current === id) finish({ status: "error", error_message: errorMessage(reason), threat_details: [] });
      }
    }, scanEnded);
  };
  const drop = (event: DragEvent<HTMLElement>) => {
    event.preventDefault();
    if (activeIdRef.current) {
      setNotice({
        kind: "warning",
        message: _(
          // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
          "Scan in progress — wait for it to finish before adding targets",
        ),
      });
      return;
    }
    const values = event.dataTransfer.getData("text/uri-list").split(/\r?\n/).filter((line) => line && !line.startsWith("#"));
    const dropped = values.map(localPath).filter((path): path is string => path !== null);
    if (dropped.length === 0) setNotice({ kind: "error", message: _("Only local files and folders can be scanned") });
    else addPaths(dropped);
  };
  const copyDetails = async (scanResult: ScanResult) => {
    try {
      await copyText(formatScanOutput(scanResult, _("Scan target")));
    } catch (reason) {
      setNotice({ kind: "error", message: _("Scan error"), detail: errorMessage(reason) });
    }
  };

  const detailChunks = useMemo<readonly string[]>(() => result ? scanLogChunks(result) : [], [result]);
  const resultStatus = result?.status === "infected" ? "warning" : result?.status === "error" ? "error" : result?.status === "clean" ? "success" : "";

  // VirusTotal checks one regular file. While it is not available the reason
  // stays visible next to the button, which keeps its focus (aria-disabled).
  const singleTarget = onlyTarget;
  const singleTargetIsFile = singleTarget !== null && vtTarget?.selection === paths ? vtTarget.file : null;
  const virusTotalReady = !scanning && singleTargetIsFile === true;
  const virusTotalHint = scanning || virusTotalReady || (singleTarget !== null && singleTargetIsFile === null)
    ? null
    : paths.length === 0
      ? _("Add one file to scan it with VirusTotal.")
      : singleTarget !== null
        ? _("VirusTotal scans files, not folders. Choose one file to use it.")
        : _("VirusTotal scans one file at a time. Remove the other targets to use it.");

  return <section className="page scan-page" onDragOver={(event) => event.preventDefault()} onDrop={drop} aria-label={_("Scan")}>
    {notice && <div className={`notice ${notice.kind}`} role={notice.kind === "error" ? "alert" : "status"}><strong>{notice.message}</strong>{notice.detail && <details><summary>{_("Details")}</summary><pre className="monospace">{notice.detail}</pre></details>}</div>}

    {scannerMissing !== null && <div className="notice warning scanner-missing" role="status"><div><strong>{_("Scanner unavailable")}</strong><p>{scannerMissing}</p></div><button className="button" onClick={() => navigate("components")}>{_("Components")}</button></div>}

    <header className="page-header">
      <div><p className="muted">{scanner?.active_backend || scanner?.backend ? `${_("Backend")}: ${scanner.active_backend ?? scanner.backend}` : ""}</p></div>
      <div className="actions"><button className="button" onClick={() => void refreshStatus()} disabled={scanning}>{_("Refresh status")}</button><button className="button" onClick={() => navigate("profiles")}>{_("Manage Profiles")}</button></div>
    </header>

    <section aria-labelledby="scan-profile-title">
      <h2 id="scan-profile-title" className="section-heading">{_("Scan Profile")}</h2>
      <div className="grouped-list scan-profile"><div className="group-row scan-profile-row"><label className="field">{_("Profile")}<select value={profileId} onChange={(event) => {
        if (activeIdRef.current) return;
        const id = event.target.value;
        setProfileId(id);
        const profile = profiles.find((candidate) => candidate.id === id);
        if (profile?.targets.length) replacePaths(profile.targets);
      }} disabled={scanning}><option value="">{_("No Profile (Manual)")}</option>{profiles.map((profile) => <option key={profile.id} value={profile.id}>{profileLabel(profile)}</option>)}</select></label><div className="row-copy">{selectedProfile?.description && <p className="row-description">{profileDescription(selectedProfile)}</p>}</div></div></div>
    </section>

    <section aria-labelledby="scan-targets-title">
      <header className="section-header"><div><h2 id="scan-targets-title">{_("Scan Targets")}</h2><p>{_("Drop local files or folders here, or add them below.")}</p></div><div className="actions scan-target-actions"><button className="button icon-button" title={_("Add Files")} aria-label={_("Add Files")} onClick={() => void choosePaths(false)} disabled={scanning}><Icon name="file" /></button><button className="button icon-button" title={_("Add Folders")} aria-label={_("Add Folders")} onClick={() => void choosePaths(true)} disabled={scanning}><Icon name="folder" /></button>{paths.length > 0 && <button className="button danger icon-button" title={_("Clear All")} aria-label={_("Clear All")} onClick={() => setPaths([])} disabled={scanning}><Icon name="trash" /></button>}</div></header>
      <div className="grouped-list scan-targets target-list">{paths.length === 0 ? <p className="empty-state">{_("No targets added")}</p> : paths.map((path) => <div className="group-row target-row" key={path}><code className="path-value">{path}</code><button className="button danger icon-button" title={_("Remove")} aria-label={_("Remove")} onClick={() => setPaths((current) => current.filter((candidate) => candidate !== path))} disabled={scanning}><Icon name="trash" /></button></div>)}</div>
    </section>

    {scanning && <ScanProgressPanel progress={progress} liveThreats={liveThreats} showLiveProgress={showLiveProgress} multipleTargets={paths.length > 1} onCancel={() => void cancel()} powerOff={activeId?.startsWith("scan-") ? { choice: powerOff, busy: powerOffBusy, error: powerOffError, onChange: (next) => void changePowerOff(next) } : undefined} />}

    <div className="actions scan-actions">{virusTotalHint && <p id="virustotal-hint" className="scan-actions-hint">{virusTotalHint}</p>}<button className="button primary" onClick={() => void startScan()} disabled={scanning || scannerMissing !== null || paths.length === 0}><Icon name="play" />{scanning ? _("Scanning…") : _("Start Scan")}</button><button className="button icon-button" title={_("Run EICAR Test")} aria-label={_("Run EICAR Test")} onClick={() => void runEicar()} disabled={scanning || scannerMissing !== null}><Icon name="shield" /></button><button className="button icon-button" title={_("Scan with VirusTotal")} aria-label={_("Scan with VirusTotal")} aria-describedby={virusTotalHint ? "virustotal-hint" : undefined} aria-disabled={!virusTotalReady} onClick={() => { if (virusTotalReady && singleTarget) void openVirusTotal(singleTarget); }} disabled={scanning}><Icon name="upload" /></button></div>

    {result && <><section className="scan-result-summary grouped-list" aria-labelledby="latest-scan-title"><div className="group-row"><div className="row-copy"><div className="row"><strong id="latest-scan-title">{_("Latest scan")}</strong><span className={`status-badge ${resultStatus}`}>{scanStatusLabel(result.status)}</span></div><p className="row-description inline-metadata"><span className="metadata-item">{ngettext("{count} file scanned", "{count} files scanned", result.scanned_files ?? 0, { count: result.scanned_files ?? 0 })}</span><span className="metadata-item">{ngettext("{count} threat", "{count} threats", result.infected_count ?? result.threat_details?.length ?? 0, { count: result.infected_count ?? result.threat_details?.length ?? 0 })}</span></p></div><div className="actions"><button className="button" onClick={() => navigate("results", { result })}>{_("View Results")}</button></div></div></section>{detailChunks.length > 0 && <details className="scan-details" onToggle={(event) => setDetailsOpen(event.currentTarget.open)}><summary>{_("Details")}</summary>{detailsOpen && <><div className="actions details-actions"><button className="button" onClick={() => void copyDetails(result)}><Icon name="copy" />{_("Copy")}</button><button className="button" onClick={() => setFullscreenDetails(true)}><Icon name="expand" />{_("Fullscreen")}</button></div><ScanLogViewport chunks={detailChunks} label={_("Scan details")} /></>}</details>}</>}

    {missingDatabase && <Modal title={_("Virus database is not available")} onClose={() => setMissingDatabase(false)}><p>{scanner?.database_error || scanner?.error || _("Update the database before starting a scan.")}</p><div className="dialog-actions"><button className="button primary" onClick={() => { setMissingDatabase(false); navigate("database"); }}>{_("Open Database Updates")}</button><button className="button" onClick={() => setMissingDatabase(false)}>{_("Cancel")}</button></div></Modal>}
    {vtRequest && <VirusTotalDialog key={vtRequest.id} path={vtRequest.path} onClose={() => setVtQueue((queue) => removeVirusTotalRequest(queue, vtRequest.id))} />}
    {fullscreenDetails && result && detailChunks.length > 0 && <Modal title={_("Scan details")} onClose={() => setFullscreenDetails(false)} className="fullscreen-log"><div className="dialog-actions"><button className="button" onClick={() => void copyDetails(result)}><Icon name="copy" />{_("Copy")}</button></div><ScanLogViewport chunks={detailChunks} label={_("Scan details")} /></Modal>}
  </section>;
}
