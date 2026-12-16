import { useCallback, useEffect, useRef, useState } from "react";
import { notify, onEvent, request, errorMessage } from "../api";
import { Icon } from "../Icon";
import { _, ngettext } from "../i18n";
import { Modal } from "../Modal";
import { refreshesQuarantine } from "../quarantineThreats";
import { useActivityRefresh } from "./useActivityRefresh";
type QuarantineEntry = {
  id: number;
  originalPath: string;
  quarantinePath: string;
  threatName: string;
  detectionDate: string;
  fileSize: number;
  fileHash: string;
  originalPermissions: number;
};

type QuarantineList = {
  entries: QuarantineEntry[];
  totalSize: number;
  entryCount: number;
  matchedCount: number;
  cursor: string | null;
  nextCursor: string | null;
};
type QuarantineResult = { status: string; errorMessage?: string };

const PAGE_SIZE = 20;
const CLEANUP_DAYS = 30;

function fieldValue(object: object, snake: string, camel: string): unknown {
  if (Object.prototype.hasOwnProperty.call(object, snake)) return Reflect.get(object, snake);
  if (Object.prototype.hasOwnProperty.call(object, camel)) return Reflect.get(object, camel);
  return undefined;
}

function parseEntry(value: unknown): QuarantineEntry | null {
  if (!value || typeof value !== "object") return null;
  const id = fieldValue(value, "id", "id");
  const originalPath = fieldValue(value, "original_path", "originalPath");
  const quarantinePath = fieldValue(value, "quarantine_path", "quarantinePath");
  const threatName = fieldValue(value, "threat_name", "threatName");
  const detectionDate = fieldValue(value, "detection_date", "detectionDate");
  const fileSize = fieldValue(value, "file_size", "fileSize");
  const fileHash = fieldValue(value, "file_hash", "fileHash");
  const originalPermissions = fieldValue(value, "original_permissions", "originalPermissions");
  if (typeof id !== "number" || typeof originalPath !== "string" || typeof quarantinePath !== "string" || typeof threatName !== "string" || typeof detectionDate !== "string" || typeof fileSize !== "number" || typeof fileHash !== "string" || typeof originalPermissions !== "number") return null;
  return { id, originalPath, quarantinePath, threatName, detectionDate, fileSize, fileHash, originalPermissions };
}

function parseList(value: unknown): QuarantineList | null {
  if (!value || typeof value !== "object") return null;
  const rawEntries = fieldValue(value, "entries", "entries");
  const totalSize = fieldValue(value, "total_size", "totalSize");
  const entryCount = fieldValue(value, "entry_count", "entryCount");
  const matchedCount = fieldValue(value, "matched_count", "matchedCount");
  const cursor = fieldValue(value, "cursor", "cursor");
  const nextCursor = fieldValue(value, "next_cursor", "nextCursor");
  if (!Array.isArray(rawEntries) || rawEntries.length > PAGE_SIZE || typeof totalSize !== "number" || typeof entryCount !== "number" || typeof matchedCount !== "number" || (cursor !== null && typeof cursor !== "string") || (nextCursor !== null && typeof nextCursor !== "string")) return null;
  const entries = rawEntries.flatMap((entry) => {
    const parsed = parseEntry(entry);
    return parsed ? [parsed] : [];
  });
  if (entries.length !== rawEntries.length) return null;
  return { entries, totalSize, entryCount, matchedCount, cursor, nextCursor };
}

function parseResult(value: unknown): QuarantineResult | null {
  if (!value || typeof value !== "object") return null;
  const status = fieldValue(value, "status", "status");
  const errorMessage = fieldValue(value, "error_message", "errorMessage");
  if (typeof status !== "string") return null;
  return { status, ...(typeof errorMessage === "string" ? { errorMessage } : {}) };
}


function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}
function formatDate(value: string): string {
  const date = new Date(value.replace(/(\.\d{3})\d+(?=(?:Z|[+-]\d{2}:?\d{2})?$)/, "$1"));
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}


export default function Quarantine({ active }: { active: boolean }) {
  const [data, setData] = useState<QuarantineList | null>(null);
  const [search, setSearch] = useState("");
  const [appliedSearch, setAppliedSearch] = useState("");
  const [cursorHistory, setCursorHistory] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ message: string; type: "success" | "warning" | "error" } | null>(null);
  const [confirmation, setConfirmation] = useState<{ action: "restore" | "delete"; entry: QuarantineEntry } | null>(null);
  const [oldItems, setOldItems] = useState<{ ids: number[]; unplaced: number } | null>(null);
  const activeRef = useRef(active);
  // Counts how often the page was left, so a reply that arrives after the
  // user moved on does not open a dialog over another page.
  const visit = useRef(0);
  const queryRef = useRef({ search: "", locale: Intl.DateTimeFormat().resolvedOptions().locale });
  const responseGeneration = useRef(0);
  const lastRefresh = useRef(0);
  if (activeRef.current && !active) visit.current += 1;
  activeRef.current = active;

  const invalidateView = useCallback(() => {
    responseGeneration.current += 1;
    setData(null);
    setCursorHistory([]);
    setLoading(true);
  }, []);

  const loadEntries = useCallback(async () => {
    const generation = ++responseGeneration.current;
    const { search: searchTerm, locale } = queryRef.current;
    setData(null);
    setCursorHistory([]);
    setLoading(true);
    try {
      const result = await request<unknown>("quarantine.list", {
        schema: "ui",
        limit: PAGE_SIZE,
        search: searchTerm,
        search_locale: locale,
        cursor: null,
      });
      const parsed = parseList(result);
      if (!parsed) throw new Error(_("ClamUI returned invalid quarantine data."));
      if (generation !== responseGeneration.current) return;
      setData(parsed);
      setCursorHistory(parsed.cursor === null ? [] : [parsed.cursor]);
      lastRefresh.current = Date.now();
    } catch (error) {
      if (generation !== responseGeneration.current) return;
      const message = errorMessage(error);
      const failure = _("Failed to load quarantine: {error}", { error: message });
      setBanner({ message: failure, type: "error" });
      notify(failure, "error");
    } finally {
      if (generation === responseGeneration.current) setLoading(false);
    }
  }, []);

  const requestEntriesRefresh = useActivityRefresh(active, loadEntries);

  const refreshEntries = useCallback((enforceDebounce = false, waitForCompletion = true): Promise<void> => {
    if (enforceDebounce && Date.now() - lastRefresh.current < 1000) return Promise.resolve();
    if (activeRef.current) invalidateView();
    return requestEntriesRefresh(waitForCompletion);
  }, [invalidateView, requestEntriesRefresh]);

  const loadPage = useCallback((cursor: string, historyBeforePage: string[]) => {
    const generation = ++responseGeneration.current;
    const { search: searchTerm, locale } = queryRef.current;
    setLoading(true);
    void (async () => {
      try {
        const result = await request<unknown>("quarantine.list", {
          schema: "ui",
          limit: PAGE_SIZE,
          search: searchTerm,
          search_locale: locale,
          cursor,
        });
        const parsed = parseList(result);
        if (!parsed) throw new Error(_("ClamUI returned invalid quarantine data."));
        if (generation !== responseGeneration.current) return;
        setData(parsed);
        setCursorHistory(parsed.cursor === null ? [] : [...historyBeforePage, parsed.cursor]);
      } catch (error) {
        if (generation !== responseGeneration.current) return;
        const message = errorMessage(error);
        const failure = _("Failed to load quarantine: {error}", { error: message });
        setBanner({ message: failure, type: "error" });
        notify(failure, "error");
      } finally {
        if (generation === responseGeneration.current) setLoading(false);
      }
    })();
  }, []);

  const showNextPage = useCallback(() => {
    if (loading || !data?.nextCursor) return;
    loadPage(data.nextCursor, cursorHistory);
  }, [cursorHistory, data, loadPage, loading]);

  const showPreviousPage = useCallback(() => {
    if (loading || cursorHistory.length < 2) return;
    const previousCursor = cursorHistory[cursorHistory.length - 2];
    if (!previousCursor) return;
    loadPage(previousCursor, cursorHistory.slice(0, -2));
  }, [cursorHistory, loadPage, loading]);

  useEffect(() => {
    let listening = true;
    let dispose: (() => void) | undefined;
    void onEvent((event) => {
      if (refreshesQuarantine(event)) void refreshEntries(false, false);
    }).then((unlisten) => {
      if (listening) dispose = unlisten;
      else unlisten();
    }).catch((listenError: unknown) => notify(_("Quarantine updates are unavailable: {error}", { error: errorMessage(listenError) }), "warning"));
    return () => {
      listening = false;
      dispose?.();
    };
  }, [refreshEntries]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const searchTerm = search.trim();
      if (searchTerm === queryRef.current.search) return;
      queryRef.current = { search: searchTerm, locale: Intl.DateTimeFormat().resolvedOptions().locale };
      setAppliedSearch(searchTerm);
      invalidateView();
      void requestEntriesRefresh();
    }, 250);
    return () => window.clearTimeout(timer);
  }, [invalidateView, requestEntriesRefresh, search]);

  const reportCleanupFailure = (error: unknown) => {
    const message = errorMessage(error);
    setBanner({ message: _("Failed to clear old items: {error}", { error: message }), type: "error" });
    notify(_("Failed to clear old quarantine items: {error}", { error: message }), "error");
  };

  const askCleanupOld = async () => {
    const asked = visit.current;
    try {
      const result = await request<unknown>("quarantine.count_old", { days: CLEANUP_DAYS });
      if (asked !== visit.current || !activeRef.current) return;
      const ids = result && typeof result === "object" ? fieldValue(result, "ids", "ids") : undefined;
      const unplaced = result && typeof result === "object" ? fieldValue(result, "unplaced", "unplaced") : undefined;
      if (!Array.isArray(ids) || !ids.every((id) => typeof id === "number") || typeof unplaced !== "number") throw new Error(_("ClamUI returned an invalid cleanup result."));
      // The cleanup deletes exactly these entries, the ones the dialog counted.
      if (ids.length > 0) setOldItems({ ids, unplaced });
      else setBanner({ message: _("No quarantined files are older than 30 days."), type: "warning" });
    } catch (error) {
      if (asked !== visit.current || !activeRef.current) return;
      reportCleanupFailure(error);
    }
  };

  const cleanupOld = async (ids: number[]) => {
    setOldItems(null);
    try {
      const result = await request<unknown>("quarantine.cleanup", { ids, days: CLEANUP_DAYS });
      const removed = result && typeof result === "object" ? fieldValue(result, "removed", "removed") : undefined;
      const failed = result && typeof result === "object" ? fieldValue(result, "failed", "failed") : undefined;
      if (typeof removed !== "number" || !Array.isArray(failed)) throw new Error(_("ClamUI returned an invalid cleanup result."));
      if (failed.length > 0) {
        setBanner({
          message: ngettext(
            // Translators: {count} is the number of old quarantined files that could not be deleted.
            "{count} old quarantine entry could not be deleted. It is still listed.",
            "{count} old quarantine entries could not be deleted. They are still listed.",
            failed.length,
            { count: failed.length },
          ),
          type: "error",
        });
      } else {
        setBanner({
          message: removed > 0
            ? ngettext(
                "Removed {count} old quarantine entry.",
                "Removed {count} old quarantine entries.",
                removed,
                { count: removed },
              )
            : _("No old entries found to remove."),
          type: removed > 0 ? "success" : "warning",
        });
      }
      if (removed > 0) await refreshEntries();
    } catch (error) {
      reportCleanupFailure(error);
    }
  };

  const actOnEntry = async () => {
    if (!confirmation) return;
    const { action, entry } = confirmation;
    try {
      const response = await request<unknown>(`quarantine.${action}`, { id: entry.id });
      const result = parseResult(response);
      if (!result) throw new Error(_("ClamUI returned an invalid quarantine result."));
      setConfirmation(null);
      if (result.status === "success") {
        setBanner({ message: action === "restore" ? _("File restored successfully.") : _("File deleted successfully."), type: "success" });
        await refreshEntries();
        return;
      }
      if (result.status === "database_error") {
        setBanner({ message: result.errorMessage ?? (action === "restore" ? _("File restored, but the database entry could not be removed.") : _("File deleted, but the database entry could not be removed.")), type: "warning" });
        await refreshEntries();
        return;
      }
      setBanner({ message: result.errorMessage ?? (action === "restore" ? _("Failed to restore quarantined file ({status}).", { status: result.status }) : _("Failed to delete quarantined file ({status}).", { status: result.status })), type: "error" });
    } catch (error) {
      const message = errorMessage(error);
      const failure = action === "restore"
        ? _("Failed to restore quarantined file: {error}", { error: message })
        : _("Failed to delete quarantined file: {error}", { error: message });
      setConfirmation(null);
      setBanner({ message: failure, type: "error" });
      notify(failure, "error");
    }
  };

  return <main className="page quarantine-page">
    <header className="page-header">
      {/* The window header already shows the page title. */}
      <div>
        <p>{_("Secure storage for isolated threats.")}</p>
      </div>
    </header>
    {banner && <div className={`status-banner ${banner.type}`} role="status"><span>{banner.message}</span><button className="icon-button" type="button" aria-label={_("Dismiss")} title={_("Dismiss")} onClick={() => setBanner(null)}><Icon name="close" /></button></div>}
    <section aria-labelledby="storage-heading">
      <header className="section-header"><div><h2 id="storage-heading">{_("Quarantine Storage")}</h2></div></header>
      <dl className="grouped-list summary-list">
        <div className="group-row"><dt>{_("Total Size")}</dt><dd>{data ? formatFileSize(data.totalSize) : _("Calculating…")}</dd></div>
        <div className="group-row"><dt>{_("Items")}</dt><dd>{appliedSearch
          ? ngettext("{filtered} of {total} item", "{filtered} of {total} items", data?.entryCount ?? 0, { filtered: data?.matchedCount ?? 0, total: data?.entryCount ?? 0 })
          : ngettext("{count} item", "{count} items", data?.entryCount ?? 0, { count: data?.entryCount ?? 0 })}</dd></div>
      </dl>
    </section>
    <section aria-labelledby="files-heading">
      <header className="section-header">
        <div><h2 id="files-heading">{_("Quarantined Files")}</h2><p>{_("Detected threats isolated from your system.")}</p></div>
        <div className="actions">
          <button className="button" type="button" onClick={() => void refreshEntries(true)} disabled={loading}><Icon name="refresh" />{_("Refresh")}</button>
          <button className="button" type="button" onClick={() => void askCleanupOld()} disabled={!data?.entryCount}>{_("Delete Items Older Than 30 Days")}</button>
        </div>
      </header>
      <label className="search-field">{_("Search by threat name or path")}<input type="search" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
      {loading ? <p className="muted">{_("Loading quarantine entries…")}</p> : !data || data.entryCount === 0 ? <p className="empty-state">{_("No Quarantined Files. Detected threats will be isolated here for review.")}</p> : appliedSearch && data.matchedCount === 0 ? <p className="empty-state">{_("No matching entries. Try a different search term.")}</p> : data.entries.length === 0 ? <p className="empty-state">{_("No entries on this page.")}</p> : <div className="grouped-list quarantine-list" role="list">{data.entries.map((entry) => <article className="group-row quarantine-entry" role="listitem" key={entry.id}>
        <div className="quarantine-entry-content row-copy">
          <header><h3 className="row-title">{entry.threatName || _("Unknown Threat")}</h3></header>
          <p className="path-value">{_("Path")}: {entry.originalPath}</p>
          <dl className="metadata"><div><dt>{_("Quarantined")}</dt><dd>{formatDate(entry.detectionDate)}</dd></div><div><dt>{_("Size")}</dt><dd>{formatFileSize(entry.fileSize)}</dd></div></dl>
        </div>
        <div className="actions"><button className="button" type="button" onClick={() => setConfirmation({ action: "restore", entry })}>{_("Restore")}</button><button type="button" className="button destructive" onClick={() => setConfirmation({ action: "delete", entry })}>{_("Delete")}</button></div>
      </article>)}</div>}
      {!loading && data && (cursorHistory.length > 1 || data.nextCursor) && <div className="pagination-actions"><button className="button" type="button" onClick={showPreviousPage} disabled={cursorHistory.length < 2}>{_("Previous")}</button><button className="button" type="button" onClick={showNextPage} disabled={!data.nextCursor}>{_("Next")}</button></div>}
    </section>
    {confirmation && <Modal title={confirmation.action === "restore" ? _("Restore Quarantined File?") : _("Permanently Delete File?")} onClose={() => setConfirmation(null)}><p>{confirmation.action === "restore" ? _(
      // Translators: Preserve the {threat} and {path} placeholders; they are runtime threat and file-path values. Use quotation marks appropriate for your language.
      "This file was detected as '{threat}'. It will be restored to {path}.",
      { threat: confirmation.entry.threatName || _("Unknown Threat"), path: confirmation.entry.originalPath },
    ) : _(
      // Translators: Preserve the {path} and {threat} placeholders; they are runtime file-path and threat values. Use quotation marks appropriate for your language.
      "The quarantined file from {path} ('{threat}') will be permanently deleted. This action cannot be undone.",
      { path: confirmation.entry.originalPath, threat: confirmation.entry.threatName || _("Unknown Threat") },
    )}</p><div className="button-row"><button type="button" onClick={() => setConfirmation(null)}>{_("Cancel")}</button><button type="button" className="destructive" onClick={() => void actOnEntry()}>{confirmation.action === "restore" ? _("Restore Anyway") : _("Delete")}</button></div></Modal>}
    {oldItems !== null && <Modal title={ngettext(
      // Translators: {count} is the number of quarantined files that will be deleted.
      "Delete {count} Item Older Than 30 Days?",
      "Delete {count} Items Older Than 30 Days?",
      oldItems.ids.length,
      { count: oldItems.ids.length },
    )} onClose={() => setOldItems(null)}><p>{_("Quarantined files detected more than 30 days ago will be permanently deleted. This action cannot be undone.")}</p>{oldItems.unplaced > 0 && <p>{ngettext(
      // Translators: {count} is the number of quarantined files whose detection time cannot be read reliably, for example from a daylight saving time change.
      "{count} file with an unclear detection time is kept.",
      "{count} files with an unclear detection time are kept.",
      oldItems.unplaced,
      { count: oldItems.unplaced },
    )}</p>}<div className="button-row"><button type="button" onClick={() => setOldItems(null)}>{_("Cancel")}</button><button type="button" className="destructive" onClick={() => void cleanupOld(oldItems.ids)}>{_("Delete")}</button></div></Modal>}
  </main>;
}
