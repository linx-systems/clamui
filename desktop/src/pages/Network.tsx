import { useCallback, useEffect, useMemo, useRef, useState, type JSX } from "react";

import {
  copyText,
  networkSnapshot,
  networkSnapshotPrivileged,
  notify,
  openExternal,
  request,
  type NetworkEndpoint,
  type NetworkReachability,
  type NetworkSnapshot,
  type NetworkSocket,
} from "../api";
import { Icon } from "../Icon";
import { _, ngettext } from "../i18n";
import { Modal } from "../Modal";
import {
  DEFAULT_NETWORK_VIEW,
  DEFAULT_SORT,
  copyableEndpoint,
  createLayoutPreference,
  formatCapturedAt,
  formatEndpoint,
  groupByProcess,
  hasSocketsWithoutProcess,
  nextSort,
  requestPrivilegedSnapshot,
  snapshotFrom,
  socketMatches,
  sortSockets,
  virustotalUrl,
  type NetworkView,
  type ProcessGroup,
  type SocketSort,
  type SortKey,
} from "../networkView";

type SocketFilter = "all" | "listener" | "connection";
type VirusTotalConfirmation = { address: string; url: string };
type OnVirusTotal = (endpoint: NetworkEndpoint) => void;

const PAGE_SIZE = 50;

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function reachabilityLabel(reachability: NetworkReachability): string {
  switch (reachability) {
    case "network":
      return _("Reachable from the network");
    case "local":
      return _("This computer only");
    case "connection":
      return _("Outgoing or connected");
  }
}

function ReachabilityPill({ reachability }: { reachability: NetworkReachability }): JSX.Element {
  return <span className={`network-pill ${reachability}`}>{reachabilityLabel(reachability)}</span>;
}

function columnLabel(key: SortKey): string {
  switch (key) {
    case "protocol":
      return _("Protocol");
    case "port":
      return _("Port");
    case "service":
      // Translators: Column heading for well-known network service names such as DNS or HTTPS.
      return _("Service");
    case "local":
      // Translators: Column heading for the local network address of a socket.
      return _("Local");
    case "remote":
      // Translators: Column heading for the other side of a network connection.
      return _("Peer");
    case "process":
      // Translators: Column heading for the program that owns a network socket.
      return _("Program");
  }
}

function EndpointCell({ endpoint, label, onVirusTotal }: { endpoint: NetworkEndpoint; label: string; onVirusTotal: OnVirusTotal }): JSX.Element {
  const formatted = formatEndpoint(endpoint);
  const reportUrl = virustotalUrl(endpoint);
  const copyLabel = _(
    // Translators: Preserve the {label} placeholder. It is the translated endpoint label, such as “Local address”.
    "Copy {label}",
    { label },
  );
  const copy = async (): Promise<void> => {
    try {
      await copyText(copyableEndpoint(endpoint));
      notify(_("Address copied to clipboard"), "success");
    } catch (error) {
      notify(_(
        // Translators: Preserve the {error} placeholder. It is a technical clipboard error.
        "Could not copy address: {error}",
        { error: errorText(error) },
      ), "error");
    }
  };
  return <div className="network-endpoint">
    <code className="monospace network-address">{formatted}</code>
    {endpoint.scope ? <span className="network-scope" title={_("Network interface")}>{endpoint.scope}</span> : null}
    <span className="network-row-actions">
      <button className="button icon-button network-icon-action" onClick={() => void copy()} type="button" title={copyLabel} aria-label={copyLabel}>
        <Icon name="copy" />
      </button>
      {reportUrl ? <button className="button icon-button network-icon-action" onClick={() => onVirusTotal(endpoint)} type="button" title={_("Open VirusTotal IP report")} aria-label={_("Open VirusTotal IP report")} data-network-vt-open="true">
        <Icon name="external-link" />
      </button> : null}
    </span>
  </div>;
}

function ProcessCell({ socket }: { socket: NetworkSocket }): JSX.Element {
  if (socket.processes.length === 0) {
    return <span className="muted">{_("Unknown")}</span>;
  }
  return <ul className="network-process-list">
    {socket.processes.map((process) => <li key={`${process.pid}-${process.name}`}>
      <span className="network-process-name">{process.name}</span>
      <span className="network-pid">{_(
        // Translators: Preserve the {pid} placeholder. It is a numeric process ID.
        "PID {pid}",
        { pid: process.pid },
      )}</span>
    </li>)}
  </ul>;
}

function socketKey(socket: NetworkSocket, index: number): string {
  return `${socket.protocol}-${socket.kind}-${socket.local.address}:${socket.local.port ?? ""}-${socket.remote ? `${socket.remote.address}:${socket.remote.port ?? ""}` : "none"}-${index}`;
}

function SortHeader({ column, sort, onSort }: { column: SortKey; sort: SocketSort; onSort?: (key: SortKey) => void }): JSX.Element {
  const active = sort.key === column;
  const label = columnLabel(column);
  if (!onSort) {
    return <th scope="col">{label}</th>;
  }
  return <th scope="col" aria-sort={active ? sort.direction : "none"}>
    <button className="network-sort" onClick={() => onSort(column)} type="button" data-network-sort={column}>
      {label}
      <Icon name={active && sort.direction === "descending" ? "chevron-down" : "chevron-up"} className={active ? "" : "network-sort-idle"} />
    </button>
  </th>;
}

export function SocketTable({ sockets, sort, onSort, showProcess, label, onVirusTotal }: {
  sockets: NetworkSocket[];
  sort: SocketSort;
  onSort?: (key: SortKey) => void;
  showProcess: boolean;
  label: string;
  onVirusTotal: OnVirusTotal;
}): JSX.Element {
  const columns: SortKey[] = showProcess ? ["protocol", "port", "service", "local", "remote", "process"] : ["protocol", "port", "service", "local", "remote"];
  return <div className="network-table-scroll" role="region" aria-label={label} tabIndex={0}>
    <table className="table network-table">
      <thead><tr>{columns.map((column) => <SortHeader key={column} column={column} sort={sort} onSort={onSort} />)}</tr></thead>
      <tbody>
        {sockets.map((socket, index) => <tr key={socketKey(socket, index)} data-network-row={socket.reachability}>
          <td><span className="network-protocol">{socket.protocol.toUpperCase()}</span></td>
          <td className="network-port">{socket.local.port ?? "–"}</td>
          <td>{socket.service ?? <span className="muted">–</span>}</td>
          <td>
            <EndpointCell endpoint={socket.local} label={_("Local address")} onVirusTotal={onVirusTotal} />
            <ReachabilityPill reachability={socket.reachability} />
          </td>
          <td>{socket.remote ? <EndpointCell endpoint={socket.remote} label={_("Remote address")} onVirusTotal={onVirusTotal} /> : <span className="muted">–</span>}</td>
          {showProcess ? <td><ProcessCell socket={socket} /></td> : null}
        </tr>)}
      </tbody>
    </table>
  </div>;
}

/** Explains missing program names once. Nothing renders when every socket has a program or the snapshot already has administrator rights. */
export function ProcessNotice({ snapshot }: { snapshot: NetworkSnapshot }): JSX.Element | null {
  if (snapshot.privileged || !hasSocketsWithoutProcess(snapshot)) {
    return null;
  }
  return <p className="notice network-process-notice" data-network-process-notice="true">
    {_("Some entries show no program. Without administrator rights, the system hides programs that belong to other users.")}
  </p>;
}

/** Offers an administrator snapshot whenever the backend can take one; otherwise nothing. */
export function AdminButton({ snapshot, busy, waiting, onLoadAll }: { snapshot: NetworkSnapshot; busy: boolean; waiting: boolean; onLoadAll: () => void }): JSX.Element | null {
  if (snapshot.privileged || !snapshot.privileged_available) {
    return null;
  }
  return <button className="button" disabled={busy} onClick={onLoadAll} type="button" data-network-privileged="true">
    <Icon name="shield" />{waiting ? _("Waiting for authorization…") : _("Show All Processes (Administrator)")}
  </button>;
}

/** The backend's reason why no administrator snapshot is possible, shown only when it gave one. */
export function AdminUnavailableReason({ snapshot }: { snapshot: NetworkSnapshot }): JSX.Element | null {
  if (snapshot.privileged || snapshot.privileged_available || !snapshot.privileged_unavailable_reason) {
    return null;
  }
  return <span className="network-privileged-reason" data-network-privileged-reason="true">{snapshot.privileged_unavailable_reason}</span>;
}

export function GroupedView({ groups, sort, expanded, onVirusTotal }: { groups: ProcessGroup[]; sort: SocketSort; expanded: boolean; onVirusTotal: OnVirusTotal }): JSX.Element {
  return <div className="network-groups">
    {groups.map((group) => {
      const name = group.process ? group.process.name : _("Without process information");
      return <details key={group.key} className="network-group" open={expanded || undefined} data-network-group={group.process ? group.process.pid : "none"}>
        <summary>
          <Icon name="chevron-down" className="network-group-chevron" />
          <span className="network-group-name">{name}</span>
          {group.process ? <span className="network-pid">{_(
            // Translators: Preserve the {pid} placeholder. It is a numeric process ID.
            "PID {pid}",
            { pid: group.process.pid },
          )}</span> : null}
          <span className="network-group-count">{ngettext(
            // Translators: Preserve the {count} placeholder. It is the number of sockets of one program.
            "{count} entry",
            "{count} entries",
            group.sockets.length,
          )}</span>
          {group.networkCount > 0 ? <span className="network-pill network">{ngettext(
            // Translators: Preserve the {count} placeholder. It counts the ports of one program that other computers can reach.
            "{count} open to the network",
            "{count} open to the network",
            group.networkCount,
          )}</span> : null}
        </summary>
        <SocketTable sockets={sortSockets(group.sockets, sort)} sort={sort} showProcess={false} label={name} onVirusTotal={onVirusTotal} />
      </details>;
    })}
  </div>;
}

export default function Network(): JSX.Element {
  const [snapshot, setSnapshot] = useState<NetworkSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<SocketFilter>("all");
  const [search, setSearch] = useState("");
  const [shown, setShown] = useState(PAGE_SIZE);
  const [view, setView] = useState<NetworkView>(DEFAULT_NETWORK_VIEW);
  const [sort, setSort] = useState<SocketSort>(DEFAULT_SORT);
  const [privilegedBusy, setPrivilegedBusy] = useState(false);
  const [privilegedError, setPrivilegedError] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<VirusTotalConfirmation | null>(null);
  const [openingReport, setOpeningReport] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const requestSequence = useRef(0);

  const refresh = useCallback(async (): Promise<void> => {
    const sequence = ++requestSequence.current;
    setLoading(true);
    setError(null);
    setPrivilegedError(null);
    setPrivilegedBusy(false);
    try {
      const response = snapshotFrom(await networkSnapshot());
      if (requestSequence.current !== sequence) {
        return;
      }
      if (!response) {
        throw new Error("invalid network snapshot");
      }
      setSnapshot(response);
      setShown(PAGE_SIZE);
    } catch {
      if (requestSequence.current === sequence) {
        setSnapshot(null);
        setError(_("Could not load network connections. Try again."));
      }
    } finally {
      if (requestSequence.current === sequence) {
        setLoading(false);
      }
    }
  }, []);

  const loadPrivileged = async (): Promise<void> => {
    const sequence = ++requestSequence.current;
    setPrivilegedBusy(true);
    setPrivilegedError(null);
    const outcome = await requestPrivilegedSnapshot(networkSnapshotPrivileged);
    if (requestSequence.current !== sequence) {
      return;
    }
    setPrivilegedBusy(false);
    if (outcome.kind === "snapshot") {
      setSnapshot(outcome.snapshot);
      setShown(PAGE_SIZE);
    } else if (outcome.kind === "error") {
      setPrivilegedError(_(
        // Translators: Preserve the {error} placeholder. It is a technical error from the administrator socket snapshot.
        "Could not load all processes: {error}",
        { error: outcome.message },
      ));
    }
  };

  useEffect(() => {
    void refresh();
    return () => {
      requestSequence.current += 1;
    };
  }, [refresh]);

  const layout = useRef<ReturnType<typeof createLayoutPreference> | null>(null);
  layout.current ??= createLayoutPreference(
    (next) => request("settings.update", { network_view: next }),
    setView,
    (saveError) => notify(_(
      // Translators: Preserve the {error} placeholder. It is a technical settings error.
      "Could not save the network layout: {error}",
      { error: errorText(saveError) },
    ), "error"),
  );

  useEffect(() => {
    let active = true;
    request<Record<string, unknown>>("settings.get")
      .then((settings) => {
        if (active) layout.current?.loaded(settings?.network_view);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  const chooseView = (next: NetworkView): void => {
    // Every explicit click counts, including one on the layout already shown.
    void layout.current?.choose(next);
  };

  const normalizedSearch = search.trim().toLocaleLowerCase();
  const sockets = useMemo(() => sortSockets(snapshot?.sockets.filter((socket) => (
    (filter === "all" || socket.kind === filter) && socketMatches(socket, normalizedSearch)
  )) ?? [], sort), [filter, normalizedSearch, snapshot, sort]);
  const groups = useMemo(() => groupByProcess(sockets), [sockets]);
  const visibleSockets = sockets.slice(0, shown);
  const isUnavailable = snapshot?.status === "unavailable";

  const selectVirusTotal = (endpoint: NetworkEndpoint): void => {
    const url = virustotalUrl(endpoint);
    if (!url) {
      return;
    }
    setReportError(null);
    setConfirmation({ address: endpoint.address, url });
  };

  const openVirusTotal = async (): Promise<void> => {
    if (!confirmation) {
      return;
    }
    const expected = virustotalUrl({ address: confirmation.address, virustotal_url: confirmation.url });
    if (!expected || confirmation.url !== expected) {
      setReportError(_("The VirusTotal report address was invalid."));
      return;
    }
    setOpeningReport(true);
    setReportError(null);
    try {
      await openExternal(expected);
      setConfirmation(null);
    } catch (openError) {
      setReportError(_(
        // Translators: Preserve the {error} placeholder. It is a technical browser-opening error.
        "Could not open VirusTotal: {error}",
        { error: errorText(openError) },
      ));
    } finally {
      setOpeningReport(false);
    }
  };

  const resetFilters = (nextFilter: SocketFilter): void => {
    setFilter(nextFilter);
    setShown(PAGE_SIZE);
  };

  const changeSort = (key: SortKey): void => {
    setSort((current) => nextSort(current, key));
  };

  return <main className="page network-page" aria-labelledby="network-title">
    <header className="page-header">
      <div>
        <h1 id="network-title">{_("Network Connections")}</h1>
        <p>{_("View the current listening ports and socket peers from one local snapshot.")}</p>
      </div>
      <div className="actions">
        {snapshot && !isUnavailable ? <AdminButton snapshot={snapshot} busy={privilegedBusy || loading} waiting={privilegedBusy} onLoadAll={() => void loadPrivileged()} /> : null}
        <button className="button" disabled={loading || privilegedBusy} onClick={() => void refresh()} type="button" data-network-refresh="true">
          <Icon name="refresh" />{loading ? (snapshot ? _("Refreshing…") : _("Loading…")) : _("Refresh")}
        </button>
      </div>
    </header>

    {loading && !snapshot ? <div className="status-banner" role="status">{_("Loading network connections…")}</div> : null}
    {error ? <section className="network-state error-banner" role="alert"><span>{error}</span><button className="button" onClick={() => void refresh()} type="button">{_("Retry")}</button></section> : null}
    {isUnavailable ? <section className="network-state notice warning" role="status"><span>{_("Network information is unavailable. Check that the system socket tool is installed and try again.")}</span><button className="button" disabled={loading} onClick={() => void refresh()} type="button">{_("Retry")}</button></section> : null}

    {snapshot && !isUnavailable ? <>
      {(snapshot.status === "partial" || snapshot.limited) ? <p className="notice warning" role="status">{snapshot.limited ? _("The socket list was limited. This snapshot may be incomplete.") : _("Some socket records could not be read. This snapshot may be incomplete.")}</p> : null}
      {privilegedError ? <p className="notice error" role="alert">{privilegedError}</p> : null}
      <ProcessNotice snapshot={snapshot} />
      <p className="network-capture-time muted">
        {_(
          // Translators: Preserve the {time} placeholder. It is the local date and time of the snapshot.
          "Captured at {time}",
          { time: formatCapturedAt(snapshot.captured_at, document.documentElement.lang) },
        )}
        {snapshot.privileged ? <span className="network-privileged-badge" data-network-privileged-badge="true"><Icon name="shield" />{_("Captured with administrator rights")}</span> : null}
        <AdminUnavailableReason snapshot={snapshot} />
      </p>
      <div className="network-toolbar">
        <div className="segmented-control" role="group" aria-label={_("Network socket filter")}>
          <button aria-pressed={filter === "all"} onClick={() => resetFilters("all")} type="button" data-network-filter="all">{_("All")}</button>
          <button aria-pressed={filter === "listener"} onClick={() => resetFilters("listener")} type="button" data-network-filter="listener">{_("Open Ports")}</button>
          <button aria-pressed={filter === "connection"} onClick={() => resetFilters("connection")} type="button" data-network-filter="connection">{_("Connections")}</button>
        </div>
        <label className="search-field network-search"><span className="sr-only">{_("Search sockets")}</span><input value={search} onChange={(event) => { setSearch(event.currentTarget.value); setShown(PAGE_SIZE); }} placeholder={_("Search address, port, service, program, or PID")} type="search" /></label>
        <div className="segmented-control network-view-switch" role="group" aria-label={_("Network layout")}>
          <button aria-pressed={view === "table"} onClick={() => chooseView("table")} type="button" data-network-view="table">{_("Table")}</button>
          <button aria-pressed={view === "grouped"} onClick={() => chooseView("grouped")} type="button" data-network-view="grouped">{_("By Program")}</button>
        </div>
      </div>
      {snapshot.sockets.length === 0
        ? <div className="grouped-list empty-state">{snapshot.status === "partial" || snapshot.unparsed_lines > 0 ? _("No socket records could be read from this snapshot.") : _("No network sockets were found in this snapshot.")}</div>
        : sockets.length === 0
          ? <div className="grouped-list empty-state">{_("No sockets match the current filters.")}</div>
          : view === "grouped"
            ? <GroupedView groups={groups} sort={sort} expanded={normalizedSearch !== ""} onVirusTotal={selectVirusTotal} />
            : <>
              <SocketTable sockets={visibleSockets} sort={sort} onSort={changeSort} showProcess label={_("Network sockets")} onVirusTotal={selectVirusTotal} />
              <div className="network-pagination"><p>{ngettext(
                // Translators: Preserve the {shown} and {count} placeholders. Both are socket counts.
                "Showing {shown} of {count} matching socket",
                "Showing {shown} of {count} matching sockets",
                sockets.length,
                { shown: visibleSockets.length, count: sockets.length },
              )}</p>{shown < sockets.length ? <button className="button" onClick={() => setShown((current) => Math.min(current + PAGE_SIZE, sockets.length))} type="button" data-network-load-more="true">{_("Load More")}</button> : null}</div>
            </>}
    </> : null}

    {confirmation ? <Modal title={_("Open VirusTotal IP report")} onClose={() => { if (!openingReport) setConfirmation(null); }} busy={openingReport}>
      <p>{_(
        // Translators: Preserve the {address} placeholder; it is an IP address that will be disclosed to VirusTotal through the browser.
        "Opening this report sends the IP address {address} to VirusTotal through your browser. Do not check sensitive IP addresses.",
        { address: confirmation.address },
      )}</p>
      <p>{_("No port, process information, or API key is sent by ClamUI.")}</p>
      {reportError ? <p className="error" role="alert">{reportError}</p> : null}
      <div className="dialog-actions"><button className="button" disabled={openingReport} onClick={() => setConfirmation(null)} type="button" data-network-vt-cancel="true">{_("Cancel")}</button><button className="button primary" disabled={openingReport} onClick={() => void openVirusTotal()} type="button" data-network-vt-confirm="true"><Icon name="external-link" />{openingReport ? _("Opening…") : _("Open in browser")}</button></div>
    </Modal> : null}
  </main>;
}
