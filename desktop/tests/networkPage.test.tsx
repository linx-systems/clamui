import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { GroupedView, ProcessNotice, SocketTable } from "../src/pages/Network";
import { DEFAULT_SORT, groupByProcess, snapshotFrom, sortSockets } from "../src/networkView";
import { rawSnapshot } from "./fixtures/networkSnapshot";

const sockets = sortSockets(snapshotFrom(rawSnapshot())?.sockets ?? [], DEFAULT_SORT);
const noop = (): void => undefined;

describe("network table markup", () => {
  const markup = renderToStaticMarkup(createElement(SocketTable, { sockets, sort: DEFAULT_SORT, onSort: noop, showProcess: true, label: "Network sockets", onVirusTotal: noop }));

  test("marks the sorted column for assistive technology", () => {
    expect(markup).toContain('aria-sort="ascending"');
    expect(markup.match(/aria-sort="none"/g)).toHaveLength(5);
    expect(markup.match(/data-network-sort=/g)).toHaveLength(6);
  });

  test("shows reachability in words instead of raw socket states", () => {
    for (const state of ["UNCONN", "LISTEN", "ESTAB"]) {
      expect(markup).not.toContain(state);
    }
    expect(markup.match(/Reachable from the network/g)).toHaveLength(4);
    expect(markup.match(/This computer only/g)).toHaveLength(1);
    expect(markup.match(/Outgoing or connected/g)).toHaveLength(2);
  });

  test("shows the scope beside the IP, not inside the address", () => {
    expect(markup).not.toContain("%lo");
    expect(markup).toContain(">127.0.0.53:53</code>");
    expect(markup).toContain('class="network-scope" title="Network interface">lo</span>');
  });

  test("renders a VirusTotal button only for the public peer", () => {
    expect(markup.match(/data-network-vt-open="true"/g)).toHaveLength(1);
    expect(markup).not.toMatch(/<button[^>]*disabled/);
  });

  test("keeps the table in its own keyboard-scrollable region", () => {
    expect(markup).toMatch(/<div class="network-table-scroll" role="region" aria-label="Network sockets" tabindex="0">/);
  });
});

describe("grouped network markup", () => {
  const markup = renderToStaticMarkup(createElement(GroupedView, { groups: groupByProcess(sockets), sort: DEFAULT_SORT, expanded: false, onVirusTotal: noop }));

  test("lists each program with counts and the program-less group last", () => {
    const order = [...markup.matchAll(/data-network-group="([^"]+)"/g)].map((match) => match[1]);
    expect(order).toEqual(["48211", "2954", "3170", "none"]);
    expect(markup).toContain("1 entry");
    expect(markup).toContain("4 entries");
    expect(markup).toContain("2 open to the network");
    expect(markup).toContain("Without process information");
  });

  test("does not repeat the program column inside a group", () => {
    expect(markup).not.toContain("data-network-sort=");
    expect(markup).not.toContain(">Program<");
  });
});

describe("process notice", () => {
  const notice = (overrides: Record<string, unknown>) => {
    const snapshot = snapshotFrom(rawSnapshot(overrides));
    if (!snapshot) throw new Error("did not parse");
    return renderToStaticMarkup(createElement(ProcessNotice, { snapshot, busy: false, waiting: false, onLoadAll: noop }));
  };
  const withPrograms = rawSnapshot().sockets as Record<string, unknown>[];
  const allOwned = withPrograms.map((socket) => ({ ...socket, processes: [{ name: "x", pid: 1 }] }));

  test("offers the administrator snapshot when programs are missing", () => {
    const markup = notice({});
    expect(markup).toContain("data-network-privileged=\"true\"");
    expect(markup).not.toContain("data-network-privileged-reason");
  });

  test("shows the reason instead of a button when the backend cannot elevate", () => {
    const markup = notice({ privileged_available: false, privileged_unavailable_reason: "pkexec is not installed." });
    expect(markup).toContain("pkexec is not installed.");
    expect(markup).not.toContain("<button");
  });

  test("renders nothing when every socket has a program, even without a reason", () => {
    expect(notice({ sockets: allOwned, privileged_available: false, privileged_unavailable_reason: null })).toBe("");
  });

  test("renders nothing for an administrator snapshot", () => {
    expect(notice({ privileged: true })).toBe("");
  });

  test("shows no empty reason when elevation is off without one", () => {
    const markup = notice({ privileged_available: false, privileged_unavailable_reason: null });
    expect(markup).not.toContain("<button");
    expect(markup).not.toContain("network-privileged-reason");
  });
});
