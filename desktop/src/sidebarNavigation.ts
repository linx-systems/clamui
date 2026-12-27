import type { IconName } from "./Icon";
import type { PageId } from "./pageId";

export const DOCUMENTATION_URL = "https://clamui.com/docs/";

export type Destination = {
  id: Exclude<PageId, "preferences">;
  /** Keyboard shortcut, or null for pages that have none. */
  shortcut: string | null;
  icon: IconName;
  /** Secondary pages sit in the collapsible "More" group of the sidebar. */
  more: boolean;
};

// The Ctrl+1..9 shortcuts keep the order they always had, also for the pages
// that moved into the "More" group.
export const destinations: Destination[] = [
  { id: "dashboard", shortcut: "Ctrl+1", icon: "home", more: false },
  { id: "scan", shortcut: "Ctrl+2", icon: "search", more: false },
  { id: "database", shortcut: "Ctrl+3", icon: "database", more: false },
  { id: "logs", shortcut: "Ctrl+4", icon: "logs", more: true },
  { id: "components", shortcut: "Ctrl+5", icon: "components", more: true },
  { id: "quarantine", shortcut: "Ctrl+6", icon: "shield", more: false },
  { id: "statistics", shortcut: "Ctrl+7", icon: "statistics", more: true },
  { id: "audit", shortcut: "Ctrl+8", icon: "audit", more: true },
  { id: "network", shortcut: "Ctrl+9", icon: "network", more: true },
  { id: "results", shortcut: null, icon: "logs", more: true },
  { id: "profiles", shortcut: null, icon: "folder", more: true },
];

export const primaryDestinations = destinations.filter((destination) => !destination.more);
export const moreDestinations = destinations.filter((destination) => destination.more);

export function destinationForShortcut(shortcut: string): Destination | undefined {
  return destinations.find((destination) => destination.shortcut === shortcut);
}

/** Whether the page is reached through the collapsible "More" group. */
export function isMorePage(page: PageId): boolean {
  return moreDestinations.some((destination) => destination.id === page);
}
