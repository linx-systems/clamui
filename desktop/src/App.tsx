import { useCallback, useEffect, useMemo, useRef, useState, type ComponentType, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";

import clamuiLogo from "./assets/clamui-logo.svg";
import { applyAccentColor, followColorScheme } from "./accentColor";
import { appearance } from "./appearance";
import {
  closeApplication,
  type CloseAction,
  credits as loadCredits,
  notify,
  onEvent,
  openExternal,
  openPaths,
  request,
  RESTART_BLOCKED_BY_SCAN,
  restartApplication,
  startupState,
  type NativeEvent,
  type Credits,
  errorMessage,
} from "./api";
import {
  ConfigurationRecoveryDialog,
  ConfigurationRecoveryProvider,
  type ManualConfiguration,
} from "./ConfigurationRecovery";
import { helperStatusSentence, HelperTrustErrorDialog } from "./HelperTrustErrorDialog";
import { helperOnboardingView, HelperUnavailableNotice } from "./HelperUnavailableNotice";
import { PowerOffDialog } from "./PowerOffDialog";
import {
  helperStatusFrom,
  helperTrustFailure,
  isHelperTrustError,
  type HelperSaveFailure,
  type HelperStatus,
} from "./helperTrustError";
import { Icon } from "./Icon";
import { _, activeCatalog } from "./i18n";
import { INITIAL_MOUNTED_PAGES } from "./initialMountedPages";
import { Modal } from "./Modal";
import { isRestartRefusal, restartFailureMessage } from "./restart";
import { DOCUMENTATION_URL, destinationForShortcut, isMorePage, moreDestinations, primaryDestinations, type Destination } from "./sidebarNavigation";
import { runToastAction, toastRequestFrom, toastTimeout, type ToastRequest } from "./toast";
import type { PageId } from "./pageId";
import Audit from "./pages/Audit";
import Components from "./pages/Components";
import Dashboard from "./pages/Dashboard";
import Database from "./pages/Database";
import Logs from "./pages/Logs";
import Network from "./pages/Network";
import Preferences, { type PreferencesHandle } from "./pages/Preferences";
import Profiles from "./pages/Profiles";
import Quarantine from "./pages/Quarantine";
import Results from "./pages/Results";
import Scan from "./pages/Scan";
import Statistics from "./pages/Statistics";
import { useHeaderbarContextMenu, useHeaderbarDrag, WindowControls } from "./WindowControls";

function reportWindowError(error: unknown): void {
  notify(errorMessage(error), "error");
}

type NavigationDetail = { page: PageId; args: Record<string, unknown> };
type Toast = ToastRequest & { id: number; pending?: boolean };
type StartupInfo = { version: string; trayAvailable: boolean };
const pageComponents: Record<Exclude<PageId, "database" | "dashboard" | "preferences">, ComponentType<{ active: boolean }>> = {
  scan: Scan,
  logs: Logs,
  components: Components,
  quarantine: Quarantine,
  statistics: Statistics,
  audit: Audit,
  network: Network,
  profiles: Profiles,
  results: Results,
};

const PROJECT_URL = "https://github.com/linx-systems/clamui";
const ISSUES_URL = "https://github.com/linx-systems/clamui/issues";

function safeHttpUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return (
      (url.protocol === "https:" || url.protocol === "http:") &&
      url.hostname &&
      !url.username &&
      !url.password
    ) ? url.toString() : null;
  } catch {
    return null;
  }
}

function contributorCredit(line: string): { name: string; url: string | null } {
  const urlStart = line.lastIndexOf(" ");
  if (urlStart === -1) {
    return { name: line, url: null };
  }
  const url = safeHttpUrl(line.slice(urlStart + 1));
  return url ? { name: line.slice(0, urlStart), url } : { name: line, url: null };
}

function pageLabel(page: PageId): string {
  switch (page) {
    case "dashboard":
      return _("Dashboard");
    case "scan":
      return _("Scan");
    case "database":
      return _("Database");
    case "logs":
      return _("Logs");
    case "components":
      return _("Components");
    case "quarantine":
      return _("Quarantine");
    case "statistics":
      return _("Statistics");
    case "audit":
      return _("Audit");
    case "network":
      return _("Network");
    case "preferences":
      return _("Preferences");
    case "profiles":
      return _("Profiles");
    case "results":
      return _("Results");
  }
}
function isPageId(value: unknown): value is PageId {
  switch (value) {
    case "dashboard":
    case "scan":
    case "database":
    case "logs":
    case "components":
    case "quarantine":
    case "statistics":
    case "audit":
    case "network":
      return true;
    case "preferences":
    case "profiles":
    case "results":
      return true;
    default:
      return false;
  }
}

function navigationDetail(value: unknown): NavigationDetail | null {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    !("page" in value) ||
    !isPageId(value.page)
  ) {
    return null;
  }
  const args: Record<string, unknown> = {};
  if (
    "args" in value &&
    typeof value.args === "object" &&
    value.args !== null &&
    !Array.isArray(value.args)
  ) {
    for (const [key, argument] of Object.entries(value.args)) {
      args[key] = argument;
    }
  }
  return { page: value.page, args };
}

function localEvent(event: string, data: unknown = {}): void {
  window.dispatchEvent(new CustomEvent("clamui-event", { detail: { event, data } }));
}

function toastClass(type: Toast["type"]): string {
  switch (type) {
    case "success":
      return "toast success";
    case "error":
      return "toast error";
    case "warning":
      return "toast warning";
    default:
      return "toast";
  }
}

/**
 * `initialSystemTitlebar` comes from the startup state read before the first
 * render, so the headerbar does not change after the window appears.
 */
export default function App({ initialSystemTitlebar = null }: { initialSystemTitlebar?: boolean | null } = {}): ReactNode {
  const [activePage, setActivePage] = useState<PageId>("dashboard");
  const activePageRef = useRef<PageId>("dashboard");
  const [previousPage, setPreviousPage] = useState<Exclude<PageId, "preferences">>("dashboard");
  const [mountedPages, setMountedPages] = useState<Set<PageId>>(() => new Set(INITIAL_MOUNTED_PAGES));
  const preferencesRef = useRef<PreferencesHandle>(null);
  const [customSourceRequest, setCustomSourceRequest] = useState<{ fingerprint: string }>();
  const [preferencesSaveStatus, setPreferencesSaveStatus] = useState<{ dirty: boolean; busy: boolean }>({ dirty: false, busy: false });
  const flushPreferencesBeforeClose = useCallback(async (): Promise<void> => {
    if (activePageRef.current !== "preferences") return;
    try {
      await preferencesRef.current?.flush("full");
    } catch {
      // Best-effort: still proceed with closing even if the batched apply
      // failed. There is no Preferences UI left to show a persistent error
      // in once the application has quit.
    }
  }, []);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [helperTrustError, setHelperTrustError] = useState<{ rawError: string; status?: HelperStatus | null } | null>(null);
  const [recoveryConfigurations, setRecoveryConfigurations] = useState<readonly ManualConfiguration[] | null>(null);
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [moreExpanded, setMoreExpanded] = useState(false);
  const [aboutCredits, setAboutCredits] = useState<Credits | null>(null);
  const [aboutCreditsError, setAboutCreditsError] = useState<string | null>(null);
  const [closeOpen, setCloseOpen] = useState(false);
  const [scanCloseOpen, setScanCloseOpen] = useState(false);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [activity, setActivity] = useState<string | null>(null);
  const [scanJobId, setScanJobId] = useState<string | null>(null);
  const scanJobIdRef = useRef<string | null>(null);
  const pageScanIdsRef = useRef(new Set<string>());
  const helperInstallInFlightRef = useRef(false);
  const [openMenu, setOpenMenu] = useState<"targets" | null>(null);
  const targetMenuRef = useRef<HTMLDivElement>(null);
  const targetMenuButtonRef = useRef<HTMLButtonElement>(null);
  const [startupInfo, setStartupInfo] = useState<StartupInfo>({ version: "", trayAvailable: false });
  // null until the runtime reports which title bar the window uses.
  const [systemTitlebar, setSystemTitlebar] = useState<boolean | null>(initialSystemTitlebar);
  const [contentScrolled, setContentScrolled] = useState(false);
  const pageScrollRef = useRef<HTMLDivElement>(null);
  const [rememberCloseChoice, setRememberCloseChoice] = useState(false);
  // The runtime alone decides a close and names each of its prompts. These
  // hold the prompt on screen and the one whose answer is on its way, set at
  // once so two close events before a render see each other.
  const closePromptRef = useRef<number | null>(null);
  const closeConfirmingRef = useRef<number | null>(null);
  // The prompt this window dropped while the runtime has not yet taken the
  // dismissal. Reported again, it is dismissed again and never shown.
  const closeDroppedRef = useRef<number | null>(null);
  const [closeConfirming, setCloseConfirming] = useState(false);
  // What the prompt on screen asks for, as the runtime named it.
  const [closeIntent, setCloseIntent] = useState<"close" | "quit">("close");
  /** Tells the runtime the prompt `id` is dropped; rejects while it has not taken that. */
  const sendDismissal = useCallback(async (id: number): Promise<void> => {
    closeDroppedRef.current = id;
    await closeApplication("dismiss", { prompt: id });
    if (closeDroppedRef.current === id) closeDroppedRef.current = null;
  }, []);
  const hideClosePrompt = useCallback((id: number): void => {
    if (closePromptRef.current !== id) return;
    closePromptRef.current = null;
    setCloseOpen(false);
    setScanCloseOpen(false);
  }, []);
  /** The user dropped the close prompt; the runtime returns to idle. */
  const dismissClosePrompt = useCallback((): void => {
    const id = closePromptRef.current;
    // An answer is on its way; the dialog stays until the runtime has it.
    if (id === null || closeConfirmingRef.current !== null) return;
    hideClosePrompt(id);
    // If this is lost, the runtime reports the prompt again on the next
    // close, and the close-requested handler sends it again.
    void sendDismissal(id).catch(() => undefined);
  }, [hideClosePrompt, sendDismissal]);
  /**
   * Sends the answer to the prompt on screen. Until the runtime has answered,
   * the dialog stays and further close events for this prompt change nothing.
   */
  const answerClosePrompt = useCallback(async (answer: "minimize" | "quit" | "confirm", remember = false): Promise<{ id: number; action: CloseAction } | null> => {
    const id = closePromptRef.current;
    if (id === null || closeConfirmingRef.current !== null) return null;
    closeConfirmingRef.current = id;
    setCloseConfirming(true);
    try {
      await flushPreferencesBeforeClose();
      const { action } = await closeApplication(answer, { prompt: id, remember });
      return { id, action };
    } catch (error) {
      // Whether the answer landed is unknown: drop the prompt, and a
      // confirmed close still ends on its scan or its deadline.
      void sendDismissal(id).catch(() => undefined);
      notify(errorMessage(error), "error");
      return null;
    } finally {
      closeConfirmingRef.current = null;
      setCloseConfirming(false);
      hideClosePrompt(id);
    }
  }, [flushPreferencesBeforeClose, hideClosePrompt, sendDismissal]);
  const [updateStartRequest, setUpdateStartRequest] = useState(0);
  const [helperStatus, setHelperStatus] = useState<HelperStatus | null>(null);
  const [helperInstalling, setHelperInstalling] = useState(false);
  const [helperError, setHelperError] = useState<string | null>(null);
  const clearConfigurationRecovery = useCallback((): void => {
    setRecoveryOpen(false);
    setRecoveryConfigurations(null);
  }, []);
  const openConfigurationRecovery = useCallback((configurations: readonly ManualConfiguration[]): void => {
    if (configurations.length === 0) {
      return;
    }
    setRecoveryConfigurations(configurations);
    setRecoveryOpen(true);
  }, []);
  const helperFailedWithConfiguration = useCallback((failure: HelperSaveFailure, configurations: readonly ManualConfiguration[]): void => {
    setHelperError(null);
    setHelperStatus(null);
    setOnboardingOpen(false);
    setRecoveryConfigurations(configurations.length > 0 ? configurations : null);
    setRecoveryOpen(false);
    setHelperTrustError(failure);
  }, []);
  const configurationRecoveryActions = useMemo(() => ({
    open: openConfigurationRecovery,
    helperFailed: helperFailedWithConfiguration,
    clear: clearConfigurationRecovery,
  }), [clearConfigurationRecovery, helperFailedWithConfiguration, openConfigurationRecovery]);
  const dismissToast = useCallback((id: number): void => {
    setToasts((current) => current.filter((item) => item.id !== id));
  }, []);
  const showToast = useCallback((request: ToastRequest): void => {
    const { message, type, action } = request;
    if (type === "error" && isHelperTrustError(message)) {
      setHelperError(null);
      setHelperStatus(null);
      setOnboardingOpen(false);
      clearConfigurationRecovery();
      setHelperTrustError({ rawError: message });
      return;
    }
    const toast: Toast = { id: Date.now() + Math.floor(Math.random() * 1000), message, type, action };
    // A repeated action toast (the language changed twice) replaces its predecessor.
    setToasts((current) => [...current.filter((item) => !(action && item.action && item.message === message)), toast]);
    const timeout = toastTimeout(request);
    if (timeout !== null) {
      window.setTimeout(() => dismissToast(toast.id), timeout);
    }
  }, [clearConfigurationRecovery, dismissToast]);

  /** Resolves to false when the restart was refused or failed and this window stays. */
  const restartNow = useCallback(async (): Promise<boolean> => {
    if (scanJobIdRef.current) {
      notify(restartFailureMessage(RESTART_BLOCKED_BY_SCAN), "warning");
      return false;
    }
    try {
      await flushPreferencesBeforeClose();
      await restartApplication();
      return true;
    } catch (error) {
      notify(restartFailureMessage(error), isRestartRefusal(error) ? "warning" : "error");
      return false;
    }
  }, [flushPreferencesBeforeClose]);

  const runAction = useCallback(async (toast: Toast): Promise<void> => {
    if (!toast.action) {
      return;
    }
    const setPending = (pending: boolean): void => {
      setToasts((current) => current.map((item) => item.id === toast.id ? { ...item, pending } : item));
    };
    setPending(true);
    if (await runToastAction(toast.action)) {
      dismissToast(toast.id);
    } else {
      setPending(false);
    }
  }, [dismissToast]);

  const openAbout = useCallback((): void => {
    setAboutCredits(null);
    setAboutCreditsError(null);
    setAboutOpen(true);
  }, []);

  const openAboutUrl = useCallback((url: string): void => {
    const isContributorUrl = aboutCredits?.contributors.some(
      (contributor) => contributorCredit(contributor).url === url,
    ) ?? false;
    if (!safeHttpUrl(url) || (!isContributorUrl && url !== PROJECT_URL && url !== ISSUES_URL)) {
      return;
    }
    void openExternal(url).catch(() => notify(_("Could not open link"), "error"));
  }, [aboutCredits]);

  const selectPage = useCallback((page: PageId, args: Record<string, unknown> = {}): void => {
    const currentPage = activePageRef.current;
    if (page === "preferences") {
      if (currentPage !== "preferences") setPreviousPage(currentPage);
      setCustomSourceRequest(typeof args.customSource === "string" ? { fingerprint: args.customSource } : undefined);
    }
    activePageRef.current = page;
    setMountedPages((current) => {
      if (current.has(page)) {
        return current;
      }
      const next = new Set(current);
      next.add(page);
      return next;
    });
    setActivePage(page);
    // A page from the "More" group can open through a shortcut or a link on
    // another page; open the group then, also when it is that page already.
    if (isMorePage(page)) setMoreExpanded(true);
    window.dispatchEvent(new CustomEvent("clamui-page-selected", { detail: { page, args } }));
    if (page === "scan" && args.quickScan === true) {
      window.dispatchEvent(new CustomEvent("clamui-quick-scan"));
    }
  }, []);


  const requestQuit = useCallback(async (): Promise<void> => {
    try {
      // The runtime may quit at once: whether a scan still runs is its call,
      // not this window's, so save the preferences first in any case.
      await flushPreferencesBeforeClose();
      await closeApplication("quit-request");
    } catch (error) {
      notify(errorMessage(error), "error");
    }
  }, [flushPreferencesBeforeClose]);

  const completeClose = useCallback(async (choice: "minimize" | "quit", remember: boolean): Promise<void> => {
    await answerClosePrompt(choice, remember);
  }, [answerClosePrompt]);

  /**
   * Confirms the close in the runtime, which carries it out once the scan has
   * ended, then cancels the scan. If the scan does not end in time, the
   * runtime drops the close itself and reports "close-expired".
   */
  const cancelScanAndClose = useCallback(async (): Promise<void> => {
    const answered = await answerClosePrompt("confirm");
    if (answered?.action !== "wait") return;
    const scanId = scanJobIdRef.current;
    if (!scanId) return;
    try {
      await request("scanner.cancel", { id: scanId });
    } catch (error) {
      void closeApplication("abort", { prompt: answered.id }).catch(() => undefined);
      notify(errorMessage(error), "error");
    }
  }, [answerClosePrompt]);
  const startUpdate = useCallback((): void => {
    selectPage("database");
    setUpdateStartRequest((current) => current + 1);
  }, [selectPage]);

  const focusMenuItem = useCallback((menu: "targets", index: number): void => {
    const root = targetMenuRef.current;
    const items = root ? Array.from(root.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')) : [];
    if (items.length > 0) {
      items[(index + items.length) % items.length]?.focus();
    }
  }, []);

  const openMenuWithFocus = useCallback((menu: "targets", index = 0): void => {
    setOpenMenu(menu);
    window.requestAnimationFrame(() => focusMenuItem(menu, index));
  }, [focusMenuItem]);

  const chooseScanTargets = useCallback(async (directory: boolean): Promise<void> => {
    setOpenMenu(null);
    if (scanJobIdRef.current) {
      notify(
        _(
          // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
          "Scan in progress — wait for it to finish before changing targets",
        ),
        "warning",
      );
      return;
    }
    try {
      const paths = await openPaths({ directory, multiple: true });
      if (paths.length === 0) {
        return;
      }
      if (scanJobIdRef.current) {
        notify(
          _(
            // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
            "Scan in progress — wait for it to finish before changing targets",
          ),
          "warning",
        );
        return;
      }
      selectPage("scan");
      localEvent("open-targets", { paths });
    } catch (error) {
      notify(errorMessage(error), "error");
    }
  }, [selectPage]);

  const quickScan = useCallback((): void => {
    if (scanJobIdRef.current) {
      notify(
        _(
          // Translators: The em dash separates the two clauses; use your language's usual dash and spacing.
          "Scan in progress — wait for it to finish before changing targets",
        ),
        "warning",
      );
      return;
    }
    selectPage("scan", { quickScan: true });
  }, [selectPage]);

  const handleMenuKeyDown = useCallback((event: ReactKeyboardEvent<HTMLDivElement>, menu: "targets"): void => {
    const items = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)'));
    const currentIndex = items.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "Escape") {
      event.preventDefault();
      setOpenMenu(null);
      targetMenuButtonRef.current?.focus();
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      focusMenuItem(menu, 0);
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      focusMenuItem(menu, -1);
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      focusMenuItem(menu, currentIndex + (event.key === "ArrowDown" ? 1 : -1));
    }
  }, [focusMenuItem]);

  const installHelper = useCallback(async (): Promise<void> => {
    if (helperInstallInFlightRef.current) {
      return;
    }
    helperInstallInFlightRef.current = true;
    setHelperInstalling(true);
    setHelperError(null);
    try {
      const result = helperStatusFrom(await request<unknown>("privileged.install"));
      if (!result) {
        throw new Error(_("The privileged-helper installation returned an invalid status."));
      }
      setHelperStatus(result);
      if (result.installed) {
        setHelperError(null);
        setHelperTrustError(null);
        setOnboardingOpen(false);
        notify(_("The privileged helper was installed successfully."), "success");
      } else {
        setHelperError(result.detail ?? _("The privileged helper is still unavailable. Try again or install it manually."));
      }
    } catch (error) {
      setHelperError(errorMessage(error));
    } finally {
      helperInstallInFlightRef.current = false;
      setHelperInstalling(false);
    }
  }, []);

  const dismissOnboarding = useCallback(async (): Promise<void> => {
    if (helperStatus?.version) {
      try {
        await request("settings.update", { privileged_helper_prompt_skipped_version: helperStatus.version });
      } catch (error) {
        notify(errorMessage(error), "error");
        return;
      }
    }
    setOnboardingOpen(false);
  }, [helperStatus]);

  useEffect(() => followColorScheme(undefined, (scheme) => appearance()?.schemeChanged(scheme)), []);

  useEffect(() => {
    // YARA rule packages refresh weekly; the core skips the download when the
    // engine is off or the last check is recent.
    const check = async (): Promise<void> => {
      try { await request("yara.auto_update"); } catch { /* retried on the next tick */ }
    };
    void check();
    const timer = window.setInterval(() => void check(), 6 * 60 * 60 * 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!helperTrustError || helperTrustError.status !== undefined || helperTrustFailure(helperTrustError.rawError) !== "missing") {
      return;
    }
    let disposed = false;
    void request<unknown>("privileged.status")
      .then((value) => {
        if (!disposed) {
          setHelperStatus(helperStatusFrom(value));
        }
      })
      .catch(() => {
        if (!disposed) {
          setHelperStatus(null);
        }
      });
    return () => {
      disposed = true;
    };
  }, [helperTrustError]);

  useEffect(() => {
    if (!aboutOpen) {
      return;
    }
    let disposed = false;
    void loadCredits()
      .then((credits) => {
        if (!disposed) {
          setAboutCredits(credits);
        }
      })
      .catch((error: unknown) => {
        if (!disposed) {
          setAboutCreditsError(errorMessage(error));
        }
      });
    return () => {
      disposed = true;
    };
  }, [aboutOpen]);

  useEffect(() => {
    if (!openMenu) {
      return;
    }
    const closeOnOutsidePointer = (event: PointerEvent): void => {
      if (event.target instanceof Node && !targetMenuRef.current?.contains(event.target)) {
        setOpenMenu(null);
      }
    };
    document.addEventListener("pointerdown", closeOnOutsidePointer);
    return () => document.removeEventListener("pointerdown", closeOnOutsidePointer);
  }, [openMenu]);

  useEffect(() => {
    const onNavigate = (event: Event): void => {
      if (!(event instanceof CustomEvent)) {
        return;
      }
      const detail = navigationDetail(event.detail);
      if (detail) {
        selectPage(detail.page, detail.args);
      }
    };
    const onToast = (event: Event): void => {
      const request = event instanceof CustomEvent ? toastRequestFrom(event.detail) : null;
      if (request) {
        showToast(request);
      }
    };
    const onRestartRequest = (event: Event): void => {
      const detail: unknown = event instanceof CustomEvent ? event.detail : null;
      const settle = typeof detail === "object" && detail !== null && "settle" in detail && typeof detail.settle === "function"
        ? detail.settle as (restarted: boolean) => void
        : null;
      void restartNow().then((restarted) => settle?.(restarted));
    };
    const onScanState = (event: Event): void => {
      if (
        !(event instanceof CustomEvent) ||
        typeof event.detail !== "object" ||
        event.detail === null ||
        !("id" in event.detail) ||
        typeof event.detail.id !== "string"
      ) {
        return;
      }
      const nextScanJobId = "active" in event.detail && event.detail.active === true ? event.detail.id : null;
      if (nextScanJobId) {
        pageScanIdsRef.current.add(nextScanJobId);
      } else {
        // The Scan page reports the end after its request returned, when the
        // native runtime no longer counts the scan as active.
        pageScanIdsRef.current.delete(event.detail.id);
        // A new scan may already have started while this request was returning.
        if (scanJobIdRef.current !== event.detail.id) return;
      }
      scanJobIdRef.current = nextScanJobId;
      setScanJobId(nextScanJobId);
    };

    window.addEventListener("clamui-navigate", onNavigate);
    window.addEventListener("clamui-notify", onToast);
    window.addEventListener("clamui-restart-request", onRestartRequest);
    window.addEventListener("clamui-scan-state", onScanState);
    return () => {
      window.removeEventListener("clamui-navigate", onNavigate);
      window.removeEventListener("clamui-notify", onToast);
      window.removeEventListener("clamui-restart-request", onRestartRequest);
      window.removeEventListener("clamui-scan-state", onScanState);
    };
  }, [restartNow, selectPage, showToast]);

  useEffect(() => {
    let disposed = false;
    let stopEvents: (() => void) | undefined;

    const receiveEvent = (event: NativeEvent): void => {
      window.dispatchEvent(new CustomEvent("clamui-native-event", { detail: event }));
      if (event.event === "open-targets" || event.event === "dropped-targets") {
        selectPage("scan");
        return;
      }
      if (event.event === "select-profile") {
        selectPage("scan");
        return;
      }
      if (event.event === "start-update") {
        startUpdate();
        return;
      }
      if (event.event === "show-scan") {
        selectPage("scan");
        return;
      }
      if (event.event === "show-update") {
        selectPage("database");
        return;
      }
      if (
        event.event === "notification-activated" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "action" in event.data &&
        typeof event.data.action === "string"
      ) {
        window.dispatchEvent(new CustomEvent("clamui-notification-activated", { detail: event.data }));
        if (event.data.action === "show-scan") {
          selectPage("scan");
        } else if (event.data.action === "show-update") {
          selectPage("database");
        } else if (event.data.action === "show-audit") {
          selectPage("audit");
        }
        return;
      }
      if (
        event.event === "tray-availability" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "available" in event.data &&
        typeof event.data.available === "boolean"
      ) {
        const trayAvailable = event.data.available;
        setStartupInfo((current) => ({ ...current, trayAvailable }));
        return;
      }
      if (event.event === "close-expired") {
        notify(_("The scan is still stopping, so ClamUI stays open. Close it again once the scan has ended."), "warning");
        return;
      }
      if (event.event === "close-requested") {
        const data = typeof event.data === "object" && event.data !== null ? event.data as Record<string, unknown> : {};
        const trayAvailable = data.tray_available === true;
        setStartupInfo((current) => ({ ...current, trayAvailable }));
        if (typeof data.prompt !== "number") return;
        // The prompt whose answer is on its way: nothing changes until the
        // runtime has it.
        if (data.prompt === closeConfirmingRef.current) return;
        const prompt = data.prompt;
        if (prompt === closeDroppedRef.current) {
          // The runtime never took the dismissal of this prompt. Send it
          // again, and only then pass this close on as a new request.
          const request = data.request === "quit" ? "quit-request" : undefined;
          void sendDismissal(prompt)
            .then(() => closeApplication(request))
            .catch((error: unknown) => notify(errorMessage(error), "error"));
          return;
        }
        if (closeDroppedRef.current !== null && prompt > closeDroppedRef.current) closeDroppedRef.current = null;
        // A prompt already on screen stays as it is.
        if (prompt === closePromptRef.current) return;
        closePromptRef.current = prompt;
        const intent = data.intent === "quit" ? "quit" : "close";
        setCloseIntent(intent);
        if (intent === "quit" || data.scan_active === true) {
          setCloseOpen(false);
          setScanCloseOpen(true);
        } else {
          setScanCloseOpen(false);
          setRememberCloseChoice(false);
          setCloseOpen(true);
        }
        return;
      }
      if (
        event.event === "scan-progress" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "id" in event.data &&
        typeof event.data.id === "string"
      ) {
        scanJobIdRef.current = event.data.id;
        setScanJobId(event.data.id);
        return;
      }
      if (
        event.event === "scan-complete" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "id" in event.data &&
        typeof event.data.id === "string"
      ) {
        const completedId = event.data.id;
        // A scan the Scan page started stays active until its request has
        // returned; the page reports that end itself.
        if (pageScanIdsRef.current.has(completedId)) return;
        setScanJobId((current) => {
          const nextScanJobId = current === completedId ? null : current;
          scanJobIdRef.current = nextScanJobId;
          return nextScanJobId;
        });
        return;
      }
      if (
        event.event === "privacy-activity" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "message" in event.data &&
        typeof event.data.message === "string"
      ) {
        setActivity(event.data.message);
        return;
      }
      if (event.event === "show-onboarding") {
        setOnboardingOpen(true);
      }
      if (
        event.event === "accent-color-changed" &&
        typeof event.data === "object" &&
        event.data !== null &&
        "accent" in event.data &&
        (typeof event.data.accent === "string" || event.data.accent === null)
      ) {
        applyAccentColor(event.data.accent);
        return;
      }
      if (event.event === "appearance-files-changed") {
        void appearance()?.reloadFiles();
        return;
      }
    };

    void onEvent(receiveEvent)
      .then((unlisten) => {
        if (disposed) {
          unlisten();
          return;
        }
        stopEvents = unlisten;
      })
      .catch((error: unknown) => notify(errorMessage(error), "error"));

    const startup = startupState();
    // The window controls must not wait for the slower helper status below.
    void startup.then((state) => {
      if (!disposed) setSystemTitlebar(state.system_titlebar === true);
    }).catch(() => undefined);

    void (async () => {
      const [startupResult, settingsResult, helperResult] = await Promise.allSettled([
        startup,
        request<unknown>("settings.get"),
        request<unknown>("privileged.status"),
      ]);
      if (disposed) {
        return;
      }
      if (startupResult.status === "rejected") {
        notify(errorMessage(startupResult.reason), "error");
        return;
      }

      const state = startupResult.value;
      setStartupInfo({ version: state.version, trayAvailable: state.tray_available });
      if (state.accent) {
        applyAccentColor(state.accent);
      }
      let skippedHelperVersion = "";
      if (settingsResult.status === "fulfilled") {
        const settings = settingsResult.value;
        if (
          typeof settings === "object" &&
          settings !== null &&
          "privileged_helper_prompt_skipped_version" in settings &&
          typeof settings.privileged_helper_prompt_skipped_version === "string"
        ) {
          skippedHelperVersion = settings.privileged_helper_prompt_skipped_version;
        }
      } else {
        notify(errorMessage(settingsResult.reason), "error");
      }
      if (helperResult.status === "fulfilled") {
        const result = helperStatusFrom(helperResult.value);
        if (!result) {
          notify(_("The privileged-helper status returned an invalid response."), "error");
        } else {
          setHelperStatus(result);
          if (result.needsOnboarding && skippedHelperVersion !== result.version) {
            setOnboardingOpen(true);
          }
        }
      } else {
        notify(errorMessage(helperResult.reason), "error");
      }
      const scanJob = state.active_jobs?.find((job) => job.startsWith("scanner.scan#"));
      if (scanJob) {
        scanJobIdRef.current = scanJob;
        setScanJobId(scanJob);
      }
    })();

    return () => {
      disposed = true;
      stopEvents?.();
    };
  }, [flushPreferencesBeforeClose, selectPage, startUpdate]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (!event.ctrlKey || event.altKey || event.metaKey) {
        if (event.key === "Escape") {
          if (openMenu) {
            event.preventDefault();
            setOpenMenu(null);
            targetMenuButtonRef.current?.focus();
            return;
          }
          setAboutOpen(false);
          dismissClosePrompt();
          if (!helperInstalling) {
            setOnboardingOpen(false);
          }
        }
        return;
      }
      const key = event.key.toLowerCase();

      const destination = destinationForShortcut(`Ctrl+${key}`);
      if (destination) {
        event.preventDefault();
        selectPage(destination.id);
        return;
      }
      if (key === "s") {
        event.preventDefault();
        selectPage("scan");
        localEvent("start-scan");
        return;
      }
      if (key === "u") {
        event.preventDefault();
        startUpdate();
        return;
      }
      if (key === ",") {
        event.preventDefault();
        selectPage("preferences");
        return;
      }
      if (key === "q") {
        event.preventDefault();
        void requestQuit();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dismissClosePrompt, helperInstalling, openMenu, requestQuit, selectPage, startUpdate]);

  const renderedPages = useMemo(() => {
    return Array.from(mountedPages).map((page) => {
      const selected = page === activePage;
      if (page === "database") {
        return (
          <section className="content-page" key={page} hidden={!selected} aria-hidden={!selected} aria-label={pageLabel(page)}>
            <Database startRequest={updateStartRequest} onOpenCustomSources={(fingerprint) => selectPage("preferences", { customSource: fingerprint })} />
          </section>
        );
      }
      if (page === "dashboard") {
        return (
          <section className="content-page" key={page} hidden={!selected} aria-hidden={!selected} aria-label={pageLabel(page)}>
            <Dashboard active={selected} scanning={scanJobId !== null} />
          </section>
        );
      }
      if (page === "preferences") {
        return (
          <section className="content-page" key={page} hidden={!selected} aria-hidden={!selected} aria-label={pageLabel(page)}>
            <Preferences ref={preferencesRef} active={selected} onSaveStatusChange={setPreferencesSaveStatus} customSourceRequest={customSourceRequest} />
          </section>
        );
      }
      const Page = pageComponents[page];
      return (
        <section className="content-page" key={page} hidden={!selected} aria-hidden={!selected} aria-label={pageLabel(page)}>
          <Page active={selected} />
        </section>
      );
    });
  }, [activePage, customSourceRequest, mountedPages, scanJobId, selectPage, updateStartRequest]);

  useEffect(() => {
    setContentScrolled((pageScrollRef.current?.scrollTop ?? 0) > 0);
  }, [activePage]);

  const openDocumentation = useCallback((): void => {
    void openExternal(DOCUMENTATION_URL).catch(() => notify(_("Could not open link"), "error"));
  }, []);

  const renderDestination = (destination: Destination): ReactNode => (
    <button
      className="navigation-item"
      key={destination.id}
      type="button"
      aria-current={activePage === destination.id ? "page" : undefined}
      aria-keyshortcuts={destination.shortcut?.replace("Ctrl", "Control")}
      aria-label={pageLabel(destination.id)}
      title={destination.shortcut ? `${pageLabel(destination.id)} (${destination.shortcut})` : pageLabel(destination.id)}
      onClick={() => selectPage(destination.id)}
    >
      <Icon name={destination.icon} />
      <span className="navigation-label">{pageLabel(destination.id)}</span>
    </button>
  );
  const onHeaderbarMouseDown = useHeaderbarDrag(systemTitlebar === false, reportWindowError);
  const onHeaderbarContextMenu = useHeaderbarContextMenu(systemTitlebar === false, reportWindowError);

  const catalog = activeCatalog();
  const translatorCredits = aboutCredits?.translator_credits?.trim();
  const preferencesOpen = activePage === "preferences";

  return (
    <div className={`app-shell${preferencesOpen ? " preferences-shell" : ""}${contentScrolled ? " content-scrolled" : ""}${systemTitlebar === false ? " client-decorations" : ""}`}>
      <header className="headerbar" onMouseDown={onHeaderbarMouseDown} onContextMenu={onHeaderbarContextMenu}>
        {preferencesOpen ? (
          <div className="header-title">
            <button className="button back-button" type="button" onClick={() => selectPage(previousPage)}>
              <Icon name="back" />
              {_("Back")}
            </button>
            <h1>{_("Preferences")}</h1>
            <button
              className="button primary preferences-save-button"
              type="button"
              disabled={!preferencesSaveStatus.dirty || preferencesSaveStatus.busy}
              onClick={() => void preferencesRef.current?.flush("full")}
            >{preferencesSaveStatus.busy ? _("Saving…") : _("Save")}</button>
          </div>
        ) : null}
        {!preferencesOpen ? (
          <h1 className="header-title">{activePage === "dashboard" ? _("Overview") : pageLabel(activePage)}</h1>
        ) : null}
        {!preferencesOpen ? (
          <div className="header-actions">
            <div className="application-menu" ref={targetMenuRef}>
              <button
                className="button"
                type="button"
                ref={targetMenuButtonRef}
                title={_("Scan File or Folder")}
                aria-haspopup="menu"
                aria-expanded={openMenu === "targets"}
                aria-controls="scan-targets-menu"
                onClick={() => openMenu === "targets" ? setOpenMenu(null) : openMenuWithFocus("targets")}
                onKeyDown={(event) => {
                  if (event.key === "ArrowDown") {
                    event.preventDefault();
                    openMenuWithFocus("targets");
                  }
                }}
                disabled={scanJobId !== null}
              >
                <Icon name="folder" className="header-action-icon" />
                <span className="header-action-label header-action-long-label">{_("Scan File or Folder")}</span>
                <span className="header-action-label header-action-short-label header-action-name">{_("Scan")}</span>
              </button>
              {openMenu === "targets" ? (
                <div
                  className="menu-items"
                  id="scan-targets-menu"
                  role="menu"
                  aria-label={_("Choose scan targets")}
                  onKeyDown={(event) => handleMenuKeyDown(event, "targets")}
                  onBlur={(event) => {
                    if (!(event.relatedTarget instanceof Node) || !event.currentTarget.contains(event.relatedTarget)) {
                      setOpenMenu(null);
                    }
                  }}
                >
                  <button className="menu-item" role="menuitem" type="button" onClick={() => void chooseScanTargets(false)}>
                    <Icon name="file" />
                    {_("Scan Files")}
                  </button>
                  <button className="menu-item" role="menuitem" type="button" onClick={() => void chooseScanTargets(true)}>
                    <Icon name="folder" />
                    {_("Scan Folders")}
                  </button>
                </div>
              ) : null}
            </div>
            {/* These header buttons take their accessible name from the label that is
                shown, so the name always contains the visible text in every language. */}
            <button className={activePage === "dashboard" ? "button primary header-quick-scan on-dashboard" : "button primary header-quick-scan"} type="button" title={_("Scan System (Quick Scan)")} onClick={quickScan} disabled={scanJobId !== null}>
              <Icon name="bolt" className="header-action-icon" />
              <span className="header-action-label header-action-name">{_("Quick Scan")}</span>
            </button>
            <button
              className="button icon-button"
              type="button"
              aria-label={_("About")}
              title={_("About")}
              onClick={openAbout}
            >
              <Icon name="info" />
            </button>
          </div>
        ) : null}
        {systemTitlebar === false ? <WindowControls onError={reportWindowError} /> : null}
      </header>
        <aside className="sidebar" aria-label={_("Main navigation")}>
          <div className="brand" aria-label="ClamUI"><img className="brand-mark" src={clamuiLogo} alt="" aria-hidden="true" /><span className="brand-name">ClamUI</span></div>
          <nav className="navigation" aria-label={_("Views")}>
            {primaryDestinations.map(renderDestination)}
            <button
              className="navigation-item navigation-more-toggle"
              type="button"
              aria-expanded={moreExpanded}
              aria-controls="sidebar-more-views"
              aria-label={_("More")}
              title={_("More")}
              onClick={() => setMoreExpanded((expanded) => !expanded)}
            >
              <Icon name={moreExpanded ? "chevron-up" : "chevron-down"} />
              <span className="navigation-label">{_("More")}</span>
            </button>
            <div className="navigation-more" id="sidebar-more-views" role="group" aria-label={_("More")} hidden={!moreExpanded}>
              {moreDestinations.map(renderDestination)}
            </div>
          </nav>
          <nav className="sidebar-footer" aria-label={_("Menu")}>
            <button className="navigation-item" type="button" aria-label={_("Documentation")} title={_("Documentation")} onClick={openDocumentation}>
              <Icon name="book" />
              <span className="navigation-label">{_("Documentation")}</span>
            </button>
            <button className="navigation-item" type="button" aria-current={activePage === "preferences" ? "page" : undefined} aria-label={pageLabel("preferences")} title={pageLabel("preferences")} onClick={() => selectPage("preferences")}>
              <Icon name="settings" />
              <span className="navigation-label">{pageLabel("preferences")}</span>
            </button>
          </nav>
        </aside>
      <ConfigurationRecoveryProvider actions={configurationRecoveryActions}>
        <main className="main-content">
          {onboardingOpen && !helperTrustError && helperOnboardingView(helperStatus) === "notice" ? <HelperUnavailableNotice status={helperStatus} onDismiss={() => void dismissOnboarding()} /> : null}
          {activity ? <div className="activity-banner notice" role="status"><span>{activity}</span><button className="button" type="button" onClick={() => setActivity(null)}>{_("Dismiss")}</button></div> : null}
          <div className="page-scroll" ref={pageScrollRef} onScroll={(event) => setContentScrolled(event.currentTarget.scrollTop > 0)}>{renderedPages}</div>
        </main>
      </ConfigurationRecoveryProvider>
      <div className="toast-region" role="status" aria-live="polite">
        {toasts.map((toast) => <div className={toastClass(toast.type)} key={toast.id}>
          {toast.message}
          {toast.action ? <div className="toast-actions" aria-busy={toast.pending ? true : undefined}>
            <button className="button primary" type="button" disabled={toast.pending} onClick={() => { void runAction(toast); }}>{toast.action.label}</button>
            <button className="button" type="button" disabled={toast.pending} onClick={() => dismissToast(toast.id)}>{_("Dismiss")}</button>
          </div> : null}
        </div>)}
      </div>
      <PowerOffDialog />
      {recoveryOpen && recoveryConfigurations ? <ConfigurationRecoveryDialog
        configurations={recoveryConfigurations}
        onClose={() => setRecoveryOpen(false)}
      /> : helperTrustError ? <HelperTrustErrorDialog
        rawError={helperTrustError.rawError}
        status={helperTrustError.status === undefined ? helperStatus : helperTrustError.status}
        installing={helperInstalling}
        installError={helperError}
        onInstall={() => void installHelper()}
        onSeeConfiguration={recoveryConfigurations ? () => {
          setHelperTrustError(null);
          setRecoveryOpen(true);
        } : undefined}
        onClose={() => setHelperTrustError(null)}
      /> : null}
      {aboutOpen ? <Modal className="about-dialog" title={_("About ClamUI")} onClose={() => setAboutOpen(false)}>
        <p>{_("A native desktop interface for ClamAV.")}</p>
        <dl className="about-details">
          <dt>{_("Version")}</dt><dd>{startupInfo.version || "—"}</dd>
          <dt>{_("Language")}</dt><dd>{catalog?.language ?? "—"}</dd>
          <dt>{_("License")}</dt><dd>MIT License</dd>
        </dl>
        <div className="about-links">
          <button className="button" type="button" onClick={() => openAboutUrl(PROJECT_URL)}>{_("Project website")}</button>
          <button className="button" type="button" onClick={() => openAboutUrl(ISSUES_URL)}>{_("Issue tracker")}</button>
        </div>
        {aboutCreditsError ? <p className="notice error" role="alert">{_(
          "Could not load contributor credits: {error}",
          { error: aboutCreditsError },
        )}</p> : aboutCredits ? <>
          <section className="about-section" aria-labelledby="about-contributors">
            <h3 id="about-contributors">{_("Contributors")}</h3>
            <ul className="about-credit-list">
              {aboutCredits.contributors.map((contributor) => {
                const credit = contributorCredit(contributor);
                return <li key={contributor}>{credit.url ? <button className="about-link" type="button" onClick={() => openAboutUrl(credit.url!)}>{credit.name}</button> : credit.name}</li>;
              })}
            </ul>
          </section>
          {translatorCredits && translatorCredits !== "translator-credits" ? <section className="about-section" aria-labelledby="about-translators">
            <h3 id="about-translators">{_("Translator credits")}</h3>
            <p className="about-translator-credits">{translatorCredits}</p>
          </section> : null}
        </> : <p className="muted" role="status">{_("Loading contributor credits…")}</p>}
      </Modal> : null}
      {closeOpen ? <Modal title={_("Close ClamUI?")} onClose={dismissClosePrompt}>
        <p>{_("Choose whether to keep ClamUI available in the system tray or quit it completely.")}</p>
        <label className="check-row"><input type="checkbox" checked={rememberCloseChoice} onChange={(event) => setRememberCloseChoice(event.currentTarget.checked)} />{_("Remember my choice")}</label>
        <div className="dialog-actions"><button className="button" type="button" aria-disabled={closeConfirming} onClick={dismissClosePrompt}>{_("Cancel")}</button>{startupInfo.trayAvailable ? <button className="button" type="button" aria-disabled={closeConfirming} onClick={() => void completeClose("minimize", rememberCloseChoice)}>{_("Minimize to tray")}</button> : null}<button className="button danger" type="button" aria-disabled={closeConfirming} onClick={() => void completeClose("quit", rememberCloseChoice)}>{_("Quit")}</button></div>
      </Modal> : null}
      {scanCloseOpen ? <Modal title={scanJobId ? _("Scan in Progress") : _("Scan Complete")} onClose={dismissClosePrompt}>
        {scanJobId ? <p>{_("A scan is still running. Cancelling it may leave partial results.")}</p> : null}
        <div className="dialog-actions"><button className="button" type="button" aria-disabled={closeConfirming} onClick={dismissClosePrompt}>{scanJobId ? _("Keep Scanning") : _("Cancel")}</button><button className={scanJobId || closeIntent === "quit" ? "button danger" : "button"} type="button" aria-disabled={closeConfirming} onClick={() => void cancelScanAndClose()}>{closeIntent === "quit" ? (scanJobId ? _("Cancel Scan and Quit") : _("Quit")) : (scanJobId ? _("Cancel Scan and Close") : _("Close"))}</button></div>
      </Modal> : null}
      {onboardingOpen && !helperTrustError && helperOnboardingView(helperStatus) === "dialog" ? <Modal title={_("Install Privileged Helper")} busy={helperInstalling} onClose={() => void dismissOnboarding()}>
        <p>{helperStatusSentence(helperStatus?.detail)}</p>
        <p>{_("Installing the helper requires administrator authorization.")}</p>
        <p>{_(
          // Translators: Keep Fedora, DNF, and ClamUI unchanged; DNF is Fedora's package manager.
          "On Fedora with DNF, installation also adds the ClamUI signing key to the system RPM keyring.",
        )}</p>
        {helperInstalling ? <p className="notice" role="status">{_("Installing privileged helper…")}</p> : null}
        {helperError ? <p className="error helper-install-error" role="alert">{helperError}</p> : null}
        <div className="dialog-actions"><button className="button" type="button" disabled={helperInstalling} onClick={() => void dismissOnboarding()}>{_("Not now")}</button><button className="button primary" type="button" disabled={helperInstalling} onClick={() => void installHelper()}>{helperInstalling ? _("Installing…") : helperError ? _("Try Again") : _("Install Helper")}</button></div>
      </Modal> : null}
    </div>
  );
}
