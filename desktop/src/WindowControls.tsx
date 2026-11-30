import { useCallback, useEffect, useState, type MouseEvent as ReactMouseEvent } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";

import { showWindowMenu } from "./api";
import { Icon } from "./Icon";
import { _ } from "./i18n";

/** Receives failures from window calls, so the caller decides how to report them. */
export type WindowErrorHandler = (error: unknown) => void;

const DRAG_THRESHOLD_PX = 4;
const INTERACTIVE_SELECTOR = "button, a, input, select, textarea, label, [role='menu'], [role='menuitem'], [contenteditable='true']";

/** Whether a press on `target` should move the window instead of reaching a control. */
export function isHeaderbarDragTarget(target: EventTarget | null): boolean {
  if (typeof Element === "undefined" || !(target instanceof Element)) return false;
  return target.closest(INTERACTIVE_SELECTOR) === null;
}

/**
 * Mouse handling for the headerbar while it replaces the native title bar:
 * double-click toggles maximize, and pressing then moving starts a window
 * drag. The drag only starts after the pointer moves, so the window manager
 * does not grab the pointer between the two clicks of a double-click.
 */
export function useHeaderbarDrag(enabled: boolean, onError: WindowErrorHandler) {
  return useCallback((event: ReactMouseEvent<HTMLElement>) => {
    if (!enabled || event.button !== 0 || !isHeaderbarDragTarget(event.target)) return;
    event.preventDefault();
    const appWindow = getCurrentWindow();
    if (event.detail === 2) {
      void appWindow.toggleMaximize().catch(onError);
      return;
    }
    if (event.detail !== 1) return;
    const startX = event.screenX;
    const startY = event.screenY;
    const stop = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", stop);
    };
    const onMove = (move: MouseEvent) => {
      if ((move.buttons & 1) === 0) return stop(); // released outside the window
      if (Math.abs(move.screenX - startX) < DRAG_THRESHOLD_PX && Math.abs(move.screenY - startY) < DRAG_THRESHOLD_PX) return;
      stop();
      void appWindow.startDragging().catch(onError);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", stop);
  }, [enabled, onError]);
}

/**
 * Secondary click on an empty part of the headerbar opens the window manager's
 * menu, as on a native title bar. Clicks on controls keep their own behavior.
 */
export function openHeaderbarWindowMenu(
  event: Pick<ReactMouseEvent<HTMLElement>, "target" | "preventDefault" | "clientX" | "clientY">,
  enabled: boolean,
  onError: WindowErrorHandler,
  open: (x: number, y: number) => Promise<void> = showWindowMenu,
  viewport: () => { width: number; height: number } = () => ({ width: window.innerWidth, height: window.innerHeight }),
): void {
  if (!enabled || !isHeaderbarDragTarget(event.target)) return;
  event.preventDefault();
  // The position lets the backend check that this event belongs to the latest
  // native click. Fractions of the viewport, because CSS pixels and GTK units
  // differ when WebKitGTK scales the page.
  const { width, height } = viewport();
  if (!(width > 0 && height > 0)) return;
  const x = event.clientX / width;
  const y = event.clientY / height;
  void Promise.resolve().then(() => open(x, y)).catch(onError);
}

export function useHeaderbarContextMenu(enabled: boolean, onError: WindowErrorHandler) {
  return useCallback(
    (event: ReactMouseEvent<HTMLElement>) => openHeaderbarWindowMenu(event, enabled, onError),
    [enabled, onError],
  );
}

/**
 * Minimize, maximize and close buttons for the client-side headerbar. Only
 * rendered while the window has no native decorations. Close goes through the
 * regular window close request, so the close dialog and the tray behavior stay
 * exactly as with the native title bar.
 */
export function WindowControls({ onError }: { onError: WindowErrorHandler }) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    let disposed = false;
    let stopListening: (() => void) | undefined;
    const appWindow = getCurrentWindow();
    const refresh = () => {
      void appWindow.isMaximized()
        .then((value) => {
          if (!disposed) setMaximized(value);
        })
        .catch(() => undefined);
    };
    refresh();
    void appWindow.onResized(refresh)
      .then((unlisten) => {
        if (disposed) unlisten();
        else stopListening = unlisten;
      })
      .catch(() => undefined);
    return () => {
      disposed = true;
      stopListening?.();
    };
  }, []);

  const maximizeLabel = maximized ? _("Restore") : _("Maximize");

  return (
    <div className="window-controls">
      <button
        className="window-control"
        type="button"
        aria-label={_("Minimize")}
        title={_("Minimize")}
        onClick={() => void getCurrentWindow().minimize().catch(onError)}
      >
        <Icon name="window-minimize" />
      </button>
      <button
        className="window-control"
        type="button"
        aria-label={maximizeLabel}
        title={maximizeLabel}
        onClick={() => void getCurrentWindow().toggleMaximize().catch(onError)}
      >
        <Icon name={maximized ? "window-restore" : "window-maximize"} />
      </button>
      <button
        className="window-control window-control-close"
        type="button"
        aria-label={_("Close")}
        title={_("Close")}
        onClick={() => void getCurrentWindow().close().catch(onError)}
      >
        <Icon name="window-close" />
      </button>
    </div>
  );
}
