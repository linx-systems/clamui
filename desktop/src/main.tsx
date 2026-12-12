import "./startup";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { applyAccentColor } from "./accentColor";
import { request, startupState } from "./api";
import App from "./App";
import { installAppearance } from "./appearance";
import { _, loadCatalog } from "./i18n";
import { StartupBoundary, StartupReady } from "./StartupBoundary";
import { bootMark, reportFrontend } from "./startup";
import "./styles.css";

bootMark("bundle evaluated");

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("ClamUI could not find its application root");
}

const root = createRoot(rootElement);
// Theme and custom.css stylesheets go after the bundled one, and the system
// accent goes into its own stylesheet between them.
const appearanceController = installAppearance();
// The native window stays hidden until the first render, so apply the system
// accent and pick the titlebar before it instead of changing them after the
// window appears.
const startup = startupState()
  .then((state) => {
    if (state.accent) applyAccentColor(state.accent);
    return state.system_titlebar === true;
  })
  .catch(() => null);
// The theme should be in place for the first frame too, but a slow or broken
// stylesheet must not hold the window back.
const APPEARANCE_WAIT_MS = 1500;
const appearanceReady = Promise.race([
  request<Record<string, unknown>>("settings.get")
    .then((settings) => appearanceController.apply(settings))
    .catch(() => undefined),
  new Promise<void>((resolve) => setTimeout(resolve, APPEARANCE_WAIT_MS)),
]);
void Promise.all([loadCatalog(), startup, appearanceReady])
  .then(([, systemTitlebar]) => {
    bootMark("catalog loaded");
    root.render(
      <StrictMode>
        <StartupBoundary>
          <App initialSystemTitlebar={systemTitlebar} />
          <StartupReady />
        </StartupBoundary>
      </StrictMode>,
    );
  })
  .catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    bootMark("catalog failed");
    void reportFrontend("catalog", message);
    root.render(
      <main className="startup-error">
        <section className="card" aria-labelledby="startup-error-title">
          <h1 id="startup-error-title">{_("ClamUI could not start")}</h1>
          <p className="error">{message}</p>
          <button className="button primary" type="button" onClick={() => window.location.reload()}>
            {_("Retry")}
          </button>
        </section>
      </main>,
    );
  });
