import "./startup";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { applyAccentColor } from "./accentColor";
import { startupState } from "./api";
import App from "./App";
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
// The native window stays hidden until the first render, so apply the system
// accent and pick the titlebar before it instead of changing them after the
// window appears.
const startup = startupState()
  .then((state) => {
    if (state.accent) applyAccentColor(state.accent);
    return state.system_titlebar === true;
  })
  .catch(() => null);
void Promise.all([loadCatalog(), startup])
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
