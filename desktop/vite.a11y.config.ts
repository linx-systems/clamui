import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Builds the real frontend with the mocked native bridge from a11y/ for the
// axe-core check. Run it from desktop/. Output goes to .a11y-dist, outside
// dist/, which Tauri packages as frontendDist. Paths are relative to the root, a11y/.
export default defineConfig({
  root: "a11y",
  publicDir: "../public",
  plugins: [react()],
  clearScreen: false,
  build: {
    target: "es2022",
    outDir: "../.a11y-dist",
    emptyOutDir: true,
  },
});
