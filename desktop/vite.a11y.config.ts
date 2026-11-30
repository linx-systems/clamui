import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Builds the real frontend with the mocked native bridge from a11y/ for the
// axe-core check. Run it from desktop/. Output goes to dist/a11y, which the
// release build never reads. Paths are relative to the root, a11y/.
export default defineConfig({
  root: "a11y",
  publicDir: "../public",
  plugins: [react()],
  clearScreen: false,
  build: {
    target: "es2022",
    outDir: "../dist/a11y",
    emptyOutDir: true,
  },
});
