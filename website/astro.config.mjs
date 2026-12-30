import { defineConfig } from "astro/config";
import { satteri } from "@astrojs/markdown-satteri";
import starlight from "@astrojs/starlight";
import starlightBlog from "starlight-blog";
import tailwindcss from "@tailwindcss/vite";
import { mermaidSatteriPlugin } from "./scripts/mermaid-satteri.mjs";

export default defineConfig({
  site: "https://clamui.com",
  base: "/",
  output: "static",
  compressHTML: true,
  markdown: {
    syntaxHighlight: {
      type: "shiki",
      excludeLangs: ["math", "mermaid"],
    },
    processor: satteri({
      hastPlugins: [mermaidSatteriPlugin],
    }),
  },
  integrations: [
    starlight({
      title: "ClamUI · Docs",
      description: "Install, use, configure, and contribute to ClamUI.",
      logo: {
        src: "./src/assets/logo.svg",
        alt: "ClamUI",
      },
      plugins: [
        starlightBlog({
          title: "Blog",
          prefix: "blog",
          rss: true,
          navigation: "header-end",
          authors: {
            pdzly: {
              name: "Pdzly",
              url: "https://github.com/Pdzly",
            },
          },
        }),
      ],
      social: [
        {
          icon: "github",
          label: "ClamUI on GitHub",
          href: "https://github.com/linx-systems/clamui",
        },
      ],
      sidebar: [
        {
          label: "Start here",
          items: ["docs", "docs/installation", "docs/getting-started", "docs/troubleshooting"],
        },
        {
          label: "Guides",
          items: [
            "docs/guides/scanning",
            "docs/guides/profiles",
            "docs/guides/quarantine",
            "docs/guides/yara",
            "docs/guides/scheduling",
            "docs/guides/settings",
            "docs/guides/appearance",
            "docs/guides/history",
            "docs/guides/statistics",
            "docs/guides/tray",
            "docs/guides/security-audit",
            "docs/guides/faq",
          ],
        },
        {
          label: "Reference",
          items: [
            "docs/reference/cli",
            "docs/reference/configuration",
            "docs/reference/scan-backends",
            "docs/reference/release-notes",
            "docs/reference/changelog",
          ],
        },
        {
          label: "Contributing",
          items: [
            "docs/contributing/development",
            "docs/contributing/translating",
            "docs/contributing/signing",
            "docs/contributing/architecture",
            "docs/contributing/code-of-conduct",
            "docs/contributing/security",
          ],
        },
      ],
      tableOfContents: {
        minHeadingLevel: 2,
        maxHeadingLevel: 3,
      },
      markdown: {
        processedDirs: [".."],
      },
      customCss: ["./src/styles/starlight.css"],
      head: [
        // Docs pages can be the first visit: migrate the old landing-page theme
        // key before Starlight's ThemeProvider reads starlight-theme. Same logic
        // as the bootstrap in src/layouts/Base.astro.
        {
          tag: "script",
          content:
            "try{var l=localStorage.getItem('clamui-theme');if(l!==null){if(!localStorage.getItem('starlight-theme'))localStorage.setItem('starlight-theme',l);localStorage.removeItem('clamui-theme')}}catch(e){}",
        },
        // Keyboard access to horizontally scrolling code blocks and tables.
        { tag: "script", attrs: { src: "/scrollable-regions.js", defer: true } },
        // Social preview for docs and blog pages (same image and
        // version as in src/layouts/Base.astro).
        { tag: "meta", attrs: { property: "og:image", content: "https://clamui.com/og-image.png?v=2" } },
        { tag: "meta", attrs: { property: "og:image:type", content: "image/png" } },
        { tag: "meta", attrs: { property: "og:image:width", content: "1280" } },
        { tag: "meta", attrs: { property: "og:image:height", content: "640" } },
        {
          tag: "meta",
          attrs: { property: "og:image:alt", content: "ClamUI, ClamAV antivirus for your Linux desktop, next to the app's scan results page" },
        },
        { tag: "meta", attrs: { name: "twitter:image", content: "https://clamui.com/og-image.png?v=2" } },
        {
          tag: "meta",
          attrs: { name: "twitter:image:alt", content: "ClamUI, ClamAV antivirus for your Linux desktop, next to the app's scan results page" },
        },
      ],
      components: {
        SocialIcons: "./src/components/StarlightSocialIcons.astro",
        // Wraps starlight-blog's override and adds comments under blog posts only.
        MarkdownContent: "./src/components/StarlightMarkdownContent.astro",
      },
      routeMiddleware: "./src/starlight-route-data.ts",
    }),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
  build: {
    inlineStylesheets: "auto",
  },
  image: {
    // Blog covers are SVGs from this repo. They are rasterized to PNG for
    // og:image, since link previews do not show SVG.
    dangerouslyProcessSVG: true,
  },
});
