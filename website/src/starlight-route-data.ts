import { defineRouteMiddleware } from "@astrojs/starlight/route-data";

const DOCS_SUFFIX = " | ClamUI · Docs";
const BLOG_SUFFIX = " | ClamUI Blog";

export const onRequest = defineRouteMiddleware(async (context, next) => {
  const route = context.locals.starlightRoute;

  if (route.id === "404") {
    // This is Starlight's per-request route-data clone, not the content entry.
    route.entry.data.draft = false;
  }

  await next();

  // Blog pages share Starlight's site title with the docs. Give them their own
  // suffix so search results do not label posts as documentation.
  if (route.id === "blog" || route.id.startsWith("blog/")) {
    for (const item of route.head) {
      if (item.tag === "title" && item.content?.endsWith(DOCS_SUFFIX)) {
        const page = item.content.slice(0, -DOCS_SUFFIX.length);
        item.content = route.id === "blog" ? "ClamUI Blog" : page + BLOG_SUFFIX;
      }
      if (item.tag === "meta" && item.attrs?.property === "og:site_name") {
        item.attrs.content = "ClamUI Blog";
      }
    }
  }
});
