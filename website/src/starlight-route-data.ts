import { defineRouteMiddleware } from "@astrojs/starlight/route-data";

const DOCS_SUFFIX = " | ClamUI · Docs";
const BLOG_SUFFIX = " | ClamUI Blog";

export const onRequest = defineRouteMiddleware(async (context, next) => {
  const route = context.locals.starlightRoute;

  if (route.id === "404") {
    // This is Starlight's per-request route-data clone, not the content entry.
    route.entry.data.draft = false;
  }

  const isBlog = route.id === "blog" || route.id.startsWith("blog/");

  if (isBlog) {
    // The header is shared with the docs. Search still covers docs and posts, so
    // keep the label site-wide rather than blog-only.
    const t = context.locals.t;
    context.locals.t = new Proxy(t, {
      apply: (target, thisArg, args) =>
        args[0] === "search.label" ? "Search ClamUI" : Reflect.apply(target, thisArg, args),
    });
  }

  await next();

  if (isBlog) route.siteTitle = "ClamUI · Blog";

  // Blog pages share Starlight's site title with the docs. Give them their own
  // suffix so search results do not label posts as documentation.
  if (isBlog) {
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
