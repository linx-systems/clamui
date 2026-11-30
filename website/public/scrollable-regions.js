// Code blocks and tables that scroll sideways must be reachable by keyboard
// (WCAG 2.1.1). Make only the ones that actually overflow focusable, so
// short blocks add no tab stops. Loaded as a classic script because the
// site's CSP allows scripts from its own origin only.
(function () {
  var selector = ".expressive-code pre, .sl-markdown-content table";

  function update() {
    document.querySelectorAll(selector).forEach(function (element) {
      if (element.scrollWidth > element.clientWidth) {
        element.setAttribute("tabindex", "0");
        if (element.tagName === "PRE" && !element.hasAttribute("aria-label")) {
          element.setAttribute("role", "region");
          element.setAttribute("aria-label", "Code");
        }
      } else if (element.getAttribute("tabindex") === "0") {
        element.removeAttribute("tabindex");
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", update);
  } else {
    update();
  }
  window.addEventListener("resize", update);
})();
