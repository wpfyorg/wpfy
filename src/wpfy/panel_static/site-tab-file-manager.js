import { renderFileBrowser } from "./site-file-browser.js";

/** The per-site browser owns file mutations and its path safety checks. This
 * adapter supplies the site-scoped framing without duplicating that API: the
 * files endpoint is rooted at the site's `app` directory, so the toolbar path
 * is built from the persisted install root. */
export async function render(ctx, domain, site) {
  const root = site?.path ? `${site.path}/app` : "";
  renderFileBrowser(ctx, domain, ctx.mount, root);
}
