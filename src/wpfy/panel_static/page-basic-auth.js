/* Read-only inventory of the per-site basic-auth setting.
   No Pen screen: a supported deep link kept off the primary nav, so it is
   composed from the same primitives as the Pen's admin tables. */

import { registerPage, el, api, emptyRow } from "./panel.js";

const COLUMNS = ["Site", "Basic auth", "Username", "Action"];

function metric(label, value, meta) {
  return el("div", { class: "wpfy-metric wpfy-metric--site col-md-6" },
    el("span", { class: "wpfy-metric-label", text: label }),
    el("div", { class: "wpfy-metric-value", text: String(value) }),
    el("span", { class: "wpfy-metric-meta", text: meta }));
}

registerPage("basic-auth", async (ctx) => {
  ctx.header({
    title: "Basic auth",
    subtitle: "Review site-level HTTP authentication. Changes stay on each site's Security page.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Basic auth"]],
  });

  const metricsMount = el("div", { class: "row g-3" });
  const body = el("tbody", {});
  ctx.mount.append(metricsMount,
    el("div", { class: "wpfy-table-shell" },
      el("div", { class: "wpfy-table-scroll" },
        el("table", { class: "wpfy-table" },
          el("thead", {}, el("tr", {}, COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
          body))));

  try {
    const payload = await api("/api/security/basic-auth", { signal: ctx.signal });
    if (ctx.signal.aborted) return;
    const rows = Array.isArray(payload.basic_auth) ? payload.basic_auth : [];
    const enabled = rows.filter((entry) => entry.enabled === true).length;
    metricsMount.replaceChildren(
      metric("SITES", rows.length, "reported by the security inventory"),
      metric("ENABLED", enabled, "sites using basic auth"));
    body.replaceChildren(...(rows.length
      ? rows.map((entry) => {
        const href = `/site/${encodeURIComponent(entry.domain)}/settings`;
        return el("tr", {},
          el("td", {}, el("a", { href, dataset: { route: "true" }, text: entry.domain })),
          el("td", { text: entry.enabled ? "enabled" : "off" }),
          el("td", { text: entry.enabled && entry.username ? entry.username : "—" }),
          el("td", { class: "wpfy-cell-action" },
            el("a", { href, dataset: { route: "true" }, text: entry.enabled ? "Change" : "Enable" })));
      })
      : [emptyRow(COLUMNS.length, "key", "Basic auth is configured per site, so this list fills in as sites are created.")]));
  } catch (failed) {
    if (ctx.signal.aborted) return;
    metricsMount.replaceChildren();
    body.replaceChildren(el("tr", {}, el("td", {
      colspan: COLUMNS.length, class: "text-danger",
      text: `Unable to read the basic-auth inventory: ${failed.message}`,
    })));
  }
});
