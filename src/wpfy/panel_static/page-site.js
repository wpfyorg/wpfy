import { registerPage, el, icon, api, navigate } from "./panel.js";

const TABS = [
  ["overview", "Overview"],
  ["settings", "Settings"],
  ["data", "Data"],
  ["file-manager", "File manager"],
  ["cron", "Cron"],
  ["logs", "Logs"],
  ["wp-cli", "WP-CLI"],
  ["services", "Services & diagnostics"],
];

/* panel.js still accepts both legacy site paths. Keeping both module entries
   here means a saved `/diagnostics` bookmark gets the same combined surface as
   the canonical `/services` path while the router remains unchanged. */
const TAB_MODULES = {
  overview: () => import("./site-tab-overview.js"),
  settings: () => import("./site-tab-settings.js"),
  data: () => import("./site-tab-data.js"),
  "file-manager": () => import("./site-tab-file-manager.js"),
  cron: () => import("./site-tab-cron.js"),
  logs: () => import("./site-tab-logs.js"),
  diagnostics: () => import("./site-tab-diagnostics.js"),
  services: () => import("./site-tab-services.js"),
  "wp-cli": () => import("./site-tab-wpcli.js"),
};

const SITE_PAGE_CLASSES = {
  overview: "wpfy-site-page--overview",
  settings: "wpfy-site-page--settings",
  data: "wpfy-site-page--data",
  "file-manager": "wpfy-site-page--file-manager",
  cron: "wpfy-site-page--cron",
  logs: "wpfy-site-page--logs",
  diagnostics: "wpfy-site-page--services",
  services: "wpfy-site-page--services",
  "wp-cli": "wpfy-site-page--wp-cli",
};

/* ---- shared Pen primitives for the site tabs -----------------------------
 *
 * Every site tab composes the same handful of blocks. They live here rather
 * than being copied into nine modules; the CSS for all of them is in
 * panel-site.css / panel.css (see PRIMITIVES.md).
 */

/** Render a value, or the Pen's em dash when the API has nothing truthful. */
export function dash(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

/** `.wpfy-section`: title + description + right-aligned actions + body. */
export function section(title, description, body, actions = []) {
  return el("section", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        description ? el("p", { class: "wpfy-section-desc", text: description }) : null),
      actions.length ? el("div", { class: "wpfy-section-actions" }, actions) : null),
    body);
}

/** `.wpfy-kv`: label left, value right, ruled between rows. */
export function kv(rows) {
  return el("dl", { class: "wpfy-kv" }, rows.map(([label, value]) =>
    el("div", { class: "wpfy-kv-row" },
      el("dt", { text: label }),
      typeof value === "object" && value !== null ? el("dd", {}, value) : el("dd", { text: dash(value) }))));
}

/**
 * `.wpfy-table-shell`: uppercase header band, plain-text cells, no footer.
 *
 * `rows` may be an array of `<tr>` or a live `<tbody>` a caller keeps a handle
 * on and refreshes. Wrapping a tbody in another tbody silently breaks column
 * alignment, so the element form is passed straight through.
 */
export function tableShell(headers, rows) {
  const body = rows instanceof HTMLTableSectionElement ? rows : el("tbody", {}, rows);
  return el("div", { class: "wpfy-table-shell" },
    el("div", { class: "wpfy-table-scroll" },
      el("table", { class: "wpfy-table" },
        el("thead", {}, el("tr", {}, headers.map((head) => el("th", { scope: "col", text: head })))),
        body)));
}

/** Soft-blue note strip (service isolation, cron safety). */
export function note(glyph, text) {
  return el("div", { class: "wpfy-site-note", role: "note" }, icon(glyph), el("p", { text }));
}

/** Dark terminal panel. `lines` may carry a `prompt` flag per entry. */
export function terminal({ head = "", lines = [], foot = "" }) {
  return el("div", { class: "wpfy-site-terminal" },
    head ? el("div", { class: "wpfy-site-terminal-head", text: head }) : null,
    ...lines.map((line) => el("div", {
      class: `wpfy-site-terminal-line${line.prompt ? " wpfy-site-terminal-line--prompt" : ""}`,
      text: line.text ?? String(line),
    })),
    foot ? el("div", { class: "wpfy-site-terminal-foot", text: foot }) : null);
}

/** A control the panel API cannot back yet, per AGENTS.md. Calls nothing. */
export function comingSoon(label, glyph = null) {
  return el("button", {
    class: "btn", type: "button", disabled: true, title: "Coming Soon",
    "aria-label": `${label} — coming soon`,
  }, glyph ? icon(glyph) : null, el("span", { text: label }));
}

/**
 * The Pen's edit/setup state card — one 22px card that replaces a tab body.
 *
 * `tabs` are `[label, onSelect|null, active]`. A null handler renders the pill
 * as a plain span, not a disabled button: the Pen shows scope pills this build
 * cannot switch between, and a disabled <button> is both focusable-adjacent
 * noise and dimmed by the shell's `button:disabled` rule.
 * `fields` are `[label, node]`, grouped two-up when nested in an array.
 */
export function stateCard({ title, subtitle, tabs = [], fields = [], hint = "", actions = [], status = null }) {
  const field = ([label, control]) => el("div", { class: "wpfy-state-field" },
    el("label", { class: "form-label", text: label }), control);
  return el("section", { class: "wpfy-state-card" },
    el("div", { class: "wpfy-state-card-head" },
      el("h2", { class: "wpfy-state-card-title", text: title }),
      subtitle ? el("p", { class: "wpfy-state-card-subtitle", text: subtitle }) : null),
    tabs.length ? el("div", { class: "wpfy-state-tabs" }, tabs.map(([label, onSelect, active]) => {
      if (!onSelect) {
        return el("span", {
          class: `wpfy-state-tab wpfy-state-tab--inert${active ? " active" : ""}`,
          title: active ? null : "Coming Soon",
          "aria-current": active ? "true" : null,
          text: label,
        });
      }
      const pill = el("button", {
        class: `wpfy-state-tab${active ? " active" : ""}`, type: "button",
        "aria-pressed": active ? "true" : "false", text: label,
      });
      pill.addEventListener("click", onSelect);
      return pill;
    })) : null,
    fields.length ? el("div", { class: "wpfy-state-form" }, fields.map((entry) =>
      Array.isArray(entry[0]) ? el("div", { class: "wpfy-state-row" }, entry.map(field)) : field(entry))) : null,
    hint ? el("div", { class: "wpfy-state-note" }, icon("info-circle"), el("p", { text: hint })) : null,
    status,
    actions.length ? el("div", { class: "wpfy-state-actions" }, actions) : null);
}

/* ---- page ---------------------------------------------------------------- */

function card(title, message, action = null) {
  return el("div", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-copy" },
      el("h2", { class: "wpfy-section-title", text: title }),
      el("p", { class: "wpfy-section-desc", text: message })),
    action);
}

export function isSslEnabled(site) {
  return site?.ssl_enabled === true
    || ["enabled", "default", "wildcard", "letsencrypt"].includes(String(site?.ssl || "").toLowerCase());
}

export function siteUrl(site, domain) {
  const supplied = site?.url || site?.site_url || site?.home_url;
  if (typeof supplied === "string") {
    try {
      const parsed = new URL(supplied, window.location.origin);
      if (["http:", "https:"].includes(parsed.protocol)) return parsed.href;
    } catch {
      // Fall through to the URL derived from the persisted site definition.
    }
  }
  return `${isSslEnabled(site) ? "https" : "http"}://${domain}`;
}

/* `site_health` emits ready | running | degraded | down | needs-bootstrap |
   <status>-bootstrap, never "healthy". The Pen's badge is a soft-blue HEALTHY
   pill; a degraded demo host must say so rather than borrow that green. */
const HEALTH_PILL = {
  ready: ["HEALTHY", ""],
  running: ["RUNNING", ""],
  degraded: ["DEGRADED", " wpfy-pill--warn"],
  down: ["DOWN", " wpfy-pill--danger"],
};

export function healthPill(status) {
  const key = String(status || "").toLowerCase();
  const [label, tone] = HEALTH_PILL[key]
    || (key ? [key.toUpperCase(), " wpfy-pill--warn"] : ["UNKNOWN", " wpfy-pill--quiet"]);
  return el("span", { class: `wpfy-pill${tone}`, text: label });
}

function siteMeta(site) {
  return [
    site.flavor ? (String(site.flavor).toLowerCase().startsWith("wp") ? "WordPress" : site.flavor) : null,
    site.php_version ? `PHP ${site.php_version}` : null,
    "isolated stack",
    isSslEnabled(site) ? "HTTPS" : "HTTP",
  ].filter(Boolean).join(" · ");
}

function renderHero(domain, site, pill) {
  const open = el("a", {
    class: "btn", href: siteUrl(site, domain), target: "_blank", rel: "noopener noreferrer",
  }, icon("external-link"), el("span", { text: "Open site" }));
  const refresh = el("button", { class: "btn", type: "button" },
    icon("refresh"), el("span", { text: "Refresh" }));
  refresh.addEventListener("click", () => navigate(location.pathname, { replace: true }));
  return el("div", { class: "wpfy-site-hero" },
    el("div", { class: "wpfy-site-identity" },
      el("div", { class: "wpfy-site-title-row" },
        el("h1", { class: "wpfy-site-domain", text: site.domain || domain }),
        pill),
      el("p", { class: "wpfy-site-meta", text: siteMeta(site) })),
    el("div", { class: "wpfy-site-actions" }, open, refresh));
}

function renderNavigation(domain, tab) {
  const encodedDomain = encodeURIComponent(domain);
  const activeTab = tab === "diagnostics" ? "services" : tab || "overview";
  return el("nav", { "aria-label": "Site sections", class: "wpfy-site-tabs" },
    TABS.map(([name, label]) => el("a", {
      class: name === activeTab ? "active" : "",
      href: `/site/${encodedDomain}/${name}`,
      dataset: { route: "true" },
      "aria-current": name === activeTab ? "page" : null,
      text: label,
    })));
}

/* The site screens carry no shell page header — the hero below is the header.
   `setPageHeader` still owns the topbar trail and the browser title, so the
   title is passed for those and the header itself is hidden. */
function setHeader(ctx, domain, name = null) {
  ctx.header({
    title: name || domain,
    subtitle: "",
    breadcrumb: [["/sites", "Sites"], [null, name || domain]],
    hidden: true,
  });
}

registerPage("site-detail", async (ctx) => {
  const { domain, tab } = ctx.params;
  const activeTab = tab || "overview";
  setHeader(ctx, domain);
  const loading = card("Loading site", "Fetching the persisted site definition and its section.");
  ctx.mount.append(loading);

  let site;
  try {
    const payload = await api(`/api/sites/${encodeURIComponent(domain)}`, { signal: ctx.signal });
    if (ctx.signal.aborted) return;
    site = payload.site || payload;
  } catch (error) {
    if (ctx.signal.aborted) return;
    if (error.status === 404) {
      ctx.header({
        title: "Site not found",
        subtitle: "The requested site is not managed by this panel.",
        breadcrumb: [["/sites", "Sites"], [null, domain]],
      });
      ctx.mount.replaceChildren(card("Site not found", `No managed site named ${domain} exists.`,
        el("a", { class: "btn btn-primary", href: "/sites", dataset: { route: "true" }, text: "Return to sites" })));
      return;
    }
    ctx.header({
      title: domain,
      subtitle: "The site definition could not be loaded.",
      breadcrumb: [["/sites", "Sites"], [null, domain]],
    });
    ctx.mount.replaceChildren(card("Unable to load site", error.message));
    return;
  }

  if (!site || typeof site !== "object") {
    ctx.mount.replaceChildren(card("Unable to load site", "The server returned no site definition."));
    return;
  }

  setHeader(ctx, domain, site.domain || domain);

  // The hero badge is real health, not a decoration: it starts unknown and is
  // replaced once the readiness probe answers.
  const pill = healthPill(null);
  const visualTab = activeTab === "diagnostics" ? "services" : activeTab;
  const pageClass = SITE_PAGE_CLASSES[activeTab] || SITE_PAGE_CLASSES.overview;
  const tabMount = el("div", { class: "wpfy-site-tab-content wpfy-site-body" });
  const root = el("section", { class: `wpfy-site-page ${pageClass}`, dataset: { siteTab: visualTab } },
    renderHero(domain, site, pill),
    renderNavigation(domain, activeTab),
    tabMount);
  ctx.mount.replaceChildren(root);

  api(`/api/sites/${encodeURIComponent(domain)}/health`, { signal: ctx.signal })
    .then((payload) => {
      if (ctx.signal.aborted) return;
      pill.replaceWith(healthPill(payload.health?.status));
    })
    .catch(() => { /* unknown health keeps the UNKNOWN pill; never claim healthy */ });

  const load = TAB_MODULES[activeTab];
  if (!load) {
    tabMount.append(card("Site section unavailable", `The “${activeTab}” section is not available in this panel build.`));
    return;
  }

  let module;
  try {
    module = await load();
  } catch (error) {
    if (ctx.signal.aborted) return;
    console.error(`site tab ${activeTab} failed to load`, error);
    tabMount.append(card(`The ${activeTab} section failed to load`, error.message));
    return;
  }
  if (ctx.signal.aborted) return;

  try {
    await module.render({ ...ctx, mount: tabMount }, domain, site);
  } catch (error) {
    if (ctx.signal.aborted) return;
    console.error(`site tab ${activeTab} failed to render`, error);
    tabMount.append(card(`The ${activeTab} section could not be displayed`, error.message));
  }
});
