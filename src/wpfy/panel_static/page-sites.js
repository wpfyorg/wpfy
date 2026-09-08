import { registerPage, el, icon, api, session, emptyRow } from "./panel.js";

const COLUMNS = ["Domain", "Stack", "PHP", "Status", "Backup", "Action"];
const ALL_STATES = "";
/* Sites probed per round of the status/backup fill-in. Two requests each, kept
   well inside the panel's request burst. */
const PROBE_BATCH = 3;

/** The Pen names the two shipped scaffolds; anything else is shown as stored. */
function stackLabel(flavor) {
  const value = String(flavor || "").toLowerCase();
  if (value === "wp") return "WordPress";
  if (value === "html") return "Static";
  return flavor || "—";
}

/** A static site runs no PHP, so the column is empty rather than echoing the
 *  runtime version the record still carries. */
function phpLabel(site) {
  return String(site.flavor || "").toLowerCase() === "wp" ? site.php_version || "—" : "—";
}

/** `ready` is the health probe's token for the Pen's `healthy`. Every other
 *  state (`degraded`, `unknown`, …) is reported exactly as the probe returned
 *  it — never softened into "healthy". */
function statusLabel(status) {
  const value = String(status || "").toLowerCase();
  if (!value) return "—";
  return value === "ready" ? "healthy" : value;
}

function backupLabel(backups) {
  if (!Array.isArray(backups) || !backups.length) return "never";
  const newest = Math.max(...backups.map((backup) => Number(backup.modified_at) || 0));
  if (!newest) return "—";
  const date = new Date(newest * 1000);
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  const days = Math.floor((midnight.getTime() - date.getTime()) / 86_400_000) + 1;
  if (days <= 0) return "today";
  if (days === 1) return "yesterday";
  return date.toLocaleDateString();
}

registerPage("sites", async (ctx) => {
  ctx.header({
    title: "Sites",
    subtitle: "Every site is an isolated Compose stack with its own runtime, database, network, credentials, and writable volumes.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Sites"]],
    actions: session.isAdmin
      ? [el("a", { class: "btn btn-primary", href: "/sites/new", dataset: { route: "true" }, icon: "plus", text: "Create site" })]
      : [],
  });

  const search = el("input", { type: "search", placeholder: "Search domain…", "aria-label": "Search domain" });
  const stateLabel = el("span", { text: "All states" });
  const stateToggle = el("button", {
    class: "wpfy-filter", type: "button", "aria-haspopup": "true", "aria-expanded": "false",
    dataset: { dropdownToggle: "true" },
  }, icon("filter"), stateLabel);
  const stateMenu = el("div", { class: "dropdown-menu", role: "menu" });
  const body = el("tbody", {});
  let sites = [];
  let state = ALL_STATES;

  // `wireLocalComponents` only sees the toggles present at boot, so a dropdown
  // a page builds carries its own open handler; the shell's document-level
  // outside-click and Escape closers still apply.
  stateToggle.addEventListener("click", (event) => {
    event.preventDefault();
    const dropdown = stateToggle.closest(".dropdown");
    const open = !dropdown.classList.contains("is-open");
    dropdown.classList.toggle("is-open", open);
    stateToggle.setAttribute("aria-expanded", String(open));
  });

  ctx.mount.append(
    el("div", { class: "wpfy-toolbar" },
      el("label", { class: "wpfy-search" }, icon("search"), search),
      el("div", { class: "dropdown" }, stateToggle, stateMenu)),
    el("div", { class: "wpfy-table-shell" },
      el("div", { class: "wpfy-table-scroll" },
        el("table", { class: "wpfy-table" },
          el("thead", {}, el("tr", {}, COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
          body))));

  function selectState(next, label) {
    state = next;
    stateLabel.textContent = label;
    stateToggle.classList.toggle("is-active", Boolean(next));
    stateToggle.closest(".dropdown").classList.remove("is-open");
    stateToggle.setAttribute("aria-expanded", "false");
    render();
  }

  function renderStateMenu() {
    const states = [...new Set(sites.map((site) => site.status).filter((value) => value && value !== "—"))].sort();
    stateMenu.replaceChildren(
      el("button", { class: "dropdown-item", type: "button", role: "menuitem", text: "All states", onclick: () => selectState(ALL_STATES, "All states") }),
      ...states.map((value) => el("button", {
        class: "dropdown-item", type: "button", role: "menuitem", text: value, onclick: () => selectState(value, value),
      })));
  }

  function render() {
    const query = search.value.trim().toLowerCase();
    const visible = sites.filter((site) =>
      site.domain.toLowerCase().includes(query) && (!state || site.status === state));
    if (!visible.length) {
      body.replaceChildren(emptyRow(COLUMNS.length, "",
        sites.length ? "No sites match this filter." : "No sites exist yet."));
      return;
    }
    body.replaceChildren(...visible.map((site) => el("tr", {},
      el("td", { text: site.domain }),
      el("td", { text: stackLabel(site.flavor) }),
      el("td", { text: phpLabel(site) }),
      el("td", { text: site.status }),
      el("td", { text: site.backup }),
      el("td", { class: "wpfy-cell-action" },
        el("a", { href: `/site/${encodeURIComponent(site.domain)}`, dataset: { route: "true" }, text: "Manage" })))));
  }

  search.addEventListener("input", render);

  try {
    const payload = await api("/api/sites", { signal: ctx.signal });
    if (ctx.signal.aborted) return;
    // Status and backup coverage are per-site probes. The table renders on the
    // registry alone and fills those two columns in as each probe answers, so a
    // slow Docker host does not hold the page blank.
    sites = (payload.sites || []).map((site) => ({ ...site, status: "—", backup: "—" }));
    render();
  } catch (error) {
    if (ctx.signal.aborted) return;
    body.replaceChildren(el("tr", {},
      el("td", { colspan: COLUMNS.length, class: "text-danger", text: `Unable to load sites: ${error.message}` })));
    return;
  }

  // Two probes per site, a few sites at a time: firing all of them at once
  // drains the panel's request burst and comes back 429, which reads on screen
  // as a host full of unknown sites. Each batch repaints, so the columns fill
  // in as the answers arrive.
  for (let start = 0; start < sites.length; start += PROBE_BATCH) {
    const batch = sites.slice(start, start + PROBE_BATCH);
    const probes = await Promise.allSettled(batch.flatMap((site) => [
      api(`/api/sites/${encodeURIComponent(site.domain)}/health`, { signal: ctx.signal }),
      api(`/api/sites/${encodeURIComponent(site.domain)}/backups`, { signal: ctx.signal }),
    ]));
    if (ctx.signal.aborted) return;
    batch.forEach((site, index) => {
      const health = probes[index * 2];
      const backups = probes[index * 2 + 1];
      site.status = health.status === "fulfilled" ? statusLabel(health.value.health?.status) : "unknown";
      site.backup = backups.status === "fulfilled" ? backupLabel(backups.value.backups) : "—";
    });
    renderStateMenu();
    render();
  }
});
