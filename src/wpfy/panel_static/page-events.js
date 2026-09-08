import { registerPage, el, icon, api, onPanelEvent, emptyRow, withBusy } from "./panel.js";

const COLUMNS = ["When", "Event", "Subject", "Actor", "Result"];

function eventTimestamp(event) {
  const value = event?.timestamp;
  if (typeof value === "number") return value < 10_000_000_000 ? value * 1000 : value;
  const parsed = new Date(value).getTime();
  return Number.isFinite(parsed) ? parsed : 0;
}

/** The Pen writes the log as a bare clock because every mocked row is from
 *  today. Older rows keep their date instead of reading as this morning. */
function eventTime(event) {
  const value = eventTimestamp(event);
  if (!value) return "—";
  const date = new Date(value);
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  if (value >= midnight.getTime()) {
    return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  return date.toLocaleString();
}

/** `success` / `failed` is the Pen's vocabulary for the log's `ok` / `error`
 *  tokens. Any other outcome is shown exactly as recorded. */
function outcomeText(outcome) {
  const value = String(outcome ?? "").toLowerCase();
  if (!value) return "—";
  if (value === "ok") return "success";
  if (value === "error") return "failed";
  return value;
}

/** The log stores no separate subject: a site operation is about its domain,
 *  and an account operation is about the principal that ran it. */
function subjectText(event) {
  return event.domain || event.actor || "—";
}

/**
 * One quiet filter pill with a menu. `wireLocalComponents` only wires the
 * toggles present at boot, so a page-built dropdown carries its own open
 * handler; the shell's outside-click and Escape closers still apply.
 */
function filterPill(glyph, allLabel, onChange) {
  const label = el("span", { text: allLabel });
  const toggle = el("button", {
    class: "wpfy-filter", type: "button", "aria-haspopup": "true", "aria-expanded": "false",
    dataset: { dropdownToggle: "true" },
  }, icon(glyph), label);
  const menu = el("div", { class: "dropdown-menu", role: "menu" });
  const root = el("div", { class: "dropdown" }, toggle, menu);
  let value = "";

  function close() {
    root.classList.remove("is-open");
    toggle.setAttribute("aria-expanded", "false");
  }

  function select(next, text) {
    value = next;
    label.textContent = text;
    toggle.classList.toggle("is-active", Boolean(next));
    close();
    onChange();
  }

  toggle.addEventListener("click", (event) => {
    event.preventDefault();
    const open = !root.classList.contains("is-open");
    root.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", String(open));
  });

  return {
    element: root,
    get value() { return value; },
    setOptions(options) {
      if (value && !options.some(([option]) => option === value)) select("", allLabel);
      menu.replaceChildren(
        el("button", { class: "dropdown-item", type: "button", role: "menuitem", text: allLabel, onclick: () => select("", allLabel) }),
        ...options.map(([option, text]) => el("button", {
          class: "dropdown-item", type: "button", role: "menuitem", text, onclick: () => select(option, text),
        })));
    },
  };
}

registerPage("events", async (ctx) => {
  ctx.header({
    title: "Events",
    subtitle: "A durable history of authentication, site lifecycle, backup, security, and configuration operations.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Events"]],
  });

  const body = el("tbody", {});
  const eventFilter = filterPill("filter", "All events", () => renderRows());
  const resultFilter = filterPill("circle-check", "Any result", () => renderRows());
  const refresh = el("button", { class: "wpfy-filter", type: "button" }, icon("refresh"), el("span", { text: "Refresh" }));
  let events = [];
  let refreshTimer = 0;

  ctx.mount.append(
    el("div", { class: "wpfy-filter-bar" }, eventFilter.element, resultFilter.element, refresh),
    el("div", { class: "wpfy-table-shell" },
      el("div", { class: "wpfy-table-scroll" },
        el("table", { class: "wpfy-table" },
          el("thead", {}, el("tr", {}, COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
          body))));

  function renderRows() {
    const shown = events.filter((event) =>
      (!eventFilter.value || event.action === eventFilter.value)
      && (!resultFilter.value || outcomeText(event.outcome) === resultFilter.value));
    if (!shown.length) {
      body.replaceChildren(emptyRow(COLUMNS.length, "",
        events.length ? "No events match these filters." : "No events recorded yet."));
      return;
    }
    body.replaceChildren(...shown.map((event) => {
      const action = String(event.action || "—");
      // The Pen prints the event name only; the recorded detail rides along as
      // the cell's tooltip rather than a second line the design does not have.
      const cell = el("td", { title: event.detail ? String(event.detail) : action });
      cell.append(event.job_id
        ? el("a", { href: `/admin/jobs/${encodeURIComponent(event.job_id)}`, dataset: { route: "true" }, text: action })
        : el("span", { text: action }));
      return el("tr", {},
        el("td", { text: eventTime(event) }),
        cell,
        el("td", { text: subjectText(event) }),
        el("td", { text: event.actor || "—" }),
        el("td", { text: outcomeText(event.outcome) }));
    }));
  }

  function refreshFilters() {
    eventFilter.setOptions([...new Set(events.map((event) => event.action).filter(Boolean))].sort()
      .map((action) => [action, action]));
    resultFilter.setOptions([...new Set(events.map((event) => outcomeText(event.outcome)))]
      .filter((value) => value !== "—").sort().map((value) => [value, value]));
  }

  async function loadEvents(button = null) {
    try {
      const operation = async () => {
        const payload = await api("/api/events?limit=200", { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        events = Array.isArray(payload.events)
          ? payload.events.slice().sort((left, right) => eventTimestamp(right) - eventTimestamp(left))
          : [];
        refreshFilters();
        renderRows();
      };
      if (button) await withBusy(button, operation);
      else await operation();
    } catch (error) {
      if (ctx.signal.aborted) return;
      body.replaceChildren(el("tr", {},
        el("td", { colspan: COLUMNS.length, class: "text-danger", text: `Unable to load events: ${error.message}` })));
    }
  }

  function queueRefresh() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => { loadEvents(); }, 300);
  }

  refresh.addEventListener("click", () => loadEvents(refresh));
  await loadEvents();
  if (ctx.signal.aborted) return;
  ctx.onLeave(() => clearTimeout(refreshTimer));
  ctx.onLeave(onPanelEvent(() => { if (!ctx.signal.aborted) queueRefresh(); }));
});
