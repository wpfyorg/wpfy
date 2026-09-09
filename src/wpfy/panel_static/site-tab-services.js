import {
  el, icon, api, confirmAction, withBusy, toast, onPanelEvent, isServiceHealthy, emptyRow,
} from "./panel.js";
import { note, tableShell, dash } from "./page-site.js";

/* The Pen's Services & diagnostics tab: the isolation note, the site service
   table, then a bare `Diagnostics` head with `Run checks` over one check row
   per result. Check state is a pill on the right; the table cells stay plain
   text, as everywhere else in the Pen. */

function servicePort(service) {
  if (Array.isArray(service.ports)) return service.ports.map(String).join(", ");
  const port = service.port ?? service.ports;
  return typeof port === "string" || typeof port === "number" ? String(port) : "";
}

function serviceRoute(service) {
  const route = service.route ?? service.url ?? service.host;
  return typeof route === "string" || typeof route === "number" ? String(route) : "";
}

function portRoute(service) {
  return [servicePort(service), serviceRoute(service)].filter(Boolean).join(" · ");
}

function serviceState(status) {
  if (isServiceHealthy(status)) return "running";
  return String(status || "unknown");
}

/* `ok: null` means the probe had nothing to read; `ok: false` with a message
   that says the probe was skipped means the same thing — the check did not run,
   so calling it a failure would misreport the site. */
function checkTone(check) {
  const skipped = /\bskipp?ed\b/i.test(String(check.message || ""));
  if (check.ok === true) return { label: "PASS", pill: "wpfy-pill", glyph: "circle-check", glyphClass: "icon is-pass" };
  if (check.ok === false && !skipped) {
    return { label: "FAIL", pill: "wpfy-pill wpfy-pill--danger", glyph: "alert-triangle", glyphClass: "icon is-fail" };
  }
  return { label: "SKIPPED", pill: "wpfy-pill wpfy-pill--quiet", glyph: "info-circle", glyphClass: "icon" };
}

export async function render(ctx, domain) {
  const encodedDomain = encodeURIComponent(domain);
  const servicesRows = el("tbody", {});
  const diagnosticsBody = el("div", { class: "wpfy-site-diagnostic-list" });
  const runChecks = el("button", { class: "btn btn-primary btn-sm", type: "button" },
    icon("player-play"), el("span", { text: "Run checks" }));

  function restartButton(name) {
    const restart = el("button", { class: "btn btn-sm", type: "button", text: "Restart" });
    restart.addEventListener("click", async () => {
      const typed = await confirmAction({
        title: `Restart ${name}?`,
        message: "Restarting this site service briefly interrupts the site.",
        detail: name, confirmLabel: "Restart service", keyword: name,
      });
      if (ctx.signal.aborted || typed !== name) return;
      try {
        await withBusy(restart, async () => {
          const response = await api(`/api/sites/${encodedDomain}/services/${encodeURIComponent(name)}/restart`, {
            method: "POST", body: {}, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (response.ok === false) throw new Error(response.message || "Service restart failed.");
          toast(`${name} restart requested.`);
          await refreshServices();
        });
      } catch (error) {
        if (!ctx.signal.aborted) toast(`Unable to restart ${name}: ${error.message}`, true);
      }
    });
    return restart;
  }

  async function refreshServices() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/services`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      if (payload.ok === false) throw new Error(payload.message || "The service API returned an error.");
      const services = Array.isArray(payload.services) ? payload.services : [];
      servicesRows.replaceChildren(...(services.length
        ? services.map((service) => {
          const name = service.name || service.service || "unknown";
          return el("tr", {},
            el("td", { text: name }),
            el("td", { text: dash(service.image || service.container_image || service.docker_image) }),
            el("td", { text: serviceState(service.status) }),
            el("td", { text: dash(portRoute(service)) }),
            el("td", { class: "wpfy-cell-action" }, restartButton(name)));
        })
        : [emptyRow(5, "server-2", "No services reported.")]));
    } catch (error) {
      if (ctx.signal.aborted) return;
      servicesRows.replaceChildren(emptyRow(5, "server-2", `Unable to load services: ${error.message}`));
    }
  }

  function checkRow(check) {
    const tone = checkTone(check);
    return el("div", { class: "wpfy-site-diagnostic" },
      icon(tone.glyph, tone.glyphClass),
      el("div", {},
        el("h3", { text: dash(check.name) }),
        el("p", { text: dash(check.message, "No diagnostic message was returned.") })),
      el("span", { class: tone.pill, text: tone.label }));
  }

  async function refreshDiagnostics(button = null) {
    const operation = async () => {
      diagnosticsBody.replaceChildren(el("p", { class: "wpfy-section-desc", role: "status", text: "Running diagnostics…" }));
      const payload = await api(`/api/sites/${encodedDomain}/diagnostics`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      if (payload.ok === false) throw new Error(payload.message || "The diagnostics API returned an error.");
      const checks = Array.isArray(payload.checks) ? payload.checks : [];
      diagnosticsBody.replaceChildren(...(checks.length ? checks.map(checkRow) : [
        el("div", { class: "wpfy-empty-surface" },
          icon("list-check", "icon"),
          el("p", { class: "wpfy-empty-title", text: "No diagnostics reported" }),
          el("p", { class: "wpfy-empty-copy", text: "The site inspection returned no checks." })),
      ]));
    };
    try {
      if (button) await withBusy(button, operation);
      else await operation();
    } catch (error) {
      if (ctx.signal.aborted) return;
      diagnosticsBody.replaceChildren(el("p", {
        class: "wpfy-section-desc", role: "alert", text: `Unable to load diagnostics: ${error.message}`,
      }));
    }
  }

  runChecks.addEventListener("click", () => refreshDiagnostics(runChecks));

  ctx.mount.append(
    note("server-2", `These services belong only to ${domain}. Database, Redis, writable volumes, credentials, `
      + "UID/GID, and the private network are not shared with other sites."),
    tableShell(["SERVICE", "IMAGE", "STATE", "PORT / ROUTE", "ACTION"], servicesRows),
    el("div", { class: "wpfy-site-block-head" },
      el("div", {},
        el("h2", { text: "Diagnostics" }),
        el("p", { text: "Run read-only checks after inspecting service state." })),
      runChecks),
    diagnosticsBody);

  await Promise.all([refreshServices(), refreshDiagnostics()]);
  if (ctx.signal.aborted) return;
  /* One operation emits several events (queued, running, finished) and each one
     used to fire both a service read and a full diagnostics run -- the checks
     are the expensive half. Coalesce the burst into one refresh on the trailing
     edge instead. */
  let refreshTimer = null;
  ctx.onLeave(() => clearTimeout(refreshTimer));
  ctx.onLeave(onPanelEvent((event) => {
    if (ctx.signal.aborted || event.domain !== domain) return;
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      if (ctx.signal.aborted) return;
      refreshServices();
      refreshDiagnostics();
    }, 750);
  }));
}
