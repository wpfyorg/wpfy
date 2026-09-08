/* Cross-site service status and the resource readings returned with it.
   Pen: `Screen / Admin / Services`. */

import {
  registerPage, el, icon, api, confirmAction, withBusy, toast, formatBytes, formatTime, pollJob,
  onPanelEvent, isServiceUnknown, emptyRow,
} from "./panel.js";

const SERVICE_COLUMNS = ["Service", "Scope", "State", "Exposure", "Action"];
const READING_COLUMNS = ["Scope", "Updated", "CPU", "Memory", "Disk", "Load"];

function normalizeService(service) {
  const rawName = String(service.name || "");
  const split = rawName.indexOf(":");
  const domain = split === -1 ? "" : rawName.slice(0, split);
  const rawService = split === -1 ? rawName : rawName.slice(split + 1);
  const serviceName = rawService.toLowerCase().includes("traefik") ? "Traefik" : rawService || "—";
  return { ...service, domain, service: serviceName };
}

/** The Pen writes scopes in lower case (`shared edge`, `loopback`); a site
 *  service is scoped by its own domain. */
function scopeFor(service) {
  return service.domain || "shared edge";
}

function exposureFor(service) {
  if (service.exposure !== undefined && service.exposure !== null && service.exposure !== "") {
    return String(service.exposure);
  }
  if (typeof service.exposed === "boolean") return service.exposed ? "exposed" : "not exposed";
  return "—";
}

function timestamp(value) {
  if (typeof value === "number") return value < 10_000_000_000 ? value * 1000 : value;
  return value;
}

function displayTime(value) {
  return value ? formatTime(timestamp(value)) : "—";
}

function metricValue(value, formatter) {
  return value === null || value === undefined ? "—" : formatter(value);
}

function tableShell(columns, body) {
  return el("div", { class: "wpfy-table-shell" },
    el("div", { class: "wpfy-table-scroll" },
      el("table", { class: "wpfy-table" },
        el("thead", {}, el("tr", {}, columns.map((label) => el("th", { scope: "col", text: label })))),
        body)));
}

registerPage("services", async (ctx) => {
  ctx.header({
    title: "Services",
    subtitle: "Cross-site and host-adjacent services visible to administrators. Site-local containers remain on each site page.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Services"]],
  });

  const notice = el("div", {});
  const serviceBody = el("tbody", {});
  const readingsBody = el("tbody", {});
  const readingsSection = el("section", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: "Resource readings" }),
        el("p", { class: "wpfy-section-desc", text: "Latest values reported by the metrics endpoint" }))),
    el("div", { class: "wpfy-section-body" }, tableShell(READING_COLUMNS, readingsBody)));
  let refreshTimer = 0;

  ctx.mount.append(notice, tableShell(SERVICE_COLUMNS, serviceBody), readingsSection);

  async function restartSite(button, domain, service) {
    const confirmed = await confirmAction({
      title: `Restart ${service}?`,
      message: `This interrupts ${domain} while ${service} starts again.`,
      confirmLabel: "Restart service",
    });
    if (ctx.signal.aborted || !confirmed) return;
    try {
      await withBusy(button, async () => {
        const response = await api(`/api/sites/${encodeURIComponent(domain)}/services/${encodeURIComponent(service)}/restart`, {
          method: "POST", body: {}, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        toast(response.message || `${service} restarted.`);
        await refresh();
      });
    } catch (failed) {
      if (!ctx.signal.aborted) toast(failed.message, true);
    }
  }

  async function restartTraefik(button) {
    const typed = await confirmAction({
      title: "Restart Traefik?",
      message: "This affects every site while the shared edge proxy restarts.",
      detail: "Type the container name to confirm this host-wide interruption.",
      confirmLabel: "Restart Traefik",
      keyword: "wpfy-traefik",
    });
    if (ctx.signal.aborted || typed !== "wpfy-traefik") return;
    try {
      await withBusy(button, async () => {
        const response = await api("/api/system/traefik/restart", {
          method: "POST", body: { confirm: typed }, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        const job = await pollJob(response.job_id, { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        if (job.state === "succeeded") toast("Traefik restarted.");
        else toast(job.result?.error || "Traefik restart failed.", true);
        await refresh();
      });
    } catch (failed) {
      if (!ctx.signal.aborted) toast(failed.message, true);
    }
  }

  function serviceRow(item) {
    const restart = el("button", { class: "btn btn-link", type: "button", text: "Restart" });
    restart.addEventListener("click", () => (item.domain
      ? restartSite(restart, item.domain, item.service)
      : restartTraefik(restart)));
    return el("tr", {},
      el("td", { text: item.service }),
      el("td", { text: scopeFor(item) }),
      // Plain text, per the Pen: `unavailable` means the panel could not look,
      // which is neither running nor stopped.
      el("td", { text: item.status || "—" }),
      el("td", { text: exposureFor(item) }),
      el("td", { class: "wpfy-cell-action" }, restart));
  }

  function readingRow(sample) {
    return el("tr", {},
      el("td", { text: sample.scope || "—" }),
      el("td", { text: displayTime(sample.timestamp) }),
      el("td", { text: metricValue(sample.cpu_percent, (value) => `${Number(value).toFixed(1)}%`) }),
      el("td", { text: `${metricValue(sample.memory_used, formatBytes)} / ${metricValue(sample.memory_total, formatBytes)}` }),
      el("td", { text: `${metricValue(sample.disk_used, formatBytes)} / ${metricValue(sample.disk_total, formatBytes)}` }),
      el("td", { text: metricValue(sample.load1, (value) => Number(value).toFixed(2)) }));
  }

  async function refresh() {
    const [servicesResult, metricsResult] = await Promise.allSettled([
      api("/api/system/services", { signal: ctx.signal }),
      api("/api/metrics/latest", { signal: ctx.signal }),
    ]);
    if (ctx.signal.aborted) return;
    if (servicesResult.status === "rejected") {
      notice.replaceChildren(el("div", { class: "alert alert-danger", role: "alert" },
        icon("alert-triangle"),
        el("span", { text: `Unable to load services: ${servicesResult.reason.message}` })));
      serviceBody.replaceChildren(emptyRow(SERVICE_COLUMNS.length, "", "No services could be read."));
      return;
    }
    const services = Array.isArray(servicesResult.value.services)
      ? servicesResult.value.services.map(normalizeService) : [];
    const unknown = services.some((item) => isServiceUnknown(item.status));
    notice.replaceChildren(unknown
      ? el("div", { class: "alert alert-warning", role: "status" },
        icon("alert-triangle"),
        el("span", { text: "Live runtime status could not be read for every service. Unknown is not the same as stopped." }))
      : null);
    serviceBody.replaceChildren(...(services.length
      ? services.map(serviceRow) : [emptyRow(SERVICE_COLUMNS.length, "", "No services found.")]));

    if (metricsResult.status === "rejected") {
      readingsBody.replaceChildren(emptyRow(READING_COLUMNS.length, "",
        `Resource readings unavailable: ${metricsResult.reason.message}`));
      return;
    }
    const samples = Array.isArray(metricsResult.value.samples) ? metricsResult.value.samples : [];
    readingsBody.replaceChildren(...(samples.length
      ? samples.map(readingRow) : [emptyRow(READING_COLUMNS.length, "", "No current readings reported.")]));
  }

  function queueRefresh() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => refresh(), 300);
  }

  await refresh();
  if (ctx.signal.aborted) return;
  ctx.onLeave(() => clearTimeout(refreshTimer));
  ctx.onLeave(onPanelEvent(() => { if (!ctx.signal.aborted) queueRefresh(); }));
});
