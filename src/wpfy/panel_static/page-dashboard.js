import { registerPage, el, api, formatBytes, onPanelEvent, session,
         emptyRow, recentOverview } from "./panel.js";
import { createDashboardVisualization } from "./dashboard-viz.js";

/* The Pen's Dashboard shows four rows of activity and three of backups; both
   lower cards are sized for that. */
const ROW_LIMIT = 4;

function timestamp(value) {
  return typeof value === "number" && value < 10_000_000_000 ? value * 1000 : value;
}

/**
 * The Pen writes table times as a bare clock (`12:11`, `10:30`) because every
 * row in the mock is from today. A row that is not from today gets its date
 * back rather than being passed off as this morning.
 */
function clockTime(value, withSeconds = false) {
  const date = new Date(timestamp(value));
  if (!value || Number.isNaN(date.getTime())) return "—";
  const time = { hour: "2-digit", minute: "2-digit", ...(withSeconds ? { second: "2-digit" } : {}) };
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  const days = Math.floor((midnight.getTime() - date.getTime()) / 86_400_000) + 1;
  if (days <= 0) return date.toLocaleTimeString([], time);
  if (days === 1) return "yesterday";
  return date.toLocaleDateString();
}

/** `success` / `failed` is the Pen's outcome vocabulary for the event log's
 *  `ok` / `error` tokens. Anything else is shown exactly as recorded. */
function outcomeText(outcome) {
  const value = String(outcome ?? "").toLowerCase();
  if (!value) return "—";
  if (value === "ok") return "success";
  if (value === "error") return "failed";
  return value;
}

function section(title, description, body) {
  return el("section", { class: "wpfy-section wpfy-section--roomy" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        el("p", { class: "wpfy-section-desc", text: description }))),
    body);
}

function tableShell(headers, body) {
  return el("div", { class: "wpfy-table-shell" },
    el("div", { class: "wpfy-table-scroll" },
      el("table", { class: "wpfy-table" },
        el("thead", {}, el("tr", {}, headers.map((label) => el("th", { scope: "col", text: label })))),
        body)));
}

function statCard(label, value, meta = "") {
  return el("div", { class: "wpfy-metric" },
    el("span", { class: "wpfy-metric-label", text: label }),
    el("div", { class: "wpfy-metric-value", text: value === null || value === undefined ? "—" : String(value) }),
    el("span", { class: "wpfy-metric-meta", text: meta }));
}

/** Retained as a null-safe shared formatting contract for older dashboard
 * consumers even though the final Pen no longer shows RAM as a stat card. */
function formatGib(bytes) {
  if (bytes == null) return "—";
  const value = Number(bytes);
  return Number.isFinite(value) ? `${(value / 1024 ** 3).toFixed(1)} GiB` : "—";
}

function tableError(message, columns) {
  return el("tr", {}, el("td", { class: "text-danger", colspan: columns, text: message }));
}

function activityRows(events) {
  // No glyph: the Pen puts no icon inside a table.
  if (!events.length) return [emptyRow(3, "", "No activity recorded yet.")];
  return events.slice(0, ROW_LIMIT).map((event) => el("tr", {},
    el("td", { text: clockTime(event.timestamp) }),
    el("td", { text: event.domain ? `${event.action || "event"} · ${event.domain}` : event.action || "—" }),
    el("td", { text: outcomeText(event.outcome) })));
}

registerPage("dashboard", async (ctx) => {
  // The dashboard is the root of the trail: nothing above it, so no breadcrumb.
  ctx.header({
    title: "Dashboard",
    subtitle: "A concise view of this VPS: sites, runtime state, recent operations, and backup coverage.",
    breadcrumb: [],
  });

  const activityBody = el("tbody", {});
  const activityCard = section("Recent activity", "Durable events from the panel",
    tableShell(["When", "Event", "Outcome"], activityBody));
  const backupBody = el("tbody", {});
  const backupsCard = section("Recent backups", "Newest local/remote restore points",
    tableShell(["Site", "When", "State"], backupBody));
  const lower = el("div", { class: "wpfy-two-col" }, activityCard);
  const stats = el("div", { class: "wpfy-metric-band" });

  let refreshBackups = () => {};
  async function refreshActivity() {
    try {
      // The server applies the site-manager visibility filter *after* `limit`,
      // so asking for exactly ROW_LIMIT rows can return nothing for a manager
      // whose newest events sit below the host's newest. Take the default page
      // and let activityRows() slice to ROW_LIMIT.
      const payload = await api("/api/events", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      activityBody.replaceChildren(...activityRows(payload.events || []));
    } catch (error) {
      if (ctx.signal.aborted) return;
      activityBody.replaceChildren(tableError(`Unable to load recent activity: ${error.message}`, 3));
    }
  }

  if (session.isAdmin) {
    const visualization = createDashboardVisualization({ ctx, formatBytes, formatTime: (value) => clockTime(value, true) });
    ctx.mount.append(stats,
      section("Host telemetry", "Live resource history appears when runtime metrics are available.",
        visualization.element),
      lower);
    lower.append(backupsCard);

    async function loadOverview() {
      const [overviewResult, jobsResult, metricsResult, sitesResult, instanceResult] = await Promise.allSettled([
        // The shell already fetched overview for the topbar site chip at boot;
        // reuse that payload and spend a request only when it failed.
        recentOverview() ?? api("/api/overview", { signal: ctx.signal }),
        api("/api/jobs", { signal: ctx.signal }),
        api("/api/metrics/latest", { signal: ctx.signal }),
        api("/api/sites", { signal: ctx.signal }),
        api("/api/instance", { signal: ctx.signal }),
      ]);
      if (ctx.signal.aborted) return;
      if (overviewResult.status === "rejected") {
        stats.replaceChildren(el("div", { class: "alert alert-danger", role: "alert", text: `Unable to load overview: ${overviewResult.reason.message}` }));
        return;
      }
      const overview = overviewResult.value;
      const jobs = jobsResult.status === "fulfilled" ? jobsResult.value.jobs || [] : null;
      const activeJobs = jobs === null
        ? null
        : jobs.filter((job) => job.state === "running" || job.state === "pending").length;

      const sites = sitesResult.status === "fulfilled" ? sitesResult.value.sites || [] : null;
      let healthySites = null;
      let unknownSites = 0;
      if (sites) {
        const healthResults = await Promise.allSettled(sites.map((site) =>
          api(`/api/sites/${encodeURIComponent(site.domain)}/health`, { signal: ctx.signal })));
        if (ctx.signal.aborted) return;
        healthySites = healthResults.filter((result) =>
          result.status === "fulfilled" && String(result.value.health?.status || "").toLowerCase() === "ready").length;
        unknownSites = healthResults.filter((result) => result.status === "rejected").length;
      }

      const metricPayload = metricsResult.status === "fulfilled" ? metricsResult.value : null;
      const hostScope = metricPayload?.host_scope || "host";
      const hostSample = (metricPayload?.samples || []).find((sample) => sample.scope === hostScope);
      const diskTotal = Number(hostSample?.disk_total);
      const diskUsed = Number(hostSample?.disk_used);
      // `/api/metrics/latest` drops stale readings, so an em dash here means the
      // collector has not run — never a guessed figure.
      const freeDisk = Number.isFinite(diskTotal) && Number.isFinite(diskUsed)
        ? formatBytes(Math.max(0, diskTotal - diskUsed))
        : "—";
      const installRoot = instanceResult.status === "fulfilled"
        ? instanceResult.value.paths?.install_root || "host storage"
        : "host storage";

      const totalSites = Number(overview.site_count || 0);
      const needsAttention = healthySites === null ? null : Math.max(0, totalSites - healthySites - unknownSites);
      const healthMeta = healthySites === null
        ? "site health unavailable"
        : unknownSites
          ? `${unknownSites} unknown${needsAttention ? ` · ${needsAttention} needs attention` : ""}`
          : needsAttention
            ? `${needsAttention} needs attention`
            : "all healthy";
      stats.replaceChildren(
        statCard("Sites", overview.site_count, "all registered"),
        statCard("Healthy", healthySites === null ? "—" : healthySites, healthMeta),
        statCard("Active jobs", activeJobs === null ? "—" : activeJobs,
          activeJobs === null ? "queue unavailable" : activeJobs === 0 ? "queue idle" : `${activeJobs} running`),
        statCard("Free disk", freeDisk, installRoot));
    }

    async function loadMetrics() {
      visualization.setTelemetryLoading();
      try {
        const payload = await api("/api/metrics?scope=host&range=1h", { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        visualization.setTelemetry(payload);
      } catch (error) {
        if (ctx.signal.aborted) return;
        visualization.setTelemetryError(error);
      }
    }

    async function loadBackups() {
      try {
        const sitesPayload = await api("/api/sites", { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        const sites = sitesPayload.sites || [];
        const results = await Promise.allSettled(sites.map((site) =>
          api(`/api/sites/${encodeURIComponent(site.domain)}/backups`, { signal: ctx.signal })));
        if (ctx.signal.aborted) return;
        const rows = sites
          .map((site, index) => {
            const result = results[index];
            if (result.status === "rejected") return null;
            const latest = (result.value.backups || [])
              .slice()
              .sort((left, right) => Number(right.modified_at) - Number(left.modified_at))[0];
            return latest ? { domain: site.domain, latest } : null;
          })
          .filter(Boolean)
          .sort((left, right) => Number(right.latest.modified_at) - Number(left.latest.modified_at))
          .slice(0, ROW_LIMIT);
        if (!rows.length) {
          backupBody.replaceChildren(emptyRow(3, "", "No restore points recorded yet."));
          return;
        }
        backupBody.replaceChildren(...rows.map(({ domain, latest }) => el("tr", {},
          el("td", { text: domain }),
          el("td", { text: clockTime(Number(latest.modified_at) * 1000) }),
          // The panel lists archives it can see on this host; "local" is the
          // only state it can report truthfully without a remote probe.
          el("td", { text: "local" }))));
      } catch (error) {
        if (ctx.signal.aborted) return;
        backupBody.replaceChildren(tableError(`Unable to load backups: ${error.message}`, 3));
      }
    }
    refreshBackups = loadBackups;
    await Promise.all([loadOverview(), loadMetrics(), loadBackups()]);
    if (ctx.signal.aborted) return;
  } else {
    // Operators without admin scope see only the activity they are allowed to
    // read; a one-card grid would leave half the row empty.
    ctx.mount.append(activityCard);
  }

  await refreshActivity();
  if (ctx.signal.aborted) return;
  ctx.onLeave(onPanelEvent((event) => {
    if (ctx.signal.aborted) return;
    refreshActivity();
    if (String(event.action || "").startsWith("backup.")) refreshBackups();
  }));
});
