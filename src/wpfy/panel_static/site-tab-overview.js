import {
  el, icon, api, confirmAction, withBusy, onPanelEvent, toast, formatTime, formatBytes, emptyRow,
  recentOverview, renderOneTime,
} from "./panel.js";
import { section, kv, tableShell, dash, isSslEnabled, siteUrl } from "./page-site.js";

/* The Pen's Overview is four metric cards, then two split rows:
   Runtime controls | Site facts, and Connection details | Recent activity.
   There is no Health card — readiness is the hero badge plus the RUNTIME
   metric, and the per-check detail lives on Services & diagnostics. */

function metric(label, value, meta) {
  return el("div", { class: "wpfy-metric wpfy-metric--site" },
    el("span", { class: "wpfy-metric-label", text: label }),
    el("strong", { class: "wpfy-metric-value", text: dash(value) }),
    el("em", { class: "wpfy-metric-meta", text: dash(meta, "") }));
}

function isWordPress(site) {
  return String(site?.flavor || "").toLowerCase().startsWith("wp");
}

const RUNNING = new Set(["running", "ready", "healthy", "up"]);

function servicePill(status) {
  const state = String(status || "unknown").toLowerCase();
  if (RUNNING.has(state)) return el("span", { class: "wpfy-pill", text: state });
  if (["unknown", "unavailable", ""].includes(state)) {
    return el("span", { class: "wpfy-pill wpfy-pill--quiet", text: state || "unknown" });
  }
  if (["starting", "restarting", "degraded"].includes(state)) {
    return el("span", { class: "wpfy-pill wpfy-pill--warn", text: state });
  }
  return el("span", { class: "wpfy-pill wpfy-pill--danger", text: state });
}

/* A stopped or never-bootstrapped site has nothing to stop; a failed health
   read resets to unknown so stale controls cannot survive. The Pen shows no
   site-level control, but start/stop exists nowhere else in the panel, so it
   stays in the section head rather than being dropped. */
const RUNTIME_UP = new Set(["running", "ready", "degraded"]);

export async function render(ctx, domain, site) {
  const encodedDomain = encodeURIComponent(domain);
  let health = {};
  let runtimeStatus = "";
  let services = [];
  let backups = [];
  let sftpEnabled = null;
  let sftpConnection = null;

  const metrics = el("div", { class: "wpfy-metric-band wpfy-metric-band--site" });
  const runtimeBody = el("div", { class: "wpfy-section-body" },
    el("p", { class: "wpfy-section-desc", text: "Loading site services…" }));
  const runtimeActions = el("div", { class: "btn-list" });
  const connectionBody = el("div", { class: "wpfy-section-body" });
  const connectionActions = el("div", { class: "btn-list" });
  const connectionStatus = el("div", {});
  const activityRows = el("tbody", {});

  function renderMetrics() {
    const running = services.filter((service) => RUNNING.has(String(service.status || "").toLowerCase()));
    const tls = isSslEnabled(site) ? dash(site.ssl, "enabled") : "disabled";
    const latest = backups[0];
    metrics.replaceChildren(
      metric("RUNTIME", health.status || "unknown",
        services.length ? `${running.length}/${services.length} containers` : "no containers reported"),
      metric("TLS", tls, isSslEnabled(site) ? "certificate state" : "no certificate configured"),
      metric("BACKUP", latest ? formatTime(Number(latest.modified_at) * 1000) : "none",
        latest ? formatBytes(latest.size_bytes) : "no restore point"),
      metric("DISK", site.disk_usage || site.disk || "—", "site volumes"));
  }

  /* ---- runtime controls ---- */

  function runtimeRow(service) {
    const name = service.name || service.service || "unknown";
    const restart = el("button", { class: "btn", type: "button" },
      icon("refresh"), el("span", { text: "Restart" }));
    restart.addEventListener("click", async () => {
      const typed = await confirmAction({
        title: `Restart ${name}?`,
        message: "Restarting this site service briefly interrupts the site.",
        detail: name,
        confirmLabel: "Restart service",
        keyword: name,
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
    return el("div", { class: "wpfy-split-row" },
      el("div", { class: "wpfy-split-row-left" }, servicePill(service.status), el("span", { text: name })),
      restart);
  }

  function siteRuntimeButton(action) {
    const label = action[0].toUpperCase() + action.slice(1);
    const button = el("button", { class: "btn btn-sm", type: "button", text: label });
    button.addEventListener("click", async () => {
      if (action !== "start") {
        const typed = await confirmAction({
          title: `${label} site?`,
          message: `${label} interrupts the live site.`,
          detail: domain,
          confirmLabel: label,
          keyword: domain,
        });
        if (ctx.signal.aborted || typed !== domain) return;
      }
      try {
        await withBusy(button, async () => {
          const response = await api(`/api/sites/${encodedDomain}/runtime`, {
            method: "POST", body: { action }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (response.ok === false) throw new Error(response.message || `Unable to ${action} site.`);
          toast(`Site ${action} requested.`);
          await Promise.all([refreshHealth(), refreshServices()]);
        });
      } catch (error) {
        if (!ctx.signal.aborted) toast(`Unable to ${action} site: ${error.message}`, true);
      }
    });
    return button;
  }

  function renderRuntimeControls() {
    runtimeActions.replaceChildren(...(RUNTIME_UP.has(String(runtimeStatus).toLowerCase())
      ? [siteRuntimeButton("stop"), siteRuntimeButton("restart")]
      : [siteRuntimeButton("start")]));
    if (!services.length) {
      runtimeBody.replaceChildren(el("div", { class: "wpfy-empty-surface" },
        icon("server-2", "icon"),
        el("p", { class: "wpfy-empty-title", text: "No site services reported" }),
        el("p", { class: "wpfy-empty-copy", text: health.message || "The site service API returned an empty list." })));
      return;
    }
    runtimeBody.replaceChildren(...services.map(runtimeRow));
  }

  /* ---- connection details ---- */

  function sftpState() {
    if (sftpEnabled !== true) return sftpEnabled === false ? "disabled" : "unavailable";
    return sftpConnection?.host && sftpConnection?.port
      ? `enabled · ${sftpConnection.host}:${sftpConnection.port}`
      : "enabled";
  }

  function adminerState() {
    if (site.adminer_port) return `enabled · port ${site.adminer_port}`;
    return site.adminer_enabled === true ? "enabled" : site.adminer_enabled === false ? "disabled" : "unavailable";
  }

  async function actionSftp(name, button) {
    try {
      await withBusy(button, async () => {
        const response = await api(`/api/sites/${encodedDomain}/sftp`, {
          method: "POST", body: { action: name }, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        if (response.ok === false) throw new Error(response.message || response.error || `Unable to ${name} SFTP.`);
        if (response.one_time) renderOneTime(`One-time SFTP password for ${domain}`, response.one_time);
        toast(response.message || `SFTP ${name}d.`);
        await refreshSftp();
      });
    } catch (error) {
      if (!ctx.signal.aborted) toast(`Unable to ${name} SFTP: ${error.message}`, true);
    }
  }

  function sftpButton(action, label) {
    const button = el("button", { class: "btn btn-sm", type: "button", text: label });
    button.addEventListener("click", async () => {
      if (action !== "enable") {
        const typed = await confirmAction({
          title: action === "disable" ? "Disable SFTP?" : "Rotate SFTP password?",
          message: "Existing SFTP access will stop working.",
          confirmLabel: label,
          keyword: domain,
        });
        if (ctx.signal.aborted || typed !== domain) return;
      }
      actionSftp(action, button);
    });
    return button;
  }

  function renderConnection() {
    const host = sftpConnection?.host || recentOverview()?.public_ip || "";
    const rows = [
      ["Site URL", siteUrl(site, domain)],
      ["SFTP", sftpState()],
      ["Adminer", adminerState()],
      ["WP-CLI", isWordPress(site) ? "available" : "not applicable"],
    ];
    if (sftpEnabled === true && sftpConnection?.user) {
      rows.splice(2, 0, ["SFTP user", `${sftpConnection.user}@${host || "—"}`]);
    }
    connectionBody.replaceChildren(kv(rows), connectionStatus);
    connectionActions.replaceChildren(...(sftpEnabled === true
      ? [sftpButton("rotate", "Rotate SFTP"), sftpButton("disable", "Disable SFTP")]
      : sftpEnabled === false ? [sftpButton("enable", "Enable SFTP")] : []));
  }

  /* ---- refreshers ---- */

  async function refreshHealth() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/health`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      health = payload.health || {};
      runtimeStatus = health.status || "";
    } catch {
      if (ctx.signal.aborted) return;
      // An unreadable state must never keep stale Stop/Restart controls alive:
      // reset to unknown so the controls degrade to Start-only.
      health = {};
      runtimeStatus = "";
    }
    renderMetrics();
    renderRuntimeControls();
  }

  async function refreshServices() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/services`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      services = Array.isArray(payload.services) ? payload.services : [];
    } catch {
      if (ctx.signal.aborted) return;
      services = [];
    }
    renderMetrics();
    renderRuntimeControls();
  }

  async function refreshBackups() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/backups`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      backups = (Array.isArray(payload.backups) ? payload.backups.slice() : [])
        .sort((left, right) => Number(right.modified_at || 0) - Number(left.modified_at || 0));
    } catch {
      if (ctx.signal.aborted) return;
      backups = [];
    }
    renderMetrics();
  }

  async function refreshSftp() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/sftp`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      sftpConnection = payload.connection || null;
      sftpEnabled = payload.enabled === true ? true : payload.enabled === false ? false : null;
      connectionStatus.replaceChildren();
    } catch (failed) {
      if (ctx.signal.aborted) return;
      sftpConnection = null;
      sftpEnabled = null;
      connectionStatus.replaceChildren(el("p", {
        class: "wpfy-section-desc", role: "status",
        text: failed.payload?.message || `SFTP status is unavailable: ${failed.message}`,
      }));
    }
    renderConnection();
  }

  async function refreshActivity() {
    try {
      const payload = await api(`/api/events?domain=${encodedDomain}&limit=25`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      const events = Array.isArray(payload.events) ? payload.events : [];
      activityRows.replaceChildren(...(events.length
        ? events.map((event) => el("tr", {},
          el("td", { text: formatTime(event.timestamp) }),
          el("td", { text: dash(event.action) }),
          el("td", { text: dash(event.detail || event.outcome || event.actor) })))
        : [emptyRow(3, "activity", "No activity recorded yet.")]));
    } catch (error) {
      if (ctx.signal.aborted) return;
      activityRows.replaceChildren(emptyRow(3, "activity", `Unable to load recent activity: ${error.message}`));
    }
  }

  renderMetrics();
  renderConnection();
  ctx.mount.append(
    metrics,
    el("div", { class: "wpfy-site-grid" },
      section("Runtime controls", "Site-local services only", runtimeBody, [runtimeActions]),
      section("Site facts", "Persisted definition and connection identity", kv([
        ["Domain", site.domain || domain],
        ["Site user", site.site_user || site.user || (site.site_uid ? `uid ${site.site_uid}` : null)],
        ["Install root", site.path],
        ["Database", site.db_name || site.database],
        ["Network", site.network],
        ["Redis", site.redis === "1" || site.redis === true || site.object_cache === "redis" ? "Enabled" : "Disabled"],
      ]))),
    el("div", { class: "wpfy-site-grid" },
      section("Connection details", "Operator-facing endpoints", connectionBody, [connectionActions]),
      section("Recent activity", "Last site-scoped events",
        tableShell(["WHEN", "EVENT", "DETAIL"], activityRows))));

  await Promise.all([refreshHealth(), refreshServices(), refreshBackups(), refreshSftp(), refreshActivity()]);
  if (ctx.signal.aborted) return;
  let healthTimer = 0;
  ctx.onLeave(() => clearTimeout(healthTimer));
  ctx.onLeave(onPanelEvent((event) => {
    if (ctx.signal.aborted || event.domain !== domain) return;
    refreshActivity();
    clearTimeout(healthTimer);
    healthTimer = setTimeout(() => { refreshHealth(); refreshServices(); }, 300);
  }));
}
