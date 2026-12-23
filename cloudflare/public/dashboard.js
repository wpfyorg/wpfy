const ONLINE_WINDOW_SECONDS = 180;
const REFRESH_INTERVAL_MS = 60_000;
const JOB_OPERATIONS = new Set(["site.health", "site.start", "site.stop", "site.restart"]);

export function serverPresence(server, nowSeconds = Date.now() / 1000) {
  if (server.revoked_at != null) return "revoked";
  if (server.reconciliation_job_id) return "needs reconciliation";
  if (!server.enrolled) return "waiting enrollment";
  if (server.last_seen == null || nowSeconds - server.last_seen > ONLINE_WINDOW_SECONDS) return "stale";
  return "online";
}

export function requestIdFor(pendingIds, key, createId = () => crypto.randomUUID()) {
  if (!pendingIds.has(key)) pendingIds.set(key, createId());
  return pendingIds.get(key);
}

export function jobStateLabel(job) {
  if (job.state === "completed" && job.outcome) {
    return job.outcome.ok ? "Completed · succeeded" : `Completed · failed${job.outcome.code ? ` (${job.outcome.code})` : ""}`;
  }
  if (job.state === "queued") return "Queued";
  if (job.state === "dispatched") return "Dispatched · awaiting result";
  if (job.state === "completed") return "Completed · result unavailable";
  if (job.state === "expired") return "Expired";
  if (job.state === "cancelled") return "Cancelled";
  return "Unknown state";
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function clear(node) {
  node.replaceChildren();
}

function dateText(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "Never";
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function timeAgo(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds)) return "Never";
  const elapsed = Math.max(0, Date.now() / 1000 - seconds);
  if (elapsed < 60) return "Just now";
  if (elapsed < 3600) return `${Math.floor(elapsed / 60)} min ago`;
  if (elapsed < 86400) return `${Math.floor(elapsed / 3600)} hr ago`;
  return `${Math.floor(elapsed / 86400)} days ago`;
}

function apiError() {
  return new Error("The request could not be completed. Refresh and try again.");
}

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      ...options,
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json", ...options.headers },
    });
  } catch {
    throw apiError();
  }
  if (!response.ok) throw apiError();
  try {
    return await response.json();
  } catch {
    throw apiError();
  }
}

function initDashboard() {
  const $ = (id) => document.getElementById(id);
  const state = {
    servers: [],
    selectedId: null,
    pendingRequestIds: new Map(),
    enrollmentToken: null,
    busy: false,
    features: [],
    activeFeature: null,
  };
  const status = $("status-message");
  const error = $("error-message");
  const serversBody = $("servers-body");
  const inventory = $("inventory-content");
  const jobsList = $("jobs-list");
  const jobsEmpty = $("jobs-empty");
  const jobForm = $("job-form");
  const dialog = $("enrollment-dialog");
  const serverDialog = $("server-dialog");
  const tokenOutput = $("enrollment-token");
  const refreshButton = $("refresh-button");
  const featureTabs = $("feature-tabs");
  const featurePanel = $("feature-panel");

  function selectedServer() {
    return state.servers.find((server) => server.id === state.selectedId) ?? null;
  }

  function showError(message = "") {
    error.hidden = !message;
    error.textContent = message;
  }

  function showStatus(message) {
    status.textContent = message;
  }

  function renderServers() {
    clear(serversBody);
    $("server-count").textContent = String(state.servers.length);
    $("servers-summary").textContent = state.servers.length === 1 ? "1 server in this fleet." : `${state.servers.length} servers in this fleet.`;
    if (!state.servers.length) {
      const row = element("tr");
      const cell = element("td", "empty-cell", "No servers enrolled yet. Add a server to begin.");
      cell.colSpan = 4;
      row.append(cell);
      serversBody.append(row);
      return;
    }

    for (const server of state.servers) {
      const row = element("tr");
      row.dataset.selected = String(server.id === state.selectedId);
      const nameCell = element("td");
      const select = element("button", "server-select", server.name);
      select.type = "button";
      select.setAttribute("aria-pressed", String(server.id === state.selectedId));
      const glyph = element("span", "server-glyph", "S");
      glyph.setAttribute("aria-hidden", "true");
      select.prepend(glyph);
      select.addEventListener("click", () => {
        state.selectedId = server.id;
        renderServers();
        renderInventory();
        renderFeature();
        void loadSelectedJobs();
      });
      nameCell.append(select);

      const presence = serverPresence(server);
      const stateCell = element("td");
      const pill = element("span", `state-pill${presence === "online" ? " state-online" : ""}${presence === "waiting enrollment" ? " state-waiting" : ""}${presence === "revoked" ? " state-revoked" : ""}`, presence);
      stateCell.append(pill);
      const checkIn = element("td", "", server.last_seen == null ? "Never" : `${timeAgo(server.last_seen)} · ${dateText(server.last_seen)}`);
      const siteCount = Array.isArray(server.inventory?.sites) ? server.inventory.sites.length : null;
      const sites = element("td", "", siteCount === null ? "Not reported" : String(siteCount));
      row.append(nameCell, stateCell, checkIn, sites);
      serversBody.append(row);
    }
  }

  function renderInventory() {
    const server = selectedServer();
    const copy = $("server-detail-copy");
    const revoke = $("revoke-button");
    const domainSelect = $("job-domain");
    clear(inventory);
    clear(domainSelect);
    revoke.hidden = !server || server.revoked_at != null;
    jobForm.hidden = !server || server.revoked_at != null;

    if (!server) {
      copy.textContent = "Select a server to inspect its inventory.";
      inventory.append(element("p", "empty-copy", "No server selected."));
      return;
    }
    copy.textContent = server.name;
    if (server.reconciliation_job_id && server.revoked_at == null) {
      jobForm.hidden = true;
      const warning = element("div", "notice notice-error");
      warning.append(element("p", "", "An operation was interrupted. Inspect the site's actual runtime on this server before releasing its queue."));
      const release = element("button", "button button-danger button-small", "Release queue after inspection");
      release.type = "button";
      release.addEventListener("click", async () => {
        const confirmation = window.prompt(`After inspecting ${server.name}, type reconcile ${server.id} to release its queue.`);
        if (confirmation !== `reconcile ${server.id}`) return;
        release.disabled = true;
        try {
          await api(`/api/servers/${encodeURIComponent(server.id)}/reconcile`, { method: "POST",
            body: JSON.stringify({ job_id: server.reconciliation_job_id, confirmation }) });
          await refresh({ quiet: true });
        } catch (cause) { showError(cause.message); }
        finally { release.disabled = false; }
      });
      warning.append(release);
      inventory.append(warning);
    }
    const metadata = element("dl", "meta-list");
    for (const [label, value] of [
      ["Status", serverPresence(server)],
      ["Agent", server.inventory?.wpfy_version ?? "Not reported"],
      ["Created", dateText(server.created_at)],
      ["Last check-in", dateText(server.last_seen)],
    ]) {
      metadata.append(element("dt", "", label), element("dd", "", value));
    }
    inventory.append(metadata);

    const sites = Array.isArray(server.inventory?.sites) ? server.inventory.sites : [];
    if (!sites.length) {
      inventory.append(element("p", "empty-copy", server.inventory ? "No sites reported by this server." : "Inventory will appear after the server checks in."));
      jobForm.hidden = true;
      return;
    }
    const siteList = element("ul", "site-list");
    for (const site of sites) {
      const item = element("li", "site-row");
      item.append(element("span", "site-domain", site.domain));
      item.append(element("span", "site-meta", `${site.flavor} · PHP ${site.php_version}`));
      siteList.append(item);
      const option = element("option", "", site.domain);
      option.value = site.domain;
      domainSelect.append(option);
    }
    inventory.append(siteList);
  }

  function renderJobs(jobs) {
    clear(jobsList);
    jobsEmpty.textContent = jobs.length ? "" : "No remote jobs recorded yet.";
    for (const job of jobs) {
      const item = element("li", "job-item");
      const top = element("div", "job-topline");
      const title = element("p", "job-name", `${job.operation} · ${job.domain}`);
      const stateBadge = element("span", "job-state", job.state);
      stateBadge.dataset.state = job.state;
      stateBadge.setAttribute("aria-label", jobStateLabel(job));
      stateBadge.title = jobStateLabel(job);
      top.append(title, stateBadge);
      item.append(top);
      item.append(element("p", "job-subline", `${dateText(job.created_at)} · by ${job.actor}`));
      if (job.state === "dispatched") item.append(element("p", "job-outcome", "Sent to the agent; waiting for its result."));
      if (job.state === "queued") item.append(element("p", "job-outcome", "Waiting for the agent to pick up this job."));
      if (job.outcome) item.append(element("p", "job-outcome", jobStateLabel(job)));
      if (job.state === "expired" || job.state === "cancelled") item.append(element("p", "job-outcome", jobStateLabel(job)));
      item.append(element("p", "job-outcome", `Expires ${dateText(job.expires_at)} · job ${job.id}`));
      jobsList.append(item);
    }
  }

  async function loadSelectedJobs() {
    const server = selectedServer();
    clear(jobsList);
    if (!server) {
      jobsEmpty.hidden = false;
      jobsEmpty.textContent = "Select a server to view its jobs.";
      return;
    }
    jobsEmpty.hidden = false;
    jobsEmpty.textContent = "Loading jobs…";
    try {
      const result = await api(`/api/servers/${encodeURIComponent(server.id)}/jobs`);
      if (state.selectedId !== server.id) return;
      renderJobs(Array.isArray(result.jobs) ? result.jobs.slice(0, 50) : []);
    } catch (cause) {
      if (state.selectedId === server.id) {
        clear(jobsList);
        jobsEmpty.hidden = false;
        jobsEmpty.textContent = "Could not load jobs. Use Refresh to try again.";
        showError(cause.message);
      }
    }
  }

  async function refresh({ quiet = false } = {}) {
    if (state.busy) return;
    state.busy = true;
    refreshButton.disabled = true;
    if (!quiet) showStatus("Refreshing fleet…");
    showError("");
    try {
      const result = await api("/api/servers");
      state.servers = Array.isArray(result.servers) ? result.servers : [];
      if (!state.servers.some((server) => server.id === state.selectedId)) state.selectedId = state.servers[0]?.id ?? null;
      renderServers();
      renderInventory();
      if (!quiet) renderFeature();
      await loadSelectedJobs();
      showStatus(`Updated ${new Date().toLocaleTimeString()}. Server status reflects agent check-in, not Docker health.`);
    } catch (cause) {
      showError(cause.message);
      if (!quiet) showStatus("Fleet could not be refreshed.");
    } finally {
      state.busy = false;
      refreshButton.disabled = false;
    }
  }

  function clearEnrollmentSecret() {
    state.enrollmentToken = null;
    tokenOutput.textContent = "";
    $("copy-status").textContent = "";
    $("enroll-command").textContent = "";
    $("token-expiry").textContent = "";
  }

  $("open-enroll-button").addEventListener("click", () => {
    $("server-form-error").hidden = true;
    $("server-name").value = "";
    serverDialog.showModal();
    $("server-name").focus();
  });
  $("cancel-server-button").addEventListener("click", () => serverDialog.close());
  $("server-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const nameInput = $("server-name");
    const normalizedName = nameInput.value.trim();
    const formError = $("server-form-error");
    if (!normalizedName || normalizedName.length > 80) {
      formError.textContent = "Enter a server name from 1 to 80 characters.";
      formError.hidden = false;
      nameInput.focus();
      return;
    }
    formError.hidden = true;
    const createButton = $("create-server-button");
    createButton.disabled = true;
    try {
      const result = await api("/api/servers", { method: "POST", body: JSON.stringify({ name: normalizedName }) });
      const server = result.server;
      serverDialog.close();
      state.enrollmentToken = result.enrollment_token;
      tokenOutput.textContent = state.enrollmentToken;
      $("enroll-command").textContent = `sudo /opt/wpfy/venv/bin/python -m wpfy.agent enroll --url ${window.location.origin} --server-id ${server.id}`;
      $("token-expiry").textContent = `Token expires ${dateText(result.expires_at)}. It can be used once.`;
      dialog.showModal();
      await refresh({ quiet: true });
    } catch (cause) {
      formError.textContent = cause.message;
      formError.hidden = false;
    } finally {
      createButton.disabled = false;
    }
  });

  function closeEnrollmentDialog() {
    clearEnrollmentSecret();
    if (dialog.open) dialog.close();
  }
  $("close-enrollment-button").addEventListener("click", closeEnrollmentDialog);
  dialog.querySelector(".dialog-close-form").addEventListener("submit", () => clearEnrollmentSecret());
  dialog.addEventListener("close", clearEnrollmentSecret);
  $("copy-token-button").addEventListener("click", async () => {
    if (!state.enrollmentToken) return;
    try {
      await navigator.clipboard.writeText(state.enrollmentToken);
      $("copy-status").textContent = "Enrollment token copied.";
    } catch {
      $("copy-status").textContent = "Could not copy. Select the token and copy it manually.";
    }
  });

  $("revoke-button").addEventListener("click", async () => {
    const server = selectedServer();
    if (!server || !window.confirm(`Revoke remote access for ${server.name}? Already-dispatched operations may finish. Workloads stay on the server and keep running.`)) return;
    try {
      await api(`/api/servers/${encodeURIComponent(server.id)}/revoke`, { method: "POST", body: "{}" });
      await refresh({ quiet: true });
      showStatus(`Remote access revoked for ${server.name}. Already-dispatched operations may finish; workloads stay on the server and keep running.`);
    } catch (cause) {
      showError(cause.message);
    }
  });

  $("job-operation").addEventListener("change", (event) => {
    const button = $("queue-job-button");
    button.textContent = event.currentTarget.value === "site.health" ? "Queue health check" : "Queue runtime action";
  });
  jobForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const server = selectedServer();
    if (!server || !JOB_OPERATIONS.has($("job-operation").value)) return;
    const operation = $("job-operation").value;
    const domain = $("job-domain").value;
    if ((operation === "site.stop" || operation === "site.restart") && !window.confirm(`${operation === "site.stop" ? "Stop" : "Restart"} ${domain} on ${server.name}?`)) return;
    const key = `${server.id}\u0000${operation}\u0000${domain}`;
    const requestId = requestIdFor(state.pendingRequestIds, key);
    const button = $("queue-job-button");
    button.disabled = true;
    try {
      await api(`/api/servers/${encodeURIComponent(server.id)}/jobs`, {
        method: "POST",
        body: JSON.stringify({ operation, domain, request_id: requestId }),
      });
      state.pendingRequestIds.delete(key);
      showStatus(`Job queued for ${domain}. The list shows queued and dispatched states until the agent reports a result.`);
      await loadSelectedJobs();
    } catch (cause) {
      showError(cause.message);
    } finally {
      button.disabled = false;
    }
  });

  async function queueJob(operation, domain, params = {}) {
    const server = selectedServer();
    if (!server) throw apiError();
    const key = `${server.id}\u0000${operation}\u0000${domain}\u0000${JSON.stringify(params)}`;
    const requestId = requestIdFor(state.pendingRequestIds, key);
    const result = await api(`/api/servers/${encodeURIComponent(server.id)}/jobs`, {
      method: "POST",
      body: JSON.stringify({ operation, domain, request_id: requestId, params }),
    });
    state.pendingRequestIds.delete(key);
    showStatus(`Job queued for ${operation}. The list shows queued and dispatched states until the agent reports a result.`);
    await loadSelectedJobs();
    return result;
  }

  function renderFeatureTabs() {
    clear(featureTabs);
    for (const feature of state.features) {
      const button = element("button", "button button-secondary button-small feature-tab", feature.title);
      button.type = "button";
      button.setAttribute("role", "tab");
      button.setAttribute("aria-selected", String(feature === state.activeFeature));
      button.dataset.active = String(feature === state.activeFeature);
      button.addEventListener("click", () => {
        state.activeFeature = feature;
        renderFeatureTabs();
        renderFeature();
      });
      featureTabs.append(button);
    }
  }

  function renderFeature() {
    clear(featurePanel);
    const feature = state.activeFeature;
    if (!feature) {
      featurePanel.append(element("p", "empty-copy", "No management features are available."));
      return;
    }
    const server = selectedServer();
    if (feature.id !== "users" && !server) {
      featurePanel.append(element("p", "empty-copy", "Select an enrolled server to use this feature."));
      return;
    }
    if (feature.id !== "users" && server.revoked_at != null) {
      featurePanel.append(element("p", "empty-copy", "This server's remote access is revoked."));
      return;
    }
    const domains = Array.isArray(server?.inventory?.sites) ? server.inventory.sites.map((site) => site.domain) : [];
    const ctx = {
      server,
      domains,
      api,
      queueJob,
      confirm: (message) => window.confirm(message),
      prompt: (message) => window.prompt(message),
      showStatus,
      showError,
      refreshJobs: loadSelectedJobs,
      refresh: () => refresh({ quiet: true }),
    };
    try {
      feature.render(featurePanel, ctx);
    } catch {
      clear(featurePanel);
      featurePanel.append(element("p", "notice notice-error", "This feature could not be displayed."));
    }
  }

  async function loadFeatures() {
    try {
      const module = await import("./features/index.js");
      state.features = Array.isArray(module.FEATURES)
        ? module.FEATURES.filter((feature) => feature && typeof feature.render === "function" && typeof feature.title === "string")
        : [];
    } catch {
      state.features = [];
    }
    state.activeFeature = state.features[0] ?? null;
    renderFeatureTabs();
    renderFeature();
  }

  refreshButton.addEventListener("click", () => void refresh());
  void refresh();
  void loadFeatures();
  window.setInterval(() => {
    if (document.visibilityState === "visible") void refresh({ quiet: true });
  }, REFRESH_INTERVAL_MS);
}

if (typeof document !== "undefined") initDashboard();
