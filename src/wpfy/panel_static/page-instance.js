/* Instance identity, paths, runtime boundaries, and read-only diagnostics.
   Pen: `Screen / Admin / Instance`. */

import { registerPage, el, icon, api, withBusy, formatBytes, formatTime, emptyRow } from "./panel.js";

const DIAGNOSTIC_COLUMNS = ["Status", "Check", "Message"];

function valueText(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

function metric(label, value, meta) {
  return el("div", { class: "wpfy-metric wpfy-metric--site" },
    el("span", { class: "wpfy-metric-label", text: label }),
    el("div", { class: "wpfy-metric-value", title: valueText(value), text: valueText(value) }),
    el("span", { class: "wpfy-metric-meta", text: meta }));
}

function kvRow(label, value) {
  return el("div", { class: "wpfy-kv-row" },
    el("dt", { text: label }),
    el("dd", { title: valueText(value), text: valueText(value) }));
}

function section(title, desc, body, actions = null) {
  return el("section", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        desc ? el("p", { class: "wpfy-section-desc", text: desc }) : null),
      actions ? el("div", { class: "wpfy-section-actions" }, actions) : null),
    el("div", { class: "wpfy-section-body" }, body));
}

function emptySurface(title, copy) {
  return el("div", { class: "wpfy-empty-surface" },
    icon("activity", "icon"),
    el("p", { class: "wpfy-empty-title", text: title }),
    el("p", { class: "wpfy-empty-copy", text: copy }));
}

function displayTime(value) {
  if (typeof value === "number") return formatTime(value < 10_000_000_000 ? value * 1000 : value);
  return value ? formatTime(value) : "—";
}

function numberText(value, digits = 1, suffix = "") {
  return typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(digits)}${suffix}` : "—";
}

function bytesText(value) {
  return value === null || value === undefined ? "—" : formatBytes(value);
}

registerPage("instance", async (ctx) => {
  ctx.header({
    title: "Instance",
    subtitle: "Read-only identity and paths for this WPFY installation.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Instance"]],
  });

  const metricsMount = el("div", { class: "wpfy-metric-band wpfy-metric-band--site" });
  const factsMount = el("div", { class: "wpfy-two-col" });
  const telemetryMount = el("div", { class: "wpfy-two-col" });
  const diagnosticsMount = el("div", {});
  ctx.mount.append(metricsMount, factsMount, telemetryMount, diagnosticsMount);

  async function loadInstance() {
    try {
      const payload = await api("/api/instance", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      metricsMount.replaceChildren(
        metric("WPFY", payload.version, "panel build"),
        // The instance API reports no interpreter or host-OS version; the
        // Pen's cards keep their place rather than showing a guess.
        metric("PYTHON", null, "not reported"),
        metric("UBUNTU", null, "not reported"),
        metric("SITES", payload.site_count, "registered"));
      const paths = payload.paths || {};
      factsMount.replaceChildren(
        section("Paths", "Resolved runtime locations", el("dl", { class: "wpfy-kv" },
          kvRow("Install root", paths.install_root),
          kvRow("Config", paths.config_dir),
          kvRow("State", paths.state_dir),
          kvRow("Logs", paths.log_dir),
          kvRow("Sites", paths.sites_dir))),
        section("Runtime boundaries", "Managed infrastructure and host integration", el("dl", { class: "wpfy-kv" },
          kvRow("Docker", payload.docker_version),
          kvRow("Compose", null),
          kvRow("Edge", payload.traefik),
          kvRow("Panel", null),
          kvRow("Host services", null))));
    } catch (failed) {
      if (ctx.signal.aborted) return;
      metricsMount.replaceChildren();
      factsMount.replaceChildren(section("Instance", "Read-only identity and paths",
        el("div", { class: "alert alert-danger", role: "alert" },
          icon("alert-triangle"),
          el("span", { text: `Unable to read instance facts: ${failed.message}` }))));
    }
  }

  /** The Pen charts 60 minutes of samples. The metrics API returns only the
   *  latest reading per scope, so each card shows that reading and says so
   *  instead of drawing a series the server never sent. */
  async function loadTelemetry() {
    let sample = null;
    let failure = "";
    try {
      const payload = await api("/api/metrics/latest", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      const hostScope = payload.host_scope || "host";
      sample = (payload.samples || []).find((entry) => entry.scope === hostScope) || null;
    } catch (failed) {
      if (ctx.signal.aborted) return;
      failure = failed.message;
    }
    const updated = sample ? `updated ${displayTime(sample.timestamp)}` : "";
    const body = (rows) => (sample
      ? el("dl", { class: "wpfy-kv" }, rows)
      : emptySurface("No current host reading",
        failure ? `Host telemetry unavailable: ${failure}` : "The metrics endpoint reported no host sample."));
    telemetryMount.replaceChildren(
      section("CPU usage", "Latest host reading", body([
        kvRow("CPU", numberText(sample?.cpu_percent, 1, "%")),
        kvRow("Load", numberText(sample?.load1, 2)),
      ]), updated ? el("span", { class: "wpfy-section-desc", text: updated }) : null),
      section("Memory", "Latest host reading", body([
        kvRow("Memory", `${bytesText(sample?.memory_used)} / ${bytesText(sample?.memory_total)}`),
        kvRow("Disk", `${bytesText(sample?.disk_used)} / ${bytesText(sample?.disk_total)}`),
      ]), updated ? el("span", { class: "wpfy-section-desc", text: updated }) : null));
  }

  async function loadDiagnostics(button = null) {
    const body = el("tbody", {}, emptyRow(DIAGNOSTIC_COLUMNS.length, "", "Running diagnostics…"));
    const runButton = button || el("button", { class: "btn", type: "button" }, icon("refresh"), el("span", { text: "Run again" }));
    if (!button) runButton.addEventListener("click", () => loadDiagnostics(runButton));
    diagnosticsMount.replaceChildren(section("Diagnostics", "Read-only host checks",
      el("div", { class: "wpfy-table-shell" },
        el("div", { class: "wpfy-table-scroll" },
          el("table", { class: "wpfy-table" },
            el("thead", {}, el("tr", {}, DIAGNOSTIC_COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
            body))),
      runButton));
    const run = async () => {
      const payload = await api("/api/system/diagnostics", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      const checks = Array.isArray(payload.checks) ? payload.checks : [];
      body.replaceChildren(...(checks.length
        ? checks.map((check) => el("tr", {},
          el("td", { text: check.ok ? "pass" : "fail" }),
          el("td", { text: valueText(check.name) }),
          el("td", { class: "wpfy-cell-wrap", text: valueText(check.message) })))
        : [emptyRow(DIAGNOSTIC_COLUMNS.length, "", "No diagnostics were reported.")]));
    };
    try {
      await (button ? withBusy(button, run) : run());
    } catch (failed) {
      if (!ctx.signal.aborted) {
        body.replaceChildren(emptyRow(DIAGNOSTIC_COLUMNS.length, "", `Diagnostics failed: ${failed.message}`));
      }
    }
  }

  await Promise.all([loadInstance(), loadTelemetry(), loadDiagnostics()]);
});
