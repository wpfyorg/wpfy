// Feature UI: provisioning preflight, dry-run plan, and confirmed opt-in bootstrap.
export const id = "provisioning";
export const title = "VPS Provisioning";

export function summarizePreflight(data) {
  const source = data && typeof data === "object" ? data : {};
  const checks = Array.isArray(source.checks) ? source.checks.slice(0, 20).map((item) => {
    const entry = item && typeof item === "object" ? item : {};
    return {
      name: String(entry.name ?? "").slice(0, 40),
      ok: entry.ok === true,
      detail: String(entry.detail ?? "").slice(0, 160),
    };
  }) : [];
  return {
    ready: source.ready === true,
    provisioningEnabled: source.provisioning_enabled === true,
    checks,
  };
}

export function summarizeProvision(data) {
  const source = data && typeof data === "object" ? data : {};
  const steps = Array.isArray(source.steps) ? source.steps.slice(0, 20).map((item) => {
    const entry = item && typeof item === "object" ? item : {};
    return {
      name: String(entry.name ?? "").slice(0, 40),
      status: String(entry.status ?? "planned").slice(0, 40),
      detail: String(entry.detail ?? "").slice(0, 160),
    };
  }) : [];
  return {
    status: String(source.status ?? "failed").slice(0, 40),
    provider: String(source.provider ?? "none").slice(0, 40),
    configured: source.configured === true,
    dryRun: source.dry_run === true,
    serverId: String(source.server_id ?? "").slice(0, 64),
    steps,
    message: String(source.message ?? "").slice(0, 300),
  };
}

export function buildBootstrapParams(typed) {
  return typed === "bootstrap" ? { confirm: "bootstrap" } : null;
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

export function render(container, ctx) {
  container.replaceChildren();
  const section = element("section", "fleet-section feature-panel");
  section.append(element("h2", "section-heading", title));
  section.append(element(
    "p",
    "section-copy",
    "Local readiness checks, a dry-run provisioning plan, and an opt-in bootstrap that creates a VPS and enrolls the agent. Provisioning is disabled unless the server owner configures a provider and opts in locally.",
  ));
  section.append(element(
    "div",
    "notice notice-info",
    "Bootstrap runs only when a provider adapter is explicitly configured on the server. Secrets stay on the server and are never included in job parameters or results.",
  ));

  const actions = element("div", "action-row");
  const preflightButton = element("button", "button button-primary", "Run preflight");
  preflightButton.type = "button";
  const planButton = element("button", "button", "Plan provisioning");
  planButton.type = "button";
  const bootstrapButton = element("button", "button button-danger", "Bootstrap VPS");
  bootstrapButton.type = "button";
  actions.append(preflightButton, planButton, bootstrapButton);
  section.append(actions);

  const status = element("p", "empty-copy", "No provisioning action queued yet.");
  section.append(status);
  const results = element("div", "feature-panel");
  section.append(results);

  function showSteps(rows) {
    if (!rows.length) {
      results.append(element("p", "empty-copy", "No steps were returned."));
      return;
    }
    const wrap = element("div", "table-wrap");
    const table = element("table", "data-table");
    const head = element("thead");
    const headRow = element("tr");
    for (const label of ["Step", "Status", "Detail"]) headRow.append(element("th", "", label));
    head.append(headRow);
    table.append(head);
    const body = element("tbody");
    for (const row of rows) {
      const tr = element("tr");
      tr.append(element("td", "", row.name));
      tr.append(element("td", "", row.status));
      tr.append(element("td", "", row.detail));
      body.append(tr);
    }
    table.append(body);
    wrap.append(table);
    results.append(wrap);
  }

  function showPreflight(outcome) {
    const data = outcome && typeof outcome === "object" ? outcome.data : null;
    const summary = summarizePreflight(data);
    results.replaceChildren();
    const banner = element(
      "div",
      summary.ready ? "notice notice-info" : "notice notice-error",
      summary.ready ? "Preflight passed: local host looks ready." : "Preflight incomplete: one or more checks need attention.",
    );
    results.append(banner);
    results.append(element(
      "p",
      "section-copy",
      summary.provisioningEnabled
        ? "Provisioning is configured and opted in on this server."
        : "Provisioning is disabled or not configured on this server.",
    ));
    if (!summary.checks.length) {
      results.append(element("p", "empty-copy", "No check details were returned."));
      return;
    }
    const wrap = element("div", "table-wrap");
    const table = element("table", "data-table");
    const head = element("thead");
    const headRow = element("tr");
    for (const label of ["Check", "Status", "Detail"]) headRow.append(element("th", "", label));
    head.append(headRow);
    table.append(head);
    const body = element("tbody");
    for (const check of summary.checks) {
      const row = element("tr");
      row.append(element("td", "", check.name));
      row.append(element("td", "", check.ok ? "OK" : "Failed"));
      row.append(element("td", "", check.detail));
      body.append(row);
    }
    table.append(body);
    wrap.append(table);
    results.append(wrap);
  }

  function showProvision(outcome) {
    const data = outcome && typeof outcome === "object" ? outcome.data : null;
    const summary = summarizeProvision(data);
    results.replaceChildren();
    const bannerClass = summary.status === "bootstrapped" || summary.status === "existing" || summary.status === "planned"
      ? "notice notice-info" : "notice notice-error";
    results.append(element("div", bannerClass,
      `Status: ${summary.status} (provider: ${summary.provider}, dry run: ${summary.dryRun ? "yes" : "no"})`));
    if (summary.message) results.append(element("p", "section-copy", summary.message));
    if (summary.serverId) results.append(element("p", "section-copy", `Server: ${summary.serverId}`));
    showSteps(summary.steps);
  }

  async function queue(operation, params, label, showResult) {
    status.textContent = `Queued ${operation} — waiting for agent result.`;
    try {
      const outcome = await ctx.queueJob(operation, "", params);
      if (outcome && typeof outcome === "object" && outcome.data) {
        showResult(outcome);
        status.textContent = `${label} completed.`;
      } else {
        ctx.showStatus(`${label} queued.`);
      }
      if (typeof ctx.refreshJobs === "function") await ctx.refreshJobs();
    } catch (error) {
      status.textContent = `${label} was not queued.`;
      ctx.showError(`Could not queue ${operation}.`);
    }
  }

  preflightButton.addEventListener("click", async () => {
    preflightButton.disabled = true;
    results.replaceChildren();
    try {
      await queue("provisioning.preflight", {}, "Preflight", showPreflight);
    } finally {
      preflightButton.disabled = false;
    }
  });

  planButton.addEventListener("click", async () => {
    planButton.disabled = true;
    results.replaceChildren();
    try {
      await queue("provisioning.plan", {}, "Provisioning plan", showProvision);
    } finally {
      planButton.disabled = false;
    }
  });

  bootstrapButton.addEventListener("click", async () => {
    const confirmed = typeof ctx.confirm === "function"
      ? ctx.confirm("Create a VPS and run the fixed bootstrap and agent enrollment steps?")
      : false;
    if (!confirmed) return;
    const typed = typeof ctx.prompt === "function" ? ctx.prompt('Type "bootstrap" to confirm provisioning:') : null;
    const params = buildBootstrapParams(typed);
    if (!params) {
      ctx.showError("Confirmation did not match. Provisioning was not queued.");
      return;
    }
    bootstrapButton.disabled = true;
    results.replaceChildren();
    try {
      await queue("provisioning.bootstrap", params, "Provisioning bootstrap", showProvision);
    } finally {
      bootstrapButton.disabled = false;
    }
  });

  container.append(section);
}
