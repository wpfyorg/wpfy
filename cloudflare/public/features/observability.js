// Feature UI: observability. Safe DOM only; no credentials or raw output.
export const id = "observability";
export const title = "Logs & resource monitoring";

const ACTIONS = [
  { id: "logs", label: "Logs" },
  { id: "metrics", label: "Metrics" },
  { id: "diagnostics", label: "Diagnostics" },
];
const SERVICES = ["", "web", "app", "db", "redis", "sftp"];

export function boundedText(value, max = 300) {
  const text = String(value ?? "").replace(/[\u0000-\u001f\u007f]/g, "");
  return text.slice(0, max);
}

export function buildReadParams(action, service = "", lines = 50) {
  const chosen = ACTIONS.some((item) => item.id === action) ? action : "logs";
  const params = { action: chosen };
  if (service && SERVICES.includes(service)) params.service = service;
  const parsed = Number.parseInt(String(lines), 10);
  params.lines = Number.isFinite(parsed) ? Math.min(200, Math.max(1, parsed)) : 50;
  return params;
}

export function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let size = bytes;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${index === 0 ? Math.round(size) : size.toFixed(1)} ${units[index]}`;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function clear(node) {
  node.replaceChildren();
}

function domainNames(ctx) {
  const source = Array.isArray(ctx?.domains) && ctx.domains.length
    ? ctx.domains
    : (ctx?.server?.inventory?.sites ?? []);
  return source
    .map((item) => (typeof item === "string" ? item : item?.domain))
    .filter((value) => typeof value === "string" && value.length > 0);
}

function table(headers, rows) {
  const wrap = el("div", "table-wrap");
  const node = el("table", "data-table");
  const head = el("thead");
  const headRow = el("tr");
  for (const header of headers) headRow.append(el("th", "", header));
  head.append(headRow);
  node.append(head);
  const body = el("tbody");
  for (const cells of rows) {
    const row = el("tr");
    for (const cell of cells) row.append(el("td", "", boundedText(cell, 300)));
    body.append(row);
  }
  node.append(body);
  wrap.append(node);
  return wrap;
}

function renderData(target, data) {
  clear(target);
  if (!data || typeof data !== "object") return;
  const panel = el("div", "feature-panel");
  const action = data.action;
  if (action === "logs") {
    const lines = Array.isArray(data.lines) ? data.lines.slice(0, 200) : [];
    if (!lines.length) {
      panel.append(el("p", "empty-copy", "No log lines were returned."));
    } else {
      panel.append(table(["#", "Line"], lines.map((line, index) => [String(index + 1), line])));
    }
  } else if (action === "metrics") {
    const samples = Array.isArray(data.samples) ? data.samples.slice(0, 100) : [];
    if (!samples.length) {
      panel.append(el("p", "empty-copy", "No recent resource samples are available."));
    } else {
      panel.append(table(
        ["Scope", "CPU %", "Memory", "Sampled"],
        samples.map((sample) => {
          const stamp = new Date(Number(sample.sampled_at) * 1000);
          return [
            sample.scope,
            `${Number(sample.cpu_percent).toFixed(1)}%`,
            formatBytes(sample.memory_bytes),
            Number.isNaN(stamp.getTime()) ? "Unknown" : stamp.toLocaleString(),
          ];
        }),
      ));
    }
  } else if (action === "diagnostics") {
    const checks = Array.isArray(data.checks) ? data.checks.slice(0, 50) : [];
    if (!checks.length) {
      panel.append(el("p", "empty-copy", "No diagnostic checks were returned."));
    } else {
      panel.append(table(
        ["Check", "Result", "Detail"],
        checks.map((check) => [check.name, check.ok ? "OK" : "Failed", check.detail]),
      ));
    }
  }
  target.append(panel);
}

export function render(container, ctx) {
  clear(container);
  const domains = domainNames(ctx);
  let action = "logs";

  const section = el("section", "fleet-section");
  const heading = el("div", "section-heading");
  const titleBox = el("div");
  titleBox.append(el("h2", "", title));
  titleBox.append(el("p", "section-copy", "Read bounded site logs, recent resource samples, and sanitized diagnostics. The agent policy decides whether this operation is allowed."));
  heading.append(titleBox);
  section.append(heading);

  const controls = el("div", "feature-panel");
  const domainField = el("label", "field");
  domainField.append(el("span", "", "Site"));
  const domainSelect = el("select");
  for (const domain of domains) {
    const option = el("option", "", domain);
    option.value = domain;
    domainSelect.append(option);
  }
  domainSelect.value = domains[0] ?? "";
  domainField.append(domainSelect);
  controls.append(domainField);

  const tabs = el("div", "action-row");
  const tabButtons = new Map();
  for (const item of ACTIONS) {
    const button = el("button", item.id === action ? "button button-primary small" : "button button-secondary small", item.label);
    button.type = "button";
    button.setAttribute("aria-pressed", String(item.id === action));
    button.addEventListener("click", () => {
      action = item.id;
      for (const [key, node] of tabButtons) {
        node.className = key === action ? "button button-primary small" : "button button-secondary small";
        node.setAttribute("aria-pressed", String(key === action));
      }
      serviceSelect.disabled = action !== "logs";
      linesInput.disabled = action !== "logs";
    });
    tabButtons.set(item.id, button);
    tabs.append(button);
  }
  controls.append(tabs);

  const row = el("div", "field-row");
  const serviceField = el("label", "field");
  serviceField.append(el("span", "", "Service"));
  const serviceSelect = el("select");
  for (const service of SERVICES) {
    const option = el("option", "", service || "All services");
    option.value = service;
    serviceSelect.append(option);
  }
  serviceSelect.value = "";
  serviceField.append(serviceSelect);
  row.append(serviceField);

  const linesField = el("label", "field");
  linesField.append(el("span", "", "Lines (1-200)"));
  const linesInput = el("input");
  linesInput.type = "number";
  linesInput.min = "1";
  linesInput.max = "200";
  linesInput.value = "50";
  linesField.append(linesInput);
  row.append(linesField);

  const readButton = el("button", "button button-primary", "Read");
  readButton.type = "button";
  row.append(readButton);
  controls.append(row);
  section.append(controls);

  const status = el("div", "notice notice-info");
  status.hidden = true;
  section.append(status);
  const localError = el("div", "notice notice-error");
  localError.hidden = true;
  section.append(localError);

  const output = el("div");
  output.append(el("p", "empty-copy", "Choose a site and read logs, metrics, or diagnostics."));
  section.append(output);

  if (!domains.length) {
    readButton.disabled = true;
    status.hidden = false;
    status.textContent = "No sites are available on this server yet.";
  }

  function showOutcome(queued) {
    const outcome = queued && typeof queued === "object" && "outcome" in queued ? queued.outcome : queued;
    const data = outcome && typeof outcome === "object" && outcome.data ? outcome.data : null;
    if (data) renderData(output, data);
  }

  readButton.addEventListener("click", async () => {
    const domain = domainSelect.value || domains[0] || "";
    if (!domain) {
      localError.hidden = false;
      localError.textContent = "Choose a site first.";
      return;
    }
    const params = buildReadParams(action, serviceSelect.value, linesInput.value);
    readButton.disabled = true;
    localError.hidden = true;
    try {
      ctx?.showStatus?.(`Queueing observability.read (${params.action}) for ${domain}…`);
      const queued = await ctx.queueJob("observability.read", domain, params);
      status.hidden = false;
      status.className = "notice notice-info";
      status.textContent = `Queued observability.read (${params.action}) for ${domain}. Results appear after the agent reports back.`;
      ctx?.showStatus?.(`Queued observability.read (${params.action}) for ${domain}.`);
      showOutcome(queued);
      if (typeof ctx?.refreshJobs === "function") await ctx.refreshJobs();
    } catch {
      const message = "Could not queue the read request. Check the server connection and try again.";
      localError.hidden = false;
      localError.textContent = message;
      ctx?.showError?.(message);
    } finally {
      readButton.disabled = false;
    }
  });

  container.append(section);
}
