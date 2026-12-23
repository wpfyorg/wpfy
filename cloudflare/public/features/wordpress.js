// Feature UI: WordPress management. Queues typed wordpress.manage jobs only.
export const id = "wordpress";
export const title = "WordPress";

const ACTIONS = [
  ["info", "Site info"],
  ["plugin_list", "List plugins"],
  ["plugin_update", "Update plugin"],
  ["theme_list", "List themes"],
  ["cache_flush", "Flush cache"],
  ["cron_list", "List cron events"],
  ["user_list", "List users"],
];
const PLUGIN_RE = /^[a-z0-9][a-z0-9._-]*$/;

export function buildWordpressParams(action, plugin = "", domain = "") {
  if (!ACTIONS.some(([value]) => value === action)) return null;
  if (action === "plugin_update") {
    const slug = String(plugin).trim();
    if (!slug || slug.length > 100 || !PLUGIN_RE.test(slug)) return null;
    return { action, plugin: slug, confirm: `${action}:${domain}` };
  }
  if (action === "cache_flush") return { action, confirm: `${action}:${domain}` };
  return { action };
}

export function boundedResultLines(data) {
  if (!data || typeof data !== "object") return [];
  const lines = [];
  if (typeof data.message === "string" && data.message) lines.push(data.message.slice(0, 2000));
  if (Array.isArray(data.items)) {
    for (const item of data.items.slice(0, 200)) {
      if (typeof item === "string" && item) lines.push(item.slice(0, 200));
    }
  }
  return lines;
}

function el(doc, tag, className, text) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function render(container, ctx) {
  const doc = container.ownerDocument || document;
  container.textContent = "";

  const section = el(doc, "section", "fleet-section");
  const heading = el(doc, "div", "section-heading");
  const headingText = el(doc, "div");
  headingText.append(el(doc, "h2", "", "WordPress management"));
  headingText.append(el(doc, "p", "section-copy", "Run allowlisted WP-CLI actions for one site. Jobs are queued for the agent."));
  heading.append(headingText);
  section.append(heading);

  const form = el(doc, "form", "feature-panel job-form");
  const row = el(doc, "div", "field-row");

  const domainField = el(doc, "div", "field");
  const domainLabel = el(doc, "label", "", "Domain");
  const domainSelect = el(doc, "select");
  domainSelect.name = "domain";
  const domains = Array.isArray(ctx.domains) ? ctx.domains : [];
  for (const entry of domains) {
    const value = typeof entry === "string" ? entry : entry && entry.domain;
    if (!value) continue;
    const option = el(doc, "option", "", value);
    option.value = value;
    domainSelect.append(option);
  }
  domainField.append(domainLabel, domainSelect);

  const actionField = el(doc, "div", "field");
  const actionLabel = el(doc, "label", "", "Action");
  const actionSelect = el(doc, "select");
  actionSelect.name = "action";
  for (const [value, label] of ACTIONS) {
    const option = el(doc, "option", "", label);
    option.value = value;
    actionSelect.append(option);
  }
  actionField.append(actionLabel, actionSelect);
  row.append(domainField, actionField);
  form.append(row);

  const pluginField = el(doc, "div", "field");
  const pluginLabel = el(doc, "label", "", "Plugin slug (plugin update only)");
  const pluginInput = el(doc, "input");
  pluginInput.name = "plugin";
  pluginInput.type = "text";
  pluginInput.maxLength = 100;
  pluginInput.placeholder = "e.g. akismet";
  pluginField.append(pluginLabel, pluginInput);
  pluginField.hidden = true;
  form.append(pluginField);

  const syncPluginField = () => {
    pluginField.hidden = actionSelect.value !== "plugin_update";
  };
  actionSelect.addEventListener("change", syncPluginField);
  syncPluginField();

  const actions = el(doc, "div", "action-row");
  const submit = el(doc, "button", "button button-primary", "Queue action");
  submit.type = "submit";
  actions.append(submit);
  form.append(actions);

  const notice = el(doc, "p", "notice notice-info");
  notice.hidden = true;
  const resultWrap = el(doc, "div", "table-wrap");
  const resultTable = el(doc, "table", "data-table");
  const resultBody = el(doc, "tbody");
  resultTable.append(resultBody);
  resultWrap.append(resultTable);
  resultWrap.hidden = true;

  const showResult = (data) => {
    const lines = boundedResultLines(data);
    resultBody.textContent = "";
    resultWrap.hidden = lines.length === 0;
    for (const line of lines) {
      const tr = el(doc, "tr");
      const td = el(doc, "td", "", line);
      tr.append(td);
      resultBody.append(tr);
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const domain = domainSelect.value;
    if (!domain) {
      ctx.showError("Select a domain first.");
      return;
    }
    const params = buildWordpressParams(actionSelect.value, pluginInput.value, domain);
    if (!params) {
      ctx.showError("Enter a valid plugin slug (lowercase letters, digits, dot, dash, underscore).");
      return;
    }
    notice.hidden = false;
    notice.className = "notice notice-info";
    notice.textContent = `Queued wordpress.manage (${params.action}) for ${domain}.`;
    try {
      const queued = await Promise.resolve(ctx.queueJob("wordpress.manage", domain, params));
      ctx.showStatus(notice.textContent);
      if (typeof ctx.refreshJobs === "function") await Promise.resolve(ctx.refreshJobs());
      if (queued && typeof queued === "object") {
        const data = queued.data || (queued.outcome && queued.outcome.data);
        if (data) showResult(data);
      }
    } catch (error) {
      notice.className = "notice notice-error";
      notice.textContent = "Could not queue WordPress action.";
      ctx.showError("Could not queue WordPress action.");
    }
  });

  section.append(form, notice, resultWrap);
  container.append(section);
}
