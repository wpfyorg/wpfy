// Feature UI: domains (inspect domains and add/remove explicit aliases).
export const id = 'domains';
export const title = 'Domains';

const DOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ACTIONS = ['list', 'primary_info', 'add_alias', 'remove_alias'];
const ALIAS_ACTIONS = ['add_alias', 'remove_alias'];
const MAX_DOMAINS = 100;
const MAX_ALIASES = 50;

function validDomain(value) {
  return typeof value === 'string' && value.length <= 253 && DOMAIN.test(value);
}

function cleanAliases(domain, values) {
  if (!Array.isArray(values)) return [];
  const aliases = [];
  for (const value of values) {
    if (aliases.length >= MAX_ALIASES) break;
    if (!validDomain(value) || value === domain || aliases.includes(value)) continue;
    aliases.push(value);
  }
  return aliases;
}

export function domainEntries(domains) {
  if (!Array.isArray(domains)) return [];
  const entries = [];
  const byDomain = new Map();
  for (const item of domains) {
    if (entries.length >= MAX_DOMAINS) break;
    const domain = typeof item === 'string' ? item : item?.domain;
    if (!validDomain(domain)) continue;
    const aliases = cleanAliases(domain, item?.aliases);
    const existing = byDomain.get(domain);
    if (existing) {
      for (const alias of aliases) {
        if (existing.aliases.length >= MAX_ALIASES) break;
        if (!existing.aliases.includes(alias)) existing.aliases.push(alias);
      }
      continue;
    }
    const entry = { domain, aliases };
    byDomain.set(domain, entry);
    entries.push(entry);
  }
  return entries;
}

export function requestFor(domain, action, alias) {
  if (!validDomain(domain) || !ACTIONS.includes(action)) return null;
  if (ALIAS_ACTIONS.includes(action)) {
    if (!validDomain(alias) || alias === domain) return null;
    return { operation: 'domains.manage', domain, params: { action, alias } };
  }
  return { operation: 'domains.manage', domain, params: { action } };
}

export function render(container, ctx) {
  const doc = container.ownerDocument || document;
  const make = (tag, className, text) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  container.textContent = '';
  const section = make('section', 'fleet-section feature-panel');
  section.append(make('h2', 'section-heading', 'Domains'));
  section.append(make('p', 'section-copy',
    'Inspect site domains and aliases, or add/remove an explicit alias. Alias changes update the site Traefik routing labels and require DNS to point at this server.'));
  section.append(make('p', 'notice notice-info',
    'Alias mutations are applied by the agent on the local server. Runtime skip or failure is reported in the job outcome.'));

  const entries = domainEntries(ctx.domains);
  if (entries.length === 0) {
    section.append(make('p', 'empty-copy', 'No domains are available for this server.'));
  } else {
    const list = make('div', 'meta-list');
    for (const entry of entries) {
      const row = make('div', 'field');
      row.append(make('strong', '', `${entry.domain} (primary)`));
      row.append(make('p', 'section-copy',
        `Aliases: ${entry.aliases.length ? entry.aliases.join(', ') : 'none reported'}`));
      list.append(row);
    }
    section.append(list);

    const controls = make('div', 'field-row');
    const domainField = make('label', 'field');
    domainField.append(make('span', '', 'Domain'));
    const domainSelect = make('select');
    for (const entry of entries) {
      const option = make('option', '', entry.domain);
      option.value = entry.domain;
      domainSelect.append(option);
    }
    domainField.append(domainSelect);

    const actionField = make('label', 'field');
    actionField.append(make('span', '', 'Action'));
    const actionSelect = make('select');
    const actionLabels = {
      list: 'List domains',
      primary_info: 'Primary domain info',
      add_alias: 'Add alias',
      remove_alias: 'Remove alias',
    };
    for (const action of ACTIONS) {
      const option = make('option', '', actionLabels[action]);
      option.value = action;
      actionSelect.append(option);
    }
    actionField.append(actionSelect);

    const aliasField = make('label', 'field');
    aliasField.append(make('span', '', 'Alias domain (for add/remove)'));
    const aliasInput = make('input');
    aliasInput.type = 'text';
    aliasInput.value = '';
    aliasField.append(aliasInput);

    const button = make('button', 'button button-primary', 'Queue domain request');
    button.type = 'button';
    const status = make('p', 'notice notice-info', 'No request queued yet.');
    button.addEventListener('click', async () => {
      const action = actionSelect.value;
      const alias = ALIAS_ACTIONS.includes(action) ? aliasInput.value.trim() : undefined;
      const request = requestFor(domainSelect.value, action, alias);
      if (!request) {
        ctx.showError('Unsupported domain action or invalid alias.');
        return;
      }
      try {
        await ctx.queueJob(request.operation, request.domain, request.params);
        status.textContent = `Queued ${request.params.action} for ${request.domain}. Results appear in the job list.`;
        ctx.showStatus(`Queued ${request.operation} (${request.params.action}) for ${request.domain}`);
        if (ctx.refreshJobs) await ctx.refreshJobs();
      } catch {
        ctx.showError('Failed to queue domain request.');
      }
    });
    controls.append(domainField, actionField, aliasField, button);
    section.append(controls, status);
  }
  container.append(section);
}
