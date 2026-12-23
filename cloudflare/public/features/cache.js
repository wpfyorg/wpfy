// Feature UI: cache inspection, purge, and page/object cache selection.
export const id = 'cache';
export const title = 'Cache';

export const PAGE_CACHE_OPTIONS = [
  'none',
  'wpfc',
  'wp-super-cache',
  'w3-total-cache',
  'cache-enabler',
  'wp-fastest-cache',
  'wp-rocket',
  'flying-press',
];
export const OBJECT_CACHE_OPTIONS = ['none', 'redis'];

const ACTION_LABELS = {
  status: 'cache status check',
  purge: 'cache purge',
  set_page_cache: 'page cache update',
  set_object_cache: 'object cache update',
};

export function normalizeDomains(domains) {
  if (!Array.isArray(domains)) return [];
  const result = [];
  for (const item of domains) {
    const value = typeof item === 'string'
      ? item
      : item && typeof item.domain === 'string' ? item.domain : '';
    if (value && !result.includes(value)) result.push(value.slice(0, 253));
  }
  return result;
}

export function buildCacheParams(action, selection = {}, domain = '') {
  if (!Object.hasOwn(ACTION_LABELS, action)) throw new Error('Invalid cache action');
  const params = { action };
  if (action === 'set_page_cache') {
    if (!PAGE_CACHE_OPTIONS.includes(selection.plugin)) throw new Error('Choose a supported page cache');
    params.plugin = selection.plugin;
  } else if (action === 'set_object_cache') {
    if (!OBJECT_CACHE_OPTIONS.includes(selection.backend)) throw new Error('Choose a supported object cache');
    params.backend = selection.backend;
  }
  if (action !== 'status') params.confirm = `${action}:${domain}`;
  return params;
}

export function siteCacheSummary(server, domain) {
  const sites = Array.isArray(server?.inventory?.sites) ? server.inventory.sites : [];
  const site = sites.find((item) => item && item.domain === domain);
  const clean = (value) => (typeof value === 'string' && value.length > 0 ? value.slice(0, 32) : 'Not reported');
  return {
    page_cache: clean(site?.page_cache),
    object_cache: clean(site?.object_cache),
  };
}

export function queuedCacheMessage(action, domain, params = {}) {
  const label = ACTION_LABELS[action] ?? 'cache action';
  const suffix = params.plugin ? ` (${String(params.plugin).slice(0, 32)})`
    : params.backend ? ` (${String(params.backend).slice(0, 32)})` : '';
  return `Queued ${label}${suffix} for ${String(domain).slice(0, 253)}.`.slice(0, 200);
}

export function render(container, ctx) {
  const doc = container.ownerDocument ?? document;
  const make = (tag, className, text) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };

  container.textContent = '';
  const section = make('section', 'fleet-section feature-panel');
  const heading = make('div', 'section-heading');
  const headingText = make('div');
  headingText.append(
    make('h2', '', title),
    make('p', 'section-copy', 'Inspect page and object cache, purge caches, or switch cache providers.'),
  );
  heading.append(headingText);
  section.append(heading);

  const domains = normalizeDomains(ctx.domains ?? ctx.server?.inventory?.sites ?? []);
  if (!domains.length) {
    section.append(make('p', 'empty-copy', 'No sites are available on this server.'));
    container.append(section);
    return;
  }

  const body = make('div', 'feature-panel');
  const state = { domain: domains[0], busy: false };

  const metadata = make('dl', 'meta-list');
  const siteValue = make('dd');
  const pageValue = make('dd');
  const objectValue = make('dd');
  metadata.append(
    make('dt', '', 'Site'), siteValue,
    make('dt', '', 'Page cache'), pageValue,
    make('dt', '', 'Object cache'), objectValue,
  );
  const updateSummary = () => {
    const summary = siteCacheSummary(ctx.server, state.domain);
    siteValue.textContent = state.domain;
    pageValue.textContent = summary.page_cache;
    objectValue.textContent = summary.object_cache;
  };

  const notice = make('p', 'notice notice-info');
  notice.setAttribute('role', 'status');
  notice.setAttribute('aria-live', 'polite');
  notice.textContent = 'Cache actions are queued as remote jobs. Results appear in the remote jobs list.';

  const fields = make('div', 'field-row');

  const domainField = make('div', 'field');
  const domainLabel = make('label', '', 'Site');
  const domainSelect = make('select');
  domainSelect.setAttribute('aria-label', 'Site');
  for (const domain of domains) {
    const option = make('option', '', domain);
    option.value = domain;
    domainSelect.append(option);
  }
  domainSelect.value = state.domain;
  domainSelect.addEventListener('change', () => {
    state.domain = domainSelect.value;
    updateSummary();
  });
  domainField.append(domainLabel, domainSelect);

  const pageField = make('div', 'field');
  const pageLabel = make('label', '', 'Page cache');
  const pageSelect = make('select');
  pageSelect.setAttribute('aria-label', 'Page cache');
  for (const plugin of PAGE_CACHE_OPTIONS) {
    const option = make('option', '', plugin);
    option.value = plugin;
    pageSelect.append(option);
  }
  const initialSummary = siteCacheSummary(ctx.server, state.domain);
  pageSelect.value = PAGE_CACHE_OPTIONS.includes(initialSummary.page_cache) ? initialSummary.page_cache : 'none';
  pageField.append(pageLabel, pageSelect);

  const objectField = make('div', 'field');
  const objectLabel = make('label', '', 'Object cache');
  const objectSelect = make('select');
  objectSelect.setAttribute('aria-label', 'Object cache');
  for (const backend of OBJECT_CACHE_OPTIONS) {
    const option = make('option', '', backend);
    option.value = backend;
    objectSelect.append(option);
  }
  objectSelect.value = OBJECT_CACHE_OPTIONS.includes(initialSummary.object_cache)
    ? initialSummary.object_cache : 'none';
  objectField.append(objectLabel, objectSelect);

  fields.append(domainField, pageField, objectField);

  const actions = make('div', 'action-row');
  const statusButton = make('button', 'button button-secondary', 'Check status');
  const purgeButton = make('button', 'button button-danger', 'Purge caches');
  const pageButton = make('button', 'button button-primary', 'Apply page cache');
  const objectButton = make('button', 'button button-primary', 'Apply object cache');
  for (const button of [statusButton, purgeButton, pageButton, objectButton]) button.type = 'button';
  actions.append(statusButton, purgeButton, pageButton, objectButton);

  const setBusy = (busy) => {
    state.busy = busy;
    for (const button of [statusButton, purgeButton, pageButton, objectButton]) button.disabled = busy;
  };

  const queue = async (action, selection, label) => {
    if (state.busy || !state.domain) return;
    if (action === 'purge' && typeof ctx.confirm === 'function'
        && !ctx.confirm(`Purge page and object caches for ${state.domain}?`)) return;
    let params;
    try {
      params = buildCacheParams(action, selection, state.domain);
    } catch (cause) {
      notice.className = 'notice notice-error';
      notice.textContent = cause.message;
      return;
    }
    setBusy(true);
    notice.className = 'notice notice-info';
    notice.textContent = queuedCacheMessage(action, state.domain, params);
    try {
      const response = await ctx.queueJob('cache.manage', state.domain, params);
      let message = queuedCacheMessage(action, state.domain, params);
      if (response && response.outcome && response.outcome.data
          && typeof response.outcome.data.message === 'string') {
        message = `${message} ${response.outcome.data.message.slice(0, 200)}`.slice(0, 200);
      }
      notice.textContent = message;
      if (typeof ctx.showStatus === 'function') ctx.showStatus(message);
      if (typeof ctx.refreshJobs === 'function') await ctx.refreshJobs();
    } catch {
      notice.className = 'notice notice-error';
      notice.textContent = 'Could not queue cache action. Refresh and try again.';
      if (typeof ctx.showError === 'function') {
        ctx.showError('Could not queue cache action. Refresh and try again.');
      }
    } finally {
      setBusy(false);
    }
  };

  statusButton.addEventListener('click', () => void queue('status', {}, 'status'));
  purgeButton.addEventListener('click', () => void queue('purge', {}, 'purge'));
  pageButton.addEventListener('click', () => void queue('set_page_cache', { plugin: pageSelect.value }, 'page'));
  objectButton.addEventListener('click', () => void queue('set_object_cache', { backend: objectSelect.value }, 'object'));

  updateSummary();
  body.append(metadata, fields, actions, notice);
  section.append(body);
  container.append(section);
}
