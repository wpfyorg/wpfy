// Feature UI: PHP version and bounded php.ini settings management.
export const id = 'php';
export const title = 'PHP';

const DOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const PHP_VERSION = /^[0-9]+\.[0-9]+$/;
const PHP_VERSIONS = ['7.4', '8.0', '8.1', '8.2', '8.3', '8.4'];
const SETTING_FIELDS = [
  ['php_memory_limit', 'Memory limit', '256M', '^\\d{1,6}[KMG]?$'],
  ['php_max_execution_time', 'Max execution time (s)', '300', '^\\d{1,6}$'],
  ['php_max_input_time', 'Max input time (s)', '300', '^\\d{1,6}$'],
  ['php_max_input_vars', 'Max input vars', '3000', '^\\d{1,6}$'],
  ['php_upload_max_size', 'Upload max size', '64M', '^\\d{1,6}[KMG]?$'],
];
const SETTING_PATTERNS = Object.fromEntries(SETTING_FIELDS.map(([key, , , pattern]) => [key, new RegExp(pattern)]));

export function buildUpdateRequest(domain, phpVersion, settings = {}) {
  if (typeof domain !== 'string' || domain.length > 253 || !DOMAIN.test(domain)) return null;
  const version = typeof phpVersion === 'string' ? phpVersion.trim() : '';
  if (!version || version.length > 8 || !PHP_VERSION.test(version)) return null;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) return null;
  const clean = {};
  for (const [key, value] of Object.entries(settings)) {
    if (!Object.hasOwn(SETTING_PATTERNS, key)) return null;
    const text = typeof value === 'string' ? value.trim() : '';
    if (!text) continue;
    if (text.length > 16 || !SETTING_PATTERNS[key].test(text)) return null;
    clean[key] = text;
  }
  return {
    operation: 'php.manage',
    domain,
    params: { action: 'update', php_version: version, settings: clean, confirm: `update:${domain}` },
  };
}

function domainEntry(item) {
  if (typeof item === 'string') return { domain: item, php_version: '' };
  if (item && typeof item === 'object' && typeof item.domain === 'string') {
    return { domain: item.domain, php_version: typeof item.php_version === 'string' ? item.php_version : '' };
  }
  return { domain: '', php_version: '' };
}

export function render(container, ctx) {
  const doc = container.ownerDocument || document;
  const make = (tag, className, text) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };

  container.textContent = '';
  const section = make('section', 'fleet-section feature-panel');
  section.append(make('h2', 'section-heading', 'PHP version and settings'));
  section.append(make('p', 'section-copy',
    'Inspect the current PHP version and bounded php.ini settings, or queue an update for one site.'));

  const entries = (Array.isArray(ctx.domains) ? ctx.domains : [])
    .map(domainEntry)
    .filter((entry) => entry.domain && entry.domain.length <= 253 && DOMAIN.test(entry.domain))
    .slice(0, 100);
  if (entries.length === 0) {
    section.append(make('p', 'empty-copy', 'No site domains are available.'));
    container.append(section);
    return;
  }

  const domainField = make('label', 'field');
  domainField.append(make('span', '', 'Domain'));
  const domainSelect = make('select');
  for (const entry of entries) {
    const option = make('option', '', entry.domain);
    option.value = entry.domain;
    domainSelect.append(option);
  }
  domainField.append(domainSelect);

  const currentVersion = make('p', 'section-copy', '');
  const currentTableWrap = make('div', 'table-wrap');
  const currentTable = make('table', 'data-table');
  const currentBody = make('tbody');
  currentTable.append(currentBody);
  currentTableWrap.append(currentTable);
  currentTableWrap.hidden = true;

  const showCurrent = (phpVersion, settings = {}) => {
    const version = typeof phpVersion === 'string' ? phpVersion.slice(0, 16) : '';
    currentVersion.textContent = version ? `Reported PHP version: ${version}` : 'Reported PHP version: unknown';
    currentBody.textContent = '';
    const rows = [];
    if (version) rows.push(['PHP version', version]);
    for (const [key, label] of SETTING_FIELDS) {
      if (settings && typeof settings[key] === 'string') rows.push([label, settings[key].slice(0, 16)]);
    }
    for (const [label, value] of rows) {
      const tr = make('tr');
      tr.append(make('td', '', label), make('td', '', value));
      currentBody.append(tr);
    }
    currentTableWrap.hidden = rows.length === 0;
  };

  const loadButton = make('button', 'button button-secondary', 'Load current settings');
  loadButton.type = 'button';
  const domainFieldRow = make('div', 'field-row');
  domainFieldRow.append(domainField, loadButton);

  const versionField = make('label', 'field');
  versionField.append(make('span', '', 'PHP version'));
  const versionSelect = make('select');
  for (const value of PHP_VERSIONS) {
    const option = make('option', '', value);
    option.value = value;
    versionSelect.append(option);
  }
  versionField.append(versionSelect);

  const syncDomain = () => {
    const entry = entries.find((item) => item.domain === domainSelect.value) || entries[0];
    if (entry && PHP_VERSIONS.includes(entry.php_version)) versionSelect.value = entry.php_version;
    showCurrent(entry ? entry.php_version : '', {});
  };
  domainSelect.addEventListener('change', syncDomain);

  const settingsRow = make('div', 'field-row');
  const inputs = {};
  for (const [key, label, placeholder, pattern] of SETTING_FIELDS) {
    const field = make('label', 'field');
    field.append(make('span', '', label));
    const input = make('input');
    input.type = 'text';
    input.name = key;
    input.maxLength = 16;
    input.placeholder = placeholder;
    input.setAttribute('pattern', pattern);
    field.append(input);
    settingsRow.append(field);
    inputs[key] = input;
  }

  const actions = make('div', 'action-row');
  const updateButton = make('button', 'button button-primary', 'Queue PHP update');
  updateButton.type = 'button';
  actions.append(updateButton);
  const notice = make('p', 'notice notice-info', 'Select a domain to inspect or update PHP settings.');

  const setBusy = (busy) => {
    loadButton.disabled = busy;
    updateButton.disabled = busy;
  };

  loadButton.addEventListener('click', async () => {
    const domain = domainSelect.value;
    if (!domain) return;
    setBusy(true);
    notice.className = 'notice notice-info';
    notice.textContent = `Queued php.manage (get) for ${domain}.`;
    try {
      const result = await Promise.resolve(ctx.queueJob('php.manage', domain, { action: 'get' }));
      if (ctx.showStatus) ctx.showStatus(notice.textContent);
      if (ctx.refreshJobs) await ctx.refreshJobs();
      const data = result && typeof result === 'object'
        ? (result.data || (result.outcome && result.outcome.data))
        : null;
      if (data) showCurrent(data.php_version, data.settings || {});
      if (result && typeof result === 'object' && result.ok === false && result.code) {
        notice.className = 'notice notice-error';
        notice.textContent = `PHP settings request finished with code ${String(result.code).slice(0, 40)}.`;
      }
    } catch {
      notice.className = 'notice notice-error';
      notice.textContent = 'Could not queue the PHP settings request.';
      if (ctx.showError) ctx.showError('Could not queue the PHP settings request.');
    } finally {
      setBusy(false);
    }
  });

  updateButton.addEventListener('click', async () => {
    const domain = domainSelect.value;
    const rawSettings = {};
    for (const [key] of SETTING_FIELDS) {
      const value = inputs[key].value.trim();
      if (value) rawSettings[key] = value;
    }
    const request = buildUpdateRequest(domain, versionSelect.value, rawSettings);
    if (!request) {
      notice.className = 'notice notice-error';
      notice.textContent = 'Enter a valid PHP version (for example 8.3) and bounded setting values.';
      if (ctx.showError) ctx.showError('Invalid PHP version or settings.');
      return;
    }
    const confirmed = await Promise.resolve(ctx.confirm(
      `Update PHP settings for ${domain} to PHP ${request.params.php_version}? The site PHP services may restart.`,
    ));
    if (!confirmed) return;
    setBusy(true);
    notice.className = 'notice notice-info';
    notice.textContent = `Queued php.manage (update) for ${domain}.`;
    try {
      const result = await Promise.resolve(ctx.queueJob(request.operation, request.domain, request.params));
      if (ctx.showStatus) ctx.showStatus(notice.textContent);
      if (ctx.refreshJobs) await ctx.refreshJobs();
      const data = result && typeof result === 'object'
        ? (result.data || (result.outcome && result.outcome.data))
        : null;
      if (data) {
        showCurrent(data.php_version, data.settings || {});
      }
      if (result && typeof result === 'object' && result.ok === false && result.code) {
        notice.className = 'notice notice-error';
        notice.textContent = `PHP update finished with code ${String(result.code).slice(0, 40)}.`;
        if (ctx.showError) ctx.showError(`PHP update finished with code ${String(result.code).slice(0, 40)}.`);
      }
    } catch {
      notice.className = 'notice notice-error';
      notice.textContent = 'Could not queue the PHP update.';
      if (ctx.showError) ctx.showError('Could not queue the PHP update.');
    } finally {
      setBusy(false);
    }
  });

  const formRow = make('div', 'field-row');
  formRow.append(versionField);
  section.append(
    domainFieldRow,
    currentVersion,
    currentTableWrap,
    formRow,
    settingsRow,
    actions,
    notice,
  );
  syncDomain();
  container.append(section);
}
