// Feature UI: site backup listing, creation, and confirmed restore.
export const id = 'backups';
export const title = 'Backups & restore';

export function formatBytes(value) {
  const bytes = Number.isFinite(Number(value)) ? Math.max(0, Number(value)) : 0;
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let size = bytes / 1024;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(size >= 10 ? 0 : 1)} ${units[index]}`;
}

export function restoreConfirmationMatches(archive, confirmation) {
  return typeof archive === 'string' && archive.length > 0 && confirmation === archive;
}

function domainName(item) {
  if (typeof item === 'string') return item;
  return typeof item?.domain === 'string' ? item.domain : '';
}

function extractBackups(result) {
  const data = result?.data ?? result?.outcome?.data ?? result?.job?.outcome?.data;
  return Array.isArray(data?.backups) ? data.backups : null;
}

function extractMessage(result) {
  const data = result?.data ?? result?.outcome?.data ?? result?.job?.outcome?.data;
  return typeof data?.message === 'string' ? data.message : '';
}

function el(doc, tag, className, text) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

export function render(container, ctx) {
  const doc = container.ownerDocument || document;
  const make = (tag, className, text) => el(doc, tag, className, text);
  container.replaceChildren();
  const domains = (Array.isArray(ctx.domains) ? ctx.domains : []).map(domainName).filter(Boolean);
  const section = make('section', 'fleet-section feature-panel');
  const heading = make('div', 'section-heading');
  const headingCopy = make('div');
  headingCopy.append(make('h2', '', title), make('p', 'section-copy', 'List local archives, create a backup, or restore a site after typed confirmation.'));
  heading.append(headingCopy);

  const body = make('div', 'feature-panel');
  const controls = make('div', 'field-row');
  const domainField = make('label', 'field');
  domainField.append(make('span', '', 'Site'));
  const domainSelect = make('select', '');
  domainSelect.setAttribute('aria-label', 'Site domain');
  for (const domain of domains) {
    const option = make('option', '', domain);
    option.value = domain;
    domainSelect.append(option);
  }
  domainField.append(domainSelect);

  const createButton = make('button', 'button button-primary', 'Create backup');
  createButton.type = 'button';
  const refreshButton = make('button', 'button button-secondary', 'List backups');
  refreshButton.type = 'button';
  controls.append(domainField, refreshButton, createButton);

  const status = make('p', 'notice notice-info', 'Select a site and list its backups.');
  const tableWrap = make('div', 'table-wrap');
  const table = make('table', 'data-table');
  const thead = make('thead');
  const headerRow = make('tr');
  for (const label of ['Archive', 'Created', 'Size', 'Action']) headerRow.append(make('th', '', label));
  thead.append(headerRow);
  const tbody = make('tbody');
  table.append(thead, tbody);
  tableWrap.append(table);
  const empty = make('p', 'empty-copy', 'No backups listed yet.');
  const results = make('div', 'meta-list');

  body.append(controls, status, empty, tableWrap, results);
  section.append(heading, body);
  container.append(section);

  let busy = false;
  let currentDomain = domainSelect.value || '';
  let backups = [];

  function setBusy(value, message) {
    busy = value;
    createButton.disabled = value || !currentDomain;
    refreshButton.disabled = value || !currentDomain;
    domainSelect.disabled = value;
    if (message) {
      status.textContent = message;
      status.className = 'notice notice-info';
    }
  }

  function renderBackups() {
    tbody.replaceChildren();
    const bounded = backups.slice(0, 100);
    empty.hidden = bounded.length > 0;
    tableWrap.hidden = bounded.length === 0;
    for (const item of bounded) {
      const row = make('tr');
      row.append(
        make('td', '', String(item.name ?? '').slice(0, 128)),
        make('td', '', String(item.created_at ?? '').slice(0, 40)),
        make('td', '', formatBytes(item.size_bytes)),
      );
      const actionCell = make('td');
      const restore = make('button', 'button button-danger small', 'Restore');
      restore.type = 'button';
      restore.disabled = busy || !currentDomain;
      const archive = String(item.name ?? '');
      restore.addEventListener('click', async () => {
        if (busy || !archive || !currentDomain) return;
        const domain = currentDomain;
        const confirmed = await Promise.resolve(ctx.confirm(
          `Restore ${archive} for ${domain}? This overwrites current site files.`,
        ));
        if (!confirmed) return;
        const typed = await Promise.resolve(ctx.prompt(
          `Type the exact archive name "${archive}" to confirm restore for ${domain}:`,
        ));
        if (!restoreConfirmationMatches(archive, typed)) {
          ctx.showError?.('Restore cancelled: typed archive name did not match.');
          status.textContent = 'Restore cancelled: typed archive name did not match.';
          status.className = 'notice notice-error';
          return;
        }
        await queueOperation({ action: 'restore', archive, confirm: typed }, `Restore of ${archive}`);
      });
      actionCell.append(restore);
      row.append(actionCell);
      tbody.append(row);
    }
  }

  function applyResult(result) {
    const listed = extractBackups(result);
    if (listed) backups = listed;
    const message = extractMessage(result);
    if (message) status.textContent = message.slice(0, 300);
    renderBackups();
  }

  async function queueOperation(params, label) {
    if (busy || !currentDomain) return;
    const domain = currentDomain;
    setBusy(true, `${label} queued for ${domain}...`);
    try {
      const result = await Promise.resolve(ctx.queueJob('backups.manage', domain, params));
      applyResult(result);
      const code = result?.outcome?.code ?? result?.job?.outcome?.code ?? result?.code;
      if (code === 'ok') {
        status.className = 'notice notice-info';
      } else if (code === 'failed' || code === 'rejected') {
        status.className = 'notice notice-error';
      }
      ctx.showStatus?.(`${label} queued for ${domain}`);
      await Promise.resolve(ctx.refreshJobs?.());
    } catch (error) {
      status.textContent = `${label} could not be queued.`;
      status.className = 'notice notice-error';
      ctx.showError?.(`${label} could not be queued.`);
    } finally {
      setBusy(false);
      renderBackups();
    }
  }

  function listBackups() {
    return queueOperation({ action: 'list' }, 'Backup list');
  }

  domainSelect.addEventListener('change', () => {
    currentDomain = domainSelect.value || '';
    backups = [];
    status.textContent = 'Select a site and list its backups.';
    status.className = 'notice notice-info';
    renderBackups();
  });
  refreshButton.addEventListener('click', () => { void listBackups(); });
  createButton.addEventListener('click', () => {
    if (!currentDomain) return;
    void queueOperation({ action: 'create' }, 'Backup creation');
  });

  renderBackups();
}
