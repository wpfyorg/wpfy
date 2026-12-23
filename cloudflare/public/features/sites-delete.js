// Feature UI: delete one registered site after explicit typed confirmation.
export const id = 'sites-delete';
export const title = 'Delete site';

const DOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function confirmationMatches(typed, domain) {
  return typeof typed === 'string' && typeof domain === 'string' && domain.length > 0 && typed === domain;
}

export function buildDeleteParams(domain, typed, skipBackup = false) {
  if (typeof domain !== 'string' || domain.length > 253 || !DOMAIN.test(domain)) return null;
  if (!confirmationMatches(typed, domain)) return null;
  return { confirm: domain, skip_backup: skipBackup === true };
}

export function boundedResultLines(data) {
  if (!data || typeof data !== 'object') return [];
  const lines = [];
  if (typeof data.domain === 'string' && data.domain) {
    lines.push(`Domain: ${data.domain.slice(0, 253)}`);
  }
  if (typeof data.removed === 'boolean') {
    lines.push(`Removed: ${data.removed ? 'yes' : 'no'}`);
  }
  if (typeof data.backup === 'string' && data.backup) {
    lines.push(`Backup: ${data.backup.slice(0, 40)}`);
  }
  return lines;
}

function domainList(domains) {
  if (!Array.isArray(domains)) return [];
  const result = [];
  const seen = new Set();
  for (const entry of domains) {
    const value = typeof entry === 'string' ? entry : entry && entry.domain;
    if (typeof value !== 'string' || value.length > 253 || !DOMAIN.test(value) || seen.has(value)) continue;
    seen.add(value);
    result.push(value);
  }
  return result;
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
  section.append(make('h2', 'section-heading', 'Delete site'));
  section.append(make('p', 'section-copy',
    'Permanently delete one registered site. A backup is attempted first unless explicitly skipped; confirmation must match the exact domain.'));

  const domains = domainList(ctx.domains);
  if (domains.length === 0) {
    section.append(make('p', 'empty-copy', 'No sites are available for this server.'));
    container.append(section);
    return;
  }

  const domainField = make('label', 'field');
  domainField.append(make('span', '', 'Site'));
  const domainSelect = make('select');
  domainSelect.name = 'domain';
  for (const domain of domains) {
    const option = make('option', '', domain);
    option.value = domain;
    domainSelect.append(option);
  }
  domainField.append(domainSelect);

  const backupField = make('label', 'field');
  const backupInput = make('input');
  backupInput.type = 'checkbox';
  backupInput.name = 'skip_backup';
  backupField.append(backupInput, make('span', '', 'Skip backup (not recommended)'));

  const controls = make('div', 'field-row');
  controls.append(domainField, backupField);
  section.append(controls);

  const actions = make('div', 'action-row');
  const deleteButton = make('button', 'button button-danger', 'Delete site');
  deleteButton.type = 'button';
  actions.append(deleteButton);
  section.append(actions);

  const notice = make('p', 'notice notice-info', 'No deletion queued yet.');
  section.append(notice);

  const resultWrap = make('div', 'table-wrap');
  const resultTable = make('table', 'data-table');
  const resultBody = make('tbody');
  resultTable.append(resultBody);
  resultWrap.append(resultTable);
  resultWrap.hidden = true;
  section.append(resultWrap);

  const showResult = (data) => {
    const lines = boundedResultLines(data);
    resultBody.textContent = '';
    resultWrap.hidden = lines.length === 0;
    for (const line of lines) {
      const row = make('tr');
      row.append(make('td', '', line));
      resultBody.append(row);
    }
  };

  deleteButton.addEventListener('click', async () => {
    const domain = domainSelect.value;
    if (!domains.includes(domain)) {
      ctx.showError('Select a valid site first.');
      return;
    }
    const confirmed = ctx.confirm(`Delete ${domain}? This removes the site stack and cannot be undone from the dashboard.`);
    if (!confirmed) return;
    const typed = ctx.prompt(`Type the exact domain "${domain}" to confirm deletion:`);
    const params = buildDeleteParams(domain, typed, backupInput.checked === true);
    if (!params) {
      ctx.showError('Confirmation did not match the exact domain. Deletion was not queued.');
      return;
    }
    try {
      notice.className = 'notice notice-info';
      notice.textContent = `Queued sites.delete for ${domain}. Results appear in the job list.`;
      const queued = await Promise.resolve(ctx.queueJob('sites.delete', domain, params));
      ctx.showStatus(`Queued sites.delete for ${domain}.`);
      if (typeof ctx.refreshJobs === 'function') await Promise.resolve(ctx.refreshJobs());
      if (queued && typeof queued === 'object') {
        const data = queued.data || (queued.outcome && queued.outcome.data);
        if (data) showResult(data);
      }
    } catch {
      notice.className = 'notice notice-error';
      notice.textContent = 'Could not queue site deletion.';
      ctx.showError('Could not queue site deletion.');
    }
  });

  container.append(section);
}
