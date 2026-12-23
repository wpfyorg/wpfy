// Feature UI: databases.
export const id = 'databases';
export const title = 'Databases';

const ACTIONS = [
  ['list', 'List databases'],
  ['list_users', 'List database users'],
  ['create', 'Create database'],
  ['drop', 'Drop database'],
  ['create_user', 'Create user'],
  ['drop_user', 'Drop user'],
  ['grant', 'Grant user access'],
];

export function confirmationTarget(action, values = {}) {
  if (action === 'drop') return typeof values.name === 'string' ? values.name : '';
  if (action === 'drop_user') return typeof values.user === 'string' ? values.user : '';
  return '';
}

export function buildParams(action, values = {}) {
  const params = { action };
  const text = (key) => (typeof values[key] === 'string' ? values[key].trim() : '');
  if (action === 'create' || action === 'drop') {
    if (!text('name')) throw new Error('Database name is required.');
    params.name = text('name');
  } else if (action === 'create_user' || action === 'drop_user') {
    if (!text('user')) throw new Error('Database user is required.');
    params.user = text('user');
  } else if (action === 'grant') {
    if (!text('user')) throw new Error('Database user is required.');
    if (!text('database')) throw new Error('Database name is required.');
    params.user = text('user');
    params.database = text('database');
  }
  if ((action === 'drop' || action === 'drop_user') && typeof values.confirm === 'string') {
    params.confirm = values.confirm;
  }
  return params;
}

function element(doc, tag, className, text) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function field(doc, labelText, control) {
  const wrap = element(doc, 'div', 'field');
  const label = element(doc, 'label', '', labelText);
  wrap.append(label, control);
  return wrap;
}

function renderNames(doc, panel, heading, rows) {
  if (!Array.isArray(rows) || !rows.length) return;
  const title = element(doc, 'h3', 'section-heading', heading);
  const wrap = element(doc, 'div', 'table-wrap');
  const table = element(doc, 'table', 'data-table');
  const body = element(doc, 'tbody');
  for (const row of rows.slice(0, 100)) {
    if (!row || typeof row.name !== 'string') continue;
    const tr = element(doc, 'tr');
    tr.append(element(doc, 'td', '', row.name.slice(0, 64)));
    body.append(tr);
  }
  table.append(body);
  wrap.append(table);
  panel.append(title, wrap);
}

function renderOutcome(doc, panel, outcome) {
  panel.replaceChildren();
  if (!outcome || typeof outcome !== 'object') return;
  const data = outcome.data && typeof outcome.data === 'object' ? outcome.data : null;
  const message = data && typeof data.message === 'string'
    ? data.message.slice(0, 200)
    : (outcome.code === 'ok' ? 'Completed.' : `Finished with code: ${String(outcome.code || 'failed').slice(0, 32)}`);
  const notice = element(doc, 'p', `notice ${outcome.ok ? 'notice-info' : 'notice-error'}`, message);
  panel.append(notice);
  if (data) {
    renderNames(doc, panel, 'Databases', data.databases);
    renderNames(doc, panel, 'Database users', data.users);
  }
}

export function render(container, ctx) {
  const doc = container.ownerDocument ?? document;
  container.replaceChildren();
  const root = element(doc, 'section', 'fleet-section feature-panel');
  const heading = element(doc, 'h2', 'section-heading', title);
  const copy = element(doc, 'p', 'section-copy',
    'Queue bounded database actions for a site. Passwords are generated locally, saved on the server under the site credentials directory (mode 0600), and never shown here.');
  const status = element(doc, 'p', 'notice notice-info', 'Choose a site and database action.');
  const form = element(doc, 'form', '');
  const row = element(doc, 'div', 'field-row');

  const domainSelect = element(doc, 'select');
  domainSelect.name = 'domain';
  const domains = Array.isArray(ctx.domains) ? ctx.domains : [];
  for (const item of domains) {
    const value = typeof item === 'string' ? item : item && typeof item.domain === 'string' ? item.domain : '';
    if (!value) continue;
    const option = element(doc, 'option', '', value);
    option.value = value;
    domainSelect.append(option);
  }

  const actionSelect = element(doc, 'select');
  actionSelect.name = 'action';
  for (const [value, label] of ACTIONS) {
    const option = element(doc, 'option', '', label);
    option.value = value;
    actionSelect.append(option);
  }

  const nameInput = element(doc, 'input');
  nameInput.name = 'name';
  nameInput.maxLength = 64;
  const userInput = element(doc, 'input');
  userInput.name = 'user';
  userInput.maxLength = 64;
  const databaseInput = element(doc, 'input');
  databaseInput.name = 'database';
  databaseInput.maxLength = 64;

  const nameField = field(doc, 'Database name', nameInput);
  const userField = field(doc, 'Database user', userInput);
  const databaseField = field(doc, 'Database for grant', databaseInput);

  row.append(field(doc, 'Site', domainSelect), field(doc, 'Action', actionSelect),
    nameField, userField, databaseField);
  const actions = element(doc, 'div', 'action-row');
  const submit = element(doc, 'button', 'button button-primary', 'Queue action');
  submit.type = 'submit';
  actions.append(submit);
  form.append(row, actions);

  const resultPanel = element(doc, 'div', 'feature-panel');

  function syncFields() {
    const action = actionSelect.value;
    nameField.hidden = !(action === 'create' || action === 'drop');
    userField.hidden = !(action === 'create_user' || action === 'drop_user' || action === 'grant');
    databaseField.hidden = action !== 'grant';
  }
  actionSelect.addEventListener('change', syncFields);
  syncFields();

  function setStatus(message, error = false) {
    status.className = `notice ${error ? 'notice-error' : 'notice-info'}`;
    status.textContent = message;
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const action = actionSelect.value;
    const domain = domainSelect.value;
    if (!domain) {
      setStatus('Select a site first.', true);
      ctx.showError?.('Select a site first.');
      return;
    }
    let params;
    try {
      params = buildParams(action, {
        name: nameInput.value,
        user: userInput.value,
        database: databaseInput.value,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid database request.';
      setStatus(message, true);
      ctx.showError?.(message);
      return;
    }

    const target = confirmationTarget(action, params);
    if (target) {
      const noun = action === 'drop' ? 'database' : 'database user';
      if (!ctx.confirm?.(`Drop ${noun} "${target}"? This cannot be undone.`)) return;
      const typed = ctx.prompt?.(`Type "${target}" exactly to confirm dropping this ${noun}.`);
      if (typed !== target) {
        const message = 'Confirmation did not match; nothing was queued.';
        setStatus(message, true);
        ctx.showError?.(message);
        return;
      }
      params.confirm = typed;
    }

    submit.disabled = true;
    const queuedMessage = `Queued databases.manage (${action}) for ${domain}.`;
    setStatus(queuedMessage);
    ctx.showStatus?.(queuedMessage);
    try {
      const result = await ctx.queueJob('databases.manage', domain, params);
      let outcome = null;
      if (result && typeof result === 'object') {
        if (typeof result.code === 'string' && typeof result.ok === 'boolean') {
          outcome = result;
        } else if (result.outcome && typeof result.outcome === 'object') {
          outcome = result.outcome;
        } else if (result.data && typeof result.data === 'object' && typeof result.data.code === 'string') {
          outcome = result.data;
        }
      }
      if (outcome) {
        renderOutcome(doc, resultPanel, outcome);
      } else {
        resultPanel.replaceChildren(element(doc, 'p', 'empty-copy',
          'Action queued. Check Remote jobs for the bounded result.'));
      }
      ctx.refreshJobs?.();
    } catch {
      const message = 'Could not queue database action. Refresh and try again.';
      setStatus(message, true);
      ctx.showError?.(message);
    } finally {
      submit.disabled = false;
    }
  });

  root.append(heading, copy, status, form, resultPanel);
  container.append(root);
}
