export const id = 'users';
export const title = 'Users & permissions';

export const ROLES = ['owner', 'admin', 'operator', 'viewer'];

const ROLE_LABELS = { owner: 'Owner', admin: 'Admin', operator: 'Operator', viewer: 'Viewer' };

export function roleLabel(role) {
  return ROLE_LABELS[role] ?? 'Unknown role';
}

export function scopeLabel(serverIds, servers) {
  const ids = Array.isArray(serverIds) ? serverIds : [];
  if (!ids.length) return 'No servers selected';
  const names = new Map((Array.isArray(servers) ? servers : []).map(server => [server.id, server.name]));
  return ids.map(serverId => names.get(serverId) ?? 'Unknown server').join(', ');
}

export function formatTimestamp(seconds) {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return 'Never';
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString();
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function roleField(value, suffix) {
  const field = element('div', 'field');
  const label = element('label', '', 'Role');
  label.htmlFor = `users-role-${suffix}`;
  const select = element('select');
  select.id = `users-role-${suffix}`;
  select.name = `role-${suffix}`;
  for (const role of ROLES) {
    const option = element('option', '', roleLabel(role));
    option.value = role;
    option.selected = role === value;
    select.append(option);
  }
  select.value = value;
  field.append(label, select);
  return { field, select };
}

export async function render(container, ctx) {
  container.replaceChildren();
  const root = element('section', 'fleet-section');
  root.setAttribute('aria-labelledby', 'users-heading');

  const heading = element('div', 'section-heading');
  const headingText = element('div');
  const headingTitle = element('h2', '', title);
  headingTitle.id = 'users-heading';
  headingText.append(headingTitle,
    element('p', 'section-copy', 'Manage dashboard roles and per-server access. ADMIN_EMAILS remain implicit owners.'));
  const badge = element('span', 'count-badge', '0');
  heading.append(headingText, badge);

  const notice = element('p', 'notice notice-info',
    'Owners and admins can view dashboard users. Only owners can add, edit, or remove users. Accounts listed in ADMIN_EMAILS cannot be edited here.');
  const errorNotice = element('div', 'notice notice-error');
  errorNotice.hidden = true;
  errorNotice.setAttribute('role', 'alert');
  const body = element('div');

  root.append(heading, notice, errorNotice, body);
  container.append(root);

  let users = [];
  let servers = [];
  let editingEmail = null;
  let busy = false;

  function showError(message = '') {
    errorNotice.hidden = !message;
    errorNotice.textContent = message;
    if (message) ctx.showError?.(message);
    else ctx.showError?.('');
  }

  function showStatus(message) {
    ctx.showStatus?.(message);
  }

  function serverScopeField(selectedIds, suffix) {
    const field = element('div', 'field');
    const label = element('label', '', 'Server scope');
    const row = element('div', 'action-row');
    const inputs = [];
    if (!servers.length) row.append(element('p', 'empty-copy', 'No servers are enrolled yet.'));
    for (const server of servers) {
      const checkLabel = element('label');
      const input = element('input');
      input.type = 'checkbox';
      input.name = `servers-${suffix}`;
      input.value = server.id;
      input.checked = selectedIds.includes(server.id);
      checkLabel.append(input, element('span', '', ` ${server.name}`));
      row.append(checkLabel);
      inputs.push(input);
    }
    field.append(label, row);
    return { field, selected: () => inputs.filter(input => input.checked).map(input => input.value) };
  }

  function renderAddForm() {
    const panel = element('div', 'feature-panel');
    const form = element('form');
    form.setAttribute('aria-label', 'Add dashboard user');
    const row = element('div', 'field-row');
    const emailField = element('div', 'field');
    const emailLabel = element('label', '', 'Email');
    emailLabel.htmlFor = 'users-add-email';
    const emailInput = element('input');
    emailInput.id = 'users-add-email';
    emailInput.type = 'email';
    emailInput.required = true;
    emailInput.maxLength = 254;
    emailInput.autocomplete = 'off';
    emailField.append(emailLabel, emailInput);
    const role = roleField('viewer', 'add');
    row.append(emailField, role.field);
    const scope = serverScopeField([], 'add');
    const actions = element('div', 'action-row');
    const submit = element('button', 'button button-primary button-small', 'Add user');
    submit.type = 'submit';
    actions.append(submit);
    form.append(
      element('p', 'section-copy', 'Add a dashboard user and choose which servers they can manage.'),
      row, scope.field, actions,
    );
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy) return;
      const email = emailInput.value.trim();
      if (!email) {
        showError('Enter an email address.');
        emailInput.focus?.();
        return;
      }
      busy = true;
      submit.disabled = true;
      showError('');
      try {
        await ctx.api('/api/users', {
          method: 'POST',
          body: JSON.stringify({ email, role: role.select.value, server_ids: scope.selected() }),
        });
        showStatus(`User ${email.toLowerCase()} added.`);
        await load();
      } catch (cause) {
        showError(cause?.message || 'Could not add user.');
      } finally {
        busy = false;
        submit.disabled = false;
      }
    });
    panel.append(form);
    return panel;
  }

  function renderEditForm(user) {
    const panel = element('div', 'feature-panel');
    const form = element('form');
    form.setAttribute('aria-label', `Edit ${user.email}`);
    const row = element('div', 'field-row');
    const emailField = element('div', 'field');
    const emailLabel = element('label', '', 'Email');
    emailLabel.htmlFor = 'users-edit-email';
    const emailInput = element('input');
    emailInput.id = 'users-edit-email';
    emailInput.type = 'email';
    emailInput.value = user.email;
    emailInput.disabled = true;
    emailField.append(emailLabel, emailInput);
    const role = roleField(user.role, 'edit');
    row.append(emailField, role.field);
    const scope = serverScopeField(Array.isArray(user.server_ids) ? user.server_ids : [], 'edit');
    const actions = element('div', 'action-row');
    const save = element('button', 'button button-primary button-small', 'Save changes');
    save.type = 'submit';
    const cancel = element('button', 'button button-secondary button-small', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => {
      editingEmail = null;
      renderBody();
    });
    actions.append(save, cancel);
    form.append(element('p', 'section-copy', `Editing ${user.email}`), row, scope.field, actions);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy) return;
      busy = true;
      save.disabled = true;
      showError('');
      try {
        await ctx.api(`/api/users/${encodeURIComponent(user.email)}`, {
          method: 'PUT',
          body: JSON.stringify({ role: role.select.value, server_ids: scope.selected() }),
        });
        showStatus(`User ${user.email} updated.`);
        editingEmail = null;
        await load();
      } catch (cause) {
        showError(cause?.message || 'Could not update user.');
      } finally {
        busy = false;
        save.disabled = false;
      }
    });
    panel.append(form);
    return panel;
  }

  function renderTable() {
    const wrap = element('div', 'table-wrap');
    const table = element('table', 'data-table');
    const thead = element('thead');
    const headerRow = element('tr');
    for (const headingLabel of ['Email', 'Role', 'Server scope', 'Updated', 'Actions']) {
      headerRow.append(element('th', '', headingLabel));
    }
    thead.append(headerRow);
    const tbody = element('tbody');
    if (!users.length) {
      const row = element('tr');
      const cell = element('td', 'empty-cell', 'No dashboard users yet. Add one below.');
      cell.colSpan = 5;
      row.append(cell);
      tbody.append(row);
    }
    for (const user of users) {
      const row = element('tr');
      row.append(
        element('td', '', user.email),
        element('td', '', roleLabel(user.role)),
        element('td', '', scopeLabel(user.server_ids, servers)),
        element('td', '', formatTimestamp(user.updated_at)),
      );
      const actionsCell = element('td');
      const actions = element('div', 'action-row');
      const edit = element('button', 'button button-secondary button-small', 'Edit');
      edit.type = 'button';
      edit.addEventListener('click', () => {
        editingEmail = editingEmail === user.email ? null : user.email;
        renderBody();
      });
      const remove = element('button', 'button button-danger button-small', 'Remove');
      remove.type = 'button';
      remove.addEventListener('click', async () => {
        if (busy) return;
        if (!ctx.confirm(`Remove dashboard user ${user.email}? They will lose dashboard access unless listed in ADMIN_EMAILS.`)) return;
        busy = true;
        showError('');
        try {
          await ctx.api(`/api/users/${encodeURIComponent(user.email)}`, { method: 'DELETE' });
          showStatus(`User ${user.email} removed.`);
          if (editingEmail === user.email) editingEmail = null;
          await load();
        } catch (cause) {
          showError(cause?.message || 'Could not remove user.');
        } finally {
          busy = false;
        }
      });
      actions.append(edit, remove);
      actionsCell.append(actions);
      row.append(actionsCell);
      tbody.append(row);
    }
    table.append(thead, tbody);
    wrap.append(table);
    return wrap;
  }

  function renderBody() {
    body.replaceChildren();
    badge.textContent = String(users.length);
    const editing = editingEmail ? users.find(user => user.email === editingEmail) : null;
    if (editingEmail && !editing) editingEmail = null;
    if (editing) body.append(renderEditForm(editing));
    body.append(renderTable(), renderAddForm());
  }

  async function load() {
    try {
      const [usersResult, serversResult] = await Promise.all([ctx.api('/api/users'), ctx.api('/api/servers')]);
      if (usersResult.singleOwner) {
        badge.textContent = 'Single owner';
        body.replaceChildren(element('p', 'empty-copy', 'Configure Cloudflare Access to invite other users. Do not share your owner password.'));
        return;
      }
      users = Array.isArray(usersResult?.users) ? usersResult.users : [];
      servers = Array.isArray(serversResult?.servers) ? serversResult.servers : [];
      if (editingEmail && !users.some(user => user.email === editingEmail)) editingEmail = null;
      renderBody();
    } catch (cause) {
      showError(cause?.message || 'Could not load dashboard users.');
      body.replaceChildren(element('p', 'empty-copy', 'Dashboard users could not be loaded.'));
    }
  }

  await load();
}
