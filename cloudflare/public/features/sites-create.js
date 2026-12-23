// Feature UI: sites-create. Safe DOM only; never handles passwords.
export const id = 'sites-create';
export const title = 'Create WordPress site';

export function buildCreateParams(input = {}) {
  const params = {
    domain: String(input.domain ?? '').trim().toLowerCase(),
    flavor: String(input.flavor ?? 'wp'),
    php_version: String(input.php_version ?? '').trim(),
  };
  const title = String(input.title ?? '').trim();
  if (title) params.title = title;
  const email = String(input.admin_email ?? '').trim();
  if (email) params.admin_email = email;
  const pageCache = String(input.page_cache ?? '').trim();
  if (pageCache) params.page_cache = pageCache;
  const objectCache = String(input.object_cache ?? '').trim();
  if (objectCache) params.object_cache = objectCache;
  return params;
}

export function queuedMessage(domain) {
  return `Queued site creation for ${domain}.`;
}

function node(doc, tag, className, text) {
  const element = doc.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function addField(doc, form, labelText, control) {
  const field = node(doc, 'div', 'field');
  const label = node(doc, 'label', '', labelText);
  label.append(control);
  field.append(label);
  form.append(field);
  return control;
}

function addSelect(doc, form, labelText, options, value) {
  const select = node(doc, 'select', '');
  for (const [optionValue, optionLabel] of options) {
    const option = node(doc, 'option', '', optionLabel);
    option.value = optionValue;
    select.append(option);
  }
  select.value = value;
  return addField(doc, form, labelText, select);
}

export function render(container, ctx) {
  const doc = container.ownerDocument || globalThis.document;
  container.textContent = '';

  const section = node(doc, 'section', 'feature-panel');
  section.append(node(doc, 'h3', 'section-heading', title));
  section.append(node(doc, 'p', 'section-copy',
    'Create a WordPress site on this server. A random admin password is generated on the server and is never shown here. When generated, it is saved only on the server at credentials/wordpress-admin.txt under the site directory (mode 0600); retrieve it locally once, then delete the file.'));

  const form = node(doc, 'form', '');
  const domain = addField(doc, form, 'Domain', node(doc, 'input', ''));
  domain.name = 'domain';
  domain.type = 'text';
  domain.placeholder = 'example.com';
  domain.required = true;

  const flavor = addSelect(doc, form, 'Flavor', [
    ['wp', 'WordPress'], ['wpsubdir', 'WordPress multisite (subdirectory)'],
    ['wpsubdomain', 'WordPress multisite (subdomain)'],
  ], 'wp');
  flavor.name = 'flavor';

  const php = addField(doc, form, 'PHP version', node(doc, 'input', ''));
  php.name = 'php_version';
  php.type = 'text';
  php.value = '8.4';
  php.required = true;

  const email = addField(doc, form, 'Admin email (optional)', node(doc, 'input', ''));
  email.name = 'admin_email';
  email.type = 'email';

  const siteTitle = addField(doc, form, 'Site title (optional)', node(doc, 'input', ''));
  siteTitle.name = 'title';
  siteTitle.type = 'text';
  siteTitle.maxLength = 120;

  const pageCache = addSelect(doc, form, 'Page cache', [
    ['none', 'None'], ['wpfc', 'WP Fastest Cache'], ['wp-rocket', 'WP Rocket'],
    ['wp-super-cache', 'WP Super Cache'],
  ], 'none');
  pageCache.name = 'page_cache';

  const objectCache = addSelect(doc, form, 'Object cache', [
    ['none', 'None'], ['redis', 'Redis'],
  ], 'none');
  objectCache.name = 'object_cache';

  const actions = node(doc, 'div', 'action-row');
  const submit = node(doc, 'button', 'button button-primary', 'Create site');
  submit.type = 'submit';
  actions.append(submit);
  form.append(actions);

  const status = node(doc, 'div', 'notice notice-info');
  status.hidden = true;
  section.append(form, status);

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const params = buildCreateParams({
      domain: domain.value,
      flavor: flavor.value,
      php_version: php.value,
      admin_email: email.value,
      title: siteTitle.value,
      page_cache: pageCache.value,
      object_cache: objectCache.value,
    });
    if (!params.domain || !params.php_version) {
      status.hidden = false;
      status.className = 'notice notice-error';
      status.textContent = 'Domain and PHP version are required.';
      return;
    }
    const message = `Create ${params.flavor} site ${params.domain} with PHP ${params.php_version}?`;
    if (!ctx.confirm(message)) return;
    submit.disabled = true;
    try {
      await ctx.queueJob('sites.create', params.domain, params);
      const queued = queuedMessage(params.domain);
      status.hidden = false;
      status.className = 'notice notice-info';
      status.textContent = queued;
      ctx.showStatus(queued);
      if (ctx.refreshJobs) await ctx.refreshJobs();
    } catch {
      status.hidden = false;
      status.className = 'notice notice-error';
      status.textContent = 'Could not queue site creation.';
      ctx.showError('Could not queue site creation.');
    } finally {
      submit.disabled = false;
    }
  });

  container.append(section);
}
