// Feature UI: security settings (safe non-secret fields only).
export const id = 'security';
export const title = 'Security settings';

export function parseListInput(value, maxLength = 256, maxItems = 100) {
  if (typeof value !== 'string') return [];
  const items = [];
  for (const raw of value.split(/\r?\n/)) {
    const item = raw.trim();
    if (!item || item.length > maxLength || items.includes(item)) continue;
    items.push(item);
    if (items.length >= maxItems) break;
  }
  return items;
}

export function buildUpdateParams(fields = {}, domain = '') {
  return {
    action: 'update',
    confirm: `update:${domain}`,
    config: {
      cloudflare_only: Boolean(fields.cloudflare_only),
      login_rate_limit: Boolean(fields.login_rate_limit),
      fail2ban: Boolean(fields.fail2ban),
      deny_ips: Array.isArray(fields.deny_ips) ? fields.deny_ips.slice(0, 100) : [],
      ua_blocks: Array.isArray(fields.ua_blocks) ? fields.ua_blocks.slice(0, 100) : [],
    },
  };
}

function domainNames(domains) {
  if (!Array.isArray(domains)) return [];
  const names = [];
  for (const item of domains) {
    const name = typeof item === 'string' ? item : item && typeof item.domain === 'string' ? item.domain : '';
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

export function render(container, ctx) {
  const doc = container.ownerDocument ?? document;
  const make = (tag, className, text) => {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };
  container.replaceChildren();
  const section = make('section', 'fleet-section feature-panel');
  const heading = make('div', 'section-heading');
  const headingText = make('div');
  headingText.append(make('h2', '', title));
  headingText.append(make('p', 'section-copy', 'Manage fail2ban, login rate limiting, Cloudflare-only enforcement, denied CIDRs and user-agent blocks. Basic-auth credentials are never shown or edited here.'));
  heading.append(headingText);
  section.append(heading);

  const body = make('div', 'job-form');
  const domains = domainNames(ctx.domains);
  const domainField = make('div', 'field');
  const domainLabel = make('label', '', 'Site');
  const domainSelect = make('select');
  for (const name of domains) {
    const option = make('option', '', name);
    option.value = name;
    domainSelect.append(option);
  }
  domainSelect.disabled = domains.length === 0;
  domainLabel.append(domainSelect);
  domainField.append(domainLabel);
  body.append(domainField);

  const toggle = (key, labelText) => {
    const field = make('div', 'field');
    const label = make('label');
    const input = make('input');
    input.type = 'checkbox';
    input.dataset.field = key;
    label.append(input, ` ${labelText}`);
    field.append(label);
    return { field, input };
  };
  const cloudflare = toggle('cloudflare_only', 'Cloudflare-only edge enforcement');
  const rateLimit = toggle('login_rate_limit', 'WordPress login rate limiting');
  const fail2ban = toggle('fail2ban', 'Fail2ban / Login Shield');
  body.append(cloudflare.field, rateLimit.field, fail2ban.field);

  const listField = (labelText, placeholder, maxLength) => {
    const field = make('div', 'field');
    const label = make('label', '', labelText);
    const input = make('textarea');
    input.rows = 4;
    input.placeholder = placeholder;
    input.dataset.maxLength = String(maxLength);
    label.append(input);
    field.append(label);
    return { field, input };
  };
  const denyIps = listField('Denied IP networks (one CIDR per line)', '203.0.113.0/24', 64);
  const uaBlocks = listField('Blocked user-agent patterns (one per line)', 'BadBot', 256);
  body.append(denyIps.field, uaBlocks.field);

  const notice = make('p', 'notice notice-info', 'Requests are queued for the selected site. Queued and dispatched states appear in the job list until the agent reports a bounded result; staged or skipped runtime application is reported separately, never as applied.');
  body.append(notice);

  const actions = make('div', 'action-row');
  const loadButton = make('button', 'button button-secondary', 'Queue current settings read');
  loadButton.type = 'button';
  const saveButton = make('button', 'button button-primary', 'Save security settings');
  saveButton.type = 'button';
  actions.append(loadButton, saveButton);
  body.append(actions);
  section.append(body);
  container.append(section);

  const selectedDomain = () => domainSelect.value || domains[0] || '';
  const queue = async (button, params, statusText) => {
    const domain = selectedDomain();
    if (!domain) {
      ctx.showError('No site is available for this server.');
      return;
    }
    button.disabled = true;
    try {
      await ctx.queueJob('security.manage', domain, params);
      ctx.showStatus(statusText.replace('{domain}', domain));
      if (typeof ctx.refreshJobs === 'function') await ctx.refreshJobs();
    } catch {
      ctx.showError('Could not queue the security request. Refresh and try again.');
    } finally {
      button.disabled = false;
    }
  };

  loadButton.addEventListener('click', () => {
    void queue(loadButton, { action: 'get' }, 'Security settings read queued for {domain}.');
  });

  saveButton.addEventListener('click', () => {
    const fields = {
      cloudflare_only: Boolean(cloudflare.input.checked),
      login_rate_limit: Boolean(rateLimit.input.checked),
      fail2ban: Boolean(fail2ban.input.checked),
      deny_ips: parseListInput(denyIps.input.value, 64, 100),
      ua_blocks: parseListInput(uaBlocks.input.value, 256, 100),
    };
    const domain = selectedDomain();
    if (!domain) {
      ctx.showError('No site is available for this server.');
      return;
    }
    const params = buildUpdateParams(fields, domain);
    const message = `Update security settings for ${domain}? This queues a configuration change for the site.`;
    if (!ctx.confirm(message)) return;
    void queue(saveButton, params, 'Security settings update queued for {domain}.');
  });
}
