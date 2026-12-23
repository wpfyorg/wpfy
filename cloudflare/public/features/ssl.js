// Feature UI: SSL certificate status, preflight, and renewal.
export const id = 'ssl';
export const title = 'SSL';

const ACTIONS = [
  { action: 'status', label: 'Check status', className: 'button button-secondary' },
  { action: 'preflight', label: 'Run preflight', className: 'button button-secondary' },
  { action: 'renew', label: 'Renew certificate', className: 'button button-danger' },
];

function text(value, max) {
  const raw = value === null || value === undefined ? '' : String(value);
  let cleaned = '';
  for (const char of raw) {
    const code = char.codePointAt(0);
    if (code >= 0x20 && code !== 0x7f) cleaned += char;
  }
  return cleaned.slice(0, max);
}

function domainValue(item) {
  if (typeof item === 'string') return item;
  if (item && typeof item === 'object' && typeof item.domain === 'string') return item.domain;
  return '';
}

export function daysLabel(days) {
  if (!Number.isInteger(days) || days < 0) return 'Unknown';
  return `${days} day${days === 1 ? '' : 's'} remaining`;
}

export function formatOutcome(outcome) {
  if (!outcome || typeof outcome !== 'object') return 'No result returned.';
  if (!outcome.data || typeof outcome.data !== 'object') {
    return `Result: ${text(outcome.code || 'unknown', 40)}`;
  }
  const data = outcome.data;
  const status = text(data.status || 'unknown', 40);
  const days = daysLabel(data.days_remaining);
  const message = text(data.message || '', 300);
  return `Status: ${status} · ${days} · ${data.passed ? 'passed' : 'not passed'}${message ? ` · ${message}` : ''}`;
}

export function render(container, ctx) {
  container.textContent = '';
  const section = document.createElement('section');
  section.className = 'fleet-section';

  const heading = document.createElement('h2');
  heading.className = 'section-heading';
  heading.textContent = 'SSL certificates';
  section.append(heading);

  const copy = document.createElement('p');
  copy.className = 'section-copy';
  copy.textContent = 'Check certificate status, run DNS/IP preflight, or request renewal for a site domain.';
  section.append(copy);

  const domains = (ctx.domains || []).map(domainValue).filter(Boolean);
  if (domains.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'empty-copy';
    empty.textContent = 'No site domains are available.';
    section.append(empty);
    container.append(section);
    return;
  }

  const field = document.createElement('div');
  field.className = 'field';
  const label = document.createElement('label');
  label.textContent = 'Domain';
  const select = document.createElement('select');
  select.setAttribute('aria-label', 'SSL domain');
  for (const domain of domains) {
    const option = document.createElement('option');
    option.value = domain;
    option.textContent = domain;
    select.append(option);
  }
  field.append(label, select);
  section.append(field);

  const actions = document.createElement('div');
  actions.className = 'action-row';
  const buttons = [];
  for (const item of ACTIONS) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = item.className;
    button.textContent = item.label;
    button.addEventListener('click', async () => {
      const domain = select.value;
      if (!domain) return;
      if (item.action === 'renew') {
        const confirmed = await ctx.confirm(
          `Renew the SSL certificate for ${domain}? This removes the existing certificate from Traefik so it can be re-issued on the next request.`,
        );
        if (!confirmed) return;
      }
      for (const other of buttons) other.disabled = true;
      statusNotice.className = 'notice notice-info';
      statusNotice.textContent = `Queued ssl.manage (${item.action}) for ${domain}.`;
      try {
        const params = item.action === 'renew'
          ? { action: item.action, confirm: `renew:${domain}` }
          : { action: item.action };
        const result = await ctx.queueJob('ssl.manage', domain, params);
        if (result && typeof result === 'object' && Object.hasOwn(result, 'code')) {
          statusNotice.textContent = formatOutcome(result);
          if (!result.ok) {
            statusNotice.className = 'notice notice-error';
            if (ctx.showError) ctx.showError(text(`SSL ${item.action} result: ${result.code}`, 120));
          }
        } else {
          statusNotice.textContent = `Queued ssl.manage (${item.action}) for ${domain}.`;
        }
        if (ctx.showStatus) ctx.showStatus(`SSL ${item.action} queued for ${domain}.`);
        if (ctx.refreshJobs) await ctx.refreshJobs();
      } catch (error) {
        statusNotice.className = 'notice notice-error';
        statusNotice.textContent = `SSL ${item.action} could not be queued.`;
        if (ctx.showError) ctx.showError(`SSL ${item.action} could not be queued.`);
      } finally {
        for (const other of buttons) other.disabled = false;
      }
    });
    buttons.push(button);
    actions.append(button);
  }
  section.append(actions);

  const statusNotice = document.createElement('div');
  statusNotice.className = 'notice notice-info';
  statusNotice.textContent = 'Choose a domain and an SSL action.';
  section.append(statusNotice);

  container.append(section);
}
