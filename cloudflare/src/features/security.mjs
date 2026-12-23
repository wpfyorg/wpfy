// Feature contract: security settings get/update over the validated site config.
import { CONFIRMATION_MAX, requireActionConfirmation, validate } from '../contract.mjs';
export const CONFIG_SCHEMA = {
  type: 'object',
  fields: {
    cloudflare_only: { type: 'boolean' },
    login_rate_limit: { type: 'boolean' },
    fail2ban: { type: 'boolean' },
    deny_ips: {
      type: 'array',
      items: { type: 'string', min: 1, max: 64 },
      max: 100,
    },
    ua_blocks: {
      type: 'array',
      items: { type: 'string', min: 1, max: 256 },
      max: 100,
    },
  },
  required: [],
};

export const PARAMS_SCHEMA = {
  type: 'object',
  fields: {
    action: { type: 'string', enum: ['get', 'update'] },
    config: CONFIG_SCHEMA,
    confirm: { type: 'string', max: CONFIRMATION_MAX },
  },
  required: ['action'],
};

export const RESULT_SCHEMA = {
  type: 'object',
  fields: {
    domain: { type: 'string', format: 'domain', min: 1, max: 253 },
    action: { type: 'string', enum: ['get', 'update'] },
    config: CONFIG_SCHEMA,
    message: { type: 'string', min: 1, max: 200 },
    status: { type: 'string', enum: ['applied', 'staged', 'persisted'] },
  },
  required: ['domain', 'action', 'config', 'message'],
};

export const OPERATIONS = {
  'security.manage': {
    params: PARAMS_SCHEMA,
    result: RESULT_SCHEMA,
    domainRequired: true,
    destructive: false,
    label: 'Manage security settings',
  },
};

export function safeConfig(config) {
  const source = config && typeof config === 'object' && !Array.isArray(config) ? config : {};
  const bounded = (value, maxLength) => {
    if (!Array.isArray(value)) return [];
    const items = [];
    for (const raw of value) {
      if (typeof raw !== 'string') continue;
      const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, maxLength).trim();
      if (cleaned && !items.includes(cleaned)) items.push(cleaned);
      if (items.length >= 100) break;
    }
    return items;
  };
  return {
    cloudflare_only: typeof source.cloudflare_only === 'boolean' ? source.cloudflare_only : false,
    login_rate_limit: typeof source.login_rate_limit === 'boolean' ? source.login_rate_limit : false,
    fail2ban: typeof source.fail2ban === 'boolean' ? source.fail2ban : false,
    deny_ips: bounded(source.deny_ips, 64),
    ua_blocks: bounded(source.ua_blocks, 256),
  };
}

export function validateSecurityParams(params, domain) {
  validate(PARAMS_SCHEMA, params, 'params');
  if (params.action === 'get' && Object.hasOwn(params, 'config')) {
    throw new Error('params.config: unexpected for get');
  }
  if (params.action === 'update') {
    if (!Object.hasOwn(params, 'config')) throw new Error('params.config: required for update');
    requireActionConfirmation(params, 'update', domain);
  }
  return params;
}
