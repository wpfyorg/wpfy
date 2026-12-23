// Feature contract: cache inspection, purge, and page/object cache selection.
import { CONFIRMATION_MAX, requireActionConfirmation, validate, validateResult } from '../contract.mjs';

export const ACTIONS = ['status', 'purge', 'set_page_cache', 'set_object_cache'];
export const PAGE_CACHE_PLUGINS = [
  'cache-enabler',
  'flying-press',
  'none',
  'w3-total-cache',
  'wp-fastest-cache',
  'wp-rocket',
  'wp-super-cache',
  'wpfc',
];
export const OBJECT_CACHE_BACKENDS = ['none', 'redis'];

const PARAMS_SCHEMA = {
  type: 'object',
  fields: {
    action: { type: 'string', enum: [...ACTIONS] },
    plugin: { type: 'string', enum: [...PAGE_CACHE_PLUGINS] },
    backend: { type: 'string', enum: [...OBJECT_CACHE_BACKENDS] },
    confirm: { type: 'string', max: CONFIRMATION_MAX },
  },
  required: ['action'],
};

const RESULT_SCHEMA = {
  type: 'object',
  fields: {
    domain: { type: 'string', format: 'domain' },
    action: { type: 'string', enum: [...ACTIONS] },
    page_cache: { type: 'string', max: 32 },
    object_cache: { type: 'string', max: 32 },
    purged: { type: 'array', items: { type: 'string', max: 64 }, max: 10 },
    message: { type: 'string', max: 200 },
  },
  required: ['domain', 'action', 'page_cache', 'object_cache', 'purged', 'message'],
};

export const OPERATIONS = {
  'cache.manage': {
    params: PARAMS_SCHEMA,
    result: RESULT_SCHEMA,
    domainRequired: true,
    destructive: false,
    label: 'Manage cache',
  },
};

export function validateCacheParams(params, domain) {
  validate(PARAMS_SCHEMA, params);
  const action = params.action;
  const hasPlugin = Object.hasOwn(params, 'plugin');
  const hasBackend = Object.hasOwn(params, 'backend');
  if (action === 'set_page_cache') {
    if (!hasPlugin || hasBackend) throw new Error('params: invalid fields for action');
  } else if (action === 'set_object_cache') {
    if (!hasBackend || hasPlugin) throw new Error('params: invalid fields for action');
  } else if (hasPlugin || hasBackend) {
    throw new Error('params: unexpected field for action');
  }
  if (['purge', 'set_page_cache', 'set_object_cache'].includes(action)) {
    requireActionConfirmation(params, action, domain);
  }
  return params;
}

export function validateCacheResult(outcome) {
  return validateResult(outcome, RESULT_SCHEMA);
}
