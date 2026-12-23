// Feature contract: php (bounded PHP version and php.ini settings management).
import { CONFIRMATION_MAX, requireActionConfirmation, validate } from '../contract.mjs';
export const ACTIONS = ['get', 'update'];
export const PHP_VERSIONS = ['7.4', '8.0', '8.1', '8.2', '8.3', '8.4'];
export const PHP_VERSION_PATTERN = '^[0-9]+\\.[0-9]+$';
export const SIZE_PATTERN = '^\\d{1,6}[KMG]?$';
export const INT_PATTERN = '^\\d{1,6}$';
export const MAX_SETTING_LENGTH = 16;

const DOMAIN_SCHEMA = { type: 'string', format: 'domain', max: 253 };
const PHP_VERSION_PARAM_SCHEMA = {
  type: 'string',
  pattern: PHP_VERSION_PATTERN,
  max: 8,
};
const SETTINGS_PARAM_FIELDS = {
  php_memory_limit: { type: 'string', pattern: SIZE_PATTERN, max: MAX_SETTING_LENGTH },
  php_max_execution_time: { type: 'string', pattern: INT_PATTERN, max: MAX_SETTING_LENGTH },
  php_max_input_time: { type: 'string', pattern: INT_PATTERN, max: MAX_SETTING_LENGTH },
  php_max_input_vars: { type: 'string', pattern: INT_PATTERN, max: MAX_SETTING_LENGTH },
  php_upload_max_size: { type: 'string', pattern: SIZE_PATTERN, max: MAX_SETTING_LENGTH },
};
const RESULT_SETTINGS_FIELDS = Object.fromEntries(
  Object.keys(SETTINGS_PARAM_FIELDS).map((key) => [key, { type: 'string', max: MAX_SETTING_LENGTH }]),
);

export const OPERATIONS = {
  'php.manage': {
    params: {
      type: 'object',
      fields: {
        action: { type: 'string', enum: [...ACTIONS] },
        php_version: { ...PHP_VERSION_PARAM_SCHEMA },
        settings: {
          type: 'object',
          fields: { ...SETTINGS_PARAM_FIELDS },
        },
        confirm: { type: 'string', max: CONFIRMATION_MAX },
      },
      required: ['action'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { ...DOMAIN_SCHEMA },
        php_version: { type: 'string', max: 16 },
        settings: {
          type: 'object',
          fields: { ...RESULT_SETTINGS_FIELDS },
        },
      },
      required: ['domain', 'php_version', 'settings'],
    },
    domainRequired: true,
    destructive: false,
    label: 'Manage PHP version and settings',
  },
};

export function validPhpVersion(value) {
  return typeof value === 'string'
    && value.length <= 8
    && new RegExp(`^(?:${PHP_VERSION_PATTERN})$`).test(value);
}

export function validatePhpParams(params, domain) {
  validate(OPERATIONS['php.manage'].params, params, 'params');
  if (params.action === 'update') requireActionConfirmation(params, 'update', domain);
  return params;
}
