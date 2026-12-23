// Feature contract: sites-create. Mirrors src/wpfy/agent_features/sites_create.py.
export const FLAVORS = ['wp', 'wpsubdir', 'wpsubdomain'];
export const PAGE_CACHES = ['none', 'wpfc', 'wp-rocket', 'wp-super-cache'];
export const OBJECT_CACHES = ['none', 'redis'];
const PHP_PATTERN = '^[0-9]+\\.[0-9]+$';

export const OPERATIONS = {
  'sites.create': {
    params: {
      type: 'object',
      fields: {
        domain: { type: 'string', format: 'domain', max: 253 },
        flavor: { type: 'string', enum: [...FLAVORS], max: 20 },
        php_version: { type: 'string', pattern: PHP_PATTERN, max: 8 },
        title: { type: 'string', max: 120 },
        admin_email: { type: 'string', format: 'email', max: 254 },
        page_cache: { type: 'string', enum: [...PAGE_CACHES], max: 32 },
        object_cache: { type: 'string', enum: [...OBJECT_CACHES], max: 8 },
      },
      required: ['domain', 'flavor', 'php_version'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { type: 'string', format: 'domain', max: 253 },
        flavor: { type: 'string', enum: [...FLAVORS], max: 20 },
        created: { type: 'boolean' },
        php_version: { type: 'string', pattern: PHP_PATTERN, max: 8 },
        steps: { type: 'array', items: { type: 'string', min: 1, max: 64 }, max: 20 },
        password_generated: { type: 'boolean' },
        credentials_stored: { type: 'boolean' },
      },
      required: ['domain', 'flavor', 'created', 'php_version', 'steps', 'password_generated'],
    },
    domainRequired: true,
    destructive: false,
    label: 'Create WordPress site',
  },
};
