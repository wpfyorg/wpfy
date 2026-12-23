// Feature contract: domains (domain and explicit alias management).
export const ACTIONS = ['list', 'add_alias', 'remove_alias', 'primary_info'];
export const READ_ONLY_ACTIONS = ['list', 'primary_info'];
export const ALIAS_ACTIONS = ['add_alias', 'remove_alias'];
export const MAX_ALIASES = 50;

const DOMAIN_SCHEMA = { type: 'string', format: 'domain', max: 253 };

export const OPERATIONS = {
  'domains.manage': {
    params: {
      type: 'object',
      fields: {
        action: { type: 'string', enum: [...ACTIONS] },
        alias: { ...DOMAIN_SCHEMA },
      },
      required: ['action'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { ...DOMAIN_SCHEMA },
        aliases: { type: 'array', items: { ...DOMAIN_SCHEMA }, max: MAX_ALIASES },
        primary: { ...DOMAIN_SCHEMA },
        supported_actions: {
          type: 'array',
          items: { type: 'string', enum: [...ACTIONS] },
          max: 10,
        },
      },
      required: ['domain', 'aliases', 'primary', 'supported_actions'],
    },
    domainRequired: true,
    destructive: false,
    label: 'Manage domains',
  },
};

export function isReadOnlyAction(action) {
  return READ_ONLY_ACTIONS.includes(action);
}

export function isAliasAction(action) {
  return ALIAS_ACTIONS.includes(action);
}
