// Feature contract: databases.
const ACTIONS = ['list', 'create', 'drop', 'list_users', 'create_user', 'drop_user', 'grant'];
const IDENTIFIER = { type: 'string', min: 1, max: 64, format: 'identifier' };

export const OPERATIONS = {
  'databases.manage': {
    params: {
      type: 'object',
      fields: {
        action: { type: 'string', enum: ACTIONS },
        name: { ...IDENTIFIER },
        user: { ...IDENTIFIER },
        database: { ...IDENTIFIER },
        confirm: { type: 'string', min: 1, max: 128 },
      },
      required: ['action'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { type: 'string', min: 1, max: 253 },
        action: { type: 'string', enum: ACTIONS },
        databases: {
          type: 'array',
          max: 100,
          items: {
            type: 'object',
            fields: { name: { type: 'string', min: 1, max: 64 } },
            required: ['name'],
          },
        },
        users: {
          type: 'array',
          max: 100,
          items: {
            type: 'object',
            fields: { name: { type: 'string', min: 1, max: 64 } },
            required: ['name'],
          },
        },
        message: { type: 'string', max: 200 },
        credentials_stored: { type: 'boolean' },
      },
      required: ['domain', 'action', 'databases', 'users', 'message'],
    },
    domainRequired: true,
    // Drop actions are destructive only conditionally; confirm is enforced per action.
    destructive: false,
    label: 'Manage databases',
  },
};
