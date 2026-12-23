// Feature contract: backups. Mirrors src/wpfy/agent_features/backups.py.
export const ACTION_VALUES = ['list', 'create', 'restore'];
export const MAX_ARCHIVES = 100;
export const MAX_ARCHIVE_NAME = 128;
export const MAX_MESSAGE = 300;
export const MAX_SIZE = 10 ** 15;

const DOMAIN_SCHEMA = { type: 'string', format: 'domain', max: 253 };

const PARAMS_SCHEMA = {
  type: 'object',
  fields: {
    action: { type: 'string', enum: [...ACTION_VALUES] },
    archive: { type: 'string', format: 'archive', max: MAX_ARCHIVE_NAME },
    confirm: { type: 'string', max: 253 },
  },
  required: ['action'],
};

const BACKUP_SCHEMA = {
  type: 'object',
  fields: {
    name: { type: 'string', min: 1, max: MAX_ARCHIVE_NAME },
    size_bytes: { type: 'integer', min: 0, max: MAX_SIZE },
    created_at: { type: 'string', max: 40 },
  },
  required: ['name', 'size_bytes', 'created_at'],
};

const RESULT_SCHEMA = {
  type: 'object',
  fields: {
    domain: DOMAIN_SCHEMA,
    action: { type: 'string', enum: [...ACTION_VALUES] },
    backups: { type: 'array', items: BACKUP_SCHEMA, max: MAX_ARCHIVES },
    message: { type: 'string', max: MAX_MESSAGE },
  },
  required: ['domain', 'action', 'backups', 'message'],
};

export const OPERATIONS = {
  'backups.manage': {
    params: PARAMS_SCHEMA,
    result: RESULT_SCHEMA,
    domainRequired: true,
    destructive: true,
    label: 'Backups & restore',
  },
};

export function restoreConfirmationMatches(archive, confirmation) {
  return typeof archive === 'string' && archive.length > 0 && confirmation === archive;
}

export function buildManageParams(action, archive = undefined, confirm = undefined) {
  const params = { action };
  if (archive !== undefined && archive !== '') params.archive = archive;
  if (confirm !== undefined && confirm !== '') params.confirm = confirm;
  return params;
}
