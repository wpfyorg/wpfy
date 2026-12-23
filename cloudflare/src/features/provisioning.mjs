// Feature contract: provisioning preflight, dry-run plan, and opt-in bootstrap.
const CHECK_SCHEMA = {
  type: 'object',
  fields: {
    name: { type: 'string', min: 1, max: 40 },
    ok: { type: 'boolean' },
    detail: { type: 'string', min: 0, max: 160 },
  },
  required: ['name', 'ok', 'detail'],
};

const RESULT_SCHEMA = {
  type: 'object',
  fields: {
    ready: { type: 'boolean' },
    checks: { type: 'array', items: CHECK_SCHEMA, max: 20 },
    provisioning_enabled: { type: 'boolean' },
  },
  required: ['ready', 'checks', 'provisioning_enabled'],
};

const STEP_SCHEMA = {
  type: 'object',
  fields: {
    name: { type: 'string', min: 1, max: 40 },
    status: { type: 'string', min: 1, max: 40 },
    detail: { type: 'string', min: 0, max: 160 },
  },
  required: ['name', 'status', 'detail'],
};

const PROVISION_RESULT_SCHEMA = {
  type: 'object',
  fields: {
    status: {
      type: 'string',
      enum: [
        'planned', 'disabled', 'not_configured', 'unsupported',
        'bootstrapped', 'existing', 'failed', 'partial',
      ],
    },
    provider: { type: 'string', min: 1, max: 40 },
    configured: { type: 'boolean' },
    dry_run: { type: 'boolean' },
    server_id: { type: 'string', min: 0, max: 64 },
    steps: { type: 'array', items: STEP_SCHEMA, max: 20 },
    message: { type: 'string', min: 0, max: 300 },
  },
  required: [
    'status', 'provider', 'configured', 'dry_run', 'server_id', 'steps', 'message',
  ],
};

export const OPERATIONS = {
  'provisioning.preflight': {
    params: { type: 'object', fields: {}, required: [] },
    result: RESULT_SCHEMA,
    domainRequired: false,
    destructive: false,
    label: 'Provisioning preflight',
  },
  'provisioning.plan': {
    params: { type: 'object', fields: {}, required: [] },
    result: PROVISION_RESULT_SCHEMA,
    domainRequired: false,
    destructive: false,
    label: 'Plan VPS provisioning',
  },
  'provisioning.bootstrap': {
    params: {
      type: 'object',
      fields: { confirm: { type: 'string', enum: ['bootstrap'] } },
      required: ['confirm'],
    },
    result: PROVISION_RESULT_SCHEMA,
    domainRequired: false,
    destructive: true,
    label: 'Bootstrap VPS and enroll agent',
  },
};
