// Feature contract: delete one registered WPFY site.
export const OPERATIONS = {
  'sites.delete': {
    params: {
      type: 'object',
      fields: {
        confirm: { type: 'string', max: 253 },
        skip_backup: { type: 'boolean' },
      },
      required: ['confirm'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { type: 'string', format: 'domain', max: 253 },
        removed: { type: 'boolean' },
        backup: {
          type: 'string',
          max: 40,
          enum: ['completed', 'skipped', 'failed'],
        },
      },
      required: ['domain', 'removed', 'backup'],
    },
    domainRequired: true,
    destructive: true,
    label: 'Delete site',
  },
};
