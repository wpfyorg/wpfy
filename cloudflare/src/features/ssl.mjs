// Feature contract: ssl.manage (status, preflight, renew).
import { CONFIRMATION_MAX, requireActionConfirmation, validate } from '../contract.mjs';
const ACTION_SCHEMA = { type: 'string', enum: ['status', 'preflight', 'renew'] };

export const OPERATIONS = {
  'ssl.manage': {
    params: {
      type: 'object',
      fields: {
        action: ACTION_SCHEMA,
        confirm: { type: 'string', max: CONFIRMATION_MAX },
      },
      required: ['action'],
    },
    result: {
      type: 'object',
      fields: {
        domain: { type: 'string', min: 1, max: 253 },
        action: ACTION_SCHEMA,
        status: { type: 'string', min: 1, max: 40 },
        passed: { type: 'boolean' },
        days_remaining: { type: 'integer', min: -1, max: 3650 },
        message: { type: 'string', min: 0, max: 300 },
      },
      required: ['domain', 'action', 'status', 'passed', 'days_remaining', 'message'],
    },
    domainRequired: true,
    destructive: false,
    label: 'SSL management',
  },
};

export function validateSslParams(params, domain) {
  validate(OPERATIONS['ssl.manage'].params, params, 'params');
  if (params.action === 'renew') requireActionConfirmation(params, 'renew', domain);
  return params;
}
