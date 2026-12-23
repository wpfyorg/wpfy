// Typed, bounded contract shared by Worker feature modules.
// Mirrors src/wpfy/agent_contract.py. Only explicit schema fields survive.
export const MAX_RESULT_BYTES = 16_384;
export const CONFIRMATION_MAX = 300;
const DOMAIN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$/;
const IDENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ARCHIVE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const HOST = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;

function fail(path, message) { throw new Error(`${path}: ${message}`); }

function string(schema, value, path) {
  if (typeof value !== 'string') fail(path, 'must be a string');
  const minimum = schema.min ?? 0;
  const maximum = schema.max ?? 4096;
  if (value.length < minimum || value.length > maximum) fail(path, 'length out of range');
  if (schema.enum && !schema.enum.includes(value)) fail(path, 'not an allowed value');
  if (schema.pattern && !new RegExp(`^(?:${schema.pattern})$`).test(value)) fail(path, 'invalid format');
  const fmt = schema.format;
  if (fmt === 'domain' && (value.length > 253 || !DOMAIN.test(value))) fail(path, 'invalid domain');
  if (fmt === 'email' && (!EMAIL.test(value) || value.includes('..'))) fail(path, 'invalid email');
  if (fmt === 'identifier' && !IDENT.test(value)) fail(path, 'invalid identifier');
  if (fmt === 'archive' && (!ARCHIVE.test(value) || value === '.' || value === '..')) fail(path, 'invalid archive name');
  if (fmt === 'host' && (!HOST.test(value) || value.includes('..'))) fail(path, 'invalid host');
  for (const char of value) {
    const code = char.codePointAt(0);
    if (code < 0x20 && !(schema.multiline && (char === '\n' || char === '\t'))) fail(path, 'control characters are not allowed');
    if (code === 0x7f) fail(path, 'control characters are not allowed');
  }
}

export function validate(schema, value, path = 'value') {
  if (!schema || typeof schema !== 'object') fail(path, 'invalid schema');
  switch (schema.type) {
    case 'object': {
      if (value === null || typeof value !== 'object' || Array.isArray(value)) fail(path, 'must be an object');
      const fields = schema.fields ?? {};
      for (const key of Object.keys(value)) if (!Object.hasOwn(fields, key)) fail(path, `unexpected field ${key}`);
      for (const key of schema.required ?? []) if (!Object.hasOwn(value, key)) fail(path, `missing field ${key}`);
      for (const [key, item] of Object.entries(value)) validate(fields[key], item, `${path}.${key}`);
      return;
    }
    case 'array': {
      if (!Array.isArray(value)) fail(path, 'must be an array');
      if (value.length > (schema.max ?? 100)) fail(path, 'too many items');
      value.forEach((item, index) => validate(schema.items ?? { type: 'null' }, item, `${path}[${index}]`));
      return;
    }
    case 'string': string(schema, value, path); return;
    case 'integer':
      if (!Number.isInteger(value) || value < (schema.min ?? -(2 ** 31)) || value > (schema.max ?? 2 ** 31 - 1)) fail(path, 'must be a bounded integer');
      return;
    case 'number':
      if (typeof value !== 'number' || !Number.isFinite(value) || value < (schema.min ?? -(2 ** 31)) || value > (schema.max ?? 2 ** 31 - 1)) fail(path, 'must be a bounded number');
      return;
    case 'boolean':
      if (typeof value !== 'boolean') fail(path, 'must be a boolean');
      return;
    case 'null':
      if (value !== null) fail(path, 'must be null');
      return;
    default: fail(path, 'unknown schema type');
  }
}

export function validateResult(outcome, schema) {
  if (!outcome || typeof outcome !== 'object' || Array.isArray(outcome)) throw new Error('result must be an object');
  const keys = Object.keys(outcome);
  if (keys.some(key => !['ok', 'code', 'data'].includes(key)) || !Object.hasOwn(outcome, 'ok') || !Object.hasOwn(outcome, 'code')) {
    throw new Error('result envelope is invalid');
  }
  const codes = ['ok', 'failed', 'skipped', 'interrupted', 'expired', 'rejected'];
  if (typeof outcome.ok !== 'boolean' || !codes.includes(outcome.code) || outcome.ok !== (outcome.code === 'ok')) {
    throw new Error('result envelope is invalid');
  }
  if (Object.hasOwn(outcome, 'data')) {
    validate(schema, outcome.data, 'data');
    if (new TextEncoder().encode(JSON.stringify(outcome.data)).length > MAX_RESULT_BYTES) throw new Error('result data exceeds protocol limit');
  }
  return outcome;
}

export function actionConfirmation(action, domain) {
  return `${action}:${domain}`;
}

export function requireActionConfirmation(params, action, domain) {
  if (typeof domain !== 'string' || !domain || params.confirm !== actionConfirmation(action, domain)) {
    throw new Error(`params.confirm: must equal ${action}:<domain>`);
  }
}
