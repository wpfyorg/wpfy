// Feature contract: bounded site file manager operations.
import { validate } from '../contract.mjs';

export const ACTIONS = ['list', 'read', 'write', 'read_chunk', 'write_chunk', 'mkdir', 'rename', 'delete', 'chmod'];
export const MAX_PATH = 512;
export const MAX_CONTENT = 65536;
export const MAX_ENTRIES = 200;
export const MAX_MESSAGE = 200;
export const MAX_SIZE = 10 ** 15;
export const MAX_CHUNK_BYTES = 8192;
export const MAX_CHUNK_B64 = Math.ceil(MAX_CHUNK_BYTES / 3) * 4;
export const MAX_CHUNKED_FILE_BYTES = 1024 * 1024;
export const VERSION_PATTERN = '^[a-f0-9]{64}$';
export const BASE64_PATTERN = '^[A-Za-z0-9+/]*={0,2}$';

export const PARAMS_SCHEMA = {
  type: 'object',
  fields: {
    action: { type: 'string', enum: [...ACTIONS] },
    path: { type: 'string', max: MAX_PATH },
    to_path: { type: 'string', max: MAX_PATH },
    content: { type: 'string', max: MAX_CONTENT, multiline: true },
    content_b64: { type: 'string', max: MAX_CHUNK_B64, pattern: BASE64_PATTERN },
    offset: { type: 'integer', min: 0, max: MAX_CHUNKED_FILE_BYTES },
    length: { type: 'integer', min: 1, max: MAX_CHUNK_BYTES },
    expected_size: { type: 'integer', min: 0, max: MAX_CHUNKED_FILE_BYTES },
    expected_version: { type: 'string', max: 64, pattern: VERSION_PATTERN },
    truncate: { type: 'boolean' },
    final: { type: 'boolean' },
    mode: { type: 'string', pattern: '^[0-7]{3,4}$' },
    confirm: { type: 'string', max: MAX_PATH },
  },
  required: ['action', 'path'],
};

export const RESULT_SCHEMA = {
  type: 'object',
  fields: {
    domain: { type: 'string', max: 253, format: 'domain' },
    action: { type: 'string', enum: [...ACTIONS] },
    path: { type: 'string', max: MAX_PATH },
    entries: {
      type: 'array',
      max: MAX_ENTRIES,
      items: {
        type: 'object',
        fields: {
          name: { type: 'string', max: 255 },
          type: { type: 'string', max: 16 },
          size: { type: 'integer', min: 0, max: MAX_SIZE },
        },
        required: ['name', 'type', 'size'],
      },
    },
    content: { type: 'string', max: MAX_CONTENT, multiline: true },
    content_b64: { type: 'string', max: MAX_CHUNK_B64, pattern: BASE64_PATTERN },
    offset: { type: 'integer', min: 0, max: MAX_SIZE },
    length: { type: 'integer', min: 0, max: MAX_CHUNK_BYTES },
    written: { type: 'integer', min: 0, max: MAX_CHUNK_BYTES },
    size: { type: 'integer', min: 0, max: MAX_SIZE },
    version: { type: 'string', max: 64, pattern: VERSION_PATTERN },
    next_offset: { type: 'integer', min: 0, max: MAX_SIZE },
    eof: { type: 'boolean' },
    complete: { type: 'boolean' },
    message: { type: 'string', max: MAX_MESSAGE },
  },
  required: ['domain', 'action', 'path'],
};

export const OPERATIONS = {
  'files.manage': {
    params: PARAMS_SCHEMA,
    result: RESULT_SCHEMA,
    domainRequired: true,
    // Delete is destructive only for action=delete; confirm must equal path.
    destructive: false,
    label: 'Manage site files',
  },
};

export function decodeChunkBase64(value) {
  if (typeof value !== 'string') throw new Error('params.content_b64: must be a string');
  if (!new RegExp(`^(?:${BASE64_PATTERN})$`).test(value)) throw new Error('params.content_b64: invalid format');
  let raw;
  try {
    raw = atob(value);
  } catch {
    throw new Error('params.content_b64: invalid base64');
  }
  if (btoa(raw) !== value) throw new Error('params.content_b64: invalid base64');
  if (raw.length > MAX_CHUNK_BYTES) throw new Error('params.content_b64: chunk exceeds limit');
  return raw;
}

export function validateFilesParams(params) {
  validate(PARAMS_SCHEMA, params, 'params');
  if (params.action === 'rename' && !Object.hasOwn(params, 'to_path')) throw new Error('params.to_path: required for rename');
  if (params.action === 'write' && !Object.hasOwn(params, 'content')) throw new Error('params.content: required for write');
  if (params.action === 'read_chunk') {
    if (!Object.hasOwn(params, 'offset') || !Object.hasOwn(params, 'length')) throw new Error('params.offset/length: required for read_chunk');
  }
  if (params.action === 'write_chunk') {
    if (!Object.hasOwn(params, 'offset') || !Object.hasOwn(params, 'content_b64')) throw new Error('params.offset/content_b64: required for write_chunk');
    decodeChunkBase64(params.content_b64);
  }
  if (params.action === 'chmod' && !Object.hasOwn(params, 'mode')) throw new Error('params.mode: required for chmod');
  if (params.action === 'delete') {
    if (!Object.hasOwn(params, 'confirm') || params.confirm !== params.path) {
      throw new Error('params.confirm: must equal path for delete');
    }
  }
  return params;
}
