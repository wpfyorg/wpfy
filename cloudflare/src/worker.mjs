// The edge schedules typed jobs. Only the VPS agent may execute host operations.
import { validate, validateResult } from './contract.mjs';
import { OPERATIONS as FEATURE_OPERATIONS, usersFeature } from './features/index.mjs';
import { validatePhpParams } from './features/php.mjs';
import { validateSecurityParams } from './features/security.mjs';
import { validateSslParams } from './features/ssl.mjs';
import { validateWordpressParams } from './features/wordpress.mjs';
import { validateCacheParams } from './features/cache.mjs';
const encoder = new TextEncoder();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SECRET = /^[A-Za-z0-9_-]{43}$/;
const LEGACY_OPERATIONS = new Set(['site.health', 'site.start', 'site.stop', 'site.restart']);
const OPERATIONS = new Set([...LEGACY_OPERATIONS, ...Object.keys(FEATURE_OPERATIONS)]);
const EMPTY_SCHEMA = { type: 'object', fields: {}, required: [] };
const ROLES = new Set(['owner', 'admin', 'operator', 'viewer']);
const CODES = new Set(['ok', 'failed', 'skipped', 'interrupted', 'expired', 'rejected']);
const POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
function requireValue(condition, status = 400, message = 'Invalid request') {
  if (!condition) throw new HttpError(status, message);
}
function object(value, keys) {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value));
  requireValue(Object.keys(value).every(key => keys.includes(key)));
}
function domain(value) {
  return typeof value === 'string' && value.length <= 253 && value.includes('.') &&
    value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}
function json(value, status = 200) { return Response.json(value, { status }); }
function secure(response) {
  const result = new Response(response.body, response);
  result.headers.set('Cache-Control', 'no-store');
  result.headers.set('Content-Security-Policy', POLICY);
  result.headers.set('X-Content-Type-Options', 'nosniff');
  result.headers.set('Referrer-Policy', 'no-referrer');
  result.headers.set('Strict-Transport-Security', 'max-age=31536000');
  return result;
}
async function body(request) {
  requireValue(request.headers.get('content-type')?.split(';')[0].trim() === 'application/json', 415, 'JSON required');
  const reader = request.body?.getReader();
  requireValue(reader, 400);
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 65536) {
        await reader.cancel();
        throw new HttpError(413, 'Request too large');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    object(parsed, Object.keys(parsed ?? {}));
    return parsed;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, 'Invalid JSON');
  } finally { reader.releaseLock(); }
}
async function digest(value) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))))
    .map(byte => byte.toString(16).padStart(2, '0')).join('');
}
// Compare fixed-length hashes without stopping at the first different byte.
async function ownerLogin(request, password) {
  requireValue(typeof password === 'string' && /^[!-~]{24,256}$/.test(password),
    503, 'Set PANEL_PASSWORD to a random 24–256 character ASCII secret in Worker settings.');
  const header = request.headers.get('Authorization') ?? '';
  if (!header.startsWith('Basic ') || header.length > 400) return false;
  const [actual, expected] = await Promise.all([
    digest(header.slice(6)), digest(btoa('admin:' + password)),
  ]);
  let mismatch = 0;
  for (let i = 0; i < expected.length; i++) mismatch |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return mismatch === 0;
}

function secret() {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
function decode(value) {
  requireValue(/^[A-Za-z0-9_-]+$/.test(value), 401, 'Unauthorized');
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
}
function inventory(value) {
  object(value, ['wpfy_version', 'sites']);
  requireValue(typeof value.wpfy_version === 'string' && value.wpfy_version.length <= 32);
  requireValue(Array.isArray(value.sites) && value.sites.length <= 100);
  const seen = new Set();
  for (const site of value.sites) {
    object(site, ['domain', 'flavor', 'php_version']);
    requireValue(domain(site.domain) && !seen.has(site.domain));
    requireValue(typeof site.flavor === 'string' && /^[a-z0-9_-]{1,32}$/.test(site.flavor));
    requireValue(typeof site.php_version === 'string' && /^[a-zA-Z0-9._-]{0,16}$/.test(site.php_version));
    seen.add(site.domain);
  }
  return JSON.stringify(value);
}
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}
function outcome(value, operation) {
  if (LEGACY_OPERATIONS.has(operation)) {
    object(value, ['ok', 'code']);
    requireValue(typeof value.ok === 'boolean' && CODES.has(value.code));
    requireValue(value.ok === (value.code === 'ok'));
    return JSON.stringify({ ok: value.ok, code: value.code });
  }
  const spec = FEATURE_OPERATIONS[operation];
  requireValue(spec, 400);
  try {
    validateResult(value, spec.result);
  } catch {
    throw new HttpError(400, 'Invalid request');
  }
  const normalized = { ok: value.ok, code: value.code };
  if (Object.hasOwn(value, 'data')) normalized.data = value.data;
  return JSON.stringify(normalized);
}
const CONTENT_FIELDS = ['content', 'content_b64'];

function withoutContent(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  const copy = { ...value };
  for (const field of CONTENT_FIELDS) delete copy[field];
  return copy;
}

function splitOutcomeContent(operation, serialized) {
  if (operation !== 'files.manage') return { stored: serialized, content: null };
  const parsed = JSON.parse(serialized);
  const data = parsed.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return { stored: serialized, content: null };
  const content = {};
  for (const field of CONTENT_FIELDS) {
    if (Object.hasOwn(data, field)) content[field] = data[field];
  }
  if (!Object.keys(content).length) return { stored: serialized, content: null };
  return { stored: JSON.stringify({ ...parsed, data: withoutContent(data) }), content: JSON.stringify(content) };
}

function scrubParamsJson(operation, paramsJson) {
  if (operation !== 'files.manage' || !paramsJson) return paramsJson;
  let params;
  try { params = JSON.parse(paramsJson); } catch { return paramsJson; }
  if (!params || typeof params !== 'object' || Array.isArray(params)) return paramsJson;
  const scrubbed = withoutContent(params);
  if (Object.keys(scrubbed).length === Object.keys(params).length) return paramsJson;
  return JSON.stringify(scrubbed);
}

function publicJob(row, redact = false) {
  if (!row) return null;
  const { id, server_id, operation, domain, params_json, state, created_at, expires_at, actor, outcome_json } = row;
  let params = redact ? {} : (params_json ? JSON.parse(params_json) : {});
  if (!redact && operation === 'files.manage') params = withoutContent(params);
  let outcome = outcome_json ? JSON.parse(outcome_json) : null;
  if (redact && outcome) outcome = { ok: outcome.ok, code: outcome.code };
  else if (outcome && outcome.data && typeof outcome.data === 'object' && !Array.isArray(outcome.data)) {
    outcome = { ...outcome, data: withoutContent(outcome.data) };
  }
  return { id, server_id, operation, domain, params,
    state, created_at, expires_at, actor, outcome };
}

function operationParams(operation, params, domain) {
  const spec = FEATURE_OPERATIONS[operation];
  try {
    validate(spec ? spec.params : EMPTY_SCHEMA, params, 'params');
    if (operation === 'php.manage') validatePhpParams(params, domain);
    else if (operation === 'security.manage') validateSecurityParams(params, domain);
    else if (operation === 'ssl.manage') validateSslParams(params, domain);
    else if (operation === 'wordpress.manage') validateWordpressParams(params, domain);
    else if (operation === 'cache.manage') validateCacheParams(params, domain);
  } catch {
    throw new HttpError(400, 'Invalid request');
  }
  const invalid = () => { throw new HttpError(400, 'Invalid request'); };
  if (operation === 'sites.delete' && params.confirm !== domain) invalid();
  if (operation === 'backups.manage' && params.action === 'restore') {
    if (typeof params.archive !== 'string' || !params.archive || params.confirm !== params.archive) invalid();
  }
  if (operation === 'files.manage') {
    if (params.action === 'rename' && !Object.hasOwn(params, 'to_path')) invalid();
    if (params.action === 'write' && !Object.hasOwn(params, 'content')) invalid();
    if (params.action === 'read_chunk' && (!Object.hasOwn(params, 'offset') || !Object.hasOwn(params, 'length'))) invalid();
    if (params.action === 'write_chunk' && (!Object.hasOwn(params, 'offset') || !Object.hasOwn(params, 'content_b64'))) invalid();
    if (params.action === 'chmod' && !Object.hasOwn(params, 'mode')) invalid();
    if (params.action === 'delete' && (typeof params.path !== 'string' || !params.path || params.confirm !== params.path)) invalid();
  }
  if (operation === 'databases.manage') {
    const { action } = params;
    if ((action === 'create' || action === 'drop') && !Object.hasOwn(params, 'name')) invalid();
    if ((action === 'create_user' || action === 'drop_user') && !Object.hasOwn(params, 'user')) invalid();
    if (action === 'grant' && (!Object.hasOwn(params, 'user') || !Object.hasOwn(params, 'database'))) invalid();
    if (action === 'drop' && params.confirm !== params.name) invalid();
    if (action === 'drop_user' && params.confirm !== params.user) invalid();
  }
}

function isDestructive(operation, params) {
  if (operation === 'sites.delete') return true;
  if (operation === 'backups.manage') return params.action === 'restore';
  if (operation === 'files.manage') return params.action === 'delete';
  if (operation === 'databases.manage') return params.action === 'drop' || params.action === 'drop_user';
  return false;
}

export function createWorker({ fetcher = fetch, now = () => Math.floor(Date.now() / 1000) } = {}) {
  let keyCache = null;

  async function administrator(request, env) {
    requireValue(/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(env.ACCESS_TEAM_DOMAIN ?? '') &&
      /^[a-f0-9]{64}$/.test(env.ACCESS_AUD ?? '') &&
      typeof env.ADMIN_EMAILS === 'string' && env.ADMIN_EMAILS.trim().length > 0,
    503, 'Administrator authentication is not configured');
    const issuer = `https://${env.ACCESS_TEAM_DOMAIN}`;
    const jwt = request.headers.get('Cf-Access-Jwt-Assertion') ?? '';
    requireValue(jwt.length > 0 && jwt.length <= 8192, 401, 'Unauthorized');
    try {
      const parts = jwt.split('.');
      requireValue(parts.length === 3, 401, 'Unauthorized');
      const header = JSON.parse(new TextDecoder().decode(decode(parts[0])));
      const claims = JSON.parse(new TextDecoder().decode(decode(parts[1])));
      requireValue(header.alg === 'RS256' && typeof header.kid === 'string', 401, 'Unauthorized');
      requireValue(claims.iss === issuer && Array.isArray(claims.aud) && claims.aud.includes(env.ACCESS_AUD) &&
        Number.isInteger(claims.exp) && claims.exp > now() &&
        Number.isInteger(claims.iat) && claims.iat <= now() &&
        (claims.nbf === undefined || (Number.isInteger(claims.nbf) && claims.nbf <= now())) &&
        typeof claims.sub === 'string' && claims.sub.length > 0 &&
        typeof claims.email === 'string' && claims.email.length <= 254, 401, 'Unauthorized');
      if (!keyCache || keyCache.issuer !== issuer || keyCache.expires <= now()) {
        const response = await fetcher(`${issuer}/cdn-cgi/access/certs`, {
          redirect: 'error', signal: AbortSignal.timeout(5000),
        });
        requireValue(response.ok, 503, 'Authentication service unavailable');
        const keys = await response.json();
        requireValue(Array.isArray(keys.keys) && keys.keys.length <= 20, 503, 'Authentication service unavailable');
        keyCache = { issuer, expires: now() + 300, keys: keys.keys, imported: new Map() };
      }
      const jwk = keyCache.keys.find(key => key.kid === header.kid && key.kty === 'RSA');
      requireValue(jwk, 401, 'Unauthorized');
      let key = keyCache.imported.get(header.kid);
      if (!key) {
        key = await crypto.subtle.importKey('jwk', jwk,
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
        keyCache.imported.set(header.kid, key);
      }
      requireValue(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode(parts[2]),
        encoder.encode(`${parts[0]}.${parts[1]}`)), 401, 'Unauthorized');
      return claims.email.toLowerCase();
    } catch (error) {
      if (error instanceof HttpError) throw error;
      // Never return a JWT, key, upstream response or verification exception.
      throw new HttpError(401, 'Unauthorized');
    }
  }

  async function enrolledAgent(request, env) {
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(request.headers.get('Authorization') ?? '');
    requireValue(match, 401, 'Unauthorized');
    const server = await env.DB.prepare('SELECT id FROM servers WHERE credential_hash = ? AND revoked_at IS NULL')
      .bind(await digest(match[1])).first();
    requireValue(server, 401, 'Unauthorized');
    return server.id;
  }

  async function enroll(request, env) {
    const data = await body(request);
    object(data, ['version', 'server_id', 'enrollment_token', 'credential']);
    requireValue(data.version === 1 && UUID.test(data.server_id) &&
      typeof data.enrollment_token === 'string' && SECRET.test(data.enrollment_token) &&
      typeof data.credential === 'string' && SECRET.test(data.credential));
    const credentialHash = await digest(data.credential);
    const tokenHash = await digest(data.enrollment_token);
    await env.DB.prepare(`UPDATE servers SET credential_hash = ?, enrollment_hash = NULL
      WHERE id = ? AND credential_hash IS NULL AND enrollment_hash = ?
      AND enrollment_expires > ? AND revoked_at IS NULL`)
      .bind(credentialHash, data.server_id, tokenHash, now()).run();
    const server = await env.DB.prepare('SELECT id FROM servers WHERE id = ? AND credential_hash = ? AND revoked_at IS NULL')
      .bind(data.server_id, credentialHash).first();
    requireValue(server, 401, 'Unauthorized');
    return json({ version: 1, enrolled: true });
  }

  async function poll(request, env) {
    const id = await enrolledAgent(request, env);
    const data = await body(request);
    object(data, ['version', 'inventory', 'result']);
    requireValue(data.version === 1 && Object.hasOwn(data, 'result'));
    const snapshot = inventory(data.inventory);
    const statements = [];
    if (data.result !== null) {
      object(data.result, ['job_id', 'outcome']);
      requireValue(UUID.test(data.result.job_id));
      const rawOutcome = data.result.outcome;
      object(rawOutcome, ['ok', 'code', 'data']);
      requireValue(typeof rawOutcome.ok === 'boolean' && CODES.has(rawOutcome.code) &&
        rawOutcome.ok === (rawOutcome.code === 'ok'));
      requireValue(!Object.hasOwn(rawOutcome, 'data') ||
        (rawOutcome.data !== null && typeof rawOutcome.data === 'object' && !Array.isArray(rawOutcome.data)));
      const previous = await env.DB.prepare(`SELECT state, outcome_json, outcome_digest, params_json, operation
        FROM jobs WHERE id = ? AND server_id = ?`)
        .bind(data.result.job_id, id).first();
      requireValue(previous, 409, 'Result does not match a dispatched job');
      const serialized = outcome(data.result.outcome, previous.operation);
      const serializedDigest = await digest(serialized);
      const sameCompleted = previous.state === 'completed' &&
        (previous.outcome_digest ? previous.outcome_digest === serializedDigest : previous.outcome_json === serialized);
      requireValue(previous.state === 'dispatched' || sameCompleted, 409, 'Result does not match a dispatched job');
      if (data.result.outcome.code === 'interrupted') {
        statements.push(env.DB.prepare(`UPDATE servers SET reconciliation_job_id = ?
          WHERE id = ? AND revoked_at IS NULL AND EXISTS
          (SELECT 1 FROM jobs WHERE id = ? AND server_id = ? AND state = 'dispatched')`)
          .bind(data.result.job_id, id, data.result.job_id, id));
      }
      const { stored, content } = splitOutcomeContent(previous.operation, serialized);
      const storedParams = scrubParamsJson(previous.operation, previous.params_json);
      statements.push(env.DB.prepare(`UPDATE jobs SET state = 'completed', outcome_json = ?, outcome_content_json = ?,
        outcome_digest = ?, params_json = ?, completed_at = ?
        WHERE id = ? AND server_id = ? AND state = 'dispatched'
        AND EXISTS (SELECT 1 FROM servers WHERE id = ? AND revoked_at IS NULL)`)
        .bind(stored, content, serializedDigest, storedParams, now(), data.result.job_id, id, id));
    }
    statements.push(
      env.DB.prepare('UPDATE servers SET last_seen = ?, inventory_json = ? WHERE id = ? AND revoked_at IS NULL')
        .bind(now(), snapshot, id),
      env.DB.prepare("UPDATE jobs SET state = 'expired' WHERE server_id = ? AND state = 'queued' AND expires_at <= ?")
        .bind(id, now()),
      env.DB.prepare(`UPDATE jobs SET state = 'dispatched' WHERE id = (
        SELECT id FROM jobs WHERE server_id = ? AND state = 'queued' AND expires_at > ? ORDER BY sequence LIMIT 1)
        AND NOT EXISTS (SELECT 1 FROM jobs WHERE server_id = ? AND state = 'dispatched')
        AND EXISTS (SELECT 1 FROM servers WHERE id = ? AND revoked_at IS NULL AND reconciliation_job_id IS NULL)`)
        .bind(id, now(), id, id),
      env.DB.prepare("SELECT id, server_id, operation, domain, expires_at, params_json FROM jobs WHERE server_id = ? AND state = 'dispatched'")
        .bind(id),
      env.DB.prepare('SELECT id FROM servers WHERE id = ? AND revoked_at IS NULL').bind(id),
    );
    const results = await env.DB.batch(statements);
    requireValue(results.at(-1).results.length === 1, 401, 'Unauthorized');
    const row = results.at(-2).results[0] ?? null;
    let job = null;
    if (row) {
      job = { id: row.id, server_id: row.server_id, operation: row.operation, domain: row.domain, expires_at: row.expires_at };
      if (!LEGACY_OPERATIONS.has(row.operation) || (row.params_json && row.params_json !== '{}')) {
        job.params = row.params_json ? JSON.parse(row.params_json) : {};
      }
    }
    return json({ version: 1, poll_interval: 60, job });
  }

  async function adminRoute(request, env, url, actor, permission) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      requireValue(request.headers.get('Origin') === url.origin, 403, 'Same-origin request required');
    }
    const role = permission.role;
    const serverAllowed = id => !Array.isArray(permission.servers) || permission.servers.includes(id);
    if (role === 'viewer' && request.method !== 'GET' && request.method !== 'HEAD') {
      throw new HttpError(403, 'Forbidden');
    }
    if (role === 'operator' && !(request.method === 'GET' || request.method === 'HEAD' ||
        (request.method === 'POST' && /^\/api\/servers\/[^/]+\/jobs$/.test(url.pathname)))) {
      throw new HttpError(403, 'Forbidden');
    }
    if (url.pathname === '/api/servers' && request.method === 'GET') {
      const { results } = await env.DB.prepare(`SELECT id, name, created_at, last_seen, revoked_at, reconciliation_job_id,
        credential_hash IS NOT NULL AS enrolled, inventory_json FROM servers ORDER BY created_at DESC, id LIMIT 100`).all();
      return json({ servers: results.filter(server => serverAllowed(server.id))
        .map(({ inventory_json, enrolled, ...server }) => ({
          ...server, enrolled: Boolean(enrolled), inventory: inventory_json ? JSON.parse(inventory_json) : null,
        })) });
    }
    if (url.pathname === '/api/servers' && request.method === 'POST') {
      requireValue((role === 'owner' || role === 'admin') && permission.servers === null, 403, 'Forbidden');
      const data = await body(request);
      object(data, ['name']);
      requireValue(typeof data.name === 'string' && data.name.trim().length > 0 && data.name.length <= 80 &&
        !/[\u0000-\u001f\u007f]/.test(data.name));
      const id = crypto.randomUUID();
      const token = secret();
      const result = await env.DB.prepare(`INSERT INTO servers
        (id, name, created_at, created_by, enrollment_hash, enrollment_expires)
        SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM servers) < 100
        AND (SELECT COUNT(*) FROM servers WHERE revoked_at IS NULL) < 10 RETURNING id`)
        .bind(id, data.name.trim(), now(), actor, await digest(token), now() + 600).first();
      requireValue(result, 409, 'Server limit reached');
      return json({ server: { id, name: data.name.trim() }, enrollment_token: token, expires_at: now() + 600 }, 201);
    }
    const chunkMatch = /^\/api\/servers\/([^/]+)\/jobs\/([^/]+)\/chunk$/.exec(url.pathname);
    if (chunkMatch) {
      requireValue(request.method === 'GET' || request.method === 'HEAD', 405, 'Method not allowed');
      const [, id, jobId] = chunkMatch;
      requireValue(UUID.test(id) && UUID.test(jobId), 404, 'Not found');
      requireValue(serverAllowed(id), 403, 'Forbidden');
      requireValue(role !== 'viewer', 403, 'Forbidden');
      const row = await env.DB.prepare(`SELECT id, operation, state, outcome_content_json FROM jobs
        WHERE id = ? AND server_id = ?`).bind(jobId, id).first();
      requireValue(row && row.operation === 'files.manage' && row.outcome_content_json, 404, 'Not found');
      const content = JSON.parse(row.outcome_content_json);
      const updated = await env.DB.prepare(`UPDATE jobs SET outcome_content_json = NULL
        WHERE id = ? AND server_id = ? AND outcome_content_json = ?`)
        .bind(jobId, id, row.outcome_content_json).run();
      requireValue(updated.meta?.changes === 1, 409, 'Content already retrieved');
      return json({ job_id: jobId, ...content });
    }
    const match = /^\/api\/servers\/([^/]+)\/(jobs|revoke|reconcile)$/.exec(url.pathname);
    if (match) {
      const [, id, action] = match;
      requireValue(UUID.test(id), 404, 'Not found');
      requireValue(serverAllowed(id), 403, 'Forbidden');
      const server = await env.DB.prepare('SELECT id, credential_hash, revoked_at, inventory_json, reconciliation_job_id FROM servers WHERE id = ?')
        .bind(id).first();
      requireValue(server, 404, 'Not found');
      if ((action === 'reconcile' || action === 'revoke') && request.method === 'POST') {
        requireValue(role === 'owner' || role === 'admin', 403, 'Forbidden');
      }
      if (action === 'reconcile' && request.method === 'POST') {
        const data = await body(request);
        object(data, ['job_id', 'confirmation']);
        requireValue(UUID.test(data.job_id) && data.confirmation === `reconcile ${id}`);
        requireValue(server.revoked_at === null && server.reconciliation_job_id === data.job_id,
          409, 'Server does not have this interrupted job');
        const results = await env.DB.batch([
          env.DB.prepare(`UPDATE jobs SET reconciled_at = ?, reconciled_by = ? WHERE id = ? AND server_id = ?
            AND EXISTS (SELECT 1 FROM servers WHERE id = ? AND reconciliation_job_id = ? AND revoked_at IS NULL)`)
            .bind(now(), actor, data.job_id, id, id, data.job_id),
          env.DB.prepare(`UPDATE servers SET reconciliation_job_id = NULL
            WHERE id = ? AND reconciliation_job_id = ? AND revoked_at IS NULL RETURNING id`)
            .bind(id, data.job_id),
        ]);
        requireValue(results[1].results.length === 1, 409, 'Reconciliation state changed');
        return json({ ok: true });
      }
      if (action === 'revoke' && request.method === 'POST') {
        object(await body(request), []);
        await env.DB.batch([
          env.DB.prepare(`UPDATE servers SET revoked_at = COALESCE(revoked_at, ?),
            revoked_by = COALESCE(revoked_by, ?), enrollment_hash = NULL, credential_hash = NULL WHERE id = ?`)
            .bind(now(), actor, id),
          env.DB.prepare("UPDATE jobs SET state = 'cancelled' WHERE server_id = ? AND state = 'queued'").bind(id),
        ]);
        return json({ ok: true });
      }
      if (action === 'jobs' && request.method === 'GET') {
        const { results } = await env.DB.prepare('SELECT * FROM jobs WHERE server_id = ? ORDER BY sequence DESC LIMIT 50')
          .bind(id).all();
        const redact = role === 'viewer';
        return json({ jobs: results.map(row => publicJob(row, redact)) });
      }
      if (action === 'jobs' && request.method === 'POST') {
        requireValue(server.revoked_at === null && server.credential_hash !== null, 409, 'Server is not enrolled or is revoked');
        requireValue(server.reconciliation_job_id === null, 409, 'Inspect local runtime and reconcile the interrupted operation first');
        const data = await body(request);
        object(data, ['operation', 'domain', 'request_id', 'params']);
        requireValue(OPERATIONS.has(data.operation) && UUID.test(data.request_id));
        const spec = FEATURE_OPERATIONS[data.operation];
        const domainRequired = spec ? spec.domainRequired !== false : true;
        if (domainRequired) requireValue(domain(data.domain), 400);
        else requireValue(data.domain === '', 400);
        const params = Object.hasOwn(data, 'params') ? data.params : {};
        operationParams(data.operation, params, data.domain);
        if (isDestructive(data.operation, params) && role !== 'owner' && role !== 'admin') {
          throw new HttpError(403, 'Forbidden');
        }
        const serializedParams = canonical(params);
        const paramsDigest = await digest(serializedParams);
        const snapshot = server.inventory_json ? JSON.parse(server.inventory_json) : null;
        if (domainRequired && data.operation !== 'sites.create') {
          requireValue(snapshot?.sites.some(site => site.domain === data.domain), 400, 'Unknown managed site');
        }
        const existing = await env.DB.prepare('SELECT * FROM jobs WHERE server_id = ? AND request_id = ?')
          .bind(id, data.request_id).first();
        if (existing) {
          const sameParams = existing.params_digest
            ? existing.params_digest === paramsDigest
            : (existing.params_json ?? '{}') === serializedParams;
          requireValue(existing.operation === data.operation && existing.domain === data.domain && sameParams,
            409, 'Request ID already used');
          return json({ job: publicJob(existing) });
        }
        const jobId = crypto.randomUUID();
        // One statement fences revocation, queue size, and concurrent duplicate submissions.
        const inserted = await env.DB.prepare(`INSERT INTO jobs
          (id, server_id, request_id, operation, domain, params_json, params_digest, state, created_at, expires_at, actor)
          SELECT ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?
          WHERE EXISTS (SELECT 1 FROM servers WHERE id = ? AND revoked_at IS NULL AND credential_hash IS NOT NULL
            AND reconciliation_job_id IS NULL)
          AND (SELECT COUNT(*) FROM jobs WHERE server_id = ? AND state IN ('queued', 'dispatched')) < 50
          ON CONFLICT(server_id, request_id) DO NOTHING RETURNING *`)
          .bind(jobId, id, data.request_id, data.operation, data.domain, serializedParams, paramsDigest, now(), now() + 600, actor, id, id).first();
        if (inserted) return json({ job: publicJob(inserted) }, 201);
        const retry = await env.DB.prepare('SELECT * FROM jobs WHERE server_id = ? AND request_id = ?')
          .bind(id, data.request_id).first();
        const retrySame = retry && (retry.params_digest
          ? retry.params_digest === paramsDigest
          : (retry.params_json ?? '{}') === serializedParams);
        requireValue(retry && retry.operation === data.operation && retry.domain === data.domain && retrySame,
          409, 'Queue unavailable or request ID already used');
        return json({ job: publicJob(retry) });
      }
    }
    if (url.pathname.startsWith('/api/')) throw new HttpError(404, 'Not found');
    requireValue(request.method === 'GET' || request.method === 'HEAD', 405, 'Method not allowed');
    return env.ASSETS.fetch(request);
  }

  return {
    async scheduled(_controller, env) {
      // Hourly, bounded cleanup; never forget an operation with an unknown result.
      const statements = [
        env.DB.prepare("UPDATE jobs SET state = 'expired' WHERE state = 'queued' AND expires_at <= ?").bind(now()),
        env.DB.prepare(`DELETE FROM jobs WHERE sequence IN (SELECT sequence FROM jobs
          WHERE state IN ('completed', 'expired', 'cancelled') AND created_at < ?
          AND id NOT IN (SELECT reconciliation_job_id FROM servers WHERE reconciliation_job_id IS NOT NULL) LIMIT 1000)`)
          .bind(now() - 30 * 86400),
        env.DB.prepare(`UPDATE jobs SET outcome_content_json = NULL
          WHERE outcome_content_json IS NOT NULL AND state IN ('completed', 'expired', 'cancelled')
          AND completed_at IS NOT NULL AND completed_at < ?`).bind(now() - 3600),
      ];
      const { results } = await env.DB.prepare(`SELECT sequence, params_json FROM jobs
        WHERE state IN ('completed', 'expired', 'cancelled') AND params_json LIKE '%"content%' LIMIT 100`).all();
      for (const row of results) {
        let parsed;
        try { parsed = JSON.parse(row.params_json); } catch { continue; }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
        const scrubbed = withoutContent(parsed);
        if (Object.keys(scrubbed).length === Object.keys(parsed).length) continue;
        statements.push(env.DB.prepare('UPDATE jobs SET params_json = ? WHERE sequence = ?')
          .bind(JSON.stringify(scrubbed), row.sequence));
      }
      await env.DB.batch(statements);
    },
    async fetch(request, env) {
      try {
        const url = new URL(request.url);
        requireValue(url.protocol === 'https:', 426, 'HTTPS required');
        requireValue(!url.search, 400, 'Query parameters are not supported');
        if (url.pathname === '/agent/enroll' && request.method === 'POST') return secure(await enroll(request, env));
        if (url.pathname === '/agent/poll' && request.method === 'POST') return secure(await poll(request, env));
        // Even a partially configured Access deployment must never fall back to a password.
        if (!env.ACCESS_TEAM_DOMAIN && !env.ACCESS_AUD && !env.ADMIN_EMAILS && env.PANEL_PASSWORD !== undefined) {
          if (!await ownerLogin(request, env.PANEL_PASSWORD)) {
            return secure(new Response('Sign in as admin with your Worker secret.', {
              status: 401, headers: { 'WWW-Authenticate': 'Basic realm="WPFY"' },
            }));
          }
          if (url.pathname === '/api/users' || url.pathname.startsWith('/api/users/')) {
            requireValue(request.method === 'GET' && url.pathname === '/api/users', 403, 'Cloudflare Access required');
            return secure(json({ singleOwner: true }));
          }
          return secure(await adminRoute(request, env, url, 'admin', { role: 'owner', servers: null }));
        }
        const actor = await administrator(request, env);
        let permission;
        try {
          if (typeof usersFeature.permissionFor === 'function') {
            permission = await usersFeature.permissionFor(env, actor);
          } else {
            const admins = new Set(env.ADMIN_EMAILS.split(',').map(email => email.trim().toLowerCase()).filter(Boolean));
            permission = admins.has(actor) ? { role: 'owner', servers: null } : null;
          }
        } catch {
          throw new HttpError(503, 'Control plane unavailable; retry later');
        }
        requireValue(permission && ROLES.has(permission.role), 401, 'Unauthorized');
        if (url.pathname === '/api/users' || url.pathname.startsWith('/api/users/')) {
          if (request.method !== 'GET' && request.method !== 'HEAD') {
            requireValue(request.headers.get('Origin') === url.origin, 403, 'Same-origin request required');
          }
          if (typeof usersFeature.handleAdminRoute === 'function') {
            const response = await usersFeature.handleAdminRoute({ request, env, url, actor, permission,
              body, json, object, requireValue, HttpError, now });
            if (response) return secure(response);
          }
          throw new HttpError(404, 'Not found');
        }
        return secure(await adminRoute(request, env, url, actor, permission));
      } catch (error) {
        if (error instanceof HttpError) return secure(json({ error: error.message }, error.status));
        // Includes unavailable D1 / exceeded quotas. No exception details leave the Worker.
        return secure(json({ error: 'Control plane unavailable; retry later' }, 503));
      }
    },
  };
}

export default createWorker();
