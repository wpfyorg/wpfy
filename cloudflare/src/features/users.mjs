// Feature contract: users. Dashboard RBAC is cloud-only; no agent operations.
export const OPERATIONS = {};

export const ROLES = ['owner', 'admin', 'operator', 'viewer'];
const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_SERVERS = 100;

export function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

export function isValidEmail(value) {
  const email = normalizeEmail(value);
  return email.length <= 254 && EMAIL.test(email) && !email.includes('..');
}

function adminEmails(env) {
  if (typeof env?.ADMIN_EMAILS !== 'string') return new Set();
  return new Set(env.ADMIN_EMAILS.split(',').map(email => normalizeEmail(email)).filter(Boolean));
}

export function isEnvAdmin(env, email) {
  const normalized = normalizeEmail(email);
  return normalized.length > 0 && adminEmails(env).has(normalized);
}

function parseServerIds(raw) {
  try {
    const parsed = JSON.parse(raw ?? '[]');
    return Array.isArray(parsed) ? parsed.filter(id => typeof id === 'string' && UUID.test(id)) : [];
  } catch {
    return [];
  }
}

function publicUser(row) {
  return {
    email: row.email,
    role: row.role,
    server_ids: parseServerIds(row.server_ids_json),
    created_at: row.created_at,
    created_by: row.created_by,
    updated_at: row.updated_at,
  };
}

// Pure input validation: returns a normalized value or a sanitized error message.
export function validateUserInput(input, { emailRequired = true } = {}) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'Invalid request body' };
  }
  let email;
  if (emailRequired) {
    if (!Object.hasOwn(input, 'email') || !isValidEmail(input.email)) {
      return { ok: false, error: 'Invalid email address' };
    }
    email = normalizeEmail(input.email);
  }
  if (typeof input.role !== 'string' || !ROLES.includes(input.role)) {
    return { ok: false, error: 'Invalid role' };
  }
  if (!Array.isArray(input.server_ids) || input.server_ids.length > MAX_SERVERS) {
    return { ok: false, error: `server_ids must be an array of at most ${MAX_SERVERS} server IDs` };
  }
  const serverIds = [];
  const seen = new Set();
  for (const value of input.server_ids) {
    if (typeof value !== 'string') return { ok: false, error: 'Invalid server ID' };
    const id = value.toLowerCase();
    if (!UUID.test(id)) return { ok: false, error: 'Invalid server ID' };
    if (!seen.has(id)) {
      seen.add(id);
      serverIds.push(id);
    }
  }
  return {
    ok: true,
    value: emailRequired ? { email, role: input.role, server_ids: serverIds } : { role: input.role, server_ids: serverIds },
  };
}

export async function permissionFor(env, actor) {
  const email = normalizeEmail(actor);
  if (!email) return null;
  if (adminEmails(env).has(email)) return { role: 'owner', servers: null };
  if (!env?.DB) return null;
  const row = await env.DB.prepare('SELECT email, role, server_ids_json FROM dashboard_users WHERE email = ?')
    .bind(email).first();
  if (!row || !ROLES.includes(row.role)) return null;
  return { role: row.role, servers: parseServerIds(row.server_ids_json) };
}

async function requireOwner(ctx) {
  const permission = await permissionFor(ctx.env, ctx.actor);
  ctx.requireValue(permission !== null && permission.role === 'owner', 403, 'Owner role required');
  return permission;
}

async function requireViewer(ctx) {
  const permission = await permissionFor(ctx.env, ctx.actor);
  ctx.requireValue(permission !== null && (permission.role === 'owner' || permission.role === 'admin'), 403, 'Administrator role required');
  return permission;
}

function scopeContains(permission, serverIds) {
  if (!Array.isArray(permission.servers)) return true;
  const allowed = new Set(permission.servers);
  return serverIds.every(id => allowed.has(id));
}

async function requireExistingServers(env, serverIds, requireValue) {
  if (!serverIds.length) return;
  const placeholders = serverIds.map(() => '?').join(', ');
  const { results } = await env.DB.prepare(`SELECT id FROM servers WHERE id IN (${placeholders})`)
    .bind(...serverIds).all();
  const found = new Set(results.map(row => row.id));
  requireValue(found.size === serverIds.length, 400, 'Unknown server');
}

function timestampFor(ctx) {
  const value = typeof ctx.now === 'function' ? ctx.now() : ctx.now;
  return Number.isInteger(value) ? value : Math.floor(Date.now() / 1000);
}

function actorEmail(ctx) {
  return normalizeEmail(ctx.actor) || String(ctx.actor ?? '');
}

export async function handleAdminRoute(ctx) {
  const { request, env, url } = ctx;
  const pathname = url.pathname;
  if (pathname !== '/api/users' && !/^\/api\/users\/[^/]+$/.test(pathname)) return null;

  const method = request.method;
  if (method !== 'GET' && method !== 'HEAD') {
    ctx.requireValue(request.headers.get('Origin') === url.origin, 403, 'Same-origin request required');
  }
  if (pathname === '/api/users') {
    if (method === 'GET') {
      const permission = await requireViewer(ctx);
      const { results } = await env.DB.prepare(`SELECT email, role, server_ids_json, created_at, created_by, updated_at
        FROM dashboard_users ORDER BY email LIMIT 500`).all();
      return ctx.json({
        users: results
          .filter(row => scopeContains(permission, parseServerIds(row.server_ids_json)))
          .map(publicUser),
      });
    }
    if (method === 'POST') {
      const permission = await requireOwner(ctx);
      const data = await ctx.body(request);
      ctx.object(data, ['email', 'role', 'server_ids']);
      const checked = validateUserInput(data, { emailRequired: true });
      ctx.requireValue(checked.ok, 400, checked.error);
      const { email, role, server_ids } = checked.value;
      ctx.requireValue(!isEnvAdmin(env, email), 409, 'User is managed by ADMIN_EMAILS');
      ctx.requireValue(scopeContains(permission, server_ids), 403, 'Server scope exceeds your permissions');
      await requireExistingServers(env, server_ids, ctx.requireValue);
      const now = timestampFor(ctx);
      const inserted = await env.DB.prepare(`INSERT INTO dashboard_users
        (email, role, server_ids_json, created_at, created_by, updated_at)
        SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM dashboard_users WHERE email = ?)
        RETURNING email, role, server_ids_json, created_at, created_by, updated_at`)
        .bind(email, role, JSON.stringify(server_ids), now, actorEmail(ctx), now, email).first();
      ctx.requireValue(inserted, 409, 'User already exists');
      return ctx.json({ user: publicUser(inserted) }, 201);
    }
    throw new ctx.HttpError(405, 'Method not allowed');
  }

  const match = /^\/api\/users\/([^/]+)$/.exec(pathname);
  let raw;
  try {
    raw = decodeURIComponent(match[1]);
  } catch {
    throw new ctx.HttpError(400, 'Invalid email address');
  }
  const email = normalizeEmail(raw);

  if (method === 'PUT') {
    const permission = await requireOwner(ctx);
    ctx.requireValue(isValidEmail(email), 400, 'Invalid email address');
    ctx.requireValue(!isEnvAdmin(env, email), 409, 'User is managed by ADMIN_EMAILS');
    const data = await ctx.body(request);
    ctx.object(data, ['role', 'server_ids']);
    const checked = validateUserInput(data, { emailRequired: false });
    ctx.requireValue(checked.ok, 400, checked.error);
    const { role, server_ids } = checked.value;
    const existing = await env.DB.prepare('SELECT email, role, server_ids_json FROM dashboard_users WHERE email = ?')
      .bind(email).first();
    ctx.requireValue(existing, 404, 'User not found');
    ctx.requireValue(scopeContains(permission, parseServerIds(existing.server_ids_json)), 403, 'Server scope exceeds your permissions');
    ctx.requireValue(scopeContains(permission, server_ids), 403, 'Server scope exceeds your permissions');
    await requireExistingServers(env, server_ids, ctx.requireValue);
    // Fence the last-owner check into the write so concurrent demotions cannot remove every owner.
    const updated = await env.DB.prepare(`UPDATE dashboard_users
      SET role = ?, server_ids_json = ?, updated_at = ?
      WHERE email = ? AND (role != 'owner' OR ? = 'owner'
        OR (SELECT COUNT(*) FROM dashboard_users WHERE role = 'owner') > 1)
      RETURNING email, role, server_ids_json, created_at, created_by, updated_at`)
      .bind(role, JSON.stringify(server_ids), timestampFor(ctx), email, role).first();
    if (!updated) {
      ctx.requireValue(!(existing.role === 'owner' && role !== 'owner'), 409, 'Cannot remove the last owner');
      ctx.requireValue(false, 404, 'User not found');
    }
    return ctx.json({ user: publicUser(updated) });
  }

  if (method === 'DELETE') {
    const permission = await requireOwner(ctx);
    ctx.requireValue(isValidEmail(email), 400, 'Invalid email address');
    ctx.requireValue(!isEnvAdmin(env, email), 409, 'User is managed by ADMIN_EMAILS');
    const existing = await env.DB.prepare('SELECT email, role, server_ids_json FROM dashboard_users WHERE email = ?')
      .bind(email).first();
    ctx.requireValue(existing, 404, 'User not found');
    ctx.requireValue(scopeContains(permission, parseServerIds(existing.server_ids_json)), 403, 'Server scope exceeds your permissions');
    ctx.requireValue(email !== actorEmail(ctx), 409, 'Cannot remove your own account');
    const deleted = await env.DB.prepare(`DELETE FROM dashboard_users
      WHERE email = ? AND (role != 'owner'
        OR (SELECT COUNT(*) FROM dashboard_users WHERE role = 'owner') > 1)
      RETURNING email`).bind(email).first();
    if (!deleted) {
      ctx.requireValue(existing.role !== 'owner', 409, 'User state changed; refresh and retry');
      ctx.requireValue(false, 409, 'Cannot remove the last owner');
    }
    return ctx.json({ ok: true });
  }

  throw new ctx.HttpError(405, 'Method not allowed');
}
