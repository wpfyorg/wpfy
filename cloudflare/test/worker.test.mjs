import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile, readdir } from 'node:fs/promises';
import { test } from 'node:test';
import { createWorker } from '../src/worker.mjs';

const now = 1_800_000_000;
const aud = 'a'.repeat(64);
const issuer = 'https://example.cloudflareaccess.com';
const pair = await crypto.subtle.generateKey(
  { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true, ['sign', 'verify'],
);
const jwk = { ...await crypto.subtle.exportKey('jwk', pair.publicKey), kid: 'test-key', alg: 'RS256' };
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

async function token(overrides = {}, header = {}) {
  const data = `${encode({ alg: 'RS256', kid: jwk.kid, ...header })}.${encode({
    iss: issuer, aud: [aud], exp: now + 3600, iat: now - 10, nbf: now - 10,
    email: 'admin@example.com', sub: 'owner-identity', ...overrides,
  })}`;
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(data));
  return `${data}.${Buffer.from(signature).toString('base64url')}`;
}

// Real SQLite constraints/transactions exercise the same prepared SQL as D1.
function database(schema) {
  const db = new DatabaseSync(':memory:');
  db.exec(schema);
  const prepare = sql => {
    let values = [];
    const execute = () => {
      const statement = db.prepare(sql);
      if (statement.columns().length) return { results: statement.all(...values) };
      const result = statement.run(...values);
      return { results: [], meta: { changes: result.changes } };
    };
    return {
      bind(...args) { values = args; return this; },
      async first() { return execute().results[0] ?? null; },
      async all() { return execute(); },
      async run() { return execute(); },
      execute,
    };
  };
  return {
    prepare,
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map(s => s.execute());
        db.exec('COMMIT');
        return results;
      } catch (error) { db.exec('ROLLBACK'); throw error; }
    },
    close() { db.close(); },
  };
}

async function fixture(t) {
  const migrations = (await readdir(new URL('../migrations/', import.meta.url))).filter(name => name.endsWith('.sql')).sort();
  let schema = '';
  for (const name of migrations) schema += await readFile(new URL(`../migrations/${name}`, import.meta.url), 'utf8') + '\n';
  const DB = database(schema);
  t.after(() => DB.close());
  const env = { DB, ACCESS_TEAM_DOMAIN: 'example.cloudflareaccess.com', ACCESS_AUD: aud,
    ADMIN_EMAILS: 'admin@example.com', ASSETS: { fetch: async () => new Response('dashboard') } };
  let clock = now;
  const worker = createWorker({ now: () => clock, fetcher: async url => {
    assert.equal(String(url), `${issuer}/cdn-cgi/access/certs`);
    return Response.json({ keys: [jwk] });
  } });
  const jwt = await token();
  async function request(path, { method = 'GET', body, auth = jwt, origin = 'https://control.example.com' } = {}) {
    const headers = {};
    if (auth !== null) headers['Cf-Access-Jwt-Assertion'] = auth;
    if (origin !== null) headers.Origin = origin;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await worker.fetch(new Request(`https://control.example.com${path}`, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    }), env);
    const data = response.headers.get('content-type')?.includes('application/json') ? await response.json() : await response.text();
    return { status: response.status, data, headers: response.headers };
  }
  async function add() {
    const added = await request('/api/servers', { method: 'POST', body: { name: 'Example VPS' } });
    assert.equal(added.status, 201);
    return added.data;
  }
  async function agent(path, body, credential) {
    const headers = { 'Content-Type': 'application/json' };
    if (credential) headers.Authorization = `Bearer ${credential}`;
    const response = await worker.fetch(new Request(`https://control.example.com/agent/${path}`, {
      method: 'POST', headers, body: JSON.stringify(body),
    }), env);
    return { status: response.status, data: await response.json() };
  }
  async function enroll() {
    const added = await add();
    const credential = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
    const body = { version: 1, server_id: added.server.id, enrollment_token: added.enrollment_token, credential };
    const accepted = await agent('enroll', body);
    assert.equal(accepted.status, 200);
    assert.deepEqual(accepted.data, { version: 1, enrolled: true });
    return { ...added, credential, body };
  }
  const poll = (server, result = null) => agent('poll', { version: 1,
    inventory: { wpfy_version: '1.0.0', sites: [{ domain: 'example.com', flavor: 'wp', php_version: '8.3' }] }, result,
  }, server.credential);
  const enqueue = (server, extra = {}) => request(`/api/servers/${server.server.id}/jobs`, {
    method: 'POST', body: { operation: 'site.restart', domain: 'example.com', request_id: crypto.randomUUID(), ...extra },
  });
  return { env, worker, request, add, agent, enroll, poll, enqueue, setTime: value => { clock = value; } };
}

test('administrator authentication verifies signatures, issuer, audience, expiry and allowlist; no bypass routes', async t => {
  const f = await fixture(t);
  for (const auth of [null, 'invalid', await token({ exp: now }), await token({ iss: 'https://evil.example.com' }),
    await token({ aud: ['other'] }), await token({ email: 'other@example.com' }), await token({ nbf: now + 60 }),
    await token({}, { alg: 'none' }), `${await token()}broken`]) {
    for (const path of ['/api/servers', '/', '/dashboard.js']) {
      assert.equal((await f.request(path, { auth })).status, 401);
    }
  }
  assert.equal((await f.request('/')).data, 'dashboard');
  delete f.env.ADMIN_EMAILS;
  assert.equal((await f.request('/api/servers')).status, 503);
});

test('one-click owner login protects assets and API without bypassing Access or agent auth', async t => {
  const { worker, env } = await fixture(t);
  const password = crypto.randomUUID();
  const basic = 'Basic ' + btoa('admin:' + password);
  const single = { DB: env.DB, ASSETS: env.ASSETS, PANEL_PASSWORD: password };
  const origin = 'https://wpfy.example.workers.dev';
  const get = (path, authorization = basic, config = single) => worker.fetch(
    new Request(origin + path, { headers: { authorization } }), config);
  for (const path of ['/', '/dashboard.js', '/api/servers']) {
    const challenge = await get(path, '');
    assert.equal(challenge.status, 401);
    assert.match(challenge.headers.get('WWW-Authenticate'), /^Basic /);
    assert.equal((await get(path, basic + 'x')).status, 401);
    assert.equal((await get(path)).status, 200);
  }
  assert.equal((await get('/', basic, { ...single, PANEL_PASSWORD: 'short' })).status, 503);
  assert.equal((await get('/', basic, { ...single, ACCESS_AUD: aud })).status, 503);
  assert.equal((await get('/', basic, { ...env, PANEL_PASSWORD: password })).status, 401);
  const post = (path, from) => worker.fetch(new Request(origin + path, {
    method: 'POST', headers: { Authorization: basic, Origin: from, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'VPS' }),
  }), single);
  assert.equal((await post('/agent/poll', origin)).status, 401);
  assert.equal((await post('/api/users', origin)).status, 403);
  assert.equal((await post('/api/servers', 'https://untrusted.example')).status, 403);
  assert.equal((await post('/api/servers', origin)).status, 201);
});

test('administrator mutations reject cross-origin and unexpected fields', async t => {
  const f = await fixture(t);
  for (const origin of ['https://evil.example.com', null]) {
    assert.equal((await f.request('/api/servers', { method: 'POST', body: { name: 'test' }, origin })).status, 403);
  }
  assert.equal((await f.request('/api/servers', { method: 'POST', body: { name: 'test', shell: 'id' } })).status, 400);
  assert.equal((await f.request('/api/servers')).headers.get('cache-control'), 'no-store');
});

test('enrollment expires, is single identity, and recovers a lost success response', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  assert.equal((await f.agent('enroll', server.body)).status, 200);
  assert.equal((await f.agent('enroll', { ...server.body, credential: 'b'.repeat(43) })).status, 401);
  const pending = await f.add();
  f.setTime(now + 601);
  assert.equal((await f.agent('enroll', { version: 1, server_id: pending.server.id,
    enrollment_token: pending.enrollment_token, credential: 'c'.repeat(43) })).status, 401);
  const listing = await f.request('/api/servers');
  const serialized = JSON.stringify(listing.data);
  for (const secret of [server.credential, server.enrollment_token, 'credential_hash', 'enrollment_hash']) {
    assert.ok(!serialized.includes(secret));
  }
});

test('durable jobs redeliver until acknowledged; request retries cannot duplicate restart', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const request_id = crypto.randomUUID();
  const first = await f.enqueue(server, { request_id });
  assert.equal(first.status, 201);
  const retry = await f.enqueue(server, { request_id });
  assert.equal(retry.status, 200);
  assert.equal(retry.data.job.id, first.data.job.id);
  assert.equal((await f.enqueue(server, { request_id, operation: 'site.stop' })).status, 409);
  const second = await f.enqueue(server);
  const claimed = await f.poll(server);
  assert.equal(claimed.data.job.id, first.data.job.id);
  assert.equal(claimed.data.job.server_id, server.server.id);
  assert.equal((await f.poll(server)).data.job.id, first.data.job.id);
  const result = { job_id: first.data.job.id, outcome: { ok: true, code: 'ok' } };
  assert.equal((await f.poll(server, result)).data.job.id, second.data.job.id);
  assert.equal((await f.poll(server, result)).status, 200);
  const jobs = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs;
  assert.equal(jobs.find(j => j.id === first.data.job.id).state, 'completed');
});

test('credentials and result acknowledgements cannot cross server boundaries; revocation blocks polling', async t => {
  const f = await fixture(t);
  const a = await f.enroll();
  const b = await f.enroll();
  await f.poll(a);
  const job = (await f.enqueue(a)).data.job;
  await f.poll(a);
  assert.equal((await f.poll(b, { job_id: job.id, outcome: { ok: true, code: 'ok' } })).status, 409);
  assert.equal((await f.agent('poll', { version: 1, inventory: {}, result: null }, 'x'.repeat(43))).status, 401);
  const revoked = await f.request(`/api/servers/${a.server.id}/revoke`, { method: 'POST', body: {} });
  assert.equal(revoked.status, 200);
  assert.equal((await f.poll(a)).status, 401);
  assert.equal((await f.agent('enroll', a.body)).status, 401);
  assert.equal((await f.enqueue(a)).status, 409);
});

test('operations, domains, oversized bodies and agent result payloads fail closed', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  for (const changes of [{ operation: 'shell' }, { domain: '../etc/passwd' }, { domain: 'other.example.com' },
    { operation: 'site.delete' }, { command: 'id' }]) {
    assert.equal((await f.enqueue(server, changes)).status, 400);
  }
  assert.equal((await f.request('/api/servers', { method: 'POST', body: { name: 'a'.repeat(70000) } })).status, 413);
  assert.equal((await f.agent('poll', { version: 1, inventory: { wpfy_version: '1', sites: [] },
    result: { job_id: crypto.randomUUID(), outcome: { ok: false, code: 'failed', stderr: 'secret' } },
  }, server.credential)).status, 400);
});

test('expired queued jobs never dispatch and foreign-origin preflights disclose nothing', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  await f.enqueue(server);
  f.setTime(now + 601);
  assert.equal((await f.poll(server)).data.job, null);
  const jobs = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs;
  assert.equal(jobs[0].state, 'expired');
  const preflight = await f.request('/api/servers', { method: 'OPTIONS', auth: null, origin: 'https://evil.example.com' });
  assert.equal(preflight.status, 401);
  assert.equal(preflight.headers.get('access-control-allow-origin'), null);
});

test('maintenance bounds terminal history while retaining unresolved dispatched jobs', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const complete = (await f.enqueue(server)).data.job;
  await f.poll(server);
  await f.poll(server, { job_id: complete.id, outcome: { ok: true, code: 'ok' } });
  const unresolved = (await f.enqueue(server)).data.job;
  await f.poll(server);
  f.setTime(now + 31 * 86400);
  await f.worker.scheduled({}, f.env);
  const jobs = (await f.request(`/api/servers/${server.server.id}/jobs`, { auth: await token({ exp: now + 40 * 86400 }) })).data.jobs;
  assert.deepEqual(jobs.map(job => [job.id, job.state]), [[unresolved.id, 'dispatched']]);
});

test('interrupted work blocks all later dispatch until explicit administrator reconciliation', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const first = (await f.enqueue(server)).data.job;
  const second = (await f.enqueue(server)).data.job;
  await f.poll(server);
  const result = { job_id: first.id, outcome: { ok: false, code: 'interrupted' } };
  assert.equal((await f.poll(server, result)).data.job, null);
  assert.equal((await f.poll(server)).data.job, null);
  assert.equal((await f.enqueue(server)).status, 409);
  const listing = (await f.request('/api/servers')).data.servers;
  assert.equal(listing[0].reconciliation_job_id, first.id);
  const route = `/api/servers/${server.server.id}/reconcile`;
  assert.equal((await f.request(route, { method: 'POST', body: { job_id: first.id, confirmation: 'yes' } })).status, 400);
  assert.equal((await f.request(route, { method: 'POST', body: {
    job_id: first.id, confirmation: 'reconcile 00000000-0000-4000-8000-000000000000',
  } })).status, 400);
  assert.equal((await f.request(route, { method: 'POST', body: {
    job_id: first.id, confirmation: `reconcile ${server.server.id}`,
  } })).status, 200);
  assert.equal((await f.poll(server, result)).data.job.id, second.id);
  assert.equal((await f.poll(server)).data.job.id, second.id);
});

test('typed feature jobs validate params, preserve payload on retry, and validate bounded result data', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const request_id = crypto.randomUUID();
  const body = { operation: 'observability.read', domain: 'example.com', request_id,
    params: { action: 'logs', service: 'web', lines: 5 } };
  const created = await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body });
  assert.equal(created.status, 201);
  assert.deepEqual(created.data.job.params, body.params);
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST',
    body: { ...body, params: { action: 'logs', service: 'web', lines: 6 } } })).status, 409);
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST',
    body: { ...body, request_id: crypto.randomUUID(), params: { action: 'shell' } } })).status, 400);
  const claimed = await f.poll(server);
  assert.deepEqual(claimed.data.job.params, body.params);
  const outcome = { ok: true, code: 'ok', data: { domain: 'example.com', action: 'logs',
    lines: ['sanitized'], samples: [], checks: [] } };
  assert.equal((await f.poll(server, { job_id: claimed.data.job.id, outcome: { ...outcome, data: { ...outcome.data, extra: 1 } } })).status, 400);
  await f.poll(server, { job_id: claimed.data.job.id, outcome });
  const jobs = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs;
  assert.deepEqual(jobs[0].outcome, outcome);
});

test('dashboard roles scope servers and mutations; unknown identities stay unauthorized', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const nowSeconds = 1_800_000_000;
  const insert = (email, role, ids) => f.env.DB.prepare(`INSERT INTO dashboard_users
    (email, role, server_ids_json, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(email, role, JSON.stringify(ids), nowSeconds, 'admin@example.com', nowSeconds).run();
  await insert('operator@example.com', 'operator', [server.server.id]);
  await insert('viewer@example.com', 'viewer', [server.server.id]);
  await insert('admin@example.com', 'admin', []);
  const operator = await token({ email: 'operator@example.com' });
  const viewer = await token({ email: 'viewer@example.com' });
  const admin = await token({ email: 'admin@example.com' });
  assert.equal((await f.request('/api/servers', { auth: await token({ email: 'nobody@example.com' }) })).status, 401);
  const jobsBody = { operation: 'site.health', domain: 'example.com', request_id: crypto.randomUUID() };
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: jobsBody, auth: operator })).status, 201);
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: { ...jobsBody, request_id: crypto.randomUUID() }, auth: viewer })).status, 403);
  assert.equal((await f.request('/api/servers', { method: 'POST', body: { name: 'nope' }, auth: operator })).status, 403);
  assert.equal((await f.request('/api/users', { auth: operator })).status, 403);
  assert.equal((await f.request('/api/users', { auth: admin })).status, 200);
  assert.equal((await f.request('/api/users', { auth: viewer })).status, 403);
});

test('scoped owners and admins cannot create servers or manage out-of-scope servers', async t => {
  const f = await fixture(t);
  const a = await f.add();
  const b = await f.add();
  const insert = (email, role, ids) => f.env.DB.prepare(`INSERT INTO dashboard_users
    (email, role, server_ids_json, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(email, role, JSON.stringify(ids), now, 'admin@example.com', now).run();
  await insert('scoped-owner@example.com', 'owner', [a.server.id]);
  await insert('scoped-admin@example.com', 'admin', [a.server.id]);
  const scopedOwner = await token({ email: 'scoped-owner@example.com' });
  const scopedAdmin = await token({ email: 'scoped-admin@example.com' });
  for (const auth of [scopedOwner, scopedAdmin]) {
    assert.equal((await f.request('/api/servers', { method: 'POST', body: { name: 'New' }, auth })).status, 403);
    const listed = await f.request('/api/servers', { auth });
    assert.deepEqual(listed.data.servers.map(server => server.id), [a.server.id]);
    const jobBody = { operation: 'site.health', domain: 'example.com', request_id: crypto.randomUUID() };
    assert.equal((await f.request(`/api/servers/${b.server.id}/jobs`, { method: 'POST', body: jobBody, auth })).status, 403);
    assert.equal((await f.request(`/api/servers/${b.server.id}/jobs`, { auth })).status, 403);
    assert.equal((await f.request(`/api/servers/${b.server.id}/revoke`, { method: 'POST', body: {}, auth })).status, 403);
    assert.equal((await f.request(`/api/servers/${b.server.id}/reconcile`, { method: 'POST', body: {
      job_id: crypto.randomUUID(), confirmation: `reconcile ${b.server.id}`,
    }, auth })).status, 403);
  }
});

test('viewers see redacted job params and result data while owners see validated projections', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  f.env.DB.prepare(`INSERT INTO dashboard_users
    (email, role, server_ids_json, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind('viewer@example.com', 'viewer', JSON.stringify([server.server.id]), now, 'admin@example.com', now).run();
  const viewer = await token({ email: 'viewer@example.com' });
  const readBody = { operation: 'observability.read', domain: 'example.com', request_id: crypto.randomUUID(),
    params: { action: 'logs', service: 'web', lines: 5 } };
  const readJob = (await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: readBody })).data.job;
  const writeBody = { operation: 'files.manage', domain: 'example.com', request_id: crypto.randomUUID(),
    params: { action: 'write', path: 'notes.txt', content: 'TOP-SECRET-CONTENT' } };
  const writeJob = (await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: writeBody })).data.job;
  await f.poll(server);
  const outcome = { ok: true, code: 'ok', data: { domain: 'example.com', action: 'logs',
    lines: ['SENSITIVE-LOG-LINE'], samples: [], checks: [] } };
  assert.equal((await f.poll(server, { job_id: readJob.id, outcome })).status, 200);
  const viewerJobs = (await f.request(`/api/servers/${server.server.id}/jobs`, { auth: viewer })).data.jobs;
  const viewerRead = viewerJobs.find(job => job.id === readJob.id);
  assert.deepEqual(viewerRead.params, {});
  assert.deepEqual(viewerRead.outcome, { ok: true, code: 'ok' });
  const viewerWrite = viewerJobs.find(job => job.id === writeJob.id);
  assert.deepEqual(viewerWrite.params, {});
  const serializedViewer = JSON.stringify(viewerJobs);
  assert.ok(!serializedViewer.includes('TOP-SECRET-CONTENT'));
  assert.ok(!serializedViewer.includes('SENSITIVE-LOG-LINE'));
  const ownerJobs = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs;
  assert.deepEqual(ownerJobs.find(job => job.id === readJob.id).params, readBody.params);
  assert.deepEqual(ownerJobs.find(job => job.id === readJob.id).outcome, outcome);
  assert.deepEqual(ownerJobs.find(job => job.id === writeJob.id).params, { action: 'write', path: 'notes.txt' });
});

test('file content stays out of job history and chunk results are retrievable once', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const insert = (email, role) => f.env.DB.prepare(`INSERT INTO dashboard_users
    (email, role, server_ids_json, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(email, role, JSON.stringify([server.server.id]), now, 'admin@example.com', now).run();
  await insert('viewer@example.com', 'viewer');
  const viewer = await token({ email: 'viewer@example.com' });
  const requestId = crypto.randomUUID();
  const writeBody = { operation: 'files.manage', domain: 'example.com', request_id: requestId,
    params: { action: 'write_chunk', path: 'a.txt', offset: 0, content_b64: 'aGVsbG8=' } };
  const write = await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: writeBody });
  assert.equal(write.status, 201);
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: {
    ...writeBody, params: { ...writeBody.params, content_b64: 'd29ybGQ=' },
  } })).status, 409);
  const claimedWrite = await f.poll(server);
  assert.equal(claimedWrite.data.job.params.content_b64, 'aGVsbG8=');
  const writeResult = { ok: true, code: 'ok', data: { domain: 'example.com', action: 'write_chunk',
    path: 'a.txt', offset: 0, written: 5, size: 5, version: 'a'.repeat(64), complete: true, message: 'wrote' } };
  assert.equal((await f.poll(server, { job_id: claimedWrite.data.job.id, outcome: writeResult })).status, 200);
  const writeRetry = await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: writeBody });
  assert.equal(writeRetry.status, 200);
  assert.equal(writeRetry.data.job.id, write.data.job.id);
  const storedWrite = await f.env.DB.prepare('SELECT params_json FROM jobs WHERE id = ?').bind(write.data.job.id).first();
  assert.ok(!storedWrite.params_json.includes('aGVsbG8='));
  const ownerWrite = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs.find(job => job.id === write.data.job.id);
  assert.deepEqual(ownerWrite.params, { action: 'write_chunk', offset: 0, path: 'a.txt' });

  const readBody = { operation: 'files.manage', domain: 'example.com', request_id: crypto.randomUUID(),
    params: { action: 'read_chunk', path: 'a.txt', offset: 0, length: 5 } };
  const read = await f.request(`/api/servers/${server.server.id}/jobs`, { method: 'POST', body: readBody });
  assert.equal(read.status, 201);
  const claimedRead = await f.poll(server);
  const readResult = { ok: true, code: 'ok', data: { domain: 'example.com', action: 'read_chunk',
    path: 'a.txt', offset: 0, length: 5, size: 5, version: 'a'.repeat(64), content_b64: 'aGVsbG8=',
    next_offset: 5, eof: true, message: 'read' } };
  assert.equal((await f.poll(server, { job_id: claimedRead.data.job.id, outcome: readResult })).status, 200);
  const storedRead = await f.env.DB.prepare('SELECT outcome_json, outcome_content_json FROM jobs WHERE id = ?')
    .bind(claimedRead.data.job.id).first();
  assert.ok(!storedRead.outcome_json.includes('aGVsbG8='));
  assert.ok(storedRead.outcome_content_json.includes('aGVsbG8='));
  const ownerRead = (await f.request(`/api/servers/${server.server.id}/jobs`)).data.jobs.find(job => job.id === claimedRead.data.job.id);
  assert.ok(!JSON.stringify(ownerRead).includes('aGVsbG8='));
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs/${claimedRead.data.job.id}/chunk`, { auth: viewer })).status, 403);
  const chunk = await f.request(`/api/servers/${server.server.id}/jobs/${claimedRead.data.job.id}/chunk`);
  assert.equal(chunk.status, 200);
  assert.equal(chunk.data.content_b64, 'aGVsbG8=');
  assert.equal((await f.request(`/api/servers/${server.server.id}/jobs/${claimedRead.data.job.id}/chunk`)).status, 404);
  const after = await f.env.DB.prepare('SELECT outcome_content_json FROM jobs WHERE id = ?').bind(claimedRead.data.job.id).first();
  assert.equal(after.outcome_content_json, null);
  const retriedReadResult = await f.poll(server, { job_id: claimedRead.data.job.id, outcome: readResult });
  assert.equal(retriedReadResult.status, 200);
});

test('destructive feature jobs require exact confirmations and reject operators', async t => {
  const f = await fixture(t);
  const server = await f.enroll();
  await f.poll(server);
  const insert = (email, role) => f.env.DB.prepare(`INSERT INTO dashboard_users
    (email, role, server_ids_json, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)`)
    .bind(email, role, JSON.stringify([server.server.id]), now, 'admin@example.com', now).run();
  await insert('operator@example.com', 'operator');
  await insert('server-admin@example.com', 'admin');
  const operator = await token({ email: 'operator@example.com' });
  const admin = await token({ email: 'server-admin@example.com' });
  const enqueue = (body, auth) => f.request(`/api/servers/${server.server.id}/jobs`, {
    method: 'POST', auth, body: { domain: 'example.com', request_id: crypto.randomUUID(), ...body },
  });
  for (const body of [
    { operation: 'sites.delete', params: { confirm: 'other.example.com' } },
    { operation: 'backups.manage', params: { action: 'restore', archive: 'site.tar.gz' } },
    { operation: 'backups.manage', params: { action: 'restore', archive: 'site.tar.gz', confirm: 'other.tar.gz' } },
    { operation: 'files.manage', params: { action: 'delete', path: 'a.txt' } },
    { operation: 'files.manage', params: { action: 'delete', path: 'a.txt', confirm: 'b.txt' } },
    { operation: 'files.manage', params: { action: 'delete', path: '', confirm: '' } },
    { operation: 'files.manage', params: { action: 'rename', path: 'a.txt' } },
    { operation: 'databases.manage', params: { action: 'drop', name: 'app_db' } },
    { operation: 'databases.manage', params: { action: 'drop', name: 'app_db', confirm: 'other_db' } },
    { operation: 'databases.manage', params: { action: 'drop_user', user: 'app', confirm: 'other' } },
    { operation: 'databases.manage', params: { action: 'create_user' } },
    { operation: 'databases.manage', params: { action: 'grant', user: 'app' } },
    { operation: 'cache.manage', params: { action: 'set_page_cache' } },
    { operation: 'cache.manage', params: { action: 'status', plugin: 'none' } },
    { operation: 'security.manage', params: { action: 'get', config: {} } },
    { operation: 'security.manage', params: { action: 'update' } },
  ]) {
    assert.equal((await enqueue(body)).status, 400, JSON.stringify(body));
  }
  const destructive = [
    { operation: 'sites.delete', params: { confirm: 'example.com' } },
    { operation: 'backups.manage', params: { action: 'restore', archive: 'site.tar.gz', confirm: 'site.tar.gz' } },
    { operation: 'files.manage', params: { action: 'delete', path: 'a.txt', confirm: 'a.txt' } },
    { operation: 'databases.manage', params: { action: 'drop', name: 'app_db', confirm: 'app_db' } },
    { operation: 'databases.manage', params: { action: 'drop_user', user: 'app', confirm: 'app' } },
  ];
  for (const body of destructive) {
    assert.equal((await enqueue(body, operator)).status, 403, JSON.stringify(body));
  }
  assert.equal((await enqueue({ operation: 'files.manage', params: {
    action: 'write', path: 'a.txt', content: 'ok',
  } }, operator)).status, 201);
  for (const body of destructive) {
    assert.equal((await enqueue(body, admin)).status, 201, JSON.stringify(body));
  }
});
