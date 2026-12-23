// Feature UI: bounded site file browser and editor.
export const id = 'files';
export const title = 'File manager';

export const ACTIONS = ['list', 'read', 'write', 'read_chunk', 'write_chunk', 'mkdir', 'rename', 'delete', 'chmod'];
export const USER_ACTIONS = ACTIONS.filter((action) => action !== 'read_chunk' && action !== 'write_chunk');
export const MAX_PATH = 512;
export const MAX_CONTENT = 65536;
export const MAX_CHUNK_BYTES = 8192;
export const MAX_CHUNK_B64 = Math.ceil(MAX_CHUNK_BYTES / 3) * 4;
export const MAX_CHUNKED_FILE_BYTES = 1024 * 1024;
const VERSION_RE = /^[a-f0-9]{64}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const step = 0x8000;
  for (let index = 0; index < view.length; index += step) {
    binary += String.fromCharCode(...view.subarray(index, index + step));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  const binary = atob(String(value ?? ''));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export function encodeUtf8Base64(text) {
  return bytesToBase64(new TextEncoder().encode(String(text ?? '')));
}

export function decodeUtf8Base64(value) {
  const bytes = base64ToBytes(value);
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function validPath(path) {
  return typeof path === 'string' && path.length > 0 && path.length <= MAX_PATH && !CONTROL_CHARS.test(path);
}

export function buildReadChunkParams(path, offset, length = MAX_CHUNK_BYTES, expectedVersion = '') {
  if (!validPath(path)) return { ok: false, error: 'Enter a valid file path.' };
  if (!Number.isInteger(offset) || offset < 0 || offset > MAX_CHUNKED_FILE_BYTES) {
    return { ok: false, error: 'Chunk offset is out of range.' };
  }
  if (!Number.isInteger(length) || length < 1 || length > MAX_CHUNK_BYTES) {
    return { ok: false, error: `Chunk length must be between 1 and ${MAX_CHUNK_BYTES} bytes.` };
  }
  const params = { action: 'read_chunk', path, offset, length };
  if (expectedVersion !== '') {
    if (!VERSION_RE.test(expectedVersion)) return { ok: false, error: 'Invalid expected file version.' };
    params.expected_version = expectedVersion;
  }
  return { ok: true, params };
}

export function buildWriteChunkParams(path, offset, chunkBytes, options = {}) {
  if (!validPath(path)) return { ok: false, error: 'Enter a valid file path.' };
  if (!Number.isInteger(offset) || offset < 0 || offset > MAX_CHUNKED_FILE_BYTES) {
    return { ok: false, error: 'Chunk offset is out of range.' };
  }
  if (!(chunkBytes instanceof Uint8Array)) return { ok: false, error: 'Chunk content is invalid.' };
  if (chunkBytes.length > MAX_CHUNK_BYTES) return { ok: false, error: `Chunk content must be at most ${MAX_CHUNK_BYTES} bytes.` };
  const contentB64 = bytesToBase64(chunkBytes);
  if (contentB64.length > MAX_CHUNK_B64 || !BASE64_RE.test(contentB64)) {
    return { ok: false, error: 'Chunk content could not be encoded.' };
  }
  const params = { action: 'write_chunk', path, offset, content_b64: contentB64 };
  if (options.expectedSize !== undefined) {
    if (!Number.isInteger(options.expectedSize) || options.expectedSize < 0 || options.expectedSize > MAX_CHUNKED_FILE_BYTES) {
      return { ok: false, error: 'Expected file size is out of range.' };
    }
    params.expected_size = options.expectedSize;
  }
  if (options.expectedVersion !== undefined && options.expectedVersion !== '') {
    if (!VERSION_RE.test(options.expectedVersion)) return { ok: false, error: 'Invalid expected file version.' };
    params.expected_version = options.expectedVersion;
  }
  if (options.truncate) params.truncate = true;
  if (options.final) params.final = true;
  return { ok: true, params };
}

function extractOutcome(value) {
  if (!value || typeof value !== 'object') return null;
  if (value.outcome && typeof value.outcome === 'object' && typeof value.outcome.code === 'string') return value.outcome;
  if (typeof value.code === 'string' && typeof value.ok === 'boolean') return value;
  if (value.job && value.job.outcome && typeof value.job.outcome === 'object' && typeof value.job.outcome.code === 'string') {
    return value.job.outcome;
  }
  return null;
}

async function awaitChunkOutcome(ctx, queued) {
  const immediate = extractOutcome(queued);
  if (immediate) return immediate;
  const jobId = queued?.job?.id ?? queued?.id;
  const serverId = ctx?.server?.id;
  if (!jobId || !serverId || typeof ctx?.api !== 'function') return null;
  const delay = typeof ctx?.pollDelay === 'number' ? ctx.pollDelay : 1000;
  const maxAttempts = typeof ctx?.pollAttempts === 'number' ? ctx.pollAttempts : 300;
  const wait = typeof ctx?.wait === 'function'
    ? ctx.wait
    : (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const response = await ctx.api(`/api/servers/${encodeURIComponent(serverId)}/jobs`);
    const jobs = Array.isArray(response?.jobs) ? response.jobs : [];
    const job = jobs.find((item) => item && item.id === jobId);
    const outcome = extractOutcome(job);
    if (outcome) {
      if (outcome.ok && job?.operation === 'files.manage' && outcome.data
          && (outcome.data.action === 'read_chunk' || outcome.data.action === 'read')
          && typeof outcome.data.content_b64 !== 'string' && typeof outcome.data.content !== 'string') {
        const chunk = await ctx.api(`/api/servers/${encodeURIComponent(serverId)}/jobs/${encodeURIComponent(jobId)}/chunk`);
        const merged = { ...outcome.data };
        if (typeof chunk?.content_b64 === 'string') merged.content_b64 = chunk.content_b64;
        if (typeof chunk?.content === 'string') merged.content = chunk.content;
        return { ...outcome, data: merged };
      }
      return outcome;
    }
    if (job && (job.state === 'expired' || job.state === 'cancelled')) {
      return { ok: false, code: job.state, data: { message: `File job ${job.state}.` } };
    }
    if (attempt < maxAttempts - 1) await wait(delay);
  }
  return { ok: false, code: 'failed', data: { message: 'Timed out waiting for the file chunk result.' } };
}

export async function runChunkedRead(ctx, domain, path, onProgress = () => {}) {
  const parts = [];
  let offset = 0;
  let version = '';
  let size = 0;
  const maxChunks = Math.ceil(MAX_CHUNKED_FILE_BYTES / MAX_CHUNK_BYTES) + 2;
  for (let count = 0; count < maxChunks; count += 1) {
    const built = buildReadChunkParams(path, offset, MAX_CHUNK_BYTES, version);
    if (!built.ok) return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: built.error } };
    const queued = await ctx.queueJob('files.manage', domain, built.params);
    const outcome = await awaitChunkOutcome(ctx, queued);
    if (!outcome) {
      return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'File chunk was queued; open Remote jobs to see its result.' } };
    }
    if (!outcome.ok) return outcome;
    const data = outcome.data ?? {};
    if (data.version && version && data.version !== version) {
      return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'File changed while it was being read.' } };
    }
    if (data.version) version = data.version;
    if (Number.isInteger(data.size)) {
      if (data.size > MAX_CHUNKED_FILE_BYTES) {
        return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'File exceeds the chunked transfer limit.' } };
      }
      size = data.size;
    }
    const chunkBytes = base64ToBytes(data.content_b64 ?? '');
    if (chunkBytes.length > MAX_CHUNK_BYTES) {
      return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'Chunk exceeds the transfer limit.' } };
    }
    parts.push(chunkBytes);
    const nextOffset = Number.isInteger(data.next_offset) ? data.next_offset : offset + chunkBytes.length;
    if (nextOffset <= offset && !data.eof) {
      return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'Chunk response made no progress.' } };
    }
    offset = nextOffset;
    onProgress(`Reading ${Math.min(offset, size || offset)} / ${size} bytes…`);
    if (data.eof || offset >= size) {
      const total = parts.reduce((sum, part) => sum + part.length, 0);
      const merged = new Uint8Array(total);
      let cursor = 0;
      for (const part of parts) {
        merged.set(part, cursor);
        cursor += part.length;
      }
      let content;
      try {
        content = new TextDecoder('utf-8', { fatal: true }).decode(merged);
      } catch {
        return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'File is not valid UTF-8 text.' } };
      }
      return {
        ok: true,
        code: 'ok',
        data: { domain, action: 'read', path, content, size: merged.length, version, message: `Read ${merged.length} bytes` },
      };
    }
  }
  return { ok: false, code: 'failed', data: { domain, action: 'read', path, message: 'Too many chunks; file may have changed.' } };
}

export async function runChunkedWrite(ctx, domain, path, content, onProgress = () => {}) {
  const bytes = new TextEncoder().encode(String(content ?? ''));
  if (bytes.length > MAX_CHUNKED_FILE_BYTES) {
    return { ok: false, code: 'failed', data: { domain, action: 'write', path, message: 'Content exceeds the chunked transfer limit.' } };
  }
  let expectedSize;
  let expectedVersion;
  let last = null;
  const total = bytes.length;
  let offset = 0;
  do {
    const chunk = bytes.subarray(offset, offset + MAX_CHUNK_BYTES);
    const final = offset + chunk.length >= total;
    const built = buildWriteChunkParams(path, offset, chunk, {
      expectedSize,
      expectedVersion,
      truncate: offset === 0,
      final,
    });
    if (!built.ok) return { ok: false, code: 'failed', data: { domain, action: 'write', path, message: built.error } };
    const queued = await ctx.queueJob('files.manage', domain, built.params);
    const outcome = await awaitChunkOutcome(ctx, queued);
    if (!outcome) {
      return { ok: false, code: 'failed', data: { domain, action: 'write', path, message: 'File chunk was queued; open Remote jobs to see its result.' } };
    }
    if (!outcome.ok) return outcome;
    const data = outcome.data ?? {};
    if (data.written !== chunk.length) {
      return { ok: false, code: 'failed', data: { domain, action: 'write', path, message: 'Chunk write size did not match.' } };
    }
    last = data;
    expectedSize = data.size;
    expectedVersion = data.version;
    offset += chunk.length;
    onProgress(`Writing ${Math.min(offset, total)} / ${total} bytes…`);
    if (total === 0) break;
  } while (offset < total);
  return {
    ok: true,
    code: 'ok',
    data: {
      domain,
      action: 'write',
      path: last?.path ?? path,
      size: last?.size ?? 0,
      version: last?.version ?? '',
      message: `Wrote ${total} bytes`,
    },
  };
}

function cleanText(value, max) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max);
}

export function joinSitePath(base, name) {
  const parent = String(base ?? '').replace(/^\/+|\/+$/g, '');
  const child = String(name ?? '').replace(/^\/+|\/+$/g, '');
  if (!parent) return child;
  if (!child) return parent;
  return `${parent}/${child}`;
}

export function buildManageParams(action, fields = {}) {
  if (!ACTIONS.includes(action)) return { ok: false, error: 'Choose a valid file action.' };
  const path = typeof fields.path === 'string' ? fields.path : '';
  if (path.length > MAX_PATH) return { ok: false, error: `Path must be at most ${MAX_PATH} characters.` };
  if (CONTROL_CHARS.test(path)) return { ok: false, error: 'Path must not contain control characters.' };
  if (action !== 'list' && path.length === 0) return { ok: false, error: 'Enter a path.' };
  const params = { action, path };
  if (action === 'write') {
    const content = typeof fields.content === 'string' ? fields.content : '';
    if (content.length > MAX_CONTENT) return { ok: false, error: `Content must be at most ${MAX_CONTENT} characters.` };
    if (CONTROL_CHARS.test(content.replace(/[\n\t]/g, ''))) {
      return { ok: false, error: 'Content must not contain control characters.' };
    }
    params.content = content;
  }
  if (action === 'rename') {
    const toPath = typeof fields.toPath === 'string' ? fields.toPath : '';
    if (!toPath) return { ok: false, error: 'Enter a destination path.' };
    if (toPath.length > MAX_PATH) return { ok: false, error: `Destination path must be at most ${MAX_PATH} characters.` };
    if (CONTROL_CHARS.test(toPath)) return { ok: false, error: 'Destination path must not contain control characters.' };
    params.to_path = toPath;
  }
  if (action === 'chmod') {
    const mode = typeof fields.mode === 'string' ? fields.mode : '';
    if (!/^[0-7]{3,4}$/.test(mode)) return { ok: false, error: 'Mode must be 3 or 4 octal digits, for example 0644.' };
    params.mode = mode;
  }
  if (action === 'delete') {
    const confirm = typeof fields.confirm === 'string' ? fields.confirm : '';
    if (!confirm || confirm !== path) return { ok: false, error: 'Type the exact path to confirm deletion.' };
    params.confirm = confirm;
  }
  return { ok: true, params };
}

export function describeOutcome(outcome) {
  const ok = Boolean(outcome && outcome.ok === true && outcome.code === 'ok');
  const data = outcome && typeof outcome.data === 'object' && outcome.data !== null ? outcome.data : {};
  const entries = Array.isArray(data.entries) ? data.entries.slice(0, 200).map((entry) => ({
    name: cleanText(entry && entry.name, 255),
    type: cleanText(entry && entry.type, 16),
    size: Number.isSafeInteger(entry && entry.size) && entry.size >= 0 ? entry.size : 0,
  })) : [];
  const content = typeof data.content === 'string' ? data.content.slice(0, MAX_CONTENT) : '';
  let summary = cleanText(data.message, 200);
  if (!summary) {
    if (ok) summary = 'File action completed.';
    else if (outcome && outcome.code === 'rejected') summary = 'Request was rejected by the contract.';
    else if (outcome && outcome.code === 'skipped') summary = 'Action is not enabled on this server.';
    else summary = 'File action did not complete.';
  }
  return { ok, summary, entries, content, path: cleanText(data.path, MAX_PATH) };
}

function element(doc, tag, className, text) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function field(doc, labelText, control) {
  const wrapper = element(doc, 'div', 'field');
  const label = element(doc, 'label', '', labelText);
  const id = `files-${labelText.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  control.id = id;
  label.htmlFor = id;
  wrapper.append(label, control);
  return wrapper;
}

export function render(container, ctx) {
  const doc = container.ownerDocument ?? globalThis.document;
  container.replaceChildren();
  const section = element(doc, 'section', 'fleet-section');
  const heading = element(doc, 'div', 'section-heading');
  heading.append(
    element(doc, 'h2', '', 'File manager'),
    element(doc, 'p', 'section-copy', 'Browse, edit, and manage files inside a site app directory. Changes run as queued remote jobs.'),
  );
  section.append(heading);

  const form = element(doc, 'form', 'feature-panel');
  const row = element(doc, 'div', 'field-row');

  const domainSelect = element(doc, 'select', '');
  const domains = Array.isArray(ctx.domains) ? ctx.domains : [];
  if (domains.length === 0) {
    const option = element(doc, 'option', '', 'No sites available');
    option.value = '';
    domainSelect.append(option);
  }
  for (const item of domains) {
    const value = typeof item === 'string' ? item : item && item.domain;
    if (!value) continue;
    const option = element(doc, 'option', '', cleanText(value, 253));
    option.value = value;
    domainSelect.append(option);
  }
  row.append(field(doc, 'Site', domainSelect));

  const actionSelect = element(doc, 'select', '');
  for (const action of USER_ACTIONS) {
    const option = element(doc, 'option', '', action);
    option.value = action;
    actionSelect.append(option);
  }
  row.append(field(doc, 'Action', actionSelect));

  const pathInput = element(doc, 'input', '');
  pathInput.type = 'text';
  pathInput.maxLength = MAX_PATH;
  pathInput.placeholder = 'wp-content/plugins/example.php';
  row.append(field(doc, 'Path', pathInput));
  form.append(row);

  const extraRow = element(doc, 'div', 'field-row');
  const toPathInput = element(doc, 'input', '');
  toPathInput.type = 'text';
  toPathInput.maxLength = MAX_PATH;
  toPathInput.placeholder = 'wp-content/plugins/renamed.php';
  extraRow.append(field(doc, 'Destination path (rename)', toPathInput));

  const modeInput = element(doc, 'input', '');
  modeInput.type = 'text';
  modeInput.maxLength = 4;
  modeInput.placeholder = '0644';
  extraRow.append(field(doc, 'Mode (chmod)', modeInput));
  form.append(extraRow);

  const contentField = element(doc, 'div', 'field');
  const contentLabel = element(doc, 'label', '', 'Content (read/write)');
  const contentArea = element(doc, 'textarea', '');
  contentArea.rows = 12;
  contentArea.maxLength = MAX_CHUNKED_FILE_BYTES;
  contentArea.id = 'files-content';
  contentLabel.htmlFor = 'files-content';
  contentField.append(contentLabel, contentArea);
  form.append(contentField);

  const actionRow = element(doc, 'div', 'action-row');
  const submit = element(doc, 'button', 'button button-primary', 'Queue file action');
  submit.type = 'submit';
  actionRow.append(submit);
  form.append(actionRow);

  const notice = element(doc, 'p', 'notice notice-info', 'Choose a site and action to begin.');
  const resultBox = element(doc, 'div', 'feature-panel');

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const domain = domainSelect.value;
    if (!domain) {
      ctx.showError('Select a site first.');
      return;
    }
    const action = actionSelect.value;
    const path = pathInput.value;
    if (action === 'read' || action === 'write') {
      if (!validPath(path)) {
        ctx.showError('Enter a valid file path without control characters.');
        return;
      }
      if (action === 'write' && CONTROL_CHARS.test(contentArea.value.replace(/[\n\t]/g, ''))) {
        ctx.showError('Content must not contain control characters.');
        return;
      }
      const progress = (message) => {
        notice.className = 'notice notice-info';
        notice.textContent = message;
        ctx.showStatus?.(message);
      };
      submit.disabled = true;
      try {
        const outcome = action === 'read'
          ? await runChunkedRead(ctx, domain, path, progress)
          : await runChunkedWrite(ctx, domain, path, contentArea.value, progress);
        if (typeof ctx.refreshJobs === 'function') {
          try { await ctx.refreshJobs(); } catch { /* job list refresh is best effort */ }
        }
        if (action === 'read' && outcome.ok) {
          contentArea.value = outcome.data.content;
          notice.className = 'notice notice-info';
          notice.textContent = `Read ${outcome.data.size} bytes from ${cleanText(path, MAX_PATH)}.`;
          resultBox.replaceChildren();
          const meta = element(doc, 'dl', 'meta-list');
          meta.append(element(doc, 'dt', '', 'Path'), element(doc, 'dd', '', cleanText(path, MAX_PATH)));
          resultBox.append(meta);
        } else if (action === 'write' && outcome.ok) {
          renderOutcome(outcome);
        } else {
          renderOutcome(outcome);
        }
      } catch {
        notice.className = 'notice notice-error';
        notice.textContent = 'Could not queue the file action.';
        ctx.showError(notice.textContent);
      } finally {
        submit.disabled = false;
      }
      return;
    }
    let fields = {
      path,
      toPath: toPathInput.value,
      content: contentArea.value,
      mode: modeInput.value,
    };
    if (action === 'delete') {
      const typed = await ctx.prompt(`Type the exact path to confirm deletion of ${pathInput.value}`);
      if (typed === null || typed === undefined) return;
      if (typed !== pathInput.value) {
        ctx.showError('Deletion confirmation did not match the path.');
        return;
      }
      const confirmed = await ctx.confirm(`Delete ${pathInput.value}? This cannot be undone.`);
      if (!confirmed) return;
      fields = { ...fields, confirm: typed };
    }
    const built = buildManageParams(action, fields);
    if (!built.ok) {
      ctx.showError(built.error);
      return;
    }
    notice.className = 'notice notice-info';
    notice.textContent = `Queued files.manage (${action}) for ${cleanText(domain, 253)}…`;
    ctx.showStatus(notice.textContent);
    try {
      const queued = await ctx.queueJob('files.manage', domain, built.params);
      if (typeof ctx.refreshJobs === 'function') {
        try { await ctx.refreshJobs(); } catch { /* job list refresh is best effort */ }
      }
      const outcome = queued && typeof queued === 'object' && 'outcome' in queued ? queued.outcome : queued;
      if (outcome && typeof outcome === 'object' && typeof outcome.code === 'string') {
        renderOutcome(outcome);
      } else {
        notice.textContent = 'Job queued. The result will appear in remote jobs.';
      }
    } catch {
      notice.className = 'notice notice-error';
      notice.textContent = 'Could not queue the file action.';
      ctx.showError(notice.textContent);
    }
  });

  function renderOutcome(outcome) {
    const described = describeOutcome(outcome);
    notice.className = described.ok ? 'notice notice-info' : 'notice notice-error';
    notice.textContent = described.summary;
    resultBox.replaceChildren();
    if (!described.ok) {
      resultBox.append(element(doc, 'p', 'empty-copy', 'No changes were applied.'));
      return;
    }
    if (described.path) {
      const meta = element(doc, 'dl', 'meta-list');
      meta.append(element(doc, 'dt', '', 'Path'), element(doc, 'dd', '', described.path));
      resultBox.append(meta);
    }
    if (described.entries.length > 0) {
      const wrap = element(doc, 'div', 'table-wrap');
      const table = element(doc, 'table', 'data-table');
      const head = element(doc, 'thead', '');
      const headRow = element(doc, 'tr', '');
      for (const headingText of ['Name', 'Type', 'Size']) {
        headRow.append(element(doc, 'th', '', headingText));
      }
      head.append(headRow);
      const body = element(doc, 'tbody', '');
      for (const entry of described.entries) {
        const tr = element(doc, 'tr', '');
        const nameCell = element(doc, 'td', '');
        const nameButton = element(doc, 'button', 'button button-secondary button-small', entry.name);
        nameButton.type = 'button';
        nameButton.addEventListener('click', () => {
          pathInput.value = joinSitePath(pathInput.value, entry.name);
          if (entry.type === 'file') actionSelect.value = 'read';
        });
        nameCell.append(nameButton);
        tr.append(
          nameCell,
          element(doc, 'td', '', entry.type),
          element(doc, 'td', '', String(entry.size)),
        );
        body.append(tr);
      }
      table.append(head, body);
      wrap.append(table);
      resultBox.append(wrap);
    } else if (described.entries.length === 0 && Array.isArray(outcome?.data?.entries)) {
      resultBox.append(element(doc, 'p', 'empty-copy', 'This directory is empty.'));
    }
    if (typeof outcome?.data?.content === 'string') {
      contentArea.value = described.content;
    }
  }

  section.append(form, notice, resultBox);
  container.append(section);
}
