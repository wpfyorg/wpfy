import { el, icon, api, confirmAction, withBusy, pollJob, toast, navigate } from "./panel.js";
import { section, kv, dash, stateCard, comingSoon, isSslEnabled } from "./page-site.js";

/* The Pen's Settings tab is a read surface — Configuration | Security, then
   TLS / certificate | Cache, a generated-vhost preview, an apply bar and the
   danger zone. Every card carries an `Edit` button that swaps the whole body
   for `Screen / Site / Settings / Edit`: one state card holding that section's
   real form, section pills to move between them, and Cancel / Preview / Save.
   Edits live in the same input nodes across both states, so the existing
   dry-run preview and apply pipeline is unchanged. */

const PHP_FIELDS = [
  ["php_memory_limit", "Memory limit"],
  ["php_max_execution_time", "Max execution time"],
  ["php_max_input_time", "Max input time"],
  ["php_max_input_vars", "Max input vars"],
  ["php_upload_max_size", "Upload max size"],
];

function error(message) {
  return el("p", { class: "wpfy-state-status", role: "alert", text: message });
}

function lines(value) {
  return Array.isArray(value) ? value.join("\n") : "";
}

function values(text) {
  return text.split("\n").map((value) => value.trim()).filter(Boolean);
}

function same(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function isIpOrCidr(value) {
  const [address, prefix] = value.split("/");
  if (!address || value.split("/").length > 2) return false;
  const ipv4 = address.split(".");
  if (ipv4.length === 4 && ipv4.every((part) => /^\d+$/.test(part) && Number(part) <= 255)) {
    return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) <= 32);
  }
  if (!address.includes(":")) return false;
  return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) <= 128);
}

function onOff(value) {
  return value ? "Enabled" : "Disabled";
}

export async function render(ctx, domain, site) {
  const encodedDomain = encodeURIComponent(domain);
  const sections = new Map();
  const plans = el("div", { class: "wpfy-site-stack" });
  const actionStatus = el("p", { class: "wpfy-section-desc" });
  let previewValid = false;
  let previewWarnings = [];
  let editing = null;
  let editSnapshot = null;

  const acknowledge = el("input", { class: "form-check-input", type: "checkbox", id: "settings-acknowledge" });
  const warningAcknowledgement = el("label", { class: "form-check d-none" }, acknowledge,
    el("span", { class: "form-check-label", text: "I understand and accept the preview warnings." }));
  const preview = el("button", { class: "btn", type: "button" },
    icon("list-check"), el("span", { text: "Preview changes" }));
  const apply = el("button", { class: "btn btn-primary", type: "button", disabled: true },
    icon("circle-check"), el("span", { text: "Apply settings" }));

  function dirtyEntries() {
    return [...sections.entries()].filter(([, entry]) => entry.dirty());
  }

  function syncActions() {
    const dirty = dirtyEntries().length > 0;
    preview.disabled = !dirty;
    apply.disabled = !previewValid || !dirty || (previewWarnings.length > 0 && !acknowledge.checked);
    warningAcknowledgement.classList.toggle("d-none", previewWarnings.length === 0);
  }

  function invalidatePreview() {
    previewValid = false;
    previewWarnings = [];
    acknowledge.checked = false;
    plans.replaceChildren();
    actionStatus.textContent = "";
    syncActions();
    if (!editing) draw();
  }

  function register(name, entry) {
    sections.set(name, entry);
    entry.inputs.forEach((input) => {
      input.addEventListener("input", invalidatePreview);
      input.addEventListener("change", invalidatePreview);
    });
  }

  acknowledge.addEventListener("change", syncActions);

  /* ---- section forms (built once; shown read-only or inside the edit card) ---- */

  const configPhp = el("input", { class: "form-control", value: site.php_version || "", "aria-label": "PHP version" });
  const configFlavor = el("input", { class: "form-control", value: site.flavor || "", "aria-label": "Stack" });
  const configSsl = el("input", { class: "form-check-input", type: "checkbox", checked: isSslEnabled(site) });
  const initialConfig = { php_version: configPhp.value, flavor: configFlavor.value, letsencrypt: configSsl.checked };
  register("config", {
    inputs: [configPhp, configFlavor, configSsl],
    dirty: () => !same(initialConfig, {
      php_version: configPhp.value, flavor: configFlavor.value, letsencrypt: configSsl.checked,
    }),
    body: () => ({
      ...(configPhp.value !== initialConfig.php_version ? { php_version: configPhp.value } : {}),
      ...(configFlavor.value !== initialConfig.flavor ? { flavor: configFlavor.value } : {}),
      ...(configSsl.checked !== initialConfig.letsencrypt
        ? { letsencrypt: configSsl.checked ? "default" : "off" } : {}),
    }),
    path: `/api/sites/${encodedDomain}/config`, method: "POST",
  });

  configSsl.addEventListener("change", async () => {
    if (configSsl.checked) return;
    const confirmed = await confirmAction({
      title: "Disable Let's Encrypt?",
      message: "The site will stop renewing its certificate.",
      confirmLabel: "Disable SSL", keyword: domain,
    });
    if (ctx.signal.aborted) return;
    if (confirmed !== domain) configSsl.checked = true;
    invalidatePreview();
  });

  const tlsStatus = el("div", {});
  const preflight = el("button", { class: "btn btn-sm", type: "button" },
    icon("shield-lock"), el("span", { text: "Retry certificate" }));
  preflight.addEventListener("click", async () => {
    try {
      await withBusy(preflight, async () => {
        const result = await api(`/api/sites/${encodedDomain}/ssl/preflight`, {
          method: "POST", body: {}, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        tlsStatus.replaceChildren(el("p", { class: "wpfy-section-desc", role: "status", text:
          `${result.passed ? "Preflight passed" : "Preflight needs attention"}: ${
            result.message || "no preflight message"}` }));
      });
    } catch (failed) {
      if (!ctx.signal.aborted) tlsStatus.replaceChildren(error(`Unable to check SSL preflight: ${failed.message}`));
    }
  });

  async function load(path) {
    try {
      const payload = await api(path, { signal: ctx.signal });
      if (ctx.signal.aborted) return { aborted: true };
      return { payload };
    } catch (failed) {
      if (ctx.signal.aborted) return { aborted: true };
      return { error: failed };
    }
  }

  const [phpLoad, cacheLoad, nginxLoad, securityLoad] = await Promise.all([
    load(`/api/sites/${encodedDomain}/php-settings`), load(`/api/sites/${encodedDomain}/cache`),
    load(`/api/sites/${encodedDomain}/nginx-custom`), load(`/api/sites/${encodedDomain}/security`),
  ]);
  if (ctx.signal.aborted) return;

  /* PHP runtime settings live in the Pen's Configuration section. */
  let phpInputs = null;
  let phpCurrent = {};
  let resetPhp = null;
  if (phpLoad.payload) {
    phpCurrent = phpLoad.payload.settings || {};
    phpInputs = Object.fromEntries(PHP_FIELDS.map(([key, label]) =>
      [key, el("input", { class: "form-control", value: phpCurrent[key] || "", "aria-label": label })]));
    resetPhp = el("input", { class: "form-check-input", type: "checkbox", id: "reset-php" });
    register("php", {
      inputs: [...Object.values(phpInputs), resetPhp],
      dirty: () => resetPhp.checked || PHP_FIELDS.some(([key]) => phpInputs[key].value !== (phpCurrent[key] || "")),
      body: () => ({
        ...Object.fromEntries(PHP_FIELDS
          .filter(([key]) => phpInputs[key].value !== (phpCurrent[key] || ""))
          .map(([key]) => [key, phpInputs[key].value])),
        ...(resetPhp.checked ? { reset_php: true } : {}),
      }),
      path: `/api/sites/${encodedDomain}/php-settings`, method: "POST",
    });
  }

  let cacheCurrent = null;
  let pageCache = null;
  let objectCache = null;
  const purgeStatus = el("div", {});
  const purge = el("button", { class: "btn btn-sm", type: "button", text: "Purge cache" });
  if (cacheLoad.payload) {
    cacheCurrent = cacheLoad.payload;
    pageCache = el("select", { class: "form-select", "aria-label": "Page cache" },
      (cacheCurrent.page_cache_options || []).map((option) =>
        el("option", { value: option.value, selected: option.value === cacheCurrent.page_cache, text: option.label })));
    objectCache = el("select", { class: "form-select", "aria-label": "Object cache" },
      (cacheCurrent.object_cache_options || []).map((option) =>
        el("option", { value: option.value, selected: option.value === cacheCurrent.object_cache, text: option.label })));
    register("cache", {
      inputs: [pageCache, objectCache],
      dirty: () => pageCache.value !== cacheCurrent.page_cache || objectCache.value !== cacheCurrent.object_cache,
      body: () => ({
        ...(pageCache.value !== cacheCurrent.page_cache ? { page_cache: pageCache.value } : {}),
        ...(objectCache.value !== cacheCurrent.object_cache ? { object_cache: objectCache.value } : {}),
      }),
      path: `/api/sites/${encodedDomain}/cache`, method: "PUT",
    });
    purge.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Purge caches?",
        message: `This clears the page and object caches for ${domain}. Visitors may see uncached responses until caches rebuild.`,
        confirmLabel: "Purge caches", danger: true,
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(purge, async () => {
          const result = await api(`/api/sites/${encodedDomain}/cache/purge`, {
            method: "POST", body: { confirm: `purge:${domain}` }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          purgeStatus.replaceChildren(el("p", { class: "wpfy-section-desc", role: "status",
            text: result.message || "Cache purge completed." }));
        });
      } catch (failed) {
        if (!ctx.signal.aborted) {
          purgeStatus.replaceChildren(error(failed.payload?.message || `Cache purge failed: ${failed.message}`));
        }
      }
    });
  }

  let nginxContent = null;
  let nginxCurrent = "";
  const nginxResult = el("div", {});
  if (nginxLoad.payload) {
    nginxCurrent = nginxLoad.payload.content || "";
    nginxContent = el("textarea", {
      class: "form-control", rows: 10, "aria-label": "Nginx custom snippet", value: nginxCurrent,
    });
    register("nginx", {
      inputs: [nginxContent],
      dirty: () => nginxContent.value !== nginxCurrent,
      body: () => ({ content: nginxContent.value }),
      path: `/api/sites/${encodedDomain}/nginx-custom`, method: "PUT", result: nginxResult,
    });
  }

  let securityCurrent = null;
  let denyIps = null;
  let uaBlocks = null;
  let authEnabled = null;
  let authUsername = null;
  let authPassword = null;
  let cloudflareOnly = null;
  let loginRate = null;
  let fail2ban = null;
  const denyError = el("p", { class: "invalid-feedback d-none" });
  if (securityLoad.payload) {
    securityCurrent = securityLoad.payload;
    denyIps = el("textarea", {
      class: "form-control", rows: 5, "aria-label": "Denied IPs or CIDRs (one per line)",
      value: lines(securityCurrent.deny_ips),
    });
    uaBlocks = el("textarea", {
      class: "form-control", rows: 5, "aria-label": "Blocked user agents (one per line)",
      value: lines(securityCurrent.ua_blocks),
    });
    authEnabled = el("input", { class: "form-check-input", type: "checkbox", checked: securityCurrent.basic_auth?.enabled });
    // The server sends `username: null` when basic auth was never configured and
    // an empty input reads as "". Comparing those directly marks the section
    // dirty on every load, which would rewrite security config on any unrelated
    // edit.
    const currentUsername = securityCurrent.basic_auth?.username || "";
    authUsername = el("input", { class: "form-control", value: currentUsername, "aria-label": "Basic auth username" });
    authPassword = el("input", {
      class: "form-control", type: "password", autocomplete: "new-password",
      "aria-label": "New basic auth password",
    });
    cloudflareOnly = el("input", { class: "form-check-input", type: "checkbox", checked: securityCurrent.cloudflare_only });
    loginRate = el("input", { class: "form-check-input", type: "checkbox", checked: securityCurrent.login_rate_limit });
    fail2ban = el("input", { class: "form-check-input", type: "checkbox", checked: securityCurrent.fail2ban });

    const securityBodyPayload = () => {
      const denied = values(denyIps.value);
      const invalid = denied.map((value, index) => [value, index + 1]).filter(([value]) => !isIpOrCidr(value));
      denyIps.classList.toggle("is-invalid", invalid.length > 0);
      denyError.classList.toggle("d-none", invalid.length === 0);
      denyError.textContent = invalid.length
        ? `Invalid IP or CIDR on line${invalid.length === 1 ? "" : "s"} ${invalid.map(([, line]) => line).join(", ")}.`
        : "";
      if (invalid.length) throw new Error("Correct invalid denied IP entries before previewing.");
      const basic = { enabled: authEnabled.checked, username: authUsername.value };
      if (authPassword.value) basic.password = authPassword.value;
      return {
        ...(same(denied, securityCurrent.deny_ips) ? {} : { deny_ips: denied }),
        ...(same(values(uaBlocks.value), securityCurrent.ua_blocks) ? {} : { ua_blocks: values(uaBlocks.value) }),
        ...(!same({ enabled: authEnabled.checked, username: authUsername.value },
          { enabled: Boolean(securityCurrent.basic_auth?.enabled), username: currentUsername })
          || authPassword.value ? { basic_auth: basic } : {}),
        ...(cloudflareOnly.checked !== securityCurrent.cloudflare_only ? { cloudflare_only: cloudflareOnly.checked } : {}),
        ...(loginRate.checked !== securityCurrent.login_rate_limit ? { login_rate_limit: loginRate.checked } : {}),
        ...(fail2ban.checked !== securityCurrent.fail2ban ? { fail2ban: fail2ban.checked } : {}),
      };
    };
    register("security", {
      inputs: [denyIps, uaBlocks, authEnabled, authUsername, authPassword, cloudflareOnly, loginRate, fail2ban],
      dirty: () => !same(values(denyIps.value), securityCurrent.deny_ips)
        || !same(values(uaBlocks.value), securityCurrent.ua_blocks)
        || !same({ enabled: authEnabled.checked, username: authUsername.value },
          { enabled: Boolean(securityCurrent.basic_auth?.enabled), username: currentUsername })
        || Boolean(authPassword.value)
        || cloudflareOnly.checked !== securityCurrent.cloudflare_only
        || loginRate.checked !== securityCurrent.login_rate_limit
        || fail2ban.checked !== securityCurrent.fail2ban,
      body: securityBodyPayload, path: `/api/sites/${encodedDomain}/security`, method: "PUT",
    });
  }

  /* ---- preview / apply ---- */

  const SECTION_CONFIRM_ACTIONS = { config: "update", php: "update", cache: "update", security: "update" };

  async function requestSection(name, entry, dryRun) {
    const body = entry.body();
    if (dryRun) body.dry_run = true;
    else if (SECTION_CONFIRM_ACTIONS[name]) body.confirm = `${SECTION_CONFIRM_ACTIONS[name]}:${domain}`;
    if (!dryRun && name === "security" && previewWarnings.length) body.acknowledge_warnings = acknowledge.checked;
    const result = await api(entry.path, { method: entry.method, body, signal: ctx.signal });
    if (ctx.signal.aborted) return null;
    return result;
  }

  function planRows(name, payload) {
    const changes = Array.isArray(payload?.changes) ? payload.changes : [];
    return section(`${name[0].toUpperCase() + name.slice(1)} plan`, "Dry run — nothing has been written yet",
      changes.length
        // A dry run says what *would* change: the row badge stays neutral
        // (`check-plan`), never the pass/fail vocabulary of an applied change.
        ? el("ul", { class: "wpfy-kv" }, changes.map((change) =>
          el("li", { class: "wpfy-kv-row" },
            el("span", { class: "badge check-plan", text: "plan" }),
            el("span", { class: "wpfy-kv-value", text: String(change) }))))
        : el("p", { class: "wpfy-section-desc", text: "No changes planned." }));
  }

  preview.addEventListener("click", async () => {
    try {
      await withBusy(preview, async () => {
        const rendered = [];
        let warnings = [];
        for (const [name, entry] of dirtyEntries()) {
          const result = await requestSection(name, entry, true);
          if (ctx.signal.aborted) return;
          warnings = warnings.concat(result.warnings || []);
          rendered.push(planRows(name, result));
        }
        previewWarnings = warnings;
        if (warnings.length) {
          rendered.push(section("Warnings", "Acknowledge before applying",
            el("ul", { class: "wpfy-kv" }, warnings.map((warning) =>
              el("li", { class: "wpfy-kv-row" }, el("span", { class: "wpfy-kv-label", text: String(warning) }))))));
        }
        plans.replaceChildren(...rendered);
        previewValid = true;
        actionStatus.textContent = "Preview is current.";
        syncActions();
      });
    } catch (failed) {
      if (!ctx.signal.aborted) {
        plans.replaceChildren(error(`Unable to preview changes: ${failed.message}`));
        previewValid = false;
        syncActions();
      }
    }
  });

  apply.addEventListener("click", async () => {
    const mutating = dirtyEntries().filter(([name]) => SECTION_CONFIRM_ACTIONS[name]);
    if (mutating.length) {
      const confirmed = await confirmAction({
        title: "Apply live site changes?",
        message: `This changes ${mutating.map(([name]) => name).join(", ")} for ${domain}. PHP, security, and cache changes can interrupt the live site.`,
        detail: "Review the preview and warnings before applying.",
        confirmLabel: "Apply changes",
      });
      if (ctx.signal.aborted || !confirmed) return;
    }
    try {
      await withBusy(apply, async () => {
        for (const [name, entry] of dirtyEntries()) {
          const result = await requestSection(name, entry, false);
          if (ctx.signal.aborted) return;
          if (result.job_id) {
            const progress = el("ul", { class: "wpfy-kv" });
            plans.append(section(`${name[0].toUpperCase() + name.slice(1)} progress`, "", progress));
            const job = await pollJob(result.job_id, { signal: ctx.signal, onStep: (steps) => {
              if (ctx.signal.aborted) return;
              progress.replaceChildren(...steps.map((step) => el("li", { class: "wpfy-kv-row" },
                el("span", { class: "wpfy-kv-label", text: step.message || step.name || step.action || String(step) }))));
            } });
            if (ctx.signal.aborted) return;
            if (job.state !== "succeeded") throw new Error(job.result?.error || job.error || `${name} update failed`);
          }
          if (entry.result && result.nginx_test_output) {
            entry.result.replaceChildren(el("pre", { class: "wpfy-site-code", text: result.nginx_test_output }));
          }
        }
        actionStatus.textContent = "Changes applied.";
        previewValid = false;
        syncActions();
        toast("Settings changes applied.");
        navigate(`/site/${encodedDomain}/settings`, { replace: true });
      });
    } catch (failed) {
      if (ctx.signal.aborted) return;
      const nginx = sections.get("nginx");
      if (nginx?.result && failed.payload?.nginx_test_output) {
        nginx.result.replaceChildren(el("pre", { class: "wpfy-site-code", text: failed.payload.nginx_test_output }));
      }
      actionStatus.textContent = `Apply failed: ${failed.message}`;
      toast(`Unable to apply settings: ${failed.message}`, true);
    }
  });

  /* ---- danger zone ---- */

  const dangerProgress = el("div", {});
  const deleteButton = el("button", { class: "btn", type: "button" }, icon("trash"), el("span", { text: "Delete site" }));
  deleteButton.addEventListener("click", async () => {
    // confirmAction hands back exactly what the operator typed and the server
    // gates on it matching the domain. Forward that string; never rebuild it.
    const typed = await confirmAction({
      title: `Delete ${domain}?`, message: "This permanently deletes the managed site.",
      confirmLabel: "Delete site", keyword: domain,
    });
    if (ctx.signal.aborted || typed !== domain) return;
    try {
      await withBusy(deleteButton, async () => {
        const result = await api(`/api/sites/${encodedDomain}`, {
          method: "DELETE", body: { confirm: typed }, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        const job = await pollJob(result.job_id, { signal: ctx.signal, onStep: (steps) => {
          if (ctx.signal.aborted) return;
          dangerProgress.replaceChildren(el("p", { class: "wpfy-section-desc", role: "status",
            text: steps.map((step) => step.message || step.name || step.action || String(step)).slice(-1)[0] || "" }));
        } });
        if (ctx.signal.aborted) return;
        if (job.state !== "succeeded") throw new Error(job.result?.error || job.error || "Site deletion failed.");
        await navigate("/sites");
      });
    } catch (failed) {
      if (!ctx.signal.aborted) {
        dangerProgress.replaceChildren(error(`Unable to delete site: ${failed.message}`));
        toast(`Unable to delete site: ${failed.message}`, true);
      }
    }
  });

  /* ---- edit state ---- */

  const EDIT_SECTIONS = [
    ["Configuration", "config"],
    ["TLS / certificate", "tls"],
    ["Cache", "cache"],
    ["Security", "security"],
    ["Vhost", "nginx"],
  ];

  const EDIT_HINT = "Save updates the site definition and regenerates affected runtime configuration."
    + " Preview before applying.";

  function checkboxField(label, input) {
    return el("label", { class: "form-check" }, input, el("span", { class: "form-check-label", text: label }));
  }

  function editFields(name) {
    if (name === "config") {
      const fields = [
        ["Domain", el("div", { class: "wpfy-state-value", text: site.domain || domain })],
        [["PHP version", configPhp], ["Stack", configFlavor]],
        ["Document root", comingSoon("Document root")],
      ];
      if (phpInputs) {
        fields.push([["Memory limit", phpInputs.php_memory_limit], ["Upload max size", phpInputs.php_upload_max_size]]);
        fields.push([["Max execution time", phpInputs.php_max_execution_time],
          ["Max input time", phpInputs.php_max_input_time]]);
        fields.push(["Max input vars", phpInputs.php_max_input_vars]);
        fields.push(["PHP defaults", checkboxField("Reset PHP settings to defaults", resetPhp)]);
      }
      return fields;
    }
    if (name === "tls") {
      return [
        ["Mode", checkboxField("Enable Let's Encrypt", configSsl)],
        ["State", el("div", { class: "wpfy-state-value", text: dash(site.ssl, isSslEnabled(site) ? "enabled" : "disabled") })],
      ];
    }
    if (name === "cache") {
      if (!cacheCurrent) return [["Cache", el("div", { class: "wpfy-state-value", text: "Cache settings are unavailable." })]];
      return [[["Object cache", objectCache], ["Page cache", pageCache]]];
    }
    if (name === "security") {
      if (!securityCurrent) {
        return [["Security", el("div", { class: "wpfy-state-value", text: "Security settings are unavailable." })]];
      }
      return [
        [["Denied IPs or CIDRs", denyIps], ["Blocked user agents", uaBlocks]],
        ["Basic auth", checkboxField("Enable basic auth", authEnabled)],
        [["Basic auth username", authUsername], ["New basic auth password", authPassword]],
        ["Edge and login shields", el("div", { class: "btn-list" },
          checkboxField("Cloudflare-only access", cloudflareOnly),
          checkboxField("Limit WordPress login attempts", loginRate),
          checkboxField("fail2ban login shield", fail2ban))],
      ];
    }
    if (!nginxContent) return [["Vhost", el("div", { class: "wpfy-state-value", text: "The nginx snippet is unavailable." })]];
    return [["Custom nginx snippet", nginxContent]];
  }

  // Fields are [label, control] pairs, or arrays of such pairs for a two-up
  // row; `control` may itself be a plain input or a wrapper (checkboxField's
  // <label>, a <div> of several checkboxFields). Self-check plus
  // querySelectorAll reaches the real controls at any nesting depth.
  function sectionControls(name) {
    const controls = [];
    editFields(name).forEach((entry) => {
      (Array.isArray(entry[0]) ? entry : [entry]).forEach(([, control]) => {
        if (!(control instanceof HTMLElement)) return;
        if (control.matches("input, select, textarea")) controls.push(control);
        controls.push(...control.querySelectorAll("input, select, textarea"));
      });
    });
    return controls;
  }

  function snapshotSection(name) {
    editSnapshot = sectionControls(name).map((field) => ({ field, value: field.value, checked: field.checked }));
  }

  function restoreSnapshot() {
    if (!editSnapshot) return;
    editSnapshot.forEach(({ field, value, checked }) => { field.value = value; field.checked = checked; });
    editSnapshot = null;
  }

  function editActions() {
    const cancel = el("button", { class: "btn", type: "button", text: "Cancel" });
    cancel.addEventListener("click", () => { restoreSnapshot(); editing = null; draw(); });
    const done = el("button", { class: "btn btn-primary", type: "button", text: "Save changes" });
    done.addEventListener("click", () => { editSnapshot = null; editing = null; draw(); });
    return [cancel, preview, done];
  }

  function drawEdit() {
    const extras = editing === "security" ? denyError
      : editing === "tls" ? el("div", {}, tlsStatus, preflight)
        : editing === "cache" ? el("div", {}, purgeStatus, purge)
          : editing === "nginx" ? nginxResult : null;
    ctx.mount.replaceChildren(stateCard({
      title: "Edit site settings",
      subtitle: "Each section uses the same edit pattern: change values, preview the generated configuration, then save.",
      tabs: EDIT_SECTIONS.map(([label, name]) =>
        [label, () => { snapshotSection(name); editing = name; draw(); }, name === editing]),
      fields: editFields(editing),
      hint: EDIT_HINT,
      status: el("div", { class: "wpfy-site-stack" }, extras, actionStatus, warningAcknowledgement, plans),
      actions: editActions(),
    }));
    syncActions();
  }

  /* ---- read state ---- */

  function editButton(name) {
    const button = el("button", { class: "btn btn-sm", type: "button" }, icon("settings"), el("span", { text: "Edit" }));
    button.addEventListener("click", () => { snapshotSection(name); editing = name; draw(); });
    return button;
  }

  function configurationCard() {
    return section("Configuration", "Preview changes before applying them", kv([
      ["Domain", site.domain || domain],
      ["PHP version", configPhp.value],
      ["Stack", configFlavor.value],
      ["Document root", site.document_root || site.docroot || null],
      ["Memory limit", phpInputs ? phpInputs.php_memory_limit.value : null],
      ["Upload max size", phpInputs ? phpInputs.php_upload_max_size.value : null],
    ]), [editButton("config")]);
  }

  function securityCard() {
    if (!securityCurrent) {
      return section("Security", "Runtime hardening and PHP exposure",
        error(`Unable to load security settings: ${securityLoad.error?.message || "unavailable"}`));
    }
    return section("Security", "Runtime hardening and PHP exposure", kv([
      ["Basic auth", onOff(authEnabled.checked)],
      ["Denied IPs", values(denyIps.value).length ? `${values(denyIps.value).length} entries` : "None"],
      ["Blocked user agents", values(uaBlocks.value).length ? `${values(uaBlocks.value).length} entries` : "None"],
      ["Cloudflare-only", onOff(cloudflareOnly.checked)],
      ["Login rate limit", onOff(loginRate.checked)],
      ["fail2ban shield", onOff(fail2ban.checked)],
    ]), [editButton("security")]);
  }

  function tlsCard() {
    return section("TLS / certificate", "Issuance only runs after DNS/IP preflight passes",
      el("div", { class: "wpfy-section-body" },
        kv([
          ["Mode", configSsl.checked ? "Let's Encrypt" : "Disabled"],
          ["State", dash(site.ssl, configSsl.checked ? "enabled" : "disabled")],
        ]),
        el("div", { class: "wpfy-site-operation-bar" }, preflight),
        tlsStatus),
      [editButton("tls")]);
  }

  function cacheCard() {
    if (!cacheCurrent) {
      return section("Cache", "Site-local cache services",
        error(`Unable to load cache settings: ${cacheLoad.error?.message || "unavailable"}`));
    }
    const label = (select) => select.options[select.selectedIndex]?.text || select.value;
    return section("Cache", "Site-local cache services",
      el("div", { class: "wpfy-section-body" },
        kv([["Object cache", label(objectCache)], ["Page cache", label(pageCache)]]),
        el("div", { class: "wpfy-site-operation-bar" }, purge),
        purgeStatus),
      [editButton("cache")]);
  }

  function vhostCard() {
    const snippet = nginxContent ? nginxContent.value.trim() : "";
    return section("Vhost preview", "Generated configuration is inspected before apply",
      el("div", { class: "wpfy-section-body" },
        snippet
          ? el("pre", { class: "wpfy-site-code", text: snippet })
          : el("div", { class: "wpfy-empty-surface" },
            icon("terminal-2", "icon"),
            el("p", { class: "wpfy-empty-title", text: "No custom snippet" }),
            el("p", { class: "wpfy-empty-copy", text: "The generated default vhost is not exposed by the panel API." })),
        nginxResult),
      [comingSoon("Full preview"), editButton("nginx")]);
  }

  function drawRead() {
    ctx.mount.replaceChildren(
      el("div", { class: "wpfy-site-grid" }, configurationCard(), securityCard()),
      el("div", { class: "wpfy-site-grid" }, tlsCard(), cacheCard()),
      vhostCard(),
      plans,
      el("div", { class: "wpfy-site-operation-bar wpfy-site-operation-bar--end" },
        actionStatus, warningAcknowledgement, preview, apply),
      el("section", { class: "wpfy-site-danger" },
        el("h2", { text: "Danger zone" }),
        el("p", { text: "Delete requires typing the full domain. Site data and credentials are removed only after confirmation." }),
        el("div", { class: "wpfy-site-operation-bar" }, deleteButton),
        dangerProgress));
    syncActions();
  }

  function draw() {
    if (editing) drawEdit();
    else drawRead();
  }

  draw();
}
