import { el, icon, api, withBusy, pollJob, stepText, registerPage } from "./panel.js";

const STORAGE_KEY = "wpfy.site-create";
const WORDPRESS_FLAVORS = new Set(["wp", "wpfc", "wpredis", "wpsc", "wprocket", "wpce", "wpsubdir", "wpsubdomain"]);
const FLAVORS = [
  ["wp", "WordPress"], ["php", "PHP"], ["html", "Static HTML"],
];
const PHP_VERSIONS = ["", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4"];
const PAGE_CACHES = [
  ["none", "None"], ["wpfc", "FastCGI cache"], ["wp-super-cache", "WP Super Cache"], ["w3-total-cache", "W3 Total Cache"],
  ["cache-enabler", "Cache Enabler"], ["wp-fastest-cache", "WP Fastest Cache"], ["wp-rocket", "WP Rocket"], ["flying-press", "FlyingPress"],
];
const DEFAULT_STATE = {
  domain: "",
  flavor: "wp",
  php_version: "",
  letsencrypt: "default",
  dns_provider: "cloudflare",
  enable_sftp: false,
  object_cache: "none",
  page_cache: "none",
  admin_user: "",
  admin_email: "",
  admin_password: "",
  wp_version: "",
  multisite: "no",
};

function isWordPress(state) {
  return WORDPRESS_FLAVORS.has(state.flavor);
}

function restoredState() {
  try {
    const stored = JSON.parse(sessionStorage.getItem(STORAGE_KEY));
    if (!stored || typeof stored !== "object") return { ...DEFAULT_STATE };
    return {
      ...DEFAULT_STATE,
      ...Object.fromEntries(Object.keys(DEFAULT_STATE).map((key) => [key, stored[key] ?? DEFAULT_STATE[key]])),
      flavor: FLAVORS.some(([value]) => value === stored.flavor) ? stored.flavor : DEFAULT_STATE.flavor,
      php_version: PHP_VERSIONS.includes(stored.php_version) ? stored.php_version : DEFAULT_STATE.php_version,
      letsencrypt: ["default", "wildcard", "off"].includes(stored.letsencrypt) ? stored.letsencrypt : DEFAULT_STATE.letsencrypt,
      dns_provider: stored.dns_provider === "cloudflare" ? "cloudflare" : DEFAULT_STATE.dns_provider,
      object_cache: ["none", "redis"].includes(stored.object_cache) ? stored.object_cache : DEFAULT_STATE.object_cache,
      page_cache: PAGE_CACHES.some(([value]) => value === stored.page_cache) ? stored.page_cache : DEFAULT_STATE.page_cache,
      admin_password: typeof stored.admin_password === "string" ? stored.admin_password : "",
      wp_version: typeof stored.wp_version === "string" ? stored.wp_version : "",
      multisite: stored.multisite === "yes" ? "yes" : "no",
      enable_sftp: stored.enable_sftp === true,
    };
  } catch {
    return { ...DEFAULT_STATE };
  }
}

function save(state) {
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(state));
}

function domainError(value) {
  const domain = value.trim().toLowerCase();
  if (!domain) return "Enter a domain.";
  if (!domain.includes(".") || /[\s/:]/.test(domain)) return "Enter a domain without a scheme, path, or spaces.";
  if (!domain.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) {
    return "Each domain label must use letters, numbers, or hyphens without starting or ending with a hyphen.";
  }
  return "";
}

function emailError(value) {
  return value && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) ? "Enter a valid admin email address." : "";
}

/* Client-side stand-in for the server's generated secret: filling the field
   lets the operator see (and keep) what will be sent, while a blank field
   still defers to the server-side generator. */
function generatedPassword(length = 16) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const random = crypto.getRandomValues(new Uint32Array(length));
  return Array.from(random, (value) => alphabet[value % alphabet.length]).join("");
}

/* panel.js keeps its clipboard helper private, so repeat the same
   async-API-first fallback here: the panel may be served over plain HTTP on a
   LAN address, where navigator.clipboard does not exist. */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    /* fall through to execCommand */
  }
  const area = el("textarea", { class: "visually-hidden", "aria-hidden": "true" });
  area.value = text;
  document.body.append(area);
  area.focus();
  area.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } finally {
    area.remove();
  }
  if (!copied) throw new Error("Clipboard unavailable.");
}

function credentialValue(value) {
  return value === undefined || value === null || value === "" ? "—" : String(value);
}

function credentialRow(label, value, href = null) {
  const status = el("span", { class: "text-secondary small flex-shrink-0" });
  const display = href
    ? el("a", { class: "font-monospace text-break", href, target: "_blank", rel: "noopener noreferrer", text: value })
    : el("span", { class: "font-monospace text-break", text: value });
  const row = el("div", {
    class: "list-group-item list-group-item-action d-flex justify-content-between align-items-center gap-3",
    role: "button", tabindex: 0,
  }, el("span", { class: "d-flex gap-2 flex-wrap" },
    el("span", { class: "text-secondary", text: `${label}:` }), display), status);
  const copy = async () => {
    try {
      await copyText(value);
      status.textContent = "Copied";
    } catch {
      status.textContent = "Copy failed";
    }
    window.setTimeout(() => { status.textContent = ""; }, 2000);
  };
  row.addEventListener("click", (event) => {
    if (event.target.closest("a")) return;
    void copy();
  });
  row.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    void copy();
  });
  return row;
}

/* The create job hands credentials back exactly once. Group them so the
   operator can copy one value or take the whole block in a single click.
   Payload keys arrive flat; anything the running backend does not send yet
   renders as an em dash rather than "undefined". */
function credentialsBlock(domain, oneTime, fallback, scheme = "https") {
  const url = `${scheme}://${domain}`;
  const sections = [
    ["Site", [
      ["URL", url, url],
      ["SFTP host", credentialValue(oneTime.sftp_host)],
      ["SFTP port", credentialValue(oneTime.sftp_port)],
      ["Site user", credentialValue(oneTime.sftp_user)],
      ["Password", credentialValue(oneTime.sftp_password)],
    ]],
    ["Database", [
      ["Host", credentialValue(oneTime.db_host)],
      ["Port", credentialValue(oneTime.db_port)],
      ["Name", credentialValue(oneTime.db_name)],
      ["User", credentialValue(oneTime.db_user)],
      ["Password", credentialValue(oneTime.db_password)],
    ]],
    ["WordPress", [
      ["Admin email", credentialValue(oneTime.admin_email ?? fallback.adminEmail)],
      ["Admin user", credentialValue(oneTime.admin_user ?? fallback.adminUser)],
      ["Admin password", credentialValue(oneTime.wordpress_admin_password ?? fallback.adminPassword)],
      ["wp-admin URL", `${url}/wp-admin`, `${url}/wp-admin`],
    ]],
  ];
  const copyAllText = sections
    .map(([title, rows]) => [title, ...rows.map(([label, value]) => `${label}: ${value}`)].join("\n"))
    .join("\n\n");
  const copyAll = el("button", { class: "btn btn-outline-primary btn-sm flex-shrink-0", type: "button", text: "Copy all" });
  copyAll.addEventListener("click", async () => {
    try {
      await copyText(copyAllText);
      copyAll.textContent = "Copied";
    } catch {
      copyAll.textContent = "Copy failed";
    }
    window.setTimeout(() => { copyAll.textContent = "Copy all"; }, 2000);
  });
  return el("div", { class: "mt-3" },
    el("div", { class: "small fw-bold text-danger mb-1", text: "SAVE THESE NOW" }),
    el("div", { class: "d-flex flex-wrap align-items-center justify-content-between gap-2 mb-2" },
      el("h3", { class: "card-title mb-0", text: "One-time credentials" }), copyAll),
    el("div", { class: "alert alert-warning d-flex justify-content-between align-items-center gap-3", role: "alert" },
      el("span", { text: "These values are shown once. Copy them before leaving this page." })),
    sections.map(([title, rows]) => el("section", { class: "mb-3" },
      el("h4", { class: "mb-2", text: title }),
      el("div", { class: "list-group" }, rows.map(([label, value, href]) => credentialRow(label, value, href))))));
}

function inputField(label, input, errorNode = null, span = "col-md-6") {
  return el("div", { class: span }, el("label", { class: "form-label", for: input.id, text: label }), input, errorNode);
}

function selectOptions(values, selected) {
  return values.map(([value, label]) => el("option", { value, selected: value === selected, text: label }));
}

function summaryValue(value, fallback = "Server default") {
  return value || fallback;
}

registerPage("site-create", (ctx) => {
  ctx.header({ icon: "plus",
    title: "Create site",
    subtitle: "Configure a new isolated site. WordPress-specific options follow after the runtime basics.",
    breadcrumb: [["/dashboard", "Dashboard"], ["/sites", "Sites"], [null, "Create site"]],
  });

  let state = restoredState();
  let step = 1;
  let errors = {};
  /* The Pen puts the step pills above the card, not inside it, so the two are
     separate mounts and only the card is replaced between stages. */
  const steps = el("div", { class: "wpfy-state-tabs", role: "list", "aria-live": "polite" });
  const card = el("section", { class: "wpfy-state-card" });
  ctx.mount.append(steps, card);

  function update(key, value) {
    state[key] = value;
    save(state);
  }

  function validate(target) {
    const next = {};
    if (target >= 1) {
      const message = domainError(state.domain);
      if (message) next.domain = message;
    }
    if (target >= 2 && isWordPress(state)) {
      const message = emailError(state.admin_email.trim());
      if (message) next.admin_email = message;
    }
    errors = next;
    return Object.keys(errors).length === 0;
  }

  /* Correcting a field re-renders nothing: a full re-render rebuilds the input
     and drops the caret, so the message and the invalid class are swapped in
     place. The key stays present once a field has failed validation, so the
     error keeps tracking the value in both directions. */
  function liveError(key, message, input, node) {
    if (errors[key] === undefined) return;
    errors[key] = message;
    input.classList.toggle("is-invalid", Boolean(message));
    node.textContent = message;
  }

  /* `completed` puts the flow past step 3, so every pill reads as done. */
  function stepIndicator(completed = false) {
    const current = completed ? 4 : step;
    steps.setAttribute("aria-label", `Site creation step ${completed ? 3 : step} of 3`);
    steps.replaceChildren(...["Site", "WordPress", "Review"].map((label, index) => {
      const position = index + 1;
      const done = position < current;
      const active = position === current;
      return el("div", {
        class: `wpfy-state-tab wpfy-state-tab--inert wpfy-step-tab${active ? " active" : ""}${done ? " done" : ""}`,
        role: "listitem",
      },
      el("span", { class: "wpfy-step-tab-index", text: done ? "✓" : String(position) }),
      el("span", { text: label }));
    }));
  }

  function footer(...children) {
    return el("div", { class: "wpfy-state-actions" }, children);
  }

  function renderSite() {
    const domain = el("input", {
      id: "site-create-domain", class: `form-control${errors.domain ? " is-invalid" : ""}`, type: "text", autocomplete: "off",
      spellcheck: false, value: state.domain, "aria-describedby": "site-create-domain-error", placeholder: "example.com",
    });
    const domainMessage = el("div", { id: "site-create-domain-error", class: "invalid-feedback d-block", text: errors.domain || "" });
    const flavor = el("select", { id: "site-create-flavor", class: "form-select" }, selectOptions(FLAVORS, state.flavor));
    const php = el("select", { id: "site-create-php", class: "form-select" }, PHP_VERSIONS.map((value) =>
      el("option", { value, selected: value === state.php_version, text: value || "Server default" })));
    domain.addEventListener("input", () => {
      update("domain", domain.value);
      liveError("domain", domainError(domain.value), domain, domainMessage);
    });
    flavor.addEventListener("change", () => update("flavor", flavor.value));
    php.addEventListener("change", () => update("php_version", php.value));
    const next = el("button", { class: "btn btn-primary", type: "button", text: "Continue" });
    next.addEventListener("click", () => {
      if (!validate(1)) return render();
      step = 2;
      render();
    });
    /* Read-only echo of the choices made on step 2 — the Pen tints the ones
       that are on. They are set on the Options step, not here. */
    const options = [
      ["Let's Encrypt", state.letsencrypt === "off" ? "Off" : state.letsencrypt, state.letsencrypt !== "off"],
      ["Object cache", state.object_cache === "redis" ? "Redis" : "None", state.object_cache === "redis"],
      ["SFTP", state.enable_sftp ? "On" : "Off", state.enable_sftp],
    ].map(([label, value, on]) => el("div", { class: `wpfy-option${on ? " is-on" : ""}` },
      el("b", { text: label }), el("span", { text: value })));
    stepIndicator();
    card.replaceChildren(
      el("div", { class: "wpfy-state-card-head" },
        el("h2", { class: "wpfy-state-card-title", text: "Site basics" }),
        el("p", { class: "wpfy-state-card-subtitle", text: "Choose the address and runtime for this site." })),
      el("div", { class: "row" },
        inputField("Domain", domain, domainMessage, "col-md-4"),
        inputField("Stack", flavor, null, "col-md-4"),
        inputField("PHP version", php, null, "col-md-4")),
      el("div", { class: "wpfy-group-label", text: "Runtime options" }),
      el("div", { class: "wpfy-option-grid" }, options),
      footer(
        el("a", { class: "btn", href: "/sites", dataset: { route: "true" }, icon: "x", text: "Cancel" }),
        next));
  }

  function renderOptions() {
    const ssl = el("select", { id: "site-create-ssl", class: "form-select" }, selectOptions([
      ["default", "Let's Encrypt"], ["wildcard", "Let's Encrypt wildcard"], ["off", "Off"],
    ], state.letsencrypt));
    const sftp = el("input", { id: "site-create-sftp", class: "form-check-input", type: "checkbox", checked: state.enable_sftp });
    ssl.addEventListener("change", () => { update("letsencrypt", ssl.value); render(); });
    sftp.addEventListener("change", () => update("enable_sftp", sftp.checked));
    const fields = [
      inputField("SSL", ssl),
      el("div", { class: "col-md-6 d-flex align-items-end" }, el("label", { class: "form-check" }, sftp,
        el("span", { class: "form-check-label", text: "SFTP access" }))),
    ];
    if (state.letsencrypt === "wildcard") {
      const dns = el("select", { id: "site-create-dns-provider", class: "form-select" }, selectOptions([["cloudflare", "Cloudflare"]], state.dns_provider));
      dns.addEventListener("change", () => update("dns_provider", dns.value));
      fields.push(inputField("DNS provider", dns));
      fields.push(el("div", { class: "col-md-6 align-self-end" }, el("p", { class: "text-secondary small mb-0", text: "DNS is checked when the certificate is issued during creation. If it fails, the site is created without SSL and you can retry from Settings." })));
    }
    if (isWordPress(state)) {
      const objectCache = el("select", { id: "site-create-object-cache", class: "form-select" }, selectOptions([["none", "None"], ["redis", "Redis"]], state.object_cache));
      const pageCache = el("select", { id: "site-create-page-cache", class: "form-select" }, selectOptions(PAGE_CACHES, state.page_cache));
      const adminUser = el("input", { id: "site-create-admin-user", class: "form-control", type: "text", autocomplete: "username", value: state.admin_user });
      const adminEmail = el("input", {
        id: "site-create-admin-email", class: `form-control${errors.admin_email ? " is-invalid" : ""}`, type: "email", autocomplete: "email",
        value: state.admin_email, "aria-describedby": "site-create-admin-email-error",
      });
      const adminEmailMessage = el("div", { id: "site-create-admin-email-error", class: "invalid-feedback d-block", text: errors.admin_email || "" });
      const adminPassword = el("input", {
        id: "site-create-admin-password", class: "form-control", type: "password",
        autocomplete: "new-password", value: state.admin_password,
      });
      const generate = el("button", { id: "site-create-generate-password", class: "btn btn-outline-secondary", type: "button", text: "Generate" });
      const wpVersion = el("input", {
        id: "site-create-wp-version", class: "form-control", type: "text", autocomplete: "off",
        placeholder: "latest", value: state.wp_version,
      });
      const multisite = el("select", { id: "site-create-multisite", class: "form-select" }, selectOptions([["no", "No"], ["yes", "Yes"]], state.multisite));
      generate.addEventListener("click", () => {
        adminPassword.value = generatedPassword();
        update("admin_password", adminPassword.value);
      });
      adminPassword.addEventListener("input", () => update("admin_password", adminPassword.value));
      wpVersion.addEventListener("input", () => update("wp_version", wpVersion.value));
      multisite.addEventListener("change", () => update("multisite", multisite.value));
      objectCache.addEventListener("change", () => update("object_cache", objectCache.value));
      pageCache.addEventListener("change", () => update("page_cache", pageCache.value));
      adminUser.addEventListener("input", () => update("admin_user", adminUser.value));
      adminEmail.addEventListener("input", () => {
        update("admin_email", adminEmail.value);
        liveError("admin_email", emailError(adminEmail.value.trim()), adminEmail, adminEmailMessage);
      });
      fields.push(
        inputField("Object cache", objectCache), inputField("Page cache", pageCache),
        inputField("Admin username", adminUser),
        el("div", { class: "col-md-6" },
          el("label", { class: "form-label", for: adminPassword.id, text: "Admin password" }),
          el("div", { class: "d-flex gap-2" }, adminPassword, generate),
          el("div", { class: "form-text", text: "Leave blank to generate on the server; shown once after creation." })),
        inputField("Admin email", adminEmail, adminEmailMessage),
        el("div", { class: "col-md-6" },
          el("label", { class: "form-label", for: wpVersion.id, text: "WordPress version" }), wpVersion,
          el("div", { class: "form-text", text: "Blank downloads the latest release." })),
        el("div", { class: "col-md-6" },
          el("label", { class: "form-label", for: multisite.id, text: "Multisite" }), multisite,
          el("div", { class: "form-text", text: "Network setup is not automated yet; Yes still creates a subdirectory single site." })));
    }
    const back = el("button", { class: "btn", type: "button", text: "Back" });
    const next = el("button", { class: "btn btn-primary", type: "button", text: "Review" });
    back.addEventListener("click", () => { step = 1; errors = {}; render(); });
    next.addEventListener("click", () => {
      if (!validate(2)) return render();
      step = 3;
      render();
    });
    stepIndicator();
    card.replaceChildren(
      el("div", { class: "wpfy-state-card-head" },
        el("h2", { class: "wpfy-state-card-title", text: "WordPress and runtime options" }),
        el("p", { class: "wpfy-state-card-subtitle", text: "These values are applied during creation; advanced changes remain available from the site later." })),
      el("div", { class: "row" }, fields),
      el("div", { class: "wpfy-state-note", role: "note" }, icon("info-circle"),
        el("p", { text: "Certificate issuance waits for DNS/IP preflight. If DNS fails, the site can still be created and TLS retried later from Settings." })),
      footer(back, next));
  }

  function requestBody(dryRun = false) {
    const body = {
      domain: state.domain.trim().toLowerCase(),
      flavor: state.flavor,
      letsencrypt: state.letsencrypt,
      enable_sftp: state.enable_sftp,
      ...(state.php_version ? { php_version: state.php_version } : {}),
      ...(state.letsencrypt === "wildcard" ? { dns_provider: state.dns_provider } : {}),
      ...(isWordPress(state) ? {
        // "none" is the server's own default, and sending it is not inert:
        // the create job treats *any* cache key as "configure caching", which
        // rebuilds the scaffold, restarts the runtime, and wires the Redis
        // backend for a site that asked for neither.
        ...(state.object_cache !== "none" ? { object_cache: state.object_cache } : {}),
        ...(state.page_cache !== "none" ? { page_cache: state.page_cache } : {}),
        ...(state.admin_user.trim() ? { admin_user: state.admin_user.trim() } : {}),
        ...(state.admin_email.trim() ? { admin_email: state.admin_email.trim() } : {}),
        ...(state.admin_password ? { admin_password: state.admin_password } : {}),
        ...(state.wp_version.trim() ? { wp_version: state.wp_version.trim() } : {}),
        multisite: state.multisite === "yes" ? "yes" : "no",
      } : {}),
    };
    return dryRun ? { ...body, dry_run: true } : body;
  }

  function reviewRows() {
    const entries = [
      ["Domain", summaryValue(state.domain)], ["Stack", FLAVORS.find(([value]) => value === state.flavor)?.[1] || state.flavor],
      ["PHP version", summaryValue(state.php_version)], ["SSL", state.letsencrypt === "default" ? "Let's Encrypt" : state.letsencrypt === "wildcard" ? "Let's Encrypt wildcard" : "Off"],
      ["SFTP", state.enable_sftp ? "Enabled" : "Off"],
    ];
    if (state.letsencrypt === "wildcard") entries.push(["DNS provider", state.dns_provider]);
    if (isWordPress(state)) entries.push(
      ["Object cache", state.object_cache], ["Page cache", state.page_cache], ["Admin username", summaryValue(state.admin_user)], ["Admin email", summaryValue(state.admin_email)],
      ["Admin password", state.admin_password ? "Provided" : "Generated on the server"],
      ["WordPress version", summaryValue(state.wp_version, "latest")], ["Multisite", state.multisite === "yes" ? "Yes" : "No"],
    );
    /* The Pen splits the summary across two key/value columns, filling the
       left one first. */
    const half = Math.ceil(entries.length / 2);
    const column = (rows) => el("dl", { class: "wpfy-kv" }, rows.map(([label, value]) =>
      el("div", { class: "wpfy-kv-row" }, el("dt", { text: label }), el("dd", { text: value }))));
    return el("div", { class: "wpfy-two-col" }, column(entries.slice(0, half)), column(entries.slice(half)));
  }

  function renderPlan(plan) {
    const changes = Array.isArray(plan.changes) ? plan.changes : [];
    const restarts = Array.isArray(plan.restarts) ? plan.restarts : [];
    /* The dry-run caveat is already stated in the panel this renders into. */
    return el("div", { class: "alert alert-info mb-0", role: "status" },
      el("div", {}, el("strong", { text: "Changes" }),
        changes.length ? el("ul", { class: "mb-0" }, changes.map((change) => el("li", { text: String(change) }))) : el("span", { class: "ms-2", text: "None reported." })),
      restarts.length ? el("div", { class: "mt-2" }, el("strong", { text: "Restarts" }), el("ul", { class: "mb-0" }, restarts.map((restart) => el("li", { text: String(restart) })))) : null);
  }

  function renderReview(message = null) {
    const previewResult = el("div", {});
    const preview = el("button", { class: "btn", type: "button", icon: "eye", text: "Preview plan" });
    const create = el("button", { class: "btn btn-primary", type: "button", icon: "plus", text: "Create site" });
    const back = el("button", { class: "btn", type: "button", icon: "arrow-left", text: "Back" });
    back.addEventListener("click", () => { step = 2; errors = {}; render(); });
    preview.addEventListener("click", async () => {
      try {
        await withBusy(preview, async () => {
          const plan = await api("/api/sites", { method: "POST", body: requestBody(true), signal: ctx.signal });
          if (ctx.signal.aborted) return;
          previewResult.replaceChildren(renderPlan(plan));
        });
        if (ctx.signal.aborted) return;
      } catch (error) {
        if (ctx.signal.aborted) return;
        previewResult.replaceChildren(el("div", { class: "alert alert-danger mb-0", role: "alert", text: error.message }));
      }
    });
    create.addEventListener("click", async () => {
      if (!validate(2)) return render();
      let polling = false;
      try {
        await withBusy(create, async () => {
          const response = await api("/api/sites", { method: "POST", body: requestBody(), signal: ctx.signal });
          if (ctx.signal.aborted) return;
          if (!response.job_id) throw new Error("The server did not return a site creation job.");
          polling = true;
          const progress = renderProgress();
          const job = await pollJob(response.job_id, {
            signal: ctx.signal,
            onStep: (steps) => {
              if (!ctx.signal.aborted) progress.replaceChildren(...steps.map((item) => el("li", { text: stepText(item) })));
            },
          });
          if (ctx.signal.aborted) return;
          if (job.state === "succeeded") renderSuccess(job);
          // `fail_job` puts the reason in `result.error`; the job payload has no
          // top-level error field, so reading one discards every real message.
          else renderFailure(job.result?.error || "Site creation failed.");
        });
        if (ctx.signal.aborted) return;
      } catch (error) {
        if (ctx.signal.aborted) return;
        if (polling) renderPollFailure(error.message);
        else renderReview(error.message);
      }
    });
    stepIndicator();
    /* `replaceChildren` stringifies a null argument into the literal text
       "null", so the optional error block is spread, not passed inline. */
    card.replaceChildren(
      el("div", { class: "wpfy-state-card-head" },
        el("h2", { class: "wpfy-state-card-title", text: "Review" }),
        el("p", { class: "wpfy-state-card-subtitle", text: "Confirm exactly what will be sent to the server." })),
      ...(message ? [el("div", { class: "alert alert-danger", role: "alert", text: message })] : []),
      reviewRows(),
      el("div", { class: "wpfy-preview-panel" },
        el("div", { class: "wpfy-preview-head" },
          el("h3", { text: "Preview plan" }),
          preview),
        el("p", { text: "Preview performs a dry run: it reports planned changes and restarts without creating a site or validating cache/SFTP runtime work." }),
        previewResult),
      footer(back, create));
  }

  function renderProgress() {
    const progress = el("ul", { class: "wpfy-step-log", "aria-live": "polite" });
    card.replaceChildren(
      el("div", { class: "wpfy-state-card-head" },
        el("div", { class: "spinner-border text-primary", role: "status" }, el("span", { class: "visually-hidden", text: "Creating site" })),
        el("h2", { class: "wpfy-state-card-title", text: `Creating ${state.domain.trim().toLowerCase()}` }),
        el("p", { class: "wpfy-state-card-subtitle", text: "The site is being created. Keep this page open while the job runs." })),
      progress);
    return progress;
  }

  function renderSuccess(job) {
    sessionStorage.removeItem(STORAGE_KEY);
    const result = job.result || {};
    const domain = state.domain.trim().toLowerCase();
    const touched = Array.isArray(result.touched) ? result.touched : [];
    ctx.header({ title: "Create site", subtitle: "The isolated site was created successfully.",
      breadcrumb: [["/dashboard", "Dashboard"], ["/sites", "Sites"], [null, "Create site"]] });
    const factValue = (value) => value === null || value === undefined || value === "" ? "—" : String(value);
    const facts = [
      ["Runtime", result.runtime?.message || (result.runtime?.ok === false ? "Failed" : null)],
      ["Page cache", result.cache?.page_cache],
      ["Object cache", result.cache?.object_cache],
      ["SFTP", result.sftp?.message || (state.enable_sftp ? null : "Off")],
      ["Paths written", touched.length ? `${touched.length} path${touched.length === 1 ? "" : "s"}` : null],
    ];
    const factsList = el("dl", { class: "wpfy-kv" }, facts.map(([label, value]) =>
      el("div", { class: "wpfy-kv-row" }, el("dt", { text: label }), el("dd", { text: factValue(value) }))));
    const paths = touched.length ? el("details", { class: "mt-3" },
      el("summary", { text: "View paths written" }),
      el("ul", { class: "mt-2 mb-0 font-monospace small text-break" }, touched.map((path) => el("li", { text: String(path) })))) : null;
    const again = el("button", { class: "btn", type: "button", icon: "plus", text: "Create another" });
    again.addEventListener("click", () => {
      state = { ...DEFAULT_STATE };
      errors = {};
      step = 1;
      card.className = "wpfy-state-card";
      render();
    });
    stepIndicator(true);
    const summary = el("section", { class: "wpfy-state-card" },
      el("div", { class: "wpfy-state-card-head" },
        el("h2", { class: "wpfy-state-card-title", text: domain }),
        el("p", { class: "wpfy-state-card-subtitle", text: "Creation summary" })),
      factsList,
      ...(paths ? [paths] : []));
    // Credentials are shown exactly once, in the Pen's right-hand column.
    const credentials = job.one_time
      ? credentialsBlock(domain, job.one_time, {
        adminUser: state.admin_user.trim() || "admin",
        adminEmail: state.admin_email.trim() || `admin@${domain}`,
        adminPassword: state.admin_password,
      }, state.letsencrypt === "off" ? "http" : "https")
      : null;
    /* The Pen's success screen has no card around the whole stage: the banner,
       the two columns and the actions sit directly on the page. */
    card.className = "wpfy-create-success";
    card.replaceChildren(
      el("div", { class: "wpfy-state-note", role: "status" }, icon("circle-check"),
        el("div", {},
          el("b", { text: "Site created" }),
          el("p", { text: `${domain} is ready to manage.` }))),
      credentials ? el("div", { class: "wpfy-two-col" }, summary, credentials) : summary,
      el("div", { class: "wpfy-state-actions" }, again,
        el("a", { class: "btn btn-primary", href: `/site/${encodeURIComponent(domain)}/overview`, dataset: { route: "true" }, icon: "arrow-right", text: "Manage site" })));
  }

  function renderFailure(message) {
    const back = el("button", { class: "btn btn-primary", type: "button", text: "Back to the form" });
    back.addEventListener("click", () => renderReview());
    card.replaceChildren(
      el("div", { class: "alert alert-danger", role: "alert", text: message }),
      el("div", { class: "wpfy-state-actions" }, back));
  }

  function renderPollFailure(message) {
    card.replaceChildren(
      el("div", { class: "alert alert-danger", role: "alert", text: message }),
      el("div", { class: "wpfy-state-actions" },
        el("a", { class: "btn btn-primary", href: "/events", dataset: { route: "true" }, text: "Open Events" })));
  }

  function render() {
    card.className = "wpfy-state-card";
    ctx.header({ title: "Create site",
      subtitle: step === 1
        ? "Configure a new isolated site. WordPress-specific options follow after the runtime basics."
        : "Configure a new isolated site in three deliberate steps.",
      breadcrumb: [["/dashboard", "Dashboard"], ["/sites", "Sites"], [null, "Create site"]],
    });
    if (step === 1) renderSite();
    else if (step === 2) renderOptions();
    else renderReview();
  }

  render();
});
