/* Host firewall rules and fail2ban enforcement status.
 *
 * One route, three Pen states, switched by a control on the page rather than
 * by navigation: the firewall overview, "Manage firewall ports" (opened by
 * Add port) and "Manage banned IPs" (opened by Ban IP / Unban IP).
 *
 * The panel API exposes no ban, unban, or banned-address read, so the bans
 * panel renders its controls disabled and says so rather than pretending.
 */

import {
  registerPage, el, icon, api, toast, confirmAction, withBusy, pollJob, stepText, emptyRow,
} from "./panel.js";

const COLUMNS = ["Port", "Action", "Source", "Comment"];
const HEADERS = {
  overview: ["Firewall", "Manage host firewall intent without hiding the rules that protect SSH, HTTP, HTTPS, and panel exposure."],
  ports: ["Manage firewall ports", "Add a custom UFW rule or remove a custom rule without changing the required SSH/HTTP/HTTPS entries."],
  bans: ["Manage banned IPs", "Manually ban or unban an address in the panel/SSH fail2ban workflow."],
};

/* ---- Pen setup-panel pieces (styling lives in panel.css) ---------------- */

/** Section labels for the field groups below, not a wizard: the panel shows
 *  every field at once, so these are spans and not dead controls. */
function setupTabs(labels) {
  return el("div", { class: "wpfy-setup-tabs" },
    labels.map((label, index) => el("span", { class: index ? "" : "is-active", text: label })));
}

function setupField(label, control) {
  return el("div", { class: "wpfy-setup-field" },
    el("label", { for: control.id || null, text: label }), control);
}

const setupRow = (...children) => el("div", { class: "wpfy-setup-row" }, children);
const setupNote = (text) => el("p", { class: "wpfy-setup-note" }, icon("info-circle"), el("span", { text }));

function setupPanel({ title, description, tabs, fields, note, actions }) {
  return el("section", { class: "wpfy-setup" },
    el("div", { class: "wpfy-setup-head" },
      el("h2", { class: "wpfy-setup-title", text: title }),
      el("p", { class: "wpfy-setup-desc", text: description })),
    setupTabs(tabs),
    el("div", { class: "wpfy-setup-form" }, fields),
    setupNote(note),
    el("div", { class: "wpfy-setup-actions" }, actions));
}

const comingSoon = (label, primary = false) => el("button", {
  class: primary ? "btn btn-primary" : "btn", type: "button",
  disabled: true, title: "Coming Soon", text: label,
});

function listRow(title, meta, action) {
  return el("div", { class: "wpfy-setup-list-row" },
    el("div", { class: "wpfy-setup-list-copy" },
      el("span", { class: "wpfy-setup-list-title", text: title }),
      el("span", { class: "wpfy-setup-list-meta", text: meta })),
    action);
}

/* ---- payload shaping ---------------------------------------------------- */

/** The firewall endpoint reports enforcement, not the fail2ban unit, so the
 *  state row says what was actually measured. */
function enforcementState(enforcement) {
  if (enforcement.wpfy_chain_attached === true && enforcement.ipv4_active === true) return "enforced";
  if (enforcement.ipv4_active === undefined) return "not reported";
  return "degraded";
}

function strip(ports) {
  if (!ports.installed) return ["UFW is not installed", "No host firewall is managing incoming traffic", "NOT INSTALLED", "wpfy-pill wpfy-pill--danger"];
  if (ports.checked === false) return ["Firewall state unavailable", ports.message || "The firewall state could not be read", "UNKNOWN", "wpfy-pill wpfy-pill--warn"];
  const defaults = `Default incoming ${ports.default_incoming || "unknown"} · outgoing ${ports.default_outgoing || "unknown"}`;
  return ports.active
    ? ["UFW is enabled", defaults, "ACTIVE", "wpfy-pill"]
    : ["UFW is disabled", defaults, "DISABLED", "wpfy-pill wpfy-pill--warn"];
}

registerPage("firewall", async (ctx) => {
  let state = null;
  let exposure = null;
  let view = "overview";

  function header() {
    const [title, subtitle] = HEADERS[view];
    ctx.header({
      title, subtitle,
      breadcrumb: [["/dashboard", "Dashboard"], [null, "Firewall"]],
    });
  }

  function show(...nodes) {
    if (ctx.signal.aborted) return;
    header();
    ctx.mount.replaceChildren(...nodes.filter(Boolean));
  }

  async function refresh() {
    const [firewallResult, settingsResult] = await Promise.allSettled([
      api("/api/firewall", { signal: ctx.signal }),
      api("/api/settings", { signal: ctx.signal }),
    ]);
    if (ctx.signal.aborted) return;
    if (firewallResult.status === "rejected") {
      view = "overview";
      show(setupPanel({
        title: "Firewall state could not be read",
        description: `The panel could not read the host firewall: ${firewallResult.reason.message}`,
        tabs: ["Status", "Ports", "Enforcement", "Review"],
        fields: [],
        note: "No rules are shown because no reliable read was returned.",
        actions: [],
      }));
      return;
    }
    state = firewallResult.value || {};
    exposure = settingsResult.status === "fulfilled" ? settingsResult.value?.exposure || {} : null;
    render();
  }

  function render() {
    if (view === "ports") return show(...renderPortsPanel());
    if (view === "bans") return show(...renderBansPanel());
    return show(...renderOverview());
  }

  function goto(next) {
    view = next;
    render();
  }

  function cancelButton() {
    const button = el("button", { class: "btn", type: "button", text: "Cancel" });
    button.addEventListener("click", () => goto("overview"));
    return button;
  }

  async function mutatePorts(button, { method, body, success }) {
    try {
      await withBusy(button, async () => {
        const payload = await api("/api/firewall/ports", { method, body, signal: ctx.signal });
        if (ctx.signal.aborted) return;
        toast(payload.message || success);
        state = { ...state, ports: payload.ports };
        render();
      });
    } catch (failed) {
      if (!ctx.signal.aborted) toast(failed.message, true);
    }
  }

  function carriesSsh(port, protocol, sshPort) {
    const [low, high] = String(port).split(":");
    return protocol !== "udp" && Number(low) <= sshPort && sshPort <= Number(high || low);
  }

  /* ---- Screen 33: overview ---------------------------------------------- */

  function powerControl(ports) {
    if (!ports.installed) {
      const install = el("button", { class: "btn btn-primary", type: "button", text: "Install UFW" });
      install.addEventListener("click", async () => {
        try {
          await withBusy(install, async () => {
            const started = await api("/api/firewall/install-ufw", { method: "POST", body: {}, signal: ctx.signal });
            if (ctx.signal.aborted) return;
            const job = await pollJob(started.job_id, { signal: ctx.signal });
            if (ctx.signal.aborted) return;
            toast(job.state === "succeeded"
              ? job.result?.message || "UFW installed."
              : job.result?.error || "The UFW install failed.", job.state !== "succeeded");
            await refresh();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) toast(failed.message, true);
        }
      });
      return install;
    }
    if (ports.active) {
      const disable = el("button", { class: "btn", type: "button", text: "Disable firewall" });
      disable.addEventListener("click", async () => {
        const confirmed = await confirmAction({
          title: "Disable the firewall?",
          message: "Every host port becomes reachable again, including services not intended for public access.",
          confirmLabel: "Disable it",
          keyword: "disable",
        });
        if (ctx.signal.aborted || confirmed !== "disable") return;
        try {
          await withBusy(disable, async () => {
            const payload = await api("/api/firewall/disable", {
              method: "POST", body: { confirm: "disable" }, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            toast(payload.message || "Firewall disabled.");
            state = { ...state, ports: payload.ports };
            render();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) toast(failed.message, true);
        }
      });
      return disable;
    }
    const enable = el("button", { class: "btn btn-primary", type: "button", text: "Enable firewall" });
    enable.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Enable the firewall?",
        message: `Incoming traffic is denied by default. SSH on port ${ports.ssh_port} is allowed before the firewall comes up.`,
        detail: "Services without an allow rule stop being reachable immediately.",
        confirmLabel: "Enable",
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(enable, async () => {
          const payload = await api("/api/firewall/enable", { method: "POST", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast(payload.message || "Firewall enabled.");
          state = { ...state, ports: payload.ports };
          render();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });
    return enable;
  }

  function renderOverview() {
    const ports = state.ports || {};
    const [title, meta, pill, pillClass] = strip(ports);
    const rules = Array.isArray(ports.rules) ? ports.rules : [];

    const addPort = el("button", { class: "btn btn-primary", type: "button", icon: "plus", text: "Add port" });
    addPort.addEventListener("click", () => goto("ports"));

    const statusStrip = el("div", { class: "wpfy-status-strip" },
      el("div", { class: "wpfy-status-strip-copy" },
        el("h2", { class: "wpfy-status-strip-title", text: title }),
        el("p", { class: "wpfy-status-strip-meta", text: meta })),
      el("div", { class: "wpfy-status-strip-actions" },
        el("span", { class: pillClass, text: pill }),
        powerControl(ports)));

    const table = el("div", { class: "wpfy-table-shell" },
      el("div", { class: "wpfy-table-toolbar" }, addPort),
      el("div", { class: "wpfy-table-scroll" },
        el("table", { class: "wpfy-table" },
          el("thead", {}, el("tr", {}, COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
          el("tbody", {}, rules.length
            ? rules.map((rule) => el("tr", {},
              el("td", { text: `${rule.port}/${rule.protocol}${rule.v6 ? " (IPv6)" : ""}` }),
              el("td", { text: String(rule.action || "—").toUpperCase() }),
              el("td", { text: rule.source || "Anywhere" }),
              el("td", { text: rule.comment || "—" })))
            : [emptyRow(COLUMNS.length, "", ports.installed
              ? "No rules reported." : "UFW is not installed, so no rules are enforced.")]))));

    return [statusStrip, table, el("div", { class: "wpfy-two-col" }, renderFail2ban(), renderExposure())];
  }

  function renderFail2ban() {
    const enforcement = state.enforcement || {};
    const banIp = el("button", { class: "btn btn-primary", type: "button" },
      icon("shield-lock"), el("span", { text: "Ban IP" }));
    banIp.addEventListener("click", () => goto("bans"));
    const unbanIp = el("button", { class: "btn", type: "button" },
      icon("shield-lock"), el("span", { text: "Unban IP" }));
    unbanIp.addEventListener("click", () => goto("bans"));

    const install = el("button", { class: "btn", type: "button", text: "Install and repair" });
    const steps = el("ul", { class: "wpfy-kv" });
    install.addEventListener("click", async () => {
      try {
        await withBusy(install, async () => {
          const started = await api("/api/firewall/install-fail2ban", { method: "POST", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          const job = await pollJob(started.job_id, {
            signal: ctx.signal,
            onStep: (list) => {
              if (ctx.signal.aborted) return;
              steps.replaceChildren(...list.map((item) => el("div", { class: "wpfy-kv-row" },
                el("span", { class: "wpfy-kv-label", text: stepText(item) }))));
            },
          });
          if (ctx.signal.aborted) return;
          toast(job.state === "succeeded"
            ? "Intrusion prevention installed."
            : job.result?.error || "The install failed.", job.state !== "succeeded");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const rows = [
      ["State", enforcementState(enforcement)],
      ["Jails", "Not reported by the firewall endpoint"],
      ["IPv4 enforcement", enforcement.ipv4_active === true ? "active" : "inactive"],
    ];
    if (enforcement.ipv6_applicable) {
      rows.push(["IPv6 enforcement", enforcement.ipv6_active === true ? "active" : "inactive"]);
    }
    rows.push(
      ["DOCKER-USER chain", enforcement.docker_user_present ? "present" : "missing"],
      ["WPFY chain", enforcement.wpfy_chain_attached ? "attached" : "not attached"]);
    if (enforcement.chain_name) rows.push(["Chain", enforcement.chain_name]);

    return el("section", { class: "wpfy-section" },
      el("div", { class: "wpfy-section-head" },
        el("div", { class: "wpfy-section-copy" },
          el("h2", { class: "wpfy-section-title", text: "Fail2ban" }),
          el("p", { class: "wpfy-section-desc", text: "Panel and SSH brute-force protection" }))),
      el("div", { class: "btn-list" }, banIp, unbanIp),
      state.action_stale ? setupNote("The installed ban action is out of date. Reinstall to update it.") : null,
      enforcement.degraded_reason ? setupNote(enforcement.degraded_reason) : null,
      el("dl", { class: "wpfy-kv" }, rows.map(([label, value]) => el("div", { class: "wpfy-kv-row" },
        el("dt", { text: label }), el("dd", { text: value })))),
      steps,
      install);
  }

  function renderExposure() {
    if (!exposure) {
      return el("section", { class: "wpfy-section" },
        el("div", { class: "wpfy-section-head" },
          el("div", { class: "wpfy-section-copy" },
            el("h2", { class: "wpfy-section-title", text: "Panel exposure" }),
            el("p", { class: "wpfy-section-desc", text: "Publishing the panel is gated by DNS/IP and security preflight" }))),
        el("p", { class: "wpfy-section-desc", text: "The panel exposure setting could not be read." }));
    }
    return el("section", { class: "wpfy-section" },
      el("div", { class: "wpfy-section-head" },
        el("div", { class: "wpfy-section-copy" },
          el("h2", { class: "wpfy-section-title", text: "Panel exposure" }),
          el("p", { class: "wpfy-section-desc", text: "Publishing the panel is gated by DNS/IP and security preflight" }))),
      el("p", { class: "wpfy-section-desc", text: "Expose only after the chosen domain resolves to this host and a second factor is enrolled. Certificate issuance waits for DNS/IP preflight." }),
      el("a", { class: "btn", href: "/admin/settings", dataset: { route: "true" } },
        icon("settings"), el("span", { text: "Configure exposure" })));
  }

  /* ---- Screen 39: manage firewall ports ---------------------------------- */

  function renderPortsPanel() {
    const ports = state.ports || {};
    const rules = Array.isArray(ports.rules) ? ports.rules : [];
    const port = el("input", {
      id: "fw-port", class: "form-control", type: "text", autocomplete: "off",
      placeholder: "8080 or 2222:2299",
    });
    const protocol = el("select", { id: "fw-protocol", class: "form-select" },
      el("option", { value: "tcp", text: "TCP" }), el("option", { value: "udp", text: "UDP" }));
    const source = el("input", {
      id: "fw-source", class: "form-control", type: "text", autocomplete: "off", placeholder: "Anywhere",
    });
    const action = el("select", { id: "fw-action", class: "form-select" },
      el("option", { value: "allow", text: "ALLOW" }), el("option", { value: "deny", text: "DENY" }));
    const comment = el("input", {
      id: "fw-comment", class: "form-control", type: "text", autocomplete: "off", placeholder: "Optional label",
    });

    const submit = el("button", { class: "btn btn-primary", type: "button", text: "Add port" });
    submit.addEventListener("click", async () => {
      const value = port.value.trim();
      if (!value) return toast("Enter a port or a low:high range.", true);
      const body = { port: value, protocol: protocol.value, action: action.value };
      if (source.value.trim()) body.source = source.value.trim();
      if (comment.value.trim()) body.comment = comment.value.trim();
      if (action.value === "deny" && carriesSsh(value, protocol.value, ports.ssh_port)) {
        const confirmed = await confirmAction({
          title: "Deny the port carrying SSH?",
          message: `This denies port ${value}/${protocol.value}, which carries SSH on port ${ports.ssh_port}.`,
          detail: "Only continue if you have another console route to this host.",
          confirmLabel: "Deny it",
          keyword: String(ports.ssh_port),
        });
        if (ctx.signal.aborted || confirmed !== String(ports.ssh_port)) return;
        body.confirm = confirmed;
      }
      await mutatePorts(submit, { method: "POST", body, success: "Rule added." });
    });

    const panel = setupPanel({
      title: "Manage firewall ports",
      description: "Add a custom UFW rule or remove a custom rule without changing the required SSH/HTTP/HTTPS entries.",
      tabs: ["Add port", "Custom rules", "Source", "Review"],
      fields: [
        setupField("Port", port),
        setupRow(setupField("Protocol", protocol), setupField("Source", source)),
        setupRow(setupField("Action", action), setupField("Comment", comment)),
      ],
      note: "Removing the rule that carries SSH needs a typed confirmation. Every listed rule shows a Delete action.",
      actions: [cancelButton(), comingSoon("Preview rules"), submit],
    });

    const list = el("div", { class: "wpfy-setup-list" }, rules.length
      ? rules.map((rule) => portListRow(rule, ports))
      : el("div", { class: "wpfy-empty-surface" },
        el("p", { class: "wpfy-empty-title", text: "No rules reported" }),
        el("p", {
          class: "wpfy-empty-copy",
          text: ports.installed ? "UFW returned no rules for this host." : "UFW is not installed on this host.",
        })));

    return [panel, list];
  }

  function portListRow(rule, ports) {
    const guarded = rule.action === "allow" && carriesSsh(rule.port, rule.protocol, ports.ssh_port);
    const remove = el("button", { class: "btn btn-remove", type: "button" },
      icon("trash"), el("span", { text: "Delete" }));
    remove.addEventListener("click", async () => {
      const confirmed = await confirmAction(guarded ? {
        title: "Remove the rule carrying SSH?",
        message: `Port ${rule.port}/${rule.protocol} carries SSH on port ${ports.ssh_port}. Remote shell access ends if this rule is removed.`,
        detail: "Only continue if you have another console route to this host.",
        confirmLabel: "Remove the rule",
        keyword: String(ports.ssh_port),
      } : {
        title: "Remove this rule?",
        message: `Traffic to ${rule.port}/${rule.protocol} falls back to the default policy.`,
        confirmLabel: "Remove",
      });
      if (ctx.signal.aborted || !confirmed) return;
      const body = { port: rule.port, protocol: rule.protocol, action: rule.action };
      if (rule.source && rule.source !== "Anywhere") body.source = rule.source;
      if (guarded) body.confirm = String(ports.ssh_port);
      await mutatePorts(remove, { method: "DELETE", body, success: "Rule removed." });
    });
    const meta = [
      rule.source || "Anywhere",
      rule.comment || null,
      rule.v6 ? "IPv6 only" : null,
      guarded ? `carries SSH on ${ports.ssh_port}` : null,
    ].filter(Boolean).join(" · ");
    return listRow(`${rule.port}/${rule.protocol} · ${String(rule.action || "—").toUpperCase()}`, meta, remove);
  }

  /* ---- Screen 40: manage banned IPs -------------------------------------- */

  function renderBansPanel() {
    const unsupported = { disabled: true, title: "Coming Soon" };
    const address = el("input", {
      id: "fw-ban-ip", class: "form-control", type: "text", autocomplete: "off",
      placeholder: "203.0.113.42", ...unsupported,
    });
    const banAction = el("select", { id: "fw-ban-action", class: "form-select", ...unsupported },
      el("option", { value: "ban", text: "Ban" }), el("option", { value: "unban", text: "Unban" }));
    const jail = el("input", {
      id: "fw-ban-jail", class: "form-control", type: "text", autocomplete: "off",
      placeholder: "wpfy-panel", ...unsupported,
    });
    const duration = el("input", {
      id: "fw-ban-duration", class: "form-control", type: "text", autocomplete: "off",
      placeholder: "Until manually unbanned", ...unsupported,
    });

    const panel = setupPanel({
      title: "Manage banned IPs",
      description: "Manually ban or unban an address in the panel/SSH fail2ban workflow.",
      tabs: ["Ban IP", "Banned IPs", "Jail", "Review"],
      fields: [
        setupField("IP address", address),
        setupRow(setupField("Action", banAction), setupField("Jail", jail)),
        setupField("Duration", duration),
      ],
      note: "Manual ban and unban are not available in this panel build. Fail2ban still bans automatically from its own jails.",
      actions: [cancelButton(), comingSoon("Review ban"), comingSoon("Ban IP", true)],
    });

    const list = el("div", { class: "wpfy-setup-list" },
      el("div", { class: "wpfy-empty-surface" },
        el("p", { class: "wpfy-empty-title", text: "No banned addresses to show" }),
        el("p", { class: "wpfy-empty-copy", text: "The firewall endpoint does not report the banned-address list." })));

    return [panel, list];
  }

  await refresh();
});
