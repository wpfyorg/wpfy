/* SMTP transport, opt-in alerting, and delivery history for this instance.
 *
 * One route, three in-page tabs (Configuration / Delivery log / Send test) and
 * two Configuration states: the Pen's "Set up SMTP" panel while no transport
 * is stored, and the two-column Transport / Test send / Reported status
 * summary once one is. The page title and subtitle follow the active tab, as
 * the Pen shows them.
 */

import {
  registerPage, el, icon, api, toast, confirmAction, withBusy, formatTime,
} from "./panel.js";

const TLS_MODES = [
  ["starttls", "STARTTLS"],
  ["ssl", "Implicit TLS"],
  ["none", "No encryption"],
];
const TABS = [
  ["configuration", "Configuration"],
  ["deliveries", "Delivery log"],
  ["test", "Send test"],
];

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

function section(title, description, ...body) {
  return el("section", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        el("p", { class: "wpfy-section-desc", text: description }))),
    body);
}

function timeValue(value) {
  if (typeof value === "number") return formatTime(value < 10_000_000_000 ? value * 1000 : value);
  return value ? formatTime(value) : "—";
}

/** One delivery rendered as a log line. The Pen draws the delivery history as
 *  a transport terminal, so the recorded fields are printed, never invented. */
function deliveryLine(entry) {
  const what = [entry.kind, entry.action].filter(Boolean).join("/") || "delivery";
  const parts = [
    timeValue(entry.updated_at || entry.created_at),
    what,
    String(entry.state || "unknown"),
  ];
  if (entry.domain) parts.push(entry.domain);
  if (entry.recipient) parts.push(`-> ${entry.recipient}`);
  if (entry.attempts !== undefined && entry.attempts !== null) parts.push(`attempt ${entry.attempts}`);
  if (entry.error) parts.push(`· ${entry.error}`);
  return parts.join(" ");
}

registerPage("notifications", async (ctx) => {
  let smtp = null;        // /api/notifications/smtp
  let alerts = null;      // Promise.allSettled result for /api/notifications/alerts
  let deliveries = null;  // Promise.allSettled result for /api/notifications/deliveries
  let users = [];
  let tab = "configuration";

  function configured() {
    return Boolean(smtp?.configured && smtp.config);
  }

  function header() {
    const [title, subtitle] = tab === "deliveries"
      ? ["SMTP delivery log", "Recent panel email attempts with recipients redacted where appropriate."]
      : tab === "test"
        ? ["Send SMTP test", "Send an end-to-end test using the currently saved transport."]
        : configured()
          ? ["SMTP", "Configure the panel's outbound mail transport and prove it with an end-to-end test send."]
          : ["Set up SMTP", "Configure outbound mail before the panel attempts notifications or test messages."];
    ctx.header({ title, subtitle, breadcrumb: [["/dashboard", "Dashboard"], [null, "SMTP"]] });
  }

  function tabBar() {
    return el("nav", { class: "wpfy-smtp-tabs", "aria-label": "SMTP sections" },
      TABS.map(([value, label]) => {
        const button = el("button", {
          class: value === tab ? "is-active" : "", type: "button",
          "aria-current": value === tab ? "page" : null, text: label,
        });
        button.addEventListener("click", () => {
          tab = value;
          render();
        });
        return button;
      }));
  }

  function render() {
    if (ctx.signal.aborted) return;
    header();
    const body = tab === "deliveries" ? [renderDeliveries()]
      : tab === "test" ? [renderTest()]
        : configured() ? [renderSummary()] : [renderSetup()];
    ctx.mount.replaceChildren(tabBar(), ...body);
  }

  async function refresh() {
    const [smtpResult, alertsResult, deliveriesResult, usersResult] = await Promise.allSettled([
      api("/api/notifications/smtp", { signal: ctx.signal }),
      api("/api/notifications/alerts", { signal: ctx.signal }),
      api("/api/notifications/deliveries", { signal: ctx.signal }),
      api("/api/users", { signal: ctx.signal }),
    ]);
    if (ctx.signal.aborted) return;
    smtp = smtpResult.status === "fulfilled" ? smtpResult.value || {} : null;
    alerts = alertsResult;
    deliveries = deliveriesResult;
    users = usersResult.status === "fulfilled" && Array.isArray(usersResult.value.users)
      ? usersResult.value.users : [];
    if (!smtp) {
      header();
      ctx.mount.replaceChildren(tabBar(), setupPanel({
        title: "SMTP could not be read",
        description: `The panel could not read the stored transport: ${smtpResult.reason.message}`,
        tabs: ["Transport", "Authentication", "Sender", "Review"],
        fields: [],
        note: "No transport is shown because no reliable read was returned.",
        actions: [],
      }));
      return;
    }
    render();
  }

  /* ---- transport controls, shared by the setup panel and the summary ----- */

  function transportControls() {
    const stored = configured();
    const config = smtp.config || {};
    const host = el("input", {
      id: "mail-host", class: "form-control", type: "text", autocomplete: "off",
      value: config.host || "", placeholder: "smtp.example.com",
    });
    const port = el("input", {
      id: "mail-port", class: "form-control", type: "number", min: 1, max: 65535,
      value: config.port ?? "", placeholder: "587",
    });
    const username = el("input", {
      id: "mail-username", class: "form-control", type: "text", autocomplete: "off",
      value: config.username || "", placeholder: "alerts@example.com",
    });
    const password = el("input", {
      id: "mail-password", class: "form-control", type: "password", autocomplete: "new-password",
      placeholder: stored ? "Leave blank to keep the stored password" : "SMTP password",
    });
    const sender = el("input", {
      id: "mail-sender", class: "form-control", type: "email", autocomplete: "off",
      value: config.sender || "", placeholder: "wpfy@example.com",
    });
    const tls = el("select", { id: "mail-tls", class: "form-select" },
      !config.tls ? el("option", { value: "", text: "Choose encryption" }) : null,
      TLS_MODES.map(([value, label]) => el("option", { value, selected: value === config.tls, text: label })));

    const save = el("button", {
      class: "btn btn-primary", type: "button",
      text: stored ? "Save transport" : "Enable & save SMTP",
    });
    save.addEventListener("click", async () => {
      const portValue = Number.parseInt(port.value, 10);
      if (!Number.isFinite(portValue) || portValue < 1 || portValue > 65535) {
        return toast("Enter a port between 1 and 65535.", true);
      }
      if (!host.value.trim() || !sender.value.trim() || !tls.value) {
        return toast("Enter the host, sender address, and encryption mode.", true);
      }
      const body = {
        host: host.value.trim(), port: portValue, sender: sender.value.trim(),
        username: username.value.trim(), tls: tls.value,
      };
      if (password.value) body.password = password.value;
      else if (!stored) return toast("Enter the SMTP password.", true);
      if (body.tls === "none") {
        const confirmed = await confirmAction({
          title: "Send mail without encryption?",
          message: "The SMTP password and message data cross the network without transport encryption.",
          confirmLabel: "Save anyway",
        });
        if (ctx.signal.aborted || !confirmed) return;
      }
      try {
        await withBusy(save, async () => {
          await api("/api/notifications/smtp", { method: "PUT", body, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          password.value = "";
          toast("SMTP transport saved.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const remove = el("button", { class: "btn", type: "button", icon: "trash", text: "Delete transport" });
    remove.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Remove the SMTP transport?",
        message: "The saved host, credentials, and sender are deleted.",
        confirmLabel: "Remove it",
        keyword: "remove",
      });
      if (ctx.signal.aborted || confirmed !== "remove") return;
      try {
        await withBusy(remove, async () => {
          await api("/api/notifications/smtp", { method: "DELETE", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("SMTP transport removed.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    return { host, port, username, password, sender, tls, save, remove };
  }

  /* ---- Screen 41: no transport stored ------------------------------------ */

  function renderSetup() {
    const { host, port, username, password, sender, tls, save } = transportControls();
    return setupPanel({
      title: "Enable outbound email",
      description: "Add the SMTP transport, authentication, and sender identity. The password is stored but never displayed again.",
      tabs: ["Transport", "Authentication", "Sender", "Review"],
      fields: [
        setupField("SMTP host", host),
        setupRow(setupField("Port", port), setupField("Encryption", tls)),
        setupRow(setupField("Username", username), setupField("Password", password)),
        setupField("From address", sender),
      ],
      note: "The password field is entered during setup and then redacted. Send a test before enabling notifications.",
      actions: [
        el("button", { class: "btn", type: "button", disabled: true, title: "Coming Soon", text: "Test connection" }),
        save,
      ],
    });
  }

  /* ---- Screen 34: transport stored --------------------------------------- */

  function renderSummary() {
    const { host, port, username, password, sender, tls, save, remove } = transportControls();
    const transport = section("Transport", "Stored host, sender, and credentials",
      el("div", { class: "wpfy-setup-form" },
        setupRow(setupField("Host", host), setupField("Port", port)),
        setupRow(setupField("Username", username), setupField("Password", password)),
        setupRow(setupField("From address", sender), setupField("Encryption", tls))),
      el("div", { class: "wpfy-setup-actions" }, remove, save));

    const statusLines = Array.isArray(smtp.status) ? smtp.status : [];
    const reported = section("Reported status", "Most recent transport check",
      statusLines.length
        ? el("pre", { class: "log-output", text: statusLines.join("\n") })
        : el("div", { class: "wpfy-empty-surface" },
          el("p", { class: "wpfy-empty-title", text: "No transport check recorded" }),
          el("p", { class: "wpfy-empty-copy", text: "Send a test message to record a transport check." })));

    return el("div", { class: "wpfy-two-col" },
      transport,
      el("div", { class: "wpfy-smtp-stack" }, renderTest(), reported, renderAlerts()));
  }

  /* ---- Screen 43: send test ---------------------------------------------- */

  function renderTest() {
    const stored = configured();
    const recipient = el("input", {
      id: "mail-test-recipient", class: "form-control", type: "email",
      autocomplete: "off", placeholder: "admin@example.com",
    });
    const send = el("button", {
      class: "btn btn-primary", type: "button", disabled: !stored,
      title: stored ? null : "Save an SMTP transport before sending a test",
    }, icon("player-play"), el("span", { text: "Send test" }));
    send.addEventListener("click", async () => {
      const value = recipient.value.trim();
      if (!value) {
        recipient.focus();
        return toast("Enter a recipient address.", true);
      }
      try {
        await withBusy(send, async () => {
          const result = await api("/api/notifications/smtp/test", {
            method: "POST", body: { recipient: value }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(result.message || "SMTP test sent.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });
    return section("Test send", "Prove credentials and route end-to-end",
      el("div", { class: "wpfy-setup-form" }, setupField("Recipient", recipient)),
      send);
  }

  /* ---- Screen 42: delivery log ------------------------------------------- */

  function renderDeliveries() {
    if (deliveries.status === "rejected") {
      return section("Recent deliveries", "Newest first · transport and queue results",
        el("div", { class: "wpfy-empty-surface" },
          el("p", { class: "wpfy-empty-title", text: "Delivery history unavailable" }),
          el("p", {
            class: "wpfy-empty-copy",
            text: deliveries.reason?.status === 404
              ? "This panel build does not record delivery history."
              : `Unable to read delivery history: ${deliveries.reason.message}`,
          })));
    }
    const payload = deliveries.value || {};
    const entries = Array.isArray(payload.deliveries)
      ? payload.deliveries : Array.isArray(payload) ? payload : [];
    return section("Recent deliveries", "Newest first · transport and queue results",
      entries.length
        ? el("pre", { class: "log-output", text: entries.map(deliveryLine).join("\n") })
        : el("div", { class: "wpfy-empty-surface" },
          el("p", { class: "wpfy-empty-title", text: "No deliveries recorded" }),
          el("p", { class: "wpfy-empty-copy", text: "The panel has not attempted an outbound message yet." })));
  }

  /* ---- Alerts ------------------------------------------------------------
   *
   * The Pen's SMTP screens have no alerts surface, but the alerting opt-in is
   * a shipped, reachable feature with nowhere else to live. It sits as the
   * last card of the Configuration tab's right column. */

  function renderAlerts() {
    if (alerts.status === "rejected") {
      return section("Alerts", "Opt-in operational notifications",
        el("p", {
          class: "wpfy-section-desc",
          text: alerts.reason?.status === 404
            ? "Alert settings are unavailable in this panel build."
            : `Unable to read alert settings: ${alerts.reason.message}`,
        }));
    }
    const settings = alerts.value || {};
    const enabled = el("input", {
      id: "mail-alerts-enabled", class: "form-check-input", type: "checkbox",
      checked: Boolean(settings.enabled),
    });
    const administrators = users.filter((user) => user && user.role === "admin" && typeof user.username === "string");
    const current = typeof settings.primary_username === "string" ? settings.primary_username : "";
    const hasCurrent = administrators.some((user) => user.username === current);
    const recipient = el("select", { id: "mail-alerts-recipient", class: "form-select" },
      el("option", { value: "", text: "Choose an administrator" }),
      !hasCurrent && current
        ? el("option", { value: current, selected: true, text: `${current} (not in user list)` }) : null,
      administrators.map((user) => el("option", {
        value: user.username, selected: user.username === current, text: user.username,
      })));
    const save = el("button", { class: "btn", type: "button", text: "Save alert settings" });
    save.addEventListener("click", async () => {
      if (enabled.checked && !recipient.value) {
        recipient.focus();
        return toast("Choose an administrator before enabling alerts.", true);
      }
      try {
        await withBusy(save, async () => {
          const payload = await api("/api/notifications/alerts", {
            method: "PUT",
            body: { enabled: enabled.checked, primary_username: recipient.value || null },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(payload.enabled ? "Alerts enabled." : "Alerts disabled.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });
    return section("Alerts", "Opt-in operational notifications",
      el("div", { class: "wpfy-setup-form" },
        el("label", { class: "wpfy-setup-check" }, enabled,
          el("span", { text: "Enable operational alerts" })),
        setupField("Primary administrator", recipient)),
      save);
  }

  await refresh();
});
