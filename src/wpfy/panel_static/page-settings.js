/* Instance settings: exposure and telemetry, with explicitly unavailable
   policy surfaces kept visible so the operator can see the product boundary.
   Pen: `Screen / Admin / Settings`. */

import { registerPage, el, icon, api, toast, confirmAction, withBusy, formatTime } from "./panel.js";
import { panelAccessViewModel, panelAccessSaveToast } from "./panel-access-state.js";

function section(title, desc, body, actions = null) {
  return el("section", { class: "wpfy-section" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        desc ? el("p", { class: "wpfy-section-desc", text: desc }) : null),
      actions ? el("div", { class: "wpfy-section-actions" }, actions) : null),
    el("div", { class: "wpfy-section-body" }, body));
}

function valueText(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

function kvRow(label, value) {
  return el("div", { class: "wpfy-kv-row" },
    el("dt", { text: label }),
    el("dd", { title: valueText(value), text: valueText(value) }));
}

function kv(...rows) {
  return el("dl", { class: "wpfy-kv" }, rows);
}

/** The Pen's security summary: label left, state pill right, ruled between. */
function stateRow(label, text, tone = "") {
  return el("div", { class: "wpfy-split-row" },
    el("div", { class: "wpfy-split-row-left" }, el("span", { text: label })),
    el("span", { class: tone ? `wpfy-pill ${tone}` : "wpfy-pill", text }));
}

function field(label, control, hint = "") {
  return el("div", {},
    el("label", { class: "form-label", for: control.id, text: label }),
    control,
    hint ? el("div", { class: "form-hint", text: hint }) : null);
}

function alert(message, kind = "danger") {
  return el("div", { class: `alert alert-${kind}`, role: kind === "danger" ? "alert" : "status" },
    icon(kind === "danger" || kind === "warning" ? "alert-triangle" : "info-circle"),
    el("span", { text: message }));
}

function displayTime(value) {
  if (typeof value === "number") return formatTime(value < 10_000_000_000 ? value * 1000 : value);
  return value ? formatTime(value) : "—";
}

/** Per AGENTS.md an unsupported control is inert: disabled, labelled, no API. */
function comingSoon(label) {
  return el("button", { class: "btn", type: "button", disabled: true, title: "Coming Soon", text: label });
}

registerPage("settings", async (ctx) => {
  ctx.header({
    title: "Settings",
    subtitle: "Panel exposure, update policy, and instance-level operator defaults.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Settings"]],
  });

  const exposureMount = el("div", {});
  const securityMount = el("div", {});
  const updatesMount = el("div", {});
  const defaultsMount = el("div", {});
  const telemetryMount = el("div", {});
  const panelAccessMount = el("div", {});
  // Grid order fills row by row: exposure | security, updates | defaults.
  ctx.mount.append(
    el("div", { class: "wpfy-two-col" }, exposureMount, securityMount, updatesMount, defaultsMount, telemetryMount),
    panelAccessMount);

  let settingsPayload = null;

  async function refreshSettings() {
    try {
      settingsPayload = await api("/api/settings", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      renderExposure(settingsPayload.exposure || {});
      renderTelemetry(settingsPayload.telemetry || {});
      renderSecuritySummary();
    } catch (failed) {
      if (ctx.signal.aborted) return;
      exposureMount.replaceChildren(section("Panel exposure",
        "Loopback is the safe default. Public exposure requires preflight.",
        alert(`Unable to read settings: ${failed.message}`)));
      telemetryMount.replaceChildren();
      renderSecuritySummary();
    }
  }

  function renderExposure(exposure) {
    const exposed = Boolean(exposure.exposed);
    const domain = el("input", {
      id: "settings-exposure-domain", class: "form-control", type: "text",
      placeholder: "panel.example.com", autocomplete: "off", value: exposure.domain || "",
    });
    const apply = el("button", {
      class: "btn btn-primary", type: "button", icon: "world", text: exposed ? "Change domain" : "Publish",
    });
    apply.addEventListener("click", async () => {
      const value = domain.value.trim().toLowerCase();
      if (!value || !value.includes(".") || /[\s/:]/.test(value)) {
        toast("Enter a domain without a scheme, path, or spaces.", true);
        return;
      }
      const typed = await confirmAction({
        title: exposed ? "Change the panel's public domain?" : "Publish this panel to the internet?",
        message: `The panel becomes reachable at https://${value}. DNS must already point to this host.`,
        detail: "The server runs its own DNS and IP preflight before issuance.",
        confirmLabel: exposed ? "Change it" : "Publish it",
        keyword: value,
      });
      if (ctx.signal.aborted || typed !== value) return;
      try {
        await withBusy(apply, async () => {
          const payload = await api("/api/settings/exposure", {
            method: "POST", body: { domain: value, confirm: typed }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(payload.message || "Panel exposure updated.");
          await refreshSettings();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const disable = el("button", { class: "btn btn-outline-danger", type: "button", text: "Unpublish" });
    disable.addEventListener("click", async () => {
      const typed = await confirmAction({
        title: "Unpublish the panel?",
        message: "The public Traefik route is removed. The direct bind remains available.",
        confirmLabel: "Unpublish",
        keyword: "unpublish",
      });
      if (ctx.signal.aborted || typed !== "unpublish") return;
      try {
        await withBusy(disable, async () => {
          const payload = await api("/api/settings/exposure", { method: "DELETE", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast(payload.message || "Panel unpublished.");
          await refreshSettings();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    exposureMount.replaceChildren(section(
      "Panel exposure",
      "Loopback is the safe default. Public exposure requires preflight.",
      [
        exposed && exposure.recognised === false
          ? alert("A router file exists but was not written by this panel. Inspect it before changing exposure.", "warning")
          : null,
        kv(
          kvRow("Bind", exposure.target_host ? `${exposure.target_host}:${exposure.target_port}` : exposed ? "Public route" : "Direct bind"),
          kvRow("TLS", exposed
            ? exposure.recognised === false ? "Not verified" : "Let's Encrypt after DNS/IP preflight"
            : "Not applicable"),
          kvRow("Systemd service", exposure.service_installed === true ? "Installed"
            : exposure.service_installed === false ? "Not installed" : null)),
        field("Public domain", domain),
        el("div", { class: "btn-list justify-content-end" }, comingSoon("Preview"), apply, exposed ? disable : null),
      ]));
  }

  function renderUpdates() {
    // No update-policy API exists in this build: the Pen's rows keep their
    // place with an em dash rather than inventing a channel or a cadence.
    updatesMount.replaceChildren(section(
      "Updates",
      "Control panel update checks and operator visibility",
      [
        kv(kvRow("Channel", null), kvRow("Check automatically", null)),
        el("div", { class: "btn-list" }, comingSoon("Check now")),
      ]));
  }

  function renderDefaults() {
    defaultsMount.replaceChildren(section(
      "Operator defaults",
      "Defaults only; site-level changes still require explicit actions",
      kv(kvRow("New site PHP", null), kvRow("New site SSL", null), kvRow("Backup retention", null))));
  }

  function renderTelemetry(telemetry) {
    const toggle = el("input", {
      id: "settings-telemetry", class: "form-check-input", type: "checkbox",
      checked: Boolean(telemetry.stored_enabled), disabled: Boolean(telemetry.environment_override),
    });
    toggle.addEventListener("change", async () => {
      try {
        await api("/api/settings/telemetry", { method: "PUT", body: { enabled: toggle.checked }, signal: ctx.signal });
        if (ctx.signal.aborted) return;
        toast(toggle.checked ? "Telemetry enabled." : "Telemetry disabled.");
        await refreshSettings();
      } catch (failed) {
        if (ctx.signal.aborted) return;
        toggle.checked = Boolean(telemetry.stored_enabled);
        toast(failed.message, true);
      }
    });

    telemetryMount.replaceChildren(section(
      "Telemetry",
      "Anonymous usage statistics",
      [
        telemetry.environment_override
          ? alert("Telemetry is disabled by an environment variable on this host.", "info") : null,
        el("label", { class: "form-check" }, toggle,
          el("span", { class: "form-check-label", text: "Send anonymous usage statistics" })),
        kv(
          kvRow("Effective", telemetry.effective_enabled === true ? "Enabled"
            : telemetry.effective_enabled === false ? "Disabled" : null),
          kvRow("Endpoint configured", telemetry.endpoint_configured === true ? "Yes"
            : telemetry.endpoint_configured === false ? "No" : null),
          kvRow("Last sent", telemetry.last_sent_at ? displayTime(telemetry.last_sent_at) : null)),
      ]));
  }

  function renderSecuritySummary() {
    const exposure = settingsPayload?.exposure || {};
    Promise.allSettled([
      api("/api/auth/me", { signal: ctx.signal }),
      api("/api/settings/basic-auth", { signal: ctx.signal }),
      api("/api/firewall", { signal: ctx.signal }),
    ]).then((results) => {
      if (ctx.signal.aborted) return;
      const [me, basic, firewall] = results;
      const totp = me.status === "fulfilled"
        ? me.value.totp_enabled === true ? ["Enrolled", ""] : ["Not enrolled", "wpfy-pill--warn"]
        : ["Not reported", "wpfy-pill--quiet"];
      const bind = Object.keys(exposure).length
        ? exposure.exposed ? ["Public route", "wpfy-pill--warn"] : ["Loopback", ""]
        : ["Not reported", "wpfy-pill--quiet"];
      const auth = basic.status === "fulfilled"
        ? basic.value.auth_state === "enforced" ? ["Enabled", ""]
          : basic.value.auth_state === "staged" ? ["Staged", "wpfy-pill--warn"]
            : basic.value.auth_state === "stale" ? ["Stale", "wpfy-pill--warn"]
              : basic.value.auth_state === "unknown" ? ["Unverified", "wpfy-pill--warn"]
                : ["Off", "wpfy-pill--quiet"]
        : ["Not reported", "wpfy-pill--quiet"];
      const ports = firewall.status === "fulfilled" ? firewall.value.ports || {} : null;
      const wall = !ports ? ["Not reported", "wpfy-pill--quiet"]
        : ports.checked === false ? ["Not reported", "wpfy-pill--quiet"]
          : ports.active ? ["Active", ""]
            : ports.installed ? ["Disabled", "wpfy-pill--warn"] : ["Not installed", "wpfy-pill--warn"];
      securityMount.replaceChildren(section(
        "Security summary",
        "Requirements that protect remote panel access",
        [
          stateRow("Administrator TOTP", totp[0], totp[1]),
          stateRow("Panel bind", bind[0], bind[1]),
          stateRow("Basic auth", auth[0], auth[1]),
          stateRow("Firewall", wall[0], wall[1]),
        ]));
    });
  }

  function renderPanelAccess(basic) {
    const vm = panelAccessViewModel(basic);
    const tone = vm.authState === "enforced" ? "" : vm.authState === "off" ? "wpfy-pill--quiet" : "wpfy-pill--warn";
    const username = el("input", {
      id: "settings-panel-access-username", class: "form-control", type: "text",
      autocomplete: "off", value: basic.username || "",
    });
    const password = el("input", {
      id: "settings-panel-access-password", class: "form-control", type: "password",
      autocomplete: "new-password", placeholder: "Enter a password",
    });
    const feedback = el("div", { "aria-live": "polite" });
    const save = el("button", { class: "btn btn-primary", type: "button", text: vm.enabled ? "Save settings" : "Enable basic auth" });
    save.addEventListener("click", async () => {
      feedback.replaceChildren();
      const name = username.value.trim();
      if (!name || !password.value) {
        feedback.replaceChildren(alert(vm.enabled
          ? "Enter a username and password to save."
          : "Enter a username and password to enable basic auth."));
        return;
      }
      try {
        await withBusy(save, async () => {
          const payload = await api("/api/settings/basic-auth", {
            method: "PUT", body: { username: name, password: password.value }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          password.value = "";
          toast(payload.enabled === false ? "Panel basic auth is off." : panelAccessSaveToast(payload));
          await refreshPanelAccess();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(alert(failed.message));
      }
    });

    const disable = el("button", { class: "btn btn-outline-danger", type: "button", text: "Disable" });
    disable.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Disable panel basic auth?", message: vm.disableMessage, confirmLabel: "Disable",
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(disable, async () => {
          await api("/api/settings/basic-auth", { method: "DELETE", signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("Panel basic auth disabled.");
          await refreshPanelAccess();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(alert(failed.message));
      }
    });

    panelAccessMount.replaceChildren(section(
      "Basic authentication",
      vm.subtitle,
      [
        el("div", { class: "row g-3" },
          el("div", { class: "col-md-6" }, field("Username", username)),
          el("div", { class: "col-md-6" }, field("Password", password))),
        vm.gated && !vm.disableAvailable
          ? alert("Disable is unavailable until the router is recognizable again.", "warning") : null,
        feedback,
        el("p", { class: "wpfy-section-desc", text: vm.footer }),
        el("div", { class: "btn-list justify-content-end" }, vm.disableAvailable ? disable : null, save),
      ],
      el("span", { class: tone ? `wpfy-pill ${tone}` : "wpfy-pill", text: vm.badge.text })));
  }

  async function refreshPanelAccess() {
    try {
      const payload = await api("/api/settings/basic-auth", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      renderPanelAccess(payload);
      if (settingsPayload) renderSecuritySummary();
    } catch (failed) {
      if (!ctx.signal.aborted) {
        panelAccessMount.replaceChildren(section("Basic authentication", "",
          alert(`Unable to read panel access: ${failed.message}`)));
      }
    }
  }

  renderUpdates();
  renderDefaults();
  await Promise.all([refreshSettings(), refreshPanelAccess()]);
});
