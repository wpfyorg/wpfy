/* Account security: password, second factor, and active sessions. */

import {
  registerPage, el, api, toast, withBusy, copyText, formatTime, emptyRow, confirmAction,
} from "./panel.js";

const MIN_PASSWORD_LENGTH = 12;

function card(title, subtitle, ...body) {
  return el("div", { class: "card mb-3" },
    el("div", { class: "card-header d-block" },
      el("h3", { class: "card-title mb-0", text: title }),
      subtitle ? el("p", { class: "text-secondary mb-0 small", text: subtitle }) : null),
    el("div", { class: "card-body" }, body));
}

function field(label, control, hint = "") {
  return el("div", { class: "mb-3" },
    el("label", { class: "form-label", for: control.id, text: label }),
    control,
    hint ? el("div", { class: "form-hint", text: hint }) : null);
}

function error(message) {
  return el("div", { class: "alert alert-danger mb-0", role: "alert", text: message });
}

function displayTime(value) {
  return value ? formatTime(value) : "Not reported";
}

function stateBadge(enabled, onText, offText) {
  return el("span", {
    class: `badge ${enabled ? "bg-green-lt text-green" : "bg-secondary-lt text-secondary"}`,
    text: enabled ? onText : offText,
  });
}

registerPage("account-security", async (ctx) => {
  ctx.header({
    icon: "shield-lock",
    title: "Security",
    subtitle: "Change your password, manage TOTP, and review active panel sessions.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Security"]],
  });

  const passwordMount = el("div", { class: "col-md-6" });
  const totpMount = el("div", { class: "col-md-6" });
  const sessionsMount = el("div", { class: "col-12" });
  ctx.mount.append(el("div", { class: "row g-3" }, passwordMount, totpMount, sessionsMount));

  function renderPasswordCard() {
    const current = el("input", {
      id: "acctsec-current-password", class: "form-control", type: "password",
      autocomplete: "current-password",
    });
    const next = el("input", {
      id: "acctsec-new-password", class: "form-control", type: "password",
      autocomplete: "new-password",
    });
    const confirm = el("input", {
      id: "acctsec-confirm-password", class: "form-control", type: "password",
      autocomplete: "new-password",
    });
    const change = el("button", { class: "btn btn-primary", type: "button", icon: "key", text: "Change password" });
    const feedback = el("div", { class: "mt-3", "aria-live": "polite" });

    change.addEventListener("click", async () => {
      feedback.replaceChildren();
      if (!current.value) {
        feedback.replaceChildren(error("Enter your current password."));
        current.focus();
        return;
      }
      if (next.value.length < MIN_PASSWORD_LENGTH) {
        feedback.replaceChildren(error("The new password must be at least 12 characters."));
        next.focus();
        return;
      }
      if (next.value !== confirm.value) {
        feedback.replaceChildren(error("The two new passwords do not match."));
        confirm.focus();
        return;
      }
      try {
        await withBusy(change, async () => {
          await api("/api/auth/password", {
            method: "POST",
            body: { current_password: current.value, new_password: next.value },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          current.value = "";
          next.value = "";
          confirm.value = "";
          toast("Password changed. Other sessions were signed out.");
          await refreshSessions();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(error(failed.message));
      }
    });

    passwordMount.replaceChildren(card(
      "Password",
      "Changing it revokes other sessions after the update",
      el("div", { class: "row g-2" },
        el("div", { class: "col-md-6" }, field("Current password", current)),
        el("div", { class: "col-md-6" }, field("New password", next, "At least 12 characters."))),
      field("Confirm new password", confirm),
      el("div", { class: "btn-list" }, change),
      feedback,
    ));
  }

  async function refreshTotp() {
    try {
      const me = await api("/api/auth/me", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      if (Boolean(me.totp_enabled)) renderTotpDisable();
      else renderTotpIdle();
    } catch (failed) {
      if (!ctx.signal.aborted) {
        totpMount.replaceChildren(card("Two-factor authentication", "Time-based one-time password from any authenticator app",
          error(`Unable to load second-factor status: ${failed.message}`)));
      }
    }
  }

  function renderTotpIdle() {
    const begin = el("button", { class: "btn btn-primary", type: "button", icon: "shield-lock", text: "Begin enrollment" });
    begin.addEventListener("click", async () => {
      try {
        await withBusy(begin, async () => {
          const payload = await api("/api/auth/totp", { method: "POST", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          renderEnrollment(payload.secret || "", payload.uri || "");
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });
    totpMount.replaceChildren(card(
      "Two-factor authentication",
      "Time-based one-time password from any authenticator app",
      el("div", { class: "d-flex align-items-center gap-2 mb-3" },
        el("span", { class: "form-label mb-0", text: "Authenticator status" }),
        stateBadge(false, "Enabled", "Not enrolled")),
      el("p", { class: "text-secondary", text: "Add a code from an authenticator app. Sign-in will ask for it after your password." }),
      begin,
    ));
  }

  function renderEnrollment(secret, uri) {
    const qrBox = el("div", { class: "setup-qr mb-3", role: "img", "aria-label": "Second-factor QR code" });
    if (uri && typeof QRCode !== "undefined") {
      new QRCode(qrBox, { text: uri, width: 220, height: 220, correctLevel: QRCode.CorrectLevel.M });
    } else {
      qrBox.append(el("p", { class: "text-secondary small text-center px-2", text: "QR unavailable. Enter the secret below by hand." }));
    }

    const secretInput = el("input", {
      id: "acctsec-totp-secret", class: "form-control font-monospace", type: "text",
      readonly: true, value: secret, "aria-label": "Secret",
    });
    const copy = el("button", { class: "btn btn-sm btn-link", type: "button", text: "Copy secret" });
    copy.addEventListener("click", async () => {
      try {
        await copyText(secret);
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy failed";
      }
      setTimeout(() => { copy.textContent = "Copy secret"; }, 2000);
    });

    const code = el("input", {
      id: "acctsec-totp-code", class: "form-control", type: "text",
      inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6",
    });
    const verify = el("button", { class: "btn btn-primary", type: "button", text: "Verify and enable" });
    const cancel = el("button", { class: "btn btn-link", type: "button", text: "Cancel" });
    const feedback = el("div", { class: "mt-3", "aria-live": "polite" });

    cancel.addEventListener("click", async () => {
      try {
        await withBusy(cancel, async () => {
          await api("/api/auth/totp/pending", { method: "DELETE", signal: ctx.signal });
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(error(`Cancel failed: ${failed.message}`));
        return;
      }
      if (!ctx.signal.aborted) renderTotpIdle();
    });
    verify.addEventListener("click", async () => {
      feedback.replaceChildren();
      const value = code.value.trim();
      if (!/^[0-9]{6}$/.test(value)) {
        feedback.replaceChildren(error("Enter the six-digit code from your authenticator."));
        code.focus();
        return;
      }
      try {
        await withBusy(verify, async () => {
          await api("/api/auth/totp", { method: "POST", body: { code: value }, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("Two-factor authentication enabled.");
          await refreshTotp();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(error(failed.message));
      }
    });

    totpMount.replaceChildren(card(
      "Two-factor authentication",
      "Time-based one-time password from any authenticator app",
      qrBox,
      field("Secret", secretInput, "Store this secret in your authenticator app."),
      el("div", { class: "mb-3" }, copy),
      field("Authenticator code", code),
      el("div", { class: "btn-list" }, verify, cancel),
      feedback,
    ));
  }

  function renderTotpDisable() {
    const password = el("input", {
      id: "acctsec-totp-password", class: "form-control", type: "password",
      autocomplete: "current-password",
    });
    const code = el("input", {
      id: "acctsec-totp-disable-code", class: "form-control", type: "text",
      inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6",
    });
    const disable = el("button", { class: "btn btn-outline-danger", type: "button", text: "Disable two-factor authentication" });
    const feedback = el("div", { class: "mt-3", "aria-live": "polite" });

    disable.addEventListener("click", async () => {
      feedback.replaceChildren();
      if (!password.value) {
        feedback.replaceChildren(error("Enter your password to confirm."));
        password.focus();
        return;
      }
      if (!/^[0-9]{6}$/.test(code.value.trim())) {
        feedback.replaceChildren(error("Enter the six-digit code from your authenticator."));
        code.focus();
        return;
      }
      try {
        await withBusy(disable, async () => {
          await api("/api/auth/totp", {
            method: "DELETE",
            body: { password: password.value, current_totp: code.value.trim() },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast("Two-factor authentication disabled.");
          await refreshTotp();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(error(failed.message));
      }
    });

    totpMount.replaceChildren(card(
      "Two-factor authentication",
      "Time-based one-time password from any authenticator app",
      el("div", { class: "d-flex align-items-center gap-2 mb-3" },
        el("span", { class: "form-label mb-0", text: "Authenticator status" }),
        stateBadge(true, "Enabled", "Not enrolled")),
      el("div", { class: "row g-2" },
        el("div", { class: "col-md-6" }, field("Password", password)),
        el("div", { class: "col-md-6" }, field("Current code", code))),
      el("div", { class: "btn-list" }, disable),
      feedback,
    ));
  }

  async function refreshSessions() {
    try {
      const payload = await api("/api/auth/sessions", { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      renderSessions(Array.isArray(payload.sessions) ? payload.sessions : []);
    } catch (failed) {
      if (!ctx.signal.aborted) {
        sessionsMount.replaceChildren(card("Active sessions", "Revoke sessions you do not recognize",
          error(`Unable to load sessions: ${failed.message}`)));
      }
    }
  }

  function renderSessions(sessions) {
    const rows = sessions.map((entry) => {
      const id = String(entry.id ?? "");
      const revoke = el("button", { class: "btn btn-sm btn-outline-danger", type: "button", text: "Revoke" });
      revoke.addEventListener("click", async () => {
        const confirmed = await confirmAction({
          title: "Revoke this session?",
          message: entry.current
            ? "This is the browser you are using. Revoking it signs you out."
            : "That browser is signed out on its next request.",
          confirmLabel: "Revoke",
        });
        if (ctx.signal.aborted || !confirmed) return;
        try {
          await withBusy(revoke, async () => {
            await api(`/api/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE", signal: ctx.signal });
            if (ctx.signal.aborted) return;
            toast("Session revoked.");
            if (entry.current) {
              await api("/api/auth/me").catch(() => {});
              return;
            }
            await refreshSessions();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) toast(failed.message, true);
        }
      });
      return el("tr", {},
        el("td", {},
          el("div", { class: "font-monospace", text: entry.current ? "Current browser" : `Session ${id}` })),
        el("td", { class: "text-secondary", text: "Not reported" }),
        el("td", { text: displayTime(entry.created) }),
        el("td", {}, stateBadge(Boolean(entry.current), "Current", "Active")),
        el("td", { class: "text-end" }, entry.current ? el("span", { class: "text-secondary small", text: "Current session" }) : revoke));
    });

    sessionsMount.replaceChildren(card(
      "Active sessions",
      "Revoke sessions you do not recognize",
      el("div", { class: "alert alert-info mb-3", role: "status", text: "Session IP addresses are not exposed by the current session API." }),
      el("div", { class: "table-responsive" },
        el("table", { class: "table table-vcenter card-table mb-0" },
          el("thead", {}, el("tr", {},
            el("th", { scope: "col", text: "Session" }),
            el("th", { scope: "col", text: "IP" }),
            el("th", { scope: "col", text: "Created" }),
            el("th", { scope: "col", text: "State" }),
            el("th", { scope: "col", class: "text-end", text: "Action" }))),
          el("tbody", {}, sessions.length ? rows : [emptyRow(5, "clock", "No active sessions.")]))),
    ));
  }

  renderPasswordCard();
  await Promise.all([refreshTotp(), refreshSessions()]);
});
