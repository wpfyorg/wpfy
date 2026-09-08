/* Administrator user inventory and role-scoped account management.
   Pen: `Screen / Admin / Users` (list) and its add state. */

import {
  registerPage, el, api, confirmAction, withBusy, toast, onPanelEvent, session, emptyRow,
  scrollIntoViewSafe,
} from "./panel.js";

const COLUMNS = ["User", "Role", "Site scope", "2FA", "Last login", "Action"];
const LIST_SUBTITLE =
  "Manage panel access. Site managers are scoped to explicit sites; administrators can manage the instance.";
const ADD_SUBTITLE = "Create a panel account and define its role and site scope.";

function roleLabel(role) {
  if (role === "admin") return "Admin";
  if (role === "site-manager") return "Site manager";
  return role || "—";
}

/** The Pen writes the site column as `All sites` / a domain list. An unscoped
 *  manager is a real misconfiguration, so it is named rather than blanked. */
function scopeLabel(user) {
  const assigned = Array.isArray(user.sites) ? user.sites : [];
  if (assigned.length) return assigned.join(", ");
  return user.role === "admin" ? "All sites" : "No sites assigned";
}

function field(label, control, hint = "") {
  return el("div", {},
    el("label", { class: "form-label", for: control.id, text: label }),
    control,
    hint ? el("div", { class: "form-hint", text: hint }) : null);
}

function error(message) {
  return el("div", { class: "alert alert-danger", role: "alert", text: message });
}

/* Rejection sampling keeps generated administrator passwords uniform over the
   alphabet while avoiding ambiguous characters. */
function passwordValue(length = 24) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const limit = Math.floor(256 / alphabet.length) * alphabet.length;
  const out = [];
  while (out.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length))) {
      if (byte < limit && out.length < length) out.push(alphabet[byte % alphabet.length]);
    }
  }
  return out.join("");
}

function selectedSites(select) {
  return [...select.selectedOptions].map((option) => option.value);
}

function metric(label, value, meta) {
  return el("div", { class: "wpfy-metric wpfy-metric--site col-md-4" },
    el("span", { class: "wpfy-metric-label", text: label }),
    el("div", { class: "wpfy-metric-value", text: String(value) }),
    el("span", { class: "wpfy-metric-meta", text: meta }));
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

registerPage("users", async (ctx) => {
  const metricsMount = el("div", { class: "row g-3" });
  const tableBody = el("tbody", {});
  const tableError = el("div", { "aria-live": "polite" });
  const formMount = el("div", {});
  const listMount = el("div", { class: "wpfy-page" },
    metricsMount,
    el("div", { class: "wpfy-table-shell" },
      el("div", { class: "wpfy-table-scroll" },
        el("table", { class: "wpfy-table" },
          el("thead", {}, el("tr", {}, COLUMNS.map((label) => el("th", { scope: "col", text: label })))),
          tableBody))),
    tableError);

  const addButton = el("button", { class: "btn btn-primary", type: "button", icon: "users", text: "Add user" });
  ctx.mount.append(listMount, formMount);

  let users = [];
  let sites = [];
  let sitesAvailable = true;

  function listHeader() {
    ctx.header({
      title: "Users",
      subtitle: LIST_SUBTITLE,
      breadcrumb: [["/dashboard", "Dashboard"], [null, "Users"]],
      actions: [addButton],
    });
  }

  function closeEditor() {
    formMount.replaceChildren();
    listMount.classList.remove("d-none");
    listHeader();
  }

  function openEditor(user = null) {
    tableError.replaceChildren();
    listMount.classList.add("d-none");
    ctx.header({
      title: user ? `Edit ${user.username}` : "Add user",
      subtitle: user ? "Change this account's role, site scope, or password." : ADD_SUBTITLE,
      breadcrumb: [["/dashboard", "Dashboard"], ["/admin/users", "Users"], [null, user ? "Edit" : "Add user"]],
      actions: [],
    });
    formMount.replaceChildren(userEditor(user));
    scrollIntoViewSafe(formMount, { block: "nearest" });
  }

  function userEditor(user = null) {
    const creating = !user;
    const username = el("input", {
      id: "user-username", class: "form-control", type: "text", autocomplete: "username",
      value: user?.username || "", disabled: !creating,
    });
    const password = el("input", {
      id: "user-password", class: "form-control", type: "password", autocomplete: "new-password",
    });
    const role = el("select", { id: "user-role", class: "form-select" },
      el("option", { value: "admin", selected: !user || user.role === "admin", text: "Admin" }),
      el("option", { value: "site-manager", selected: user?.role === "site-manager", text: "Site manager" }));
    const siteSelect = el("select", {
      id: "user-sites", class: "form-select", multiple: true,
      size: Math.min(5, Math.max(2, sites.length)), "aria-label": "Assigned sites", disabled: !sitesAvailable,
    }, sites.map((site) => el("option", {
      value: site.domain, selected: (user?.sites || []).includes(site.domain), text: site.domain,
    })));
    const sitesField = field("Site scope", siteSelect, sitesAvailable
      ? "Required for a site manager. Select one or more sites."
      : "The site list is unavailable. Retry before editing a site manager's scope.");
    const generate = el("button", { class: "btn", type: "button", text: "Generate password" });
    const submit = el("button", {
      class: "btn btn-primary", type: "button", text: creating ? "Create user" : "Save changes",
    });
    const cancel = el("button", { class: "btn", type: "button", text: "Cancel" });
    const formError = el("div", { "aria-live": "polite" });

    function syncRole() {
      sitesField.classList.toggle("d-none", role.value === "admin");
    }
    syncRole();
    role.addEventListener("change", syncRole);
    generate.addEventListener("click", () => {
      // The generated value is shown so the operator can hand it over.
      password.type = "text";
      password.value = passwordValue();
      password.focus();
    });
    cancel.addEventListener("click", closeEditor);
    submit.addEventListener("click", async () => {
      const value = password.value;
      if ((creating || value) && value.length < 12) {
        formError.replaceChildren(error("Passwords must be at least 12 characters."));
        password.focus();
        return;
      }
      if (role.value === "site-manager" && !sitesAvailable) {
        formError.replaceChildren(error("The site list is unavailable. Retry before saving a site manager."));
        return;
      }
      const body = { role: role.value };
      if (role.value === "site-manager") body.sites = selectedSites(siteSelect);
      if (value) body.password = value;
      if (creating) body.username = username.value.trim();
      if (creating && !body.username) {
        formError.replaceChildren(error("A username is required."));
        username.focus();
        return;
      }
      try {
        await withBusy(submit, async () => {
          await api(creating ? "/api/users" : `/api/users/${encodeURIComponent(user.username)}`, {
            method: creating ? "POST" : "PUT", body, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(creating ? "User created." : "User updated.");
          closeEditor();
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) formError.replaceChildren(error(failed.message));
      }
    });

    // The Pen's table carries a single `Edit` action, so the account-scoped
    // destructive operations live in the editor they open.
    const resetTotp = user?.totp_enabled
      ? el("button", { class: "btn", type: "button", text: "Reset 2FA" }) : null;
    const remove = user && user.username !== session.principal?.username
      ? el("button", { class: "btn btn-outline-danger", type: "button", text: "Delete user" }) : null;
    resetTotp?.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: `Reset 2FA for ${user.username}?`,
        message: "This disables the current second factor. The user must enrol again.",
        confirmLabel: "Reset 2FA",
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(resetTotp, async () => {
          await api(`/api/users/${encodeURIComponent(user.username)}/totp`, { method: "DELETE", signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("2FA reset.");
          closeEditor();
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) formError.replaceChildren(error(failed.message));
      }
    });
    remove?.addEventListener("click", async () => {
      const typed = await confirmAction({
        title: `Delete ${user.username}?`,
        message: "This permanently removes their panel access.",
        confirmLabel: "Delete user",
        keyword: user.username,
      });
      if (ctx.signal.aborted || typed !== user.username) return;
      try {
        await withBusy(remove, async () => {
          await api(`/api/users/${encodeURIComponent(user.username)}`, { method: "DELETE", signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("User deleted.");
          closeEditor();
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) formError.replaceChildren(error(failed.message));
      }
    });

    return el("section", { class: "wpfy-section" },
      el("div", { class: "wpfy-section-head" },
        el("div", { class: "wpfy-section-copy" },
          el("h2", { class: "wpfy-section-title", text: creating ? "Create panel user" : `Edit ${user.username}` }),
          el("p", {
            class: "wpfy-section-desc",
            text: "Administrators can manage the instance. Site managers must be scoped to explicit sites.",
          }))),
      el("div", { class: "wpfy-section-body" },
        field("Username", username),
        el("div", { class: "row g-3" },
          el("div", { class: "col-md-6" }, field("Role", role)),
          el("div", { class: "col-md-6" }, sitesField)),
        field("Temporary password", password, creating
          ? "Minimum 12 characters. Generate password reveals the value for handover."
          : "Leave blank to keep the current password."),
        el("div", { class: "alert alert-info", role: "status" },
          el("span", {
            text: creating
              ? "Site managers cannot access unassigned sites. The new user is prompted to enroll two-factor authentication after first sign-in."
              : "Site managers cannot access unassigned sites. Two-factor enrolment stays with the account holder.",
          })),
        formError,
        el("div", { class: "btn-list justify-content-end" }, resetTotp, remove, cancel, generate, submit)));
  }

  function row(user) {
    const edit = el("button", { class: "btn btn-link", type: "button", text: "Edit" });
    edit.addEventListener("click", () => openEditor(user));
    return el("tr", {},
      el("td", { text: user.username || "—" }),
      el("td", { text: roleLabel(user.role) }),
      el("td", { class: "text-break", text: scopeLabel(user) }),
      el("td", { text: user.totp_enabled ? "enabled" : "off" }),
      // The users API reports no last-login timestamp; the Pen's column keeps
      // its place rather than showing a value the server never sent.
      el("td", { text: "—" }),
      el("td", { class: "wpfy-cell-action" }, edit));
  }

  function render() {
    const admins = users.filter((user) => user.role === "admin").length;
    const scoped = users.filter((user) => user.role === "site-manager");
    const enrolled = users.filter((user) => Boolean(user.totp_enabled));
    const domains = [...new Set(scoped.flatMap((user) => user.sites || []))];
    metricsMount.replaceChildren(
      metric("USERS", users.length, `${plural(admins, "admin")} · ${plural(scoped.length, "manager")}`),
      metric("TOTP", enrolled.length, enrolled.length
        ? `${enrolled.map((user) => user.username).join(", ")} enrolled` : "none enrolled"),
      metric("SCOPED", scoped.length, domains.length ? domains.join(", ") : "no assigned sites"));
    tableBody.replaceChildren(...(users.length ? users.map(row) : [emptyRow(COLUMNS.length, "", "No users found.")]));
  }

  async function refresh() {
    const [usersResult, sitesResult] = await Promise.allSettled([
      api("/api/users", { signal: ctx.signal }),
      api("/api/sites", { signal: ctx.signal }),
    ]);
    if (ctx.signal.aborted) return;
    if (usersResult.status === "rejected") {
      tableBody.replaceChildren(el("tr", {}, el("td", {
        colspan: COLUMNS.length, class: "text-danger", text: `Unable to load users: ${usersResult.reason.message}`,
      })));
      metricsMount.replaceChildren();
      return;
    }
    users = Array.isArray(usersResult.value.users) ? usersResult.value.users : [];
    sitesAvailable = sitesResult.status === "fulfilled" && Array.isArray(sitesResult.value.sites);
    sites = sitesAvailable ? sitesResult.value.sites : [];
    render();
  }

  addButton.addEventListener("click", () => openEditor());
  listHeader();
  await refresh();
  if (ctx.signal.aborted) return;
  ctx.onLeave(onPanelEvent((event) => {
    // A refresh under an open editor would rebuild the row set beneath it.
    if (!ctx.signal.aborted && !formMount.firstChild && String(event.action || "").startsWith("user.")) refresh();
  }));
});
