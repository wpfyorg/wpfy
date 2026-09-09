import {
  el, icon, api, confirmAction, withBusy, pollJob, renderOneTime, toast, onPanelEvent,
  formatBytes, formatTime, session, emptyRow,
} from "./panel.js";
import { section, kv, tableShell, dash, stateCard, comingSoon } from "./page-site.js";

/* The Pen's Data tab: Backups (full width), then Databases | Database users,
   then Adminer. Two view states replace the whole body:
   `Screen / Site / Data / Backups Disabled` when the host has no automatic
   backup schedule, and `Screen / Site / Data / Backup Setup` when configuring
   one. The schedule itself is a host-wide setting — the card says so — and it
   is written through the same /api/backup/schedule endpoint the admin page
   uses. Nothing here invents a per-site schedule the panel does not have. */

const CADENCES = [["daily", "Daily"], ["weekly", "Weekly"]];
// Values are the abbreviations backup_schedule.VALID_WEEKDAYS accepts; the
// label is the full name, exactly as page-backup.js sends them.
const WEEKDAYS = [
  ["mon", "Monday"], ["tue", "Tuesday"], ["wed", "Wednesday"], ["thu", "Thursday"],
  ["fri", "Friday"], ["sat", "Saturday"], ["sun", "Sunday"],
];
const PRUNE_PHRASE = "prune scheduled backups";

function message(payload, fallback) {
  return payload?.message || payload?.error || fallback;
}

function status(text, isError = false) {
  return el("p", { class: "wpfy-section-desc", role: isError ? "alert" : "status", text });
}

export async function render(ctx, domain, site) {
  const encodedDomain = encodeURIComponent(domain);
  let view = "default";
  let schedule = null;      // /api/backup/schedule — admin only, host-wide
  let remote = null;        // /api/backup/remote — admin only, host-wide
  let backups = [];
  let databases = null;
  let dbUsers = null;
  let dbError = "";
  let userError = "";

  const progress = el("div", {});
  const backupStatus = el("div", {});

  /* ---- loaders ---- */

  async function loadBackups() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/backups`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      backups = (Array.isArray(payload.backups) ? payload.backups.slice() : [])
        .sort((left, right) => Number(right.modified_at || 0) - Number(left.modified_at || 0));
    } catch (failed) {
      if (ctx.signal.aborted) return;
      backups = [];
      backupStatus.replaceChildren(status(`Unable to load backups: ${failed.message}`, true));
    }
  }

  async function loadSchedule() {
    if (!session.isAdmin) return;
    try {
      schedule = await api("/api/backup/schedule", { signal: ctx.signal });
    } catch {
      schedule = null;
    }
    try {
      remote = await api("/api/backup/remote", { signal: ctx.signal });
    } catch {
      remote = null;
    }
  }

  async function loadDatabases() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/databases`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      databases = Array.isArray(payload.databases) ? payload.databases : [];
      dbError = payload.ok === false ? message(payload, "Unable to load databases.") : "";
    } catch (failed) {
      if (ctx.signal.aborted) return;
      databases = [];
      dbError = message(failed.payload, `Unable to load databases: ${failed.message}`);
    }
  }

  async function loadUsers() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/db-users`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      dbUsers = Array.isArray(payload.users) ? payload.users : [];
      userError = payload.ok === false ? message(payload, "Unable to load database users.") : "";
    } catch (failed) {
      if (ctx.signal.aborted) return;
      dbUsers = [];
      userError = message(failed.payload, `Unable to load database users: ${failed.message}`);
    }
  }

  async function refreshAll() {
    await Promise.all([loadBackups(), loadSchedule(), loadDatabases(), loadUsers()]);
    if (!ctx.signal.aborted) draw();
  }

  /* ---- backups ---- */

  function restoreButton(backup) {
    const button = el("button", { class: "btn btn-sm", type: "button", text: "Restore" });
    button.addEventListener("click", async () => {
      const typed = await confirmAction({
        title: `Restore ${backup.name}?`,
        message: "The current site content will be replaced with this archive.",
        confirmLabel: "Restore backup", danger: true, keyword: domain,
      });
      if (ctx.signal.aborted || typed !== domain) return;
      try {
        await withBusy(button, async () => {
          const result = await api(`/api/sites/${encodedDomain}/restore`, {
            method: "POST", body: { archive: backup.name }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          const job = await pollJob(result.job_id, { signal: ctx.signal, onStep: (steps) => {
            if (!ctx.signal.aborted) progress.replaceChildren(status(steps.slice(-1)[0]?.message || "Restoring…"));
          } });
          if (ctx.signal.aborted) return;
          if (job.state !== "succeeded") throw new Error(job.result?.error || job.error || "Restore failed.");
          toast("Backup restored.");
        });
      } catch (failed) {
        if (!ctx.signal.aborted) progress.replaceChildren(status(`Unable to restore backup: ${failed.message}`, true));
      }
    });
    return button;
  }

  function createBackupButton() {
    const button = el("button", { class: "btn btn-primary btn-sm", type: "button" },
      icon("plus"), el("span", { text: "Create backup" }));
    button.addEventListener("click", async () => {
      try {
        await withBusy(button, async () => {
          const result = await api(`/api/sites/${encodedDomain}/backups`, {
            method: "POST", body: {}, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          const job = await pollJob(result.job_id, { signal: ctx.signal, onStep: (steps) => {
            if (!ctx.signal.aborted) progress.replaceChildren(status(steps.slice(-1)[0]?.message || "Backing up…"));
          } });
          if (ctx.signal.aborted) return;
          if (job.state !== "succeeded") throw new Error(job.result?.error || job.error || "Backup failed.");
          toast("Backup created.");
          await loadBackups();
          if (!ctx.signal.aborted) draw();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) progress.replaceChildren(status(`Unable to create backup: ${failed.message}`, true));
      }
    });
    return button;
  }

  function editScheduleButton() {
    const button = el("button", { class: "btn btn-sm", type: "button" },
      icon("clock"), el("span", { text: "Edit schedule" }));
    if (!session.isAdmin || !schedule) {
      button.disabled = true;
      button.title = "Coming Soon";
      return button;
    }
    button.addEventListener("click", () => { view = "setup"; draw(); });
    return button;
  }

  function backupRows() {
    if (!backups.length) return [emptyRow(5, "cloud-upload", "No restore points on this host yet.")];
    return backups.map((backup) => el("tr", {},
      el("td", { text: formatTime(Number(backup.modified_at) * 1000) }),
      el("td", { text: dash(backup.name) }),
      el("td", { text: "local" }),
      el("td", { text: formatBytes(backup.size_bytes) }),
      el("td", { class: "wpfy-cell-action" }, restoreButton(backup))));
  }

  function backupsCard() {
    return section("Backups", "Local and configured remote restore points",
      el("div", { class: "wpfy-section-body" },
        el("div", { class: "wpfy-site-operation-bar wpfy-site-operation-bar--end" },
          editScheduleButton(), createBackupButton()),
        tableShell(["WHEN", "ARCHIVE", "TYPE", "SIZE", "ACTION"], backupRows()),
        backupStatus, progress));
  }

  /* ---- databases ---- */

  function databaseRows() {
    if (dbError) return [emptyRow(4, "database", dbError)];
    if (!databases?.length) return [emptyRow(4, "database", "No databases found.")];
    return databases.map((database) => {
      const name = typeof database === "string" ? database : database?.name;
      const drop = el("button", { class: "btn btn-sm", type: "button", text: "Drop" });
      drop.addEventListener("click", async () => {
        const typed = await confirmAction({
          title: `Drop ${name}?`, message: "This permanently deletes the database and its contents.",
          confirmLabel: "Drop database", keyword: name,
        });
        if (ctx.signal.aborted || typed !== name) return;
        try {
          await withBusy(drop, async () => {
            await api(`/api/sites/${encodedDomain}/databases/${encodeURIComponent(name)}`, {
              method: "DELETE", body: { confirm: typed }, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            toast(`Database ${name} dropped.`);
            await loadDatabases();
            if (!ctx.signal.aborted) draw();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) toast(`Unable to drop database: ${failed.message}`, true);
        }
      });
      return el("tr", {},
        el("td", { text: dash(name) }),
        el("td", { text: dash(database?.engine) }),
        el("td", { text: dash(database?.size || database?.size_bytes) }),
        el("td", { class: "wpfy-cell-action" }, drop));
    });
  }

  function databasesCard() {
    const name = el("input", { class: "form-control", "aria-label": "Database name", placeholder: "Database name" });
    const create = el("button", { class: "btn btn-sm", type: "button", text: "Create database" });
    const result = el("div", {});
    create.addEventListener("click", async () => {
      if (!name.value.trim()) {
        toast("Enter a database name.", true);
        return;
      }
      try {
        await withBusy(create, async () => {
          const payload = await api(`/api/sites/${encodedDomain}/databases`, {
            method: "POST", body: { name: name.value.trim() }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (payload.ok === false) throw new Error(message(payload, "Database creation failed."));
          toast(message(payload, "Database created."));
          await loadDatabases();
          if (!ctx.signal.aborted) draw();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to create database: ${failed.message}`, true));
      }
    });
    return section("Databases", "Database identities are private to this site",
      el("div", { class: "wpfy-section-body" },
        tableShell(["DATABASE", "ENGINE", "SIZE", "ACTION"], databaseRows()),
        el("div", { class: "wpfy-site-operation-bar" }, name, create),
        result));
  }

  /* ---- database users ---- */

  async function runUserJob(result, target, title) {
    const job = await pollJob(result.job_id, { signal: ctx.signal, onStep: (steps) => {
      if (!ctx.signal.aborted) target.replaceChildren(status(steps.slice(-1)[0]?.message || "Working…"));
    } });
    if (ctx.signal.aborted) return null;
    if (job.state !== "succeeded") throw new Error(job.result?.error || job.error || "Database user operation failed.");
    if (job.one_time) renderOneTime(title, job.one_time);
    return job;
  }

  function userRows(result) {
    if (userError) return [emptyRow(3, "users", userError)];
    if (!dbUsers?.length) return [emptyRow(3, "users", "No database users found.")];
    return dbUsers.map((name) => {
      const rotate = el("button", { class: "btn btn-sm", type: "button", text: "Rotate" });
      const drop = el("button", { class: "btn btn-sm", type: "button", text: "Drop" });
      rotate.addEventListener("click", async () => {
        const confirmed = await confirmAction({
          title: `Rotate ${name}'s password?`, message: "The current database password will stop working.",
          confirmLabel: "Rotate password", keyword: name,
        });
        if (ctx.signal.aborted || confirmed !== name) return;
        try {
          await withBusy(rotate, async () => {
            const payload = await api(`/api/sites/${encodedDomain}/db-users/${encodeURIComponent(name)}/password`, {
              method: "POST", body: {}, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            const job = await runUserJob(payload, result, `One-time credentials for ${name}`);
            if (ctx.signal.aborted || !job) return;
            toast(`Password rotated for ${name}.`);
          });
        } catch (failed) {
          if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to rotate password: ${failed.message}`, true));
        }
      });
      drop.addEventListener("click", async () => {
        const typed = await confirmAction({
          title: `Drop ${name}?`, message: "This permanently removes the database user.",
          confirmLabel: "Drop user", keyword: name,
        });
        if (ctx.signal.aborted || typed !== name) return;
        try {
          await withBusy(drop, async () => {
            await api(`/api/sites/${encodedDomain}/db-users/${encodeURIComponent(name)}`, {
              method: "DELETE", body: { confirm: typed }, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            toast(`Database user ${name} dropped.`);
            await loadUsers();
            if (!ctx.signal.aborted) draw();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to drop database user: ${failed.message}`, true));
        }
      });
      return el("tr", {},
        el("td", { text: name }),
        el("td", { text: "—" }),
        el("td", { class: "wpfy-cell-action" }, el("div", { class: "btn-list" }, rotate, drop)));
    });
  }

  function usersCard() {
    const result = el("div", {});
    const user = el("input", { class: "form-control", "aria-label": "Database username", placeholder: "Username" });
    const grant = el("input", { class: "form-control", "aria-label": "Database grant", placeholder: "Grant (optional)" });
    const create = el("button", { class: "btn btn-sm", type: "button", text: "Create user" });
    create.addEventListener("click", async () => {
      if (!user.value.trim()) {
        toast("Enter a database username.", true);
        return;
      }
      try {
        await withBusy(create, async () => {
          const payload = await api(`/api/sites/${encodedDomain}/db-users`, {
            method: "POST",
            body: { user: user.value.trim(), ...(grant.value.trim() ? { database: grant.value.trim() } : {}) },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          const job = await runUserJob(payload, result, `One-time credentials for ${user.value.trim()}`);
          if (ctx.signal.aborted || !job) return;
          toast("Database user created.");
          await loadUsers();
          if (!ctx.signal.aborted) draw();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to create database user: ${failed.message}`, true));
      }
    });
    return section("Database users", "Credentials are never shown after creation",
      el("div", { class: "wpfy-section-body" },
        tableShell(["USER", "ACCESS", "ACTION"], userRows(result)),
        el("div", { class: "wpfy-site-operation-bar" }, user, grant, create),
        result));
  }

  /* ---- adminer ---- */

  function adminerCard() {
    const enabled = Boolean(site.adminer_enabled || site.adminer_port);
    const result = el("div", {});
    const port = el("input", {
      class: "form-control", type: "number", min: 1, max: 65535, value: site.adminer_port || "",
      "aria-label": "Adminer port", placeholder: "Auto",
    });
    const toggle = el("button", { class: "btn btn-sm", type: "button" },
      icon("database"), el("span", { text: enabled ? "Disable Adminer" : "Enable Adminer" }));
    toggle.addEventListener("click", async () => {
      const action = enabled ? "off" : "on";
      if (action === "on") {
        const confirmed = await confirmAction({
          title: "Enable Adminer?", message: "Adminer exposes this site's database over HTTP.",
          confirmLabel: "Enable Adminer", keyword: domain,
        });
        if (ctx.signal.aborted || confirmed !== domain) return;
      }
      try {
        await withBusy(toggle, async () => {
          const payload = await api(`/api/sites/${encodedDomain}/adminer`, {
            method: "POST",
            body: { action, ...(action === "on" && port.value.trim() ? { port: port.value.trim() } : {}) },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (payload.ok === false) throw new Error(message(payload, "Adminer update failed."));
          site.adminer_enabled = action === "on";
          if (action === "off") site.adminer_port = null;
          toast(message(payload, `Adminer turned ${action}.`));
          draw();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to update Adminer: ${failed.message}`, true));
      }
    });
    return section("Adminer", "Temporary database UI exposed through the edge only when enabled",
      el("div", { class: "wpfy-section-body" },
        kv([
          ["State", enabled ? "Enabled" : "Disabled"],
          ["Port", site.adminer_port || "auto"],
        ]),
        el("div", { class: "wpfy-site-operation-bar" }, port, toggle),
        result));
  }

  /* ---- backup state cards (Pen screens 19 and 20) ---- */

  function destinationText() {
    if (!remote) return "Not readable";
    return remote.config ? "Remote destination configured" : "Not configured";
  }

  function scheduleText() {
    if (!schedule?.configured) return "Not configured";
    const at = schedule.schedule || {};
    const label = (WEEKDAYS.find(([value]) => value === at.weekday) || [])[1];
    return at.cadence === "weekly" ? `Weekly · ${dash(label)} ${dash(at.time)}` : `Daily · ${dash(at.time)}`;
  }

  function disabledCard() {
    const enable = el("button", { class: "btn btn-primary", type: "button", text: "Enable backups" });
    enable.addEventListener("click", () => { view = "setup"; draw(); });
    return stateCard({
      title: "Backups are not enabled",
      subtitle: "Enable backups to choose protected data, configure a schedule, and create restore points.",
      tabs: [["Backups", null, true]],
      fields: [
        ["Status", el("div", { class: "wpfy-state-value", text: "Not enabled" })],
        [["Protected data", el("div", { class: "wpfy-state-value", text: "Files + database" })],
          ["Schedule", el("div", { class: "wpfy-state-value", text: scheduleText() })]],
        ["Destination", el("div", { class: "wpfy-state-value", text: destinationText() })],
      ],
      hint: "Enabling backups opens the configuration flow. Nothing runs until you save the schedule."
        + " The schedule is host-wide and covers every site on this server.",
      actions: [enable],
    });
  }

  function setupCard() {
    const current = schedule?.schedule || {};
    const retention = schedule?.retention || {};
    const cadence = el("select", { class: "form-select", "aria-label": "Backup cadence" },
      CADENCES.map(([value, label]) =>
        el("option", { value, selected: value === (current.cadence || "daily"), text: label })));
    const weekday = el("select", { class: "form-select", "aria-label": "Backup weekday" },
      WEEKDAYS.map(([value, label]) => el("option", {
        value, selected: value === current.weekday, text: label,
      })));
    const time = el("input", {
      class: "form-control", type: "time", value: current.time || "22:00", "aria-label": "Backup run time",
    });
    const daily = el("input", {
      class: "form-control", type: "number", min: 0, max: 365,
      value: retention.daily ?? 7, "aria-label": "Daily restore points retained",
    });
    const weekly = el("input", {
      class: "form-control", type: "number", min: 0, max: 260,
      value: retention.weekly ?? 4, "aria-label": "Weekly restore points retained",
    });
    const result = el("div", {});
    // The API rejects a weekday on a daily cadence and demands one on weekly,
    // so the control follows the cadence rather than sending a bad body.
    const syncWeekday = () => { weekday.disabled = cadence.value !== "weekly"; };
    cadence.addEventListener("change", syncWeekday);
    syncWeekday();

    const cancel = el("button", { class: "btn", type: "button", text: "Cancel" });
    cancel.addEventListener("click", () => { view = "default"; draw(); });
    const save = el("button", { class: "btn btn-primary", type: "button", text: "Save & enable" });
    save.addEventListener("click", async () => {
      const retentionDaily = Number(daily.value);
      const retentionWeekly = Number(weekly.value);
      // /api/backup/schedule is a full replace, not a merge: an omitted
      // `destination_dir` is read as null and an omitted `upload_s3` as false.
      // This tab has no controls for either, so carry the loaded values through
      // -- otherwise editing the cadence from here silently turns off offsite
      // copies and the archives quietly stop leaving the host.
      const body = {
        cadence: cadence.value,
        time: time.value,
        weekday: cadence.value === "weekly" ? weekday.value : null,
        destination_dir: current.destination_dir ?? null,
        upload_s3: current.upload_s3 === true,
        retention: { daily: retentionDaily, weekly: retentionWeekly },
      };
      // The API demands the exact prune phrase whenever a retention count is
      // nonzero -- the same gate page-backup.js clears -- so ask for it here
      // rather than sending the domain and taking a 400.
      if (retentionDaily || retentionWeekly) {
        const confirmed = await confirmAction({
          title: "Save the host backup schedule?",
          message: "Automatic backups run for every site on this server, and the retention"
            + " policy removes older scheduled archives as new restore points are recorded.",
          detail: "Type the retention phrase to confirm this cleanup policy.",
          confirmLabel: "Save schedule", danger: false, keyword: PRUNE_PHRASE,
        });
        if (ctx.signal.aborted || confirmed !== PRUNE_PHRASE) return;
        body.confirm = confirmed;
      } else {
        const confirmed = await confirmAction({
          title: "Save the host backup schedule?",
          message: "Automatic backups run for every site on this server, not only this one.",
          detail: `${cadence.value} at ${time.value}`,
          confirmLabel: "Save schedule", danger: false, keyword: domain,
        });
        if (ctx.signal.aborted || confirmed !== domain) return;
      }
      try {
        await withBusy(save, async () => {
          const payload = await api("/api/backup/schedule", {
            method: "PUT",
            body,
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (payload.ok === false) throw new Error(message(payload, "Unable to save the backup schedule."));
          toast("Backup schedule saved.");
          view = "default";
          await refreshAll();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) result.replaceChildren(status(message(failed.payload, failed.message), true));
      }
    });

    return stateCard({
      title: "Configure backups",
      subtitle: "Choose what is protected, when automatic backups run, and how long restore points are retained."
        + " This schedule is host-wide: it applies to every site on this server.",
      tabs: [
        ["Files + database", null, true],
        ["Database only", null, false],
        ["Files only", null, false],
        ["Manual only", null, false],
      ],
      fields: [
        [["Schedule", cadence], ["Run at", time]],
        [["Weekday", weekday], ["Destination", el("div", { class: "wpfy-state-value", text: destinationText() })]],
        [["Daily restore points", daily], ["Weekly restore points", weekly]],
      ],
      hint: "The first automatic backup runs only after this configuration is saved."
        + " You can create a manual backup immediately to verify it.",
      status: result,
      actions: [cancel, comingSoon("Preview schedule"), save],
    });
  }

  /* ---- draw ---- */

  /* The Pen's screens 19 and 20 replace the whole Data body with the state
     card. Databases, database users and Adminer are unrelated capabilities,
     so the backup state card takes the Backups slot and they stay reachable
     below it — the card itself is unchanged from the Pen. */
  function draw() {
    if (view === "setup" && session.isAdmin && schedule) {
      ctx.mount.replaceChildren(setupCard());
      return;
    }
    const backupsDisabled = session.isAdmin && schedule && schedule.configured === false;
    ctx.mount.replaceChildren(
      backupsDisabled ? disabledCard() : backupsCard(),
      el("div", { class: "wpfy-site-grid" }, databasesCard(), usersCard()),
      adminerCard());
  }

  draw();
  await refreshAll();
  if (ctx.signal.aborted) return;
  ctx.onLeave(onPanelEvent((event) => {
    if (event.domain !== domain || ctx.signal.aborted || view !== "default") return;
    refreshAll();
  }));
}
