/* Remote backup: the instance-wide object-storage destination and schedule.
 *
 * One route, five Pen states, chosen from what the API reports rather than
 * from navigation:
 *
 *   no destination                -> "Remote backup is not configured"
 *   destination, no schedule      -> "Remote destination is ready"
 *   destination and schedule      -> the two-column Destination/Schedule summary
 *
 * plus the two setup panels those views open — "Set up remote storage" and
 * "Configure remote backup schedule". None of them is a route: the panel is
 * reached from a control on the page and returns to the derived view.
 */

import { registerPage, el, icon, api, toast, confirmAction, withBusy } from "./panel.js";

const SUBTITLE = "Configure the instance-wide remote destination and automated backup schedule. Site archives remain private until verified.";
const PRUNE_PHRASE = "prune scheduled backups";
const WEEKDAYS = [
  ["mon", "Monday"], ["tue", "Tuesday"], ["wed", "Wednesday"], ["thu", "Thursday"],
  ["fri", "Friday"], ["sat", "Saturday"], ["sun", "Sunday"],
];

/* ---- Pen setup-panel pieces (styling lives in panel.css) ---------------- */

/** The section pills are the Pen's labels for the field groups shown below
 *  them, not a wizard: every field of the panel is on screen at once. They
 *  are spans, so there is no control here that does nothing. */
function setupTabs(labels) {
  return el("div", { class: "wpfy-setup-tabs" },
    labels.map((label, index) => el("span", { class: index ? "" : "is-active", text: label })));
}

function setupField(label, control) {
  return el("div", { class: "wpfy-setup-field" },
    el("label", { for: control.id || null, text: label }), control);
}

/** A read-only fact, drawn as the Pen's filled field box. */
function setupFact(label, value) {
  return el("div", { class: "wpfy-setup-field" },
    el("label", { text: label }),
    el("div", { class: "wpfy-setup-value", text: value }));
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

/** Unsupported here: the panel has no S3 reachability probe and no schedule
 *  dry-run endpoint, so these controls call nothing. */
const comingSoon = (label) =>
  el("button", { class: "btn", type: "button", disabled: true, title: "Coming Soon", text: label });

/* ---- payload shaping ---------------------------------------------------- */

function objectValue(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function normalizeSchedule(payload, legacy) {
  const current = objectValue(payload);
  const legacyValue = objectValue(legacy);
  const candidate = objectValue(current?.schedule);
  const configured = typeof current?.configured === "boolean"
    ? current.configured
    : Boolean(candidate) || legacyValue?.exit_code === 0;
  return {
    configured,
    panelManaged: Boolean(current?.panel_managed),
    schedule: candidate,
    retention: objectValue(current?.retention),
    reviewRequired: Boolean(current?.review_required),
    error: current?.error
      || (configured && legacyValue?.exit_code !== undefined && legacyValue?.exit_code !== 0
        ? legacyValue.message || "" : ""),
  };
}

function cadenceLabel(schedule) {
  const cadence = String(schedule.schedule?.cadence || "");
  if (cadence === "daily") return "Daily";
  if (cadence === "weekly") {
    const weekday = WEEKDAYS.find(([value]) => value === schedule.schedule?.weekday);
    return weekday ? `Weekly · ${weekday[1]}` : "Weekly";
  }
  return "Frequency";
}

function retentionLabel(schedule) {
  const retention = schedule.retention;
  if (!retention || (retention.daily === undefined && retention.weekly === undefined)) return "Not set";
  return `${retention.daily ?? 0} daily · ${retention.weekly ?? 0} weekly`;
}

registerPage("remote-backup", async (ctx) => {
  ctx.header({
    title: "Remote backup",
    subtitle: SUBTITLE,
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Remote backup"]],
  });

  let config = null;      // the stored destination, or null
  let schedule = null;    // normalized /api/backup/schedule
  let panel = "";         // "" | "storage" | "schedule" — an open setup panel

  function show(...nodes) {
    if (!ctx.signal.aborted) ctx.mount.replaceChildren(...nodes.filter(Boolean));
  }

  async function refresh() {
    const [remoteResult, scheduleResult] = await Promise.allSettled([
      api("/api/backup/remote", { signal: ctx.signal }),
      api("/api/backup/schedule", { signal: ctx.signal }),
    ]);
    if (ctx.signal.aborted) return;
    if (remoteResult.status === "rejected") {
      show(el("section", { class: "wpfy-setup" },
        el("div", { class: "wpfy-setup-head" },
          el("h2", { class: "wpfy-setup-title", text: "Remote backup could not be read" }),
          el("p", {
            class: "wpfy-setup-desc",
            text: `The panel could not read the backup configuration: ${remoteResult.reason.message}`,
          }))));
      return;
    }
    const remote = remoteResult.value || {};
    config = remote.config || null;
    schedule = normalizeSchedule(
      scheduleResult.status === "fulfilled" ? scheduleResult.value : null, remote.schedule);
    if (scheduleResult.status === "rejected" && scheduleResult.reason?.status !== 404) {
      schedule.error = scheduleResult.reason.message;
    }
    render();
  }

  function render() {
    if (panel === "storage") return show(renderStorageSetup());
    if (panel === "schedule") return show(renderScheduleSetup());
    if (!config) return show(renderNotConfigured());
    if (!schedule.configured) return show(renderDestinationReady());
    return show(renderSummary());
  }

  /** Cancel from a derived view has nothing to go back to, so it re-reads the
   *  API — the same "discard what I typed" outcome the Pen implies. */
  function cancelButton() {
    const button = el("button", { class: "btn", type: "button", text: "Cancel" });
    button.addEventListener("click", async () => {
      panel = "";
      await refresh();
    });
    return button;
  }

  function openPanel(which, label, extra = {}) {
    const button = el("button", { class: "btn btn-primary", type: "button", ...extra, text: label });
    button.addEventListener("click", () => {
      panel = which;
      render();
    });
    return button;
  }

  /* ---- Screen 35: no destination ---------------------------------------- */

  function renderNotConfigured() {
    return setupPanel({
      title: "Remote backup is not configured",
      description: "Add an S3-compatible destination before any remote archives can be scheduled.",
      tabs: ["Status", "Storage", "Schedule", "Review"],
      fields: [
        setupFact("Status", "Not configured"),
        setupRow(
          setupFact("Provider", "S3-compatible"),
          setupFact("Schedule", schedule.configured ? cadenceLabel(schedule) : "Disabled")),
        setupFact("Retention", schedule.configured ? retentionLabel(schedule) : "Not set"),
      ],
      note: "Nothing is uploaded until storage credentials are saved.",
      actions: [cancelButton(), openPanel("storage", "Enable remote backup")],
    });
  }

  /* ---- Screen 37: destination stored, schedule off ---------------------- */

  function renderDestinationReady() {
    return setupPanel({
      title: "Remote destination is ready",
      description: "Storage is configured. Automated backups are still disabled.",
      tabs: ["Destination", "Status", "Schedule", "Review"],
      fields: [
        setupFact("Endpoint", config.endpoint || "—"),
        setupRow(
          setupFact("Bucket", config.bucket || "—"),
          setupFact("Schedule", "Disabled")),
        setupFact("Last test", "Not recorded"),
      ],
      note: "You can create a manual remote archive now or enable an automated full-site schedule.",
      actions: [cancelButton(), comingSoon("Test destination"), openPanel("schedule", "Enable schedule")],
    });
  }

  /* ---- Screen 36: storage setup ----------------------------------------- */

  function renderStorageSetup() {
    const stored = Boolean(config);
    const endpoint = el("input", {
      id: "bk-endpoint", class: "form-control", type: "url", autocomplete: "off",
      value: config?.endpoint || "", placeholder: "https://s3.example.net",
    });
    const bucket = el("input", {
      id: "bk-bucket", class: "form-control", type: "text", autocomplete: "off",
      value: config?.bucket || "", placeholder: "wpfy-backups",
    });
    const region = el("input", {
      id: "bk-region", class: "form-control", type: "text", autocomplete: "off",
      value: config?.region || "", placeholder: "auto",
    });
    const prefix = el("input", {
      id: "bk-prefix", class: "form-control", type: "text", autocomplete: "off",
      value: config?.prefix || "", placeholder: "production/",
    });
    const accessKey = el("input", {
      id: "bk-access", class: "form-control", type: "text", autocomplete: "off",
      value: config?.access_key || "", placeholder: "AKIA…",
    });
    const secretKey = el("input", {
      id: "bk-secret", class: "form-control", type: "password", autocomplete: "new-password",
      placeholder: stored ? "Leave blank to keep the stored key" : "Secret key",
    });
    const insecure = el("input", {
      id: "bk-insecure", class: "form-check-input", type: "checkbox",
      checked: Boolean(config?.allow_insecure),
    });

    const save = el("button", { class: "btn btn-primary", type: "button", text: "Save destination" });
    save.addEventListener("click", async () => {
      const body = {
        endpoint: endpoint.value.trim(),
        bucket: bucket.value.trim(),
        region: region.value.trim(),
        prefix: prefix.value.trim(),
        access_key: accessKey.value.trim(),
        allow_insecure: insecure.checked,
      };
      for (const [label, value] of [
        ["an endpoint", body.endpoint], ["a bucket", body.bucket],
        ["a region", body.region], ["an access key", body.access_key],
      ]) {
        if (!value) return toast(`Enter ${label}.`, true);
      }
      if (secretKey.value) body.secret_key = secretKey.value;
      else if (!stored) return toast("Enter the secret key for this destination.", true);
      if (body.endpoint.startsWith("http://") && !body.allow_insecure) {
        return toast("A plaintext endpoint requires Allow insecure, or use HTTPS.", true);
      }
      try {
        await withBusy(save, async () => {
          await api("/api/backup/remote", { method: "PUT", body, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          secretKey.value = "";
          toast("Destination saved.");
          panel = "";
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const remove = el("button", {
      class: "btn wpfy-setup-actions-lead", type: "button", icon: "trash", text: "Remove destination",
    });
    remove.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Remove the backup destination?",
        message: "Scheduled uploads stop immediately. Archives already uploaded are not touched.",
        confirmLabel: "Remove it",
        keyword: "remove",
      });
      if (ctx.signal.aborted || confirmed !== "remove") return;
      try {
        await withBusy(remove, async () => {
          await api("/api/backup/remote", { method: "DELETE", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("Destination removed.");
          panel = "";
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    return setupPanel({
      title: "Set up remote storage",
      description: "Store the destination and credentials used for instance-wide remote archives.",
      tabs: ["Endpoint", "Bucket", "Credentials", "Review"],
      fields: [
        setupField("Endpoint", endpoint),
        setupRow(setupField("Bucket", bucket), setupField("Region", region)),
        setupRow(setupField("Prefix", prefix), setupField("Access key", accessKey)),
        setupField("Secret key", secretKey),
        el("label", { class: "wpfy-setup-check" }, insecure,
          el("span", { text: "Allow a plaintext http:// endpoint" })),
      ],
      note: "Saved secrets are never echoed back to the panel or event output.",
      actions: [stored ? remove : null, cancelButton(), comingSoon("Test connection"), save],
    });
  }

  /* ---- Screen 38: schedule setup ---------------------------------------- */

  function renderScheduleSetup() {
    const current = schedule.schedule || {};
    const retention = schedule.retention || {};
    const cadence = el("select", { id: "bk-cadence", class: "form-select" },
      el("option", { value: "daily", selected: current.cadence !== "weekly", text: "Daily" }),
      el("option", { value: "weekly", selected: current.cadence === "weekly", text: "Weekly" }));
    const time = el("input", { id: "bk-time", class: "form-control", type: "time", value: current.time || "" });
    const weekday = el("select", { id: "bk-weekday", class: "form-select" },
      WEEKDAYS.map(([value, label]) => el("option", { value, selected: value === current.weekday, text: label })));
    const weekdayField = setupField("Weekday", weekday);
    weekdayField.hidden = current.cadence !== "weekly";
    cadence.addEventListener("change", () => { weekdayField.hidden = cadence.value !== "weekly"; });
    const dailyRetention = el("input", {
      id: "bk-retention-daily", class: "form-control", type: "number", min: 0, step: 1,
      value: retention.daily ?? "", placeholder: "7",
    });
    const weeklyRetention = el("input", {
      id: "bk-retention-weekly", class: "form-control", type: "number", min: 0, step: 1,
      value: retention.weekly ?? "", placeholder: "4",
    });
    const destinationDir = el("input", {
      id: "bk-destination-dir", class: "form-control", type: "text", autocomplete: "off",
      value: current.destination_dir || "", placeholder: "Host archive directory",
    });
    const upload = el("input", {
      id: "bk-upload", class: "form-check-input", type: "checkbox", checked: Boolean(current.upload_s3),
    });

    const save = el("button", { class: "btn btn-primary", type: "button", text: "Save schedule" });
    save.addEventListener("click", async () => {
      if (!/^\d{2}:\d{2}$/.test(time.value)) return toast("Enter a time as HH:MM.", true);
      const daily = Number.parseInt(dailyRetention.value, 10);
      const weekly = Number.parseInt(weeklyRetention.value, 10);
      if (!Number.isInteger(daily) || daily < 0 || !Number.isInteger(weekly) || weekly < 0) {
        return toast("Enter non-negative daily and weekly retention counts.", true);
      }
      const body = {
        cadence: cadence.value,
        time: time.value,
        destination_dir: destinationDir.value.trim() || null,
        upload_s3: upload.checked,
        retention: { daily, weekly },
      };
      if (cadence.value === "weekly") body.weekday = weekday.value;
      if (daily || weekly) {
        const confirmed = await confirmAction({
          title: "Save retention policy?",
          message: "The policy removes older scheduled archives as new restore points are recorded.",
          detail: "Type the retention phrase to confirm this cleanup policy.",
          confirmLabel: "Save policy",
          keyword: PRUNE_PHRASE,
        });
        if (ctx.signal.aborted || confirmed !== PRUNE_PHRASE) return;
        body.confirm = confirmed;
      }
      try {
        await withBusy(save, async () => {
          await api("/api/backup/schedule", { method: "PUT", body, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("Schedule saved.");
          panel = "";
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const disable = el("button", {
      class: "btn wpfy-setup-actions-lead", type: "button", icon: "trash", text: "Disable schedule",
    });
    disable.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Disable scheduled backups?",
        message: "No backup runs automatically after this. Manual backups still work.",
        confirmLabel: "Disable",
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(disable, async () => {
          await api("/api/backup/schedule", { method: "DELETE", body: {}, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          toast("Schedule disabled.");
          panel = "";
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    return setupPanel({
      title: "Configure remote backup schedule",
      description: "Choose when the entire site archive runs and how long verified restore points are retained.",
      tabs: ["Schedule", "Content", "Retention", "Review"],
      fields: [
        setupField("Frequency", cadence),
        setupRow(setupField("Run at", time), weekdayField),
        setupRow(setupField("Daily retention", dailyRetention), setupField("Weekly retention", weeklyRetention)),
        setupFact("Backup content", "Full site · files + database"),
        setupField("Host archive directory", destinationDir),
        el("label", { class: "wpfy-setup-check" }, upload,
          el("span", { text: "Upload verified archives to the remote destination" })),
      ],
      note: "Scheduled archives are uploaded privately, verified, and only then published as usable restore points.",
      actions: [
        schedule.configured ? disable : null,
        cancelButton(), comingSoon("Preview next runs"), save,
      ],
    });
  }

  /* ---- Screen 32: configured summary ------------------------------------ */

  function renderSummary() {
    const endpoint = el("input", {
      id: "bk-endpoint", class: "form-control", type: "url", autocomplete: "off",
      value: config.endpoint || "", placeholder: "https://s3.example.net",
    });
    const bucket = el("input", {
      id: "bk-bucket", class: "form-control", type: "text", autocomplete: "off",
      value: config.bucket || "", placeholder: "wpfy-backups",
    });
    const region = el("input", {
      id: "bk-region", class: "form-control", type: "text", autocomplete: "off",
      value: config.region || "", placeholder: "auto",
    });
    const prefix = el("input", {
      id: "bk-prefix", class: "form-control", type: "text", autocomplete: "off",
      value: config.prefix || "", placeholder: "production/",
    });
    const accessKey = el("input", {
      id: "bk-access", class: "form-control", type: "text", autocomplete: "off",
      value: config.access_key || "", placeholder: "AKIA…",
    });
    const secretKey = el("input", {
      id: "bk-secret", class: "form-control", type: "password", autocomplete: "new-password",
      placeholder: "Leave blank to keep the stored key",
    });

    const save = el("button", {
      class: "btn btn-primary", type: "button", icon: "device-floppy", text: "Save destination",
    });
    save.addEventListener("click", async () => {
      const body = {
        endpoint: endpoint.value.trim(),
        bucket: bucket.value.trim(),
        region: region.value.trim(),
        prefix: prefix.value.trim(),
        access_key: accessKey.value.trim(),
        // Not shown here: the Pen's summary card has no plaintext-endpoint
        // control, so the stored decision is carried through untouched.
        allow_insecure: Boolean(config.allow_insecure),
      };
      for (const [label, value] of [
        ["an endpoint", body.endpoint], ["a bucket", body.bucket],
        ["a region", body.region], ["an access key", body.access_key],
      ]) {
        if (!value) return toast(`Enter ${label}.`, true);
      }
      if (secretKey.value) body.secret_key = secretKey.value;
      if (body.endpoint.startsWith("http://") && !body.allow_insecure) {
        return toast("A plaintext endpoint requires Allow insecure, or use HTTPS.", true);
      }
      try {
        await withBusy(save, async () => {
          await api("/api/backup/remote", { method: "PUT", body, signal: ctx.signal });
          if (ctx.signal.aborted) return;
          secretKey.value = "";
          toast("Destination saved.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) toast(failed.message, true);
      }
    });

    const editDestination = el("button", { class: "btn", type: "button", text: "Edit destination" });
    editDestination.addEventListener("click", () => { panel = "storage"; render(); });
    const editSchedule = el("button", { class: "btn", type: "button" },
      icon("clock"), el("span", { text: "Edit schedule" }));
    editSchedule.addEventListener("click", () => { panel = "schedule"; render(); });

    const destination = el("section", { class: "wpfy-section" },
      el("div", { class: "wpfy-section-head" },
        el("div", { class: "wpfy-section-copy" },
          el("h2", { class: "wpfy-section-title", text: "Destination" }),
          el("p", { class: "wpfy-section-desc", text: "S3-compatible object storage" }))),
      el("div", { class: "wpfy-setup-form" },
        setupField("Endpoint", endpoint),
        setupRow(setupField("Bucket", bucket), setupField("Region", region)),
        setupField("Prefix", prefix),
        setupRow(setupField("Access key", accessKey), setupField("Secret key", secretKey))),
      setupNote("Leave the secret blank when saving to keep the stored credential. Existing secrets are never echoed back to the panel."),
      save,
      editDestination);

    const scheduleCard = el("section", { class: "wpfy-section" },
      el("div", { class: "wpfy-section-head" },
        el("div", { class: "wpfy-section-copy" },
          el("h2", { class: "wpfy-section-title", text: "Schedule" }),
          el("p", { class: "wpfy-section-desc", text: "Default automated backup policy" }))),
      el("dl", { class: "wpfy-kv" },
        el("div", { class: "wpfy-kv-row" },
          el("dt", { text: cadenceLabel(schedule) }),
          el("dd", { text: schedule.schedule?.time ? `${schedule.schedule.time} local` : "—" })),
        el("div", { class: "wpfy-kv-row" },
          el("dt", { text: "Retention" }),
          el("dd", { text: retentionLabel(schedule) })),
        el("div", { class: "wpfy-kv-row" },
          el("dt", { text: "Verification" }),
          el("dd", { text: "Required before publish" }))),
      schedule.error ? setupNote(schedule.error) : null,
      editSchedule);

    return el("div", { class: "wpfy-two-col" }, destination, scheduleCard);
  }

  await refresh();
});
