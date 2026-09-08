import { el, icon, api, confirmAction, withBusy, toast, formatTime, onPanelEvent, emptyRow } from "./panel.js";
import { note, tableShell, dash, stateCard } from "./page-site.js";

/* The Pen's Cron tab: a bare intro row with `Add job`, the site-user safety
   note, and the job table. `Screen / Site / Cron / Add` is a view state of the
   same tab — one state card that replaces the body. */

function message(payload, fallback) {
  return payload?.message || payload?.error || fallback;
}

function scheduleError(schedule) {
  const fields = schedule.trim().split(/\s+/).filter(Boolean);
  if (fields.length !== 5) {
    return `A cron schedule needs five whitespace-separated fields; this one has ${fields.length}.`;
  }
  return "";
}

function status(text, isError = false) {
  return el("p", { class: "wpfy-state-status", role: isError ? "alert" : "status", text });
}

export async function render(ctx, domain) {
  const encodedDomain = encodeURIComponent(domain);
  let view = "list";
  let jobs = [];
  let services = [];
  let loadError = "";
  const listStatus = el("div", {});

  async function load() {
    try {
      const payload = await api(`/api/sites/${encodedDomain}/cron`, { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      loadError = payload.ok === false ? message(payload, "Unable to load scheduled jobs.") : "";
      jobs = Array.isArray(payload.jobs) ? payload.jobs : [];
      services = Array.isArray(payload.services) ? payload.services : [];
    } catch (failed) {
      if (ctx.signal.aborted) return;
      jobs = [];
      services = [];
      loadError = message(failed.payload, `Unable to load scheduled jobs: ${failed.message}`);
    }
  }

  async function reload() {
    await load();
    if (!ctx.signal.aborted) draw();
  }

  /* ---- job rows ---- */

  function jobActions(job) {
    const toggle = el("button", {
      class: "btn btn-sm", type: "button", text: job.enabled ? "Disable" : "Enable",
    });
    const run = el("button", { class: "btn btn-sm", type: "button", text: "Run now" });
    const remove = el("button", { class: "btn btn-sm", type: "button", text: "Delete" });

    toggle.addEventListener("click", async () => {
      try {
        await withBusy(toggle, async () => {
          await api(`/api/sites/${encodedDomain}/cron/${encodeURIComponent(job.id)}`, {
            method: "PUT", body: { enabled: !job.enabled }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(`Scheduled job ${job.enabled ? "disabled" : "enabled"}.`);
          await reload();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) listStatus.replaceChildren(status(`Unable to update scheduled job: ${failed.message}`, true));
      }
    });

    run.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Run scheduled job now?",
        message: `This executes the stored command ahead of schedule (${job.schedule || "unscheduled"}).`,
        confirmLabel: "Run now", keyword: domain,
      });
      if (ctx.signal.aborted || confirmed !== domain) return;
      try {
        await withBusy(run, async () => {
          const response = await api(`/api/sites/${encodedDomain}/cron/${encodeURIComponent(job.id)}/run`, {
            method: "POST", signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          const outcome = response.outcome || "ok";
          listStatus.replaceChildren(status(`Run ${outcome}: ${message(response, "completed")}`, outcome !== "ok"));
          toast(`Scheduled job run ${outcome}.`, outcome !== "ok" && outcome !== "skipped");
          if (outcome === "ok" || outcome === "skipped") await reload();
        });
      } catch (failed) {
        if (ctx.signal.aborted) return;
        const outcome = failed.payload?.outcome;
        listStatus.replaceChildren(status(outcome
          ? `Run ${outcome}: ${message(failed.payload, failed.message)}`
          : `Scheduled job run failed: ${failed.message}`, true));
      }
    });

    remove.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: "Delete scheduled job?", message: "This permanently removes the scheduled job.",
        confirmLabel: "Delete job", keyword: domain,
      });
      if (ctx.signal.aborted || confirmed !== domain) return;
      try {
        await withBusy(remove, async () => {
          await api(`/api/sites/${encodedDomain}/cron/${encodeURIComponent(job.id)}`, {
            method: "DELETE", signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast("Scheduled job deleted.");
          await reload();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) listStatus.replaceChildren(status(`Unable to delete scheduled job: ${failed.message}`, true));
      }
    });

    return el("div", { class: "btn-list" }, toggle, run, remove);
  }

  function jobRows() {
    if (loadError) return [emptyRow(5, "clock", loadError)];
    if (!jobs.length) return [emptyRow(5, "clock", "No scheduled jobs found.")];
    return jobs.map((job) => el("tr", {},
      el("td", { text: dash(job.schedule) }),
      el("td", { text: dash(job.command) }),
      el("td", { text: job.enabled ? "enabled" : "paused" }),
      el("td", {
        text: job.last_run?.timestamp
          ? `${formatTime(job.last_run.timestamp)} ${job.last_run.outcome || "unknown"}`
          : "never",
      }),
      el("td", { class: "wpfy-cell-action" }, jobActions(job))));
  }

  /* ---- add state (Pen screen 24) ---- */

  function addCard() {
    const schedule = el("input", {
      class: "form-control", "aria-label": "Cron schedule", placeholder: "*/5 * * * *",
    });
    const command = el("input", {
      class: "form-control", "aria-label": "Cron command", placeholder: "wp cron event run --due-now",
    });
    const service = el("select", { class: "form-select", "aria-label": "Service", disabled: services.length === 0 },
      services.length
        ? services.map((name) => el("option", { value: name, text: name }))
        : el("option", { value: "", text: "No services available" }));
    const timeout = el("input", {
      class: "form-control", type: "number", min: 1, "aria-label": "Timeout in seconds", placeholder: "Optional",
    });
    const result = el("div", {});

    const cancel = el("button", { class: "btn", type: "button", text: "Cancel" });
    cancel.addEventListener("click", () => { view = "list"; draw(); });

    const validate = el("button", { class: "btn", type: "button", text: "Validate expression" });
    validate.addEventListener("click", () => {
      const invalid = scheduleError(schedule.value);
      result.replaceChildren(status(invalid || "The expression has five fields and is well formed.", Boolean(invalid)));
    });

    const add = el("button", { class: "btn btn-primary", type: "button", text: "Add cron job" });
    add.disabled = services.length === 0;
    add.addEventListener("click", async () => {
      const invalid = scheduleError(schedule.value);
      if (invalid) {
        result.replaceChildren(status(invalid, true));
        return;
      }
      if (!command.value.trim()) {
        result.replaceChildren(status("A cron command is required.", true));
        return;
      }
      try {
        await withBusy(add, async () => {
          const response = await api(`/api/sites/${encodedDomain}/cron`, {
            method: "POST",
            body: {
              schedule: schedule.value.trim(),
              command: command.value.trim(),
              service: service.value,
              ...(timeout.value ? { timeout: Number(timeout.value) } : {}),
            },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          if (response.ok === false) throw new Error(message(response, "Unable to add scheduled job."));
          toast("Scheduled job added.");
          view = "list";
          await reload();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) result.replaceChildren(status(`Unable to add scheduled job: ${failed.message}`, true));
      }
    });

    return stateCard({
      title: "Add cron job",
      subtitle: "Create a site-scoped cron entry. Commands run inside this site runtime as the site user, never root.",
      tabs: [["Schedule", null, true], ["Command", null, false], ["Environment", null, false], ["Review", null, false]],
      fields: [
        ["Command", command],
        [["Schedule", schedule], ["Service", service]],
        ["Timeout (seconds)", timeout],
      ],
      hint: "The expression is validated before save. The command executes as the site user inside the isolated runtime.",
      status: result,
      actions: [cancel, validate, add],
    });
  }

  /* ---- draw ---- */

  function addButton() {
    const button = el("button", { class: "btn btn-primary btn-sm", type: "button" },
      icon("plus"), el("span", { text: "Add job" }));
    button.addEventListener("click", () => { view = "add"; draw(); });
    return button;
  }

  function draw() {
    if (view === "add") {
      ctx.mount.replaceChildren(addCard());
      return;
    }
    ctx.mount.replaceChildren(
      el("div", { class: "wpfy-site-block-head" },
        el("div", {},
          el("h2", { text: "Scheduled jobs" }),
          el("p", { text: "Commands run as the site user; host root is never used for site cron." })),
        addButton()),
      note("shield-lock", "WP-CLI commands are executed inside the site runtime as the site user, never root."),
      tableShell(["SCHEDULE", "COMMAND", "STATE", "LAST RUN", "ACTION"], jobRows()),
      listStatus);
  }

  draw();
  await load();
  if (ctx.signal.aborted) return;
  draw();
  ctx.onLeave(onPanelEvent((event) => {
    if (event.domain !== domain || ctx.signal.aborted || view !== "list") return;
    reload();
  }));
}
