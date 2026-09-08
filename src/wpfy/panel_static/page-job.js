import { registerPage, el, api, pollJob, renderOneTime, stepText } from "./panel.js";

const SECRET_KEY = /pass(word)?|secret|token|credential|private[_ -]?key/i;
const PILL_CLASS = {
  succeeded: "wpfy-pill",
  failed: "wpfy-pill wpfy-pill--danger",
  running: "wpfy-pill wpfy-pill--quiet",
  pending: "wpfy-pill wpfy-pill--quiet",
};

function startedAt(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  return date.getTime() >= midnight.getTime()
    ? date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : date.toLocaleString();
}

function statePill(state) {
  const value = String(state || "unknown").toLowerCase();
  return el("span", { class: PILL_CLASS[value] || "wpfy-pill wpfy-pill--quiet", text: value.toUpperCase() });
}

function section(title, description, ...body) {
  return el("section", { class: "wpfy-section wpfy-section--roomy" },
    el("div", { class: "wpfy-section-head" },
      el("div", { class: "wpfy-section-copy" },
        el("h2", { class: "wpfy-section-title", text: title }),
        el("p", { class: "wpfy-section-desc", text: description }))),
    ...body);
}

function stepRows(steps) {
  if (!steps.length) {
    return [el("div", { class: "wpfy-empty-surface" },
      el("p", { class: "wpfy-empty-title", text: "No execution steps reported" }),
      el("p", { class: "wpfy-empty-copy", text: "The operation has not recorded any steps yet." }))];
  }
  return steps.map((step, index) => el("div", { class: "wpfy-split-row" },
    el("div", { class: "wpfy-split-row-left" },
      el("span", { class: "wpfy-pill", text: String(index + 1).padStart(2, "0") }),
      el("span", { text: stepText(step) }))));
}

function safeResultValue(value) {
  if (Array.isArray(value)) return value.map(safeResultValue);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => !SECRET_KEY.test(key))
    .map(([key, nested]) => [key, safeResultValue(nested)]));
}

function safeResultEntries(result) {
  if (!result || typeof result !== "object" || Array.isArray(result)) return [];
  return Object.entries(result)
    .filter(([key, value]) => !SECRET_KEY.test(key) && value !== null && value !== undefined)
    .map(([key, value]) => [key, safeResultValue(value)]);
}

/** The Pen's Result card: uppercase label left, value right, one row per fact.
 *  `state` always leads because it is the one field every job carries. */
function resultBody(job) {
  const entries = safeResultEntries(job.result);
  const rows = [["state", job.state || "unknown"]];
  if (job.domain && !entries.some(([key]) => key === "domain")) rows.push(["domain", job.domain]);
  const scalars = entries.filter(([, value]) => typeof value !== "object");
  const structured = entries.filter(([, value]) => typeof value === "object");
  const nodes = [el("dl", { class: "wpfy-kv" }, [...rows, ...scalars].map(([key, value]) =>
    el("div", { class: "wpfy-kv-row" },
      el("dt", { text: key.replaceAll("_", " ").toUpperCase() }),
      el("dd", { text: String(value) }))))];
  if (job.state === "failed" && job.result?.error) {
    nodes.unshift(el("div", { class: "alert alert-danger", role: "alert", text: String(job.result.error) }));
  }
  for (const [key, value] of structured) {
    nodes.push(el("details", {},
      el("summary", { text: key.replaceAll("_", " ") }),
      el("pre", { class: "log-output", text: JSON.stringify(value, null, 2) })));
  }
  return nodes;
}

registerPage("job-detail", async (ctx) => {
  const jobId = ctx.params.jobId;
  const stepsMount = el("div", { class: "wpfy-section-body" });
  const resultMount = el("div", { class: "wpfy-section-body" });
  const layout = el("div", { class: "wpfy-two-col" },
    section("Execution steps", "Recorded in the order they ran", stepsMount),
    section("Result", "Structured output retained with the event", resultMount));

  ctx.header({
    title: "Operation",
    subtitle: "Loading operation details…",
    breadcrumb: [["/dashboard", "Dashboard"], ["/events", "Events"], [null, "Operation"]],
  });
  ctx.mount.append(layout);
  let oneTimeRendered = false;

  function render(job) {
    const action = job.action || "operation";
    ctx.header({
      title: action === "site.create" && job.domain
        ? `Create ${job.domain}`
        : job.domain ? `${action} · ${job.domain}` : action,
      subtitle: `Job ${job.id || jobId} · ${action} · started ${startedAt(job.created_at)}`,
      breadcrumb: [["/dashboard", "Dashboard"], ["/events", "Events"], [null, action]],
      actions: [statePill(job.state)],
    });
    stepsMount.replaceChildren(...stepRows(Array.isArray(job.steps) ? job.steps : []));
    resultMount.replaceChildren(...resultBody(job));
    if (!oneTimeRendered && job.state === "succeeded" && job.one_time) {
      oneTimeRendered = true;
      renderOneTime("Save these credentials now", job.one_time);
    }
  }

  let job;
  try {
    job = await api(`/api/jobs/${encodeURIComponent(jobId)}`, { signal: ctx.signal });
    if (ctx.signal.aborted) return;
    render(job);
  } catch (error) {
    if (ctx.signal.aborted) return;
    ctx.header({
      title: "Operation unavailable",
      subtitle: "The operation details could not be loaded.",
      breadcrumb: [["/dashboard", "Dashboard"], ["/events", "Events"], [null, "Operation"]],
    });
    layout.replaceChildren(section("Operation unavailable", "Jobs live in panel memory and vanish on restart.",
      el("div", { class: "alert alert-danger", role: "alert" },
        el("span", { text: error.message }),
        el("a", { class: "alert-link ms-2", href: "/events", dataset: { route: "true" }, text: "Open Events" }))));
    layout.className = "";
    return;
  }

  if (job.state !== "running" && job.state !== "pending") return;
  try {
    const completed = await pollJob(jobId, {
      signal: ctx.signal,
      onStep: (steps, current) => {
        if (ctx.signal.aborted) return;
        render({ ...current, steps });
      },
    });
    if (ctx.signal.aborted) return;
    render(completed);
  } catch (error) {
    if (ctx.signal.aborted) return;
    resultMount.replaceChildren(el("div", { class: "alert alert-danger", role: "alert" },
      el("span", { text: error.message }),
      el("a", { class: "alert-link ms-2", href: "/events", dataset: { route: "true" }, text: "Open Events" })));
  }
});
