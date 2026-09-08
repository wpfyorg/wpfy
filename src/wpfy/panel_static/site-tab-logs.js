import { el, icon, api, withBusy } from "./panel.js";
import { terminal } from "./page-site.js";

/* The Pen's Logs tab: a row of quiet filter pills over one dark terminal
   panel. The panel's log API takes a service and a line count only — there is
   no stream (stdout/stderr) filter, so that Pen control renders disabled with
   `Coming Soon` rather than pretending to work. */

const SERVICES = ["web", "app", "db", "redis", "sftp"];
const TAILS = [50, 200, 500, 1000];

export async function render(ctx, domain) {
  const encodedDomain = encodeURIComponent(domain);

  const service = el("select", { class: "wpfy-filter", "aria-label": "Log service" },
    el("option", { value: "", text: "All services" }),
    SERVICES.map((value) => el("option", { value, selected: value === "web", text: value })));
  const stream = el("button", {
    class: "wpfy-filter", type: "button", disabled: true, title: "Coming Soon",
    "aria-label": "Stream filter — coming soon",
  }, icon("filter"), el("span", { text: "All streams" }));
  const tail = el("select", { class: "wpfy-filter", "aria-label": "Tail length" },
    TAILS.map((value) => el("option", { value, selected: value === 200, text: `Tail ${value}` })));
  const refresh = el("button", { class: "wpfy-filter", type: "button" },
    icon("refresh"), el("span", { text: "Refresh" }));

  const output = el("div", {});

  function show(node) {
    output.replaceChildren(node);
  }

  function label() {
    return `${service.value || "all services"} · last ${tail.value} lines`;
  }

  async function load() {
    const query = new URLSearchParams({ lines: String(tail.value) });
    if (service.value) query.set("service", service.value);
    show(terminal({ head: label(), lines: [{ text: "Loading…" }] }));
    try {
      await withBusy(refresh, async () => {
        const payload = await api(`/api/sites/${encodedDomain}/logs?${query}`, { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        const text = String(payload.logs || "").replace(/\n+$/, "");
        show(terminal({
          head: label(),
          lines: text ? text.split("\n").map((line) => ({ text: line })) : [{ text: "(no output)" }],
          foot: text
            ? "Tail is fetched on demand; refresh to pull the newest lines."
            : "The selected service returned no lines.",
        }));
      });
    } catch (failed) {
      if (ctx.signal.aborted) return;
      show(terminal({
        head: label(),
        lines: [{ text: `Unable to load logs: ${failed.message}` }],
        foot: "The site runtime must be reachable for logs to be read.",
      }));
    }
  }

  refresh.addEventListener("click", load);
  service.addEventListener("change", load);
  tail.addEventListener("change", load);

  ctx.mount.append(
    el("div", { class: "wpfy-filter-bar" }, service, stream, tail, refresh),
    output);
  await load();
}
