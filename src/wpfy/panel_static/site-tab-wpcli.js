import { el, icon, api, confirmAction, withBusy, pollJob, toast } from "./panel.js";
import { section, terminal } from "./page-site.js";

/* The Pen's WP-CLI tab: one command card (title, subtitle, field + Run, preset
   pills) over a dark terminal that echoes the prompt, the output and a footer
   carrying the exit code. Every run still passes through the typed
   confirmation and the job poller. */

const PRESETS = ["core version", "plugin list", "theme list", "cron event list", "option get siteurl"];

export async function render(ctx, domain) {
  const encodedDomain = encodeURIComponent(domain);
  const command = el("input", {
    class: "form-control", "aria-label": "WP-CLI command", placeholder: "plugin list --status=active",
  });
  const run = el("button", { class: "btn btn-primary", type: "button" },
    icon("player-play"), el("span", { text: "Run command" }));
  const output = el("div", {});

  const presets = el("div", { class: "wpfy-site-operation-bar", "aria-label": "WP-CLI presets" },
    PRESETS.map((value) => {
      const preset = el("button", { class: "btn btn-sm", type: "button", text: value });
      preset.addEventListener("click", () => { command.value = value; command.focus(); });
      return preset;
    }));

  function show({ prompt, lines = [], foot = "" }) {
    output.replaceChildren(terminal({
      lines: [{ text: `$ ${prompt}`, prompt: true }, ...lines.map((line) => ({ text: line }))],
      foot,
    }));
  }

  show({
    prompt: "wp …",
    lines: ["No command has been run in this session."],
    foot: "Commands execute inside the site runtime as the site user.",
  });

  run.addEventListener("click", async () => {
    const args = command.value.trim().split(/\s+/).filter(Boolean);
    if (args.length === 0) {
      show({ prompt: "wp", lines: ["Enter a WP-CLI command."] });
      return;
    }
    const commandText = `wp ${args.join(" ")}`;
    const confirmed = await confirmAction({
      title: "Run WP-CLI command?",
      message: "This executes against the live site.",
      detail: commandText,
      confirmLabel: "Run command",
      keyword: commandText,
    });
    if (ctx.signal.aborted || confirmed !== commandText) return;
    try {
      await withBusy(run, async () => {
        show({ prompt: commandText, lines: ["Running…"] });
        const response = await api(`/api/sites/${encodedDomain}/wp`, {
          method: "POST", body: { args, confirm: commandText }, signal: ctx.signal,
        });
        if (ctx.signal.aborted) return;
        const job = await pollJob(response.job_id, { signal: ctx.signal });
        if (ctx.signal.aborted) return;
        const result = job.result || {};
        const text = [result.stdout, result.stderr].filter(Boolean).join("\n").replace(/\n+$/, "");
        const succeeded = job.state === "succeeded";
        show({
          prompt: commandText,
          lines: text ? text.split("\n") : [succeeded ? "(no output)" : (result.error || job.error || "Command failed.")],
          foot: `Exit code ${result.exit_code ?? (succeeded ? 0 : 1)} · ran as the site user`,
        });
        if (succeeded) toast("WP-CLI command completed.");
        else toast(result.error || job.error || "WP-CLI command failed.", true);
      });
    } catch (failed) {
      if (ctx.signal.aborted) return;
      show({ prompt: commandText, lines: [`Unable to run WP-CLI command: ${failed.message}`] });
    }
  });

  ctx.mount.append(
    section("Run WP-CLI", "Commands execute inside the site runtime as the site user.",
      el("div", { class: "wpfy-section-body" },
        el("div", { class: "wpfy-site-command-row" }, command, run),
        presets)),
    output);
}
