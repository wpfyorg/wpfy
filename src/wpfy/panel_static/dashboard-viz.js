import { el, icon } from "./panel.js";

/**
 * Host telemetry for the dashboard.
 *
 * The Pen's Dashboard carries one telemetry block: a title, a description, and
 * an inset panel that explains itself when there is nothing to draw. The older
 * Telemetry/Topology tab strip, the range select and the three.js scene are not
 * in the design and are gone with it; the chart below is what the block shows
 * once the collector has recorded history.
 */

const METRICS = [
  {
    key: "cpu",
    label: "CPU",
    color: "#2563EB",
    value: (sample) => Number(sample.cpu_percent),
    format: (value) => `${value.toFixed(1)}%`,
    domain: () => [0, 100],
  },
  {
    key: "memory",
    label: "Memory",
    color: "#166534",
    value: (sample) => sample.memory_total ? Number(sample.memory_used) / Number(sample.memory_total) * 100 : NaN,
    format: (value) => `${value.toFixed(1)}%`,
    domain: () => [0, 100],
  },
  {
    key: "disk",
    label: "Disk",
    color: "#B45309",
    value: (sample) => sample.disk_total ? Number(sample.disk_used) / Number(sample.disk_total) * 100 : NaN,
    format: (value) => `${value.toFixed(1)}%`,
    domain: () => [0, 100],
  },
  {
    key: "load",
    label: "Load 1m",
    color: "#7C3AED",
    value: (sample) => Number(sample.load1),
    format: (value) => value.toFixed(2),
    domain: (samples) => dynamicDomain(samples.map((sample) => Number(sample.load1))),
  },
];

function timestamp(value) {
  return typeof value === "number" && value < 10_000_000_000 ? value * 1000 : value;
}

function dynamicDomain(values) {
  const finite = values.filter(Number.isFinite);
  if (!finite.length) return [0, 1];
  const low = Math.min(...finite);
  const high = Math.max(...finite);
  const padding = (high - low || 1) * 0.12;
  return [Math.max(0, low - padding), high + padding];
}

function canvasScale() {
  return Math.min(window.devicePixelRatio || 1, 2);
}

function drawTelemetry(canvas, samples) {
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(1, Math.round(rect.width));
  const height = Math.max(1, Math.round(rect.height));
  const scale = canvasScale();
  canvas.width = width * scale;
  canvas.height = height * scale;
  const context = canvas.getContext("2d");
  context.setTransform(scale, 0, 0, scale, 0, 0);
  context.clearRect(0, 0, width, height);

  const style = getComputedStyle(document.documentElement);
  const grid = style.getPropertyValue("--chart-grid").trim() || "#DCE4EF";
  const text = style.getPropertyValue("--wpfy-muted").trim() || "#5F6B7A";
  const left = 62;
  const right = 12;
  const top = 6;
  const rowHeight = Math.max(24, (height - top - 8) / METRICS.length);
  const plotWidth = Math.max(1, width - left - right);
  context.font = "9px system-ui, sans-serif";
  context.lineJoin = "round";
  context.lineCap = "round";

  METRICS.forEach((metric, row) => {
    const [minimum, maximum] = metric.domain(samples);
    const rowTop = top + row * rowHeight;
    const rowBottom = rowTop + rowHeight - 8;
    const plotHeight = Math.max(1, rowBottom - rowTop - 10);
    context.strokeStyle = grid;
    context.fillStyle = text;
    context.lineWidth = 1;
    for (let tick = 0; tick <= 2; tick += 1) {
      const y = rowTop + 10 + plotHeight * tick / 2;
      context.beginPath();
      context.moveTo(left, y);
      context.lineTo(width - right, y);
      context.stroke();
    }
    context.fillText(metric.label, 2, rowTop + 11);
    context.fillText(metric.format(maximum), 2, rowTop + 22);
    context.fillText(metric.format(minimum), 2, rowBottom);

    const points = samples
      .map((sample, index) => ({ index, value: metric.value(sample) }))
      .filter((point) => Number.isFinite(point.value));
    if (!points.length) return;
    context.strokeStyle = metric.color;
    context.lineWidth = 1.5;
    context.beginPath();
    points.forEach((point, index) => {
      const x = left + plotWidth * point.index / Math.max(samples.length - 1, 1);
      const y = rowTop + 10 + plotHeight * (1 - (point.value - minimum) / (maximum - minimum || 1));
      if (index === 0) context.moveTo(x, y);
      else context.lineTo(x, y);
    });
    context.stroke();
  });
}

/**
 * `element` is the section body: the Pen's inset panel, swapped for a chart
 * plus its text equivalent once real samples arrive. The canvas is decorative
 * (`aria-hidden`); the collapsed table underneath is the accessible reading of
 * the same numbers.
 */
export function createDashboardVisualization({ ctx, formatBytes, formatTime }) {
  let samples = [];
  let destroyed = false;
  let resizeFrame = 0;

  const emptyTitle = el("p", { class: "wpfy-empty-title", text: "Runtime metrics unavailable" });
  const emptyCopy = el("p", { class: "wpfy-empty-copy", text: "" });
  const empty = el("div", { class: "wpfy-empty-surface" }, icon("activity", "icon"), emptyTitle, emptyCopy);
  const chart = el("canvas", { class: "wpfy-telemetry-chart", "aria-hidden": "true" });
  const metricRows = el("tbody", {});
  const visual = el("div", { class: "wpfy-telemetry-visual", hidden: true }, chart,
    el("details", {},
      el("summary", { class: "wpfy-telemetry-summary", text: "Metric data table" }),
      el("div", { class: "wpfy-table-shell" },
        el("div", { class: "wpfy-table-scroll" },
          el("table", { class: "wpfy-table" },
            el("thead", {}, el("tr", {},
              el("th", { text: "When" }), el("th", { text: "CPU" }), el("th", { text: "Memory" }),
              el("th", { text: "Disk" }), el("th", { text: "Load 1m" }))),
            metricRows)))));
  const root = el("div", { class: "wpfy-telemetry" }, empty, visual);

  function showEmpty(title, copy) {
    samples = [];
    emptyTitle.textContent = title;
    emptyCopy.textContent = copy;
    emptyCopy.hidden = !copy;
    empty.hidden = false;
    visual.hidden = true;
  }

  function paint() {
    if (!destroyed && samples.length) drawTelemetry(chart, samples);
  }

  function handleResize() {
    if (destroyed) return;
    cancelAnimationFrame(resizeFrame);
    resizeFrame = requestAnimationFrame(paint);
  }

  const resizeObserver = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(handleResize);
  if (resizeObserver) resizeObserver.observe(root);
  else window.addEventListener("resize", handleResize);

  ctx.onLeave(() => {
    destroyed = true;
    resizeObserver?.disconnect();
    if (!resizeObserver) window.removeEventListener("resize", handleResize);
    cancelAnimationFrame(resizeFrame);
  });

  return {
    element: root,
    setTelemetryLoading() {
      showEmpty("Loading runtime metrics", "Reading recorded host samples…");
    },
    setTelemetry(payload) {
      const rows = Array.isArray(payload?.samples) ? payload.samples : [];
      if (!rows.length) {
        // Truthful for a real install as well as the demo sandbox: no history
        // exists until the WPFY cron collector has written samples.
        showEmpty("Runtime metrics unavailable", "No host metrics have been recorded yet.");
        return;
      }
      samples = rows;
      metricRows.replaceChildren(...rows.map((sample) => el("tr", {},
        el("td", { text: formatTime(timestamp(sample.timestamp)) }),
        el("td", { text: `${Number(sample.cpu_percent).toFixed(1)}%` }),
        el("td", { text: `${formatBytes(sample.memory_used)} / ${formatBytes(sample.memory_total)}` }),
        el("td", { text: `${formatBytes(sample.disk_used)} / ${formatBytes(sample.disk_total)}` }),
        el("td", { text: Number(sample.load1).toFixed(2) }))));
      empty.hidden = true;
      visual.hidden = false;
      paint();
    },
    setTelemetryError(error) {
      showEmpty("Runtime metrics unavailable", error.message);
    },
  };
}
