# WPFY panel primitives

Reference for `page-*.js` and `site-tab-*.js` authors.

`panel.css` and `panel-site.css` own **every** primitive. Page modules compose
these classes and write no CSS of their own. Every value below is taken from
the Pen's HTML/CSS export, not from taste — if a screen needs something this
file does not list, ask for it to be added here rather than inlining styles.

Build DOM with `el()` from `panel.js`. No `innerHTML`, no `insertAdjacentHTML`,
no inline `style` attributes (CSP forbids them).

---

## 1. Type scale (tokens, `:root`)

The Pen is a small-type design. Do not hardcode font sizes; the primitives
already carry them.

| Token | Value | Used for |
|---|---|---|
| `--wpfy-fs-micro` | 8px | uppercase labels, table headers, chip labels, meta lines |
| `--wpfy-fs-body` | 9px | table cells, field values, buttons, section descriptions |
| `--wpfy-fs-subtitle` | 10px | page subtitle, admin rail labels |
| `--wpfy-fs-nav` | 11px | primary rail labels |
| `--wpfy-fs-title` | 12px | section card titles, topbar context |
| `--wpfy-fs-metric` | 23px | page-level metric value |
| `--wpfy-fs-metric-site` | 14px | site-level metric value |
| `--wpfy-fs-h1` | 24px | page title |

Colour tokens: `--wpfy-canvas #F7F9FC`, `--wpfy-surface #FFFFFF`,
`--wpfy-band #F6F8FC` (table header band / quiet ground),
`--wpfy-field #FBFCFE` (input ground), `--wpfy-ink #111827`,
`--wpfy-muted #5F6B7A`, `--wpfy-cobalt #2563EB`,
`--wpfy-blue-soft #EEF4FF`, `--wpfy-border #DCE4EF`,
`--wpfy-ok-ink #166534` (the Pen's "healthy" green text),
`--wpfy-warn`, `--wpfy-danger`, `--wpfy-rail #0F172A`.

Radii: `--wpfy-radius-sm 9px` (tables, buttons, fields, pills),
`--wpfy-radius-md 10px` (cards), `--wpfy-radius-lg 14px` (dialog).

---

## 2. Shell (owned by `panel.js` / `index.html` — do not rebuild)

`setPageHeader({ title, subtitle, breadcrumb, actions })`, reached as
`ctx.header(...)`, renders **title + subtitle only**, plus a right-aligned
action slot fed from `actions`.

- `breadcrumb` is still accepted and still renders — but into the **topbar**
  trail (`WPFY / … / …`), not the page. There is no in-page breadcrumb row.
- `icon:` is accepted and ignored. The Pen has no glyph above the H1. Stop
  passing it in new code.
- `actions` is an array of nodes. The Pen puts `Create site` here on Sites, and
  `Open site` / `Refresh` here on the site detail.
- `hidden: true` collapses the header for screens whose own hero is the header
  (the Pen's site screens). Still pass `title` — it feeds the topbar context and
  the browser title.

```js
ctx.header({
  title: "Sites",
  subtitle: "Every site is an isolated Compose stack with its own runtime, database, network, credentials, and writable volumes.",
  breadcrumb: [["/dashboard", "Dashboard"], [null, "Sites"]],
  actions: [el("a", { class: "btn btn-primary", href: "/sites/new", dataset: { route: "true" }, icon: "plus", text: "Create site" })],
});
```

The topbar chips (`Healthy`, `N sites`, `admin`, `+ New site`), the rail, the
jobs/update overlays and the account menu are shell-owned. Pages never touch
them.

Page root: `ctx.mount` already carries `wpfy-page wpfy-page--<screen>`, which is
a `display:flex; flex-direction:column; gap:18px` column. Append your top-level
blocks straight into it — no extra wrapper needed.

---

## 3. Metric band

Page level (Pen: 88px tall card, 23px value):

```js
el("div", { class: "wpfy-metric-band" },
  el("div", { class: "wpfy-metric" },
    el("span", { class: "wpfy-metric-label", text: "SITES" }),
    el("div",  { class: "wpfy-metric-value", text: "5" }),
    el("span", { class: "wpfy-metric-meta",  text: "all registered" })),
  /* …three more… */)
```

Site level (Pen: 70px card, 14px value) — add the modifiers:

```js
el("div", { class: "wpfy-metric-band wpfy-metric-band--site" },
  el("div", { class: "wpfy-metric wpfy-metric--site" }, …))
```

Four columns at ≥1024px, two at ≤1023px, one at ≤620px. Label text is written
uppercase by you; the class also enforces `text-transform:uppercase`.

---

## 4. Section card

```js
el("section", { class: "wpfy-section" },
  el("div", { class: "wpfy-section-head" },
    el("div", { class: "wpfy-section-copy" },
      el("h2", { class: "wpfy-section-title", text: "Recent activity" }),
      el("p",  { class: "wpfy-section-desc",  text: "Durable events from the panel" })),
    el("div", { class: "wpfy-section-actions" }, /* optional buttons */)),
  el("div", { class: "wpfy-section-body" }, /* table shell, kv list, … */))
```

`.wpfy-section--roomy` bumps padding 15/17 → 16/18 (the Pen uses the roomy form
for Dashboard's full-width blocks). `.wpfy-section-body` is optional — a single
child can sit directly in `.wpfy-section`.

---

## 5. Two-column grid

```js
el("div", { class: "wpfy-two-col" }, leftSection, rightSection)
```

Equal columns, 10px gutter, `align-items:start`. Collapses to one column at
≤1023px. Used by Dashboard's lower row and Site Overview's split rows.

---

## 6. Table shell

Bordered, 9px radius, `--wpfy-band` header band, uppercase 8px/700 headers,
34px header row, 40px body rows, 1px rules, **no total/count footer row**.

```js
el("div", { class: "wpfy-table-shell" },
  el("div", { class: "wpfy-table-scroll" },
    el("table", { class: "wpfy-table" },
      el("thead", {}, el("tr", {}, ...["WHEN","EVENT","OUTCOME"].map((h) => el("th", { text: h })))),
      el("tbody", {}, ...rows))))
```

Rules:

- **Status / outcome cells are plain text**, not pills: `success`, `healthy`,
  `attention`, `verified`, `local`, `never`. The Pen puts no badge in a table
  cell. Use `el("td", { text: value })`.
- No `5 total` / `9 events` footer row. The Pen has none.
- Missing data renders an em dash (`—`), never an invented value.
- `td.wpfy-cell-wrap` opts one cell out of the 40px fixed height for wrapping
  content.

The legacy `.table` / `.table-responsive` classes render the same contract, so
an un-migrated page still looks right; new code should use `.wpfy-table`.

---

## 7. Toolbar: search field + filter pills

```js
el("div", { class: "wpfy-toolbar" },
  el("label", { class: "wpfy-search" },
    icon("search"),
    el("input", { type: "search", placeholder: "Search domain…", "aria-label": "Search domain" })),
  el("button", { class: "wpfy-filter", type: "button" }, icon("filter"), el("span", { text: "All states" })))
```

- `.wpfy-search` — 42px tall, magnifier on the left, borderless input inside.
- `.wpfy-filter` — 34px quiet pill with a 13px leading icon. Used for
  `All states`, `All events`, `Any result`, `Refresh`. Add `is-active` when a
  filter is applied.
- `.wpfy-filter-bar` — flex row of filter pills with an 8px gap (Events).
- `select.wpfy-filter` renders a native `<select>` as the same pill when the
  control genuinely must stay native.

The Pen shows **no bare `<select>`** in a toolbar. Do not use one.

---

## 8. Buttons

| Class | Pen spec |
|---|---|
| `.btn` | quiet outline, 32px, 9px radius, white ground, 9px label |
| `.btn.btn-primary` | cobalt, 34px, white label |
| `.btn.btn-danger` | `--wpfy-danger` ground, white label |
| `.btn.btn-sm` | 28px, 8px label |
| `.btn.btn-link` | text-only cobalt |
| `.btn-list` | flex row, 7px gap |

Leading icon: pass `icon: "plus"` to `el()` (13px, auto-prepended) or append
`icon("refresh")` as the first child. The sprite in `index.html` is the whole
icon set — a name that is not a `<symbol id="i-…">` there renders nothing, so
add the symbol rather than guessing a name.

Unsupported controls, per AGENTS.md:

```js
el("button", { class: "btn", disabled: true, title: "Coming Soon", text: "Coming Soon" })
```

No listener, no API call. The disabled style is already band-ground + dim ink.

---

## 9. Pills and badges

`.wpfy-pill` — 24px, 8px radius, soft-blue ground, `--wpfy-ok-ink` label.
This is the Pen's `HEALTHY` header badge and the `running` runtime state chip.
Modifiers: `--quiet` (canvas/muted), `--warn`, `--danger`.

```js
el("span", { class: "wpfy-pill", text: "HEALTHY" })
el("span", { class: "wpfy-pill", text: "running" })
```

The legacy `.badge` / `.status` / `.status-green` classes render the same shape.

**Never put a pill in a table cell.** See §6.

---

## 10. Key/value definition rows

Used by Site facts and Connection details: label left (8px muted), value right
(9px ink), 31px row, bottom rule, no rule on the last row.

```js
el("dl", { class: "wpfy-kv" },
  el("div", { class: "wpfy-kv-row" },
    el("dt", { text: "Domain" }),
    el("dd", { text: "demo-shop.test" })),
  …)
```

`div.wpfy-kv-row > span.wpfy-kv-label + span.wpfy-kv-value` also works when a
`<dl>` is wrong for the content.

---

## 11. Split row (label group left, control right)

Runtime controls on Site Overview: a state pill + name on the left, a `Restart`
button on the right, ruled between rows.

```js
el("div", { class: "wpfy-split-row" },
  el("div", { class: "wpfy-split-row-left" },
    el("span", { class: "wpfy-pill", text: "running" }),
    el("span", { text: "nginx" })),
  el("button", { class: "btn", type: "button", onclick: restart }, icon("refresh"), el("span", { text: "Restart" })))
```

---

## 12. Site detail

Header (`panel-site.css`), plain — no card around it:

```js
el("div", { class: "wpfy-site-hero" },
  el("div", { class: "wpfy-site-identity" },
    el("div", { class: "wpfy-site-title-row" },
      el("h1", { class: "wpfy-site-domain", text: domain }),
      el("span", { class: "wpfy-pill", text: "HEALTHY" })),
    el("p", { class: "wpfy-site-meta", text: "WordPress · PHP 8.4 · isolated stack · HTTPS" })),
  el("div", { class: "wpfy-site-actions" }, openSiteBtn, refreshBtn))
```

Tab bar — white bar, bottom rule, soft-blue active pill, 31px tabs:

```js
el("nav", { class: "wpfy-site-tabs" }, ...tabs.map((t) =>
  el("a", { class: t.active ? "active" : "", href: t.href, dataset: { route: "true" }, text: t.label })))
```

`.wpfy-pill-tabs` in `panel.css` is the same component under a generic name;
use it for any pill tab bar outside the site pages.

Other site hooks: `.wpfy-site-body` (12px column), `.wpfy-site-grid` (2-col,
10px), `.wpfy-site-stack`, `.wpfy-site-metrics` + `.wpfy-site-metric`
(`span` label / `strong` value / `em` meta), `.wpfy-site-code`,
`.wpfy-site-operation-bar`, `.wpfy-site-file-layout` +
`.wpfy-site-file-sidebar` + `.wpfy-site-file-main`,
`.wpfy-site-diagnostic-list` + `.wpfy-site-diagnostic`,
`.wpfy-site-section` + `-head` + `-body` (ruled-head card variant).

Page roots keep `wpfy-site-page wpfy-site-page--<tab>`.

---

## 13. Empty states

Inside a section (Pen: 118px, band ground, centred):

```js
el("div", { class: "wpfy-empty-surface" },
  icon("activity", "icon"),
  el("p", { class: "wpfy-empty-title", text: "Runtime metrics unavailable" }),
  el("p", { class: "wpfy-empty-copy",  text: "Demo mode has no historical host telemetry." }))
```

`emptyState()` and `emptyRow()` from `panel.js` still work and now render at the
Pen scale.

---

## 14. Forms, dialog, dropdown, toast, one-time secret

- `.form-label` (9px ink) / `.form-control`, `.form-select` (40px, 9px radius,
  `--wpfy-field` ground, 9px value) / `.form-hint` (8px muted) /
  `.form-check` + `.form-check-input` + `.form-check-label` / `.input-group` /
  `.invalid-feedback`. Layout with `.wpfy-form-stack` (18px grid) or `.row` +
  `.col-md-6`.
- Dialog: use `confirmAction({ title, message, detail, confirmLabel, requireText })`
  from `panel.js`. It builds `.modal` / `.modal-content` / `.modal-header` /
  `.modal-body` / `.modal-footer` and traps focus. Typed confirmations still
  work — do not hand-roll a modal.
- Dropdown: `.dropdown` + `[data-dropdown-toggle]` + `.dropdown-menu`
  (`.dropdown-menu-end`, `.dropdown-item`, `.dropdown-divider`,
  `.dropdown-header`, `.dropdown-section`). `panel.js` wires open/close and
  Escape.
- Toast: `toast(message, isError)` from `panel.js`.
- One-time secret: `renderOneTime(title, oneTime)` / `dismissOneTime()`. The
  surface (`.wpfy-one-time`) is in `index.html` and is cleared on every
  navigation. Never render a secret into page DOM yourself.

---

## 15. Layout utilities

Still available and retuned: `.row` + `.col-*`, `.btn-list`, `.d-flex`,
`.align-items-center`, `.justify-content-between`, `.gap-2`/`.gap-3`,
`.text-secondary`, `.text-truncate`, `.mb-*`/`.mt-*`, `.w-100`, `.small`.

Prefer a named primitive over a stack of utilities where one exists.

---

## Migration notes

Nothing was renamed away, but the following changed behaviour. Fix these in
your own page module — do not add CSS.

1. **`setPageHeader` no longer renders an in-page breadcrumb or a title icon.**
   `#page-breadcrumb` is gone from `index.html`. Passing `breadcrumb` is still
   correct (it feeds the topbar trail); passing `icon:` is now a no-op, and new
   code should drop it. `page-dashboard.js` currently passes
   `icon: "layout-dashboard"` — remove it.
2. **`#page-actions` lost its `btn-list` class** and is styled directly
   (flex, 7px gap, hidden when empty). Nothing to change in page code.
3. **The footer strip is gone.** `#chip-version` and `#foot-principal` no longer
   exist and `panel.js` no longer writes them. The version lives on the Instance
   page. `#sidebar-version` is gone too.
4. **Jobs chip is conditional.** `#chip-jobs` is hidden unless a job is
   running; it no longer reads `0 jobs`.
5. **Account chip.** `#account-avatar` is gone. `#account-name` is now
   visually hidden (accessible name) and `#account-role` is the visible label.
   `#chip-health-dot` is gone; health state is a class on `#chip-health`
   (`is-degraded` / `is-down`).
6. **Base font size dropped from 14px to 9px** (`--wpfy-fs-body`) to match the
   Pen. Anything a page module sized with `em`/`%` will now render smaller.
   Use the primitives, which carry explicit sizes.
7. **`.table th` is uppercase, tracked-0, 8px, on a `--wpfy-band` band, 34px
   tall; `.table td` is 40px.** Pages that built their own header markup
   (e.g. `page-sites.js` renders sentence-case headers and a `5 total` footer
   row) still show the old form — rebuild them on `.wpfy-table-shell`.
8. **Row-count footers and status pills inside tables must be deleted**, per
   §6. They are page-owned markup, not CSS.
9. `.wpfy-sites-toolbar` is now a flex row (was a 3-column grid). Pair it with
   `.wpfy-search` + `.wpfy-filter`, or switch to `.wpfy-toolbar`.
10. `.wpfy-avatar` still exists for legacy call sites but the Pen uses no
    avatars in the shell. Do not introduce new ones.
