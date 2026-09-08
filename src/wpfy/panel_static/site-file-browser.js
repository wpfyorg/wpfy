import {
  el, icon, api, apiUpload, apiDownload, confirmAction, withBusy, toast,
  formatBytes, formatTime, onPanelEvent, emptyRow,
} from "./panel.js";
import { section, tableShell, comingSoon } from "./page-site.js";

/* The Pen's File manager: a toolbar carrying the absolute path and the create
   actions, then `Site files` (a folder tree) beside the listing table
   (NAME / TYPE / SIZE / MODIFIED / ACTION). Path safety, the edit-size cap and
   the wp-config.php typed confirmation are unchanged. */

const MAX_EDIT_BYTES = 1024 * 1024;
const MAX_UPLOAD_BYTES = 256 * 1024 * 1024;
const CHMOD_MODES = ["0600", "0640", "0644", "0700", "0750", "0755"];

function joinPath(path, name) {
  return [path, name].filter(Boolean).join("/");
}

function parentOf(path) {
  const parts = path.split("/").filter(Boolean);
  parts.pop();
  return parts.join("/");
}

function filePath(domain, path = "", action = "") {
  const query = new URLSearchParams();
  if (path) query.set("path", path);
  return `/api/sites/${encodeURIComponent(domain)}/files${action}${query.size ? `?${query}` : ""}`;
}

function fileKind(entry) {
  if (entry.type === "dir") return "folder";
  const extension = /\.([a-z0-9]+)$/i.exec(entry.name || "");
  return extension ? extension[1].toLowerCase() : entry.type || "file";
}

function statusLine(text, isError = false) {
  return el("p", { class: "wpfy-section-desc", role: isError ? "alert" : "status", text });
}

export function renderFileBrowser(ctx, domain, mount, root = "") {
  const encodedDomain = encodeURIComponent(domain);
  let currentPath = "";
  let entries = [];
  let loadError = "";
  let editor = null;          // { target, entry } while a file is open
  let creating = false;

  const pathChip = el("div", { class: "wpfy-site-path", "aria-label": "Current path" });
  const status = el("div", {});

  function absolutePath() {
    return [root, currentPath].filter(Boolean).join("/") || root || "/";
  }

  async function refresh(path = currentPath) {
    currentPath = path;
    editor = null;
    try {
      const payload = await api(filePath(domain, path), { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      currentPath = payload.path || "";
      entries = Array.isArray(payload.entries) ? payload.entries : [];
      loadError = "";
    } catch (failed) {
      if (ctx.signal.aborted) return;
      entries = [];
      loadError = `Unable to load files: ${failed.message}`;
    }
    draw();
  }

  /* ---- toolbar ---- */

  function toolbar() {
    pathChip.textContent = absolutePath();

    const picker = el("input", { type: "file", class: "d-none", "aria-label": "Upload file" });
    const upload = el("button", { class: "btn", type: "button" },
      icon("cloud-upload"), el("span", { text: "Upload" }));
    upload.addEventListener("click", () => picker.click());
    picker.addEventListener("change", async () => {
      const file = picker.files?.[0];
      if (!file) return;
      if (file.size > MAX_UPLOAD_BYTES) {
        status.replaceChildren(statusLine(`Uploads are limited to ${formatBytes(MAX_UPLOAD_BYTES)}.`, true));
        return;
      }
      try {
        await withBusy(upload, async () => {
          await apiUpload(filePath(domain, joinPath(currentPath, file.name), "/upload"), file, { signal: ctx.signal });
          if (ctx.signal.aborted) return;
          picker.value = "";
          toast("File uploaded.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to upload file: ${failed.message}`, true));
      }
    });

    const newFolder = el("button", { class: "btn btn-primary", type: "button" },
      icon("folder"), el("span", { text: "New folder" }));
    newFolder.addEventListener("click", () => { creating = !creating; draw(); });

    return el("div", { class: "wpfy-site-operation-bar" },
      pathChip, picker, upload, newFolder, comingSoon("New file", "plus"));
  }

  function createRow() {
    const name = el("input", { class: "form-control", "aria-label": "New folder name", placeholder: "New folder name" });
    const create = el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Create folder" });
    const cancel = el("button", { class: "btn btn-sm", type: "button", text: "Cancel" });
    cancel.addEventListener("click", () => { creating = false; draw(); });
    create.addEventListener("click", async () => {
      if (!name.value.trim()) {
        toast("Enter a folder name.", true);
        return;
      }
      try {
        await withBusy(create, async () => {
          await api(`/api/sites/${encodedDomain}/files/mkdir`, {
            method: "POST", body: { path: joinPath(currentPath, name.value.trim()) }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          creating = false;
          toast("Folder created.");
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to create folder: ${failed.message}`, true));
      }
    });
    return el("div", { class: "wpfy-site-operation-bar" }, name, create, cancel);
  }

  /* ---- tree ---- */

  function treeButton(label, glyph, onClick, { nested = false, active = false } = {}) {
    const button = el("button", {
      class: `${nested ? "is-nested" : ""}${active ? " active" : ""}`.trim(), type: "button",
    }, icon(glyph), el("span", { text: label }));
    button.addEventListener("click", onClick);
    return button;
  }

  function tree() {
    const folders = entries.filter((entry) => entry.type === "dir");
    return section("Site files", "Bound to this site's writable volume",
      el("div", { class: "wpfy-site-tree" },
        currentPath
          ? treeButton("..", "folder", () => refresh(parentOf(currentPath)))
          : null,
        treeButton(currentPath.split("/").filter(Boolean).pop() || "site root", "folder",
          () => refresh(currentPath), { active: true }),
        ...folders.map((entry) =>
          treeButton(entry.name, "folder", () => refresh(joinPath(currentPath, entry.name)), { nested: true }))));
  }

  /* ---- listing ---- */

  function rowActions(entry) {
    const target = joinPath(currentPath, entry.name);
    const isDirectory = entry.type === "dir";
    const open = el("button", { class: "btn btn-sm", type: "button", text: isDirectory ? "Open" : "Edit" });
    open.addEventListener("click", () => {
      if (isDirectory) refresh(target);
      else if (entry.type === "file") openEditor(target, entry);
      else status.replaceChildren(statusLine(`${entry.name} is not a regular file and cannot be opened here.`, true));
    });

    const rename = el("button", { class: "btn btn-sm", type: "button", text: "Rename" });
    rename.addEventListener("click", () => {
      const to = el("input", { class: "form-control", "aria-label": `New name for ${entry.name}`, value: entry.name });
      const submit = el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Rename" });
      status.replaceChildren(el("div", { class: "wpfy-site-operation-bar" }, to, submit));
      to.focus();
      submit.addEventListener("click", async () => {
        const name = to.value.trim();
        if (!name || name === entry.name) return;
        try {
          await withBusy(submit, async () => {
            await api(`/api/sites/${encodedDomain}/files/rename`, {
              method: "POST", body: { path: target, to: joinPath(currentPath, name) }, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            toast("File renamed.");
            await refresh();
          });
        } catch (failed) {
          if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to rename ${entry.name}: ${failed.message}`, true));
        }
      });
    });

    const chmod = el("select", {
      class: "form-select form-select-sm", "aria-label": `Permissions for ${entry.name}`,
    }, CHMOD_MODES.map((mode) => el("option", { value: mode, selected: mode === entry.mode, text: mode })));
    chmod.addEventListener("change", async () => {
      try {
        await withBusy(chmod, async () => {
          const result = await api(`/api/sites/${encodedDomain}/files/chmod`, {
            method: "POST", body: { path: target, mode: chmod.value }, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          entry.mode = result.mode || chmod.value;
          toast(`Permissions changed to ${entry.mode}.`);
        });
      } catch (failed) {
        if (ctx.signal.aborted) return;
        chmod.value = entry.mode || "0644";
        status.replaceChildren(statusLine(`Unable to change permissions: ${failed.message}`, true));
      }
    });

    const remove = el("button", { class: "btn btn-sm", type: "button", text: "Delete" });
    remove.addEventListener("click", async () => {
      const confirmed = await confirmAction({
        title: `Delete ${entry.name}?`,
        message: "This permanently removes the selected item.",
        detail: target, confirmLabel: "Delete",
        keyword: isDirectory ? entry.name : null,
      });
      if (ctx.signal.aborted || !confirmed) return;
      try {
        await withBusy(remove, async () => {
          await api(filePath(domain), {
            method: "DELETE",
            body: { path: target, ...(isDirectory ? { confirm: confirmed } : {}) },
            signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          toast(`${entry.name} deleted.`);
          await refresh();
        });
      } catch (failed) {
        if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to delete ${entry.name}: ${failed.message}`, true));
      }
    });

    return el("div", { class: "btn-list" }, open, rename, chmod, remove);
  }

  function listingRows() {
    if (loadError) return [emptyRow(5, "folder", loadError)];
    if (!entries.length) return [emptyRow(5, "folder", "This folder is empty.")];
    return entries.map((entry) => el("tr", {},
      el("td", { text: entry.name }),
      el("td", { text: fileKind(entry) }),
      el("td", { text: entry.type === "dir" ? "—" : formatBytes(entry.size) }),
      el("td", { text: formatTime(Number(entry.modified) * 1000) }),
      el("td", { class: "wpfy-cell-action" }, rowActions(entry))));
  }

  function listing() {
    return section(currentPath.split("/").filter(Boolean).pop() || "site root",
      "Double-click is not required — actions are scoped to this site's root",
      el("div", { class: "wpfy-section-body" },
        tableShell(["NAME", "TYPE", "SIZE", "MODIFIED", "ACTION"], listingRows()),
        status));
  }

  /* ---- editor ---- */

  function editorCard() {
    const { target, entry, body } = editor;
    return section(entry.name, target, el("div", { class: "wpfy-section-body" }, body, status));
  }

  async function openEditor(target, entry) {
    const body = el("div", {}, statusLine("Loading file…"));
    editor = { target, entry, body };
    draw();

    const back = el("button", { class: "btn btn-sm", type: "button", text: "Back to files" });
    back.addEventListener("click", () => refresh(currentPath));
    const downloadButton = el("button", { class: "btn btn-sm", type: "button", text: "Download" });
    downloadButton.addEventListener("click", async () => {
      try {
        await withBusy(downloadButton, async () => {
          await apiDownload(filePath(domain, target, "/download"), entry.name, { signal: ctx.signal });
        });
      } catch (failed) {
        if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to download ${entry.name}: ${failed.message}`, true));
      }
    });

    if (Number(entry.size) > MAX_EDIT_BYTES) {
      body.replaceChildren(
        statusLine(`Files over ${formatBytes(MAX_EDIT_BYTES)} cannot be edited in the panel.`),
        el("div", { class: "wpfy-site-operation-bar" }, downloadButton, back));
      return;
    }

    try {
      const payload = await api(filePath(domain, target, "/content"), { signal: ctx.signal });
      if (ctx.signal.aborted) return;
      const content = el("textarea", {
        class: "form-control", rows: 20, "aria-label": `Contents of ${entry.name}`, value: payload.content || "",
      });
      const save = el("button", { class: "btn btn-primary btn-sm", type: "button" },
        icon("device-floppy"), el("span", { text: "Save" }));
      save.addEventListener("click", async () => {
        if (entry.name === "wp-config.php") {
          const confirmed = await confirmAction({
            title: "Save wp-config.php?",
            message: "A broken configuration takes the site down immediately.",
            detail: target, confirmLabel: "Save wp-config.php", keyword: "wp-config.php",
          });
          if (ctx.signal.aborted || confirmed !== "wp-config.php") return;
        }
        try {
          await withBusy(save, async () => {
            await api(`/api/sites/${encodedDomain}/files/content`, {
              method: "PUT", body: { path: target, content: content.value }, signal: ctx.signal,
            });
            if (ctx.signal.aborted) return;
            toast(`${entry.name} saved.`);
          });
        } catch (failed) {
          if (!ctx.signal.aborted) status.replaceChildren(statusLine(`Unable to save ${entry.name}: ${failed.message}`, true));
        }
      });
      body.replaceChildren(content, el("div", { class: "wpfy-site-operation-bar" }, save, downloadButton, back));
    } catch (failed) {
      if (ctx.signal.aborted) return;
      body.replaceChildren(
        statusLine(failed.message === "file is not valid UTF-8 text"
          ? "This file is not valid UTF-8 text and cannot be edited in the panel."
          : `Unable to load ${entry.name}: ${failed.message}`, true),
        el("div", { class: "wpfy-site-operation-bar" }, downloadButton, back));
    }
  }

  /* ---- draw ---- */

  function draw() {
    mount.replaceChildren(...[
      toolbar(),
      creating ? createRow() : null,
      el("div", { class: "wpfy-site-file-layout" },
        el("div", { class: "wpfy-site-file-sidebar" }, tree()),
        el("div", { class: "wpfy-site-file-main" }, editor ? editorCard() : listing())),
    ].filter(Boolean));
  }

  ctx.onLeave(onPanelEvent((event) => {
    if (event.domain === domain && String(event.action || "").startsWith("files.") && !ctx.signal.aborted) refresh();
  }));
  draw();
  refresh();
}
