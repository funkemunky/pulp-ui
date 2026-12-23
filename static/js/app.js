// Pulp Repository Manager — Nexus 3 UX helpers (works seamlessly with HTMX)
document.addEventListener("DOMContentLoaded", () => {
  // Attach CSRF token from meta tag to every HTMX request
  document.body.addEventListener("htmx:configRequest", (evt) => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Theme toggle (Light Nexus Classic default <-> Dark Mode)
  const themeBtn = document.getElementById("nx-theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const root = document.documentElement;
      const next = root.getAttribute("data-theme") === "dark" ? "" : "dark";
      if (next) {
        root.setAttribute("data-theme", next);
      } else {
        root.removeAttribute("data-theme");
      }
      try {
        localStorage.setItem("pulp-ui-theme", next || "light");
      } catch {}
    });
  }

  // Global "/" shortcut to focus top quick-search bar
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") {
      closeUrlModal();
      closeAllDropdowns();
      return;
    }
    if (evt.key !== "/" || evt.ctrlKey || evt.metaKey || evt.altKey) return;
    const tag = (evt.target && evt.target.tagName) ? evt.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select" || evt.target?.isContentEditable) {
      return;
    }
    const searchInput = document.getElementById("nx-global-search");
    if (searchInput) {
      evt.preventDefault();
      searchInput.focus();
      searchInput.select();
    }
  });

  // Restore collapsed state of sidebar groups
  document.querySelectorAll(".nx-nav-group[data-group-id]").forEach((grp) => {
    const gid = grp.getAttribute("data-group-id");
    try {
      if (sessionStorage.getItem(`nx-grp-${gid}`) === "collapsed") {
        grp.classList.add("collapsed");
      }
    } catch {}
  });

  // Delegated click handler (works for dynamically swapped HTMX partials)
  document.addEventListener("click", async (evt) => {
    const target = evt.target;
    if (!(target instanceof Element)) return;

    // Sidebar collapsible group header
    const groupBtn = target.closest(".nx-nav-group-btn");
    if (groupBtn) {
      const grp = groupBtn.closest(".nx-nav-group");
      if (grp) {
        grp.classList.toggle("collapsed");
        const gid = grp.getAttribute("data-group-id");
        if (gid) {
          try {
            sessionStorage.setItem(
              `nx-grp-${gid}`,
              grp.classList.contains("collapsed") ? "collapsed" : "open"
            );
          } catch {}
        }
      }
      return;
    }

    // Dropdown toggle (user profile menu)
    const ddBtn = target.closest("[data-dropdown-toggle]");
    if (ddBtn) {
      evt.stopPropagation();
      const dd = ddBtn.closest(".nx-dropdown");
      const menu = dd ? dd.querySelector(".nx-dropdown-menu") : null;
      if (menu) {
        const wasHidden = menu.classList.contains("hidden");
        closeAllDropdowns();
        if (wasHidden) menu.classList.remove("hidden");
      }
      return;
    }

    // Close dropdowns on outside click
    if (!target.closest(".nx-dropdown-menu")) {
      closeAllDropdowns();
    }

    // Nexus URL Copy Modal opener
    const urlBtn = target.closest("[data-url-modal]");
    if (urlBtn) {
      evt.preventDefault();
      evt.stopPropagation();
      openUrlModal(
        urlBtn.getAttribute("data-url-modal-title") || "Repository URL",
        urlBtn.getAttribute("data-url-modal-url") || "",
        urlBtn.getAttribute("data-url-modal-hint") || ""
      );
      return;
    }

    // Close URL modal on backdrop or close button
    if (target.closest("[data-modal-close]") || target.id === "nx-url-modal") {
      closeUrlModal();
      return;
    }

    // Copy to clipboard button (supports data-copy and data-copy-target)
    const copyBtn = target.closest("[data-copy], [data-copy-target]");
    if (copyBtn) {
      evt.preventDefault();
      const targetId = copyBtn.getAttribute("data-copy-target");
      let text = "";
      if (targetId) {
        const el = document.getElementById(targetId);
        text = el ? ("value" in el && el.value !== undefined ? el.value : el.textContent || "").trim() : "";
      } else {
        text = copyBtn.getAttribute("data-copy") || "";
      }
      if (!text) return;
      await copyText(text);
      const orig = copyBtn.textContent;
      if (orig && orig.trim().length <= 16) {
        copyBtn.textContent = "Copied!";
        setTimeout(() => (copyBtn.textContent = orig), 1300);
      }
      showToast("Copied to clipboard");
      return;
    }

    // Highlight selected row in search results table
    const searchRow = target.closest(".nx-search-row");
    if (searchRow) {
      document.querySelectorAll(".nx-search-row.selected").forEach((r) => r.classList.remove("selected"));
      searchRow.classList.add("selected");
    }
  });

  // Upload page dynamic plugin field toggle
  const pluginSelect = document.getElementById("upload-plugin-select");
  const repoSelect = document.getElementById("upload-repo-select");
  const syncPluginFields = () => {
    const pid = pluginSelect ? pluginSelect.value : "";
    document.querySelectorAll("[data-plugin-field]").forEach((el) => {
      const allowed = (el.getAttribute("data-plugin-field") || "").split(",");
      el.classList.toggle("hidden", !allowed.includes(pid) && !allowed.includes("all"));
    });
  };
  if (pluginSelect) {
    pluginSelect.addEventListener("change", syncPluginFields);
    syncPluginFields();
  }
  if (repoSelect && pluginSelect) {
    repoSelect.addEventListener("change", () => {
      const val = repoSelect.value || "";
      if (val.includes("::")) {
        const pid = val.split("::")[0];
        if (pid) {
          pluginSelect.value = pid;
          syncPluginFields();
        }
      }
    });
  }

  // Drag & drop file input helper
  const dropzone = document.getElementById("file-dropzone");
  const fileInput = document.getElementById("file-input");
  const fileLabel = document.getElementById("file-selected-label");
  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        if (fileLabel) {
          const f = e.dataTransfer.files[0];
          fileLabel.textContent = `${f.name} (${formatBytes(f.size)})`;
        }
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0 && fileLabel) {
        const f = fileInput.files[0];
        fileLabel.textContent = `${f.name} (${formatBytes(f.size)})`;
      }
    });
  }

  // Initialize Nexus Browse Tree Browser if present
  initBrowseTree();
});

function closeAllDropdowns() {
  document.querySelectorAll(".nx-dropdown-menu").forEach((m) => m.classList.add("hidden"));
}

function openUrlModal(title, url, hint) {
  const backdrop = document.getElementById("nx-url-modal");
  if (!backdrop) return;
  const titleEl = document.getElementById("nx-url-modal-title");
  const inputEl = document.getElementById("nx-url-modal-input");
  const hintEl = document.getElementById("nx-url-modal-hint");
  if (titleEl) titleEl.textContent = title;
  if (inputEl) inputEl.value = url;
  if (hintEl) {
    hintEl.textContent = hint || "";
    hintEl.classList.toggle("hidden", !hint);
  }
  backdrop.classList.remove("hidden");
  if (inputEl) {
    setTimeout(() => {
      inputEl.focus();
      inputEl.select();
    }, 20);
  }
}

function closeUrlModal() {
  const backdrop = document.getElementById("nx-url-modal");
  if (backdrop) backdrop.classList.add("hidden");
}

let toastTimer = null;
function showToast(msg) {
  const toast = document.getElementById("nx-toast");
  if (!toast) return;
  toast.textContent = msg;
  toast.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 1800);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }
}

function initBrowseTree() {
  const tree = document.getElementById("nx-browse-tree");
  if (!tree) return;

  const rows = Array.from(tree.querySelectorAll(".nx-tree-row"));
  const byId = new Map();
  const childrenMap = new Map();

  rows.forEach((row) => {
    const id = row.getAttribute("data-node-id") || "";
    const parentId = row.getAttribute("data-parent-id") || "";
    byId.set(id, row);
    if (!childrenMap.has(parentId)) childrenMap.set(parentId, []);
    childrenMap.get(parentId).push(row);
  });

  const applyCollapseVisibility = () => {
    const visit = (parentId, hiddenByAncestor) => {
      const kids = childrenMap.get(parentId) || [];
      kids.forEach((kid) => {
        kid.classList.toggle("hidden-node", hiddenByAncestor);
        const isCollapsed = kid.getAttribute("data-collapsed") === "true";
        visit(kid.getAttribute("data-node-id") || "", hiddenByAncestor || isCollapsed);
      });
    };
    visit("", false);
  };

  // Default state: expand all if compact, else expand top 2 depths
  const expandAllByDefault = rows.length <= 60;
  rows.forEach((row) => {
    if (row.getAttribute("data-is-folder") === "true") {
      const depth = parseInt(row.getAttribute("data-depth") || "0", 10);
      row.setAttribute("data-collapsed", !expandAllByDefault && depth >= 2 ? "true" : "false");
    }
  });
  applyCollapseVisibility();

  tree.addEventListener("click", (evt) => {
    const target = evt.target;
    if (!(target instanceof Element)) return;
    const row = target.closest(".nx-tree-row");
    if (!row) return;

    if (row.getAttribute("data-is-folder") === "true") {
      const cur = row.getAttribute("data-collapsed") === "true";
      row.setAttribute("data-collapsed", cur ? "false" : "true");
      applyCollapseVisibility();
    } else {
      rows.forEach((r) => r.classList.remove("selected"));
      row.classList.add("selected");
    }
  });

  const expandBtn = document.getElementById("tree-expand-all");
  const collapseBtn = document.getElementById("tree-collapse-all");
  if (expandBtn) {
    expandBtn.addEventListener("click", () => {
      rows.forEach((r) => {
        if (r.getAttribute("data-is-folder") === "true") {
          r.setAttribute("data-collapsed", "false");
        }
      });
      applyCollapseVisibility();
    });
  }
  if (collapseBtn) {
    collapseBtn.addEventListener("click", () => {
      rows.forEach((r) => {
        if (r.getAttribute("data-is-folder") === "true") {
          r.setAttribute("data-collapsed", "true");
        }
      });
      applyCollapseVisibility();
    });
  }

  const filterInput = document.getElementById("tree-filter-input");
  if (filterInput) {
    filterInput.addEventListener("input", () => {
      const q = filterInput.value.trim().toLowerCase();
      if (!q) {
        applyCollapseVisibility();
        return;
      }
      const visibleIds = new Set();
      rows.forEach((row) => {
        const path = (row.getAttribute("data-full-path") || "").toLowerCase();
        const label = (row.textContent || "").toLowerCase();
        if (path.includes(q) || label.includes(q)) {
          let cur = row;
          while (cur) {
            const cid = cur.getAttribute("data-node-id") || "";
            if (visibleIds.has(cid)) break;
            visibleIds.add(cid);
            const pid = cur.getAttribute("data-parent-id") || "";
            cur = pid ? byId.get(pid) : null;
          }
        }
      });
      rows.forEach((row) => {
        const id = row.getAttribute("data-node-id") || "";
        const show = visibleIds.has(id);
        row.classList.toggle("hidden-node", !show);
        if (show && row.getAttribute("data-is-folder") === "true") {
          row.setAttribute("data-collapsed", "false");
        }
      });
    });
  }
}

function formatBytes(bytes) {
  if (bytes >= 1073741824) return (bytes / 1073741824).toFixed(2) + " GiB";
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(2) + " MiB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KiB";
  return bytes + " B";
}
