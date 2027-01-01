// Keep page helpers scoped so full HTML form responses can initialize them again.
(() => {
document.addEventListener("DOMContentLoaded", () => {
  // Attach CSRF token from meta tag to every HTMX request
  document.body.addEventListener("htmx:configRequest", (evt) => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Theme toggle (OS preference default + Light/Dark manual override)
  const activityTime = new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
  document.querySelectorAll("time[datetime]").forEach((element) => {
    const date = new Date(element.dateTime);
    if (!Number.isNaN(date.getTime())) {
      element.textContent = activityTime.format(date);
      element.title = element.dateTime;
    }
  });

  const themeBtn = document.getElementById("nx-theme-toggle");
  const syncThemeBtn = () => {
    if (!themeBtn) return;
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    themeBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
    themeBtn.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
    themeBtn.setAttribute("title", isDark ? "Switch to light theme" : "Switch to dark theme");
  };
  syncThemeBtn();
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
      syncThemeBtn();
    });
  }

  // Mobile navigation drawer
  const mobileMenuBtn = document.getElementById("nx-mobile-menu-btn");
  const sidebarEl = document.getElementById("nx-sidebar");
  const sidebarBackdrop = document.getElementById("nx-sidebar-backdrop");
  const setDrawerOpen = (open, restoreFocus) => {
    if (!sidebarEl) return;
    sidebarEl.classList.toggle("open", open);
    if (sidebarBackdrop) sidebarBackdrop.classList.toggle("hidden", !open);
    if (mobileMenuBtn) {
      mobileMenuBtn.setAttribute("aria-expanded", open ? "true" : "false");
      mobileMenuBtn.setAttribute("aria-label", open ? "Close navigation menu" : "Open navigation menu");
    }
    if (open) {
      const firstLink = sidebarEl.querySelector("a, button");
      if (firstLink instanceof HTMLElement) setTimeout(() => firstLink.focus(), 20);
    } else if (restoreFocus && mobileMenuBtn) {
      mobileMenuBtn.focus();
    }
  };
  if (mobileMenuBtn && sidebarEl) {
    mobileMenuBtn.addEventListener("click", () => {
      setDrawerOpen(!sidebarEl.classList.contains("open"), false);
    });
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener("click", () => setDrawerOpen(false, true));
  }
  window.addEventListener("resize", () => {
    if (window.innerWidth > 820 && sidebarEl?.classList.contains("open")) {
      setDrawerOpen(false, false);
    }
  });

  // Global "/" shortcut, Escape closing, & Tab focus trap inside open dialogs
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") {
      if (isConfirmModalOpen()) {
        closeConfirmModal(true);
        return;
      }
      if (isUrlModalOpen()) {
        closeUrlModal(true);
        return;
      }
      if (sidebarEl?.classList.contains("open")) {
        setDrawerOpen(false, true);
        return;
      }
      closeAllDropdowns(true);
      return;
    }
    if (evt.key === "Tab") {
      const activeModal = getOpenModalElement();
      if (activeModal) {
        trapTabInElement(activeModal, evt);
        return;
      }
    }
    if (evt.key !== "/" || evt.ctrlKey || evt.metaKey || evt.altKey) return;
    const tag = (evt.target && evt.target.tagName) ? evt.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select" || evt.target?.isContentEditable) {
      return;
    }
    const searchInput = document.getElementById("nx-global-search");
    if (searchInput && searchInput.offsetParent !== null) {
      evt.preventDefault();
      searchInput.focus();
      searchInput.select();
    }
  });

  // Restore collapsed state of sidebar groups and sync aria-expanded
  document.querySelectorAll(".nx-nav-group[data-group-id]").forEach((grp) => {
    const gid = grp.getAttribute("data-group-id");
    let collapsed = false;
    try {
      collapsed = sessionStorage.getItem(`nx-grp-${gid}`) === "collapsed";
    } catch {}
    if (collapsed) grp.classList.add("collapsed");
    const btn = grp.querySelector(".nx-nav-group-btn");
    if (btn) btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  });

  // Intercept forms using accessible confirmation modal instead of blocking native confirm()
  document.addEventListener("submit", (evt) => {
    const form = evt.target;
    if (!(form instanceof HTMLFormElement)) return;
    const msg = form.getAttribute("data-confirm");
    if (!msg) return;
    if (form.dataset.confirmed === "1") {
      delete form.dataset.confirmed;
      return;
    }
    evt.preventDefault();
    const submitter = evt.submitter;
    const actionLabel = form.getAttribute("data-confirm-action") || "Confirm";
    openConfirmModal(msg, actionLabel, () => {
      form.dataset.confirmed = "1";
      form.requestSubmit(submitter ?? undefined);
    });
  });

  document.addEventListener("submit", submitPageForm);
  document.querySelector("[data-dismiss-request-error]")?.addEventListener("click", () => {
    hideRequestError();
    if (requestErrorTrigger?.isConnected) requestErrorTrigger.focus();
  });

  // Keyboard support for search table rows & password visibility toggles
  document.addEventListener("keydown", (evt) => {
    const target = evt.target;
    if (!(target instanceof Element)) return;

    if ((evt.key === "Enter" || evt.key === " ") && target.classList.contains("nx-search-row")) {
      evt.preventDefault();
      target.click();
      return;
    }

    const menu = target.closest(".nx-dropdown-menu");
    if (menu && (evt.key === "ArrowDown" || evt.key === "ArrowUp")) {
      evt.preventDefault();
      const items = Array.from(menu.querySelectorAll(".nx-dropdown-item"));
      const idx = items.indexOf(target);
      if (items.length > 0) {
        const nextIdx =
          evt.key === "ArrowDown"
            ? (idx + 1) % items.length
            : (idx - 1 + items.length) % items.length;
        items[nextIdx].focus();
      }
    }
  });

  // HTMX loading & error feedback
  document.body.addEventListener("htmx:beforeRequest", (evt) => {
    const target = evt.detail?.target;
    if (target instanceof HTMLElement) {
      target.classList.add("is-loading");
      target.setAttribute("aria-busy", "true");
    }
  });
  document.body.addEventListener("htmx:afterRequest", (evt) => {
    const target = evt.detail?.target;
    if (target instanceof HTMLElement) {
      target.classList.remove("is-loading");
      target.removeAttribute("aria-busy");
    }
  });
  document.body.addEventListener("htmx:responseError", (evt) => {
    const xhr = evt.detail.xhr;
    showRequestError(readFormError(xhr.responseText) || `The server returned HTTP ${xhr.status}.`);
  });
  for (const event of ["htmx:sendError", "htmx:timeout"]) {
    document.body.addEventListener(event, () => {
      showRequestError("Could not reach the server. Check your connection before trying again.");
    });
  }

  // Delegated click handler (works for dynamically swapped HTMX partials)
  document.addEventListener("click", async (evt) => {
    const target = evt.target;
    if (!(target instanceof Element)) return;

    // Password reveal toggle
    const pwToggle = target.closest("[data-password-toggle]");
    if (pwToggle) {
      const inputId = pwToggle.getAttribute("data-password-toggle");
      const pwInput = inputId ? document.getElementById(inputId) : null;
      if (pwInput instanceof HTMLInputElement) {
        const show = pwInput.type === "password";
        pwInput.type = show ? "text" : "password";
        pwToggle.textContent = show ? "Hide" : "Show";
        pwToggle.setAttribute("aria-pressed", show ? "true" : "false");
        pwToggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
      }
      return;
    }

    // Sidebar collapsible group header
    const groupBtn = target.closest(".nx-nav-group-btn");
    if (groupBtn) {
      const grp = groupBtn.closest(".nx-nav-group");
      if (grp) {
        const nowCollapsed = grp.classList.toggle("collapsed");
        groupBtn.setAttribute("aria-expanded", nowCollapsed ? "false" : "true");
        const gid = grp.getAttribute("data-group-id");
        if (gid) {
          try {
            sessionStorage.setItem(`nx-grp-${gid}`, nowCollapsed ? "collapsed" : "open");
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
        closeAllDropdowns(false);
        if (wasHidden) {
          menu.classList.remove("hidden");
          ddBtn.setAttribute("aria-expanded", "true");
        }
      }
      return;
    }

    // Close dropdowns on outside click
    if (!target.closest(".nx-dropdown-menu")) {
      closeAllDropdowns(false);
    }

    // Nexus URL Copy Modal opener
    const urlBtn = target.closest("[data-url-modal]");
    if (urlBtn) {
      evt.preventDefault();
      evt.stopPropagation();
      openUrlModal(
        urlBtn.getAttribute("data-url-modal-title") || "Repository URL",
        urlBtn.getAttribute("data-url-modal-url") || "",
        urlBtn.getAttribute("data-url-modal-hint") || "",
        urlBtn
      );
      return;
    }

    // Close URL modal or Confirm modal on backdrop or close button
    if (target.closest("[data-modal-close]") || target.id === "nx-url-modal") {
      closeUrlModal(true);
      return;
    }
    if (target.closest("[data-confirm-cancel]") || target.id === "nx-confirm-modal") {
      closeConfirmModal(true);
      return;
    }

    // Copy to clipboard button (supports data-copy, data-copy-target, and data-copy-code)
    const copyBtn = target.closest("[data-copy], [data-copy-target], [data-copy-code]");
    if (copyBtn) {
      evt.preventDefault();
      const targetId = copyBtn.getAttribute("data-copy-target");
      let text = "";
      if (copyBtn.hasAttribute("data-copy-code")) {
        const block = copyBtn.closest(".code-block");
        if (block) {
          const clone = block.cloneNode(true);
          clone.querySelectorAll(".copy-btn").forEach((b) => b.remove());
          text = (clone.textContent || "").trim();
        }
      } else if (targetId) {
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
      document.querySelectorAll(".nx-search-row").forEach((r) => {
        r.classList.remove("selected");
        r.setAttribute("aria-selected", "false");
      });
      searchRow.classList.add("selected");
      searchRow.setAttribute("aria-selected", "true");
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
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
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
  // Initialize Nexus Upload Repository Picker & Maven Multi-Asset Upload Form
  initUploadRepoPicker();
  initMavenUploadForm();
  initRepositoryForm();
  initRemoteForm();
  initSecurityRealmsForm();
  initCronScheduleForms();
});

function closeAllDropdowns(restoreFocus) {
  document.querySelectorAll(".nx-dropdown-menu").forEach((m) => m.classList.add("hidden"));
  document.querySelectorAll("[data-dropdown-toggle]").forEach((btn) => {
    const wasOpen = btn.getAttribute("aria-expanded") === "true";
    btn.setAttribute("aria-expanded", "false");
    if (restoreFocus && wasOpen && btn instanceof HTMLElement) {
      btn.focus();
    }
  });
}

let lastUrlTrigger = null;
let lastConfirmTrigger = null;
let pendingConfirmAction = null;

function isUrlModalOpen() {
  const el = document.getElementById("nx-url-modal");
  return !!(el && !el.classList.contains("hidden"));
}

function isConfirmModalOpen() {
  const el = document.getElementById("nx-confirm-modal");
  return !!(el && !el.classList.contains("hidden"));
}

function getOpenModalElement() {
  if (isConfirmModalOpen()) return document.getElementById("nx-confirm-modal");
  if (isUrlModalOpen()) return document.getElementById("nx-url-modal");
  return null;
}

function trapTabInElement(container, evt) {
  const focusables = Array.from(
    container.querySelectorAll('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')
  ).filter((el) => el instanceof HTMLElement && el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (evt.shiftKey && document.activeElement === first) {
    evt.preventDefault();
    last.focus();
  } else if (!evt.shiftKey && document.activeElement === last) {
    evt.preventDefault();
    first.focus();
  }
}

function openUrlModal(title, url, hint, triggerEl) {
  const backdrop = document.getElementById("nx-url-modal");
  if (!backdrop) return;
  lastUrlTrigger = triggerEl || document.activeElement;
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

function closeUrlModal(restoreFocus) {
  const backdrop = document.getElementById("nx-url-modal");
  if (!backdrop || backdrop.classList.contains("hidden")) return;
  backdrop.classList.add("hidden");
  if (restoreFocus && lastUrlTrigger instanceof HTMLElement) {
    lastUrlTrigger.focus();
  }
  lastUrlTrigger = null;
}

function openConfirmModal(message, actionLabel, onConfirm) {
  const backdrop = document.getElementById("nx-confirm-modal");
  const msgEl = document.getElementById("nx-confirm-modal-message");
  const okBtn = document.getElementById("nx-confirm-modal-ok");
  const cancelBtn = backdrop?.querySelector("[data-confirm-cancel]");
  if (!backdrop || !okBtn) {
    if (window.confirm(message)) onConfirm();
    return;
  }
  lastConfirmTrigger = document.activeElement;
  pendingConfirmAction = onConfirm;
  if (msgEl) msgEl.textContent = message;
  okBtn.textContent = actionLabel || "Confirm";
  okBtn.onclick = () => {
    const fn = pendingConfirmAction;
    closeConfirmModal(true);
    if (fn) fn();
  };
  backdrop.classList.remove("hidden");
  // Apple HIG: focus the non-destructive Cancel button by default in confirmation dialogs
  if (cancelBtn instanceof HTMLElement) {
    setTimeout(() => cancelBtn.focus(), 20);
  }
}

function closeConfirmModal(restoreFocus) {
  const backdrop = document.getElementById("nx-confirm-modal");
  if (!backdrop || backdrop.classList.contains("hidden")) return;
  backdrop.classList.add("hidden");
  pendingConfirmAction = null;
  if (restoreFocus && lastConfirmTrigger instanceof HTMLElement) {
    lastConfirmTrigger.focus();
  }
  lastConfirmTrigger = null;
}

const pendingPageForms = new WeakSet();
let requestErrorTrigger = null;

function hideRequestError() {
  const alert = document.getElementById("nx-request-alert");
  if (alert) alert.hidden = true;
}

function showRequestError(message, trigger = document.activeElement) {
  const alert = document.getElementById("nx-request-alert");
  const text = document.getElementById("nx-request-error");
  if (!alert || !text) return;
  requestErrorTrigger = trigger instanceof HTMLElement ? trigger : null;
  text.textContent = "";
  alert.hidden = false;
  text.textContent = message;
}

function readFormError(html) {
  const response = document.createElement("template");
  response.innerHTML = html;
  return response.content.querySelector("[data-form-error]")?.textContent.trim();
}

async function submitPageForm(evt) {
  const form = evt.target;
  if (evt.defaultPrevented || !(form instanceof HTMLFormElement) || form.method !== "post") return;
  const action = new URL(form.action);
  if (action.origin !== location.origin || (form.target && form.target !== "_self")) return;

  evt.preventDefault();
  if (pendingPageForms.has(form)) return;
  const submitter = evt.submitter;
  const fields = new FormData(form, submitter);
  const body = form.enctype === "multipart/form-data" ? fields : new URLSearchParams(fields);

  pendingPageForms.add(form);
  hideRequestError();
  form.setAttribute("aria-busy", "true");
  if (submitter) submitter.disabled = true;
  try {
    const response = await fetch(action, {
      method: "POST",
      body,
      headers: { "X-Pulp-Form": "true" },
      redirect: "error",
    });
    const destination = response.headers.get("X-Pulp-Location");
    if (destination) {
      const url = new URL(destination, action);
      if (!["http:", "https:"].includes(url.protocol)) throw new Error("Invalid form destination");
      const error = url.origin === location.origin && (
        url.searchParams.get("error") ||
        (url.searchParams.get("kind") === "error" && url.searchParams.get("msg"))
      );
      if (error) {
        showRequestError(error, submitter);
      } else {
        location.assign(url);
      }
      return;
    }

    const html = await response.text();
    const error = readFormError(html);
    if (error || !response.ok) {
      showRequestError(error || `The server returned HTTP ${response.status}.`, submitter);
      return;
    }

    // Some successful POSTs render a full page, including uploads and newly issued API keys.
    if (response.headers.get("Content-Type")?.startsWith("text/html")) {
      if (action.href !== location.href) history.pushState(null, "", action);
      document.open();
      document.write(html);
      document.close();
    }
  } catch {
    showRequestError("Could not complete the request. Check your connection before trying again.", submitter);
  } finally {
    pendingPageForms.delete(form);
    form.removeAttribute("aria-busy");
    if (submitter) submitter.disabled = false;
  }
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
        if (kid.getAttribute("data-is-folder") === "true") {
          kid.setAttribute("aria-expanded", isCollapsed ? "false" : "true");
        }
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
      const collapsed = !expandAllByDefault && depth >= 2;
      row.setAttribute("data-collapsed", collapsed ? "true" : "false");
      row.setAttribute("aria-expanded", collapsed ? "false" : "true");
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
      rows.forEach((r) => {
        r.classList.remove("selected");
        if (r.hasAttribute("aria-selected")) r.setAttribute("aria-selected", "false");
      });
      row.classList.add("selected");
      row.setAttribute("aria-selected", "true");
    }
  });

  // WAI-ARIA TreeView keyboard navigation (ArrowUp/Down/Left/Right/Home/End)
  tree.addEventListener("keydown", (evt) => {
    const current = document.activeElement;
    if (!(current instanceof HTMLElement) || !current.classList.contains("nx-tree-row")) return;
    const visible = rows.filter((r) => !r.classList.contains("hidden-node"));
    const idx = visible.indexOf(current);
    if (idx < 0) return;

    if (evt.key === "ArrowDown") {
      evt.preventDefault();
      if (idx + 1 < visible.length) visible[idx + 1].focus();
    } else if (evt.key === "ArrowUp") {
      evt.preventDefault();
      if (idx - 1 >= 0) visible[idx - 1].focus();
    } else if (evt.key === "Home") {
      evt.preventDefault();
      if (visible.length) visible[0].focus();
    } else if (evt.key === "End") {
      evt.preventDefault();
      if (visible.length) visible[visible.length - 1].focus();
    } else if (evt.key === "ArrowRight") {
      if (current.getAttribute("data-is-folder") === "true") {
        evt.preventDefault();
        if (current.getAttribute("data-collapsed") === "true") {
          current.setAttribute("data-collapsed", "false");
          applyCollapseVisibility();
        } else {
          const kids = (childrenMap.get(current.getAttribute("data-node-id") || "") || []).filter(
            (r) => !r.classList.contains("hidden-node")
          );
          if (kids.length) kids[0].focus();
        }
      }
    } else if (evt.key === "ArrowLeft") {
      evt.preventDefault();
      if (
        current.getAttribute("data-is-folder") === "true" &&
        current.getAttribute("data-collapsed") === "false"
      ) {
        current.setAttribute("data-collapsed", "true");
        applyCollapseVisibility();
      } else {
        const pid = current.getAttribute("data-parent-id") || "";
        const parent = pid ? byId.get(pid) : null;
        if (parent) parent.focus();
      }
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
  const applyTreeFilter = () => {
    if (!filterInput) return;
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
        row.setAttribute("aria-expanded", "true");
      }
    });
  };
  if (filterInput) {
    filterInput.addEventListener("input", applyTreeFilter);
    if (filterInput.value.trim()) {
      applyTreeFilter();
    }
  }
}

function initUploadRepoPicker() {
  const table = document.getElementById("upload-repo-picker-table");
  if (!table) return;
  const formatSel = document.getElementById("upload-picker-format");
  const searchInput = document.getElementById("upload-picker-search");
  const rows = Array.from(table.querySelectorAll("[data-picker-row]"));

  const applyFilter = () => {
    const fmt = formatSel ? formatSel.value : "all";
    const q = searchInput ? searchInput.value.trim().toLowerCase() : "";
    rows.forEach((row) => {
      const rp = row.getAttribute("data-plugin") || "";
      const rname = (row.getAttribute("data-name") || "").toLowerCase();
      const fmtOk = fmt === "all" || !fmt || rp === fmt;
      const qOk = !q || rname.includes(q) || rp.includes(q);
      row.classList.toggle("hidden", !(fmtOk && qOk));
    });
  };

  if (formatSel) formatSel.addEventListener("change", applyFilter);
  if (searchInput) searchInput.addEventListener("input", applyFilter);
}

function initRepositoryForm() {
  const form = document.querySelector("[data-repository-form]");
  if (!form) return;

  const format = form.elements.namedItem("plugin_flavor");
  const remote = form.elements.namedItem("remote");
  const hosted = remote.options[0];
  const choices = new Map(
    Array.from(form.querySelectorAll("[data-repository-remotes]"), (template) => [
      template.dataset.repositoryRemotes, template,
    ])
  );
  const hints = form.querySelectorAll("[data-repository-remote-help]");

  function updateRemoteChoices() {
    const previous = remote.value;
    const options = choices.get(format.value);
    remote.replaceChildren(hosted);
    if (options) remote.append(options.content.cloneNode(true));
    remote.value = Array.from(remote.options).some((option) => option.value === previous) ? previous : "";
    hints.forEach((hint) => {
      hint.hidden = hint.dataset.repositoryRemoteHelp !== format.value;
    });
  }

  format.addEventListener("change", updateRemoteChoices);
  window.addEventListener("pageshow", updateRemoteChoices);
  updateRemoteChoices();
}

function initRemoteForm() {
  const format = document.getElementById("rem-plugin-flavor");
  const field = document.getElementById("rem-upstream-name-field");
  const input = document.getElementById("rem-upstream-name");
  if (!format || !field || !input) return;

  const policy = document.getElementById("rem-policy");
  const pullThroughHelp = document.getElementById("rem-pull-through-policy");
  if (!policy || !pullThroughHelp) return;

  function updateRemoteFields() {
    const isPullThrough = format.value === "container::pull-through";
    policy.disabled = isPullThrough;
    pullThroughHelp.hidden = !isPullThrough;
    const isContainerMirror = format.value === "container::container";
    field.hidden = !isContainerMirror;
    input.disabled = !isContainerMirror;
    input.required = isContainerMirror;
  }

  format.addEventListener("change", updateRemoteFields);
  window.addEventListener("pageshow", updateRemoteFields);
  updateRemoteFields();
}

function initMavenUploadForm() {
  const form = document.querySelector("[data-maven-upload-form]");
  if (!form) return;

  const list = document.getElementById("nx-maven-assets-list");
  const tpl = document.getElementById("nx-maven-asset-template");
  const addBtn = document.getElementById("nx-maven-add-asset");
  const dropbar = document.getElementById("nx-maven-dropbar");
  const groupInput = document.getElementById("nx-maven-group");
  const artifactInput = document.getElementById("nx-maven-artifact");
  const versionInput = document.getElementById("nx-maven-version");
  const genPomCheck = document.getElementById("nx-maven-generate-pom");
  const pkgInput = document.getElementById("nx-maven-packaging");
  const pomBanner = document.getElementById("nx-maven-pom-banner");
  const pomPreviewWrap = document.getElementById("nx-maven-pom-preview-wrap");
  const pomPreview = document.getElementById("nx-maven-pom-preview");
  const errBox = document.getElementById("nx-maven-validation-error");

  let nextIdx = 1;
  let pomSuppressedPrevCheck = genPomCheck ? genPomCheck.checked : true;

  const getRows = () => (list ? Array.from(list.querySelectorAll("[data-asset-row]")) : []);

  const showError = (msg) => {
    if (!errBox) return;
    if (!msg) {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    } else {
      errBox.textContent = msg;
      errBox.classList.remove("hidden");
    }
  };

  const relabelRows = () => {
    const rows = getRows();
    rows.forEach((row, idx) => {
      const title = row.querySelector(".nx-maven-asset-title");
      if (title) title.textContent = `Asset ${idx + 1}`;
      const removeBtn = row.querySelector("[data-remove-asset]");
      if (removeBtn) {
        removeBtn.classList.toggle("hidden", rows.length <= 1);
      }
    });
  };

  const syncPomState = () => {
    const rows = getRows();
    const hasPom = rows.some((row) => {
      const ext = (row.querySelector("[data-asset-extension]")?.value || "").trim().replace(/^\./, "").toLowerCase();
      const cls = (row.querySelector("[data-asset-classifier]")?.value || "").trim();
      return ext === "pom" && !cls;
    });

    if (hasPom) {
      if (genPomCheck) {
        if (!genPomCheck.disabled) {
          pomSuppressedPrevCheck = genPomCheck.checked;
        }
        genPomCheck.checked = false;
        genPomCheck.disabled = true;
      }
      if (pkgInput) pkgInput.disabled = true;
      if (groupInput) groupInput.required = false;
      if (artifactInput) artifactInput.required = false;
      if (versionInput) versionInput.required = false;
      if (pomPreviewWrap) pomPreviewWrap.classList.add("hidden");
    } else {
      if (genPomCheck) {
        if (genPomCheck.disabled) {
          genPomCheck.checked = pomSuppressedPrevCheck;
        }
        genPomCheck.disabled = false;
      }
      if (pkgInput && genPomCheck) pkgInput.disabled = !genPomCheck.checked;
      if (groupInput) groupInput.required = true;
      if (artifactInput) artifactInput.required = true;
      if (versionInput) versionInput.required = true;
      if (pomPreviewWrap && genPomCheck) {
        pomPreviewWrap.classList.toggle("hidden", !genPomCheck.checked);
      }
    }
    updatePreviews();
  };

  const updatePreviews = () => {
    const g = (groupInput?.value || "").trim() || "<groupId>";
    const a = (artifactInput?.value || "").trim() || "<artifactId>";
    const v = (versionInput?.value || "").trim() || "<version>";
    const gp = g.replace(/\./g, "/");

    getRows().forEach((row) => {
      const preview = row.querySelector("[data-asset-preview]");
      if (!preview) return;
      const ext = (row.querySelector("[data-asset-extension]")?.value || "").trim().replace(/^\./, "");
      const cls = (row.querySelector("[data-asset-classifier]")?.value || "").trim();
      if (!ext) {
        preview.textContent = "";
        return;
      }
      const fname = cls ? `${a}-${v}-${cls}.${ext}` : `${a}-${v}.${ext}`;
      preview.textContent = `${gp}/${a}/${v}/${fname}`;
    });

    if (pomPreview && genPomCheck && genPomCheck.checked && !genPomCheck.disabled) {
      const pkg = (pkgInput?.value || "").trim();
      const esc = (s) =>
        s
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&apos;");
      const pkgLine = pkg ? `\n  <packaging>${esc(pkg)}</packaging>` : "";
      pomPreview.textContent =
        `<?xml version="1.0" encoding="UTF-8"?>\n` +
        `<project xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd"\n` +
        `         xmlns="http://maven.apache.org/POM/4.0.0"\n` +
        `         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n` +
        `  <modelVersion>4.0.0</modelVersion>\n` +
        `  <groupId>${esc(g)}</groupId>\n` +
        `  <artifactId>${esc(a)}</artifactId>\n` +
        `  <version>${esc(v)}</version>${pkgLine}\n` +
        `</project>`;
    }
  };

  const handleFileChosen = async (row, file) => {
    if (!file) return;
    const extInput = row.querySelector("[data-asset-extension]");
    const clsInput = row.querySelector("[data-asset-classifier]");
    const inferredExt = inferMavenExtension(file.name);
    if (extInput && inferredExt) {
      extInput.value = inferredExt;
    }
    if (clsInput && !clsInput.value.trim() && inferredExt) {
      const cls = inferMavenClassifier(
        file.name,
        inferredExt,
        artifactInput?.value.trim() || "",
        versionInput?.value.trim() || ""
      );
      if (cls) clsInput.value = cls;
    }
    if (inferredExt === "pom") {
      try {
        const text = await file.text();
        const coords = parsePomXmlClient(text);
        if (coords) {
          if (groupInput && coords.groupId) groupInput.value = coords.groupId;
          if (artifactInput && coords.artifactId) artifactInput.value = coords.artifactId;
          if (versionInput && coords.version) versionInput.value = coords.version;
          if (pkgInput && coords.packaging && !pkgInput.value.trim()) {
            pkgInput.value = coords.packaging;
          }
          if (pomBanner) {
            pomBanner.textContent = `Coordinates extracted from ${file.name}. POM generation is disabled because a POM asset is included.`;
            pomBanner.classList.remove("hidden");
          }
        }
      } catch {}
    }
    showError("");
    syncPomState();
  };

  const wireRow = (row) => {
    const fileEl = row.querySelector("[data-asset-file]");
    const clsEl = row.querySelector("[data-asset-classifier]");
    const extEl = row.querySelector("[data-asset-extension]");
    const removeEl = row.querySelector("[data-remove-asset]");

    if (fileEl) {
      fileEl.addEventListener("change", () => {
        if (fileEl.files && fileEl.files.length > 0) {
          handleFileChosen(row, fileEl.files[0]);
        }
      });
    }
    if (clsEl) clsEl.addEventListener("input", () => syncPomState());
    if (extEl) extEl.addEventListener("input", () => syncPomState());
    if (removeEl) {
      removeEl.addEventListener("click", () => {
        if (getRows().length <= 1) return;
        row.remove();
        relabelRows();
        syncPomState();
      });
    }
  };

  const appendRow = () => {
    if (!tpl || !list) return null;
    const html = tpl.innerHTML.replace(/__IDX__/g, String(nextIdx));
    nextIdx += 1;
    const wrapper = document.createElement("div");
    wrapper.innerHTML = html.trim();
    const row = wrapper.firstElementChild;
    if (!row) return null;
    list.appendChild(row);
    wireRow(row);
    relabelRows();
    syncPomState();
    return row;
  };

  getRows().forEach(wireRow);
  relabelRows();
  syncPomState();

  if (addBtn) {
    addBtn.addEventListener("click", () => {
      const row = appendRow();
      const f = row?.querySelector("[data-asset-file]");
      if (f) f.focus();
    });
  }

  if (dropbar) {
    dropbar.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropbar.classList.add("dragover");
    });
    dropbar.addEventListener("dragleave", () => dropbar.classList.remove("dragover"));
    dropbar.addEventListener("drop", async (e) => {
      e.preventDefault();
      dropbar.classList.remove("dragover");
      const files = e.dataTransfer?.files ? Array.from(e.dataTransfer.files) : [];
      if (!files.length) return;

      for (const file of files) {
        let targetRow = getRows().find((r) => {
          const inp = r.querySelector("[data-asset-file]");
          return inp && (!inp.files || inp.files.length === 0);
        });
        if (!targetRow) {
          targetRow = appendRow();
        }
        if (targetRow) {
          const inp = targetRow.querySelector("[data-asset-file]");
          if (inp && typeof DataTransfer !== "undefined") {
            const dt = new DataTransfer();
            dt.items.add(file);
            inp.files = dt.files;
          }
          await handleFileChosen(targetRow, file);
        }
      }
    });
  }

  [groupInput, artifactInput, versionInput, pkgInput].forEach((el) => {
    if (el) el.addEventListener("input", updatePreviews);
  });
  if (genPomCheck) {
    genPomCheck.addEventListener("change", () => {
      pomSuppressedPrevCheck = genPomCheck.checked;
      syncPomState();
    });
  }

  form.addEventListener("submit", (evt) => {
    showError("");
    const rows = getRows();
    if (!rows.length) {
      evt.preventDefault();
      showError("Please add at least one asset.");
      return;
    }

    const seenPairs = new Set();
    let hasPomAsset = false;

    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      const fileEl = row.querySelector("[data-asset-file]");
      const extEl = row.querySelector("[data-asset-extension]");
      const clsEl = row.querySelector("[data-asset-classifier]");

      if (!fileEl?.files || fileEl.files.length === 0) {
        evt.preventDefault();
        showError(`Asset ${i + 1} requires a file.`);
        fileEl?.focus();
        return;
      }
      const ext = (extEl?.value || "").trim().replace(/^\./, "");
      if (!ext) {
        evt.preventDefault();
        showError(`Asset ${i + 1} requires an extension (e.g. jar, pom).`);
        extEl?.focus();
        return;
      }
      const cls = (clsEl?.value || "").trim();
      const key = `${cls.toLowerCase()}::${ext.toLowerCase()}`;
      if (seenPairs.has(key)) {
        evt.preventDefault();
        showError(
          `Duplicate asset classifier '${cls || "(none)"}' and extension '${ext}'. Each asset must have a unique classifier + extension pair.`
        );
        return;
      }
      seenPairs.add(key);
      if (!cls && ext.toLowerCase() === "pom") {
        hasPomAsset = true;
      }
    }

    if (!hasPomAsset) {
      if (!groupInput?.value.trim() || !artifactInput?.value.trim() || !versionInput?.value.trim()) {
        evt.preventDefault();
        showError("Group ID, Artifact ID, and Version are required unless a POM asset is included.");
        return;
      }
    }

  });
}

function inferMavenExtension(filename) {
  const base = (filename || "").trim().split(/[\\/]/).pop() || "";
  const lower = base.toLowerCase();
  if (lower === "pom.xml") return "pom";
  const compounds = [
    ".tar.gz.asc",
    ".tar.bz2.asc",
    ".tar.xz.asc",
    ".jar.asc",
    ".pom.asc",
    ".war.asc",
    ".ear.asc",
    ".zip.asc",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".module",
  ];
  for (const suffix of compounds) {
    if (lower.endsWith(suffix)) return suffix.slice(1);
  }
  const idx = base.lastIndexOf(".");
  if (idx <= 0 || idx === base.length - 1) return "";
  return base.slice(idx + 1).toLowerCase();
}

function inferMavenClassifier(filename, ext, artifactId, version) {
  const base = (filename || "").trim().split(/[\\/]/).pop() || "";
  const suffix = `.${ext}`;
  const stem = base.toLowerCase().endsWith(suffix.toLowerCase())
    ? base.slice(0, base.length - suffix.length)
    : base;
  if (!stem) return "";

  if (artifactId && version) {
    const prefix = `${artifactId}-${version}-`;
    if (stem.startsWith(prefix) && stem.length > prefix.length) {
      return stem.slice(prefix.length);
    }
  }

  const known = [
    "test-sources",
    "sources",
    "javadoc",
    "tests",
    "shaded",
    "all",
    "uber",
    "fat",
    "native",
    "linux-x86_64",
    "osx-aarch_64",
    "windows-x86_64",
  ];
  const lowerStem = stem.toLowerCase();
  for (const cls of known) {
    if (lowerStem.endsWith(`-${cls}`)) {
      return stem.slice(stem.length - cls.length);
    }
  }
  return "";
}

function parsePomXmlClient(xmlText) {
  try {
    const doc = new DOMParser().parseFromString(xmlText, "application/xml");
    if (doc.querySelector("parsererror")) return null;
    const project = doc.documentElement;
    if (!project || project.localName !== "project") return null;

    const childText = (parent, tag) => {
      for (const el of Array.from(parent.children)) {
        if (el.localName === tag) {
          const t = (el.textContent || "").trim();
          if (t) return t;
        }
      }
      return "";
    };

    let parentEl = null;
    let propsEl = null;
    for (const el of Array.from(project.children)) {
      if (el.localName === "parent") parentEl = el;
      if (el.localName === "properties") propsEl = el;
    }

    const props = {};
    if (propsEl) {
      for (const p of Array.from(propsEl.children)) {
        const val = (p.textContent || "").trim();
        if (val) props[p.localName] = val;
      }
    }

    let groupId = childText(project, "groupId") || (parentEl ? childText(parentEl, "groupId") : "");
    let artifactId = childText(project, "artifactId");
    let version = childText(project, "version") || (parentEl ? childText(parentEl, "version") : "");
    let packaging = childText(project, "packaging");

    const resolve = (val) => {
      let cur = val;
      for (let i = 0; i < 4; i += 1) {
        const next = cur.replace(/\$\{([^}]+)\}/g, (m, k) => {
          const key = k.trim();
          if (key === "project.groupId" || key === "pom.groupId") return groupId || m;
          if (key === "project.artifactId" || key === "pom.artifactId") return artifactId || m;
          if (key === "project.version" || key === "pom.version") return version || m;
          return props[key] !== undefined ? props[key] : m;
        });
        if (next === cur) break;
        cur = next;
      }
      return cur.includes("${") ? "" : cur;
    };

    groupId = resolve(groupId);
    artifactId = resolve(artifactId);
    version = resolve(version);
    packaging = resolve(packaging);

    if (!groupId && !artifactId && !version) return null;
    return { groupId, artifactId, version, packaging };
  } catch {
    return null;
  }
}

function initSecurityRealmsForm() {
  const form = document.getElementById("nx-security-form");
  const table = document.getElementById("nx-realms-table");
  const orderInput = document.getElementById("nx-realm-order-input");
  if (!form || !table) return;

  const tbody = table.querySelector("tbody");

  const syncOrderInput = () => {
    if (!tbody || !orderInput) return;
    const ids = Array.from(tbody.querySelectorAll("tr[data-realm-row]")).map((tr) =>
      tr.getAttribute("data-realm-row")
    );
    orderInput.value = ids.filter(Boolean).join(",");
  };

  const setRealmActive = (realmId, checked) => {
    const toggle = table.querySelector(`[data-realm-toggle="${realmId}"]`);
    const mirror = form.querySelector(`[data-realm-mirror="${realmId}"]`);
    const badge = table.querySelector(`[data-realm-badge="${realmId}"]`);
    if (toggle && toggle.checked !== checked) toggle.checked = checked;
    if (mirror && mirror.checked !== checked) mirror.checked = checked;
    if (badge) {
      badge.textContent = checked ? "Active" : "Inactive";
      badge.classList.toggle("state-online", checked);
      badge.classList.toggle("badge-slate", !checked);
    }
  };

  table.addEventListener("change", (evt) => {
    const target = evt.target;
    if (!(target instanceof HTMLInputElement)) return;
    const realmId = target.getAttribute("data-realm-toggle");
    if (realmId) setRealmActive(realmId, target.checked);
  });

  form.addEventListener("change", (evt) => {
    const target = evt.target;
    if (!(target instanceof HTMLInputElement)) return;
    const realmId = target.getAttribute("data-realm-mirror");
    if (realmId) setRealmActive(realmId, target.checked);
  });

  table.addEventListener("click", (evt) => {
    const target = evt.target;
    if (!(target instanceof Element) || !tbody) return;
    const btn = target.closest("[data-realm-move]");
    if (!btn) return;
    const dir = btn.getAttribute("data-realm-move");
    const row = btn.closest("tr[data-realm-row]");
    if (!row) return;
    if (dir === "up" && row.previousElementSibling) {
      tbody.insertBefore(row, row.previousElementSibling);
      syncOrderInput();
    } else if (dir === "down" && row.nextElementSibling) {
      tbody.insertBefore(row.nextElementSibling, row);
      syncOrderInput();
    }
  });
}

function formatBytes(bytes) {
  if (bytes >= 1073741824) return (bytes / 1073741824).toFixed(2) + " GiB";
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(2) + " MiB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KiB";
  return bytes + " B";
}

// Scheduled sync form: show the cron field only for "Custom", prefilled from the last template.
function initCronScheduleForms() {
  document.querySelectorAll("[data-cron-form]").forEach((form) => {
    const select = form.querySelector("[data-cron-template]");
    const customGroup = form.querySelector("[data-cron-custom]");
    const input = customGroup ? customGroup.querySelector("input") : null;
    if (!select || !customGroup || !input) return;
    let lastExpr = "";
    const sync = () => {
      const opt = select.selectedOptions[0];
      const isCustom = select.value === "custom";
      if (!isCustom && opt) lastExpr = opt.getAttribute("data-cron-expr") || lastExpr;
      if (isCustom && !input.value) input.value = lastExpr;
      customGroup.hidden = !isCustom;
      input.required = isCustom;
    };
    select.addEventListener("change", () => {
      sync();
      if (select.value === "custom") input.focus();
    });
    sync();
  });
}
})();
