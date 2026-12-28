import { showError } from "/js/api.js";
import { withButtonLoading } from "/js/dom.js";
import { modalStack } from "/js/state.js";

const closeHooks = new Map();
const closeGuards = new Map();
let pendingConfirmCallback = null;
let keydownRegistered = false;

export function registerModalCloseHook(id, fn) {
  closeHooks.set(id, fn);
}

export function registerModalCloseGuard(id, fn) {
  closeGuards.set(id, fn);
}

function syncAppShellInert() {
  const appShell = document.getElementById("appShell");
  if (!appShell) return;
  appShell.inert = modalStack.length > 0;
}

export function toggleMobileNavigation() {
  const sidebar = document.getElementById("adminSidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const toggle = document.getElementById("mobileNavToggle");
  if (!sidebar || !toggle) return;
  const open = sidebar.classList.toggle("open");
  backdrop?.classList.toggle("open", open);
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
}

export function closeMobileNavigation() {
  const sidebar = document.getElementById("adminSidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const toggle = document.getElementById("mobileNavToggle");
  sidebar?.classList.remove("open");
  backdrop?.classList.remove("open");
  toggle?.setAttribute("aria-expanded", "false");
}

function handleDocumentKeydown(event) {
  if (modalStack.length > 0) {
    const top = modalStack[modalStack.length - 1];
    const backdrop = document.getElementById(top.id);
    if (!backdrop || !backdrop.classList.contains("open")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeModal(top.id);
      return;
    }
    if (event.key !== "Tab") return;
    const modal = backdrop.querySelector(".modal");
    if (!modal) return;
    const focusable = Array.from(modal.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
    )).filter((element) => element.offsetParent !== null);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
    return;
  }

  if (event.key === "Escape") {
    const sidebar = document.getElementById("adminSidebar");
    if (sidebar?.classList.contains("open")) {
      event.preventDefault();
      closeMobileNavigation();
      document.getElementById("mobileNavToggle")?.focus?.();
    }
  }
}

export function ensureModalKeydownListener() {
  if (keydownRegistered) return;
  keydownRegistered = true;
  document.addEventListener("keydown", handleDocumentKeydown);
}

export function openModal(id) {
  ensureModalKeydownListener();
  const backdrop = document.getElementById(id);
  if (!backdrop) return;

  const existingIdx = modalStack.findIndex((entry) => entry.id === id);
  const opener = existingIdx >= 0 ? modalStack[existingIdx].opener : document.activeElement;
  if (existingIdx >= 0) {
    modalStack.splice(existingIdx, 1);
  }
  modalStack.push({ id, opener });

  backdrop.classList.add("open");
  backdrop.setAttribute("role", "presentation");
  const modal = backdrop.querySelector(".modal");
  if (modal) {
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    const heading = modal.querySelector("h3");
    if (heading) {
      if (!heading.id) heading.id = `${id}Title`;
      modal.setAttribute("aria-labelledby", heading.id);
    }
  }

  backdrop.querySelectorAll("label").forEach((label) => {
    if (label.htmlFor) return;
    const control = label.nextElementSibling;
    const nestedControl = label.parentElement?.querySelector("input, select, textarea");
    const target = control && /^(INPUT|SELECT|TEXTAREA)$/.test(control.tagName)
      ? control
      : nestedControl;
    if (target?.id) {
      label.htmlFor = target.id;
    }
  });

  syncAppShellInert();

  if (typeof requestAnimationFrame === "function") {
    requestAnimationFrame(() => {
      const initial = modal?.querySelector(
        '[autofocus], input:not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled])',
      );
      initial?.focus?.();
    });
  }
}

export function closeModal(id) {
  const backdrop = document.getElementById(id);
  if (!backdrop) return false;
  const guard = closeGuards.get(id);
  if (guard && guard() === false) return false;
  backdrop.classList.remove("open");

  const hook = closeHooks.get(id);
  if (hook) hook();

  if (id === "confirmActionModal") {
    pendingConfirmCallback = null;
  }

  const idx = modalStack.findIndex((entry) => entry.id === id);
  let opener = null;
  if (idx >= 0) {
    opener = modalStack[idx].opener;
    modalStack.splice(idx, 1);
  }
  syncAppShellInert();

  if (opener && typeof opener.focus === "function") {
    opener.focus();
  }
  return true;
}

export function confirmDestructiveAction({
  title = "Confirm Action",
  message = "Are you sure you want to continue?",
  confirmLabel = "Confirm",
  onConfirm,
}) {
  const titleEl = document.getElementById("confirmActionTitle");
  const msgEl = document.getElementById("confirmActionMessage");
  const confirmBtn = document.getElementById("confirmActionConfirmBtn");
  if (titleEl) titleEl.textContent = title;
  if (msgEl) msgEl.textContent = message;
  if (confirmBtn) {
    confirmBtn.textContent = confirmLabel;
    confirmBtn.disabled = false;
    confirmBtn.removeAttribute?.("aria-busy");
  }
  pendingConfirmCallback = onConfirm;
  openModal("confirmActionModal");
}

export async function runConfirmedAction() {
  const fn = pendingConfirmCallback;
  const confirmBtn = document.getElementById("confirmActionConfirmBtn");
  if (!fn) {
    closeModal("confirmActionModal");
    return;
  }
  await withButtonLoading(confirmBtn, async () => {
    try {
      await fn();
      closeModal("confirmActionModal");
    } catch (err) {
      showError(err);
    }
  }, "Working...");
}
