import { closeMobileNavigation } from "/js/modal.js";
import { state } from "/js/state.js";

let refreshAllHandler = async () => {};

export function registerRefreshAll(fn) {
  refreshAllHandler = fn;
}

export function refreshAll() {
  return refreshAllHandler();
}

export function switchView(name) {
  state.activeView = name;
  document.querySelectorAll(".view").forEach((v) => {
    v.style.display = "none";
  });
  const target = document.getElementById(`view-${name}`);
  if (target) target.style.display = "block";
  document.querySelectorAll(".nav-item").forEach((b) => {
    const active = b.dataset.view === name;
    b.classList.toggle("active", active);
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  closeMobileNavigation();
}
