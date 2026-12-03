/* Kaya theme: light or dark, stored under "kaya.ui.theme".
   Loaded synchronously in <head> so the page never flashes the wrong theme.
   Earlier releases stored "command" (dark) or "light-ops" (light), and the
   Uptime wallboard used its own "kaya-theme" key; both are migrated here. */
(function () {
  var KEY = "kaya.ui.theme";
  var root = document.documentElement;

  function read(key) {
    try { return localStorage.getItem(key); } catch (_) { return null; }
  }
  function normalise(value) {
    if (value === "light" || value === "light-ops") return "light";
    if (value === "dark" || value === "command") return "dark";
    return null;
  }

  var theme = normalise(read(KEY)) || normalise(read("kaya-theme")) ||
    (read("homelab.theme") === "light" ? "light" : null) || "dark";

  function persist(value) {
    try {
      localStorage.setItem(KEY, value);
      localStorage.removeItem("kaya-theme");
      localStorage.removeItem("homelab.theme");
    } catch (_) {}
  }

  function syncControls() {
    var next = theme === "dark" ? "light" : "dark";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
    });
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "dark" ? "#0f1012" : "#ffffff");
  }

  function apply(value) {
    theme = normalise(value) || "dark";
    root.dataset.kayaTheme = theme;
    root.style.colorScheme = theme;
    persist(theme);
    syncControls();
    document.dispatchEvent(new CustomEvent("kaya:themechange", { detail: { theme: theme } }));
  }

  root.dataset.kayaTheme = theme;
  root.style.colorScheme = theme;
  persist(theme);

  window.KayaTheme = {
    get: function () { return theme; },
    set: apply,
    toggle: function () { apply(theme === "dark" ? "light" : "dark"); },
  };

  document.addEventListener("click", function (event) {
    if (event.target.closest && event.target.closest("[data-theme-toggle]")) window.KayaTheme.toggle();
  });
  document.addEventListener("DOMContentLoaded", syncControls);
})();
