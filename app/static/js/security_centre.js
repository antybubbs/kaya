// Small conveniences for Security Centre pages. Everything here also works without JavaScript:
// filters have Apply buttons, and host names are ordinary links.
(function () {
  // Apply a filter as soon as it changes, then put keyboard focus back on it after the reload.
  const focusKey = "kaya.security-centre.filter-focus";
  let previous = null;
  try {
    previous = sessionStorage.getItem(focusKey);
    sessionStorage.removeItem(focusKey);
  } catch { /* storage is optional */ }
  document.querySelectorAll("[data-auto-submit]").forEach((control) => {
    if (previous && control.id === previous) control.focus({ preventScroll: true });
    control.addEventListener("change", () => {
      try { sessionStorage.setItem(focusKey, control.id); } catch { /* storage is optional */ }
      control.form.requestSubmit();
    });
  });

  // Open a host from anywhere on its row, leaving links, controls and text selection alone.
  document.querySelectorAll("tr[data-row-link]").forEach((row) => {
    const link = row.querySelector("a.sc-host-link");
    if (!link) return;
    row.classList.add("is-clickable");
    row.addEventListener("click", (event) => {
      if (event.defaultPrevented || event.target.closest("a, button, input, select, textarea, label, summary")) return;
      if (String(window.getSelection())) return;
      if (event.ctrlKey || event.metaKey || event.shiftKey) window.open(link.href, "_blank", "noopener");
      else window.location.assign(link.href);
    });
  });
})();
