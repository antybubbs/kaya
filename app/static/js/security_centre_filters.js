// Apply a filter as soon as it changes, then put keyboard focus back on it after the reload.
// Without JavaScript the same forms work through their Apply buttons.
(function () {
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
})();
