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

  // Arrow keys move between tabs. Each tab is a link, so Enter opens it.
  document.querySelectorAll("[role=tablist]").forEach((list) => {
    const tabs = Array.from(list.querySelectorAll("[role=tab]"));
    list.addEventListener("keydown", (event) => {
      const index = tabs.indexOf(document.activeElement);
      const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (index < 0 || next === undefined) return;
      event.preventDefault();
      tabs[(next + tabs.length) % tabs.length].focus();
    });
  });

  // Show that a connection test is under way: it can take up to half a minute.
  document.querySelectorAll("button[data-busy-label]").forEach((button) => {
    const label = button.querySelector("span");
    const idle = label.textContent;
    button.form.addEventListener("submit", () => {
      button.disabled = true;
      label.textContent = button.dataset.busyLabel;
    });
    window.addEventListener("pageshow", () => {
      button.disabled = false;
      label.textContent = idle;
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

  // Copy a command shown on the page. Kaya never runs it: the text is only put on the clipboard.
  document.querySelectorAll("[data-copy-command]").forEach((button) => {
    const code = button.closest("[data-command]")?.querySelector("code");
    const label = button.querySelector("[data-copy-label]");
    if (!code || !label) return;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        label.textContent = "Copied";
      } catch {
        // Without clipboard access, select the text so it can be copied by hand.
        const range = document.createRange();
        range.selectNodeContents(code);
        window.getSelection().removeAllRanges();
        window.getSelection().addRange(range);
        label.textContent = "Selected";
      }
      setTimeout(() => { label.textContent = "Copy"; }, 2000);
    });
  });
})();
