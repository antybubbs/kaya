// Follow a queued or running synchronisation. Without JavaScript the same messages appear on each page load.
(function () {
  const pill = document.querySelector("[data-sync-pill]");
  if (!pill) return;
  const POLL_MS = 3000;
  const MAX_WAIT_MS = 15000;
  const storageKey = "kaya.security-centre.sync";
  const live = JSON.parse(pill.dataset.syncLive);
  const known = new Map(live.integrations.map((item) => [String(item.id), item]));
  const isActive = (item) => item.state === "queued" || item.state === "running";
  let timer = null;
  let wait = POLL_MS;
  let stopped = false;

  // Syncs this tab has seen start, with the previous finish time, so a result is announced once,
  // on whichever Security Centre page is open by then.
  let watched = {};
  try { watched = JSON.parse(sessionStorage.getItem(storageKey) || "{}"); } catch { /* storage is optional */ }
  const remember = () => { try { sessionStorage.setItem(storageKey, JSON.stringify(watched)); } catch { /* optional */ } };

  function toast(kind, title, text, refresh) {
    let stack = document.querySelector(".sc-toasts");
    if (!stack) {
      stack = document.createElement("div");
      stack.className = "sc-toasts";
      stack.setAttribute("role", "status");
      document.body.append(stack);
    }
    const note = document.querySelector("template[data-sync-toast]").content.firstElementChild.cloneNode(true);
    note.querySelectorAll("[data-toast-icon]").forEach((mark) => { if (mark.dataset.toastIcon !== kind) mark.remove(); });
    note.querySelector("[data-toast-title]").textContent = title;
    note.querySelector("[data-toast-text]").textContent = text;
    const link = note.querySelector("[data-toast-refresh]");
    if (refresh) link.href = window.location.href;
    else link.remove();
    note.querySelector("[data-toast-close]").addEventListener("click", () => note.remove());
    stack.append(note);
  }

  function announce(item) {
    const name = known.get(String(item.id))?.name || "PatchMon";
    if (item.state === "succeeded") toast("good", `${name} synchronised`, "New evidence is ready.", true);
    else if (item.state === "failed") toast("bad", `${name}: synchronisation failed`, `${item.error_summary}. Previous evidence is kept.`, true);
    else if (item.state === "cancelled") toast("neutral", name, item.error_summary, true);
  }

  function started(value) {
    const minutes = Math.max(0, Math.floor((Date.now() - Date.parse(value)) / 60000));
    return minutes < 1 ? "just now" : `${minutes} min ago`;
  }

  function show(container, key) {
    container.querySelectorAll("[data-sync-when]").forEach((part) => { part.hidden = part.dataset.syncWhen !== key; });
  }

  function render(items) {
    const active = items.filter(isActive);
    pill.hidden = !active.length;
    pill.querySelector("[data-sync-pill-label]").textContent =
      active.some((item) => item.state === "running") ? "Synchronising" : "Sync queued";
    items.forEach((item) => {
      document.querySelectorAll(`[data-sync-button="${item.id}"]`).forEach((button) => {
        button.disabled = isActive(item);
        show(button, isActive(item) ? item.state : "idle");
      });
      const panel = document.querySelector(`[data-sync-panel="${item.id}"]`);
      if (!panel) return;
      show(panel, item.state === "queued" && item.error_code ? "waiting" : item.state);
      if (item.state !== "running") return;
      const measured = item.phase === "packages";
      panel.querySelector("[data-sync-phase]").textContent =
        (live.phases[item.phase] || "Synchronising") + (measured ? ` · ${item.processed} of ${item.total} hosts` : "");
      panel.querySelector("[data-sync-started]").textContent = started(item.started_at);
      const bar = panel.querySelector("[data-sync-bar]");
      bar.classList.toggle("is-measured", measured);
      bar.firstElementChild.style.width = measured ? `${(100 * item.processed) / item.total}%` : "";
      const values = { role: "progressbar", "aria-label": "Hosts read", "aria-valuemin": 0, "aria-valuenow": item.processed, "aria-valuemax": item.total };
      Object.entries(values).forEach(([name, value]) => (measured ? bar.setAttribute(name, value) : bar.removeAttribute(name)));
    });
  }

  function update(items) {
    items.forEach((item) => {
      const id = String(item.id);
      if (isActive(item)) {
        if (!(id in watched)) watched[id] = known.get(id)?.last_finished_at || "";
      } else if (id in watched) {
        if ((item.finished_at || "") !== watched[id]) {
          document.querySelector("[data-sync-message]")?.remove();
          announce(item);
        }
        delete watched[id];
      }
    });
    remember();
    render(items);
    if (items.some(isActive)) schedule();
  }

  function schedule() {
    window.clearTimeout(timer);
    timer = null;
    if (!stopped && !document.hidden) timer = window.setTimeout(poll, wait);
  }

  function stop() {
    stopped = true;
    watched = {};
    remember();
    pill.hidden = true;
    toast("neutral", "Synchronisation status is unavailable", "Security Centre may have been paused, or you may have been signed out.", true);
  }

  async function poll() {
    timer = null;
    let items;
    try {
      const response = await fetch("/security-centre/sync-status", { headers: { Accept: "application/json" }, redirect: "manual" });
      if (response.type === "opaqueredirect" || (response.status >= 400 && response.status < 500)) return stop();
      if (!response.ok) throw new Error("unavailable");
      items = (await response.json()).integrations;
    } catch {
      wait = Math.min(MAX_WAIT_MS, wait * 2);
      return schedule();
    }
    wait = POLL_MS;
    return update(items);
  }

  document.addEventListener("visibilitychange", () => {
    window.clearTimeout(timer);
    timer = null;
    if (!document.hidden && !stopped && Object.keys(watched).length) poll();
  });
  document.querySelectorAll("[data-sync-button]").forEach((button) => {
    button.form.addEventListener("submit", () => {
      const id = button.dataset.syncButton;
      watched[id] = known.get(id)?.last_finished_at || "";
      remember();
    });
  });
  // The outcome of a click is shown once: refreshing must not repeat it.
  const address = new URL(window.location.href);
  if (address.searchParams.has("sync")) {
    address.searchParams.delete("sync");
    window.history.replaceState(null, "", address);
  }
  update(live.integrations);
})();
