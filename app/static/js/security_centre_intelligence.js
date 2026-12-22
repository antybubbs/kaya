// Follow background intelligence updates. Without JavaScript, the same information appears on each page load.
(function () {
  const summary = document.querySelector("[data-intelligence-progress]");
  const settings = document.querySelector("[data-intelligence-status]");
  const url = settings?.dataset.intelligenceStatus || summary?.dataset.intelligenceProgress;
  if (!url) return;
  const POLL_MS = 4000;
  const IDLE_MS = 30000;
  const MAX_WAIT_MS = 60000;
  let timer = null;
  let wait = POLL_MS;
  let wasActive = Boolean(summary && !summary.hidden) || Boolean(settings?.querySelector("[data-feed-progress]:not([hidden])"));

  const size = (bytes) => (bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : bytes > 0 && bytes < 1e6 ? "under 1 MB" : `${Math.round(bytes / 1e6)} MB`);
  function amount(feed) {
    if (feed.done === null) return "";
    const show = feed.is_bytes ? size : (value) => value.toLocaleString("en-GB");
    return feed.total ? `${show(feed.done)} of ${show(feed.total)}` : show(feed.done);
  }
  function bar(root, feed) {
    const element = root.querySelector("[data-progress-bar]");
    const measured = Boolean(feed && feed.total);
    element.classList.toggle("is-measured", measured);
    element.firstElementChild.style.width = measured ? `${Math.min(100, (100 * feed.done) / feed.total)}%` : "";
  }

  function showSummary(feeds) {
    const active = feeds.find((feed) => feed.state === "running");
    const queued = feeds.some((feed) => feed.state === "queued");
    summary.hidden = !active && !queued;
    if (summary.hidden) return;
    summary.querySelector("[data-progress-title]").textContent = active ? `${active.label}: ${active.phase.toLowerCase()}` : "An update is queued";
    summary.querySelector("[data-progress-detail]").textContent = active
      ? [amount(active), `started ${active.started}`].filter(Boolean).join(", ").replace(/^./, (letter) => letter.toUpperCase()) + "."
      : "It normally starts within a few seconds.";
    bar(summary, active);
  }

  function showSettings(feeds) {
    feeds.forEach((feed) => {
      const row = settings.querySelector(`[data-feed="${feed.key}"]`);
      if (!row) return;
      const running = feed.state === "running";
      row.querySelector("[data-feed-progress]").hidden = !running;
      row.querySelector("[data-progress-detail]").textContent = running ? [feed.phase, amount(feed)].filter(Boolean).join(": ") : "";
      bar(row, running ? feed : null);
      row.querySelector("[data-feed-missing]").hidden = !feed.worker_missing;
      const chip = row.querySelector("[data-feed-chip] .chip");
      if (chip && chip.textContent.trim() !== feed.state_label) {
        // The page's own chips hold the right icon and colour after a refresh; until then, plain text is enough.
        chip.className = `chip ${running ? "chip-accent" : feed.state === "current" ? "chip-good" : feed.state === "failing" ? "chip-bad" : "chip-muted"}`;
        chip.textContent = feed.state_label;
      }
      const button = row.querySelector("[data-feed-update]");
      if (running || feed.state === "queued") {
        button.disabled = true;
        row.dataset.updating = "true";
      } else if (row.dataset.updating || (feed.state === "current" && row.dataset.state && row.dataset.state !== "current")) {
        // It finished between two checks, or while it was waiting: the page's own text describes the earlier state.
        delete row.dataset.updating;
        button.disabled = false;
        if (feed.state === "current") row.querySelector("[data-feed-detail]").textContent = "Updated just now. Refresh this page for details.";
      }
      row.dataset.state = feed.state;
      const error = row.querySelector("[data-feed-error]");
      if (feed.error && error.hidden) error.textContent = `${feed.error}. Kaya will retry by itself.`;
      error.hidden = !feed.error;
    });
  }

  function schedule(delay) {
    window.clearTimeout(timer);
    timer = document.hidden ? null : window.setTimeout(poll, delay);
  }

  async function poll() {
    try {
      const response = await fetch(url, { headers: { Accept: "application/json" }, redirect: "manual" });
      // Signed out, or no longer allowed: stop asking.
      if (response.type === "opaqueredirect" || (response.status >= 400 && response.status < 500)) return;
      if (!response.ok) throw new Error("unavailable");
      const feeds = (await response.json()).feeds;
      if (summary) showSummary(feeds);
      if (settings) showSettings(feeds);
      const active = feeds.some((feed) => ["running", "queued"].includes(feed.state));
      const expected = active || feeds.some((feed) => feed.state === "waiting");
      if (wasActive && !active && summary) {
        summary.hidden = false;
        summary.querySelector("[data-progress-title]").textContent = "The update has finished";
        summary.querySelector("[data-progress-detail]").textContent = "Refresh this page to see the new results.";
        bar(summary, null);
        summary.querySelector("svg")?.remove();
        summary.querySelector("[data-progress-bar]").hidden = true;
        return;
      }
      wasActive = active;
      wait = POLL_MS;
      schedule(expected ? POLL_MS : IDLE_MS);
    } catch {
      wait = Math.min(MAX_WAIT_MS, wait * 2);
      schedule(wait);
    }
  }

  document.addEventListener("visibilitychange", () => (document.hidden ? window.clearTimeout(timer) : schedule(500)));
  schedule(wasActive ? POLL_MS : settings ? POLL_MS : IDLE_MS);
})();
