// Follow a queued or running network scan, then reload once to show its results. Without JavaScript, refresh the page.
(function () {
  document.querySelector("[data-scan-delete]")?.addEventListener("click", (event) => {
    const count = document.querySelectorAll(".row-select:checked").length;
    if (count && !window.confirm(`Delete ${count === 1 ? "this scan result" : `these ${count} scan results`}? Your managed records won't change.`)) event.preventDefault();
  });

  const box = document.querySelector("[data-scan-progress]");
  if (!box || !box.dataset.active) return;
  const POLL_MS = 2000;
  const MAX_WAIT_MS = 15000;
  const bar = box.querySelector("[data-scan-bar]");
  let wait = POLL_MS;

  async function poll() {
    try {
      const response = await fetch("/networking/vlan-ip-manager/network-scan/status", { headers: { Accept: "application/json" }, redirect: "error" });
      if (!response.ok) throw new Error("status");
      const { active } = await response.json();
      if (!active || String(active.id) !== box.dataset.active) {
        window.location.assign(`/networking/vlan-ip-manager/network-scan?vlan_id=${encodeURIComponent(box.dataset.vlanId)}`);
        return;
      }
      box.querySelector("[data-scan-title]").textContent = `${active.vlan}: ${active.title}`;
      box.querySelector("[data-scan-detail]").textContent = active.detail;
      bar.classList.toggle("is-measured", Boolean(active.total));
      bar.firstElementChild.style.width = active.total ? `${Math.min(100, (100 * active.done) / active.total)}%` : "";
      wait = POLL_MS;
    } catch {
      wait = Math.min(MAX_WAIT_MS, wait * 2);
      box.querySelector("[data-scan-detail]").textContent = "Kaya isn't answering. Trying again.";
    }
    setTimeout(poll, wait);
  }
  setTimeout(poll, POLL_MS);
})();
