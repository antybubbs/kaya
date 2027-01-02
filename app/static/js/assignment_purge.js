// "Purge now" uses, and names in its confirmation, the period that is selected in the card.
(() => {
  const select = document.querySelector("[data-assignment-purge-days]");
  const form = document.getElementById("assignment-purge-form");
  if (!select || !form) return;
  const update = () => {
    form.elements.retention_days.value = select.value;
    form.dataset.confirmAction = `Remove network assignment history older than ${select.value} days? Current assignments, managed IP records, assets, Network Traffic usage and audit logs will not be affected.`;
  };
  select.addEventListener("change", update);
  window.addEventListener("pageshow", update);
  update();
})();
