(() => {
  const body = document.querySelector(".about-inventory tbody");
  const controls = document.querySelector("[data-about-pages]");
  const [previous, next] = controls.querySelectorAll("button");
  const size = 30;
  let page = 0;
  function show() {
    const rows = Array.from(body.rows).filter(row => !row.hidden);
    controls.hidden = body.rows.length <= size;
    previous.disabled = page === 0;
    next.disabled = (page + 1) * size >= rows.length;
    rows.forEach((row, i) => row.classList.toggle("about-offpage", Math.floor(i / size) !== page));
    controls.querySelector("span").textContent = rows.length
      ? `${page * size + 1}–${Math.min(rows.length, (page + 1) * size)} of ${rows.length}`
      : "No matches";
  }
  function move(delta) {
    page += delta;
    show();
    document.querySelector(".about-inventory").scrollIntoView({block: "start"});
  }
  previous.onclick = () => move(-1);
  next.onclick = () => move(1);
  new MutationObserver(() => { page = 0; show(); }).observe(body, {
    childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"],
  });
  show();
})();
