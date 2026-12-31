// Run with node tests/rocker-switch.browser.cjs after npm run css.
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ reducedMotion: "reduce" });
    const variants = [
      '<input type="checkbox" class="switch" aria-label="Switch">',
      '<label class="vlan-ip-switch-only"><input type="checkbox" class="remote-switch" aria-label="Remote"></label>',
      '<form><button type="button" class="switch sc-switch" role="switch" aria-checked="false" aria-label="Polling"></button></form>',
      '<label class="widget-toggle"><input type="checkbox" aria-label="Widget"></label>',
    ];
    const controls = 'input,button';
    for (const theme of ["light", "dark"]) {
      await page.setContent('<html data-kaya-theme="' + theme + '"><body>' +
        variants.join("") + '<input id="regular" type="checkbox" aria-label="Regular checkbox"></body></html>');
      await page.addStyleTag({ path: path.join(__dirname, "../app/static/css/kaya-ui.css") });
      const plain = await page.locator("#regular").evaluate(element => ({
        width: element.offsetWidth, appearance: getComputedStyle(element).appearance,
      }));
      assert.equal(plain.width, 16);
      assert.notEqual(plain.appearance, "none");

      for (const on of [false, true]) {
        for (const disabled of [false, true]) {
          const results = await page.locator(controls).evaluateAll((elements, state) =>
            elements.filter(element => element.id !== "regular").map(element => {
              element.disabled = state.disabled;
              if (element.tagName === "INPUT") element.checked = state.on;
              else element.setAttribute("aria-checked", String(state.on));
              const track = getComputedStyle(element);
              const thumb = getComputedStyle(element, "::before");
              const left = parseFloat(thumb.left) + (parseFloat(thumb.translate) || 0);
              return {
                width: element.offsetWidth, height: element.offsetHeight, left,
                right: element.offsetWidth - left - parseFloat(thumb.width),
                top: parseFloat(thumb.top), thumb: parseFloat(thumb.width),
                round: parseFloat(track.borderTopLeftRadius) >= element.offsetHeight / 2,
                background: track.backgroundColor, thumbColor: thumb.backgroundColor,
                cursor: track.cursor, opacity: Number(track.opacity),
                duration: thumb.transitionDuration,
              };
            }), { on, disabled });
          assert.equal(results.length, 4);
          for (const result of results) {
            assert.deepEqual([result.width, result.height, result.thumb], [42, 24, 18]);
            assert.deepEqual([result.left, result.right, result.top], [on ? 21 : 3, on ? 3 : 21, 3]);
            assert.equal(result.round, true);
            assert.equal(result.background === "rgb(246, 131, 48)", on);
            assert.equal(result.thumbColor, "rgb(255, 255, 255)");
            assert.equal(result.opacity < 1, disabled);
            assert.equal(result.cursor, disabled ? "not-allowed" : "pointer");
            assert.equal(result.duration, "0s");
          }
        }
      }

      const first = page.getByRole("checkbox", { name: "Switch", exact: true });
      await first.evaluate(element => { element.disabled = false; element.checked = false; });
      await page.keyboard.press("Tab");
      assert.equal(await first.evaluate(element => element.matches(":focus-visible")), true);
      assert.equal(await first.evaluate(element => getComputedStyle(element).outlineWidth), "2px");
      await page.keyboard.press("Space");
      assert.equal(await first.isChecked(), true);
    }
    console.log("Rocker switch regression checks passed in both themes");
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
