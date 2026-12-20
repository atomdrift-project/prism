// The rail's PURL is a link that is also there to copy. Letting go of a drag
// over a link counts as a click, so a press that moved selects and goes nowhere.

for (const link of document.querySelectorAll("a.whole")) {
  let x = 0;
  let y = 0;
  link.addEventListener("pointerdown", (ev) => {
    x = ev.clientX;
    y = ev.clientY;
  });
  link.addEventListener("click", (ev) => {
    // A key press reports no detail and no position: it always opens the link.
    if (ev.detail > 0 && Math.hypot(ev.clientX - x, ev.clientY - y) > 4) ev.preventDefault();
  });
}
