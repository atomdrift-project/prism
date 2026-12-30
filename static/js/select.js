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

const copySHA = document.querySelector(".copy-sha");
if (copySHA) {
  copySHA.hidden = false;
  const hash = copySHA.previousElementSibling;
  const feedback = copySHA.nextElementSibling;
  let timer;
  copySHA.addEventListener("click", async () => {
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(hash.textContent);
      feedback.textContent = "Copied";
    } catch {
      window.getSelection().selectAllChildren(hash);
      feedback.textContent = "Hash selected";
    }
    timer = setTimeout(() => {
      feedback.textContent = "";
    }, 1500);
  });
}
