// Hover and focus share one explanation. Escape suppresses it until a
// fresh visit to that judge, without moving focus off the board.
for (const judge of document.querySelectorAll(".judge")) {
  const show = () => judge.classList.remove("dismissed");
  judge.addEventListener("pointerenter", show);
  judge.addEventListener("focus", show);
  judge.addEventListener("click", show);
}

// The actions menu beside a result's Download. It is a <details>, so it opens and
// closes by itself; this closes it on a choice, a click elsewhere, or Escape.
const menu = document.querySelector("details.menu");
const handle = menu?.querySelector("summary");

document.addEventListener("click", (ev) => {
  if (!menu?.open || handle.contains(ev.target)) return;
  // Hiding the focused item would drop focus to the top of the page.
  if (menu.contains(document.activeElement)) handle.focus();
  menu.open = false;
});

document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  for (const judge of document.querySelectorAll(".judge:hover, .judge:focus")) {
    judge.classList.add("dismissed");
  }
  if (!menu?.open) return;
  menu.open = false;
  handle.focus();
});
