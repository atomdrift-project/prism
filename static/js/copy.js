// Copy buttons: data-copy names the element whose text goes to the clipboard.

async function copy(button) {
  const live = document.getElementById("a11y-live");
  const label = button.textContent;
  try {
    await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
    button.classList.add("is-done");
    button.textContent = "Copied";
    live.textContent = "Copied.";
  } catch {
    button.textContent = "Copy failed";
    live.textContent = "Copy failed. Select the text instead.";
  }
  button.disabled = true;
  setTimeout(() => {
    button.classList.remove("is-done");
    button.textContent = label;
    button.disabled = false;
  }, 1500);
}

// The Drift tab can arrive after the page has loaded.
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (button) copy(button);
});
