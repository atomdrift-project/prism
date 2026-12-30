const versions = document.querySelector(".versions");
const activeRelease = versions.querySelector(".pill[aria-current]");
function centerRelease() {
  const rect = activeRelease.getBoundingClientRect();
  const frame = versions.getBoundingClientRect();
  versions.scrollLeft += rect.left - frame.left + (rect.width - frame.width) / 2;
}
new ResizeObserver(centerRelease).observe(versions);
document.fonts.ready.then(centerRelease);

const detailsToggle = document.querySelector(".file-toggle");
const fileInfo = document.getElementById("file-info");
function showDetails(visible) {
  fileInfo.hidden = !visible;
  detailsToggle.setAttribute("aria-expanded", String(visible));
}
showDetails(false);
detailsToggle.hidden = false;
detailsToggle.addEventListener("click", () => showDetails(fileInfo.hidden));

function showRates(rates) {
  for (const wire of versions.querySelectorAll(".wire")) {
    const match = rates.find(
      (pair) =>
        pair.from === wire.previousElementSibling.dataset.sha &&
        pair.to === wire.nextElementSibling.dataset.sha
    );
    if (!match) continue;
    const path = wire.querySelector("path");
    path.removeAttribute("stroke-dasharray");
    path.setAttribute("stroke-width", String(1.15 + 5.25 * Math.sqrt(match.rate)));
    const percent = match.rate * 100;
    const label = percent > 0 && percent < 0.1 ? "<0.1%" : `≈${percent.toFixed(1)}%`;
    const change = `${label} weighted behavior change`;
    wire.title =
      wire.title.replace("Behavior change unavailable", change) +
      (match.differentRules ? " · Different rule versions" : "");
    wire.setAttribute("aria-label", `Compare ${wire.title}`);
    if (wire.hasAttribute("aria-current")) {
      const rate = document.createElement("p");
      rate.className = "drift-rate";
      rate.textContent = change;
      rate.title =
        "Each behavior family counts once per package. Highest severity wins, then confidence.";
      document.getElementById("drift-heading")?.after(rate);
    }
  }
}

if (versions.dataset.estimates) {
  showRates(JSON.parse(versions.dataset.estimates));
} else {
  fetch(versions.dataset.rates, { priority: "low" })
    .then((response) => (response.ok ? response.json() : []))
    .then(showRates)
    .catch(() => {
      // The dashed connectors and their comparison links work without rates.
    });
}

// Keep findings with no displayed context, and put the highest-ranked
// findings that do have context first. Deferred archives replace both lists.
function groupFindings() {
  const evidence = document.getElementById("evidence");
  const badges = document.querySelector(".badges-slot");
  if (!badges || !evidence || document.getElementById("members-loading")) return;
  const regions = Array.from(evidence.querySelectorAll(".region"));
  const ranked = [];
  for (const badge of badges.querySelectorAll(".badge")) {
    const region = regions.find(
      (item) => item.querySelector(".region-title")?.textContent.trim() === badge.textContent.trim()
    );
    if (!region) continue;
    ranked.push(region);
    badge.remove();
  }
  evidence.prepend(...ranked);
  if (!badges.querySelector(".badge")) badges.remove();
}
groupFindings();
document.addEventListener("evidence-loaded", groupFindings);
