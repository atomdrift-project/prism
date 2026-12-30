const versions = document.querySelector(".versions");
const activeRelease = versions.querySelector(".pill[aria-current]");
function centerRelease() {
  const rect = activeRelease.getBoundingClientRect();
  const frame = versions.getBoundingClientRect();
  versions.scrollLeft += rect.left - frame.left + (rect.width - frame.width) / 2;
}
new ResizeObserver(centerRelease).observe(versions);
document.fonts.ready.then(centerRelease);

function signal(element, label, value) {
  const number = document.createElement("b");
  number.textContent = value;
  element.replaceChildren(`${label} `, number);
}

function showRates(rates) {
  for (const wire of versions.querySelectorAll(".wire")) {
    const match = rates.find(
      (pair) =>
        pair.from === wire.previousElementSibling.dataset.sha &&
        pair.to === wire.nextElementSibling.dataset.sha
    );
    if (!match) continue;
    const detailed = wire.classList.contains("detailed");
    const info = [wire.title];
    if (match.elapsed) {
      info.push(`${match.elapsed} between releases`);
      if (detailed) wire.querySelector(".elapsed").textContent = match.elapsed;
    }
    if (!match.unavailable && Number.isFinite(match.rate)) {
      // Keep small changes visible without changing the spacing of releases.
      // The weight is the magnitude of the change, independent of ML risk.
      const weight = Math.sqrt(Math.min(1, Math.max(0, match.rate)));
      wire.style.setProperty("--stroke", `${1 + 4 * weight}px`);
      const percent = match.rate * 100;
      const label = percent > 0 && percent < 0.1 ? "<0.1%" : `${Number(percent.toFixed(1))}%`;
      const behavior = (match.direction || "") + label;
      info.push(
        `Weighted behavior change ${behavior}`,
        "Direction follows net trait family weight"
      );
      if (match.differentRules) info.push("Different rule versions");
      if (detailed) {
        const delta = wire.querySelector(".behavior");
        delta.dataset.direction = match.direction || "";
        signal(delta, "Behaviors", behavior);
      }
    }
    if (Number.isFinite(match.risk) && match.risk !== 0) {
      const percent = Math.abs(match.risk) * 100;
      const direction = match.risk > 0 ? "↑" : "↓";
      const label = `${direction + (percent > 9999 ? ">9999" : Number(percent.toFixed(1)))}%`;
      info.push(`Relative change in package ML probability ${direction}${percent.toFixed(1)}%`);
      wire.classList.add(match.risk > 0 ? "rise" : "fall");
      if (detailed) signal(wire.querySelector(".risk"), "Risk", label);
    }
    wire.title = info.join(" · ");
    wire.setAttribute("aria-label", `Compare ${wire.title}`);
  }
}

if (versions.dataset.estimates) {
  showRates(JSON.parse(versions.dataset.estimates));
} else {
  fetch(versions.dataset.rates, { priority: "low" })
    .then((response) => (response.ok ? response.json() : []))
    .then(showRates)
    .catch(() => {
      // Comparison links still work without optional measurements.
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
