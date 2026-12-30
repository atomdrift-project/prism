const versions = document.querySelector(".versions");
const activeRelease = versions.querySelector(".pill[aria-current]");
function indicateOverflow() {
  versions.classList.toggle("more-left", versions.scrollLeft > 1);
  versions.classList.toggle(
    "more-right",
    versions.scrollLeft + versions.clientWidth < versions.scrollWidth - 1
  );
}

function centerRelease() {
  const pair = versions.querySelector(".wire[aria-current]");
  const target = pair || activeRelease;
  if (target) {
    const rect = target.getBoundingClientRect();
    const frame = versions.getBoundingClientRect();
    versions.scrollLeft += rect.left - frame.left + (rect.width - frame.width) / 2;
  }
  indicateOverflow();
}
versions.addEventListener("scroll", indicateOverflow, { passive: true });
new ResizeObserver(centerRelease).observe(versions);
document.fonts.ready.then(centerRelease);

// A clipped percentage can read as a different number. Keep the arrow
// visible as a scroll cue until its complete measurement fits.
const visibility = new IntersectionObserver(
  (entries) => {
    for (const entry of entries) {
      entry.target.classList.toggle("partial", entry.intersectionRatio < 0.99);
    }
  },
  { root: versions, threshold: 0.99 }
);
for (const wire of versions.querySelectorAll(".wire.detailed")) visibility.observe(wire);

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
    if (!match) {
      wire.title += " · Comparison metrics unavailable";
      wire.setAttribute("aria-label", `Compare ${wire.title}`);
      continue;
    }
    const detailed = wire.classList.contains("detailed");
    const info = [wire.title];
    if (match.elapsed) {
      info.push(`${match.elapsed} between releases`);
      if (detailed) wire.querySelector(".elapsed").textContent = match.elapsed;
    }
    if (match.unavailable) info.push("Behavior data unavailable");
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
      if (detailed) signal(wire.querySelector(".risk"), "ML risk", label);
    }
    const visible = wire.textContent.trim().replace(/\s+/g, " ");
    wire.setAttribute("aria-label", [visible, `Compare ${info[0]}`].filter(Boolean).join(" · "));
    if (info.length > 1) wire.setAttribute("aria-description", info.slice(1).join(" · "));
    wire.title = info.join(" · ");
  }
  versions.classList.add("measured");
  centerRelease();
}

if (versions.dataset.estimates) {
  showRates(JSON.parse(versions.dataset.estimates));
} else {
  fetch(versions.dataset.rates, { priority: "low" })
    .then((response) => (response.ok ? response.json() : []))
    .catch(() => [])
    .then(showRates);
}
