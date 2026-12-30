// Keep findings that lack displayed context, and lead with the highest-ranked
// regions that have it. Deferred archives replace both lists.
function rankFindings(panel) {
  if (!panel.hasAttribute("data-rank-findings")) return;
  const evidence = panel.querySelector("#evidence");
  const badges = panel.querySelector(".badges-slot");
  if (!badges || !evidence) return;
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

function announce(message) {
  const live = document.getElementById("a11y-live");
  if (live) live.textContent = message;
}

// Scope hydration to the panel that requested it. An archive can finish
// loading while detached, ready for the next switch back to Evidence.
async function preparePanel(panel, priority) {
  if (!panel.dataset.members) {
    rankFindings(panel);
    return;
  }
  const pending = panel.querySelector("#members-loading");
  try {
    const response = await fetch(panel.dataset.members, { priority });
    if (!response.ok) throw new Error("Member request failed");
    const members = await response.json();
    const evidence = panel.querySelector("#evidence");
    if (members.has_content) {
      evidence.innerHTML = members.content_html;
    } else {
      pending.remove();
      const empty = evidence.querySelector("#evidence-empty");
      if (empty) empty.hidden = false;
    }
    const badges = panel.querySelector(".badges-slot");
    if (badges && members.traits_html) badges.outerHTML = members.traits_html;
    rankFindings(panel);
    if (panel.isConnected) {
      announce(
        members.has_content ? "Evidence loaded." : "No additional evidence locations found."
      );
    }
  } catch {
    pending.className = "note";
    pending.textContent = "Additional evidence failed to load.";
  }
}

function viewKey(url) {
  return url.pathname + url.search;
}

function syncReleaseLinks(panel) {
  const drift = panel.dataset.view === "drift";
  for (const link of document.querySelectorAll(
    ".steps a, .release-files a.pill, .versions a.pill"
  )) {
    const url = new URL(link.href);
    if (url.origin !== location.origin || !/^\/[0-9a-f]{64}$/.test(url.pathname)) continue;
    if (drift) url.searchParams.set("tab", "drift");
    else url.searchParams.delete("tab");
    link.href = viewKey(url);
  }
  for (const wire of document.querySelectorAll(".versions .wire")) {
    if (wire.getAttribute("href") === panel.dataset.comparison)
      wire.setAttribute("aria-current", "true");
    else wire.removeAttribute("aria-current");
  }
}

function setupFileViews(nav, initialPanel) {
  const pagePath = location.pathname;
  const tabs = [...nav.querySelectorAll("a[data-view]")];
  const panels = new Map([[viewKey(location), initialPanel]]);
  const requests = new Map();
  let active = initialPanel;
  let transition = 0;

  function load(url, priority) {
    const key = viewKey(url);
    if (panels.has(key)) return Promise.resolve(panels.get(key));
    if (requests.has(key)) return requests.get(key);
    const request = fetch(`/file${pagePath}/view${url.search}`, {
      priority,
      mode: "same-origin",
      headers: { Accept: "text/html" },
    })
      .then(async (response) => {
        if (!response.ok) throw new Error("View request failed");
        const html = await response.text();
        const doc = new DOMParser().parseFromString(html, "text/html");
        const panel = doc.getElementById("file-view");
        const expected = url.searchParams.get("tab") === "drift" ? "drift" : "evidence";
        if (panel?.dataset.view !== expected) throw new Error("Unexpected file view");
        panel.remove();
        panels.set(key, panel);
        preparePanel(panel, priority);
        return panel;
      })
      .finally(() => requests.delete(key));
    requests.set(key, request);
    return request;
  }

  async function navigate(url, push) {
    const id = ++transition;
    const key = viewKey(url);
    try {
      if (!panels.has(key)) nav.setAttribute("aria-busy", "true");
      const panel = panels.get(key) || (await load(url, "auto"));
      if (id !== transition) return;
      if (push && key !== viewKey(location)) history.pushState(null, "", url);
      if (active === panel) return;
      active.replaceWith(panel);
      active = panel;
      for (const tab of tabs) {
        if (tab.dataset.view === panel.dataset.view) tab.setAttribute("aria-current", "page");
        else tab.removeAttribute("aria-current");
      }
      syncReleaseLinks(panel);
      announce(panel.dataset.view === "drift" ? "Drift view." : "Evidence view.");
    } catch {
      if (id === transition) location.assign(url);
    } finally {
      if (id === transition) nav.removeAttribute("aria-busy");
    }
  }

  function warm(tab) {
    if (tab.getAttribute("aria-current") === "page") return;
    load(new URL(tab.href), "low").catch(() => {
      // A click can retry a failed prefetch.
    });
  }

  for (const tab of tabs) {
    tab.addEventListener("click", (event) => {
      if (
        event.defaultPrevented ||
        event.button !== 0 ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      )
        return;
      event.preventDefault();
      navigate(new URL(tab.href), true);
    });
    tab.addEventListener("pointerenter", () => warm(tab));
    tab.addEventListener("focus", () => warm(tab));
  }
  window.addEventListener("popstate", () => {
    if (location.pathname === pagePath) navigate(new URL(location.href), false);
  });
  // Let the displayed page paint and its evidence/rates requests start first.
  if (!navigator.connection?.saveData && window.requestIdleCallback) {
    window.requestIdleCallback(() => {
      const other = tabs.find((tab) => !tab.hasAttribute("aria-current"));
      if (other) warm(other);
    });
  }
}

const initialView = document.getElementById("file-view");
if (initialView) {
  preparePanel(initialView, "auto");
  const viewNav = document.querySelector(".detail-tabs");
  if (viewNav) setupFileViews(viewNav, initialView);
}
