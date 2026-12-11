// Rescan button — POSTs to /file/<sha>/refresh with a CSRF token, shows
// inline feedback, and (on success) waits for the worker to finish before
// reloading the page so the user sees fresh results without manual refresh.
// The button is rendered only when the last analysis is older than
// refreshCooldown; abuse is bounded server-side by CSRF, a global token
// bucket, and a per-SHA cooldown.
//
// On a hostile page with false-positive reports configured, the server also
// renders #appeal-dialog, and the button asks first: "Yes, False Positive"
// POSTs to /file/<sha>/appeal, shows the outcome beside the button, then
// rescans; "No, just rescan" rescans; Escape or the close button does
// nothing.

// Mirror status updates into the page-level live region so screen readers
// hear "Queuing…" / "Queued" / "Failed" without having to refocus the
// button. The button's own aria-label stays stable as the action name.
const liveEl = document.getElementById("a11y-live");
function announce(msg) {
  if (!liveEl) return;
  liveEl.textContent = "";
  requestAnimationFrame(() => {
    liveEl.textContent = msg;
  });
}

// How long a reload waits after its announcement; appeal() lengthens it so
// the report's outcome stays readable.
let reloadDelay = 300;

// Subscribe to /file/<sha>/wait — the same SSE channel the pending page
// uses while a worker is analyzing for the first time. We pass the pre-
// rescan analyzed_at timestamp as ?after=<unix-ms>; the server only
// fires `ready` once AnalyzedAt is strictly newer than that snapshot,
// so a stale "already analyzed once" state can't trigger an instant
// reload. Falls back to polling /status if EventSource isn't usable.
function watchForCompletion(sha, after, btn) {
  const qs = after ? `?after=${encodeURIComponent(after)}` : "";
  const url = `/file/${encodeURIComponent(sha)}/wait${qs}`;
  const onReady = () => {
    btn.textContent = "↻ reloading…";
    announce("Rescan complete. Reloading.");
    // Small delay so the SR announcement and the "reloading…" label are
    // perceivable before the navigation throws everything away.
    setTimeout(() => location.reload(), reloadDelay);
  };

  if (typeof EventSource === "function") {
    const es = new EventSource(url);
    let done = false;
    es.addEventListener("ready", () => {
      if (done) return;
      done = true;
      es.close();
      onReady();
    });
    es.addEventListener("missing", () => {
      if (done) return;
      done = true;
      es.close();
      btn.textContent = "✕ sample missing";
      btn.classList.add("is-error");
      announce("Rescan failed: sample missing.");
    });
    // When the server hits its own waitMaxDuration it just closes the
    // connection — natural EventSource behavior is to auto-reconnect,
    // which we want (analysis may take several minutes). Cap the total
    // session client-side at 10 minutes so a stuck job doesn't keep
    // reconnecting forever.
    setTimeout(
      () => {
        if (done) return;
        done = true;
        es.close();
      },
      10 * 60 * 1000
    );
    return;
  }

  // Polling fallback: ask /status every 5s with the same `after=` so
  // we don't see the stale result. Give up after 10 minutes.
  const start = Date.now();
  const tick = async () => {
    if (Date.now() - start > 10 * 60 * 1000) return;
    try {
      const statusURL = `/file/${encodeURIComponent(sha)}/status${qs}`;
      const r = await fetch(statusURL, { cache: "no-store" });
      if (r.ok) {
        const j = await r.json();
        if (j?.ready) {
          onReady();
          return;
        }
      }
    } catch (_) {
      /* transient — try again */
    }
    setTimeout(tick, 5000);
  };
  setTimeout(tick, 5000);
}

async function rescan(btn) {
  const sha = btn.dataset.sha;
  const csrf = btn.dataset.csrf;
  // analyzed-at is a unix-ms timestamp the server rendered onto the
  // button. We capture it BEFORE the POST so the wait can recognize a
  // strictly-newer analysis. Zero is fine: omitting `after=` falls
  // back to the original "first ever analysis" semantics.
  const after = btn.dataset.analyzedAt || "";
  if (!sha || !csrf) return;

  btn.disabled = true;
  btn.textContent = "↻ queuing…";
  btn.classList.remove("is-done", "is-error");
  announce("Rescanning…");

  try {
    const body = new URLSearchParams({ csrf_token: csrf });
    const resp = await fetch(`/file/${encodeURIComponent(sha)}/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    if (!resp.ok) {
      let msg = `rescan failed (${resp.status})`;
      try {
        const j = await resp.json();
        if (j?.error) msg = j.error;
      } catch (_) {
        /* non-JSON body */
      }
      btn.textContent = `✕ ${msg}`;
      btn.classList.add("is-error");
      btn.title = msg;
      btn.disabled = false; // let the reader try again
      announce(msg);
      return;
    }
    const accepted = await resp.json();
    if (accepted?.status === "current") {
      btn.textContent = "↻ reloading…";
      btn.classList.add("is-done");
      announce("Analysis already current. Reloading.");
      setTimeout(() => location.reload(), reloadDelay);
      return;
    }
    btn.textContent = "↻ waiting…";
    btn.classList.add("is-done");
    btn.title = "Queued; waiting for analysis.";
    announce("Queued. Waiting for analysis.");
    // We only auto-reload when the user themselves triggered the rescan
    // on this page — visiting the same page in another tab won't poll
    // because that tab never observed a successful POST here.
    watchForCompletion(sha, after, btn);
  } catch (err) {
    btn.textContent = "✕ network error";
    btn.classList.add("is-error");
    btn.title = String(err);
    btn.disabled = false;
    announce("Rescan failed: network error.");
  }
}

// What the reader is told for each status /file/<sha>/appeal relays from
// Beamline. Anything else (unanalyzed, unavailable, an error) is a failure.
const APPEAL_OUTCOMES = {
  queued: "Reported as a false positive; queued for review.",
  upheld: "Already reviewed; the verdict stands.",
  cleared: "Already ruled benign.",
};
const APPEAL_FAILED = "Could not report a false positive; try again later.";

// appeal files the false-positive report and leaves its outcome in
// #appeal-note beside the button. It never throws: the rescan that follows
// runs whatever the outcome.
async function appeal(btn, dialog) {
  const note = document.getElementById("appeal-note");
  btn.disabled = true;
  btn.textContent = "↻ reporting…";
  announce("Reporting false positive…");

  let msg = APPEAL_FAILED;
  try {
    const resp = await fetch(`/file/${encodeURIComponent(btn.dataset.sha)}/appeal`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: dialog.dataset.csrf || "" }),
    });
    if (resp.ok) {
      const j = await resp.json();
      msg = APPEAL_OUTCOMES[j?.status] ?? APPEAL_FAILED;
    }
  } catch (_) {
    /* network error: report the failure below */
  }
  if (note) {
    note.textContent = msg;
    note.classList.toggle("is-error", msg === APPEAL_FAILED);
  }
  announce(msg);
  // Give the outcome time to be read before a rescan that finds the
  // analysis already current reloads the page.
  reloadDelay = 2500;
}

const rescanBtn = document.querySelector(".refresh-btn");
const appealDialog = document.getElementById("appeal-dialog");

rescanBtn?.addEventListener("click", () => {
  if (rescanBtn.disabled) return;
  if (!appealDialog) {
    rescan(rescanBtn);
    return;
  }
  if (appealDialog.open) return;
  appealDialog.returnValue = "";
  appealDialog.showModal();
});

// Escape and the close button leave returnValue "" or "cancel": nothing.
appealDialog?.addEventListener("close", async () => {
  if (!rescanBtn || rescanBtn.disabled) return;
  if (appealDialog.returnValue === "appeal") {
    await appeal(rescanBtn, appealDialog);
    rescan(rescanBtn);
  } else if (appealDialog.returnValue === "rescan") {
    rescan(rescanBtn);
  }
});
