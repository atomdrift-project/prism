// Rescan and Appeal, in the actions menu.
//
// Rescan POSTs to /file/<sha>/refresh with a CSRF token and, on success, waits
// for the worker to finish before reloading the page, so the reader sees fresh
// results without a manual refresh. The page enables it once the latest
// analysis reaches refreshCooldown. The server checks CSRF and rate limits.
//
// Appeal is rendered on a hostile page with false-positive reports configured.
// It asks first (#appeal-dialog); yes POSTs to /file/<sha>/appeal, shows the
// outcome, and rescans if the page enables Rescan.
//
// The menu closes on a choice, so progress shows in #action-note under the
// title.

// Mirror status updates into the page-level live region so screen readers
// hear "Queuing…" / "Queued" / "Failed".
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

// An appeal's outcome, kept in front of the progress of the rescan after it.
let outcome = "";

function say(msg, failed = false) {
  const note = document.getElementById("action-note");
  if (note) {
    note.textContent = outcome ? `${outcome} ${msg}` : msg;
    note.classList.toggle("is-error", failed);
  }
  announce(msg);
}

// Subscribe to /file/<sha>/wait — the same SSE channel the pending page
// uses while a worker is analyzing for the first time. We pass the pre-
// rescan analyzed_at timestamp as ?after=<unix-ms>; the server only
// fires `ready` once AnalyzedAt is strictly newer than that snapshot,
// so a stale "already analyzed once" state can't trigger an instant
// reload. Falls back to polling /status if EventSource isn't usable.
function watchForCompletion(sha, after) {
  const qs = after ? `?after=${encodeURIComponent(after)}` : "";
  const url = `/file/${encodeURIComponent(sha)}/wait${qs}`;
  const onReady = () => {
    say("Rescan complete. Reloading.");
    // Small delay so the message is perceivable before the navigation throws everything away.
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
      say("Rescan failed: sample missing.", true);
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
  say("Rescanning…");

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
      btn.disabled = false; // let the reader try again
      say(msg, true);
      return;
    }
    const accepted = await resp.json();
    if (accepted?.status === "current") {
      say("Analysis already current. Reloading.");
      setTimeout(() => location.reload(), reloadDelay);
      return;
    }
    say("Queued. Waiting for analysis.");
    // We only auto-reload when the user themselves triggered the rescan
    // on this page — visiting the same page in another tab won't poll
    // because that tab never observed a successful POST here.
    watchForCompletion(sha, after);
  } catch (_) {
    btn.disabled = false;
    say("Rescan failed: network error.", true);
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

// appeal files the false-positive report and shows its outcome. It never
// throws: the rescan that follows runs whatever the outcome.
async function appeal(btn) {
  btn.disabled = true;
  say("Reporting false positive…");

  let msg = APPEAL_FAILED;
  try {
    const resp = await fetch(`/file/${encodeURIComponent(btn.dataset.sha)}/appeal`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf_token: btn.dataset.csrf || "" }),
    });
    if (resp.ok) {
      const j = await resp.json();
      msg = APPEAL_OUTCOMES[j?.status] ?? APPEAL_FAILED;
    }
  } catch (_) {
    /* network error: report the failure below */
  }
  say(msg, msg === APPEAL_FAILED);
  outcome = msg;
  btn.disabled = msg !== APPEAL_FAILED; // let the reader try again
  // Give the outcome time to be read before a rescan that finds the
  // analysis already current reloads the page.
  reloadDelay = 2500;
}

const rescanBtn = document.querySelector(".refresh-btn");
const appealBtn = document.getElementById("appeal-btn");
const appealDialog = document.getElementById("appeal-dialog");

rescanBtn?.addEventListener("click", () => {
  outcome = "";
  rescan(rescanBtn);
});

// The banner over an old verdict offers the same rescan.
document.getElementById("outdated-rescan")?.addEventListener("click", () => rescanBtn?.click());

// A lost file someone has just uploaded again is rescanned by the server.
const restoring = document.getElementById("restoring");
if (restoring) watchForCompletion(restoring.dataset.sha, restoring.dataset.analyzedAt);

appealBtn?.addEventListener("click", () => {
  outcome = "";
  appealDialog.returnValue = "";
  appealDialog.showModal();
});

// Escape and Cancel leave returnValue "" or "cancel": nothing.
appealDialog?.addEventListener("close", async () => {
  // The menu that opened this has closed, so focus goes to its handle.
  document.querySelector(".menu > summary")?.focus();
  if (appealDialog.returnValue !== "appeal") return;
  await appeal(appealBtn);
  if (rescanBtn && !rescanBtn.disabled) rescan(rescanBtn);
});
