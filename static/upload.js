const input = document.getElementById("file-input");
const form = document.getElementById("upload-form");
const uploadStatus = document.getElementById("upload-status");
const filterForm = document.getElementById("filter-form");
const criticalityFilter = document.getElementById("criticality");
const ecosystemFilter = document.getElementById("ecosystem-filter");
const sourceFilter = document.getElementById("source-filter");
const feedFilter = document.getElementById("feed-filter");
const searchForm = document.getElementById("search-form");
const searchInput = document.getElementById("search-input");
const maxSize = 100 * 1024 * 1024; // Prism's browser upload cap

document.querySelectorAll("[data-gradient]").forEach((el) => {
  el.style.background = el.getAttribute("data-gradient");
});

function setStatusText(message, className = "") {
  uploadStatus.className = `top-upload-status${className ? ` ${className}` : ""}`;
  uploadStatus.textContent = message;
}

function setAnalyzingStatus(fileName) {
  uploadStatus.className = "top-upload-status is-analyzing";
  uploadStatus.innerHTML =
    '<span class="analyzing-label">Analyzing</span><span class="analyzing-dots" aria-hidden="true"><span></span><span></span><span></span></span> <span class="analyzing-file"></span>';
  uploadStatus.querySelector(".analyzing-file").textContent = fileName;
}

// --- Search query language ----------------------------------------------
//
// The search box is the canonical view of the URL state. Supported tokens
// (whitespace-separated, case-insensitive keys):
//   sha256:<hex>   → /<hex> redirect
//   crit:<v>       → ?criticality=<v>   (hostile | suspicious | benign, or a
//                                        comparison over the class number:
//                                        N, =N, >=N, >N, <=N, <N where
//                                        0=benign, 1=suspicious, 2=hostile)
//   eco:<v>        → ?eco=<v>           (alias ecosystem:)
//   source:<v>     → ?source=<v>        (where the bytes came from; alias domain:)
//   feed:<v>       → ?feed=<v>          (a feed that reported it)
//   mol:<formula>  → ?mol=<formula>     (same malecule shape, counts ignored;
//                                        aliases m:, malecule:, molecule:, formula:)
//   purl:<coord>   → ?purl=<coord>      (package identity; pkg: added by server)
//   name:<name>    → ?name=<name>      (identity claim; rest of query, spaces OK)
//   signer:<org>   → ?signer=<org>     (identity claim by signer; rest of query)
//   <64-hex>       → sha256:<hex> (paste a hash without prefix)
//   <pkg:type/…>   → ?purl=<coord> (paste a PURL without the purl: prefix)
//   <O₂(SXe)H…>    → ?mol=<formula> (paste a formula: elements, counts, a composite)
//   <bare token>   → ?q=<term> (filename substring or exact SHA-256)
//
// Mirror of composeSearchQuery() in main.go — keep the prefixes in sync.

const SHA_RE = /^[a-f0-9]{64}$/i;
// A pasted malecule formula: elements (a capital, then lowercase), counts in
// ASCII or subscript digits, and at least one composite in parentheses, so a
// plain word or filename never reads as one. The server's mol.Shape decides.
const FORMULA_RE = /^(?=.*\()(?:[A-Z][a-z]*[0-9\u2080-\u2089]*|\(|\)[0-9\u2080-\u2089]*)+$/;
// "any" is an explicit token: the server defaults a missing ?criticality=
// to hostile, so the unfiltered view needs criticality=any in the URL.
const CRIT_NAMES = new Set(["hostile", "suspicious", "benign", "any"]);

function critFromNumeric(raw) {
  // Pass comparison expressions through verbatim — the server's
  // criticalityClasses() parses the same grammar (=N, >=N, >N, <=N,
  // <N) over the raw class number (0=benign, 1=suspicious, 2=hostile).
  // Bare digits become "=N" before we return, so the canonical URL
  // form is always "<op><digit>".
  const m = raw.match(/^(>=|<=|>|<|=)?\s*(\d+)$/);
  if (!m) return "";
  const op = m[1] || "=";
  const n = parseInt(m[2], 10);
  if (n < 0 || n > 9) return "";
  return op + n;
}

function normalizeCrit(value) {
  const v = (value || "").trim().toLowerCase();
  if (CRIT_NAMES.has(v)) return v;
  return critFromNumeric(v);
}

function parseQuery(text) {
  const out = {
    crit: "",
    eco: "",
    source: "",
    feed: "",
    mol: "",
    q: "",
    sha: "",
    purl: "",
    name: "",
    signer: "",
  };
  if (!text) return out;
  // A leading name:/signer: token consumes the rest of the query — identity
  // names and signers legitimately contain spaces ("Igor Pavlov"). Mirror of
  // claimTokenFromSearchQuery in main.go.
  const claim = text.trim().match(/^(name|signer):\s*(\S.*)$/i);
  if (claim) {
    out[claim[1].toLowerCase()] = claim[2].trim();
    return out;
  }
  const tokens = text.trim().split(/\s+/);
  const free = [];
  for (const tok of tokens) {
    const colonAt = tok.indexOf(":");
    if (colonAt > 0) {
      const key = tok.slice(0, colonAt).toLowerCase();
      const val = tok.slice(colonAt + 1);
      if (!val) continue;
      switch (key) {
        case "sha256":
        case "sha":
          if (SHA_RE.test(val)) out.sha = val.toLowerCase();
          continue;
        case "crit":
        case "criticality": {
          const c = normalizeCrit(val);
          if (c) out.crit = c;
          continue;
        }
        case "ecosystem":
        case "eco":
          out.eco = val.toLowerCase();
          continue;
        case "source":
        case "domain":
          out.source = val.toLowerCase();
          continue;
        case "feed":
          out.feed = val.toLowerCase();
          continue;
        case "mol":
        case "m":
        case "malecule":
        case "molecule":
        case "formula":
          out.mol = val;
          continue;
        case "purl":
          // The value keeps any pkg: scheme (sliced after the first colon
          // only); the server prepends it when absent and canonicalizes.
          out.purl = val;
          continue;
        case "pkg":
          // A bare PURL pasted without the purl: prefix: the pkg: scheme is
          // itself the token key, so keep the whole token as the coordinate.
          out.purl = tok;
          continue;
        case "q":
        case "filename":
        case "file":
          free.push(val);
          continue;
        default:
          free.push(tok);
          continue;
      }
    }
    // Bare token. SHA paste > formula paste > free text.
    if (SHA_RE.test(tok)) {
      out.sha = tok.toLowerCase();
      continue;
    }
    if (!out.mol && FORMULA_RE.test(tok)) {
      out.mol = tok;
      continue;
    }
    free.push(tok);
  }
  out.q = free.join(" ");
  return out;
}

function composeQueryString(parsed) {
  const parts = [];
  if (parsed.sha) return `sha256:${parsed.sha}`;
  if (parsed.name) return `name:${parsed.name}`;
  if (parsed.signer) return `signer:${parsed.signer}`;
  if (parsed.crit) parts.push(`crit:${parsed.crit}`);
  // A PURL needs no key: its pkg: scheme already says what it is.
  if (parsed.purl) parts.push(/^pkg:/i.test(parsed.purl) ? parsed.purl : `purl:${parsed.purl}`);
  if (parsed.eco) parts.push(`eco:${parsed.eco}`);
  if (parsed.source) parts.push(`source:${parsed.source}`);
  if (parsed.feed) parts.push(`feed:${parsed.feed}`);
  if (parsed.mol) parts.push(`mol:${parsed.mol}`);
  if (parsed.q) parts.push(parsed.q);
  return parts.join(" ");
}

function buildURL(parsed) {
  // A search is the firehose's, never "/": that is the fallout log, which
  // ignores the filters below and would silently swallow the search.
  const url = new URL(`${window.location.origin}/firehose`);
  if (parsed.eco) url.searchParams.set("eco", parsed.eco);
  if (parsed.source) url.searchParams.set("source", parsed.source);
  if (parsed.feed) url.searchParams.set("feed", parsed.feed);
  if (parsed.crit) url.searchParams.set("criticality", parsed.crit);
  if (parsed.purl) url.searchParams.set("purl", parsed.purl);
  if (parsed.name) url.searchParams.set("name", parsed.name);
  if (parsed.signer) url.searchParams.set("signer", parsed.signer);
  if (parsed.mol) url.searchParams.set("mol", parsed.mol);
  if (parsed.q) url.searchParams.set("q", parsed.q);
  return url.toString();
}

function navigateFromBox() {
  const parsed = parseQuery(searchInput ? searchInput.value : "");
  if (parsed.sha) {
    window.location = `/${parsed.sha}`;
    return;
  }
  window.location = buildURL(parsed);
}

function updateFilter(key, value) {
  if (!searchInput) return;
  const parsed = parseQuery(searchInput.value);
  parsed[key] = value || "";
  // Picking from a structured dropdown invalidates any pending SHA paste.
  parsed.sha = "";
  searchInput.value = composeQueryString(parsed);
  window.location = buildURL(parsed);
}

if (searchForm) {
  searchForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    navigateFromBox();
  });
}

// A dropdown navigates once the choice is made. Arrowing through a closed
// <select> fires change on every step in some browsers, which would leave
// the page on the first keypress; a keyboard choice commits on Enter or on
// leaving the control instead.
function onChoose(select, key) {
  if (!select) return;
  const initial = select.value;
  let keyed = false;
  const commit = () => {
    keyed = false;
    if (select.value !== initial) updateFilter(key, select.value);
  };
  select.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      commit();
    } else if (/^(Arrow|Home$|End$|PageUp$|PageDown$)|^\S$/.test(ev.key)) {
      keyed = true;
    }
  });
  select.addEventListener("change", () => {
    if (!keyed) commit();
  });
  select.addEventListener("blur", () => {
    if (keyed) commit();
  });
}

onChoose(criticalityFilter, "crit");
onChoose(ecosystemFilter, "eco");
onChoose(sourceFilter, "source");
onChoose(feedFilter, "feed");

// The feeds checkbox rides the URL directly rather than the search-box
// language: it is a boolean view toggle (?feeds=1), not a query term.
const feedsFilter = document.getElementById("feeds-filter");
if (feedsFilter) {
  feedsFilter.addEventListener("change", () => {
    const url = new URL(window.location);
    if (feedsFilter.checked) {
      url.searchParams.set("feeds", "1");
    } else {
      url.searchParams.delete("feeds");
    }
    url.searchParams.delete("page");
    window.location = url;
  });
}

// An opened thread copies every hash it lists, one a line: the form a
// blocklist or a ticket takes. The button is hidden until this runs, and
// where there is no clipboard it stays hidden; each hash still copies alone.
for (const button of document.querySelectorAll("button.copy-hashes")) {
  if (!navigator.clipboard) break;
  const label = button.textContent;
  button.addEventListener("click", () => {
    const hashes = [...button.closest(".thread-body").querySelectorAll(".file-sha")].map((el) =>
      el.textContent.trim()
    );
    navigator.clipboard
      .writeText(`${hashes.join("\n")}\n`)
      .then(() => {
        button.classList.add("copied");
        button.textContent = "Copied";
        setTimeout(() => {
          button.classList.remove("copied");
          button.textContent = label;
        }, 1200);
      })
      .catch(() => {
        /* clipboard refused — the hashes stay selectable */
      });
  });
  button.hidden = false;
}

// The sensitivity menu is a <details>: a click elsewhere or Escape closes it.
const sensMenu = document.querySelector("details.sens");
if (sensMenu) {
  document.addEventListener("click", (ev) => {
    if (sensMenu.open && !sensMenu.contains(ev.target)) sensMenu.open = false;
  });
  sensMenu.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || !sensMenu.open) return;
    sensMenu.open = false;
    sensMenu.querySelector("summary").focus();
  });
}

// Full SHA-256s click-copy — the fastest path from feed row to ticket or
// terminal. The copied state is a brief color flip, said aloud through the
// upload status region; clipboard failures (permissions, http) degrade to the
// text simply staying selectable.
document.addEventListener("click", (ev) => {
  const sha = ev.target.closest("button.file-sha");
  if (!sha || !navigator.clipboard) return;
  const text = (sha.textContent || "").trim();
  if (!/^[a-f0-9]{64}$/i.test(text)) return;
  navigator.clipboard
    .writeText(text)
    .then(() => {
      sha.classList.add("copied");
      setTimeout(() => sha.classList.remove("copied"), 1200);
      const live = document.getElementById("a11y-live");
      if (!live) return;
      live.textContent = "";
      requestAnimationFrame(() => {
        live.textContent = "SHA-256 copied.";
      });
    })
    .catch(() => {
      /* clipboard unavailable — the text stays selectable */
    });
});

// Suppress the legacy filter form's native submission — all navigation
// now flows through the search box parser so the dropdown change handler
// is the only path that touches the URL.
if (filterForm) {
  filterForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    navigateFromBox();
  });
}

if (input && form) {
  const submitFile = (file) => {
    if (file.size > maxSize) {
      uploadStatus.className = "top-upload-status is-error";
      uploadStatus.innerHTML =
        'File exceeds 100 MiB. Use <a href="https://atomdrift.org/scan/">Atomdrift Scan</a>.';
      input.value = "";
      return;
    }
    setAnalyzingStatus(file.name);
    form.submit();
  };

  input.addEventListener("change", () => {
    if (input.files.length === 0) return;
    submitFile(input.files[0]);
  });

  form.addEventListener("submit", () => {
    setTimeout(() => {
      setStatusText("Waiting for the analysis server…");
    }, 3000);
    setTimeout(() => {
      setStatusText("Analysis server starting; up to a minute.");
    }, 15000);
  });

  const dropOverlay = document.getElementById("drop-overlay");
  if (dropOverlay) {
    let dragDepth = 0;
    const hasFiles = (ev) => Boolean(ev.dataTransfer?.types?.includes("Files"));
    const hideDrop = () => {
      dragDepth = 0;
      dropOverlay.hidden = true;
    };

    window.addEventListener("dragenter", (ev) => {
      if (!hasFiles(ev)) return;
      ev.preventDefault();
      dragDepth += 1;
      dropOverlay.hidden = false;
    });

    window.addEventListener("dragover", (ev) => {
      if (!hasFiles(ev)) return;
      ev.preventDefault();
      ev.dataTransfer.dropEffect = "copy";
    });

    window.addEventListener("dragleave", (ev) => {
      if (dragDepth === 0) return;
      dragDepth -= 1;
      if (dragDepth === 0 || ev.relatedTarget === null) hideDrop();
    });

    window.addEventListener("drop", (ev) => {
      if (!hasFiles(ev)) return;
      ev.preventDefault();
      hideDrop();
      const file = ev.dataTransfer.files?.[0];
      if (!file) return;
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      submitFile(file);
    });
  }
}

// --- "Files indexed" counter ---------------------------------------------
//
// The masthead shows the server's last published total rounded down to whole
// millions ("312 million"), the same as roundedCount renders it. There is no
// ingest rate and no client-side projection: the figure changes only when the
// server hands us a new number, which it does every 20 minutes. /_/stats is a cached
// pointer read, so this poll never touches the database. Progressive
// enhancement: the server already rendered the value, so this exists only to
// keep a long-lived tab current. Guarded so it no-ops on pages without the
// counter.
(() => {
  const numEl = document.getElementById("counter-num");
  if (!numEl) return;
  // Poll a few times per server refresh so a tab left open picks a new number
  // up reasonably promptly, without pretending to more resolution than the
  // 20-minute cadence actually has.
  const POLL_MS = 300000;

  const render = (total) => {
    if (!Number.isFinite(total)) return;
    const millions = Math.floor(total / 1e6);
    numEl.textContent =
      millions > 0
        ? `${millions.toLocaleString("en-US")} million`
        : Math.floor(total).toLocaleString("en-US");
  };

  const poll = () => {
    fetch("/_/stats", { headers: { Accept: "application/json" }, cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && typeof d.total === "number") render(d.total);
      })
      .catch(() => {
        /* leave the last rendered number in place */
      });
  };

  poll();
  setInterval(poll, POLL_MS);
})();
