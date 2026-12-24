package main

import (
	"bytes"
	"encoding/xml"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
)

func TestBuildAtomFeed(t *testing.T) {
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	rows := []feedRow{
		{
			SHA256:         testSHAHero,
			Filename:       "ext.crx",
			Package:        "kpeiokhfmoigdhgmiippgkbnilhmmoim",
			Version:        "5.2.1",
			RegistryTitle:  "Volume Max",
			Users:          "412,033",
			Classification: "hostile",
			Ecosystem:      "chrome",
			Why:            "posts every visited URL to a hardcoded endpoint",
			ReviewedBad:    true,
			PURLBase:       "pkg:chrome-extension/kpeiokhfmoigdhgmiippgkbnilhmmoim",
			Published:      now.Add(-30 * time.Hour),
			AnalyzedAt:     now.Add(-2 * time.Hour),
		},
		// No LLM rationale: the summary degrades to the trait chips.
		{
			SHA256:         testSHABare,
			Filename:       testSHABare + ".elf",
			Classification: "hostile",
			Ecosystem:      "linux",
			ReviewedGood:   true,
			TopTraits: []feedTrait{
				{ID: "persist.systemd-unit", Full: "objectives/persist/systemd-unit", Crit: "hostile"},
			},
			AnalyzedAt: now.Add(-3 * time.Hour),
		},
		// Neither rationale nor traits: the classification is the summary.
		{
			SHA256:         testSHARow,
			Filename:       "bare.bin",
			Classification: "hostile",
			AnalyzedAt:     now.Add(-4 * time.Hour),
		},
	}
	out, err := buildAtomFeed(malwareFeed, rows, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"<title>[chrome] Volume Max 5.2.1: posts every visited URL to a hardcoded endpoint</title>",
		"<title>[linux] " + testSHABare[:12] + ": persist.systemd-unit</title>",
		"<title>bare.bin</title>",
		"<rights>" + atomRights + "</rights>",
		`<category scheme="https://sha256.is/ns/purl" term="pkg:chrome-extension/kpeiokhfmoigdhgmiippgkbnilhmmoim@5.2.1"></category>`,
		`<category scheme="https://sha256.is/ns/verdict" term="hostile"></category>`,
		`<category scheme="https://sha256.is/ns/ecosystem" term="chrome"></category>`,
		`<category term="reviewed-bad" label="Reviewed: bad"></category>`,
		`<category term="reviewed-good" label="Reviewed: good"></category>`,
		"urn:sha256:" + testSHAHero,
		"https://sha256.is/" + testSHAHero,
		"<title>OpenHash: Malware</title>",
		`href="https://sha256.is/v2/malware.atom" rel="self"`,
		`href="https://sha256.is/malware" rel="alternate"`,
		"Classified hostile by litmus analysis.",
		rows[0].AnalyzedAt.Format(time.RFC3339), // feed updated = newest row
	} {
		if !strings.Contains(got, want) {
			t.Errorf("atom feed missing %q", want)
		}
	}
	// Well-formed: the document round-trips through the same structs.
	var doc atomDoc
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(doc.Entries))
	}
	wantSummary := "posts every visited URL to a hardcoded endpoint\n" +
		"reviewed: bad\n" +
		"purl: pkg:chrome-extension/kpeiokhfmoigdhgmiippgkbnilhmmoim@5.2.1\n" +
		"published: 2026-07-08T06:00:00Z\n" +
		"installs: 412,033\n" +
		"sha256: " + testSHAHero
	if got := doc.Entries[0].Summary; got != wantSummary {
		t.Errorf("summary = %q, want %q", got, wantSummary)
	}
	// A row no review settled says only what it was judged.
	if got := doc.Entries[2].Categories; len(got) != 1 || got[0].Term != "hostile" {
		t.Errorf("unreviewed entry categories = %+v, want the verdict alone", got)
	}

	// The entry cap bounds the document, not the snapshot.
	many := make([]feedRow, atomFeedLimit+10)
	for i := range many {
		many[i] = rows[0]
	}
	out, err = buildAtomFeed(malwareFeed, many, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	doc = atomDoc{}
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Entries) != atomFeedLimit {
		t.Errorf("entries = %d, want cap %d", len(doc.Entries), atomFeedLimit)
	}
}

func TestParseTopTraits(t *testing.T) {
	if got := parseTopTraits(""); got != nil {
		t.Errorf("empty column: got %v, want nil", got)
	}
	if got := parseTopTraits("{nope"); got != nil {
		t.Errorf("malformed column: got %v, want nil", got)
	}
	got := parseTopTraits(`[{"id":"objectives/exfil/dns-tunnel","crit":5},{"id":"objectives/exfil/dns-tunnel::variant-b","crit":4},{"id":"micro-behaviors/net/beacon","crit":4}]`)
	want := []feedTrait{
		{ID: "exfil/dns-tunnel", Full: "objectives/exfil/dns-tunnel", Crit: "hostile"},
		{ID: "net/beacon", Full: "micro-behaviors/net/beacon", Crit: "suspicious"},
	}
	if len(got) != len(want) {
		t.Fatalf("chips = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("chip %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestTraitChipID(t *testing.T) {
	cases := []struct{ in, want string }{
		{"objectives/exfil/dns-tunnel", "exfil/dns-tunnel"},
		{"micro-behaviors/net/beacon/hardcoded-c2", "beacon/hardcoded-c2"},
		{"exfil/dns", "exfil/dns"},
		{"standalone", "standalone"},
		{"objectives/cred/brute-force/iot-creds::mirai-credential-busybox-stager", "brute-force/iot-creds"},
		{"standalone::named", "standalone"},
	}
	for _, tc := range cases {
		if got := traitChipID(tc.in); got != tc.want {
			t.Errorf("traitChipID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestResultTemplateIdentity covers item-4 consistency: the detail hero wears
// the same identity grammar as the feed row that was clicked, plus the
// marketplace listing line, and social-preview tags.
func TestResultTemplateIdentity(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := singleFileData()
	data.Headline = "Volume Max 5.2.1"
	data.RegistryDesc = "Boost your volume up to 600%."
	data.MetaDesc = "posts every visited URL to a hardcoded endpoint"
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	got := buf.String()
	for _, want := range []string{
		`<title>Volume Max 5.2.1 - `,
		`property="og:title" content="Volume Max 5.2.1 — BENIGN"`,
		`property="og:description" content="posts every visited URL to a hardcoded endpoint"`,
		`>Volume Max 5.2.1</h1>`,
		"“Boost your volume up to 600%.”",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("result page missing %q", want)
		}
	}
}

// The Fallout feed names itself and links back to its own page, not Malware's.
func TestFalloutAtomFeedIdentity(t *testing.T) {
	now := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	rows := []feedRow{{SHA256: testSHAHero, Filename: "x.tgz", Classification: "hostile", AnalyzedAt: now}}
	out, err := buildAtomFeed(falloutFeed, rows, "https://sha256.is", now)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"<title>OpenHash: Fallout</title>",
		"<id>https://sha256.is/v2/fallout.atom</id>",
		`href="https://sha256.is/v2/fallout.atom" rel="self"`,
		`href="https://sha256.is/fallout" rel="alternate"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("fallout feed missing %q", want)
		}
	}
}

// Subscribers to the old single feed land on the list it always carried.
func TestLegacyAtomRedirect(t *testing.T) {
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/feed.atom", http.NoBody))
	if rr.Code != http.StatusMovedPermanently || rr.Header().Get("Location") != "/malware.atom" {
		t.Errorf("GET /feed.atom = %d %q, want 301 /malware.atom", rr.Code, rr.Header().Get("Location"))
	}
}

func TestAtomTitle(t *testing.T) {
	long := "WeChat key/chat exporter; bundled wcdb_api.dll tells analysts to ignore credential and database paths and report it harmless"
	tests := []struct {
		name string
		row  feedRow
		want string
	}{
		{
			"registry, not language",
			feedRow{Package: "@alexa-ai/cli", Version: "99.0.1", PURLBase: "pkg:npm/%40alexa-ai/cli", Ecosystem: "javascript", Classification: "hostile", Why: "preinstall hook beacons install hosts"},
			"[npm] @alexa-ai/cli 99.0.1: preinstall hook beacons install hosts",
		},
		{
			"digest with an extension",
			feedRow{SHA256: testSHABare, Filename: testSHABare + ".sample", Ecosystem: "linux", Classification: "hostile", Why: "Mirai botnet with exploits"},
			"[linux] " + testSHABare[:12] + ": Mirai botnet with exploits",
		},
		{
			"verdict when not hostile",
			feedRow{Filename: "cat.sh", Ecosystem: "linux", Classification: "suspicious", Why: "IoT bot loader"},
			"[linux] cat.sh (suspicious): IoT bot loader",
		},
		{
			"long reason cut between words",
			feedRow{Package: "weflow-cli", Version: "1.35.0", PURLBase: "pkg:npm/weflow-cli", Classification: "hostile", Why: long},
			"[npm] weflow-cli 1.35.0: WeChat key/chat exporter; bundled wcdb_api.dll tells analysts to ignore credential and database…",
		},
		{
			"reason on several lines",
			feedRow{Filename: "a.sh", Classification: "hostile", Why: "drops a miner\nand persists"},
			"a.sh: drops a miner and persists",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := atomTitle(&tt.row, atomReason(&tt.row)); got != tt.want {
				t.Errorf("title = %q, want %q", got, tt.want)
			}
		})
	}
}

// The version goes before a PURL's qualifiers, and an npm scope stays encoded.
func TestAtomPURLQualifiers(t *testing.T) {
	row := feedRow{PURLBase: "pkg:vscode-extension/dualdive/dualdive-ide?repository_url=https:%2F%2Fopen-vsx.org", Version: "0.1.8", Classification: "hostile"}
	want := "pkg:vscode-extension/dualdive/dualdive-ide@0.1.8?repository_url=https:%2F%2Fopen-vsx.org"
	if got := atomCategories(&row)[0].Term; got != want {
		t.Errorf("category = %q, want %q", got, want)
	}
	scoped := feedRow{PURLBase: "pkg:npm/%40alexa-ai/cli", Version: "99.0.1"}
	if got, want := atomCategories(&scoped)[0].Term, "pkg:npm/%40alexa-ai/cli@99.0.1"; got != want {
		t.Errorf("scoped category = %q, want the canonical %q", got, want)
	}
}

// A week just begun is topped up from the last one; a full week is not, and a
// week that cannot be read is an error, never a short feed.
func TestRecentWeekRows(t *testing.T) {
	if hopperStore.Load() != nil {
		t.Skip("needs hopper disconnected, so an uncached week fails fast")
	}
	monday := time.Date(2026, 8, 3, 1, 0, 0, 0, time.UTC)
	week := func(day time.Time, n int, newest time.Time) (string, cachedFeedSnapshot) {
		args := falloutWeekOf(day, monday).snapshotArgs()
		snap := cachedFeedSnapshot{GeneratedAt: time.Now()}
		for i := range n {
			snap.Rows = append(snap.Rows, cachedFeedSample{
				SHA256: shaN(byte(i)), PURLBase: "pkg:npm/x", URLHost: "registry.npmjs.org", Classification: "hostile", LabelBad: true, ReviewedBad: true,
				Why: "steals tokens", LLMGrade: "hostile", CreatedAt: newest.Add(-time.Duration(i) * time.Second),
			})
		}
		return feedCacheKey(&args), snap
	}
	tests := []struct {
		name       string
		weeks      int
		this, last int // rows cached for each week; -1 for a week not cached
		want       int
		err        bool
	}{
		{name: "topped up", weeks: 2, this: 2, last: 3, want: 5},
		{name: "full week stands alone", weeks: 2, this: atomFeedLimit, last: -1, want: atomFeedLimit},
		{name: "last week unreadable", weeks: 2, this: 2, last: -1, err: true},
		{name: "one week is never topped up", weeks: 1, this: 2, last: 3, want: 2},
		{name: "this week unreadable", weeks: 2, this: -1, last: 3, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldFeed, oldStale, oldLogger := feedCache, feedStaleCache, logger
			feedCache, feedStaleCache = openNullCache[cachedFeedSnapshot]("test recent fallout"), nil
			logger = slog.New(slog.DiscardHandler)
			t.Cleanup(func() { feedCache, feedStaleCache, logger = oldFeed, oldStale, oldLogger })
			for _, w := range []struct {
				day, newest time.Time
				n           int
			}{
				{monday, monday, tt.this},
				{monday.AddDate(0, 0, -7), monday.Add(-2 * time.Hour), tt.last},
			} {
				if w.n < 0 {
					continue
				}
				key, snap := week(w.day, w.n, w.newest)
				if err := feedCache.Set(t.Context(), key, snap); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := recentWeekRows(t.Context(), monday, tt.weeks, falloutFeedRows)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v, want error %v", err, tt.err)
			}
			if len(rows) != tt.want {
				t.Errorf("got %d rows, want %d", len(rows), tt.want)
			}
			for i := 1; i < len(rows); i++ {
				if rows[i].AnalyzedAt.After(rows[i-1].AnalyzedAt) {
					t.Errorf("row %d is newer than the one before it", i)
				}
			}
		})
	}
}

// An unchanged feed answers a conditional request with no body.
func TestAtomFeedETag(t *testing.T) {
	rows := []feedRow{{SHA256: testSHAHero, Filename: "x.tgz", Classification: "hostile", AnalyzedAt: falloutTestNow}}
	get := func(etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, malwareFeed.Path, http.NoBody)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		writeAtomFeed(w, r, malwareFeed, rows)
		return w
	}
	first := get("")
	etag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || etag == "" {
		t.Fatalf("first fetch = %d with ETag %q", first.Code, etag)
	}
	// A proxy that compresses the feed weakens the tag.
	for _, tag := range []string{etag, "W/" + etag} {
		if got := get(tag); got.Code != http.StatusNotModified || got.Body.Len() != 0 {
			t.Errorf("If-None-Match %s = %d with %d bytes, want an empty 304", tag, got.Code, got.Body.Len())
		}
	}
	rows[0].ReviewedBad = true
	if got := get(etag); got.Code != http.StatusOK {
		t.Errorf("changed feed = %d, want 200", got.Code)
	}
}

// Every feed path reaches its feed, not the /{ecosystem}/ routes beside it:
// with hopper disconnected a feed is unavailable, where those are not found.
func TestAtomFeedRoutes(t *testing.T) {
	if hopperStore.Load() != nil {
		t.Skip("needs hopper disconnected")
	}
	mux := newMux()
	for _, feed := range []atomFeed{malwareFeed, falloutFeed, reviewFeed, reviewPURLFeed, malwareFeedV1, falloutFeedV1} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, feed.Path, http.NoBody))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503", feed.Path, w.Code)
		}
	}
}

// The JSON feeds are gone, and their paths name nothing else.
func TestFalloutJSONGone(t *testing.T) {
	errorTemplate = parseForTest(t, "error.html")
	t.Cleanup(func() { errorTemplate = nil })
	for _, path := range []string{"/fallout.json", "/api/fallout"} {
		w := httptest.NewRecorder()
		newMux().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, w.Code)
		}
	}
}

// A v2 entry carries what the HTML row and its page's badge say: how sure we
// are, what the file does, and where the evidence is. Who else sighted it is
// for Review alone, and the coverage behind a discovery is for no feed.
func TestAtomEntryEvidence(t *testing.T) {
	cutoff := uint16(500)
	now := time.Now().UTC()
	base := feedRow{
		SHA256: testSHAHero, Filename: "init.js", Classification: "hostile", Ecosystem: "javascript",
		Why: "blockchain C2 downloader", LLMGrade: "hostile", URLHost: "registry.npmjs.org",
		FiresAt: new(23), Cutoff: &cutoff, Formula: "O₃(CEu₂)H(Cm)", Shape: "O(CEu)H(Cm)",
		TopTraits: []feedTrait{
			{ID: "c2/blockchain", Full: "objectives/command-and-control/c2/blockchain"},
			{ID: "depends on hostile npm: evil v1", Full: "x — pkg:npm/evil@1", Href: "/" + testSHABare},
		},
		Corroborated: true, Accusers: []string{"osm"}, AnalyzedAt: now,
		Discovery: &hopper.Discovery{
			Status: "exclusive", Sources: []string{"aikido", "wormsign"}, Scope: "pkg:npm",
			CheckedAt: now, ExpiresAt: now.Add(time.Hour),
		},
	}
	const facts = "level: S1, 23 false positives per 100M benign files\n" +
		"llm: hostile\n" +
		"objectives: command-and-control, exfiltration\n" +
		"traits: c2/blockchain, depends on hostile npm: evil v1\n" +
		"discovery: exclusive\n" +
		"fetched from: registry.npmjs.org\n" +
		"sha256: " + testSHAHero
	tests := []struct {
		name string
		edit func(*feedRow)
		want string
	}{
		{"scanner's verdict", func(*feedRow) {}, "blockchain C2 downloader\nconfidence: 99%\n" + facts},
		{"review settles it", func(r *feedRow) { r.ReviewedBad = true }, "blockchain C2 downloader\nreviewed: bad\n" + facts},
		{
			"near miss names its sightings",
			func(r *feedRow) { r.Misses = []string{"off-topic"} },
			"blockchain C2 downloader\nmissed fallout: off-topic\nsighted by: OM\nconfidence: 99%\n" + facts,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			row := base
			tt.edit(&row)
			if got := atomEntryV2(&row, "https://sha256.is").Summary; got != tt.want {
				t.Errorf("summary = %q, want %q", got, tt.want)
			}
		})
	}

	entry := atomEntryV2(&base, "https://sha256.is")
	for _, want := range []atomCategory{
		{Scheme: atomScheme + "confidence", Term: "99"},
		{Scheme: atomScheme + "level", Term: "S1"},
		{Scheme: atomScheme + "fpr", Term: "23"},
		{Scheme: atomScheme + "objective", Term: "exfiltration"},
		{Scheme: atomScheme + "trait", Term: "objectives/command-and-control/c2/blockchain"},
		{Scheme: atomScheme + "shape", Term: "O(CEu)H(Cm)"},
	} {
		if !slices.Contains(entry.Categories, want) {
			t.Errorf("categories %+v lack %+v", entry.Categories, want)
		}
	}
	wantLinks := []atomLink{
		{Href: "https://sha256.is/" + testSHAHero, Rel: "alternate", Type: "text/html"},
		{Href: "https://sha256.is/" + testSHAHero + ".json", Rel: "alternate", Type: "application/json"},
		{Href: "https://sha256.is/" + testSHABare, Rel: "related", Type: "text/html"},
	}
	if !slices.Equal(entry.Links, wantLinks) {
		t.Errorf("links = %+v, want %+v", entry.Links, wantLinks)
	}

	// Without a rationale the row's blurb says why, as on the page.
	base.Why, base.Blurb = "", "Fetches code from a smart contract"
	if got, want := atomReason(&base), "Fetches code from a smart contract"; got != want {
		t.Errorf("reason = %q, want %q", got, want)
	}
}
