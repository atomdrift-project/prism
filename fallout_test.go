package main

import (
	"html/template"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/mol"
)

// Shared 64-hex SHAs for tests that render feed rows (also used by the atom
// and dependency-chip tests).
const (
	testSHAHero = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSHABare = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testSHARow  = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// falloutTestNow is a fixed UTC reference; rows are placed relative to it.
// Tuesday, so the week it belongs to (Mon Aug 3) is already two days old and a
// row a day or two back still lands inside it.
var falloutTestNow = time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

// falloutTestView renders the week containing now, unfiltered, from a snapshot
// that reached the whole window — what the handler does for a plain /fallout.
func falloutTestView(rows []feedRow, now time.Time, eco string) falloutView {
	return buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{eco: eco}, falloutAny, sensDefault)
}

// templateFuncsForTest mirrors the FuncMap main() registers, so template
// tests catch syntax errors that would otherwise crash the server at startup.
func templateFuncsForTest() template.FuncMap {
	return template.FuncMap{
		"isPublic":         func() bool { return false },
		"buildCommit":      func() string { return "abcdef0123456789" },
		"buildCommitShort": func() string { return "abcde" },
		"mul":              func(a, b float64) float64 { return a * b },
		"deref": func(p *int) int {
			if p == nil {
				return 0
			}
			return *p
		},
		"chromaCSS":    func() template.CSS { return "" },
		"roundedCount": roundedCount,
		"formulaTiers": formulaTiers,
		"tierName":     tierName,
	}
}

// uploadTemplateForTest parses the frontpage template the way main() does;
// shared by the dependency-chip tests.
func uploadTemplateForTest(t *testing.T) *template.Template {
	t.Helper()
	tmpl, err := template.New("upload.html").Funcs(templateFuncsForTest()).
		ParseFS(templatesFS, "templates/base.html", "templates/upload.html")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return tmpl
}

// hostileRow builds a row that clears the fallout gate (falloutQualifies and
// falloutGraded): a hostile verdict atomscan fired at L1, with an LLM summary
// and a hostile LLM grade, fetched from a registry URL like every package
// catch. Its shape is its formula's, as hopper derives it. Tests that probe
// the gate itself override Why/LLMGrade/URLHost.
func hostileRow(sha, eco, fileType, formula, pkg string, age time.Duration) feedRow {
	return feedRow{
		SHA256:         sha,
		Filename:       pkg + ".tgz",
		Package:        pkg,
		Classification: "hostile",
		Ecosystem:      eco,
		FileType:       fileType,
		Formula:        formula,
		Shape:          mol.Shape(formula),
		Why:            "exfiltrates credentials on install",
		LLMGrade:       "hostile",
		FiresAt:        new(1),
		URLHost:        "registry.npmjs.org",
		AnalyzedAt:     falloutTestNow.Add(-age),
	}
}

func shaN(n byte) string { return strings.Repeat(string([]byte{'a' + n%16}), 64) }

func TestBuildFalloutViewThreads(t *testing.T) {
	var rows []feedRow
	// A same-day npm thread: one malecule shape, four members, their counts
	// apart. The exemplar must be the top-downloaded member.
	for i, formula := range []string{"O3(CCa2)", "O1(CCa)", "O₄(C₂Ca)", "O3(CCa2)"} {
		r := hostileRow(shaN(byte(i)), "npm", "javascript", formula, "squat-"+string(rune('a'+i)), 2*time.Hour)
		if i == 2 {
			r.Downloads = 9000
		}
		rows = append(rows, r)
	}
	// Two singles (a rare-sector catch and an older one on another day),
	// then two rows that must be excluded: outside the window, and outside
	// the verdict.
	rows = append(rows,
		hostileRow(testSHABare, "aur", "shell", "H2(ExPe)", "librewolf-fix-bin", 3*time.Hour),
		hostileRow(testSHARow, "pypi", "python", "O2(CaEu)", "requests-toolkit", 30*time.Hour),
		hostileRow(shaN(10), "npm", "javascript", "O1(C)", "old-catch", 8*24*time.Hour),
		func() feedRow {
			r := hostileRow(shaN(11), "npm", "javascript", "O1(C)", "benign-row", time.Hour)
			r.Classification = "benign"
			return r
		}(),
	)

	view := falloutTestView(rows, falloutTestNow, "")
	if view.WeeklyCount != 6 {
		t.Errorf("WeeklyCount = %d, want 6 (thread of 4 + 2 singles)", view.WeeklyCount)
	}
	if len(view.Days) != 2 {
		t.Fatalf("days = %d, want 2", len(view.Days))
	}
	today := view.Days[0]
	if today.Label != "Today" {
		t.Errorf("first band label = %q, want Today", today.Label)
	}
	if len(today.Rows) != 2 {
		t.Fatalf("today rows = %d, want 2 (thread + aur single)", len(today.Rows))
	}
	thread := today.Rows[0]
	if !thread.IsThread() || len(thread.Members) != 4 {
		t.Errorf("first row must be the thread of 4, got IsThread=%v members=%d", thread.IsThread(), len(thread.Members))
	}
	if today.Count != 5 || today.Summary != "5 catches" {
		t.Errorf("today counts %d catches (%q), want 5 (%q)", today.Count, today.Summary, "5 catches")
	}
	if thread.Package != "squat-c" {
		t.Errorf("thread exemplar = %q, want the top-downloaded squat-c", thread.Package)
	}
	// The row is its exemplar, named without a version; the chip counts all names.
	if thread.Name() != "squat-c" || thread.Chip != "4 names" {
		t.Errorf("thread = %q %q, want %q %q", thread.Name(), thread.Chip, "squat-c", "4 names")
	}
	if single := today.Rows[1]; single.Ecosystem != "aur" || single.IsThread() {
		t.Errorf("second row must be the aur single, got %q (thread=%v)", single.Ecosystem, single.IsThread())
	}
	if view.Days[1].Label != "Yesterday" {
		t.Errorf("second band label = %q, want YESTERDAY", view.Days[1].Label)
	}

	// The sector strip: damage-descending, zero-count sectors get no chip.
	if len(view.Sectors) != 3 {
		t.Fatalf("sectors = %d, want 3 (no zero-count chips)", len(view.Sectors))
	}
	if view.Sectors[0].Ecosystem != "npm" || view.Sectors[0].Count != 4 {
		t.Errorf("first sector = %+v, want npm ×4", view.Sectors[0])
	}
}

func TestBuildFalloutViewEcosystemFilter(t *testing.T) {
	rows := []feedRow{
		hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "one", time.Hour),
		hostileRow(testSHABare, "pypi", "python", "O2(CaEu)", "two", 2*time.Hour),
	}
	view := falloutTestView(rows, falloutTestNow, "pypi")
	if view.WeeklyCount != 2 {
		t.Errorf("WeeklyCount = %d, want 2 — the filter narrows the log, not the totals", view.WeeklyCount)
	}
	if len(view.Days) != 1 || len(view.Days[0].Rows) != 1 || view.Days[0].Rows[0].Ecosystem != "pypi" {
		t.Fatalf("filtered log = %+v, want exactly the pypi row", view.Days)
	}
	// The strip keeps both sectors so the chips stay navigable.
	if len(view.Sectors) != 2 {
		t.Errorf("sectors = %d, want 2 (strip is never filtered)", len(view.Sectors))
	}
}

// A source narrows the whole view to its catches: the log, the strip and its
// counts. The ecosystem filter then narrows within it.
func TestBuildFalloutViewSourceFilter(t *testing.T) {
	openvsx := hostileRow(testSHAHero, "vscode", "vsix", "O1(C)", "one", time.Hour)
	openvsx.Sources = []string{"openvsx"}
	market := hostileRow(testSHABare, "vscode", "vsix", "O2(CaEu)", "two", 2*time.Hour)
	market.Sources = []string{"vscode"}
	npm := hostileRow(testSHARow, "javascript", "javascript", "O3(Fe)", "three", 3*time.Hour)
	npm.Sources = []string{"npm"}
	rows := []feedRow{openvsx, market, npm}

	now := falloutTestNow
	view := buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{source: "openvsx"}, falloutAny, sensDefault)
	if view.WeeklyCount != 1 {
		t.Errorf("WeeklyCount = %d, want 1: the source's own catches", view.WeeklyCount)
	}
	if len(view.Days) != 1 || len(view.Days[0].Rows) != 1 || view.Days[0].Rows[0].SHA256 != testSHAHero {
		t.Fatalf("log = %+v, want only the Open VSX row", view.Days)
	}
	if len(view.Sectors) != 1 || view.Sectors[0].Ecosystem != "vscode" {
		t.Errorf("sectors = %+v, want only vscode", view.Sectors)
	}

	view = buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{eco: "javascript", source: "openvsx"}, falloutAny, sensDefault)
	if len(view.Days) != 0 {
		t.Errorf("log = %+v, want nothing: no javascript from Open VSX", view.Days)
	}

	// A feed narrows the week the same way, and with a source, to both.
	npm.Feeds = []string{"aikido"}
	openvsx.Feeds = []string{"aikido", "osv"}
	rows = []feedRow{openvsx, market, npm}
	if view = buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{feed: "aikido"}, falloutAny, sensDefault); view.WeeklyCount != 2 {
		t.Errorf("WeeklyCount = %d, want 2: the feed's own reports", view.WeeklyCount)
	}
	if view = buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{source: "npm", feed: "aikido"}, falloutAny, sensDefault); view.WeeklyCount != 1 {
		t.Errorf("WeeklyCount = %d, want 1: npm packages the feed reported", view.WeeklyCount)
	}
}

func TestFalloutVerificationFilter(t *testing.T) {
	uncorroborated := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "fresh", time.Hour)
	corroborated := hostileRow(testSHABare, "pypi", "python", "O2(CaEu)", "known", 2*time.Hour)
	corroborated.Corroborated = true
	rows := []feedRow{uncorroborated, corroborated}

	if got := falloutRowsInWindow(rows, falloutWeekOf(falloutTestNow, falloutTestNow), falloutAny, sensDefault); len(got) != 2 {
		t.Fatalf("all rows = %d, want 2", len(got))
	}
	if got := falloutRowsInWindow(rows, falloutWeekOf(falloutTestNow, falloutTestNow), falloutUncorroborated, sensDefault); len(got) != 1 || got[0].SHA256 != testSHAHero {
		t.Fatalf("uncorroborated rows = %+v, want only the fresh catch", got)
	}
	if got := falloutRowsInWindow(rows, falloutWeekOf(falloutTestNow, falloutTestNow), falloutCorroborated, sensDefault); len(got) != 1 || got[0].SHA256 != testSHABare {
		t.Fatalf("corroborated rows = %+v, want only the known catch", got)
	}

	for _, value := range []string{"", "0", "1"} {
		if _, err := parseFalloutVerification(value); err != nil {
			t.Errorf("verified=%q: unexpected error: %v", value, err)
		}
	}
	if _, err := parseFalloutVerification("maybe"); err == nil {
		t.Error("invalid verified value was accepted")
	}
}

// A download URL is what puts a catch in the log. A PURL alone does not: hopper
// gave the simulated solana_rpc_helpers-0.3.2-py3-none-any.whl (504f4c97…) one
// from its filename. Nor does a sighting alone: the ledger also cites
// reconstructions.
func TestFalloutNeedsAURL(t *testing.T) {
	fetched := hostileRow(shaN(1), "npm", "javascript", "O1(C)", "fetched", time.Hour)
	pkg := hostileRow(shaN(2), "npm", "javascript", "O1(C)", "pkg", time.Hour)
	pkg.URLHost = "cdn.example.com" // no source site, but the PURL names the package
	pkg.PURLBase = "pkg:npm/pkg"
	simulated := hostileRow(shaN(5), "python", "whl", "O1(C)", "solana-rpc-helpers", time.Hour)
	simulated.URLHost = ""
	simulated.PURLBase = "pkg:pypi/solana-rpc-helpers"
	simulated.LabelBad, simulated.ReviewedBad, simulated.Corroborated = true, true, true
	upload := hostileRow(shaN(3), "", "elf", "O1(C)", "upload", time.Hour)
	upload.URLHost = ""
	sighted := hostileRow(shaN(4), "", "elf", "O1(C)", "sighted", time.Hour)
	sighted.URLHost = ""
	sighted.Corroborated = true

	got := falloutRowsInWindow([]feedRow{fetched, pkg, simulated, upload, sighted}, falloutWeekOf(falloutTestNow, falloutTestNow), falloutAny, sensDefault)
	if len(got) != 2 || got[0].SHA256 != fetched.SHA256 || got[1].SHA256 != pkg.SHA256 {
		t.Fatalf("rows = %+v, want only the two catches with a URL", got)
	}
}

// Only a URL on one of forager's registries puts a catch in the log. A
// malware download site is where a collector picked the file up by hash, and
// a botnet's own host (the Mirai MIPS build at 5.231.240.207 that URLhaus
// listed) is no supply chain. A PURL still counts.
func TestFalloutKeepsOnlySourceURLs(t *testing.T) {
	var rows []feedRow
	for i, raw := range []string{
		"https://mb-api.abuse.ch/api/v1/",
		"https://urlhaus-api.abuse.ch/v1/download/" + shaN(0) + "/",
		"https://malshare.com/api.php",
		"https://tria.ge/api/v0/samples/x/sample",
		"https://www.virustotal.com/api/v3",
		"http://samples.virussign.com/samples/virussign.com_20260904_LimitedFree.zip",
		"https://www.filescan.io/api/files/" + shaN(0) + "?type=base64",
		"https://data.reversinglabs.com/api/oss/community/v2/free",
		"https://MB-API.ABUSE.CH:443/api/v1/",
		"http://5.231.240.207/bins/mips",
		"https://notnpmjs.org/x.tgz", // shares a suffix, not the registry
		"https://npmjs.org.evil.example/x.tgz",
		"https://evil.github.io/x.tgz", // github.io is listed per project
	} {
		r := hostileRow(shaN(byte(i)), "", "tar.gz", "O1(C)", "dropped", time.Hour)
		r.URLHost = hostOfURL(raw)
		rows = append(rows, r)
	}
	var want []string
	for i, raw := range []string{
		"https://registry.npmjs.org/x/-/x-1.0.0.tgz",
		"https://files.pythonhosted.org/packages/x.whl",
		"https://open-vsx.org/api/x/y/1.0.0/file/x.vsix",
		"https://Clients2.Google.com:443/service/update2/crx",
		"https://huggingface.co/x/y/resolve/main/model.bin",
		"https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_Linux_amd64.zip",
		"https://aur.archlinux.org/cgit/aur.git/snapshot/x.tar.gz",
		"https://updates.signal.org/desktop/apt/pool/s/signal-desktop/signal-desktop_8.28.0_amd64.deb",
		"https://2.na.dl.wireshark.org/win64/Wireshark-5.0.0-x64.exe",
	} {
		r := hostileRow(shaN(byte(20+i)), "", "tar.gz", "O1(C)", hostOfURL(raw), time.Hour)
		r.URLHost = hostOfURL(raw)
		rows = append(rows, r)
		want = append(want, r.Package)
	}
	packaged := hostileRow(shaN(30), "npm", "javascript", "O1(C)", "packaged", time.Hour)
	packaged.URLHost, packaged.PURLBase = "mb-api.abuse.ch", "pkg:npm/packaged"
	rows = append(rows, packaged)
	want = append(want, "packaged")

	got := falloutRowsInWindow(rows, falloutWeekOf(falloutTestNow, falloutTestNow), falloutAny, sensDefault)
	var kept []string
	for i := range got {
		kept = append(kept, got[i].Package)
	}
	if !slices.Equal(kept, want) {
		t.Errorf("kept %q, want %q", kept, want)
	}
}

// TestBuildFalloutViewQualifies pins the gate: a hostile catch reaches the log
// only when the LLM ran, left a summary, and graded the sample hostile itself
// — a blended-hostile verdict the LLM downgraded (or never scored) stays off —
// or when a review ruled it bad, which needs no LLM to agree.
func TestBuildFalloutViewQualifies(t *testing.T) {
	tune := func(pkg, why, grade string) feedRow {
		r := hostileRow(shaN(byte(len(pkg))), "npm", "javascript", "O1(C)", pkg, time.Hour)
		r.Why, r.LLMGrade = why, grade
		return r
	}
	rows := []feedRow{
		tune("no-summary", "", "hostile"),               // graded hostile but no LLM summary
		tune("llm-downgraded", "summary", "suspicious"), // LLM disagrees with the blend
		tune("no-llm-pass", "summary", ""),              // no LLM verdict at all
		tune("llm-hostile", "summary", "hostile"),       // LLM agrees — qualifies
	}
	reviewed := tune("reviewed-bad", "", "") // no LLM pass, but a review ruled it bad — qualifies
	reviewed.ReviewedBad = true
	rows = append(rows, reviewed)
	view := falloutTestView(rows, falloutTestNow, "")
	if view.WeeklyCount != 2 {
		t.Fatalf("WeeklyCount = %d, want 2 (llm-hostile and reviewed-bad)", view.WeeklyCount)
	}
	kept := map[string]bool{}
	for _, day := range view.Days {
		for _, row := range day.Rows {
			kept[row.Package] = true
		}
	}
	for _, pkg := range []string{"no-summary", "llm-downgraded", "no-llm-pass"} {
		if kept[pkg] {
			t.Errorf("%q should have been gated out of the log", pkg)
		}
	}
	for _, pkg := range []string{"llm-hostile", "reviewed-bad"} {
		if !kept[pkg] {
			t.Errorf("%q should have qualified for the log", pkg)
		}
	}
}

// Commodity-malware corpora (abuse.ch, tria.ge, virussign, ...) keep feeding
// the log Windows crimeware and maldocs, neither of which says anything about
// a dependency. A corpus row is off-topic when either its ecosystem or its
// file type says "loose OS binary" — the file type is what catches the bulk of
// a corpus, whose rows carry no ecosystem at all. tria.ge is dropped whole —
// it is a sandbox detonation queue, and an archive someone submitted to it is
// not a package a registry served. Registry and vendor feeds are untouched
// — including the Windows package managers, which share the "windows"
// ecosystem, and forager's vendor sources, whose whole job is to fetch a PE
// off the vendor's own download page. Their catches are what the log is for.
func TestFalloutOffTopicCorpusCatches(t *testing.T) {
	row := func(pkg, eco, fileType, feed string) feedRow {
		r := hostileRow(shaN(byte(len(pkg))), eco, fileType, "O1(C)", pkg, time.Hour)
		r.Feed = feed
		return r
	}
	rows := []feedRow{
		row("bazaar-pe", "windows", "pe", "bazaar"),       // crimeware dropper
		row("bazaar-maldoc", "document", "ole", "bazaar"), // weaponized document
		row("bazaar-dylib", "MacOS", "macho", "bazaar"),   // loose OS binary, mixed case
		row("malshare-apk", "android", "apk_android", "malshare"),
		row("bazaar-untyped-pe", "", "pe", "bazaar"),       // no ecosystem: the file type still tells
		row("virussign-untyped-pe", "", "PE", "virussign"), // ditto, mixed case
		row("corpus-elf", "", "elf", "bazaar"),             // commodity Linux binary
		row("corpus-tarball", "", "tar.gz", "bazaar"),      // corpus, but supply-chain shaped
		row("corpus-js", "javascript", "javascript", "bazaar"),
		row("triage-tarball", "", "tar.gz", "triage"), // tria.ge: a detonation queue, so not even these
		row("triage-js", "javascript", "javascript", "triage"),
		row("winget-poisoned", "windows", "pe", "winget"),  // registry feed: a real supply-chain catch
		row("brew-poisoned", "macos", "macho", "homebrew"), // ditto
		row("npm-squat", "javascript", "npm", "npm"),
		// A trojaned installer taken off the vendor's own download page is
		// the story the log exists to tell, and it is a PE like any other.
		// forager files a vendor fetch under the source's own name with the
		// "vendor" ecosystem, so it never reaches the corpus gates.
		row("ccleaner-trojaned", "vendor", "pe", "ccleaner"),
		row("nssm-backdoored", "vendor", "pe", "nssm"),
	}
	kept := map[string]bool{}
	for _, r := range falloutRowsInWindow(rows, falloutWeekOf(falloutTestNow, falloutTestNow), falloutAny, sensDefault) {
		kept[r.Package] = true
	}
	gated := []string{
		"bazaar-pe", "bazaar-maldoc", "bazaar-dylib", "malshare-apk",
		"bazaar-untyped-pe", "virussign-untyped-pe", "corpus-elf",
		"triage-tarball", "triage-js",
	}
	for _, pkg := range gated {
		if kept[pkg] {
			t.Errorf("%q is off-topic for fallout and should have been gated out", pkg)
		}
	}
	onTopic := []string{
		"corpus-tarball", "corpus-js", "winget-poisoned", "brew-poisoned", "npm-squat",
		"ccleaner-trojaned", "nssm-backdoored",
	}
	for _, pkg := range onTopic {
		if !kept[pkg] {
			t.Errorf("%q should have stayed in the log", pkg)
		}
	}
}

func TestBuildFalloutViewWindowLabel(t *testing.T) {
	rows := []feedRow{
		hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "new", time.Hour),
		hostileRow(testSHABare, "npm", "javascript", "O2(CC)", "older", 30*time.Hour),
	}
	// The current rolling seven-day window is named, not dated: it is still filling.
	if got := falloutTestView(rows, falloutTestNow, "").WindowLabel; got != "in the last week" {
		t.Errorf("current-window label = %q, want in the last week", got)
	}
	// A closed window is dated, inclusive of both ends, so the label says
	// exactly which seven days the page covers.
	last := falloutWeekOf(falloutTestNow.AddDate(0, 0, -7), falloutTestNow)
	archived := []feedRow{hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "old", 8*24*time.Hour)}
	view := buildFalloutView(archived, false, falloutTestNow, last, listFilter{}, falloutAny, sensDefault)
	if want := "22 Jul – 28 Jul"; view.WindowLabel != want {
		t.Errorf("archive label = %q, want %q", view.WindowLabel, want)
	}
	if view.WeeklyCount != 1 {
		t.Errorf("archive count = %d, want the one catch that week", view.WeeklyCount)
	}
	// A snapshot that gave up before the far edge of the window must not
	// claim the whole week — it names the oldest day it actually reached.
	trunc := buildFalloutView(rows, true, falloutTestNow, falloutWeekOf(falloutTestNow, falloutTestNow), listFilter{}, falloutAny, sensDefault)
	if want := "since " + falloutTestNow.Add(-30*time.Hour).Format("2 Jan"); trunc.WindowLabel != want {
		t.Errorf("truncated label = %q, want %q", trunc.WindowLabel, want)
	}
}

// TestBuildFalloutViewViewerZone pins the reader's-calendar rule at the hour
// it used to break: 21:51 in New York is already the next day in UTC, so a
// UTC-grouped log titled the reader's own Friday "YESTERDAY" and split its
// evening off into a second band.
func TestBuildFalloutViewViewerZone(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("no zone database: %v", err)
	}
	utcNow := time.Date(2026, 8, 15, 1, 51, 0, 0, time.UTC) // Fri 21:51 in New York
	rows := []feedRow{
		// Fri 18:00 in New York; Friday in both zones.
		hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "afternoon", 3*time.Hour+51*time.Minute),
		// Fri 20:30 in New York, but already Saturday in UTC.
		hostileRow(testSHABare, "pypi", "python", "O2(CaEu)", "evening", time.Hour+21*time.Minute),
	}
	for i := range rows {
		rows[i].AnalyzedAt = utcNow.Add(rows[i].AnalyzedAt.Sub(falloutTestNow))
	}

	view := falloutTestView(rows, utcNow.In(ny), "")
	if len(view.Days) != 1 {
		t.Fatalf("bands = %d, want 1: both catches happened on the reader's Friday", len(view.Days))
	}
	band := view.Days[0]
	if band.Label != "Today" {
		t.Errorf("band label = %q, want Today: it is still Friday in New York", band.Label)
	}
	if band.Date != "Fri 14 Aug" {
		t.Errorf("band date = %q, want Fri 14 Aug", band.Date)
	}
	if len(band.Rows) != 2 {
		t.Errorf("band rows = %d, want 2 (the 20:30 catch belongs to the reader's Friday)", len(band.Rows))
	}

	// The same instant read in UTC is what the reader was complaining about.
	if utc := falloutTestView(rows, utcNow, ""); len(utc.Days) != 2 || utc.Days[1].Label != "Yesterday" {
		t.Errorf("UTC view = %d bands (second %q), want 2 with YESTERDAY — the behavior this fix replaces",
			len(utc.Days), utc.Days[len(utc.Days)-1].Label)
	}
}

func TestViewerLocation(t *testing.T) {
	tests := []struct {
		name   string
		cookie string // "" means no cookie at all
		want   string
	}{
		{"no cookie", "", "UTC"},
		{"iana zone", "America/New_York", "America/New_York"},
		{"utc", "UTC", "UTC"},
		{"underscored and signed", "Etc/GMT+5", "Etc/GMT+5"},
		{"empty value", "=", "UTC"},
		{"server zone refused", "Local", "UTC"},
		{"unknown zone", "Mars/Olympus_Mons", "UTC"},
		{"traversal", "../../etc/passwd", "UTC"},
		{"overlong", strings.Repeat("A", maxTZNameLen+1), "UTC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/fallout", http.NoBody)
			if tt.cookie != "" {
				r.Header.Set("Cookie", tzCookieName+"="+strings.TrimPrefix(tt.cookie, "="))
			}
			if got := viewerLocation(r).String(); got != tt.want {
				t.Errorf("viewerLocation(%q) = %q, want %q", tt.cookie, got, tt.want)
			}
		})
	}
}

// Every catch lands in a thread or on a line of its own: none is dropped,
// however many one sector has.
func TestThreadRowsKeepsEveryCatch(t *testing.T) {
	var rows []feedRow
	for i := range 6 {
		rows = append(rows, hostileRow(shaN(byte(i)), "npm", "javascript", "O1(C"+string(rune('A'+i))+")", "pkg", time.Hour))
	}
	rows = append(rows, hostileRow(testSHABare, "crates", "rust", "H2(ExPe)", "rare", time.Hour))
	lines := threadRows(rows, nil, nil, len(rows))
	threads := 0
	for i := range lines {
		if lines[i].IsThread() {
			threads++
		}
	}
	if threads != 0 || len(lines) != len(rows) {
		t.Errorf("%d threads among %d lines, want 0 among %d", threads, len(lines), len(rows))
	}
}

// A thread is one provider's catches of one shape with an objective.
func TestFalloutThreadKey(t *testing.T) {
	npm := func(formula string) feedRow {
		r := hostileRow(testSHAHero, "npm", "javascript", formula, "pkg", time.Hour)
		r.PURLBase = "pkg:npm/pkg"
		return r
	}
	pypi := func(formula string) feedRow {
		r := npm(formula)
		r.PURLBase = "pkg:pypi/pkg"
		return r
	}
	site := func(formula string) feedRow { // no PURL: the host it was fetched from
		r := npm(formula)
		r.PURLBase = ""
		return r
	}
	tests := []struct {
		name string
		a, b feedRow
		same bool
	}{
		{"counts apart", npm("O3(CCa2)H(Db)"), npm("O1(CaC)H₄(Db₂)"), true},
		{"another shape", npm("O3(CCa2)"), npm("O3(CEu)"), false},
		{"another provider", npm("O(C)"), pypi("O(C)"), false},
		{"a source site without a PURL", site("O(C)"), site("O₂(C)"), true},
		{"a PURL against its host", npm("O(C)"), site("O(C)"), false},
	}
	for _, tc := range tests {
		ka, kb := falloutThreadKey(&tc.a), falloutThreadKey(&tc.b)
		if ka == "" || (ka == kb) != tc.same {
			t.Errorf("%s: keys %q and %q, want same=%v", tc.name, ka, kb, tc.same)
		}
	}
	for _, formula := range []string{"H₂(Db₂Os)", "Os(Db)", "", "not a formula"} {
		if r := npm(formula); falloutThreadKey(&r) != "" {
			t.Errorf("%q threads; a shape with no objective must not", formula)
		}
	}
	if r := npm("O"); falloutThreadKey(&r) == "" {
		t.Error("a bare O is an objective and threads")
	}
}

func TestFalloutThreadHeading(t *testing.T) {
	mk := func(id byte, pkg, ver, formula string, age time.Duration) feedRow {
		r := hostileRow(shaN(id), "javascript", "javascript", formula, pkg, age)
		r.PURLBase = "pkg:npm/" + pkg
		r.Version = ver
		return r
	}

	// One PURL across multiple versions: show just the name, no version.
	samePURL := []feedRow{
		mk(1, "gs-uitk-string-utils", "4.999.999", "O(Eu)H(CmDb)", 5*time.Hour),
		mk(2, "gs-uitk-string-utils", "6.999.999", "O(Eu)H(CmDb)", 3*time.Hour),
		mk(3, "gs-uitk-string-utils", "20.999.999", "O(Eu)H(CmDb)", time.Hour),
	}
	threads := threadRows(samePURL, nil, nil, len(samePURL))
	if len(threads) != 1 || threads[0].Name() != "gs-uitk-string-utils" || threads[0].Chip != "3 versions" {
		t.Fatalf("same-PURL thread = %q %q (n=%d), want %q %q", threads[0].Name(), threads[0].Chip, len(threads), "gs-uitk-string-utils", "3 versions")
	}
	// Under the package's name, each member goes by its version.
	if got := threads[0].Members[0].Name(); got != "20.999.999" {
		t.Errorf("newest member = %q, want its version alone", got)
	}

	// Multiple PURLs in one shape thread: the exemplar's name without its
	// version, the top-downloaded member, and a count of the others.
	multiPURL := []feedRow{
		mk(1, "gs-uitk-string-utils", "4.999.999", "O(Eu)H(CmDb)", 6*time.Hour),
		func() feedRow {
			r := mk(2, "gs-uitk-array-utils", "6.999.999", "O(Eu)H(CmDb)", 2*time.Hour)
			r.Downloads = 5000
			return r
		}(),
		mk(3, "gs-uitk-date-utils", "9.999.999", "O(Eu)H(CmDb)", time.Hour),
	}
	threads = threadRows(multiPURL, nil, nil, len(multiPURL))
	if len(threads) != 1 || threads[0].Name() != "gs-uitk-array-utils" || threads[0].Chip != "3 names" {
		t.Fatalf("multi-PURL thread = %q %q (n=%d), want %q %q", threads[0].Name(), threads[0].Chip, len(threads), "gs-uitk-array-utils", "3 names")
	}
	// Among several packages a member keeps its whole name.
	if got := threads[0].Members[0].Name(); got != "gs-uitk-date-utils 9.999.999" {
		t.Errorf("newest member = %q, want its name and version", got)
	}
	// The thread offers the search for its exemplar's shape.
	if got, want := threads[0].Hunt, "/firehose?mol=O%28Eu%29H%28CmDb%29"; got != want {
		t.Errorf("hunt = %q, want %q", got, want)
	}

	// Same-package burst (no objective shape): just the name, no version.
	burst := []feedRow{
		mk(1, "burst-pkg", "1.0.1", "", 4*time.Hour),
		mk(2, "burst-pkg", "1.0.2", "", 2*time.Hour),
		mk(3, "burst-pkg", "1.0.3", "", time.Hour),
	}
	threads = threadRows(burst, nil, nil, len(burst))
	if len(threads) != 1 || threads[0].Name() != "burst-pkg" || threads[0].Chip != "3 versions" {
		t.Fatalf("package-burst thread = %q %q (n=%d), want %q %q", threads[0].Name(), threads[0].Chip, len(threads), "burst-pkg", "3 versions")
	}
	if threads[0].Hunt != "" {
		t.Errorf("a thread with no shape offers a search: %q", threads[0].Hunt)
	}
}

func TestNormalizeFalloutIdentity(t *testing.T) {
	// Threat-feed import: sha as the package name, readable filename behind
	// it — the filename must lead.
	bazaar := feedRow{SHA256: testSHAHero, Package: testSHAHero, Version: "x1", Filename: "invoice_scan.exe"}
	normalizeFalloutIdentity(&bazaar)
	if got := bazaar.Headline(); got != "invoice_scan.exe" {
		t.Errorf("bazaar headline = %q, want the filename", got)
	}
	// Wholly anonymous: sha everywhere shortens to the sha prefix.
	anon := feedRow{SHA256: testSHABare, Package: testSHABare, Filename: testSHABare + ".elf"}
	normalizeFalloutIdentity(&anon)
	if got := anon.Headline(); got != shortSHA(testSHABare)+"…" {
		t.Errorf("anonymous headline = %q, want %q", got, shortSHA(testSHABare)+"…")
	}
	// A named row is untouched.
	named := feedRow{SHA256: testSHARow, RegistryTitle: "Volume Max", Package: "abcdef", Version: "1.2"}
	normalizeFalloutIdentity(&named)
	if got := named.Headline(); got != "Volume Max 1.2" {
		t.Errorf("named headline = %q, want unchanged", got)
	}
}

func TestDecorateFalloutRowsRibbons(t *testing.T) {
	blast := hostileRow(testSHAHero, "chrome", "crx", "O4(AlCCa2)", "pdf-tool", time.Hour)
	blast.Downloads = 128000
	blast.Corroborated = true
	first := hostileRow(testSHABare, "aur", "shell", "H2(ExPe)", "librewolf", 2*time.Hour)
	rows := []falloutRow{{feedRow: blast}, {feedRow: first}}
	decorateFalloutRows(rows, falloutTestNow)
	if rows[0].Ribbon != "biggest blast radius" {
		t.Errorf("blast ribbon = %q", rows[0].Ribbon)
	}
	if rows[1].Ribbon != "first seen anywhere" {
		t.Errorf("first-seen ribbon = %q", rows[1].Ribbon)
	}
	if rows[0].HeatClass != "heat-2" || rows[1].HeatClass != "heat-2" {
		t.Errorf("decay classes = %q/%q, want heat-2 under six hours", rows[0].HeatClass, rows[1].HeatClass)
	}
}

func TestParseFormulaGroups(t *testing.T) {
	groups := parseFormulaGroups("O3(CCa2)H2")
	if len(groups) != 2 {
		t.Fatalf("groups = %+v, want 2", groups)
	}
	if groups[0].Lead != "O" || strings.Join(groups[0].Members, ",") != "C,Ca,Ca" {
		t.Errorf("composite group = %+v, want O(C,Ca,Ca)", groups[0])
	}
	if groups[1].Lead != "" || strings.Join(groups[1].Members, ",") != "H,H" {
		t.Errorf("standalone group = %+v, want (H,H)", groups[1])
	}
	// Subscripted digits (the display form) parse identically, and huge
	// member counts cap instead of minting undrawable atoms.
	if got := parseFormulaGroups("H₂(Cm₆₅Db₃₉)"); len(got) != 1 || len(got[0].Members) != 2*molRingMax {
		t.Errorf("subscripted groups = %+v, want one group with capped members", got)
	}
	if got := parseFormulaGroups(""); got != nil {
		t.Errorf("empty formula groups = %+v, want nil", got)
	}
}

func TestFalloutTemplateRenders(t *testing.T) {
	tmpl, err := template.New("fallout.html").Funcs(templateFuncsForTest()).
		ParseFS(templatesFS, "templates/base.html", "templates/fallout.html")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	thread := hostileRow(testSHAHero, "npm", "javascript", "O3(CCa2)", "solana-web3-utils", 2*time.Hour)
	thread.TimeAgo = "2h ago"
	thread.ReviewedBad = true
	thread.Fresh = true
	member := hostileRow(testSHARow, "npm", "javascript", "O1(CCa)", "solana-web3-utilz", 3*time.Hour)
	single := hostileRow(testSHABare, "aur", "shell", "H2(ExPe)", "librewolf-fix-bin", 4*time.Hour)
	single.Fresh = true
	rows := []falloutRow{{
		feedRow:   thread,
		Members:   []feedRow{thread, member},
		Chip:      "+22",
		ChipTitle: "23 catches under 23 names that behave alike",
		Hunt:      "/firehose?mol=O%28CCa%29",
		HeatClass: "heat-2",
		Ribbon:    "biggest blast radius",
	}, {
		// A catch in no thread is a plain row.
		feedRow: single,
	}}
	day := falloutDay{
		Label:   "Today",
		Summary: "24 packages · 24 catches",
		ID:      "day-2026-08-04",
		Date:    "Tue 4 Aug",
		Count:   24,
		First:   3,
		Today:   true,
		Rows:    rows,
	}
	data := falloutPageData{
		Heading:       "Fallout",
		Lede:          "Supply-chain attacks.",
		Feed:          "/v2/fallout.atom",
		Nonce:         "test-script-nonce",
		HasHopper:     true,
		CurrentWeek:   true,
		WeeklyCount:   47,
		ShownCount:    47,
		FirstCount:    3,
		FirstURL:      "/fallout?first=1",
		Chart:         falloutChart([]falloutDay{{ID: "day-2026-08-04", Summary: "24 packages · 24 catches", Count: 24, day: "2026-08-04"}}, falloutWeekStart(falloutTestNow), falloutTestNow, ""),
		WindowLabel:   "in the last week",
		MeterSegs:     []bool{true, true, false, false, false, false},
		AllSectorsURL: "/fallout",
		OlderURL:      "/fallout?week=2026-07-22",
		CurrentURL:    "/fallout",
		Sectors: []falloutSector{
			{Ecosystem: "npm", Color: "red", Count: 24, URL: "/fallout?ecosystem=npm"},
		},
		Days: []falloutDay{day, {ID: "day-2026-08-03", Label: "Yesterday"}},
	}
	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	html := sb.String()
	if out := os.Getenv("PRISM_RENDER_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(html), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{
		`<h1>Fallout</h1>`,
		`<p class="lede">Supply-chain attacks.</p>`,
		// A thread is one row over its catches, in a single row's grammar: a
		// linked name, then the chip that counts what it folds. It starts open:
		// what a reader needs is not kept behind another click.
		`<div class="thread">`,
		`<button type="button" class="thread-chip" aria-expanded="true" aria-controls="members-` + testSHAHero + `" title="23 catches under 23 names that behave alike">&#43;22</button>`,
		`<div class="thread-body" id="members-` + testSHAHero + `">`,
		`<button type="submit" class="apply-filters">Apply</button>`,
		`aria-label="Copy SHA-256 ` + testSHARow[:12] + `"`,
		// It lists every catch with its whole hash. The thread's own package
		// is not named again: its catch is a hash that links. A lookalike
		// with no version goes by its name, which is its link, beside the
		// date it was seen. The thread offers the search for its shape, and
		// copies the lot.
		`<li class="member">`,
		`<span class="member-name"></span>`,
		`<span class="member-mark"><svg class="review-mark bad"`,
		`<a class="file-sha" href="/` + testSHAHero + `" title="solana-web3-utils, seen 2026-08-04 10:00 UTC">` + testSHAHero + `</a>`,
		`<span class="member-name"><a class="file-link" href="/` + testSHARow + `" title="solana-web3-utilz"><span class="nm">solana-web3-utilz</span></a></span>`,
		`<span class="member-ver"></span>`,
		`class="file-sha">` + testSHARow + `</span><button type="button" hidden class="hash-copy"`,
		`<a class="hunt" href="/firehose?mol=O%28CCa%29" title="Search every indexed file for this malecule shape">Similar files</a>`,
		`<button type="button" class="copy-hashes" hidden>Copy 2 hashes</button>`,
		`href="/` + testSHAHero + `"`,
		`href="/` + testSHARow + `"`,
		`href="/` + testSHABare + `"`,
		// The ecosystem menu: every sector, each choice its own address.
		`<option value="/fallout" selected>All ecosystems (47)</option>`,
		`<option value="/fallout?ecosystem=npm">npm (24)</option>`,
		`<b>47 in the last week</b>`,
		`<a class="firsts" href="/fallout?first=1" title="Verified first against monitored feeds">3 first discoveries</a>`,
		// The last 7 days as bars, today's linked to its band.
		`<a class="chart-day is-today" href="#day-2026-08-04" title="Tue 4 Aug: 24 packages · 24 catches">`,
		// The day head links to itself, so a day can be cited.
		`class="day-band" id="day-2026-08-04"`,
		`href="#day-2026-08-04">Today</a>`,
		`<a class="skip" href="#day-2026-08-03">Skip to Yesterday</a>`,
		`class="day-date">Tue 4 Aug</span>`,
		`class="day-stats">24 packages · 24 catches</span>`,
		`class="row is-fresh"`,
		// The window nav: a link back 7 days through the archive, and no forward
		// link on the most recent 7 days.
		`href="/fallout?week=2026-07-22" rel="prev"`,
		`<span class="off" title="Most recent 7 days">`,
		// The time-zone probe: nonced so CSP admits it, and naming the cookie
		// viewerLocation reads back.
		`<script nonce="test-script-nonce">`,
		"resolvedOptions().timeZone",
		"'" + tzCookieName + "=' + zone",
		// The page advertises its own feed, not Malware's.
		`title="OpenHash: Fallout" href="/v2/fallout.atom"`,
		`href="/v2/fallout.atom">Atom feed</a>`,
		// Every page can be skipped past its header to the content.
		`<a class="skip" href="#main">`,
		`<main class="page" id="main">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered fallout page missing %q", want)
		}
	}
	// A review belongs to the specific catch, even when it leads a thread.
	if got := strings.Count(html, `class="review-mark bad"`); got != 1 {
		t.Errorf("hostile review marks = %d, want 1", got)
	}
	// Fallout has no sightings toggle, and nothing of the waves it once drew.
	for _, unwanted := range []string{`id="feeds-filter"`, "<summary", "wave"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("rendered fallout page has %q", unwanted)
		}
	}
	// A page that reloads itself loses the reader's place and cannot be
	// stopped (WCAG 2.2.1).
	if strings.Contains(html, "http-equiv") {
		t.Error("fallout page must not refresh itself")
	}
	// Strict style-src CSP forbids inline style attributes.
	if strings.Contains(html, ` style="`) {
		t.Error("fallout page must not use inline style attributes")
	}
}

func TestFalloutDaySummary(t *testing.T) {
	// Packages lead only when threads fold several catches of one.
	if got := falloutDaySummary(9, 9); got != "9 catches" {
		t.Errorf("summary(9,9) = %q", got)
	}
	if got := falloutDaySummary(1, 24); got != "1 package · 24 catches" {
		t.Errorf("summary(1,24) = %q", got)
	}
	if got := falloutDaySummary(21, 143); got != "21 packages · 143 catches" {
		t.Errorf("summary(21,143) = %q", got)
	}
}

// TestFalloutWeekOf pins the rolling 7-day calendar the archive is cut on:
// a window covers the seven calendar days ending on t, knows whether it is the
// current rolling window, and steps back/forward seven days at a time without
// ever pointing into the future or past the archive floor.
func TestFalloutWeekOf(t *testing.T) {
	// falloutTestNow is Tue Aug 4 2026; its rolling 7-day window is Jul 29 – Aug 4.
	now := falloutTestNow
	for _, tt := range []struct {
		name  string
		day   time.Time
		start string
	}{
		{"tuesday", now, "2026-07-29"},
		{"monday is still seven days back", time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC), "2026-07-28"},
		{"end of day stays on same window", time.Date(2026, 8, 4, 23, 59, 59, 0, time.UTC), "2026-07-29"},
		{"seven days earlier", now.AddDate(0, 0, -7), "2026-07-22"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := falloutWeekOf(tt.day, now).Date; got != tt.start {
				t.Errorf("week of %s = %s, want %s", tt.day.Format(time.RFC3339), got, tt.start)
			}
		})
	}

	current := falloutWeekOf(now, now)
	if !current.Current || current.Next != "" {
		t.Errorf("current window: Current=%v Next=%q, want true and no forward link", current.Current, current.Next)
	}
	if current.Prev != "2026-07-22" {
		t.Errorf("current window Prev = %q, want 2026-07-22", current.Prev)
	}
	if !current.End.Equal(current.Start.AddDate(0, 0, 7)) {
		t.Errorf("window [%v, %v) is not seven days", current.Start, current.End)
	}

	// An archived window not aligned to today's rolling boundary clamps Next to
	// the current window rather than pointing into the future.
	unaligned := falloutWeekFrom(time.Date(2026, 7, 27, 0, 0, 0, 0, time.UTC), now)
	if unaligned.Next != "2026-07-29" || unaligned.Prev != "2026-07-20" {
		t.Errorf("unaligned window: Prev=%q Next=%q, want 2026-07-20 and 2026-07-29", unaligned.Prev, unaligned.Next)
	}

	// The oldest window the archive reaches still has a forward link and no
	// backward one — the floor is where the older link stops being offered.
	floor := falloutWeekOf(now.AddDate(0, 0, -7*falloutArchiveWeeks), now)
	if floor.Prev != "" {
		t.Errorf("archive floor Prev = %q, want no older link", floor.Prev)
	}
	if floor.Next == "" || floor.Current {
		t.Errorf("archive floor: Next=%q Current=%v, want a forward link and not current", floor.Next, floor.Current)
	}

	// The chart on the current rolling window covers the last 7 days ending
	// today, with Today last and no ahead days.
	bars := falloutChart(nil, current.Start, now, "")
	if len(bars) != 7 || bars[0].Label != "Wed" || bars[6].Label != "Tue" || !bars[6].Today {
		t.Errorf("rolling chart bars = %+v, want Wed..Tue with Tue today", bars)
	}
	for i, b := range bars {
		if b.Ahead {
			t.Errorf("bar %d (%s) marked Ahead on rolling 7-day window", i, b.Label)
		}
	}
}

// TestParseFalloutWeek covers what a ?week= value may be. The out-of-range
// cases are the ones that matter to more than the reader: each rejected value
// is a week snapshot that never gets built or cached.
func TestParseFalloutWeek(t *testing.T) {
	now := falloutTestNow
	for _, tt := range []struct {
		name, raw, want string
		wantErr         bool
	}{
		{name: "empty is the rolling last 7 days", raw: "", want: "2026-07-29"},
		{name: "the previous 7 days", raw: "2026-07-22", want: "2026-07-22"},
		{name: "any archived start date stays exact", raw: "2026-07-27", want: "2026-07-27"},
		{name: "whitespace", raw: "  2026-07-22  ", want: "2026-07-22"},
		{name: "not a date", raw: "last-week", wantErr: true},
		{name: "not a date at all", raw: "../../etc/passwd", wantErr: true},
		{name: "extends past today", raw: "2026-07-30", wantErr: true},
		{name: "next week", raw: "2026-08-10", wantErr: true},
		{name: "older than the archive", raw: "2020-01-06", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			week, err := parseFalloutWeek(tt.raw, now)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("week=%q resolved to %s, want an error", tt.raw, week.Date)
				}
				return
			}
			if err != nil {
				t.Fatalf("week=%q: %v", tt.raw, err)
			}
			if week.Date != tt.want {
				t.Errorf("week=%q resolved to %s, want %s", tt.raw, week.Date, tt.want)
			}
		})
	}

	// The current rolling window is reachable by its own start date as well as
	// by the bare URL, and both know they are current — otherwise the dated
	// form would render a "newer" link to nowhere.
	dated, err := parseFalloutWeek("2026-07-29", now)
	if err != nil || !dated.Current {
		t.Errorf("dated current window: Current=%v err=%v, want current", dated.Current, err)
	}
	if dated.param() != "" {
		t.Errorf("current window param = %q, want the bare /fallout", dated.param())
	}
}

// TestFalloutWeekSnapshotArgs pins the property that keeps one snapshot
// serving every reader: the fetched window depends only on the week's date,
// and it contains that week as any zone on earth cuts it.
func TestFalloutWeekSnapshotArgs(t *testing.T) {
	now := falloutTestNow
	args := falloutWeekOf(now, now).snapshotArgs()
	if args.criticality != "hostile" {
		t.Errorf("criticality = %q, want hostile", args.criticality)
	}
	if args.exceptLabels != "good" {
		t.Errorf("exceptLabel = %q, want good: a file cleared as good must stay off the log", args.exceptLabels)
	}
	if !args.traceable {
		t.Error("traceable unset: the week would page through corpus files the log drops")
	}
	for _, zone := range []string{"Pacific/Kiritimati", "America/New_York", "Pacific/Midway", "UTC"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skipf("no zone database: %v", err)
		}
		reader := falloutWeekOf(now.In(loc), now.In(loc))
		if reader.Date != "2026-07-29" {
			// Kiritimati is far enough ahead that "now" can already be the next
			// calendar day there; that is a different window's snapshot, not a gap.
			continue
		}
		if reader.Start.Before(args.since) || reader.End.After(args.until) {
			t.Errorf("%s week [%v, %v) escapes the fetched window [%v, %v)",
				zone, reader.Start, reader.End, args.since, args.until)
		}
		if got := falloutWeekOf(now.In(loc), now.In(loc)).snapshotArgs(); got != args {
			t.Errorf("%s: snapshot args differ from UTC's — the cache key is not zone-independent", zone)
		}
	}
}

func TestFalloutURL(t *testing.T) {
	for _, tt := range []struct {
		name, week, eco, source, feed, verified, want string
		sens                                          sensitivity
	}{
		{name: "the log's front door", sens: sensDefault, want: "/fallout"},
		{name: "a week", week: "2026-07-27", sens: sensDefault, want: "/fallout?week=2026-07-27"},
		{name: "an ecosystem", eco: "vscode", sens: sensDefault, want: "/fallout?eco=vscode"},
		{name: "a source", source: "openvsx", sens: sensDefault, want: "/fallout?source=openvsx"},
		{name: "a feed", feed: "aikido", sens: sensDefault, want: "/fallout?feed=aikido"},
		{
			name: "filters ride along with the week", week: "2026-07-27", eco: "vscode", source: "openvsx", feed: "osv", verified: "1", sens: sensDefault,
			want: "/fallout?eco=vscode&feed=osv&source=openvsx&verified=1&week=2026-07-27",
		},
		{name: "the default sensitivity is unspelled", sens: sensDefault, want: "/fallout"},
		{name: "a sensitivity", sens: 0, want: "/fallout?sensitivity=0"},
		{name: "a sensitivity with the week", week: "2026-07-27", sens: 8, want: "/fallout?sensitivity=8&week=2026-07-27"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := listFilter{eco: tt.eco, source: tt.source, feed: tt.feed}
			if got := falloutURL(tt.week, f, tt.verified, tt.sens); got != tt.want {
				t.Errorf("falloutURL(%q, %+v, %q, %d) = %q, want %q", tt.week, f, tt.verified, tt.sens, got, tt.want)
			}
		})
	}
}

// TestBuildFalloutViewArchiveWeek renders a closed week: only its own catches,
// under weekday bands rather than TODAY, and the sector strip counting the
// week it names rather than the one in progress.
func TestBuildFalloutViewArchiveWeek(t *testing.T) {
	now := falloutTestNow
	last := falloutWeekOf(now.AddDate(0, 0, -7), now)
	rows := []feedRow{
		hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "this-week", time.Hour),
		hostileRow(testSHABare, "pypi", "python", "O2(CaEu)", "last-week", 8*24*time.Hour),
		hostileRow(testSHARow, "npm", "javascript", "O3(CC)", "long-ago", 30*24*time.Hour),
	}

	view := buildFalloutView(rows, false, now, last, listFilter{}, falloutAny, sensDefault)
	if view.WeeklyCount != 1 {
		t.Fatalf("archive week count = %d, want only last week's catch", view.WeeklyCount)
	}
	if len(view.Days) != 1 {
		t.Fatalf("bands = %d, want 1", len(view.Days))
	}
	if got := view.Days[0].Label; got != "Monday" {
		t.Errorf("archive band label = %q, want the weekday — TODAY belongs to the live week", got)
	}
	if len(view.Sectors) != 1 || view.Sectors[0].Ecosystem != "pypi" {
		t.Errorf("archive sectors = %+v, want pypi alone", view.Sectors)
	}
	// The meter reads the newest day the week actually holds, so an archive
	// week still lights it instead of reading empty.
	lit := 0
	for _, on := range view.MeterSegs {
		if on {
			lit++
		}
	}
	if lit == 0 {
		t.Error("archive meter is dark: it should read the week's own last day")
	}
}

// TestFalloutWeekBoundaryIsHalfOpen: a catch at the stroke of Monday belongs
// to the week that is starting, and to exactly one week.
func TestFalloutWeekBoundaryIsHalfOpen(t *testing.T) {
	now := falloutTestNow
	current := falloutWeekOf(now, now)
	previous := falloutWeekOf(now.AddDate(0, 0, -7), now)

	row := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "midnight", 0)
	row.AnalyzedAt = current.Start
	rows := []feedRow{row}

	if got := falloutRowsInWindow(rows, current, falloutAny, sensDefault); len(got) != 1 {
		t.Errorf("midnight catch in the week it opens = %d rows, want 1", len(got))
	}
	if got := falloutRowsInWindow(rows, previous, falloutAny, sensDefault); len(got) != 0 {
		t.Errorf("midnight catch in the week it closes = %d rows, want 0", len(got))
	}
}

// TestHandleFalloutWeekParam drives the handler itself: the week reaches the
// page, its filters ride the nav and the strip links, and an unusable ?week=
// falls back to the week in progress rather than erroring — the same
// forgiveness the other filters get.
func TestHandleFalloutWeekParam(t *testing.T) {
	saved := falloutTemplate
	t.Cleanup(func() { falloutTemplate = saved })
	tmpl, err := template.New("fallout.html").Funcs(templateFuncsForTest()).
		ParseFS(templatesFS, "templates/base.html", "templates/fallout.html")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	falloutTemplate = tmpl

	// Without hopper the page renders its empty state, which is all this test
	// needs: the week plumbing runs before any query.
	get := func(target string) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		r.AddCookie(&http.Cookie{Name: tzCookieName, Value: "UTC"})
		handleFallout(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", target, w.Code)
		}
		return w.Body.String()
	}

	now := time.Now().UTC()
	week := falloutWeekOf(now, now)
	older := week.Prev
	if older == "" {
		t.Fatal("the current window should always offer an older 7-day window")
	}

	live := get("/fallout")
	if !strings.Contains(live, "in the last week") {
		t.Error("the bare log should be titled in the last week")
	}
	if !strings.Contains(live, `href="/fallout?week=`+older+`"`) {
		t.Errorf("the bare log has no link back to %s:\n%s", older, live)
	}

	// An archive window, with a verification filter that must survive every
	// link the page draws.
	archive := get("/fallout?week=" + older + "&verified=1")
	if strings.Contains(archive, "in the last week") {
		t.Error("an archive window must not be titled in the last week")
	}
	before := falloutWeekFrom(week.Start.AddDate(0, 0, -14), now)
	for _, want := range []string{
		// The older step keeps the filter and walks seven more days back.
		"verified=1&amp;week=" + before.Date,
		`href="/fallout?verified=1"`, // the way back to the live window
	} {
		if !strings.Contains(archive, want) {
			t.Errorf("archive page missing %q:\n%s", want, archive)
		}
	}

	// Unusable weeks: neither may reach the template as anything but the
	// rolling last 7 days.
	for _, bad := range []string{"?week=tomorrow", "?week=2000-01-03", "?week=" + now.AddDate(0, 0, 30).Format(falloutWeekLayout)} {
		if page := get("/fallout" + bad); !strings.Contains(page, "in the last week") {
			t.Errorf("GET /fallout%s did not fall back to the rolling last 7 days", bad)
		}
	}
}

// TestFormulaTiers pins the tile rendering of a formula: tiers in formula
// order, atoms folded back to a count, and names resolved for the tiles.
func TestFormulaTiers(t *testing.T) {
	tiers := formulaTiers("O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa)")
	if len(tiers) != 3 || tiers[0].Tier != "O" || tiers[1].Tier != "H" || tiers[2].Tier != "Md" {
		t.Fatalf("tiers = %+v, want O, H, Md", tiers)
	}
	if got := tiers[0].Atoms; len(got) != 4 || got[1].Symbol != "Eu" || got[1].Count != 2 || got[1].Name != "exfiltration" {
		t.Errorf("objective atoms = %+v, want Al, Eu₂ (exfiltration), Ca, Dy", got)
	}
	if got := tiers[1].Atoms[2]; got.Symbol != "Db" || got.Count != 5 {
		t.Errorf("behaviour Db = %+v, want count 5", got)
	}
	if got := formulaTiers("O1(C)H2"); len(got) != 2 || got[1].Tier != "" || got[1].Atoms[0].Count != 2 {
		t.Errorf("standalone atoms = %+v, want a tierless row with H₂", got)
	}
	if got := formulaTiers(""); got != nil {
		t.Errorf("empty formula = %+v, want nil", got)
	}
}

// TestLiveFeedArgs pins which rolling 7-day fallout windows the live pre-cache
// tier keeps current: every calendar date currently active somewhere between
// UTC-12 and UTC+14.
func TestLiveFeedArgs(t *testing.T) {
	tests := []struct {
		name string
		now  time.Time
		want []string // window start dates, after the Malware list
	}{
		{"early utc, west still yesterday", time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC), []string{"2026-12-02", "2026-12-03"}},
		{"midday overlap, three civil dates active", time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC), []string{"2026-12-02", "2026-12-03", "2026-12-04"}},
		{"afternoon utc, east already tomorrow", time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC), []string{"2026-12-03", "2026-12-04"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := liveFeedArgs(tc.now)
			if len(got) != len(tc.want)+1 {
				t.Fatalf("got %d views, want %d", len(got), len(tc.want)+1)
			}
			if malware := malwareArgs(false); feedCacheKey(&got[0]) != feedCacheKey(&malware) {
				t.Errorf("first view = %q, want the Malware list", feedCacheKey(&got[0]))
			}
			for i, date := range tc.want {
				day, err := time.Parse(falloutWeekLayout, date)
				if err != nil {
					t.Fatal(err)
				}
				want := falloutWeekFrom(day, tc.now).snapshotArgs()
				if feedCacheKey(&got[i+1]) != feedCacheKey(&want) {
					t.Errorf("view %d = %q, want window %s", i+1, feedCacheKey(&got[i+1]), date)
				}
			}
		})
	}
}

// TestFalloutGraded pins the fallout grade: the fewer distinct sources accuse
// a catch, the stricter atomscan's FPR level must be relative to its model's
// cutoff (sens 5 = 1× cutoff, halving below 5 and doubling above 5; 1 accuser
// adds +2 sensitivity steps = 4× FPR budget), and a bad label needs none.
func TestFalloutGraded(t *testing.T) {
	u16 := func(v uint16) *uint16 { return &v }
	tests := []struct {
		name     string
		class    string
		level    *int
		cutoff   *uint16
		labelBad bool
		accusers int
		sens     sensitivity
		want     bool
	}{
		// Legacy default cutoff (nil -> CriticalLevel = 25):
		// S0=1, S4=13, S5=25, S7(+2 slack)=100, S9=400, S11=1600.
		{"legacy L25 alone at S5", "hostile", new(25), nil, false, 0, 5, true},
		{"legacy L26 alone at S5", "hostile", new(26), nil, false, 0, 5, false},
		{"legacy L100 with one accuser at S5", "hostile", new(100), nil, false, 1, 5, true},
		{"legacy L101 with one accuser at S5", "hostile", new(101), nil, false, 1, 5, false},
		{"legacy L1 alone at S0", "hostile", new(1), nil, false, 0, 0, true},
		{"legacy L2 alone at S0", "hostile", new(2), nil, false, 0, 0, false},
		{"legacy L3 with one accuser at S0 (S2=3)", "hostile", new(3), nil, false, 1, 0, true},
		{"legacy L400 alone at S9", "hostile", new(400), nil, false, 0, 9, true},
		{"legacy L401 alone at S9", "hostile", new(401), nil, false, 0, 9, false},
		{"legacy L1600 with one accuser at S9 (S11=1600)", "hostile", new(1600), nil, false, 1, 9, true},
		// Model-calibrated cutoff (cutoff = 500): S4=250, S5=500, S7=2000.
		{"cutoff 500: L500 alone at S5 passes", "hostile", new(500), u16(500), false, 0, 5, true},
		{"cutoff 500: L501 alone at S5 misses", "hostile", new(501), u16(500), false, 0, 5, false},
		{"cutoff 500: L500 alone at S4 (250) misses", "hostile", new(500), u16(500), false, 0, 4, false},
		{"cutoff 500: L250 alone at S4 passes", "hostile", new(250), u16(500), false, 0, 4, true},
		{"cutoff 500: L2000 with one accuser at S5 passes", "suspicious", new(2000), u16(500), false, 1, 5, true},
		{"cutoff 500: L2001 with one accuser at S5 misses", "suspicious", new(2001), u16(500), false, 1, 5, false},
		// Model-calibrated cutoff (cutoff = 3000): S5=3000, S4=1500.
		{"cutoff 3000: L3000 alone at S5 passes", "hostile", new(3000), u16(3000), false, 0, 5, true},
		{"cutoff 3000: L3000 alone at S4 (1500) misses", "hostile", new(3000), u16(3000), false, 0, 4, false},
		// Model-calibrated cutoff = 0: only L0 passes uncorroborated.
		{"cutoff 0: L0 alone at S5 passes", "hostile", new(0), u16(0), false, 0, 5, true},
		{"cutoff 0: L1 alone at S5 misses", "hostile", new(1), u16(0), false, 0, 5, false},
		// Corroboration & label rules.
		{"suspicious with two accusers", "suspicious", new(900), nil, false, 2, 0, true},
		{"hostile with two accusers, no level", "hostile", nil, nil, false, 2, 0, true},
		{"suspicious with one accuser past S11", "suspicious", new(1700), nil, false, 1, 9, false},
		{"labelled bad, loose level", "hostile", new(25), nil, true, 0, 0, true},
		{"labelled bad, no level", "hostile", nil, nil, true, 0, 0, true},
		{"no level alone", "hostile", nil, nil, false, 0, 9, false},
		{"benign sentinel with one accuser", "hostile", new(-1), nil, false, 1, 9, false},
		{"benign class, labelled bad", "benign", new(1), nil, true, 3, 9, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := falloutGraded(tc.class, tc.level, tc.cutoff, tc.labelBad, tc.accusers, tc.sens); got != tc.want {
				t.Errorf("falloutGraded(%q, %v, %v, %v, %d, %d) = %v, want %v",
					tc.class, tc.level, tc.cutoff, tc.labelBad, tc.accusers, tc.sens, got, tc.want)
			}
		})
	}
}

// TestBuildFalloutViewNewestFirstWithThreads verifies that every day band —
// threads and singles together — sorts strictly newest first, placing each
// thread at its newest member's timestamp (even when its exemplar is older)
// and sorting each thread's members newest first.
func TestBuildFalloutViewNewestFirstWithThreads(t *testing.T) {
	// Older, larger wave (4 members): newest member at -2h, highest-download
	// exemplar at -5h, others at -3h and -4h.
	bigWaveAges := []time.Duration{4 * time.Hour, 2 * time.Hour, 5 * time.Hour, 3 * time.Hour}
	var rows []feedRow
	for i, age := range bigWaveAges {
		r := hostileRow(shaN(byte(i)), "npm", "javascript", "O(CCa)", "big-"+string(rune('a'+i)), age)
		r.PURLBase = "pkg:npm/big-" + string(rune('a'+i))
		r.Version = "1.0.0"
		if i == 2 {
			r.Downloads = 50000 // older exemplar at -5h, wave must still sit at -2h
		}
		rows = append(rows, r)
	}
	// Newer, smaller wave (3 members): newest member at -1h, others at -6h and -3h30m.
	smallWaveAges := []time.Duration{6 * time.Hour, 1 * time.Hour, 3*time.Hour + 30*time.Minute}
	for i, age := range smallWaveAges {
		r := hostileRow(shaN(byte(10+i)), "pypi", "whl", "O(Xe)", "small-"+string(rune('a'+i)), age)
		r.PURLBase = "pkg:pypi/small-" + string(rune('a'+i))
		r.Version = "1.0.0"
		rows = append(rows, r)
	}
	// Singles: one newest of all (-30m), one between the two waves (-90m), one oldest (-7h).
	rows = append(rows,
		hostileRow(shaN(20), "aur", "shell", "H(Ex)", "single-newest", 30*time.Minute),
		hostileRow(shaN(21), "crates", "rust", "H(Ex)", "single-middle", 90*time.Minute),
		hostileRow(shaN(22), "go", "zip", "H(Ex)", "single-oldest", 7*time.Hour),
	)

	view := falloutTestView(rows, falloutTestNow, "")
	if len(view.Days) != 1 {
		t.Fatalf("days = %d, want 1", len(view.Days))
	}
	got := view.Days[0].Rows
	if len(got) != 5 {
		t.Fatalf("rows = %d, want 5 (3 singles + 2 threads)", len(got))
	}
	// Expected newest-first order:
	// 0: single-newest (-30m)
	// 1: small wave    (-1h, newest member)
	// 2: single-middle (-90m)
	// 3: big wave      (-2h, newest member; exemplar is big-c from -5h)
	// 4: single-oldest (-7h)
	wantOrder := []struct {
		name     string
		isThread bool
		age      time.Duration
	}{
		{"single-newest", false, 30 * time.Minute},
		{"small-", true, 1 * time.Hour},
		{"single-middle", false, 90 * time.Minute},
		{"big-c", true, 2 * time.Hour},
		{"single-oldest", false, 7 * time.Hour},
	}
	for i, want := range wantOrder {
		if got[i].IsThread() != want.isThread {
			t.Errorf("row[%d] IsThread = %v, want %v (pkg=%q)", i, got[i].IsThread(), want.isThread, got[i].Package)
		}
		if !strings.HasPrefix(got[i].Package, want.name) {
			t.Errorf("row[%d] Package = %q, want prefix %q", i, got[i].Package, want.name)
		}
		if wantAt := falloutTestNow.Add(-want.age); !got[i].AnalyzedAt.Equal(wantAt) {
			t.Errorf("row[%d] AnalyzedAt = %v, want %v", i, got[i].AnalyzedAt, wantAt)
		}
		// Within every thread, members must be strictly newest first.
		for j := 1; j < len(got[i].Members); j++ {
			if got[i].Members[j].AnalyzedAt.After(got[i].Members[j-1].AnalyzedAt) {
				t.Errorf("thread[%d] members not newest-first at %d: %v after %v",
					i, j, got[i].Members[j].AnalyzedAt, got[i].Members[j-1].AnalyzedAt)
			}
		}
	}
}

// TestBuildFalloutViewStableAcrossInputOrders confirms that Fallout day bands,
// wave ordering, wave exemplars, wave members, singles, and ribbons are
// completely independent of input row order — even when timestamps, wave sizes,
// downloads, and heat tie.
func TestBuildFalloutViewStableAcrossInputOrders(t *testing.T) {
	// Two equal-sized waves on the same day with identical timestamps and
	// downloads/heat, plus equal-timestamp singles.
	var base []feedRow
	for i := range 3 {
		r := hostileRow(shaN(byte(i)), "javascript", "npm", "O(CCa)", "wave-a-"+string(rune('a'+i)), time.Hour)
		r.PURLBase = "pkg:npm/wave-a-" + string(rune('a'+i))
		r.Version = "1.0.0"
		base = append(base, r)
	}
	for i := range 3 {
		r := hostileRow(shaN(byte(3+i)), "python", "whl", "O(Xe)", "wave-b-"+string(rune('a'+i)), time.Hour)
		r.PURLBase = "pkg:pypi/wave-b-" + string(rune('a'+i))
		r.Version = "1.0.0"
		base = append(base, r)
	}
	for i := range 4 {
		r := hostileRow(shaN(byte(6+i)), "javascript", "npm", "H(Ex)", "single-"+string(rune('a'+i)), time.Hour)
		r.PURLBase = "pkg:npm/single-" + string(rune('a'+i))
		r.Version = "1.0.0"
		base = append(base, r)
	}
	// One slightly newer wave of the same size (3) should always come first.
	for i := range 3 {
		r := hostileRow(shaN(byte(10+i)), "go", "zip", "O(Ca)", "wave-newest-"+string(rune('a'+i)), 30*time.Minute)
		r.PURLBase = "pkg:golang/example.com/newest-" + string(rune('a'+i))
		r.Version = "1.0.0"
		base = append(base, r)
	}

	fingerprint := func(v falloutView) string {
		var sb strings.Builder
		for _, d := range v.Days {
			sb.WriteString(d.ID + ":")
			for _, r := range d.Rows {
				sb.WriteString(r.SHA256[:4])
				if r.Ribbon != "" {
					sb.WriteString("[" + r.Ribbon + "]")
				}
				if len(r.Members) > 0 {
					sb.WriteString("(")
					for _, m := range r.Members {
						sb.WriteString(m.SHA256[:4] + ",")
					}
					sb.WriteString(")")
				}
				sb.WriteString(";")
			}
		}
		return sb.String()
	}

	wantView := falloutTestView(base, falloutTestNow, "")
	if len(wantView.Days) != 1 || len(wantView.Days[0].Rows) == 0 {
		t.Fatalf("unexpected view: %+v", wantView)
	}
	if got := wantView.Days[0].Rows[0].Package; !strings.HasPrefix(got, "wave-newest-") {
		t.Errorf("first row = %q, want newest wave", got)
	}
	want := fingerprint(wantView)

	rng := rand.New(rand.NewPCG(42, 99))
	for trial := range 20 {
		perm := slices.Clone(base)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		got := fingerprint(falloutTestView(perm, falloutTestNow, ""))
		if got != want {
			t.Fatalf("trial %d produced different fallout order:\n got: %s\nwant: %s", trial, got, want)
		}
	}
}

// TestThreadGroups checks how an open thread sets out its catches, each told
// apart once: the thread's own package first and unnamed, its versions
// newest first; a file by its filename, which is its link, whatever version
// hopper read off that filename; a name with several catches by their hashes;
// a Go module without its host; a nameless file by its short hash.
func TestThreadGroups(t *testing.T) {
	at := falloutTestNow
	file := func(sha, name, ver string, age time.Duration) feedRow {
		return feedRow{SHA256: sha, SHA256Short: sha[:12], Filename: name, Version: ver, AnalyzedAt: at.Add(-age), AnalyzedDate: age.String()}
	}
	pkg := func(sha, name, ver string, age time.Duration) feedRow {
		r := file(sha, name+"-"+ver+".tgz", ver, age)
		r.Package = name
		return r
	}
	a, b, c, d, e, f, g, h, i := shaN(0), shaN(1), shaN(2), shaN(3), shaN(4), shaN(5), shaN(6), shaN(7), shaN(8)
	software := "Software-v2.5-" + i[:7] + ".zip"
	own := pkg(d, "evil-pkg", "1.0.9", 4*time.Hour)
	thread := falloutRow{feedRow: own, Members: []feedRow{
		file(i, software, "v2.5-"+i[:7], 30*time.Minute),       // a "version" read off its filename
		file(a, "AsyncClient-"+a[:7]+".exe", a[:7], time.Hour), // a "version" that is only its hash
		file(b, "dropper.exe", "", 2*time.Hour),
		file(c, "dropper.exe", "", 3*time.Hour),
		own,
		pkg(e, "evil-pkg", "1.0.10", 5*time.Hour),
		pkg(g, "github.com/acme/agent", "v0.2.0", 6*time.Hour),
		file(f, f, "", 7*time.Hour), // named by its hash, all hex: no name at all
		pkg(h, "evil-pkg", "1.0.2", 8*time.Hour),
	}}
	type want struct {
		name, title, date string
		linked            bool
		labels, shas      []string
	}
	wants := []want{
		{"", "", "4h0m0s", false, []string{"1.0.10", "1.0.9", "1.0.2"}, []string{e, d, h}},
		{software, software, "30m0s", true, []string{""}, []string{i}},
		{"AsyncClient-" + a[:7] + ".exe", "AsyncClient-" + a[:7] + ".exe", "1h0m0s", true, []string{""}, []string{a}},
		{"dropper.exe", "dropper.exe", "2h0m0s", false, []string{"", ""}, []string{b, c}},
		{"acme/agent", "github.com/acme/agent", "6h0m0s", false, []string{"v0.2.0"}, []string{g}},
		{f[:12] + "…", f, "7h0m0s", true, []string{""}, []string{f}},
	}
	got := thread.Groups()
	if len(got) != len(wants) {
		t.Fatalf("Groups() = %d groups, want %d: %+v", len(got), len(wants), got)
	}
	for i, w := range wants {
		g := got[i]
		var labels, shas []string
		for j := range g.Members {
			labels, shas = append(labels, g.Members[j].Label), append(shas, g.Members[j].SHA256)
		}
		if g.Name != w.name || g.Title != w.title || g.Date != w.date || g.Linked != w.linked || !slices.Equal(labels, w.labels) || !slices.Equal(shas, w.shas) {
			t.Errorf("group %d = {%q %q %q linked=%v %v %v}, want %+v", i, g.Name, g.Title, g.Date, g.Linked, labels, shas, w)
		}
	}
}

func TestFalloutPopularitySort(t *testing.T) {
	now := falloutTestNow
	week := falloutWeekOf(now, now)
	cold := hostileRow(shaN(0), "npm", "javascript", "O1(C)", "newest-cold", 10*time.Minute)
	warm := hostileRow(shaN(1), "pypi", "python", "O2(Ca)", "warm-clam", 4*time.Hour)
	warm.Corroborated, warm.Accusers, warm.ClamAVHostile = true, []string{"aikido"}, true // 2 sources: AK, CA
	hot := hostileRow(shaN(2), "npm", "javascript", "O3(Eu)", "hot-yesterday", 26*time.Hour)
	hot.Corroborated, hot.Accusers = true, []string{"aikido", "osm", "socket", "osv"} // 4 sources
	tiedMoreDownloads := hostileRow(shaN(3), "npm", "javascript", "O4(Cm)", "warm-popular", 28*time.Hour)
	tiedMoreDownloads.Corroborated, tiedMoreDownloads.Accusers, tiedMoreDownloads.Downloads = true, []string{"aikido", "osm"}, 5000 // 2 sources, higher downloads

	view := buildFalloutView([]feedRow{cold, warm, hot, tiedMoreDownloads}, false, now, week, listFilter{sort: "popular"}, falloutAny, sensDefault)
	if len(view.Days) != 1 || view.Days[0].ID != "popular" || view.Days[0].Label != "Most popular" {
		t.Fatalf("popular Days = %+v, want one Most popular band", view.Days)
	}
	if len(view.ChartDays) != 2 {
		t.Fatalf("ChartDays = %d, want 2 calendar days preserved for the chart", len(view.ChartDays))
	}
	var got []string
	for _, r := range view.Days[0].Rows {
		got = append(got, r.Package)
	}
	want := []string{"hot-yesterday", "warm-popular", "warm-clam", "newest-cold"}
	if !slices.Equal(got, want) {
		t.Errorf("popularity order = %v, want %v", got, want)
	}

	if u := falloutURL("", listFilter{eco: "python", sort: "popular"}, "", sensDefault); u != "/fallout?eco=python&sort=popular" {
		t.Errorf("falloutURL = %q", u)
	}
	if u := listURL("/malware", listFilter{sort: "popular"}, true, "", sensDefault); u != "/malware?feeds=1&sort=popular" {
		t.Errorf("listURL = %q", u)
	}
	var d falloutPageData
	d.linkFilters(listFilter{sort: "popular"}, func(g listFilter) string { return falloutURL("", g, "", sensDefault) })
	if len(d.SortOptions) != 2 || d.SortOptions[0].URL != "/fallout" || d.SortOptions[0].Active ||
		d.SortOptions[1].URL != "/fallout?sort=popular" || !d.SortOptions[1].Active {
		t.Errorf("SortOptions = %+v", d.SortOptions)
	}
}
