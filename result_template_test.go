package main

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
)

// resultTemplateForTest parses the result template with the same funcs
// registered in main(), so tests catch syntax errors that would otherwise
// crash the server at startup.
func resultTemplateForTest(t *testing.T) *template.Template {
	t.Helper()
	funcs := template.FuncMap{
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
		"formulaTiers": formulaTiers,
		"tierName":     tierName,
	}
	tmpl, err := template.New("result.html").Funcs(funcs).ParseFS(templatesFS,
		"templates/base.html", "templates/result.html")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return tmpl
}

// TestResultTemplateParses ensures the result template parses and renders the
// expected structure for the main page states: the brief's header, the
// findings badges, the evidence regions and the rail.
func TestResultTemplateParses(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	cases := []struct {
		name     string
		want     []string
		dontWant []string
		data     resultData
	}{
		// A benign single file: no badges, the rail's provenance, no evidence.
		{
			name: "single_file", data: singleFileData(),
			dontWant: []string{`class="badge `},
			want: []string{
				"Provenance", "registry.npmjs.org", "No evidence locations",
				`class="verdict "`, `<h1>x.exe</h1>`,
				// The PURL stands alone, with no label and no space around it to copy.
				`<div><a class="whole" href="https://www.npmjs.com/package/@acme-platform-internal/telemetry-collector-runtime/v/4.17.21-beta.3" title="https://www.npmjs.com/package/@acme-platform-internal/telemetry-collector-runtime/v/4.17.21-beta.3" target="_blank" rel="noopener noreferrer" draggable="false">npm/@acme-platform-internal/telemetry-collector-runtime@4.17.21-beta.3</a></div>`,
			},
		},
		// A hostile archive without per-line context: the verdict carries its
		// confidence, the summary line renders, the download link is gated on size.
		{
			name: "archive_with_children", data: archiveData(),
			want: []string{
				`class="verdict hostile"`, "87%", "No evidence locations",
				`Powered by <a href="https://atomdrift.org/scan/">Atomdrift Scan</a>`,
			},
		},
		// Per-line context: a region titled by its strongest finding, the matched
		// line lit whole with its descriptions in the title, and the badge.
		{name: "file_view", data: fileViewData(), want: []string{
			`class="region file-card"`, "postinstall.js", "lines 12–12", "line hit hit-hostile",
			`title="spawns a child process"`, `class="badge hostile"`, "beacons to a remote host",
		}, dontWant: []string{"lines 12–12 ·"}},
		// A compacted archive before its members load: the loading note and the
		// fetch that fills it in.
		{name: "deferred_archive", data: deferredArchiveData(), want: []string{
			`id="members-loading"`, "/members",
		}},
		// A file found inside an archive lists the archive in the rail.
		{name: "parents", data: parentsAndReferrersData(), want: []string{"Found inside", "inner.zip"}, dontWant: []string{"dropper.elf"}},
		{name: "references", data: detectedByData(), want: []string{
			`<div class="id-line references">`, `<span class="k" id="references-label">References</span>`,
			`<ul class="v" role="list" aria-labelledby="references-label">`, `<li>bleepingcomputer</li>`,
			`href="https://osv.dev/x" target="_blank" rel="noopener noreferrer">MAL-2026-1234</a>`,
			`href="https://news.example/story" target="_blank" rel="noopener noreferrer">Incident analysis</a>`,
			`<li>2 other sources</li>`,
		}, dontWant: []string{"Also flagged by", "https://feeds.example/rss", ">https://"}},
		// First-seen attribution is a badge in the metadata bar, with details on hover.
		{name: "first_seen", data: firstSeenData(), want: []string{
			`<span class="first-badge" title="First seen here — caught before external threat feeds">1st</span>`,
		}, dontWant: []string{`class="cites"`, ">1st</span> First seen here"}},
		{name: "not_first_seen", data: detectedByData(), dontWant: []string{`class="first-badge"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tmpl.Execute(&buf, tc.data); err != nil {
				t.Fatalf("execute: %v", err)
			}
			out := buf.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q", w)
				}
			}
			for _, d := range tc.dontWant {
				if strings.Contains(out, d) {
					t.Errorf("unexpected %q", d)
				}
			}
		})
	}
}

func TestResultJudgeBoard(t *testing.T) {
	sha, _, files, reports := evilResult()
	files[0]["floor"] = map[string]any{"class": "suspicious"}
	files[0]["ml"] = map[string]any{"class": "benign"}
	files[0]["llm"] = map[string]any{"outcome": "error", "class": "hostile"}
	files[0]["drift_traits"] = map[string]any{"base": hexDigest("old"), "class": "suspicious"}
	files[0]["drift_heuristic"] = map[string]any{"base": hexDigest("old"), "class": "hostile"}
	files[0]["drift_llm"] = map[string]any{"base": hexDigest("old"), "class": "suspicious"}
	files[0]["drift_ml"] = map[string]any{"base": hexDigest("old"), "class": "benign"}
	res, err := storedResultFromFull(resultBody(t, files, reports), "demo.tgz", sha)
	if err != nil {
		t.Fatal(err)
	}
	data := prepareResultData(res.Filename, sha, &res)
	if !data.HasDrift || data.RiskLevel != "hostile" {
		t.Fatalf("drift=%v, verdict=%s", data.HasDrift, data.RiskLevel)
	}
	tmpl := resultTemplateForTest(t)
	for _, tab := range []string{"evidence", "drift"} {
		if tab == "drift" {
			data.Drift = &driftView{driftRecord: res.Drift}
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		if strings.Count(page, `class="judge`) != 9 { // the board and its eight boxes
			t.Fatalf("%s: expected a single board with eight judges", tab)
		}
		for _, want := range []string{
			`aria-label="Heuristics · suspicious">H</span>`,
			`aria-label="Machine learning · benign">M</span>`,
			`class="judge" role="img" tabindex="0" aria-label="LLM · no judgment">L</span>`,
			`aria-label="Drift Traits · suspicious">DT</span>`,
			`aria-label="Drift Heuristics · hostile">DH</span>`,
			`aria-label="Drift LLM · suspicious">DL</span>`,
			`aria-label="Drift ML · benign">DM</span>`,
			`class="judge" role="img" tabindex="0" aria-label="Triage · no judgment">T</span>`,
		} {
			var found bool
			_, page, found = strings.Cut(page, want)
			if !found {
				t.Fatalf("%s: missing or out of order: %s", tab, want)
			}
		}
	}
	// A missing vote is distinct from a missing comparison.
	res.Drift.Traits, res.Drift.LLM, res.Drift.ML = driftOpinion{}, driftOpinion{}, driftOpinion{}
	data = prepareResultData(res.Filename, sha, &res)
	var partial bytes.Buffer
	if err := tmpl.Execute(&partial, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(partial.String(), `aria-label="Drift Traits · no judgment">DT</span>`) ||
		!strings.Contains(partial.String(), `aria-label="Drift LLM · no judgment">DL</span>`) ||
		!strings.Contains(partial.String(), `aria-label="Drift ML · no judgment">DM</span>`) ||
		!strings.Contains(partial.String(), `aria-label="Drift Heuristics · hostile">DH</span>`) {
		t.Error("a heuristic-only comparison should keep all four Drift slots")
	}

	res.Drift.Baseline = sha
	for _, comparison := range []*driftRecord{res.Drift, nil} {
		res.Drift = comparison
		data = prepareResultData(res.Filename, sha, &res)
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		if data.HasDrift || strings.Contains(page, "?tab=drift") || strings.Contains(page, "Drift Heuristics ·") || strings.Contains(page, ">DM</span>") || strings.Contains(page, ">DL</span>") {
			t.Errorf("unexpected Drift tab or judges without a distinct baseline: %+v", comparison)
		}
	}

	for _, tc := range []struct{ label, class string }{
		{hopper.ReviewBad, "hostile"},
		{hopper.ReviewGood, "benign"},
		{hopper.ReviewDualUse, "dual-use"},
	} {
		res.Reviewed = &hopper.LookupReview{Label: tc.label, Source: "cyclotron:near-miss-24h"}
		data = prepareResultData(res.Filename, sha, &res)
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`class="judge %s" role="img" tabindex="0" aria-label="Triage · %s · cyclotron:near-miss-24h">T</span>`, tc.class, tc.class)
		if !strings.Contains(buf.String(), want) {
			t.Errorf("review %s: missing %s", tc.label, want)
		}
	}
}

func TestOptionalClamAVJudge(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	for _, tc := range []struct{ outcome, class, want string }{
		{"ok", "hostile", "hostile"},
		{"ok", "suspicious", "suspicious"},
		{"ok", "benign", "benign"},
		{"error", "hostile", ""},
		{"ok", "", ""},
	} {
		sha, _, files, reports := evilResult()
		files[0]["scanners"] = map[string]any{"clamav": map[string]string{"outcome": tc.outcome, "class": tc.class}}
		body := resultBody(t, files, reports)
		res, err := storedResultFromFull(body, "demo.tgz", sha)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, prepareResultData(res.Filename, sha, &res)); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		if tc.want == "" {
			if strings.Contains(page, ">C</span>") {
				t.Errorf("%+v: unexpected ClamAV box", tc)
			}
		} else if !strings.Contains(page, `aria-label="ClamAV · `+tc.want+`">C</span>`) {
			t.Errorf("%+v: missing ClamAV box", tc)
		}
		head, full, err := parseFullResult(body)
		if err != nil {
			t.Fatal(err)
		}
		if got := riseMarks(sha, "hostile", fullOpinions(&full[0], time.Time{}, head.Scan), map[string]string{sha: "benign"}); got != (judgeMarks{}) {
			t.Errorf("%+v: unexpected listing marks %+v", tc, got)
		}
	}
}

func TestResultDownloadTracksHopperAvailability(t *testing.T) {
	tmpl := resultTemplateForTest(t)

	available := singleFileData()
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, available); err != nil {
		t.Fatalf("execute available: %v", err)
	}
	if !strings.Contains(buf.String(), `class="download-btn" href="/`+singleFileData().SHA256+`.dl?t=`) {
		t.Fatal("available hopper-api did not render the download link")
	}

	unavailable := singleFileData()
	unavailable.DownloadEnabled = false
	buf.Reset()
	if err := tmpl.Execute(&buf, unavailable); err != nil {
		t.Fatalf("execute unavailable: %v", err)
	}
	if !strings.Contains(buf.String(), "Download unavailable") {
		t.Fatal("unavailable hopper-api did not render the disabled download control")
	}
	if strings.Contains(buf.String(), `.dl?t=`) {
		t.Fatal("unavailable hopper-api still exposed a download link")
	}
}

func TestResultDownloadWithdrawn(t *testing.T) {
	d := singleFileData()
	d.TakedownURL = takedownURL("2026-12-Example")
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, d); err != nil {
		t.Fatalf("execute: %v", err)
	}
	page := buf.String()
	if !strings.Contains(page, `<a class="download-btn" href="/notices/2026-12-Example" aria-label="Takedown notice">Notice</a>`) {
		t.Error("a withdrawn file does not link its notice")
	}
	if strings.Contains(page, `.dl?t=`) || strings.Contains(page, "data-basename") {
		t.Error("a withdrawn file still offers its download")
	}
}

func TestResultTemplateOmitsFindingsFallback(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	d := singleFileData()
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		t.Fatalf("execute: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "findings-fallback") || strings.Contains(out, ">Findings<") || strings.Contains(out, "No notable findings") {
		t.Fatalf("legacy Findings section still rendered: %q", out)
	}
}

// parentsAndReferrersData is a standalone child page with one containing
// archive and one merely-referencing sample, exercising both backlink panels.
func parentsAndReferrersData() resultData {
	d := singleFileData()
	child := d.SHA256
	d.Parents = []ParentArchive{{
		SHA256:      strings.Repeat("b", 64),
		SHA256Short: "bbbbbbbbbbbb",
		Filename:    "inner.zip",
		ChildSHA:    child,
	}}
	d.Referrers = []ParentArchive{{
		SHA256:      strings.Repeat("c", 64),
		SHA256Short: "cccccccccccc",
		Filename:    "dropper.elf",
		ChildSHA:    child,
		Rel:         "fetched",
	}}
	return d
}

// deferredArchiveData is a compacted-archive page before its members load: an
// archive with no member FileViews yet, flagged for lazy hydration.
func deferredArchiveData() resultData {
	d := archiveData()
	d.FileViews = nil
	d.DeferredMembers = true
	return d
}

// TestResultMemberPartials renders the two named blocks the /members endpoint
// serves by name (handleFileMembers), guarding that they stay addressable and
// render the member content the client injects.
func TestResultMemberPartials(t *testing.T) {
	tmpl := resultTemplateForTest(t)

	var content bytes.Buffer
	if err := tmpl.ExecuteTemplate(&content, "contentBody", fileViewData()); err != nil {
		t.Fatalf("contentBody: %v", err)
	}
	if !strings.Contains(content.String(), "file-card") {
		t.Errorf("contentBody missing file-card; got %q", content.String())
	}
	if !strings.Contains(content.String(), "spawns a child process") {
		t.Errorf("contentBody missing the row's finding description; got %q", content.String())
	}

	var traits bytes.Buffer
	if err := tmpl.ExecuteTemplate(&traits, "findingsbody", archiveData()); err != nil {
		t.Fatalf("findingsbody: %v", err)
	}
	if traits.Len() == 0 {
		t.Error("findingsbody rendered empty")
	}
}

// fileViewData drives the File tab: one file card with a lit source-context
// span and a finding whose composite trail links to another file's section.
func fileViewData() resultData {
	d := singleFileData()
	// A cross-file composite now surfaces in the top-traits headline with its
	// member trail, not as a per-file card.
	d.TopTraits = []topTrait{{
		Desc: "beacons to a remote host", Crit: "hostile",
		Sources: []compositeLink{{Label: "loader.js", Anchor: "file-cafe", Loc: "3"}},
	}}
	d.Badges = resultBadges(d.TopTraits, nil)
	d.FileViews = []fileView{{
		Path: "package/postinstall.js", Filename: "postinstall.js", FileType: "JS",
		SHA256: "deadbeef", Anchor: "file-deadbeef", Crit: "hostile",
		Windows: []fileWindow{{
			Title: "beacons to a remote host", Crit: "hostile", Range: "lines 12–12",
			Blocks: []contextBlock{{Rows: []contextRow{{
				Loc:   "12",
				Crit:  "hostile",
				Segs:  []contextSeg{{Text: "exec(", Crit: "hostile"}, {Text: "cmd)"}},
				Annos: []rowAnno{{Desc: "spawns a child process", Crit: "hostile"}},
			}}}},
		}},
	}}
	return d
}

// detectedByData exercises titled references, a fallback label, and the count
// of sources without a public name.
func detectedByData() resultData {
	d := singleFileData()
	d.DetectedBy = []Citation{
		{Source: "bleepingcomputer"},
		{Source: "osv", URL: "https://osv.dev/x", Note: "MAL-2026-1234"},
		{Source: "https://feeds.example/rss", URL: "https://news.example/story", Note: "Incident analysis"},
	}
	d.MoreSources = "2 other sources"
	return d
}

func firstSeenData() resultData {
	d := detectedByData()
	d.DiscoveryBadge = "1st"
	d.FirstSeenTip = "First seen here — caught before external threat feeds"
	return d
}

func singleFileData() resultData {
	return resultData{
		Filename:        "x.exe",
		Headline:        "x.exe",
		SHA256:          strings.Repeat("a", 64),
		SHA256Short:     strings.Repeat("a", 12) + "...",
		Verdict:         "BENIGN",
		Formula:         template.HTML("Os"),
		FileType:        "PE",
		Size:            "1.2 KB",
		SizeBytes:       1200,
		DownloadEnabled: true,
		FindingCount:    "0",
		Duration:        "10ms",
		Layout:          "organic2",
		BuildCommit:     "test",
		SuspiciousT:     0.65,
		HostileT:        0.887,
		Nonce:           "n",
		PURL:            "pkg:npm/lodash@4.17.21",
		PURLIndexURL:    "/npm/lodash",
		Level:           new(-1), // benign sentinel: badge must be hidden, not crash
		ShortProv: []ProvenanceGroup{{Title: "Package", Rows: []ProvenanceRow{
			{Value: "npm/@acme-platform-internal/telemetry-collector-runtime@4.17.21-beta.3", Href: "https://www.npmjs.com/package/@acme-platform-internal/telemetry-collector-runtime/v/4.17.21-beta.3", Mono: true, External: true},
			{Label: "Ecosystem", Value: "npm"},
		}}, {Title: "Provenance", Rows: []ProvenanceRow{
			{Label: "Collected by", Value: "registry.npmjs.org", Href: "https://registry.npmjs.org/lodash", Mono: true, External: true},
			{Label: "Size", Value: "1.2 KB, PE"},
		}}},
		Provenance: []ProvenanceGroup{
			{Title: "Identity", Rows: []ProvenanceRow{
				{Label: "SHA-256", Value: strings.Repeat("a", 64), Mono: true},
				{Label: "Package", Value: "lodash"},
				{Label: "Version", Value: "4.17.21", Mono: true},
			}},
			{Title: "Origin", Rows: []ProvenanceRow{
				{Label: "Source", Value: "registry.npmjs.org", Href: "https://registry.npmjs.org/lodash", Mono: true, External: true},
			}},
		},
	}
}

func archiveData() resultData {
	mkSHA := func(c byte) string {
		return strings.Repeat(string(c), 64)
	}
	return resultData{
		Filename:        "archive.tgz",
		Headline:        "archive.tgz",
		SHA256:          mkSHA('a'),
		SHA256Short:     strings.Repeat("a", 12) + "...",
		Verdict:         "HOSTILE",
		RiskLevel:       "hostile",
		RiskLabel:       "Hostile",
		Formula:         template.HTML("Os"),
		FileType:        "TAR.GZ",
		Size:            "1.6 KB",
		FindingCount:    "12",
		Duration:        "200ms",
		Layout:          "organic2",
		BuildCommit:     "test",
		SuspiciousT:     0.65,
		HostileT:        0.887,
		Nonce:           "n",
		IsArchive:       true,
		Level:           new(72), // real FPR level: badge must render confidence
		LevelConfidence: 87,
		Badges:          []topTrait{{Desc: "spawns child", Crit: "hostile"}, {Desc: "collects credentials", Crit: "hostile"}},
		ArchiveCategories: []CategoryGroup{{
			Name: "Objectives",
			Findings: []FindingDisplay{{
				ID: "execution", Crit: "hostile", Desc: "spawns child", ConfPct: 90,
				Matches: []FindingMatch{{
					Evidence: "child_process.exec(cmd)",
					Path:     "package/postinstall.js",
					Filename: "postinstall.js",
					Location: "0x40",
					Tokens:   highlightEvidence("child_process.exec(cmd)", "postinstall.js"),
					Count:    2,
				}},
			}},
		}},
		FileFindings: []FileFindingsDisplay{{
			Path: "archive.tgz!!package/index.js", Basename: "index.js", SHA256: fmt.Sprintf("%64s", "b"), Probability: 0.91,
			Classification: "hostile", Categories: []CategoryGroup{{Name: "Objectives", Findings: []FindingDisplay{{ID: "execution", Crit: "hostile", Desc: "spawns child"}}}},
		}},
	}
}

func TestResultRescanAndAppeal(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	cases := []struct {
		name         string
		riskLevel    string
		token        string
		age          time.Duration
		wantRescan   bool
		wantDisabled bool
		wantAppeal   bool
	}{
		{name: "hostile_configured", riskLevel: "hostile", token: "123.sig", age: 31 * time.Minute, wantRescan: true, wantAppeal: true},
		{name: "hostile_recent", riskLevel: "hostile", token: "123.sig", age: 29 * time.Minute, wantDisabled: true, wantAppeal: true},
		{name: "hostile_unconfigured", riskLevel: "hostile", age: 31 * time.Minute, wantRescan: true},
		{name: "suspicious_configured", riskLevel: "suspicious", token: "123.sig", age: 31 * time.Minute, wantRescan: true},
		{name: "benign_configured", riskLevel: "benign", token: "123.sig", age: 31 * time.Minute, wantRescan: true},
		{name: "benign_recent", riskLevel: "benign", token: "123.sig", age: 29 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			d := prepareResultData("sample.exe", strings.Repeat("a", 64), &storedResult{
				CreatedAt:  now.Add(-time.Hour),
				AnalyzedAt: now.Add(-tc.age),
				CachedAt:   now,
			})
			d.RiskLevel = tc.riskLevel
			d.AppealToken = tc.token
			var buf bytes.Buffer
			if err := tmpl.Execute(&buf, d); err != nil {
				t.Fatalf("execute: %v", err)
			}
			out := buf.String()
			for _, want := range []string{`aria-label="Rescan analysis. Shortcut: r"`, "r rescan"} {
				if got := strings.Contains(out, want); got != tc.wantRescan {
					t.Errorf("contains %q = %v, want %v", want, got, tc.wantRescan)
				}
			}
			if got := strings.Contains(out, `<button type="button" disabled><b>Rescan</b><span>Available 30 minutes after the latest analysis</span>`); got != tc.wantDisabled {
				t.Errorf("disabled Rescan shown = %v, want %v", got, tc.wantDisabled)
			}
			if got := strings.Contains(out, "<b>Rescan</b>"); got != (tc.wantRescan || tc.wantDisabled) {
				t.Errorf("Rescan shown = %v, want %v", got, tc.wantRescan || tc.wantDisabled)
			}
			if strings.Contains(out, ">Refresh</button>") || strings.Contains(out, "r refresh") {
				t.Error("page still says Refresh")
			}
			for _, want := range []string{
				`id="appeal-btn" data-sha="` + d.SHA256 + `" data-csrf="123.sig" aria-haspopup="dialog"`,
				`id="appeal-dialog"`,
				"Appeal as a false positive?",
				`value="appeal">Yes, False Positive</button>`,
				`value="cancel" autofocus>Cancel</button>`,
			} {
				if got := strings.Contains(out, want); got != tc.wantAppeal {
					t.Errorf("contains %q = %v, want %v", want, got, tc.wantAppeal)
				}
			}
		})
	}
}

// Download sits beside the menu, not in it, and the menu is there for what it
// holds: a page with nothing more to offer has none.
func TestResultMenu(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	render := func(d resultData) string {
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, d); err != nil {
			t.Fatalf("execute: %v", err)
		}
		return buf.String()
	}
	d := singleFileData()
	if page := render(d); !strings.Contains(page, ">Download</a>") || strings.Contains(page, `<details class="menu">`) {
		t.Error("a page with only a download shows a menu, or no Download")
	}
	d.RefreshAllowed = true
	before, menu, ok := strings.Cut(render(d), `<details class="menu">`)
	menu, _, closed := strings.Cut(menu, "</details>")
	if !ok || !closed || !strings.Contains(menu, `aria-label="More actions"`) || !strings.Contains(menu, "<b>Rescan</b>") {
		t.Errorf("the menu does not hold Rescan:\n%s", menu)
	}
	if !strings.Contains(before, ">Download</a>") || strings.Contains(menu, "Download") {
		t.Error("Download is not beside the menu")
	}
	d.RefreshAllowed, d.NotStored = false, true
	lost := render(d)
	if strings.Contains(lost, "download-btn\"") || strings.Contains(lost, `class="refresh-btn"`) || strings.Contains(lost, "r rescan") {
		t.Error("a file hopper has no copy of offers a download or a rescan")
	}
	if !strings.Contains(lost, "<button type=\"button\" disabled><b>Rescan</b><span>We no longer have this file. Upload it for a fresh result.</span>") {
		t.Error("a file hopper has no copy of does not say so")
	}
	if strings.Contains(render(resultData{RiskLevel: "benign"}), `class="actions"`) {
		t.Error("an empty action row is shown")
	}
}
