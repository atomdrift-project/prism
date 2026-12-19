package main

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/mol"
)

func TestArtifactLabels(t *testing.T) {
	t.Run("sdist and wheel share version prefix", func(t *testing.T) {
		files := []releaseArtifact{
			{SHA256: testSHAHero, Filename: "asyn_scan-1.4.3.tar.gz"},
			{SHA256: testSHABare, Filename: "asyn_scan-1.4.3-py3-none-any.whl"},
		}
		artifactLabels(files)
		if files[0].Label != ".tar.gz" || files[1].Label != "py3-none-any.whl" {
			t.Errorf("labels = %q, %q; want .tar.gz, py3-none-any.whl", files[0].Label, files[1].Label)
		}
	})

	t.Run("platform wheels do not cut mid-token", func(t *testing.T) {
		files := []releaseArtifact{
			{SHA256: testSHAHero, Filename: "pkg-1.0-cp311-manylinux.whl"},
			{SHA256: testSHABare, Filename: "pkg-1.0-cp312-win_amd64.whl"},
		}
		artifactLabels(files)
		if files[0].Label != "cp311-manylinux.whl" || files[1].Label != "cp312-win_amd64.whl" {
			t.Errorf("labels = %q, %q; want cp311-manylinux.whl, cp312-win_amd64.whl", files[0].Label, files[1].Label)
		}
	})

	t.Run("identical filenames disambiguate by short sha", func(t *testing.T) {
		files := []releaseArtifact{
			{SHA256: testSHAHero, Filename: "evil-1.0.tgz"},
			{SHA256: testSHABare, Filename: "evil-1.0.tgz"},
		}
		artifactLabels(files)
		if files[0].Label != "evil-1.0.tgz (aaaaaaaa)" || files[1].Label != "evil-1.0.tgz (bbbbbbbb)" {
			t.Errorf("labels = %q, %q", files[0].Label, files[1].Label)
		}
	})

	t.Run("missing or hash filenames fall back to short sha", func(t *testing.T) {
		files := []releaseArtifact{
			{SHA256: testSHAHero, Filename: testSHAHero},
			{SHA256: testSHABare, Filename: ""},
		}
		artifactLabels(files)
		if files[0].Label != "aaaaaaaa…" || files[1].Label != "bbbbbbbb…" {
			t.Errorf("labels = %q, %q", files[0].Label, files[1].Label)
		}
	})
}

func TestFoldReleaseRows(t *testing.T) {
	sdist := hostileRow(testSHAHero, "python", "python_sdist", "O(Xe)H(CmDb)Md(BkIn)", "asyn-scan", 2*time.Hour)
	sdist.PURLBase = "pkg:pypi/asyn-scan"
	sdist.Version = "1.4.3"
	sdist.Filename = "asyn_scan-1.4.3.tar.gz"
	sdist.Corroborated = false
	sdist.Sources = []string{"pypi"}

	whl := hostileRow(testSHABare, "python", "whl", "O(Xe)H(CmDb)Md(In)", "asyn-scan", time.Hour)
	whl.PURLBase = "pkg:pypi/asyn-scan"
	whl.Version = "1.4.3"
	whl.Filename = "asyn_scan-1.4.3-py3-none-any.whl"
	whl.Corroborated = true
	whl.Downloads = 500
	whl.Users = "500"
	whl.Sources = []string{"pypi", "osv"}

	otherVer := hostileRow(testSHARow, "python", "whl", "O(Xe)H(CmDb)Md(In)", "asyn-scan", 3*time.Hour)
	otherVer.PURLBase = "pkg:pypi/asyn-scan"
	otherVer.Version = "1.4.2"
	otherVer.Filename = "asyn_scan-1.4.2-py3-none-any.whl"

	// Versionless rows must never fold together even if they share PURLBase.
	noVerA := hostileRow(shaN(1), "python", "whl", "O(Xe)", "loose", 4*time.Hour)
	noVerA.PURLBase = "pkg:pypi/loose"
	noVerB := hostileRow(shaN(2), "python", "whl", "O(Xe)", "loose", 5*time.Hour)
	noVerB.PURLBase = "pkg:pypi/loose"

	folded := foldReleaseRows([]feedRow{sdist, whl, otherVer, noVerA, noVerB})
	if len(folded) != 4 {
		t.Fatalf("folded len = %d, want 4 (1 folded release + 1 other version + 2 versionless)", len(folded))
	}
	rel := folded[0]
	if len(rel.Artifacts) != 2 {
		t.Fatalf("Artifacts = %d, want 2", len(rel.Artifacts))
	}
	if !rel.Corroborated || rel.Downloads != 500 || !rel.AnalyzedAt.Equal(whl.AnalyzedAt) {
		t.Errorf("rolled-up metadata wrong: corroborated=%v downloads=%d at=%v", rel.Corroborated, rel.Downloads, rel.AnalyzedAt)
	}
	if rel.ReleaseURL != "/pypi/asyn-scan@1.4.3" {
		t.Errorf("ReleaseURL = %q, want /pypi/asyn-scan@1.4.3", rel.ReleaseURL)
	}
	if !strings.Contains(rel.SiblingSHAs(), testSHAHero) || !strings.Contains(rel.SiblingSHAs(), testSHABare) {
		t.Errorf("SiblingSHAs = %q, want both SHAs", rel.SiblingSHAs())
	}
	if len(folded[1].Artifacts) != 0 || folded[1].SiblingSHAs() != "" {
		t.Errorf("single-file release should carry no Artifacts, got %+v", folded[1].Artifacts)
	}
	// Release folding keeps the earliest analyzed time and earliest sighting
	// time, so catching sdist before the external sighting preserves 1st even
	// when a wheel arrived later.
	sdist.SightedAt = time.Time{}
	whl.SightedAt = sdist.AnalyzedAt.Add(30 * time.Minute)
	foldedFirst := foldReleaseRows([]feedRow{sdist, whl})
	if len(foldedFirst) != 1 || !foldedFirst[0].FirstSeenHere() {
		t.Errorf("folded release caught before sighting should be FirstSeenHere, got %+v", foldedFirst)
	}
	whl.SightedAt = sdist.AnalyzedAt.Add(-30 * time.Minute)
	foldedLater := foldReleaseRows([]feedRow{sdist, whl})
	if len(foldedLater) != 1 || foldedLater[0].FirstSeenHere() {
		t.Errorf("folded release sighted before first artifact should not be FirstSeenHere, got %+v", foldedLater)
	}
}

func TestSelectReleaseFiles(t *testing.T) {
	// Fewer than two files yields no switcher.
	if shown, hidden, url := selectReleaseFiles(
		[]releaseArtifact{{SHA256: testSHAHero, Filename: "a.whl", Crit: "hostile"}},
		testSHAHero, "a.whl", "hostile", "pkg:pypi/a", "1.0",
	); shown != nil || hidden != 0 || url != "" {
		t.Fatalf("single file switcher = (%v, %d, %q), want nil", shown, hidden, url)
	}

	// Mixed verdicts: hostile sdist beside benign wheel.
	shown, hidden, url := selectReleaseFiles(
		[]releaseArtifact{
			{SHA256: testSHABare, Filename: "foo-1.0-py3-none-any.whl", Crit: "benign"},
			{SHA256: testSHAHero, Filename: "foo-1.0.tar.gz", Crit: "hostile"},
		},
		testSHABare, "foo-1.0-py3-none-any.whl", "benign", "pkg:pypi/foo", "1.0",
	)
	if len(shown) != 2 || hidden != 0 || url != "/pypi/foo@1.0" {
		t.Fatalf("got (%d shown, %d hidden, %q), want (2, 0, /pypi/foo@1.0)", len(shown), hidden, url)
	}
	if shown[0].SHA256 != testSHAHero || shown[0].Label != ".tar.gz" || shown[0].Active {
		t.Errorf("first pill = %+v, want hostile inactive .tar.gz", shown[0])
	}
	if shown[1].SHA256 != testSHABare || shown[1].Label != "py3-none-any.whl" || !shown[1].Active {
		t.Errorf("second pill = %+v, want benign active py3-none-any.whl", shown[1])
	}

	// Cap at maxReleasePills while guaranteeing the active artifact stays visible.
	many := make([]releaseArtifact, 0, maxReleasePills+2)
	for i := range maxReleasePills + 1 {
		many = append(many, releaseArtifact{
			SHA256:   shaN(byte(i)),
			Filename: "big-1.0-cp3" + string(rune('1'+i)) + ".whl",
			Crit:     "hostile",
		})
	}
	activeSHA := shaN(15)
	many = append(many, releaseArtifact{SHA256: activeSHA, Filename: "big-1.0-win.whl", Crit: "benign"})
	shown, hidden, _ = selectReleaseFiles(many, activeSHA, "big-1.0-win.whl", "benign", "pkg:pypi/big", "1.0")
	if len(shown) != maxReleasePills || hidden != 2 {
		t.Fatalf("capped switcher = (%d shown, %d hidden), want (%d, 2)", len(shown), hidden, maxReleasePills)
	}
	foundActive := false
	for _, a := range shown {
		if a.SHA256 == activeSHA && a.Active {
			foundActive = true
		}
	}
	if !foundActive {
		t.Errorf("active artifact dropped by maxReleasePills cap: %+v", shown)
	}
}

func TestThreadShapeIgnoresMetadata(t *testing.T) {
	sdist := hostileRow(testSHAHero, "python", "python_sdist", "O(Xe)H₈(Cm₂₄Db₆F₆MtNOs₆Po₃Ti)Md₅(BkIn₈NePa₄Pt₅)", "asyn-scan", time.Hour)
	sdist.PURLBase = "pkg:pypi/asyn-scan"
	whl := hostileRow(testSHABare, "python", "whl", "O(Xe)H₈(Cm₂₄Db₆F₃MtNOs₄Po₃Ti)Md₄(In₈NePaPt₄)", "asyn-scan", time.Hour)
	whl.PURLBase = "pkg:pypi/asyn-scan"

	if ka, kb := falloutThreadKey(&sdist), falloutThreadKey(&whl); ka == "" || ka != kb {
		t.Errorf("sdist and wheel thread keys differ: %q vs %q", ka, kb)
	}
	if got := threadShape(mol.Shape("O(Xe)H(CmDb)Md(BkIn)K(Li)")); got != "O(Xe)H(CmDb)K(Li)" {
		t.Errorf("threadShape = %q, want O(Xe)H(CmDb)K(Li)", got)
	}
}

func TestFalloutFoldsReleasesAndThreadsSamePackage(t *testing.T) {
	// Release 1.4.3 today: 2 artifacts (sdist + wheel) -> folds to 1 release.
	mkAsyn := func(sha, ver, fn, formula string, age time.Duration) feedRow {
		r := hostileRow(sha, "python", "whl", formula, "asyn-scan", age)
		r.PURLBase = "pkg:pypi/asyn-scan"
		r.Version = ver
		r.Filename = fn
		return r
	}
	rows := []feedRow{
		mkAsyn(shaN(0), "1.4.3", "asyn_scan-1.4.3.tar.gz", "O(Xe)H(CmDb)Md(BkIn)", time.Hour),
		mkAsyn(shaN(1), "1.4.3", "asyn_scan-1.4.3-py3-none-any.whl", "O(Xe)H(CmDb)Md(In)", time.Hour),
		// Yesterday: 3 versions (6 raw files) whose H(...) drifted so their shapes
		// don't join them, but the shared PURLBase threads the folded releases.
		mkAsyn(shaN(2), "1.4.2", "asyn_scan-1.4.2.tar.gz", "O(Xe)H(CmDbMt)Md(BkIn)", 25*time.Hour),
		mkAsyn(shaN(3), "1.4.2", "asyn_scan-1.4.2-py3-none-any.whl", "O(Xe)H(CmDbMt)Md(In)", 25*time.Hour),
		mkAsyn(shaN(4), "1.4.1", "asyn_scan-1.4.1.tar.gz", "O(Xe)H(CmDb)Md(BkIn)", 26*time.Hour),
		mkAsyn(shaN(5), "1.4.1", "asyn_scan-1.4.1-py3-none-any.whl", "O(Xe)H(CmDb)Md(In)", 26*time.Hour),
		mkAsyn(shaN(6), "1.4.0", "asyn_scan-1.4.0.tar.gz", "O(Xe)H(CmDbU)Md(BkIn)", 27*time.Hour),
		mkAsyn(shaN(7), "1.4.0", "asyn_scan-1.4.0-py3-none-any.whl", "O(Xe)H(CmDbU)Md(In)", 27*time.Hour),
	}
	// Yesterday: 3 versions of a package with no formula at all still thread by PURLBase.
	for i, ver := range []string{"2.1.0", "2.2.0", "2.3.0"} {
		r := hostileRow(shaN(byte(8+i)), "javascript", "npm", "", "leonardo-baileys", 28*time.Hour)
		r.PURLBase = "pkg:npm/leonardo-baileys"
		r.Version = ver
		rows = append(rows, r)
	}

	view := falloutTestView(rows, falloutTestNow, "")
	// 1 folded release today + 3 folded asyn-scan + 3 leonardo-baileys yesterday = 7.
	if view.WeeklyCount != 7 {
		t.Fatalf("WeeklyCount = %d, want 7 folded releases", view.WeeklyCount)
	}
	if len(view.Days) != 2 {
		t.Fatalf("days = %d, want 2", len(view.Days))
	}
	// The week is threaded whole: asyn-scan's release today and its three of
	// yesterday are one thread, under today, that says when it began. A day at
	// a time, they were a single today and a wave yesterday.
	today := view.Days[0]
	if today.Count != 4 || len(today.Rows) != 1 || today.Summary != "1 package · 4 catches" {
		t.Fatalf("today = count %d, %d rows, %q; want 4, 1, %q", today.Count, len(today.Rows), today.Summary, "1 package · 4 catches")
	}
	asyn := today.Rows[0]
	if !asyn.IsThread() || asyn.Name() != "asyn-scan" || asyn.Chip != "4 versions" || asyn.ChipTitle != "Versions of pkg:pypi/asyn-scan" {
		t.Errorf("today's thread = %q %q (%q), want asyn-scan, 4 versions", asyn.Name(), asyn.Chip, asyn.ChipTitle)
	}
	// falloutTestNow is a Tuesday.
	if asyn.Since != "since Mon" {
		t.Errorf("Since = %q, want %q", asyn.Since, "since Mon")
	}
	// Opened, it lists every file of every version: four releases of two.
	if newest := asyn.Members[0]; newest.Version != "1.4.3" || len(newest.Artifacts) != 2 || asyn.Hashes() != 8 {
		t.Errorf("newest member = %s with %d artifacts, %d hashes in all; want 1.4.3 with 2, 8", newest.Version, len(newest.Artifacts), asyn.Hashes())
	}

	yesterday := view.Days[1]
	if yesterday.Count != 3 || len(yesterday.Rows) != 1 {
		t.Fatalf("yesterday = count %d, %d rows; want 3, 1", yesterday.Count, len(yesterday.Rows))
	}
	if w := yesterday.Rows[0]; !w.IsThread() || w.Name() != "leonardo-baileys" || w.Chip != "3 versions" || w.Since != "" {
		t.Errorf("yesterday's thread = %q %q since %q, want leonardo-baileys, 3 versions, begun that day", w.Name(), w.Chip, w.Since)
	}
}

func TestFoldedListRowAndResultSwitcherTemplates(t *testing.T) {
	// Folded listrow shows one linked SHA-256 per line (up to feedArtifactCap),
	// "+N more" for overflow, and data-siblings for j/k continuity.
	var arts []releaseArtifact
	for i := range 5 {
		arts = append(arts, releaseArtifact{
			SHA256:   shaN(byte(i)),
			Filename: "asyn_scan-1.4.3-p" + string(rune('1'+i)) + ".whl",
			Label:    "p" + string(rune('1'+i)) + ".whl",
			Crit:     "hostile",
		})
	}
	row := feedRow{
		SHA256:       arts[0].SHA256,
		Package:      "asyn-scan",
		Version:      "1.4.3",
		PURLBase:     "pkg:pypi/asyn-scan",
		ReleaseURL:   "/pypi/asyn-scan@1.4.3",
		Artifacts:    arts,
		Why:          "Downloads pickle payload",
		AnalyzedDate: "1h ago",
	}
	var sb strings.Builder
	if err := uploadTemplateForTest(t).Execute(&sb, feedPageData{HasHopper: true, Rows: []feedRow{row}}); err != nil {
		t.Fatalf("upload template execute: %v", err)
	}
	html := sb.String()
	for _, want := range []string{
		`class="row-hashes"`,
		`class="file-sha file-chip" href="/` + arts[0].SHA256 + `" title="` + arts[0].Filename + `">` + arts[0].SHA256 + `</a>`,
		`class="file-sha file-chip" href="/` + arts[1].SHA256 + `" title="` + arts[1].Filename + `">` + arts[1].SHA256 + `</a>`,
		`class="file-sha file-chip" href="/` + arts[2].SHA256 + `" title="` + arts[2].Filename + `">` + arts[2].SHA256 + `</a>`,
		`href="/pypi/asyn-scan@1.4.3">+2 more</a>`,
		`data-siblings="`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("folded listrow missing %q", want)
		}
	}
	if strings.Contains(html, `>5 files</a>`) || strings.Contains(html, `<button type="button" class="file-sha"`) {
		t.Error("folded listrow should show stacked SHA-256 links without a file-count pill or copy button")
	}

	// Detail page renders the artifact switcher, File line, and speculationrules.
	d := singleFileData()
	d.Headline = "asyn-scan 1.4.3"
	d.Filename = "asyn_scan-1.4.3.tar.gz"
	d.ShowFilename = true
	d.ReleaseFiles = []releaseArtifact{
		{SHA256: d.SHA256, Filename: "asyn_scan-1.4.3.tar.gz", Label: ".tar.gz", Crit: "hostile", Active: true},
		{SHA256: testSHABare, Filename: "asyn_scan-1.4.3-py3-none-any.whl", Label: "py3-none-any.whl", Crit: "benign"},
	}
	d.ReleaseFilesHidden = 1
	d.ReleaseFilesURL = "/pypi/asyn-scan@1.4.3"
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, d); err != nil {
		t.Fatalf("result template execute: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`aria-label="Files in this release"`,
		`aria-current="page"`,
		`>.tar.gz</a>`,
		`>py3-none-any.whl</a>`,
		`>+1 more →</a>`,
		`<span class="k">File</span><span class="v">asyn_scan-1.4.3.tar.gz</span>`,
		`type="speculationrules"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("result template with siblings missing %q", want)
		}
	}

	// Single-file detail page renders no switcher.
	buf.Reset()
	if err := resultTemplateForTest(t).Execute(&buf, singleFileData()); err != nil {
		t.Fatalf("single result template execute: %v", err)
	}
	if strings.Contains(buf.String(), `aria-label="Files in this release"`) {
		t.Error("single-file detail page unexpectedly rendered the release switcher")
	}
}

func TestFoldReleaseRowsStableAcrossInputOrders(t *testing.T) {
	mk := func(sha, purl, ver, fn string, age time.Duration, sources []string) feedRow {
		r := hostileRow(sha, "python", "whl", "O(Xe)", "pkg", age)
		r.PURLBase = purl
		r.Version = ver
		r.Filename = fn
		r.Sources = sources
		return r
	}
	// Two artifacts of one release with identical timestamp and filename (must
	// tie-break exemplar by SHA-256), plus two other releases sharing the same
	// timestamp.
	srcCap := make([]string, 1, 4)
	srcCap[0] = "pypi"
	base := []feedRow{
		mk(shaN(3), "pkg:pypi/alpha", "1.0.0", "same.whl", time.Hour, srcCap),
		mk(shaN(1), "pkg:pypi/alpha", "1.0.0", "same.whl", time.Hour, []string{"osv"}),
		mk(shaN(4), "pkg:pypi/beta", "1.0.0", "beta-1.0.0.whl", time.Hour, []string{"pypi"}),
		mk(shaN(2), "pkg:pypi/gamma", "1.0.0", "gamma-1.0.0.whl", time.Hour, []string{"pypi"}),
	}
	fingerprint := func(rows []feedRow) string {
		var sb strings.Builder
		for _, r := range rows {
			sb.WriteString(r.SHA256[:4] + ":" + strings.Join(r.Sources, "+") + "[")
			for _, a := range r.Artifacts {
				sb.WriteString(a.SHA256[:4] + ",")
			}
			sb.WriteString("];")
		}
		return sb.String()
	}

	wantRows := foldReleaseRows(base)
	want := fingerprint(wantRows)
	// Confirm input Sources backing array was not mutated by folding.
	if len(srcCap) != 1 || srcCap[:cap(srcCap)][1] != "" {
		t.Errorf("foldReleaseRows mutated input Sources backing array: %q", srcCap[:cap(srcCap)])
	}

	rng := rand.New(rand.NewPCG(7, 13))
	for trial := range 20 {
		perm := slices.Clone(base)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		if got := fingerprint(foldReleaseRows(perm)); got != want {
			t.Fatalf("trial %d produced different folded order:\n got: %s\nwant: %s", trial, got, want)
		}
	}
}

func mkThreadRow(id byte, purl, pkg, ver, fn, formula string, age time.Duration) feedRow {
	r := hostileRow(shaN(id), "javascript", "npm", formula, pkg, age)
	r.PURLBase = purl
	r.Version = ver
	r.Filename = fn
	return r
}

func TestFalloutSingleVersionManyFilesStaysSingle(t *testing.T) {
	rows := []feedRow{
		mkThreadRow(0, "pkg:pypi/tronspec", "tronspec", "0.0.1", "tronspec-0.0.1.tar.gz", "O(Xe)H(CmDb)Md(Bk)", time.Hour),
		mkThreadRow(1, "pkg:pypi/tronspec", "tronspec", "0.0.1", "tronspec-0.0.1-cp311.whl", "O(Xe)H(CmDb)Md(In)", time.Hour),
		mkThreadRow(2, "pkg:pypi/tronspec", "tronspec", "0.0.1", "tronspec-0.0.1-cp312.whl", "O(Xe)H(CmDb)Md(In)", time.Hour),
		mkThreadRow(3, "pkg:pypi/tronspec", "tronspec", "0.0.1", "tronspec-0.0.1-cp313.whl", "O(Xe)H(CmDb)Md(In)", time.Hour),
	}
	view := falloutTestView(rows, falloutTestNow, "")
	if view.WeeklyCount != 1 || len(view.Days) != 1 {
		t.Fatalf("WeeklyCount=%d days=%d, want 1 and 1", view.WeeklyCount, len(view.Days))
	}
	day := view.Days[0]
	if len(day.Rows) != 1 || day.Rows[0].IsThread() {
		t.Fatalf("single version with 4 files became a thread: rows=%d isThread=%v", len(day.Rows), day.Rows[0].IsThread())
	}
	if len(day.Rows[0].Artifacts) != 4 {
		t.Errorf("Artifacts = %d, want 4", len(day.Rows[0].Artifacts))
	}
}

func TestFalloutFoldedReleaseJoinsShapeThreadViaSiblingShape(t *testing.T) {
	// sdist wins exemplar (filename sorts before wheel, same metadata) with
	// shape S1, while the wheel carries shape S2 matching two other PURLs.
	sdist := mkThreadRow(0, "pkg:pypi/tronspec", "tronspec", "0.0.1", "a-tronspec-0.0.1.tar.gz", "O(Xe)H(Cm)Md(Bk)", time.Hour)
	whl := mkThreadRow(1, "pkg:pypi/tronspec", "tronspec", "0.0.1", "b-tronspec-0.0.1.whl", "O(Xe)H(CmDb)Md(In)", time.Hour)
	other1 := mkThreadRow(2, "pkg:pypi/peer-one", "peer-one", "0.0.1", "peer_one-0.0.1.whl", "O(Xe)H(CmDb)Md(In)", 2*time.Hour)
	other2 := mkThreadRow(3, "pkg:pypi/peer-two", "peer-two", "0.0.1", "peer_two-0.0.1.whl", "O(Xe)H(CmDb)Md(In)", 3*time.Hour)

	view := falloutTestView([]feedRow{sdist, whl, other1, other2}, falloutTestNow, "")
	if view.WeeklyCount != 3 || len(view.Days) != 1 {
		t.Fatalf("WeeklyCount=%d days=%d, want 3 and 1", view.WeeklyCount, len(view.Days))
	}
	day := view.Days[0]
	if len(day.Rows) != 1 || !day.Rows[0].IsThread() || len(day.Rows[0].Members) != 3 {
		t.Fatalf("got rows=%d members=%d, want 1 thread of 3", len(day.Rows), len(day.Rows[0].Members))
	}
	if day.Rows[0].Chip != "+2 lookalikes" || day.Rows[0].ChipTitle != "3 catches under 3 names that behave alike" {
		t.Errorf("Chip=%q (%q), want +2 lookalikes", day.Rows[0].Chip, day.Rows[0].ChipTitle)
	}
	foundFolded := false
	for _, m := range day.Rows[0].Members {
		if m.PURLBase == "pkg:pypi/tronspec" && len(m.Artifacts) == 2 {
			foundFolded = true
		}
	}
	if !foundFolded {
		t.Errorf("expected folded tronspec release with 2 artifacts inside thread")
	}
}

func TestFalloutTwoVersionsOfSamePURLThread(t *testing.T) {
	rows := []feedRow{
		mkThreadRow(0, "pkg:npm/%40hongmaple0820/memloom", "@hongmaple0820/memloom", "5.0.15", "memloom-5.0.15.tgz", "K(AmLiMcTe)O(CErEuXe)", time.Hour),
		mkThreadRow(1, "pkg:npm/@hongmaple0820/memloom", "@hongmaple0820/memloom", "5.0.14", "memloom-5.0.14.tgz", "K(AmLi)O(CErEuXe)", 4*time.Hour),
		// Two distinct PURLs sharing a shape stay below threadMinSize=3.
		mkThreadRow(2, "pkg:npm/unrelated-a", "unrelated-a", "1.0.0", "a.tgz", "O(Ca)H(Cm)", 2*time.Hour),
		mkThreadRow(3, "pkg:npm/unrelated-b", "unrelated-b", "1.0.0", "b.tgz", "O(Ca)H(Cm)", 3*time.Hour),
		// Two versionless rows of one PURL without distinct versions stay singles.
		mkThreadRow(4, "pkg:npm/no-version", "no-version", "", "nv1.tgz", "", 5*time.Hour),
		mkThreadRow(5, "pkg:npm/no-version", "no-version", "", "nv2.tgz", "", 6*time.Hour),
	}
	view := falloutTestView(rows, falloutTestNow, "")
	day := view.Days[0]
	var threads []falloutRow
	for _, r := range day.Rows {
		if r.IsThread() {
			threads = append(threads, r)
		}
	}
	if len(threads) != 1 || len(day.Rows) != 5 {
		t.Fatalf("threads=%d rows=%d, want 1 thread + 4 singles (5 rows)", len(threads), len(day.Rows))
	}
	thread := threads[0]
	if len(thread.Members) != 2 || thread.Name() != "@hongmaple0820/memloom" {
		t.Errorf("thread = %q (size %d), want @hongmaple0820/memloom (size 2)", thread.Name(), len(thread.Members))
	}
	if thread.Chip != "2 versions" || thread.ChipTitle != "Versions of pkg:npm/@hongmaple0820/memloom" {
		t.Errorf("Chip = %q (%q), want 2 versions (Versions of pkg:npm/@hongmaple0820/memloom)", thread.Chip, thread.ChipTitle)
	}
}

func TestFalloutSamePURLMergesThreadsAndSingles(t *testing.T) {
	// Two shape threads bridged by shared PURLs (like memloom 5.0.14 + 5.0.15),
	// plus a drifted version of one member that would previously sit alone.
	rows := []feedRow{
		mkThreadRow(0, "pkg:npm/%40hongmaple0820/magpie-memloom", "@hongmaple0820/magpie-memloom", "5.0.15", "m15.tgz", "O(CEuXe)H(Cm)K(LiMcTe)", time.Hour),
		mkThreadRow(1, "pkg:npm/%40hongmaple0820/opencode-memloom", "@hongmaple0820/opencode-memloom", "5.0.15", "o15.tgz", "O(CEuXe)H(Cm)K(LiMcTe)", time.Hour),
		mkThreadRow(2, "pkg:npm/%40hongmaple0820/dsh-memloom", "@hongmaple0820/dsh-memloom", "5.0.15", "d15.tgz", "O(CEuXe)H(Cm)K(LiMcTe)", time.Hour),
		mkThreadRow(3, "pkg:npm/%40hongmaple0820/magpie-memloom", "@hongmaple0820/magpie-memloom", "5.0.14", "m14.tgz", "O(CEuXe)H(Cm)K(Li)", 3*time.Hour),
		mkThreadRow(4, "pkg:npm/%40hongmaple0820/opencode-memloom", "@hongmaple0820/opencode-memloom", "5.0.14", "o14.tgz", "O(CEuXe)H(Cm)K(Li)", 3*time.Hour),
		mkThreadRow(5, "pkg:npm/%40hongmaple0820/dsh-memloom", "@hongmaple0820/dsh-memloom", "5.0.14", "d14.tgz", "O(CEuXe)H(Cm)K(Li)", 3*time.Hour),
		mkThreadRow(6, "pkg:npm/%40hongmaple0820/dsh-memloom", "@hongmaple0820/dsh-memloom", "5.0.13", "d13.tgz", "O(CEu)H(CmDb)", 5*time.Hour),
	}
	view := falloutTestView(rows, falloutTestNow, "")
	day := view.Days[0]
	if len(day.Rows) != 1 || !day.Rows[0].IsThread() || len(day.Rows[0].Members) != 7 {
		t.Fatalf("got rows=%d members=%d, want 1 merged thread of 7", len(day.Rows), len(day.Rows[0].Members))
	}
	// Seven catches of three packages: the chip counts the other two.
	if day.Rows[0].Chip != "+2 lookalikes" || day.Summary != "3 packages · 7 catches" {
		t.Errorf("Chip = %q, day %q; want +2 lookalikes, 3 packages · 7 catches", day.Rows[0].Chip, day.Summary)
	}

	// Verify input-order stability across shuffles.
	fingerprint := func(v falloutView) string {
		var sb strings.Builder
		for _, r := range v.Days[0].Rows {
			sb.WriteString(r.Name() + "|" + r.Chip + "|" + r.ChipTitle + ":")
			for _, m := range r.Members {
				sb.WriteString(m.SHA256[:4] + ",")
			}
		}
		return sb.String()
	}
	want := fingerprint(view)
	rng := rand.New(rand.NewPCG(19, 23))
	for trial := range 20 {
		perm := slices.Clone(rows)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		if got := fingerprint(falloutTestView(perm, falloutTestNow, "")); got != want {
			t.Fatalf("trial %d produced different merged thread:\n got: %s\nwant: %s", trial, got, want)
		}
	}
}
