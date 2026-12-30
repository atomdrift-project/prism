package main

import (
	"html/template"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
)

const (
	depSHAHostile    = "aa11223344556677889900aabbccddeeff00112233445566778899aabbccddee"
	depSHASuspicious = "bb11223344556677889900aabbccddeeff00112233445566778899aabbccddee"
	depSHABenign     = "cc11223344556677889900aabbccddeeff00112233445566778899aabbccddee"
)

// raiser builds a dependency hopper's lookup says raised the verdict.
func raiser(name, version, sha string, firesAt *int) hopper.LookupRaiser {
	r := hopper.LookupRaiser{Kind: "dependency", Name: name, Version: version, FiresAt: firesAt, Why: hopper.RaisedDetected}
	if sha != "" {
		r.SHA256 = &sha
	}
	return r
}

// A raising package is named by its PURL and version, and links to its record.
func TestFlaggedDepsNamesPackage(t *testing.T) {
	deps, hidden := flaggedDeps([]hopper.LookupRaiser{raiser("pkg:npm/zaboodle", "1.49", depSHAHostile, new(0))})
	if hidden != 0 || len(deps) != 1 {
		t.Fatalf("deps = %+v, hidden = %d; want exactly one", deps, hidden)
	}
	want := flaggedDep{
		Label: "npm: zaboodle v1.49", Locator: "pkg:npm/zaboodle@1.49",
		SHA256: depSHAHostile, Href: "/" + depSHAHostile, Crit: "hostile", critN: 2,
	}
	if deps[0] != want {
		t.Errorf("dep = %+v, want %+v", deps[0], want)
	}
}

// Benign raisers and members stay out: the row explains an elevated verdict,
// and members are the evidence view's.
func TestFlaggedDepsExcludesBenignAndMembers(t *testing.T) {
	sha := depSHAHostile
	deps, _ := flaggedDeps([]hopper.LookupRaiser{
		raiser("pkg:npm/clean", "1.0.0", depSHABenign, new(-1)),
		{Kind: "member", Name: "pkg:npm/inner", SHA256: &sha, FiresAt: new(0)},
		{Kind: "dependency", FiresAt: new(0)},
	})
	if len(deps) != 0 {
		t.Errorf("deps = %+v, want none", deps)
	}
}

// Hostile sorts above suspicious, and the same payload reached twice is one
// dependency rather than two chips.
func TestFlaggedDepsOrdersAndDedups(t *testing.T) {
	deps, _ := flaggedDeps([]hopper.LookupRaiser{
		raiser("pkg:npm/sus", "1", depSHASuspicious, new(suspiciousCeiling(CriticalLevel))),
		raiser("pkg:npm/bad", "1", depSHAHostile, new(0)),
		raiser("pkg:npm/same", "2", depSHAHostile, new(0)),
	})
	if len(deps) != 2 {
		t.Fatalf("deps = %+v, want two (the duplicate sha collapses)", deps)
	}
	if deps[0].Crit != "hostile" || deps[1].Crit != "suspicious" {
		t.Errorf("order = %q then %q, want hostile first", deps[0].Crit, deps[1].Crit)
	}
}

// More raisers than the row shows must report the remainder instead of
// presenting the cap as the whole set.
func TestFlaggedDepsReportsCappedRemainder(t *testing.T) {
	var raisers []hopper.LookupRaiser
	for i := 1; i <= maxFlaggedDeps+7; i++ {
		raisers = append(raisers, raiser("https://evil.example/"+strings.Repeat("a", i), "", "", new(0)))
	}
	deps, hidden := flaggedDeps(raisers)
	if len(deps) != maxFlaggedDeps || hidden != 7 {
		t.Errorf("len(deps) = %d, hidden = %d; want %d and 7", len(deps), hidden, maxFlaggedDeps)
	}
}

func TestFlaggedDepsMalformedSHAHasNoHref(t *testing.T) {
	deps, _ := flaggedDeps([]hopper.LookupRaiser{raiser("pkg:npm/zaboodle", "1.49", "not-a-sha", new(0))})
	if len(deps) != 1 || deps[0].Href != "" || deps[0].SHA256 != "" {
		t.Errorf("deps = %+v, want one chip with no link", deps)
	}
}

func TestDependencyAdvisoryLinks(t *testing.T) {
	const name = "pkg:npm/http"
	bare := raiser(name, "", "", new(0))
	bare.Why = hopper.RaisedCorroborated
	pin := bare
	pin.Version = "0.0.1-security"
	for _, rs := range [][]hopper.LookupRaiser{{bare, pin}, {pin, bare, pin}} {
		deps, more := flaggedDeps(rs)
		if len(deps) != 1 || more != 0 || deps[0].SHA256 != "" {
			t.Fatalf("wanted one advisory without fetched bytes, got %+v (+%d)", deps, more)
		}
		var out strings.Builder
		err := resultTemplateForTest(t).ExecuteTemplate(&out, "depbadges", resultData{FlaggedDeps: deps})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`href="/npm/http?versions=all"`, `href="/npm/http@0.0.1-security"`, "Dependency advisory", ">npm: http</a>", ">v0.0.1-security</a>"} {
			if strings.Count(out.String(), want) != 1 {
				t.Errorf("wanted %q once in %s", want, out.String())
			}
		}
	}
	if deps, _ := flaggedDeps([]hopper.LookupRaiser{bare}); len(deps) != 1 || deps[0].Href != "/npm/http?versions=all" {
		t.Fatalf("unpinned advisory must open the index: %+v", deps)
	}
	other := pin
	other.Version = "2.0.0"
	fetched := pin
	fetched.SHA256 = new(depSHAHostile)
	detected := pin
	detected.Why = hopper.RaisedDetected
	for _, rs := range [][]hopper.LookupRaiser{{bare, pin, other}, {bare, fetched}, {bare, detected}} {
		if deps, _ := flaggedDeps(rs); len(deps) != len(rs) {
			t.Errorf("merged distinct references: %+v", deps)
		}
	}
}

// A hostile dependency scanned with a higher model cutoff (e.g. L3000 at
// cutoff 3000) must read as hostile, not be dropped against legacy L25.
func TestFlaggedDepsUsesRaiserCutoff(t *testing.T) {
	c := uint16(3000)
	r := raiser("pkg:npm/calibrated-bad", "1.0.0", depSHAHostile, new(3000))
	r.Cutoff = &c
	deps, _ := flaggedDeps([]hopper.LookupRaiser{r})
	if len(deps) != 1 || deps[0].Crit != "hostile" {
		t.Fatalf("deps = %+v, want one hostile dependency", deps)
	}
}

func TestResultTemplateRendersFlaggedDepChips(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := singleFileData()
	data.FlaggedDeps = []flaggedDep{
		{Label: "npm: zaboodle v1.49", Locator: "pkg:npm/zaboodle@1.49", Crit: "hostile", SHA256: depSHAHostile, Href: "/" + depSHAHostile},
		{Label: "x.y.z/x.exe", Locator: "https://x.y.z/dl/x.exe", Crit: "suspicious"},
	}
	data.FlaggedDepsHidden = 3
	data.Badges = []topTrait{{Desc: "spawns child", Crit: "hostile"}}

	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	html := sb.String()

	dep := `<a class="badge hostile" href="/` + depSHAHostile + `" title="pkg:npm/zaboodle@1.49">`
	if !strings.Contains(html, dep+`<span class="crit-dot hostile" aria-hidden="true"></span><span class="sr-only">hostile: </span>Depends on npm: zaboodle v1.49</a>`) {
		t.Error("linkable dependency must render as a chip linking to its own record")
	}
	if !strings.Contains(html, `<span class="badge suspicious" title="https://x.y.z/dl/x.exe">`) {
		t.Error("dependency without a record must stay a plain span")
	}
	if !strings.Contains(html, "+3 more") {
		t.Error("capped remainder must be disclosed")
	}
	// The dependencies lead the findings: first chip, ahead of every trait.
	if d, tr := strings.Index(html, dep), strings.Index(html, "spawns child"); d < 0 || tr < 0 || d > tr {
		t.Errorf("dependency chip at %d, first trait at %d: the dependency must come first", d, tr)
	}
	if strings.Contains(html, "flagged dependenc") {
		t.Error("the separate rail panel is gone; dependencies live in the findings row")
	}
	// findingsbody is what the members cache keeps for a day, past a change of
	// verdict; a chip in it would outlive the lookup that raised it.
	var findings strings.Builder
	if err := tmpl.ExecuteTemplate(&findings, "findingsbody", data); err != nil {
		t.Fatalf("findingsbody: %v", err)
	}
	if strings.Contains(findings.String(), "Depends on") {
		t.Error("findingsbody holds a dependency chip; the members cache would serve it stale")
	}
	// The chips render with the page even when cached members replace the
	// findings.
	data.MembersTraits = template.HTML(findings.String())
	sb.Reset()
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(sb.String(), dep) {
		t.Error("dependency chip missing beside inlined members findings")
	}
}

// Locators are attacker-authored manifest strings; they must never reach the
// page unescaped, in the chip text or the tooltip.
func TestResultTemplateEscapesHostileLocator(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := singleFileData()
	data.FlaggedDeps = []flaggedDep{{
		Label:   `<script>alert(1)</script>`,
		Locator: `pkg:npm/<script>alert(1)</script>@1.0`,
		Crit:    "hostile",
	}}

	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if strings.Contains(sb.String(), "<script>alert(1)</script>") {
		t.Error("hostile locator reached the page unescaped")
	}
}

// A verdict hopper's lookup raised through references atomscan never fetched
// (go.mod requirements whose own records are hostile) must name them: the
// panel is the only place the page explains a dependency-raised verdict.
func TestFlaggedDepsNamesLookupRaisers(t *testing.T) {
	sha := depSHAHostile
	raisers := []hopper.LookupRaiser{
		{Kind: "dependency", Name: "pkg:golang/github.com/saferwall/pe", Version: "v1.6.5", SHA256: &sha, FiresAt: new(0), Why: hopper.RaisedDetected},
		{Kind: "dependency", Name: "pkg:golang/actionlint.kjanat.dev", Version: "v1.17.0", FiresAt: new(0), Why: hopper.RaisedDetected},
		{Kind: "member", Name: "pkg:golang/inner", SHA256: &sha, FiresAt: new(0)},
		{Kind: "url_fetch", Name: "https://x.y.z/dl/x.exe", Version: "1", FiresAt: nil},
		{Kind: "dependency", Name: "pkg:npm/clean", Version: "1.0.0", FiresAt: new(-1)},
	}

	deps, hidden := flaggedDeps(raisers)
	if hidden != 0 {
		t.Errorf("hidden = %d, want 0", hidden)
	}
	got := make(map[string]flaggedDep, len(deps))
	for _, d := range deps {
		got[d.Label] = d
	}
	if len(deps) != 3 {
		t.Fatalf("deps = %+v, want the two go modules and the URL", deps)
	}
	pe, ok := got["golang: github.com/saferwall/pe v1.6.5"]
	if !ok {
		t.Fatalf("saferwall/pe chip missing: %+v", deps)
	}
	if pe.Crit != "hostile" || pe.Href != "/"+sha || pe.Locator != "pkg:golang/github.com/saferwall/pe@v1.6.5" {
		t.Errorf("pe chip = %+v", pe)
	}
	if al := got["golang: actionlint.kjanat.dev v1.17.0"]; al.Href != "/golang/actionlint.kjanat.dev@v1.17.0" || al.Crit != "hostile" {
		t.Errorf("actionlint chip = %+v, want hostile with version link", al)
	}
	if u := got["x.y.z/x.exe"]; u.Locator != "https://x.y.z/dl/x.exe" || u.Crit != "hostile" {
		t.Errorf("url chip = %+v, want the bare URL, hostile for a level-less raise", u)
	}
}

func TestResultTemplateUsesInlinedEvidenceWhenPresent(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := fileViewData()
	data.MembersHTML = template.HTML(`<div id="file-deadbeef">combined evidence</div>`)

	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	page := sb.String()
	if strings.Contains(page, "No evidence locations recorded") ||
		!strings.Contains(page, "combined evidence") || strings.Count(page, `id="file-deadbeef"`) != 1 {
		t.Error("expected exactly one copy of the combined evidence")
	}
}

// The members cache holds rendered findings HTML, so a new build must never
// serve an older build's markup: a template change shows on deploy, not a day
// later.
func TestMembersKeyBelongsToTheBuild(t *testing.T) {
	saved := buildCommit
	t.Cleanup(func() { buildCommit = saved })
	buildCommit = "a543222"
	before := membersKey(depSHAHostile)
	buildCommit = "2b7066e"
	if after := membersKey(depSHAHostile); after == before {
		t.Errorf("membersKey = %q for both builds; an old build's HTML would be served", after)
	}
}
