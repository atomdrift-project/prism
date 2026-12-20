package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
)

// Only one vendor's own feeds share a code, and each is keyed as
// SightingFeed spells it, or it would never be found.
func TestFeedCodeByName(t *testing.T) {
	shared := map[string]bool{"AK": true, "OM": true}
	byCode := map[string]string{}
	for name, code := range feedCodeByName {
		if got := pkgparse.SightingFeed(name); got != name {
			t.Errorf("%q is spelled %q by SightingFeed", name, got)
		}
		if len(code) != 2 || strings.ToUpper(code) != code || code == otherFeed {
			t.Errorf("%s: bad code %q", name, code)
		}
		if other, taken := byCode[code]; taken && !shared[code] {
			t.Errorf("%s and %s share %s", name, other, code)
		}
		byCode[code] = name
	}
}

func TestSightedBy(t *testing.T) {
	for _, tt := range []struct {
		name            string
		accusers, feeds []string
		want            string
	}{
		{name: "none"},
		{name: "accusers outrank the facets", accusers: []string{"osm", "aikido"}, feeds: []string{"aikido", "ghsa", "osm"}, want: "AK, OM"},
		{name: "facets when no accuser is known", feeds: []string{"socket", "rl"}, want: "RL, SO"},
		{name: "one vendor, one code", accusers: []string{"aikido", "aikido-wordpress"}, want: "AK"},
		{name: "a ledger spelling", accusers: []string{"bazaar", "cyclotron:https://www.bleepingcomputer.com/feed/"}, want: "BC, MB"},
		{name: "an unlisted feed borrows no one's code", accusers: []string{"socradar", "osm"}, want: "OM, XX"},
	} {
		if got := (feedRow{Accusers: tt.accusers, Feeds: tt.feeds}).SightedBy(); got != tt.want {
			t.Errorf("%s: SightedBy = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The periscope names its feeds by code on hover only, never by name.
func TestRowRendersSightedBy(t *testing.T) {
	r := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "evil", time.Hour)
	r.Corroborated, r.SightedAt = true, r.AnalyzedAt.Add(-time.Hour)
	r.Accusers = []string{"aikido", "osm"}
	var b strings.Builder
	data := feedPageData{Title: "Review", Heading: "Review", List: reviewList, HasHopper: true, Rows: []feedRow{r}}
	if err := uploadTemplateForTest(t).Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if want := `title="Sighted by external threat feeds: AK, OM"`; !strings.Contains(b.String(), want) {
		t.Errorf("row missing %q", want)
	}
	if strings.Contains(b.String(), "sighted-by") {
		t.Error("row lists feed codes beside the periscope")
	}
	if strings.Contains(b.String(), "aikido") {
		t.Error("row names a feed")
	}
}

// Only a malware report at OSV or OSSF that covers the release makes it reported.
func TestSummarizeSightingsReported(t *testing.T) {
	for _, tt := range []struct {
		name    string
		claim   store.Sighting
		purl    string
		version string
		want    bool
	}{
		{"names the release", store.Sighting{Source: "osv", Claim: "malicious", Affected: "1.2.2, 1.2.3"}, "pkg:npm/evil", "1.2.3", true},
		{"names every release", store.Sighting{Source: "osv", Claim: "malicious", Affected: "*"}, "pkg:npm/evil", "1.2.3", true},
		{"a range may", store.Sighting{Source: "osv", Claim: "malicious", Affected: ">=1.2.0"}, "pkg:npm/evil", "1.2.3", true},
		{"names another release", store.Sighting{Source: "osv", Claim: "malicious", Affected: "1.2.4"}, "pkg:npm/evil", "1.2.3", false},
		{"a CVE", store.Sighting{Source: "osv", Claim: "vulnerable", Affected: "*"}, "pkg:npm/evil", "1.2.3", false},
		{"a pull request at OSSF", store.Sighting{Source: "ossf", Claim: "malicious", Affected: "1.2.3", URL: ossfRepo + "/pull/7"}, "pkg:npm/evil", "1.2.3", true},
		{"a pull request about another release", store.Sighting{Source: "ossf", Claim: "malicious", Affected: "1.2.4", URL: ossfRepo + "/pull/7"}, "pkg:npm/evil", "1.2.3", false},
		{"another feed", store.Sighting{Source: "osm", Claim: "malicious", Affected: "*"}, "pkg:npm/evil", "1.2.3", false},
		{"Go without its v", store.Sighting{Source: "osv", Claim: "malicious", Affected: "1.2.3"}, "pkg:golang/example.com/evil", "v1.2.3", true},
	} {
		sha := bytes.Repeat([]byte{0xab}, 32)
		tt.claim.Subject = tt.purl
		rows := []store.FeedRow{{SHA256: sha, Name: tt.purl, Version: tt.version, Cited: true}}
		got := summarizeSightings(rows, map[string][]store.Sighting{tt.purl: {tt.claim}})[string(sha)]
		if got.reported != tt.want {
			t.Errorf("%s: reported = %v, want %v", tt.name, got.reported, tt.want)
		}
	}
}

// ?unreported=1 drops a reported release whole, whichever of its
// files the report was read beside, and every count follows.
func TestFalloutUnreported(t *testing.T) {
	now := falloutTestNow
	known := hostileRow(shaN(1), "pypi", "python", "O1(C)", "known", time.Hour)
	known.PURLBase, known.Version, known.Reported = "pkg:pypi/known", "1.0", true
	sibling := known
	sibling.SHA256, sibling.Reported = shaN(2), false
	fresh := hostileRow(shaN(3), "npm", "javascript", "O1(C)", "fresh", time.Hour)
	rows := []feedRow{known, sibling, fresh}

	view := buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{}, falloutAny, sensDefault)
	if view.WeeklyCount != 2 {
		t.Fatalf("unfiltered: %d releases, want 2", view.WeeklyCount)
	}
	view = buildFalloutView(rows, false, now, falloutWeekOf(now, now), listFilter{unreported: true}, falloutAny, sensDefault)
	if view.WeeklyCount != 1 || view.ShownCount != 1 || view.Days[0].Rows[0].SHA256 != fresh.SHA256 {
		t.Errorf("unreported: %d of %d releases, want only the fresh one", view.ShownCount, view.WeeklyCount)
	}

	f := listFilter{eco: "python", unreported: true}
	if got, want := falloutURL("", f, "", sensDefault), "/fallout?eco=python&unreported=1"; got != want {
		t.Errorf("falloutURL = %q, want %q", got, want)
	}
	var d falloutPageData
	d.linkFilters(f, func(g listFilter) string { return falloutURL("", g, "", sensDefault) })
	if d.ReportedURL != "/fallout?eco=python" || d.AllSectorsURL != "/fallout?unreported=1" {
		t.Errorf("ReportedURL = %q, AllSectorsURL = %q", d.ReportedURL, d.AllSectorsURL)
	}
}
