package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
)

// Only one vendor's own feeds share a code, and each is keyed as
// SightingFeed spells it, or it would never be found.
func TestFeedCodeByName(t *testing.T) {
	shared := map[string]bool{"AK": true, "MS": true, "OM": true}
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

func TestMonitoredFeedsHaveLabels(t *testing.T) {
	for source := range hopper.DefaultDiscoveryPolicy() {
		name := pkgparse.SightingFeed(source)
		if _, coded := feedCodeByName[name]; !coded {
			if _, public := publicFeedNames[name]; !public {
				t.Errorf("monitored source %q (%q) has no label", source, name)
			}
		}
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
		{name: "public names and aliases", accusers: []string{"WORMSIGN", "tweetfeed", "ossf-malicious-packages", "github-advisories", "datadog", "tweetfeed.live"}, want: "Datadog, GitHub Advisory Database, OSSF, TweetFeed, WormSign"},
		{name: "recent private feed", accusers: []string{"bitbison"}, want: "BB"},
		{name: "hash feeds share their operator", accusers: []string{"malshare", "malshare-manifest", "circl-osint"}, want: "CI, MS"},
		{name: "public extension feeds", accusers: []string{"extsentry", "vsxsentry"}, want: "ExtSentry, VSXSentry"},
	} {
		if got := (feedRow{Accusers: tt.accusers, Feeds: tt.feeds}).SightedBy(); got != tt.want {
			t.Errorf("%s: SightedBy = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The Geiger heat indicator shows feed labels on hover only.
func TestRowRendersSightedBy(t *testing.T) {
	r := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "evil", time.Hour)
	r.Corroborated, r.SightedAt = true, r.AnalyzedAt.Add(-time.Hour)
	r.Accusers = []string{"aikido", "osm"}
	var b strings.Builder
	data := feedPageData{Title: "Review", Heading: "Review", List: reviewList, HasHopper: true, Rows: []feedRow{r}}
	if err := uploadTemplateForTest(t).Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if want := `title="Sighted by 2 sources: AK, OM"`; !strings.Contains(b.String(), want) {
		t.Errorf("row missing %q", want)
	}
	if !strings.Contains(b.String(), `class="sighted heat-2"`) {
		t.Errorf("row missing heat-2 class:\n%s", b.String())
	}
	if strings.Contains(b.String(), "sighted-by") {
		t.Error("row lists feed codes beside the heat meter")
	}
	if strings.Contains(b.String(), "aikido") {
		t.Error("row names a feed")
	}
}

func TestSightingHeatAndClamAV(t *testing.T) {
	for _, tt := range []struct {
		name      string
		row       feedRow
		wantCount int
		wantLevel int
		wantBy    string
		wantTip   string
	}{
		{name: "no sightings"},
		{
			name:      "clamav alone counts as 1",
			row:       feedRow{ClamAVHostile: true},
			wantCount: 1, wantLevel: 1, wantBy: "CA", wantTip: "Sighted by 1 source: CA",
		},
		{
			name:      "unnamed external sighting",
			row:       feedRow{Corroborated: true},
			wantCount: 1, wantLevel: 1, wantTip: "Sighted by an external threat feed",
		},
		{
			name:      "unnamed external sighting plus clamav",
			row:       feedRow{Corroborated: true, ClamAVHostile: true},
			wantCount: 2, wantLevel: 2, wantBy: "CA", wantTip: "Sighted by 2 sources (including CA)",
		},
		{
			name:      "clamav dedupes with clamav accuser",
			row:       feedRow{Corroborated: true, Accusers: []string{"aikido", "clamav"}, ClamAVHostile: true},
			wantCount: 2, wantLevel: 2, wantBy: "AK, CA", wantTip: "Sighted by 2 sources: AK, CA",
		},
		{
			name:      "3 sources warms to level 3",
			row:       feedRow{Corroborated: true, Accusers: []string{"aikido", "osm"}, ClamAVHostile: true},
			wantCount: 3, wantLevel: 3, wantBy: "AK, CA, OM", wantTip: "Sighted by 3 sources: AK, CA, OM",
		},
		{
			name:      "5 sources hits level 4",
			row:       feedRow{Corroborated: true, Accusers: []string{"aikido", "osm", "socket", "osv"}, ClamAVHostile: true},
			wantCount: 5, wantLevel: 4, wantBy: "AK, CA, OM, OV, SO", wantTip: "Sighted by 5 sources: AK, CA, OM, OV, SO",
		},
		{
			name:      "6+ sources hits level 6 crimson pill",
			row:       feedRow{Corroborated: true, Accusers: []string{"abuse.ch", "aikido", "ghsa", "osm", "osv", "socket"}, ClamAVHostile: true},
			wantCount: 7, wantLevel: 6, wantBy: "AB, AK, CA, GitHub Advisory Database, OM, OV, SO", wantTip: "Sighted by 7 sources: AB, AK, CA, GitHub Advisory Database, OM, OV, SO",
		},
		{
			name:   "reviewed benign suppresses heat",
			row:    feedRow{Corroborated: true, Accusers: []string{"aikido", "osm"}, ClamAVHostile: true, ReviewedGood: true},
			wantBy: "AK, CA, OM",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.row.SightingCount(); got != tt.wantCount {
				t.Errorf("SightingCount() = %d, want %d", got, tt.wantCount)
			}
			if got := tt.row.HeatLevel(); got != tt.wantLevel {
				t.Errorf("HeatLevel() = %d, want %d", got, tt.wantLevel)
			}
			if got := tt.row.SightedBy(); got != tt.wantBy {
				t.Errorf("SightedBy() = %q, want %q", got, tt.wantBy)
			}
			if got := tt.row.SightedTip(); got != tt.wantTip {
				t.Errorf("SightedTip() = %q, want %q", got, tt.wantTip)
			}
		})
	}
	// 4+ sources render the numeric count beside the Geiger bars.
	tmpl := parseForTest(t, "home.html")
	hot := feedRow{
		SHA256: testSHAHero, Package: "evil", Classification: "hostile",
		Corroborated: true, Accusers: []string{"abuse.ch", "aikido", "ghsa", "osm", "osv", "socket"}, ClamAVHostile: true,
	}
	var b strings.Builder
	if err := tmpl.ExecuteTemplate(&b, "listrow", falloutRow{feedRow: hot}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`class="sighted heat-6"`, `<span class="heat-count">7</span>`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("hot row missing %q in:\n%s", want, b.String())
		}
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
