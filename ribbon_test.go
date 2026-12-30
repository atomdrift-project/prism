package main

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

func TestReleaseWindow(t *testing.T) {
	rows := []store.FeedRow{
		{Version: "1.10", SHA256: digest("a"), Class: "benign"},
		{Version: "1.10", SHA256: digest("b"), Class: "benign", Reviewed: hopper.ReviewBad},
		{Version: "", SHA256: digest("unversioned")},
	}
	for i := 9; i >= 1; i-- {
		v := fmt.Sprintf("1.%d", i)
		rows = append(rows, store.FeedRow{Version: v, SHA256: digest(v), Class: "benign"})
	}
	releases := orderedReleases(rows)
	if len(releases) != 10 || releases[9].SHA256 != hexDigest("b") || releases[9].Crit != "hostile" {
		t.Fatalf("wrong latest release: %+v", releases)
	}
	for _, tc := range []struct {
		version, first string
		at             int
	}{{"1.1", "1.1", 0}, {"1.5", "1.2", 3}, {"1.10", "1.4", 6}} {
		window, at := releaseWindow(releases, packageRelease{Version: tc.version, SHA256: hexDigest("a"), Crit: "benign"})
		if len(window) != 7 || at != tc.at || window[0].Version != tc.first || window[at].SHA256 != hexDigest("a") {
			t.Fatalf("window for %s: %+v at %d", tc.version, window, at)
		}
	}
	if releases[9].SHA256 != hexDigest("b") {
		t.Fatal("changed the shared index")
	}
	if w, _ := releaseWindow(releases[:1], releases[0]); w != nil {
		t.Fatal("unexpected single-release ribbon")
	}
}

func TestRibbonNavigation(t *testing.T) {
	const base = "pkg:npm/%40scope/tool"
	window := []packageRelease{
		{Version: "1", SHA256: hexDigest("one"), Crit: "benign"},
		{Version: "2", SHA256: hexDigest("two"), Crit: "hostile"},
		{Version: "3", SHA256: hexDigest("three"), Crit: "benign"},
		{Version: "4", SHA256: hexDigest("four"), Crit: "benign"},
	}
	bar := newRibbon(base, window, window, 1, true)
	if bar.Name != "@scope/tool" || bar.All != "/npm/@scope/tool?versions=all" || bar.Prev != "/"+window[0].SHA256+"?tab=drift" || bar.Next != bar.Pills[2].URL || bar.Latest != bar.Pills[3].URL {
		t.Fatalf("links %+v", bar)
	}
	if bar.Pills[1].Direction != "rise" || bar.Pills[2].Direction != "fall" || bar.Pills[3].Direction != "" {
		t.Fatal("incorrect risk direction")
	}
	if bar.Pills[2].CompareURL != bar.Pills[1].URL+"&to="+window[2].SHA256 || bar.Pills[1].CompareURL != bar.Pills[1].URL+"&from="+window[0].SHA256 {
		t.Fatal("adjacent comparison changed the selected file")
	}
	data := resultData{SHA256: window[1].SHA256, Ribbon: bar, HasDrift: true, DownloadEnabled: true, SizeBytes: 20}
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"48 -9", `transform="scale(1 -1)"`, "M0 0H48", ">Download</a>", ">Evidence</a>", ">Drift</a>", "File details", "/static/js/ribbon.js"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestAdjacentJudgments(t *testing.T) {
	res := storedResult{Drift: &driftRecord{Baseline: hexDigest("past"), ML: driftOpinion{Class: "hostile"}}}
	if compareFrom(res.Drift, hexDigest("past")) != res.Drift {
		t.Fatal("lost recorded judgment")
	}
	if alt := compareFrom(res.Drift, hexDigest("different")); alt.ML.Class != "" || res.Drift.ML.Class != "hostile" {
		t.Fatal("reused or mutated a judgment")
	}
}

func TestReleaseTraitChange(t *testing.T) {
	// The same member is excluded even from the denominator.
	edits := changedMembers(releasePaths{"": 1, "a": 2, "b": 3}, releasePaths{"": 4, "a": 2, "c": 5})
	if len(edits) != 3 {
		t.Fatalf("unexpected changed members: %v", edits)
	}
	var sum traitTotals
	if sum.rate() != 0 {
		t.Fatal("empty comparison")
	}
	sum.add([]rateTrait{{"promoted", 3, 1}, {"same", 5, 1}, {"removed", 4, .5}}, []rateTrait{{"promoted", 4, 1}, {"same", 5, .5}})
	sum.add(nil, []rateTrait{{"new", 3, .5}, {"baseline", 2, 1}})
	// Confidence changes on their own add no change weight.
	if got, want := sum.rate(), (39+20+.5)/141; math.Abs(got-want) > 1e-6 {
		t.Errorf("rate = %v, want %v", got, want)
	}
	sum.add([]rateTrait{{"old", 5, 1}}, []rateTrait{{"other", 5, 1}})
	if sum.rate() != 1 {
		t.Fatal("unbounded rate")
	}
}

// orderedReleases is the original full-feed reference for parity tests.
func orderedReleases(rows []store.FeedRow) []packageRelease {
	byVersion := make(map[string]packageRelease)
	for i := range rows {
		if rows[i].Version != "" {
			addRelease(byVersion, &rows[i])
		}
	}
	releases := make([]packageRelease, 0, len(byVersion))
	for _, r := range byVersion {
		releases = append(releases, r)
	}
	slices.SortFunc(releases, func(a, b packageRelease) int { return versionOrder(a.Version, b.Version) })
	return releases
}

// The threshold policy belongs to Hopper. Fail on a schema change rather
// than silently giving the ribbon and the feed different verdicts.
func TestRibbonClassMatchesHopper(t *testing.T) {
	normalize := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	if !strings.Contains(normalize(store.Schema), normalize(strings.ReplaceAll(ribbonClassSQL, "v.", ""))) {
		t.Fatal("compare the ribbon verdict expression with Hopper's default-class index")
	}
}

func TestReleaseIndex(t *testing.T) {
	for _, step := range []int{1, 2, 11} {
		idx := releaseIndex{resolved: map[string]packageRelease{}}
		var all []packageRelease
		known := map[string]packageRelease{}
		for i := 1; i <= 90; i++ {
			version := fmt.Sprintf("v%d", i)
			idx.versions = append(idx.versions, version)
			if i%step == 0 && i < 90 {
				r := packageRelease{ID: int64(i), Version: version, SHA256: hexDigest(version)}
				all = append(all, r)
				known[version] = r
			}
		}
		// Include gaps at both ends, in the middle and at the latest release.
		seen := map[string]bool{}
		read := func(versions []string) (map[string]packageRelease, error) {
			result := map[string]packageRelease{}
			for _, v := range versions {
				if seen[v] {
					t.Fatalf("read %s twice", v)
				}
				seen[v] = true
				if r, ok := known[v]; ok {
					result[v] = r
				}
			}
			return result, nil
		}
		middle := all[len(all)/2]
		idx.nearby(middle.Version, read)
		if step == 1 && len(seen) > 17 {
			t.Fatalf("read %d candidates for a dense window", len(seen))
		}
		for _, current := range all {
			got, at := releaseWindow(idx.nearby(current.Version, read), current)
			want, pos := releaseWindow(all, current)
			if at != pos || !slices.Equal(got, want) {
				t.Fatalf("at %v, got %v, want %v", current, got, want)
			}
		}
		if latest := idx.nearby("", read); len(latest) != 1 || latest[0] != all[len(all)-1] {
			t.Fatalf("latest %v", latest)
		}
		if unscanned := idx.nearby("v90", read); len(unscanned) != 0 {
			t.Fatalf("unscanned %v", unscanned)
		}
	}
}

func TestCachedRateNeighbors(t *testing.T) {
	a := packageRelease{SHA256: hexDigest("first"), ID: 1}
	b := packageRelease{SHA256: hexDigest("second"), ID: 2}
	c := packageRelease{SHA256: hexDigest("third"), ID: 3}
	window := []packageRelease{a, b, c}
	key := ratePair{a.SHA256, b.SHA256}
	t.Cleanup(func() {
		pairRates.Delete(key)
		pairRates.Delete(ratePair{b.SHA256, c.SHA256})
		rateWindows.Delete(b.SHA256)
	})
	pairRates.Set(key, releaseRate{From: key.from, To: key.to, Rate: .25})
	rates, ids := cachedRates(window)
	if len(rates) != 1 || !slices.Equal(ids, []int64{2, 3}) {
		t.Fatalf("re-read cached edge: %+v %v", rates, ids)
	}
	if prepareRates(b.SHA256, window, 1) != "" || !slices.Equal(rateWindow(t.Context(), nil, b.SHA256), window) {
		t.Fatal("lost selected window before rates request")
	}
	pairRates.Set(ratePair{b.SHA256, c.SHA256}, releaseRate{From: b.SHA256, To: c.SHA256})
	if prepareRates(b.SHA256, window, 1) == "" {
		t.Fatal("warm ribbon still needs a rates request")
	}
}

func TestReleaseQueryBudget(t *testing.T) {
	writer := newTestStore(t)
	const name = "pkg:npm/example"
	previous := releasesCache
	releasesCache = openNullCache[*releaseIndex]("release index test")
	t.Cleanup(func() {
		if err := releasesCache.Close(); err != nil {
			t.Error(err)
		}
		releasesCache = previous
	})
	for i, version := range []string{"1.0", "1.1", "1.1", "1.2", "1.9", "1.10", "1.11"} {
		key := fmt.Sprintf("artifact-%d", i)
		if _, err := writer.Ingest(t.Context(), []store.Arrival{{Name: name, Version: version, SHA256: digest(key), Size: 4000, Path: key, Source: "forager", Feed: "npmjs.org"}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
		if version == "1.11" {
			continue
		}
		_, _, files, reports := evilResult()
		files[0]["sha256"] = hexDigest(key)
		fileResult(t, writer, files, reports)
	}
	ctx, queries := withQueryLog(t.Context())
	latest := packageReleases(ctx, name, "")
	if len(latest) != 1 || latest[0].Version != "1.10" {
		t.Fatalf("latest %+v", latest)
	}
	if n, sql := queries.read(); n != 2 {
		t.Fatalf("cold index used %d queries: %v", n, sql)
	}
	rows, err := hopperStore.Load().Feed(t.Context(), &store.FeedQuery{Name: name, TopLevel: true, Limit: store.MaxFeedLimit})
	if err != nil {
		t.Fatal(err)
	}
	want := orderedReleases(rows)
	if len(want) != 5 || !want[1].Multiple {
		t.Fatalf("unexpected reference %v", want)
	}
	for _, r := range want {
		got := packageReleases(ctx, name, r.Version)
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if n, sql := queries.read(); n != 2 {
		t.Fatalf("warm navigation ran additional queries: %v", sql)
	}
}
