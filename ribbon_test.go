package main

import (
	"bytes"
	"fmt"
	"math"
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
