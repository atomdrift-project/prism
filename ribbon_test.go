package main

import (
	"bytes"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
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
	}{{"1.1", "1.1", 0}, {"1.5", "1.3", 2}, {"1.10", "1.6", 4}} {
		window, at := releaseWindow(releases, packageRelease{Version: tc.version, SHA256: hexDigest("a"), Crit: "benign"})
		if len(window) != 5 || at != tc.at || window[0].Version != tc.first || window[at].SHA256 != hexDigest("a") {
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

func TestRecordedRibbon(t *testing.T) {
	w := newTestStore(t)
	ctx := t.Context()
	const name = "pkg:npm/cuoshuer-engine"
	before, current := hexDigest("bare tarball"), hexDigest("captured")
	for _, a := range []store.Arrival{
		{SHA256: digest("bare tarball"), Version: "1.0.2", Path: "before.tgz"},
		{SHA256: digest("captured"), Name: name, Version: "1.0.3", Path: "current.tgz"},
		{SHA256: digest("pending"), Name: name, Version: "1.0.4", Path: "pending.tgz"},
		{SHA256: digest("different"), Name: "pkg:npm/other", Version: "1.0.1", Path: "other.tgz"},
	} {
		a.Size = 4000
		if _, err := w.Ingest(ctx, []store.Arrival{a}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
		if a.Version == "1.0.4" {
			continue
		}
		_, _, files, reports := evilResult()
		files[0]["sha256"] = fmt.Sprintf("%x", a.SHA256)
		if a.Version == "1.0.3" {
			files[0]["drift_heuristic"] = map[string]any{"base": before, "class": "benign"}
		}
		fileResult(t, w, files, reports)
	}
	for _, bad := range []string{current, hexDigest("pending"), hexDigest("different"), hexDigest("absent")} {
		if pair, _ := recordedPair(ctx, current, bad); len(pair) != 0 {
			t.Fatalf("invalid comparison: %+v", pair)
		}
	}
	window := rateWindow(ctx, hopperReadPool.Load(), current)
	if len(window) != 2 || window[0].SHA256 != before || window[1].SHA256 != current || window[0].ID == 0 {
		t.Fatalf("cold rates lost the recorded pair: %+v", window)
	}
	for _, tab := range []string{"evidence", "drift"} {
		res := storedResult{PURLBase: name, Version: "1.0.3", Drift: &driftRecord{Baseline: before}}
		data := resultData{SHA256: current, RiskLevel: "hostile"}
		prepareRibbon(httptest.NewRequest(http.MethodGet, "/?tab="+tab, http.NoBody), &res, &data, window[1:])
		if data.Ribbon == nil || !data.HasDrift || !data.Ribbon.Pills[1].Active || data.Ribbon.Pills[0].Version != "1.0.2" {
			t.Fatalf("missing %s navigation: %+v", tab, data.Ribbon)
		}
		if tab == "drift" && (data.Drift == nil || !data.Drift.InRibbon) {
			t.Fatal("recorded comparison not selected")
		}
		old := resultData{SHA256: before, RiskLevel: "hostile"}
		prepareRibbon(httptest.NewRequest(http.MethodGet, data.Ribbon.Prev, http.NoBody), &storedResult{Version: "1.0.2"}, &old, nil)
		if old.Ribbon == nil || old.Ribbon.Name != "cuoshuer-engine" || old.Ribbon.Forward != current || !old.Ribbon.Pills[0].Active || old.Ribbon.Next == "" || old.Ribbon.Latest != "" {
			t.Fatalf("no return path: %+v", old.Ribbon)
		}
	}
	bad := resultData{SHA256: before}
	prepareRibbon(httptest.NewRequest(http.MethodGet, "/?to="+hexDigest("different"), http.NoBody), &storedResult{}, &bad, nil)
	if bad.HasDrift || bad.Ribbon != nil {
		t.Fatal("trusted an unrelated target")
	}
	newer := packageRelease{Version: "1.0.4", SHA256: hexDigest("new")}
	got := withRecordedPair([]packageRelease{window[1], newer}, window)
	if len(got) != 3 || got[2] != newer {
		t.Fatalf("lost newer release: %+v", got)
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
	if !bar.Pills[1].Detailed || !bar.Pills[2].Detailed || bar.Pills[3].Detailed {
		t.Fatal("incorrect comparison positions")
	}
	if bar.Pills[2].CompareURL != bar.Pills[1].URL+"&to="+window[2].SHA256 || bar.Pills[1].CompareURL != bar.Pills[1].URL+"&from="+window[0].SHA256 {
		t.Fatal("adjacent comparison changed the selected file")
	}
	data := resultData{SHA256: window[1].SHA256, Ribbon: bar, HasDrift: true, DownloadEnabled: true, SizeBytes: 20}
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`class="pill hostile"`, `class="pill benign"`, `class="elapsed"`, ">Download</a>", ">Evidence</a>", ">Drift</a>", "Copy SHA-256", "/static/js/ribbon.js"} {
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

func TestReleaseBehaviorChange(t *testing.T) {
	if rate, direction := behaviorChange(nil, nil); rate != 0 || direction != "" {
		t.Fatal("empty comparison")
	}
	before, after := behaviorFamilies{}, behaviorFamilies{}
	before.add([]rateTrait{{"objectives/promoted::a", 3, 1}, {"objectives/same", 5, 1}, {"objectives/removed", 4, .5}})
	after.add([]rateTrait{{"objectives/promoted::b", 4, 1}, {"objectives/same", 5, .5}, {"objectives/new", 3, .5}})
	// Confidence changes on their own add no change weight.
	if got, dir := behaviorChange(before, after); math.Abs(got-(39+20+.5)/141) > 1e-6 || dir != "↑" {
		t.Errorf("rate = %v %v", dir, got)
	}
	before.add([]rateTrait{{"objectives/old", 5, 1}})
	after.add([]rateTrait{{"objectives/other", 5, 1}})
	if rate, _ := behaviorChange(before, after); rate != 1 {
		t.Fatal("unbounded rate")
	}
}

// Mirrors Cleave's new_behavior_families_exclude_the_whole_baseline.
func TestReleaseBehaviorFamilies(t *testing.T) {
	const httpFamily = "micro-behaviors/communications/http/"
	reports := map[int64][]rateTrait{
		1: {{httpFamily + "download/client::existing", 3, 1}},
		2: {
			{httpFamily + "download/other-client::new-leaf", 3, 1},
			{httpFamily + "upload/client::new-capability", 3, 1},
			{"micro-behaviors/process/create/shell::weak-clue", 2, 1},
			{"metadata/file/name::new-name", 3, 1},
			{"third_party/example::hit", 5, 1},
		},
		3: nil,
	}
	before := packageBehaviors([]int64{1, 3}, reports)
	after := packageBehaviors([]int64{1, 2, 3}, reports)
	if rate, _ := behaviorChange(before, after); len(before) != 1 || len(after) != 2 || after[httpFamily+"download"].Crit != 3 || after[httpFamily+"upload"].Crit != 3 || rate != .5 {
		t.Fatalf("unexpected families: %v vs %v", before, after)
	}
	if packageBehaviors([]int64{1, 4}, reports) != nil {
		t.Fatal("counted an incomplete inventory")
	}
}

func TestReleaseStrongestBehavior(t *testing.T) {
	const family = "objectives/example/operation/target"
	reports := map[int64][]rateTrait{
		1: {{family + "::one", 4, .5}, {family + "::two", 3, 1}},
		2: {{family + "/other::three", 4, .75}},
		3: {{"objectives/other::four", 3, 1}},
	}
	before := packageBehaviors([]int64{1, 2}, reports)
	after := packageBehaviors([]int64{2, 1, 1}, reports)
	if rate, _ := behaviorChange(before, after); len(before) != 1 || before[family] != reports[2][0] || after[family] != reports[2][0] || rate != 0 {
		t.Fatalf("inconsistent strongest behavior: %v vs %v", before, after)
	}
	after.add(reports[3])
	if got, _ := behaviorChange(before, after); got != 1.0/31 {
		t.Fatalf("one added behavior against 30 stable weight: got %v", got)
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

// The same family appears in both the archive and a stable member in v1.0.0.
// Losing the archive copy in v1.0.1 leaves the family unchanged.
func TestGoModuleReleaseRate(t *testing.T) {
	writer := newTestStore(t)
	const module = "example.org/owner/project"
	const name = "pkg:golang/" + module
	for _, version := range []string{"v1.0.0", "v1.0.1"} {
		key := module + "@" + version
		if _, err := writer.Ingest(t.Context(), []store.Arrival{{
			Name: name, Version: version, SHA256: digest(key), Size: 4000, Path: key + ".zip", Source: "forager", Feed: "proxy.golang.org",
		}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
		_, _, files, reports := evilResult()
		files[0]["sha256"] = hexDigest(key)
		files[0]["type"] = "zip"
		files[0]["contents"] = map[string]any{"children": []int{1}, "paths": []string{key + "/install.js"}}
		reports[0] = `{"traits":[{"id":"objectives/example::archive","crit":5,"conf":1}]}`
		if version == "v1.0.1" {
			reports[0] = `{"traits":[{"id":"objectives/other::new","crit":4,"conf":1}]}`
		}
		files[0]["report"] = sumOf(reports[0])
		reports[1] = `{"traits":[{"id":"objectives/example::member","crit":5,"conf":1}]}`
		files[1]["report"] = sumOf(reports[1])
		fileResult(t, writer, files, reports)
	}
	rows, err := hopperStore.Load().Feed(t.Context(), &store.FeedQuery{Name: name, TopLevel: true, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	window := orderedReleases(rows)
	if len(window) != 2 {
		t.Fatalf("got %d releases", len(window))
	}
	key := ratePair{window[0].SHA256, window[1].SHA256}
	t.Cleanup(func() { pairRates.Delete(key) })
	ctx, queries := withQueryLog(t.Context())
	rates, err := measureReleases(ctx, hopperReadPool.Load(), window)
	if err != nil {
		t.Fatal(err)
	}
	// Only objectives/other changed. Its 40 weight joins the existing 120.
	if len(rates) != 1 || rates[0].Rate != .25 {
		t.Fatalf("expected 25%% package behavior change: %+v", rates)
	}
	if n, sql := queries.read(); n != 2 {
		t.Fatalf("measuring the ribbon used %d queries: %v", n, sql)
	}
}

func TestReleaseDeltas(t *testing.T) {
	start := releaseFacts{published: 100, model: "v1", prob: new(.25)}
	for _, tc := range []struct {
		seconds float64
		want    string
	}{
		{0, ""},
		{-60, ""},
		{30, "<1m"},
		{3600, "1h"},
		{31*3600 + 45*60 + 59, "31h 45m"},
		{48 * 3600, "2d"},
		{54*86400 - 1, "53d 23h"},
	} {
		end := start
		end.published += tc.seconds
		if r := start.compare(end); r.Elapsed != tc.want || r.Risk != nil {
			t.Errorf("after %.0fs got %+v", tc.seconds, r)
		}
	}
	end := releaseFacts{model: "v1", prob: new(.5)}
	up, down := start.compare(end), end.compare(start)
	if up.Risk == nil || *up.Risk != 1 || down.Risk == nil || *down.Risk != -.5 {
		t.Fatalf("relative risk for comparable models: %+v %+v", up, down)
	}
	for _, a := range []releaseFacts{{}, {model: "v2", prob: new(.3)}, {model: "v1", prob: new(0.0)}, {model: "v1", prob: new(.50001)}} {
		if a.compare(end).Risk != nil {
			t.Errorf("unexpected risk from %+v", a)
		}
	}
	one, other := behaviorFamilies{"a": {Crit: 3, Conf: 1}}, behaviorFamilies{"b": {Crit: 3, Conf: 1}}
	if rate, dir := behaviorChange(one, other); rate != 1 || dir != "↕" {
		t.Errorf("balanced replacement: %s %f", dir, rate)
	}
	if rate, dir := behaviorChange(one, nil); rate != 1 || dir != "↓" {
		t.Errorf("removal: %s %f", dir, rate)
	}
}

func TestReleaseHeader(t *testing.T) {
	var releases []packageRelease
	for i, crit := range []string{"benign", "benign", "suspicious", "hostile", "hostile"} {
		v := fmt.Sprintf("2.0.%d", i)
		releases = append(releases, packageRelease{Version: v, SHA256: hexDigest(v), Crit: crit})
	}
	data := resultData{SHA256: releases[4].SHA256, HasDrift: true, RegistryDesc: "Example description", Summary: "Interpretation"}
	var first string
	for _, drift := range []bool{false, true} {
		data.Ribbon = newRibbon("pkg:npm/demo", releases, releases, 4, drift)
		if drift {
			data.Drift = &driftView{driftRecord: &driftRecord{}, InRibbon: true}
		}
		var b bytes.Buffer
		if err := resultTemplateForTest(t).Execute(&b, data); err != nil {
			t.Fatal(err)
		}
		page := b.String()
		header, _, ok := strings.Cut(page, `<nav class="detail-tabs"`)
		if !ok || strings.Index(header, "Example description") >= strings.Index(header, `class="digest"`) || strings.Index(header, `class="digest"`) >= strings.Index(header, `class="versions"`) {
			t.Fatal("missing shared header or misplaced digest")
		}
		_, history, _ := strings.Cut(header, `<nav class="versions"`)
		if strings.Count(history, `class="pill `) != 5 || strings.Count(history, `class="wire detailed"`) != 2 || strings.Count(history, `aria-current="page"`) != 1 || strings.Contains(history, `class="crit`) || strings.Contains(page, "File details") {
			t.Fatal("unexpected release controls")
		}
		if !strings.Contains(history, `class="pill suspicious"`) || !strings.Contains(history, `class="pill benign"`) || !strings.Contains(history, `class="pill hostile"`) {
			t.Fatal("release colors missing")
		}
		identity, _, _ := strings.Cut(header, `<nav class="versions"`)
		_, identity, _ = strings.Cut(identity, `<div class="identity">`)
		if drift && identity != first {
			t.Fatal("different summaries on Evidence and Drift")
		}
		first = identity
	}
}
