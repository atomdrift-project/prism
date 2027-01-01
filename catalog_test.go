package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/scanresult"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// newTestStore creates hopper's verdict schema in a fresh schema of a
// disposable database and publishes it as the store prism reads, opened the
// way prism opens it (read-only sessions). It returns a second, writable
// store on the same schema to file fixtures through, as hopper would.
//
//	PRISM_TEST_PG_DSN="$(../hopper/scripts/test-pg.sh)" go test .
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	logger = slog.New(slog.DiscardHandler)
	dsn := strings.TrimSpace(os.Getenv("PRISM_TEST_PG_DSN"))
	if dsn == "" {
		t.Skip("PRISM_TEST_PG_DSN not set (a disposable Postgres database)")
	}
	if strings.Contains(dsn, "hopper-db") || strings.Contains(dsn, "hopper-replica") {
		t.Fatal("PRISM_TEST_PG_DSN names a production host; these tests write data")
	}
	ctx := t.Context()
	schema := fmt.Sprintf("prism_%d", time.Now().UnixNano())
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.WithoutCancel(ctx), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		pool.Close()
	})
	if _, err := pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, store.Schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	writer, err := store.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	reader, readPool, err := openHopperStore(ctx, dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readPool.Close)
	hopperReadPool.Store(readPool)
	t.Cleanup(func() { hopperReadPool.Store(nil) })
	hopperStore.Store(reader)
	t.Cleanup(func() { hopperStore.Store(nil) })
	return writer
}

func digest(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func hexDigest(s string) string { return hex.EncodeToString(digest(s)) }

// resultBody is a version 8 result: a header, one line per file, then the
// reports in file order.
func resultBody(t *testing.T, files []map[string]any, reports []string) []byte {
	t.Helper()
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"v":8,"scan":{"engine":"3.0.0","ruleset":"r1","level":25,"worker":"w1","at":"2026-11-12T15:00:00Z","ms":40},"files":%d}`+"\n", len(files))
	for _, f := range files {
		line, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(line, '\n'))
	}
	for _, r := range reports {
		b.WriteString(r + "\n")
	}
	return b.Bytes()
}

// fileResult writes a version 8 result to the store.
func fileResult(t *testing.T, w *store.Store, files []map[string]any, reports []string) {
	t.Helper()
	writeResultBody(t, w, resultBody(t, files, reports))
}

func writeResultBody(t *testing.T, w *store.Store, body []byte) {
	t.Helper()
	decoded, err := scanresult.Decode(body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, err := w.Write(t.Context(), decoded); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// evilPackage files an npm release holding an install script (evilResult).
func evilPackage(t *testing.T, w *store.Store) (pkg, script string) {
	t.Helper()
	mtime := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
	if _, err := w.Ingest(t.Context(), []store.Arrival{{
		SHA256: digest("package bytes"), Size: 4000, Path: "bad/npm/evil-1.0.0.tgz", Source: "forager", Feed: "npmjs.org",
		Name: "pkg:npm/evil", Version: "1.0.0", URL: "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", Mtime: &mtime,
		Provenance: []byte(`{"artifact":{"filename":"evil-1.0.0.tgz"},"registry":{"record":{"title":"Evil","downloads_total":42,"license":"MIT","repository":"git+https://github.com/evil/evil.git","homepage":"https://github.com/evil/evil"}}}`),
	}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	pkg, script, files, reports := evilResult()
	fileResult(t, w, files, reports)
	return pkg, script
}

// evilResult is an npm release holding an install script, judged as a worker
// would judge it: the package hostile through its script, which a trait of
// the package's report cites by digest.
func evilResult() (pkg, script string, files []map[string]any, reports []string) {
	pkg, script = hexDigest("package bytes"), hexDigest("script bytes")
	reports = []string{
		`{"mol":"H(Os)","traits":[{"id":"b::fetch-exec","crit":5,"desc":"fetches and runs","from":[{"sha256":"` + script + `","line":3}]}]}`,
		`{"mol":"Os","traits":[{"id":"b::fetch-exec","crit":5,"desc":"fetches and runs"}]}`,
	}
	files = []map[string]any{
		{
			"sha256": pkg, "size": 4000, "type": "npm", "report": sumOf(reports[0]),
			"verdict": map[string]any{
				"outcome": "ok", "class": "hostile", "fires_at": 12, "reason": "Install script fetches and runs a binary.",
				"top": []map[string]any{{"id": "b::fetch-exec", "crit": 5}},
			},
			"ml":       map[string]any{"class": "hostile", "fires_at": 12, "prob": 0.97, "model": "v18"},
			"floor":    map[string]any{"class": "hostile", "fires_at": 12, "hostile": 1},
			"llm":      map[string]any{"class": "hostile", "conf": 0.9, "model": "m", "reason": "Downloads and runs a binary at install."},
			"contents": map[string]any{"children": []int{1}, "paths": []string{"package/install.js"}},
		},
		{
			"sha256": script, "size": 300, "type": "javascript", "report": sumOf(reports[1]),
			"verdict": map[string]any{"outcome": "ok", "class": "hostile", "fires_at": 12},
			"floor":   map[string]any{"class": "hostile", "fires_at": 12, "hostile": 1},
		},
	}
	return pkg, script, files, reports
}

func TestDriftTargetByExactBaseline(t *testing.T) {
	w := newTestStore(t)
	previous := driftTargetsCache
	driftTargetsCache = openNullCache[driftTargets]("test drift targets")
	t.Cleanup(func() {
		if err := driftTargetsCache.Close(); err != nil {
			t.Errorf("close test drift targets cache: %v", err)
		}
		driftTargetsCache = previous
	})
	const name = "pkg:npm/evil"
	target, _, files, reports := evilResult()
	if _, err := w.Ingest(t.Context(), []store.Arrival{{
		SHA256: digest("package bytes"), Name: name, Version: "4.2.12",
		Size: 4000, Path: "npm/evil-4.2.12.tgz", Source: "forager", Feed: "npmjs.org",
	}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	base := hexDigest("previous build")
	files[0]["drift_heuristic"] = map[string]any{"base": base, "class": "benign"}
	fileResult(t, w, files, reports)
	if got := lookupDriftTarget(t.Context(), base, name, logger); got == nil || got.SHA256 != target || got.Version != "4.2.12" {
		t.Fatalf("comparison for the baseline: %+v", got)
	}
	for _, sha := range []string{target, hexDigest("other build of the same release")} {
		if got := lookupDriftTarget(t.Context(), sha, name, logger); got != nil {
			t.Errorf("unexpected comparison for %s: %+v", sha, got)
		}
	}
	if got := lookupDriftTarget(t.Context(), base, "pkg:npm/unrelated", logger); got != nil {
		t.Errorf("unrelated package inherited comparison: %+v", got)
	}
}

func TestCatalogResult(t *testing.T) {
	w := newTestStore(t)
	pkg, script := evilPackage(t, w)
	ctx := t.Context()

	res, err := loadParentSample(ctx, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Filename != "evil-1.0.0.tgz" || res.PURLBase != "pkg:npm/evil" || res.Package != "evil" || res.Version != "1.0.0" ||
		res.Ecosystem != "javascript" || res.Classification != "hostile" || res.Formula != "H(Os)" || res.Feed != "npmjs.org" ||
		res.Source != "forager" || res.RegistryTitle != "Evil" || res.RegistryDownloads != 42 || res.SizeBytes != 4000 ||
		res.TraitsVersion != "r1" || res.AnalyzedAt.IsZero() {
		t.Errorf("result %+v", res)
	}
	if res.Registry.License != "MIT" || res.Registry.Repository != "git+https://github.com/evil/evil.git" {
		t.Errorf("registry %+v", res.Registry)
	}
	if res.Judgments == nil || *res.Judgments != (sampleJudgments{Heuristics: "hostile", ML: "hostile", LLM: "hostile"}) {
		t.Errorf("missing stored judgments: %+v", res.Judgments)
	}
	if !membersDeferred(res.RawLitmus) {
		t.Fatal("an archive's first paint defers its members' reports")
	}
	var env struct {
		ML  litmusMlResponse  `json:"ml"`
		LLM llmInterpretation `json:"llm"`
		Raw cleaveReport      `json:"raw"`
	}
	if err := json.Unmarshal([]byte(res.RawLitmus), &env); err != nil {
		t.Fatal(err)
	}
	if env.ML.verdictClass() != 2 || env.ML.L == nil || *env.ML.L != 12 || env.ML.Probability != 0.97 {
		t.Errorf("ml %+v, want hostile at 12 with the model's probability", env.ML)
	}
	if env.LLM.Interpretation != "Downloads and runs a binary at install." || env.LLM.Grade != "hostile" {
		t.Errorf("llm %+v", env.LLM)
	}
	files := env.Raw.Files
	if len(files) != 2 || files[0].SHA256 != pkg || files[0].Path != "evil-1.0.0.tgz" || files[1].SHA256 != script ||
		files[1].Parent == nil || *files[1].Parent != 0 || files[1].Path != "evil-1.0.0.tgz!!package/install.js" {
		t.Fatalf("files %+v", files)
	}
	if f := files[0].Findings; len(f) != 1 || len(f[0].From) != 1 || f[0].From[0].File != 1 || f[0].From[0].Line == nil {
		t.Errorf("root findings %+v, want the source cited by digest rewritten to the member's id", f)
	}
	if len(files[1].Findings) != 0 {
		t.Errorf("a member is a stub on first paint, got %+v", files[1].Findings)
	}

	enriched, err := enrichMembers(ctx, pkg, res.RawLitmus)
	if err != nil {
		t.Fatal(err)
	}
	if membersDeferred(enriched) {
		t.Error("the enriched envelope still says its members are deferred")
	}
	res.RawLitmus = enriched
	if err := json.Unmarshal([]byte(enriched), &env); err != nil {
		t.Fatal(err)
	}
	if m := env.Raw.Files[1]; len(m.Findings) != 1 || m.Findings[0].ID != "b::fetch-exec" || m.SHA256 != script || m.Formula != "Os" {
		t.Errorf("member after splicing %+v", m)
	}
	data := prepareResultData(res.Filename, pkg, &res)
	if data.RiskLevel != "hostile" || data.FindingCount == "0" {
		t.Errorf("rendered risk %q with %s findings", data.RiskLevel, data.FindingCount)
	}

	parents := lookupParentArchivesFromHopper(ctx, script, logger)
	if len(parents) != 1 || parents[0].SHA256 != pkg || parents[0].Path != "package/install.js" ||
		parents[0].Classification != "hostile" || parents[0].Filename != "evil-1.0.0.tgz" || !parents[0].containsChild() {
		t.Errorf("parents %+v", parents)
	}
	if at, err := analyzedAt(ctx, hopperStore.Load(), pkg); err != nil || at.IsZero() {
		t.Errorf("analyzed at %v, %v", at, err)
	}
}

func TestCatalogNotFoundAndPending(t *testing.T) {
	w := newTestStore(t)
	ctx := t.Context()
	if _, err := loadParentSample(ctx, hexDigest("never seen")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown bytes: %v, want store.ErrNotFound", err)
	}
	if _, err := w.Ingest(ctx, []store.Arrival{{SHA256: digest("waiting"), Size: 10, Path: "incoming/waiting.bin"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	_, err := loadParentSample(ctx, hexDigest("waiting"))
	if pending, ok := errors.AsType[*pendingAnalysisError](err); !ok || pending.Filename != "waiting.bin" {
		t.Errorf("unjudged bytes: %v, want a pending analysis named waiting.bin", err)
	}
	if at, err := analyzedAt(ctx, hopperStore.Load(), hexDigest("waiting")); err != nil || !at.IsZero() {
		t.Errorf("analyzed at %v, %v, want held and never judged", at, err)
	}
}

// A release can be both a standalone scan and a member of an unrelated
// archive. The latter should not make the package's dependency links go dead.
func TestBundledReleaseByPURL(t *testing.T) {
	w := newTestStore(t)
	ctx := t.Context()
	pkg, _ := evilPackage(t, w)
	_, _, files, reports := evilResult()
	files[0]["sha256"] = hexDigest("outer archive")
	files[0]["contents"] = map[string]any{"children": []int{1}, "paths": []string{"nested.tgz"}}
	files[1]["sha256"], files[1]["size"], files[1]["type"] = pkg, 4000, "npm"
	fileResult(t, w, files, reports)
	const name = "pkg:npm/evil"
	if got := soleSampleByPURL(ctx, name, "1.0.0"); got != pkg {
		t.Errorf("version resolved to %q, want %q", got, pkg)
	}
	q := feedQueryFor(&feedQueryArgs{purlBase: name})
	rows, err := hopperStore.Load().Feed(ctx, &q)
	if err != nil || len(rows) != 1 || hex.EncodeToString(rows[0].SHA256) != pkg {
		t.Errorf("package index got %+v, %v", rows, err)
	}
	if !feedQueryFor(&feedQueryArgs{}).TopLevel {
		t.Error("unfiltered feed must still omit archive members")
	}
}

func TestCatalogFeed(t *testing.T) {
	w := newTestStore(t)
	pkg, _ := evilPackage(t, w)
	ctx := t.Context()
	st := hopperStore.Load()

	names, err := resolvePackageSearch(ctx, st, packageSearchPURLs("evil", nil, nil))
	if err != nil || !slices.Equal(names, []string{"pkg:npm/evil"}) {
		t.Fatalf("package search %q %v", names, err)
	}
	rows, err := catalogFeed(ctx, st, &store.FeedQuery{Names: names, TopLevel: true, Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("feed %+v %v", rows, err)
	}
	row := feedRowFromStore(&rows[0], time.Now())
	if row.SHA256 != pkg || row.Classification != "hostile" || row.Filename != "evil-1.0.0.tgz" || row.Ecosystem != "javascript" ||
		row.Package != "evil" || row.PURLBase != "pkg:npm/evil" || row.Why != "Downloads and runs a binary at install." ||
		row.Conf != 90 || row.LLMGrade != "hostile" || row.Probability != 0.97 || row.Feed != "npmjs.org" ||
		row.RegistryTitle != "Evil" || row.Downloads != 42 || len(row.TopTraits) != 1 {
		t.Errorf("feed row %+v", row)
	}
	windowed, err := catalogFeed(ctx, st, &store.FeedQuery{Limit: 10, Since: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour)})
	if err != nil || len(windowed) != 1 {
		t.Errorf("windowed feed %d rows, %v", len(windowed), err)
	}
	if sha := soleSampleByPURL(ctx, "pkg:npm/evil", "1.0.0"); sha != pkg {
		t.Errorf("sole sample %q, want the package", sha)
	}
	if n, top, err := queryExactTotal(ctx); err != nil || n != 2 || top == 0 {
		t.Errorf("total %d (top id %d), %v: the package and its member", n, top, err)
	}
}

// A review's class takes precedence over atomscan's on a feed row, as on the
// detail page, and drops the scanners' confidence; dual-use settles no class.
func TestFeedRowReviewed(t *testing.T) {
	llmConf := 0.9
	for _, c := range []struct {
		class, reviewed, want string
		conf                  int
	}{
		{"hostile", "", "hostile", 90},
		{"hostile", "good", "benign", 0},
		{"benign", "bad", "hostile", 0},
		{"hostile", "bad", "hostile", 0},
		{"suspicious", "dual-use", "suspicious", 90},
	} {
		row := feedRowFromStore(&store.FeedRow{
			Class: c.class, Reviewed: c.reviewed, LLMWhy: "why", LLMConf: &llmConf,
			Description: "why", DescribedBy: store.DescribedByLLM,
		}, time.Now())
		if row.Classification != c.want || row.Conf != c.conf || row.ReviewedBad != (c.reviewed == "bad") {
			t.Errorf("%s reviewed %q: %s at %d%% (reviewed bad %t), want %s at %d%%",
				c.class, c.reviewed, row.Classification, row.Conf, row.ReviewedBad, c.want, c.conf)
		}
	}
}

// A reviewer's description is a row's line in place of the LLM's reading,
// without the LLM's confidence; the LLM's grade still gates the fallout log.
// A file ruled good reads as what it is; any other ruling, and a ruling given
// no identity, as why.
func TestRulingSays(t *testing.T) {
	for _, c := range []struct{ label, identity, description, want string }{
		{"good", "homebridge-google-tv 1.2.4 (npm)", "ADB TV control; not malicious", "homebridge-google-tv 1.2.4 (npm)"},
		{"good", "", "signed vendor updater", "signed vendor updater"},
		{"bad", "evil 1.0.0", "dropper fetching a second stage", "dropper fetching a second stage"},
		{"dual-use", "sqlmap", "automates SQL injection", "automates SQL injection"},
	} {
		if got := rulingSays(c.label, c.identity, c.description); got != c.want {
			t.Errorf("rulingSays(%q, %q, %q) = %q, want %q", c.label, c.identity, c.description, got, c.want)
		}
	}
}

func TestFeedRowGoodRulingShowsIdentity(t *testing.T) {
	row := feedRowFromStore(&store.FeedRow{
		Label: "good", Class: "benign", Reviewed: "good", LLMClass: "hostile", LLMWhy: "shell injection",
		Identity: "homebridge-google-tv 1.2.4 (npm)", Description: "ADB TV control; not malicious",
		DescribedBy: store.DescribedByRuling,
	}, time.Now())
	if row.Why != "homebridge-google-tv 1.2.4 (npm)" || row.Conf != 0 {
		t.Errorf("why %q at %d%%; want the ruling's identity at 0%%", row.Why, row.Conf)
	}
}

func TestFeedRowDescribedByRuling(t *testing.T) {
	llmConf := 0.9
	for _, reviewed := range []string{"", "bad", "dual-use"} {
		row := feedRowFromStore(&store.FeedRow{
			Class: "hostile", Reviewed: reviewed, LLMClass: "hostile", LLMWhy: "legitimate vendor file", LLMConf: &llmConf,
			Description: "dropper fetching a second stage", DescribedBy: store.DescribedByRuling,
		}, time.Now())
		if row.Why != "dropper fetching a second stage" || row.Conf != 0 || row.LLMGrade != "hostile" {
			t.Errorf("reviewed %q: why %q at %d%%, grade %q; want the reviewer's description at 0%%, grade hostile",
				reviewed, row.Why, row.Conf, row.LLMGrade)
		}
	}
}

// The Fallout week reads only what the log can show: a corpus file, whose only
// URL is the malware site it was fetched from, is left in hopper, while the
// package beside it is read.
func TestFalloutWeekReadsOnlyTraceable(t *testing.T) {
	w := newTestStore(t)
	pkg, _ := evilPackage(t, w)
	ctx := t.Context()
	saved := feedDropdownCache
	feedDropdownCache = openNullCache[feedDropdowns]("test feed dropdowns")
	t.Cleanup(func() { feedDropdownCache = saved })

	corpus := hexDigest("corpus bytes")
	if _, err := w.Ingest(ctx, []store.Arrival{{
		SHA256: digest("corpus bytes"), Size: 10, Path: "bad/bazaar/corpus", Source: "harvest", Feed: "bazaar",
		URL: "https://mb-api.abuse.ch/api/v1/",
	}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	fileResult(t, w, []map[string]any{{
		"sha256": corpus, "size": 10, "type": "pe",
		"verdict": map[string]any{"outcome": "ok", "class": "hostile", "fires_at": 12},
	}}, nil)

	now := time.Now()
	read := func(args feedQueryArgs) []string {
		t.Helper()
		fetch, err := loadFeedRowsFromHopper(ctx, &args)
		if err != nil {
			t.Fatal(err)
		}
		var shas []string
		for i := range fetch.rows {
			shas = append(shas, fetch.rows[i].SHA256)
		}
		slices.Sort(shas)
		return shas
	}
	args := falloutWeekOf(now, now).snapshotArgs()
	if got := read(args); !slices.Equal(got, []string{pkg}) {
		t.Errorf("fallout week read %q, want only the package %q", got, pkg)
	}
	args.traceable = false
	if got, want := read(args), sorted(pkg, corpus); !slices.Equal(got, want) {
		t.Errorf("untraced week read %q, want both %q", got, want)
	}
}

func sorted(s ...string) []string {
	slices.Sort(s)
	return s
}

// Malware lists a hostile file only once it is labeled bad, and never one
// labeled good, whatever atomscan says.
func TestMalwareNeedsBadLabel(t *testing.T) {
	w := newTestStore(t)
	pkg, _ := evilPackage(t, w)
	ctx := t.Context()
	saved := feedDropdownCache
	feedDropdownCache = openNullCache[feedDropdowns]("test feed dropdowns")
	t.Cleanup(func() { feedDropdownCache = saved })

	list := func() []string {
		t.Helper()
		args := malwareArgs(false)
		fetch, err := loadFeedRowsFromHopper(ctx, &args)
		if err != nil {
			t.Fatal(err)
		}
		var shas []string
		for i := range fetch.rows {
			shas = append(shas, fetch.rows[i].SHA256)
		}
		return shas
	}
	if got := list(); len(got) != 0 {
		t.Errorf("malware lists an unlabeled file: %q", got)
	}
	label := func(name string) {
		t.Helper()
		if _, err := w.Ingest(ctx, []store.Arrival{{
			SHA256: digest("package bytes"), Size: 4000, Path: name + "/npm/evil-1.0.0.tgz", Label: name, LabelSource: "marker",
		}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
	}
	label("good")
	if got := list(); len(got) != 0 {
		t.Errorf("malware lists a file labeled good: %q", got)
	}
	label("bad")
	if got := list(); !slices.Equal(got, []string{pkg}) {
		t.Errorf("malware = %q, want the package once labeled bad", got)
	}
}

// Malware also lists a file a threat feed names once atomscan calls it
// suspicious or hostile, before anyone labels it: a fresh URLhaus payload is
// known malware on arrival. A citation that is not an accusation (a CVE), or
// that names another release, does not count, and a file labeled good stays
// out whatever names it.
func TestMalwareListsSightedFiles(t *testing.T) {
	w := newTestStore(t)
	pkg, _ := evilPackage(t, w)
	ctx := t.Context()
	saved := feedDropdownCache
	feedDropdownCache = openNullCache[feedDropdowns]("test feed dropdowns")
	t.Cleanup(func() { feedDropdownCache = saved })

	malware := func() []string {
		t.Helper()
		args := malwareArgs(false)
		fetch, err := loadFeedRowsFromHopper(ctx, &args)
		if err != nil {
			t.Fatal(err)
		}
		var shas []string
		for i := range fetch.rows {
			shas = append(shas, fetch.rows[i].SHA256)
		}
		return shas
	}

	addSightings(t, w, []hopper.Sighting{
		{Source: "osv", Subject: "pkg:npm/evil", Affected: hopper.AllVersions, Claim: hopper.ClaimVulnerable, Note: "CVE-2026-0001"},
		{Source: "osv", Subject: "pkg:npm/evil", Affected: "2.0.0", Claim: hopper.ClaimMalicious, Note: "MAL-2026-0001"},
	})
	if got := malware(); len(got) != 0 {
		t.Errorf("malware lists a release only a CVE or another release's advisory names: %q", got)
	}

	addSightings(t, w, []hopper.Sighting{{Source: "urlhaus", Subject: pkg, Claim: hopper.ClaimSuspicious}})
	if got := malware(); !slices.Equal(got, []string{pkg}) {
		t.Errorf("malware = %q, want the hostile file a feed names by digest", got)
	}

	// A standalone payload atomscan calls only suspicious.
	payload := hexDigest("payload bytes")
	if _, err := w.Ingest(ctx, []store.Arrival{{SHA256: digest("payload bytes"), Size: 900, Path: "incoming/payload.bin", Source: "forager", Feed: "urlhaus"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	report := `{"mol":"Os","traits":[{"id":"b::dropper","crit":4,"desc":"drops a file"}]}`
	fileResult(t, w, []map[string]any{{
		"sha256": payload, "size": 900, "type": "elf", "report": sumOf(report),
		"verdict": map[string]any{"outcome": "ok", "class": "suspicious", "fires_at": 8},
		"floor":   map[string]any{"class": "suspicious", "fires_at": 8},
	}}, []string{report})
	if got := malware(); slices.Contains(got, payload) {
		t.Error("malware lists a suspicious file nothing names")
	}
	addSightings(t, w, []hopper.Sighting{{Source: "urlhaus", Subject: payload, Claim: hopper.ClaimSuspicious}})
	if got := malware(); !slices.Equal(got, []string{payload, pkg}) {
		t.Errorf("malware = %q, want the sighted suspicious payload, newest first", got)
	}

	if _, err := w.Ingest(ctx, []store.Arrival{{SHA256: digest("payload bytes"), Size: 900, Path: "good/payload.bin", Label: "good", LabelSource: "marker"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	if got := malware(); slices.Contains(got, payload) {
		t.Error("malware lists a file labeled good")
	}
}

// Prism's sessions are read-only to the server, so a write through its store
// fails; and a schema without hopper's tables is refused at open.
func TestCatalogIsReadOnly(t *testing.T) {
	newTestStore(t)
	ctx := t.Context()
	_, err := hopperStore.Load().Ingest(ctx, []store.Arrival{{SHA256: digest("x"), Size: 10, Path: "incoming/x"}}, store.QueueNew)
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("a write through prism's store: %v, want a read-only transaction refusing it", err)
	}
	if _, pool, err := openHopperStore(ctx, os.Getenv("PRISM_TEST_PG_DSN"), "public"); err == nil {
		pool.Close()
		t.Error("opened a schema with no verdict tables")
	}
}

func TestVerdictLevel(t *testing.T) {
	at := func(n int) *int { return &n }
	raised := &hopper.LookupRecord{RaisedBy: []hopper.LookupRaiser{{Kind: "member"}}}
	for _, c := range []struct {
		name string
		atom store.Opinion
		rec  *hopper.LookupRecord
		want *int
	}{
		{"the lookup's level", store.Opinion{Class: "benign", FiresAt: at(-1)}, &hopper.LookupRecord{FiresAt: at(3)}, at(3)},
		{"raised with no level reads hostile", store.Opinion{Class: "benign", FiresAt: at(-1)}, raised, nil},
		{"atomscan's own level when it agrees with its class", store.Opinion{Class: "suspicious", FiresAt: at(400)}, nil, at(400)},
		{"a class with no level", store.Opinion{Class: "suspicious"}, nil, at(suspiciousCeiling(CriticalLevel))},
		{"a level the class disowns", store.Opinion{Class: "benign", FiresAt: at(3)}, nil, at(-1)},
		{"hostile by its floor", store.Opinion{Class: "hostile", FiresAt: at(-1)}, nil, nil},
	} {
		got := verdictLevel(c.atom, c.rec)
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: %v, want %v", c.name, deref(got), deref(c.want))
		}
	}
}

func TestCiteByID(t *testing.T) {
	entry := map[string]json.RawMessage{"traits": json.RawMessage(`[
		{"id":"a","from":[{"sha256":"aa","line":2},{"sha256":"zz"}]},
		{"id":"b"}]`)}
	citeByID(entry, map[string]int{"aa": 4})
	var traits []struct {
		From []map[string]any `json:"from"`
		ID   string           `json:"id"`
	}
	if err := json.Unmarshal(entry["traits"], &traits); err != nil {
		t.Fatal(err)
	}
	if len(traits) != 2 || len(traits[0].From) != 1 || traits[0].From[0]["file"] != float64(4) || traits[0].From[0]["line"] != float64(2) ||
		traits[0].From[0]["sha256"] != nil {
		t.Errorf("traits %+v, want aa cited as id 4 and zz, which the list does not hold, dropped", traits)
	}
}

func TestPURLPackageName(t *testing.T) {
	for name, want := range map[string]string{
		"pkg:npm/%40expo/log-box-utils": "@expo/log-box-utils",
		"pkg:pypi/requests":             "requests",
		"pkg:maven/org.example/lib?x=1": "org.example/lib",
		"https://example.com/x.zip":     "",
		"":                              "",
	} {
		if got := purlPackageName(name, nil); got != want {
			t.Errorf("purlPackageName(%q) = %q, want %q", name, got, want)
		}
	}
	if got := purlPackageName("pkg:npm/x", json.RawMessage(`{"package":{"name":"real-name"}}`)); got != "real-name" {
		t.Errorf("provenance's name: %q", got)
	}
}

// TestNameParts checks where a long name gives way: never in the version and
// extension that tell one release's files from another's.
func TestNameParts(t *testing.T) {
	for _, tt := range []struct{ name, head, tail string }{
		{"left-pad-1.3.0.tgz", "left-pad-1.3.0.tgz", ""},
		{"exactly-twenty-eight-runes.x", "exactly-twenty-eight-runes.x", ""},
		{"@scope/a-very-long-package-name-1.2.3.tgz", "@scope/a-very-long-package-name", "-1.2.3.tgz"},
		{"invoice_2026_december_final_scan.pdf.exe", "invoice_2026_december_final", "_scan.pdf.exe"},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaa"},
		{"ééééééééééééééééééééééééééééé.dll", "ééééééééééééééééééééééééééééé", ".dll"},
	} {
		got := feedRow{Label: tt.name}.NameParts()
		if got.Head != tt.head || got.Tail != tt.tail {
			t.Errorf("NameParts(%q) = %q + %q, want %q + %q", tt.name, got.Head, got.Tail, tt.head, tt.tail)
		}
	}
}

// A review's marks survive the feed snapshot: Malware and Fallout render
// from it, and the dual-use dot and the Fallout gate read them.
func TestFeedSnapshotKeepsReview(t *testing.T) {
	rows := []feedRow{{SHA256: testSHABare, DualUse: true}, {SHA256: testSHARow, ReviewedBad: true}}
	got := feedRowsFromSnapshot(cachedFeedSnapshot{Rows: cachedFeedSamplesFromRows(rows)})
	if len(got) != 2 || !got[0].DualUse || got[0].ReviewedBad || got[1].DualUse || !got[1].ReviewedBad {
		t.Errorf("rows %+v", got)
	}
}

func TestCatalogFPRPolicy(t *testing.T) {
	level := 1000
	atom := store.Opinion{
		Class: "suspicious", FiresAt: &level,
		Summary: json.RawMessage(`{"default_fpr":3000}`),
	}
	if got := catalogClass(atom, verdictLevel(atom, nil)); got != 2 {
		t.Fatalf("at the bundle default, got class %d, want hostile", got)
	}
	atom.Summary = json.RawMessage(`{"by":"clamav","default_fpr":3000}`)
	if got := catalogClass(atom, verdictLevel(atom, nil)); got != 1 {
		t.Fatalf("ClamAV assigned class = %d, want suspicious", got)
	}
	atom.Summary = json.RawMessage(`{"default_fpr":0}`)
	if got := catalogClass(atom, verdictLevel(atom, nil)); got != 0 {
		t.Fatalf("at an explicit FPR 0 default, got class %d, want benign", got)
	}
	var response litmusMlResponse
	if err := json.Unmarshal([]byte(`{"v":"7","lvl":1000,"display_classes":{"0":2,"1":0},"files":[{"id":1,"lvl":1000}]}`), &response); err != nil {
		t.Fatal(err)
	}
	if response.verdictClass() != 2 || response.DisplayClasses[1] != 0 {
		t.Fatalf("display lost per-file policy: %+v", response)
	}
}

// TestRowAccusers checks that a fallout catch's accusers are distinct
// sources: a source counts once however many claims it files, about the digest
// or the release, and a claim that accuses nothing (a vulnerability, another
// release) counts not at all.
func TestRowAccusers(t *testing.T) {
	sha := bytes.Repeat([]byte{0xab}, 32)
	digest := hex.EncodeToString(sha)
	rows := []store.FeedRow{
		{SHA256: sha, Name: "pkg:npm/evil", Version: "1.2.3", Cited: true},
		{SHA256: bytes.Repeat([]byte{0xcd}, 32), Name: "pkg:npm/quiet", Cited: false},
	}
	ledger := map[string][]store.Sighting{
		digest: {
			{Subject: digest, Source: "aikido", Claim: "malicious"},
			{Subject: digest, Source: "osm", Claim: "suspicious"},
		},
		"pkg:npm/evil": {
			{Subject: "pkg:npm/evil", Source: "aikido", Claim: "malicious", Affected: "1.2.3"},  // aikido again
			{Subject: "pkg:npm/evil", Source: "datadog", Claim: "malicious", Affected: "1.2.4"}, // another release
			{Subject: "pkg:npm/evil", Source: "ghsa", Claim: "vulnerable"},                      // not an accusation
			{Subject: "pkg:npm/evil", Source: "socket", Claim: "malicious", Affected: "*"},
		},
		"pkg:npm/quiet": {{Subject: "pkg:npm/quiet", Source: "aikido", Claim: "malicious"}},
	}
	got := summarizeSightings(rows, ledger)
	if by, want := got[string(sha)].accusers, []string{"aikido", "osm", "socket"}; !slices.Equal(by, want) {
		t.Errorf("accusers = %q, want %q", by, want)
	}
	if len(got) != 1 {
		t.Errorf("counted %d rows, want only the cited one", len(got))
	}
}

// Each feed spells the releases it accuses its own way. Only a malware report
// at OSV or GHSA that says it covers the release vets it.
func TestAccusesAndVets(t *testing.T) {
	for _, tt := range []struct {
		source, claim, affected, version string
		accuses, vets                    bool
		basis                            hopper.Basis // reviewed unless given
	}{
		{"ghsa", "malicious", "= 2.1.0", "2.1.0", true, true, ""}, // pkg:pypi/httpfetch, 2026-12-26
		{"ghsa", "malicious", "= 2.0.0", "2.1.0", false, false, ""},
		{"ghsa", "malicious", "> 0", "2.1.0", true, true, ""},
		{"ghsa", "malicious", ">= 0", "2.1.0", true, true, ""},
		{"ghsa", "malicious", ">= 1.0.0", "2.1.0", false, false, ""},
		{"ghsa", "malicious", "<= 2.1.0", "2.1.0", false, false, ""},
		{"ghsa", "vulnerable", "= 2.1.0", "2.1.0", false, false, ""},
		{"osv", "malicious", "1.0.0, 1.1.0, 2.0.0, 2.1.0", "2.1.0", true, true, ""},
		{"osv", "malicious", "1.0.0, 1.1.0", "2.1.0", false, false, ""},
		{"osv", "malicious", "*", "2.1.0", true, true, ""},
		{"osv", "malicious", "1.2.3", "v1.2.3", true, true, ""}, // Go
		{"osv", "malicious", "2.1.0", "", false, false, ""},
		{"osv", "malicious", "", "2.1.0", true, false, ""}, // no scope given
		{"osv", "suspicious", "2.1.0", "2.1.0", true, false, ""},
		{"aikido", "malicious", "2.1.0", "2.1.0", true, false, ""},
		{"aikido", "malicious", "> 0", "2.1.0", false, false, ""},
		{"ghsa", "malicious", "> 0", "2.1.0", false, false, hopper.BasisPredicted},
		{"ghsa", "malicious", "= 2.1.0", "2.1.0", true, false, hopper.BasisPredicted},
	} {
		g := store.Sighting{
			Subject: "pkg:pypi/httpfetch", Source: tt.source, Claim: tt.claim, Affected: tt.affected,
			Basis: string(cmp.Or(tt.basis, hopper.BasisReviewed)),
		}
		sha := bytes.Repeat([]byte{0xab}, 32)
		rows := []store.FeedRow{{SHA256: sha, Name: g.Subject, Version: tt.version, Cited: true}}
		got := summarizeSightings(rows, map[string][]store.Sighting{g.Subject: {g}})[string(sha)]
		if (len(got.accusers) == 1) != tt.accuses || got.vetted != tt.vets {
			t.Errorf("%s %s %q at %q: accused by %q, vetted %v, want %v and %v",
				tt.source, tt.claim, tt.affected, tt.version, got.accusers, got.vetted, tt.accuses, tt.vets)
		}
	}
}

// An advisory that names releases beside ">= 0" accuses and vets those alone:
// GHSA-rqxj-g25x-4v9v is about one compromised release of a real package.
func TestAdvisoryNamingReleasesNarrowsItsRange(t *testing.T) {
	const purl = "pkg:npm/tensorlake"
	claim := func(affected string) store.Sighting {
		return store.Sighting{
			Subject: purl, Source: "ghsa", Claim: "malicious", Affected: affected,
			Basis: string(hopper.BasisReviewed), URL: "https://github.com/advisories/GHSA-rqxj-g25x-4v9v",
		}
	}
	ledger := map[string][]store.Sighting{purl: {claim("= 0.5.144"), claim(">= 0")}}
	for version, want := range map[string]bool{"0.5.144": true, "0.5.149": false} {
		sha := bytes.Repeat([]byte{0xab}, 32)
		rows := []store.FeedRow{{SHA256: sha, Name: purl, Version: version, Cited: true}}
		got := summarizeSightings(rows, ledger)[string(sha)]
		if got.vetted != want || (len(got.accusers) == 1) != want {
			t.Errorf("%s: vetted %v by %q, want %v", version, got.vetted, got.accusers, want)
		}
	}
}

// The second page of a feed read brings cited files the query did not ask for:
// Malware admits those something accuses, Fallout leaves its grade to judge,
// and a read without one passes through.
func TestAdmitCited(t *testing.T) {
	level := 3
	file := func(b byte, label, class string) store.FeedRow {
		return store.FeedRow{SHA256: bytes.Repeat([]byte{b}, 32), Label: label, Class: class, FiresAt: &level, Cited: true}
	}
	rows := []store.FeedRow{
		file(1, "bad", "hostile"),     // the query's own
		file(2, "", "suspicious"),     // accused
		file(3, "", "suspicious"),     // cited, but by nothing that accuses it
		file(4, "good", "suspicious"), // accused, and cleared
	}
	accused := map[string]rowSighting{}
	for _, i := range []int{1, 3} {
		accused[string(rows[i].SHA256)] = rowSighting{accusers: []string{"osm"}}
	}
	also := &store.FeedAlso{Cited: true}
	for _, tc := range []struct {
		name     string
		query    store.FeedQuery
		args     feedQueryArgs
		kept     []byte
		admitted int
	}{
		{"malware", store.FeedQuery{Label: "bad", Classes: []string{"hostile"}, Also: also}, feedQueryArgs{sighted: true}, []byte{1, 2}, 1},
		{"fallout", store.FeedQuery{Classes: []string{"hostile"}, Also: also}, feedQueryArgs{accusers: true}, []byte{1, 2, 3, 4}, 3},
		{"no second page", store.FeedQuery{Classes: []string{"hostile"}}, feedQueryArgs{}, []byte{1, 2, 3, 4}, 0},
	} {
		kept, admitted := admitCited(slices.Clone(rows), &tc.query, &tc.args, accused)
		var got []byte
		for i := range kept {
			got = append(got, kept[i].SHA256[0])
		}
		if !bytes.Equal(got, tc.kept) || len(admitted) != tc.admitted {
			t.Errorf("%s: kept %v and admitted %d, want %v and %d", tc.name, got, len(admitted), tc.kept, tc.admitted)
		}
	}
}

func TestSummarizeSightingsEarliest(t *testing.T) {
	sha := bytes.Repeat([]byte{0xab}, 32)
	digest := hex.EncodeToString(sha)
	t0 := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	rows := []store.FeedRow{
		{SHA256: sha, Name: "pkg:npm/evil", Version: "1.2.3", Cited: true},
	}
	ledger := map[string][]store.Sighting{
		digest: {
			{Subject: digest, Source: "aikido", Claim: "malicious", FirstSeen: t0.Add(3 * time.Hour), PublishedAt: t0.Add(time.Hour)},
			{Subject: digest, Source: "osm", Claim: "suspicious", FirstSeen: t0.Add(2 * time.Hour)},
		},
		"pkg:npm/evil": {
			// Earlier, but for a vulnerability (not an accusation) and another release — must not pull earliest earlier.
			{Subject: "pkg:npm/evil", Source: "ghsa", Claim: "vulnerable", PublishedAt: t0.Add(-24 * time.Hour)},
			{Subject: "pkg:npm/evil", Source: "datadog", Claim: "malicious", Affected: "1.2.4", PublishedAt: t0.Add(-12 * time.Hour)},
			{Subject: "pkg:npm/evil", Source: "socket", Claim: "malicious", Affected: "*", FirstSeen: t0.Add(30 * time.Minute)},
		},
	}
	got := summarizeSightings(rows, ledger)[string(sha)]
	if len(got.accusers) != 3 {
		t.Errorf("accusers = %q, want 3", got.accusers)
	}
	if want := t0.Add(30 * time.Minute); !got.earliest.Equal(want) {
		t.Errorf("earliest = %v, want %v", got.earliest, want)
	}
}

// A row with no LLM rationale still says something: what it claims to be,
// what it does, or where it came from. These are the shapes the firehose
// carries (galadriel, 2026-12-10).
func TestRowBlurb(t *testing.T) {
	trait := []store.Finding{
		{ID: "objectives/x::noise", Crit: 2},
		{ID: "objectives/x::inflate", Crit: 5, Desc: "Node inflates a raw DEFLATE blob and runs it via Function"},
	}
	for _, tt := range []struct {
		name  string
		row   store.FeedRow
		class string
		want  string
	}{
		{"registry description", store.FeedRow{RegistryDescription: " Docusaurus Loader for MDX ", Organization: "Meta"}, "benign", "Docusaurus Loader for MDX"},
		{"identity", store.FeedRow{Organization: "Oven", Project: "Bun", Top: trait}, "benign", "Bun by Oven"},
		{"a flagged file says why first", store.FeedRow{Organization: "Oven", Project: "Bun", Top: trait}, "hostile", "Node inflates a raw DEFLATE blob and runs it via Function"},
		{"trait when nothing else", store.FeedRow{Top: trait}, "benign", "Node inflates a raw DEFLATE blob and runs it via Function"},
		{"page address", store.FeedRow{URL: "https://github.com/webpack/webpack/blob/main/LICENSE"}, "benign", "github.com/webpack/webpack/blob/main/LICENSE"},
		{"no query, no user info", store.FeedRow{URL: "https://u:p@maps.googleapis.com/maps/api/js?key=AIzaSecret#x"}, "benign", "maps.googleapis.com/maps/api/js"},
		{"a package's URL says nothing new", store.FeedRow{Name: "pkg:golang/github.com/admpub/tail", URL: "https://proxy.golang.org/github.com/admpub/tail/@v/v1.1.1.zip"}, "benign", ""},
		{"nothing", store.FeedRow{URL: "not a url"}, "benign", ""},
	} {
		if got := rowBlurb(&tt.row, tt.class); got != tt.want {
			t.Errorf("%s: rowBlurb = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestIdentityLine(t *testing.T) {
	for _, tt := range []struct{ org, project, want string }{
		{"Oven", "Bun", "Bun by Oven"},
		{"UiPath.Delegate.Host", "UiPath.Delegate.Host", "UiPath.Delegate.Host"},
		{"Microsoft Corp.", "", "Microsoft Corp."},
		{"", "github.com/rlrghb/olkcli", "github.com/rlrghb/olkcli"},
		{" ", " ", ""},
	} {
		if got := identityLine(tt.org, tt.project); got != tt.want {
			t.Errorf("identityLine(%q, %q) = %q, want %q", tt.org, tt.project, got, tt.want)
		}
	}
}

func TestRepoURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://github.com/o/r", "https://github.com/o/r"},
		{"git+https://github.com/o/r.git", "https://github.com/o/r"},
		{"git://github.com/o/r.git", "https://github.com/o/r"},
		{"ssh://git@github.com/o/r.git", "https://github.com/o/r"},
		{"git@github.com:o/r.git", "https://github.com/o/r"},
		{"github:o/r", "https://github.com/o/r"},
		{"gitlab:o/r", "https://gitlab.com/o/r"},
		{"o/r", "https://github.com/o/r"},
		{"git+https://user:token@github.com/o/r.git", "https://github.com/o/r"},
		{"javascript:alert(1)", ""},
		{"file:///etc/passwd", ""},
		{"r", ""},
		{"", ""},
	} {
		if got := repoURL(tc.in); got != tc.want {
			t.Errorf("repoURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRailAMO(t *testing.T) {
	// Linkumori's provenance as hopper stores it: AMO declares a custom
	// license and no homepage (forager falls back to the listing), and the
	// publisher is the author.
	prov := []byte(`{"fetch":{"url":"https://addons.mozilla.org/firefox/downloads/file/5357982/linkumori-100.154.0.xpi","collector":"forager"},` +
		`"registry":{"url":"https://addons.mozilla.org/api/v5/addons/search/","record":{"name":"linkumori","title":"Linkumori","author":"Linkumori",` +
		`"publisher":"Linkumori","rating":2,"rating_count":1,"license":"The 21st Century Liberation License Version 1.0, November 2026",` +
		`"version":"100.154.0","latest_version":"100.154.0","homepage":"https://addons.mozilla.org/en-US/firefox/addon/linkumori/",` +
		`"published_at":1796489291,"first_published_at":1774277644,"previous_published_at":1774277644,"maintainers":1,` +
		`"downloads_total":51,"downloads_recent":4,"releases_24h":0,"version_removed":false}}}`)
	res := storedResultFromSample(&store.Sample{Provenance: prov, Name: "pkg:firefox/linkumori", Version: "100.154.0"}, "linkumori-100.154.0.xpi", nil)
	if res.RegistryTitle != "Linkumori" || res.RegistryDownloads != 51 {
		t.Errorf("result %+v", res)
	}
	var got []string
	for _, g := range shortProvenance(provenanceGroups(testSHARow, "linkumori-100.154.0.xpi", &res), "4.4 MB, XPI") {
		got = append(got, "# "+g.Title)
		for _, r := range g.Rows {
			got = append(got, r.Label+": "+r.Value+" "+r.Href)
		}
	}
	want := []string{
		"# Package",
		": firefox/linkumori@100.154.0 https://addons.mozilla.org/firefox/addon/linkumori",
		"Versions: See all /firefox/linkumori?versions=all",
		"Ecosystem: firefox /firehose?eco=firefox",
		"License: The 21st Century Liberation License Version 1.0, November 2026 ",
		"Homepage: addons.mozilla.org/en-US/firefox/addon/linkumori https://addons.mozilla.org/en-US/firefox/addon/linkumori/",
		"Author: Linkumori ",
		"Maintainers: 1 ",
		"Published: 5 Dec 2026 ",
		"First release: 23 Mar 2026 ",
		"Recent downloads: 4 ",
		"Rating: 2 · 1 rating ",
		"# Provenance",
		"Size: 4.4 MB, XPI ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rail\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRegistryRows(t *testing.T) {
	no, yes := false, true
	r := registryInfo{
		Version: "2.0.1", LatestVersion: "2.0.3", Author: "Alice", Publisher: "mallory",
		PublisherEmailDomain: "gmail.com", PublisherVerified: &yes, PublisherInMaintainers: &no,
		Repository: "github:o/r", Homepage: "https://o.example", RepositoryCommit: "3a9b60a",
		ReleaseCount: 41, Releases24h: 3, Releases48h: 5, Rating: 4.333, RatingCount: 1200, Favorites: 7,
		UnpackedSize: 2048, FileCount: 34, VulnerabilityCount: 2, Deprecated: " use v3 ",
		SecurityHold: true, HasInstallScript: true,
	}
	got := map[string]string{}
	for _, row := range r.rows() {
		if row.Value != "" {
			got[row.Label] = row.Value
		}
	}
	want := map[string]string{
		"Repository": "github.com/o/r", "Commit": "3a9b60a", "Author": "Alice",
		"Publisher": "mallory · gmail.com · verified · not a maintainer",
		"Releases":  "41 · 3 in 24h", "Latest": "2.0.3", "Rating": "4.3 · 1,200 ratings", "Favorites": "7",
		"Unpacked": "2.0 KB · 34 files", "Vulnerabilities": "2", "Deprecated": "use v3",
		"Flags": "security hold · install script",
	}
	if !maps.Equal(got, want) {
		t.Errorf("rows %v, want %v", got, want)
	}
}

// A file page is read in three statements at most, and what it shows beside
// the result comes with them: nothing more is asked for it.
func TestCatalogResultStatements(t *testing.T) {
	w := newTestStore(t)
	pkg, script := evilPackage(t, w)
	prevClaims, prevReports := claimsCache, reportCache
	claimsCache = openNullCache[[]hopper.Sighting]("claims test cache")
	reportCache = openNullCache[cachedReport]("report test cache")
	t.Cleanup(func() { claimsCache, reportCache = prevClaims, prevReports })
	addSightings(t, w, []hopper.Sighting{{
		Source: "osv", Subject: "pkg:npm/evil", Affected: hopper.AllVersions, Claim: hopper.ClaimMalicious, URL: "https://osv.dev/vulnerability/MAL-1",
	}})
	if err := w.FileReport(t.Context(), store.TriageReport{
		Type: filedReportType, Provider: "test", Content: "it is bad", SHA256: digest("package bytes"),
	}); err != nil {
		t.Fatal(err)
	}

	st := hopperStore.Load()
	for _, tc := range []struct {
		name, sha string
		most      int
	}{{"an archive", pkg, 3}, {"a file that holds nothing", script, 2}} {
		ctx, log := withQueryLog(t.Context())
		if _, err := catalogResult(ctx, st, tc.sha); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if n, statements := log.read(); n == 0 || n > tc.most {
			t.Errorf("%s took %d statements, want 1 to %d: %v", tc.name, n, tc.most, statements)
		}
	}

	ctx, log := withQueryLog(t.Context())
	claims, ok, err := claimsCache.Get(ctx, pkg)
	if err != nil || !ok || len(claims) != 1 || claims[0].Source != "osv" {
		t.Errorf("claims kept %+v %v %v, want the ledger's one", claims, ok, err)
	}
	if rep, ok := latestReport(ctx, pkg, logger); !ok || rep.Content != "it is bad" {
		t.Errorf("report kept %+v %v", rep, ok)
	}
	if _, ok := latestReport(ctx, script, logger); ok {
		t.Error("a file without a report has one")
	}
	if n, statements := log.read(); n != 0 {
		t.Errorf("claims and reports cost %d more statements: %v", n, statements)
	}
}

// A reviewer's description reaches the detail page, and is the reason the
// page's lookup serves, so a corrected description rebuilds a cached page.
func TestCatalogResultReviewDescription(t *testing.T) {
	w := newTestStore(t)
	pkg, _ := evilPackage(t, w)
	ctx := t.Context()
	res, err := catalogResult(ctx, w, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReviewDescription != "" {
		t.Fatalf("undescribed: review description %q", res.ReviewDescription)
	}
	before := res.VerdictKey
	if err := w.Describe(ctx, digest("package bytes"), "evil 1.0.0 postinstall", "dropper fetching a second stage"); err != nil {
		t.Fatal(err)
	}
	if res, err = catalogResult(ctx, w, pkg); err != nil {
		t.Fatal(err)
	}
	if res.ReviewDescription != "dropper fetching a second stage" {
		t.Errorf("review description %q, want the reviewer's reason, not the identity", res.ReviewDescription)
	}
	if res.VerdictKey == before {
		t.Error("a reviewer's description leaves the page's verdict key as it was")
	}
}

// feedRowFromStore preserves a calibrated model's cutoff and derives its
// confidence against that cutoff rather than clobbering it against legacy L25.
func TestFeedRowFromStoreUsesCutoff(t *testing.T) {
	c500 := uint16(500)
	row := feedRowFromStore(&store.FeedRow{
		SHA256:  bytes.Repeat([]byte{0x42}, 32),
		Class:   "hostile",
		FiresAt: new(500),
		Cutoff:  &c500,
	}, time.Now())
	if row.Cutoff == nil || *row.Cutoff != 500 {
		t.Fatalf("Cutoff = %v, want 500", row.Cutoff)
	}
	if row.Conf != 80 {
		t.Errorf("Conf = %d, want 80 (at cutoff 500)", row.Conf)
	}
}

// TestReason checks a row's line of why: begun with a capital unless its
// first word is spelled its own way, and empty, not U+FFFD, when there is none.
func TestReason(t *testing.T) {
	for _, tt := range []struct{ why, blurb, want string }{
		{"", "", ""},
		{"steals tokens", "", "Steals tokens"},
		{"", "iOS stealer", "iOS stealer"},
		{"npm.pkg drops a binary", "", "npm.pkg drops a binary"},
		{"éclair loader", "", "Éclair loader"},
	} {
		if got := (feedRow{Why: tt.why, Blurb: tt.blurb}).Reason(); got != tt.want {
			t.Errorf("Reason(%q, %q) = %q, want %q", tt.why, tt.blurb, got, tt.want)
		}
	}
}

func TestListingSnapshotJudgeMarks(t *testing.T) {
	w := newTestStore(t)
	ctx := t.Context()
	saved := feedDropdownCache
	feedDropdownCache = openNullCache[feedDropdowns]("test feed dropdowns")
	t.Cleanup(func() { feedDropdownCache = saved })
	if _, err := w.Ingest(ctx, []store.Arrival{{
		SHA256: digest("package bytes"), Size: 4000, Path: "demo.tgz", Name: "pkg:npm/demo", Version: "1",
	}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	pkg, _, files, reports := evilResult()
	files[0]["drift_heuristic"] = map[string]any{"base": hexDigest("old"), "class": "hostile", "fires_at": 12}
	files[0]["drift_llm"] = map[string]any{"base": hexDigest("old"), "class": "hostile", "conf": 0.9}
	files[0]["scanners"] = map[string]any{"clamav": map[string]any{
		"outcome": "ok", "class": "hostile", "engine": "1.4", "ruleset": "db1", "signature": "Test.Dropper",
	}}
	fileResult(t, w, files, reports)
	now := time.Now()
	check := func(baseline string, want judgeMarks) {
		t.Helper()
		for _, args := range []feedQueryArgs{{}, {purlBase: "pkg:npm/demo"}, falloutWeekOf(now, now).snapshotArgs()} {
			fetch, err := loadFeedRowsFromHopper(ctx, &args)
			if err != nil {
				t.Fatal(err)
			}
			rows := feedRowsFromSnapshot(cachedFeedSnapshot{Rows: cachedFeedSamplesFromRows(fetch.rows)})
			at := slices.IndexFunc(rows, func(r feedRow) bool { return r.SHA256 == pkg })
			if at < 0 || rows[at].JudgeMarks != want || !rows[at].ClamAVHostile {
				t.Errorf("%s, baseline %s: want marks %+v and ClamAVHostile on the package, got %+v", feedCacheKey(&args), baseline, want, rows)
			}
		}
	}
	check("not held", judgeMarks{})
	const report = `{"traits":[]}`
	if _, err := w.Ingest(ctx, []store.Arrival{{SHA256: digest("old"), Size: 10, Path: "old.tgz"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	fileResult(t, w, []map[string]any{{
		"sha256": hexDigest("old"), "size": 10, "type": "npm", "report": sumOf(report),
		"verdict": map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1},
	}}, []string{report})
	check("benign", judgeMarks{Rise: driftHostile, Heuristic: driftHostile, LLM: driftHostile})
	// The mark follows the verdict the release before has now, not the one it
	// had when the two were compared.
	if _, err := w.SetLabel(ctx, digest("old"), store.Relabel{Label: hopper.ReviewBad, Source: "triage"}); err != nil {
		t.Fatal(err)
	}
	check("since ruled bad", judgeMarks{})
}

// A file ruled dual-use is listed, but not among the hostile or suspicious.
func TestFlaggedFeedsLeaveOutDualUse(t *testing.T) {
	w := newTestStore(t)
	ctx := t.Context()
	saved := feedDropdownCache
	feedDropdownCache = openNullCache[feedDropdowns]("test feed dropdowns")
	t.Cleanup(func() { feedDropdownCache = saved })
	hostile, _ := evilPackage(t, w)
	suspicious := hexDigest("suspicious bytes")
	const report = `{"traits":[]}`
	if _, err := w.Ingest(ctx, []store.Arrival{{SHA256: digest("suspicious bytes"), Size: 10, Path: "odd.tgz"}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	fileResult(t, w, []map[string]any{{
		"sha256": suspicious, "size": 10, "type": "npm", "report": sumOf(report),
		"verdict": map[string]any{"outcome": "ok", "class": "suspicious", "fires_at": 300},
	}}, []string{report})
	now := time.Now()
	check := func(when string, want map[string]bool, args *feedQueryArgs) {
		t.Helper()
		fetch, err := loadFeedRowsFromHopper(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		got := make(map[string]bool)
		for i := range fetch.rows {
			got[fetch.rows[i].SHA256] = true
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s, %s: listed %v, want %v", when, feedCacheKey(args), got, want)
		}
	}
	both, none := map[string]bool{hostile: true, suspicious: true}, map[string]bool{}
	fallout := falloutWeekOf(now, now).snapshotArgs()
	check("before", map[string]bool{hostile: true}, &feedQueryArgs{criticality: "hostile"})
	check("before", map[string]bool{suspicious: true}, &feedQueryArgs{criticality: "suspicious"})
	check("before", both, &feedQueryArgs{criticality: ">=1"})
	check("before", map[string]bool{hostile: true}, &fallout)
	for _, sha := range []string{"package bytes", "suspicious bytes"} {
		if _, err := w.SetLabel(ctx, digest(sha), store.Relabel{Label: hopper.ReviewDualUse, Source: "triage"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, crit := range []string{"hostile", "suspicious", ">=1"} {
		check("ruled dual-use", none, &feedQueryArgs{criticality: crit})
	}
	check("ruled dual-use", none, &fallout)
	check("ruled dual-use", both, &feedQueryArgs{})
}

func TestPackageAdvisoryVerdict(t *testing.T) {
	const name = "pkg:npm/example"
	ledger := map[string][]store.Sighting{name: {{
		Source: "osv", Subject: name, Affected: "1.2.3", Claim: string(hopper.ClaimMalicious), Basis: string(hopper.BasisReviewed),
		URL: "https://osv.dev/vulnerability/MAL-2026-0001",
	}}}
	for _, tc := range []struct{ version, review, want string }{
		{"1.2.3", "", "hostile"},
		{"1.2.4", "", "benign"},
		{"1.2.3", hopper.ReviewGood, "benign"},
	} {
		own := -1
		row := store.FeedRow{Name: name, Version: tc.version, Class: "benign", Reviewed: tc.review, FiresAt: &own}
		applyReleaseSightings(&row, ledger)
		if row.Class != tc.want {
			t.Errorf("%s review %q: got %s, want %s", tc.version, tc.review, row.Class, tc.want)
		}
	}
}
