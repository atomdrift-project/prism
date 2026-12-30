package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/codeGROOVE-dev/fido"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ribbonSize = 7

// Optional navigation shares one deadline across all batches.
const releaseLookupTimeout = 250 * time.Millisecond

type packageRelease struct {
	Version, SHA256, Crit string
	ID                    int64
	Multiple              bool
}

type releasePill struct {
	Version, SHA256, Crit                   string
	URL, CompareURL, Direction, Description string
	ID                                      int64
	Active, Compared, SelectedPair          bool
}

type releaseRibbon struct {
	Name, Ecosystem, Latest, Prev, Next, All, Rates string
	Pills                                           []releasePill
	Package                                         []ProvenanceRow
}

// The samples_release index orders version strings lexically. Read only
// those strings, then use the same natural ordering as the package index.
// The much more expensive eligibility and verdict checks run in batches
// near the open version. Missing (unscanned/member-only) versions are cached
// too, so they don't cause repeated reads when stepping through a package.
type releaseIndex struct {
	resolved map[string]packageRelease
	versions []string
	mu       sync.Mutex
}

func versionOrder(a, b string) int {
	return cmp.Or(compareVersions(a, b), strings.Compare(a, b))
}

func loadReleaseIndex(ctx context.Context, pool *pgxpool.Pool, name string) (*releaseIndex, error) {
	rows, err := pool.Query(ctx, `
		SELECT DISTINCT version FROM samples
		WHERE name_id = (SELECT id FROM names WHERE name = $1) AND version <> ''
		ORDER BY version LIMIT $2`, name, store.MaxFeedLimit+1)
	if err != nil {
		return nil, err
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if len(versions) > store.MaxFeedLimit {
		// A clipped lexical list can't identify the latest release.
		versions = nil
	}
	slices.SortFunc(versions, versionOrder)
	return &releaseIndex{versions: versions, resolved: make(map[string]packageRelease)}, nil
}

// Match Hopper's Feed(TopLevel) and defaultClassExpr, including the
// recorded model cutoff. Never select reports, provenance or feed facets.
// Reviews are applied below via store.Served, just as on the feed.
const ribbonClassSQL = `(CASE
	WHEN v.fires_at IS NULL OR v.summary->>'by' IN ('floor', 'llm', 'drift_heuristic', 'drift_llm', 'package_context', 'uplink') THEN v.class
	WHEN v.fires_at < 0 THEN 'benign'
	WHEN jsonb_typeof(v.summary->'cutoff') = 'number'
	THEN CASE
		WHEN v.fires_at <= (v.summary->>'cutoff')::numeric THEN 'hostile'::class
		WHEN v.fires_at <= least(32767, greatest(500, 100 * (v.summary->>'cutoff')::numeric)) THEN 'suspicious'::class
		ELSE 'benign'::class END
	WHEN v.fires_at <= 25 THEN 'hostile'
	WHEN v.fires_at <= 3000 THEN 'suspicious'
	ELSE 'benign'
END)`

const ribbonSQL = `
	SELECT s.id, s.version, s.sha256, s.label::text, coalesce(s.label_source, ''), ` + ribbonClassSQL + `::text
	FROM samples s
	JOIN scans sc ON sc.sample_id = s.id
	JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = 1 AND v.class IS NOT NULL
	WHERE s.name_id = (SELECT id FROM names WHERE name = $1)
		AND s.version = ANY($2)
		AND s.file_type IS DISTINCT FROM 'registry'
		AND NOT EXISTS (SELECT 1 FROM contents k WHERE k.child_ids @> ARRAY[s.id])
	ORDER BY s.id DESC`

func readReleases(ctx context.Context, pool *pgxpool.Pool, name string, versions []string) (map[string]packageRelease, error) {
	rows, err := pool.Query(ctx, ribbonSQL, name, versions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]packageRelease, len(versions))
	for rows.Next() {
		var r store.FeedRow
		var source string
		if err := rows.Scan(&r.ID, &r.Version, &r.SHA256, &r.Label, &source, &r.Class); err != nil {
			return nil, err
		}
		r.Reviewed = store.Served(r.Label, source)
		addRelease(result, &r)
	}
	return result, rows.Err()
}

// Rows arrive newest first. Keep the first of equal severity.
func addRelease(result map[string]packageRelease, r *store.FeedRow) {
	crit := verdictCrit(servedClass(r), r.Label == hopper.ReviewDualUse)
	old, found := result[r.Version]
	if found && critOrder(old.Crit) >= critOrder(crit) {
		old.Multiple = true
		result[r.Version] = old
		return
	}
	result[r.Version] = packageRelease{Version: r.Version, SHA256: hex.EncodeToString(r.SHA256), Crit: crit, ID: r.ID, Multiple: found}
}

func packageReleases(ctx context.Context, base, version string) []packageRelease {
	pool := hopperReadPool.Load()
	if pool == nil || releasesCache == nil || base == "" {
		return nil
	}
	name := store.NameOf(base)
	ctx, cancel := context.WithTimeout(ctx, releaseLookupTimeout)
	defer cancel()
	index, err := releasesCache.FetchTTL(ctx, name, verdictTTL, func(ctx context.Context) (*releaseIndex, error) {
		if err := dbBreaker.allowBestEffort(); err != nil {
			return nil, err
		}
		start := time.Now()
		idx, err := loadReleaseIndex(ctx, pool, name)
		status := "ok"
		if err != nil {
			status = "error"
		}
		recordDep(ctx, "hopper-db", "release-index", status, start)
		return idx, err
	})
	if err != nil {
		return nil
	}
	return index.nearby(version, func(wanted []string) (map[string]packageRelease, error) {
		if err := dbBreaker.allowBestEffort(); err != nil {
			return nil, err
		}
		start := time.Now()
		releases, err := readReleases(ctx, pool, name, wanted)
		if err != nil {
			recordDep(ctx, "hopper-db", "releases", "error", start)
			return nil, err
		}
		recordDep(ctx, "hopper-db", "releases", "ok", start)
		return releases, nil
	})
}

// A cold miss reads a few spare versions on either side so that stepping
// through the ribbon usually costs no further reads. Grow through holes
// only when there are too few eligible releases to fill the ribbon.
func (idx *releaseIndex) nearby(version string, read func([]string) (map[string]packageRelease, error)) []packageRelease {
	n := len(idx.versions)
	if n == 0 {
		return nil
	}
	pos := n - 1
	if version != "" {
		at, ok := slices.BinarySearchFunc(idx.versions, version, versionOrder)
		if !ok {
			return nil
		}
		pos = at
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	for radius := ribbonSize; ; radius *= 2 {
		if releases, ready := idx.cached(pos, version == ""); ready {
			return releases
		}
		lo, hi := max(0, pos-radius), min(n, pos+radius+1)
		tail := max(hi, n-max(2, radius/4))
		var wanted []string
		for _, part := range [][]string{idx.versions[lo:hi], idx.versions[tail:]} {
			for _, v := range part {
				if _, ok := idx.resolved[v]; !ok {
					wanted = append(wanted, v)
				}
			}
		}
		if len(wanted) == 0 {
			continue
		}
		rows, err := read(wanted)
		if err != nil {
			return nil
		}
		for _, v := range wanted {
			idx.resolved[v] = rows[v]
		}
	}
}

// A missing key needs a lookup. A zero ID is a known gap. Never skip over
// an unresolved version when choosing either a neighbor or the latest file.
func (idx *releaseIndex) cached(pos int, latestOnly bool) ([]packageRelease, bool) {
	var last packageRelease
	for _, v := range slices.Backward(idx.versions) {
		r, known := idx.resolved[v]
		if !known {
			return nil, false
		}
		if r.ID != 0 {
			last = r
			break
		}
	}
	if last.ID == 0 {
		return nil, true
	}
	if latestOnly {
		return []packageRelease{last}, true
	}
	current, ok := idx.resolved[idx.versions[pos]]
	if !ok || current.ID == 0 {
		return nil, ok
	}
	releases := []packageRelease{current}
	left, right := pos-1, pos+1
	before := 0
	for len(releases) < ribbonSize && (left >= 0 || right < len(idx.versions)) {
		older := right == len(idx.versions) || left >= 0 && 2*before < len(releases)
		i := right
		if older {
			i = left
			left--
		} else {
			right++
		}
		r, known := idx.resolved[idx.versions[i]]
		if !known {
			return nil, false
		}
		if r.ID != 0 {
			if older {
				before++
			}
			releases = append(releases, r)
		}
	}
	slices.SortFunc(releases, func(a, b packageRelease) int { return versionOrder(a.Version, b.Version) })
	if releases[len(releases)-1].ID != last.ID {
		releases = append(releases, last)
	}
	return releases, true
}

func releaseWindow(releases []packageRelease, current packageRelease) (window []packageRelease, at int) {
	at = slices.IndexFunc(releases, func(r packageRelease) bool { return r.Version == current.Version })
	if at < 0 || len(releases) < 2 {
		return nil, -1
	}
	start := max(0, min(at-ribbonSize/2, len(releases)-ribbonSize))
	window = slices.Clone(releases[start:min(start+ribbonSize, len(releases))])
	// Retain the exact file the reader opened, even for a multi-file release.
	window[at-start] = current
	return window, at - start
}

func releaseURL(sha string, drift bool) string {
	if drift {
		return "/" + sha + "?tab=drift"
	}
	return "/" + sha
}

func (p *releasePill) connect(prev packageRelease) {
	p.CompareURL = releaseURL(p.SHA256, true) + "&from=" + prev.SHA256
	a, b := critOrder(prev.Crit), critOrder(p.Crit)
	var risk string
	switch {
	case a == 0 || b == 0:
		risk = "Unknown risk"
	case b > a:
		p.Direction, risk = "rise", "Risk increased"
	case b < a:
		p.Direction, risk = "fall", "Risk decreased"
	default:
		risk = "Same verdict"
	}
	p.Description = prev.Version + " → " + p.Version + " · " + risk
}

func newRibbon(base string, releases, window []packageRelease, at int, drift bool) *releaseRibbon {
	eco, name, _, _ := purlCoords(base)
	bar := &releaseRibbon{Name: name, Ecosystem: eco, All: allVersionsURL(base)}
	var previous packageRelease
	for i, r := range window {
		pill := releasePill{ID: r.ID, Version: r.Version, SHA256: r.SHA256, Crit: r.Crit, URL: releaseURL(r.SHA256, drift), Active: i == at}
		if i > 0 {
			pill.connect(previous)
			if i == at+1 {
				pill.CompareURL = releaseURL(window[at].SHA256, true) + "&to=" + r.SHA256
			}
		}
		bar.Pills = append(bar.Pills, pill)
		previous = r
	}
	if at > 0 {
		bar.Prev = bar.Pills[at-1].URL
	}
	if at+1 < len(window) {
		bar.Next = bar.Pills[at+1].URL
	}
	if last := releases[len(releases)-1]; last.Version != window[at].Version {
		bar.Latest = releaseURL(last.SHA256, drift)
	}
	return bar
}

func allVersionsURL(base string) string {
	path := purlIndexURL(base)
	if path == "" || strings.Contains(path, "?") {
		return path
	}
	return path + "?versions=all"
}

// Only the next pill can supply a forward comparison. The reverse
// lookup for a standalone file would check every version of the package.
var baselineCache = fido.New[int64, string](fido.Size(4096))

func nextBaseline(ctx context.Context, id int64) string {
	st := hopperStore.Load()
	if st == nil || id == 0 {
		return ""
	}
	base, err := baselineCache.FetchTTL(id, verdictTTL, func() (string, error) {
		if err := dbBreaker.allowBestEffort(); err != nil {
			return "", err
		}
		qctx, cancel := context.WithTimeout(ctx, releaseLookupTimeout)
		defer cancel()
		opinions, err := st.Opinions(qctx, []int64{id})
		if err != nil {
			return "", err
		}
		if drift := recordedDrift(opinions[id]); drift != nil {
			return drift.Baseline, nil
		}
		return "", nil
	})
	if err != nil {
		return ""
	}
	return base
}

// Only compare adjacent releases or a scanner's recorded pair. Never
// reuse judgments with a different baseline.
func compareFrom(record *driftRecord, baseline string) *driftRecord {
	if record != nil && record.Baseline == baseline {
		return record
	}
	return &driftRecord{Baseline: baseline}
}

func (bar *releaseRibbon) compare(ctx context.Context, res *storedResult, at int, from, to string) *driftView {
	active := bar.Pills[at].SHA256
	current := *res
	if current.Drift != nil && current.Drift.Baseline == active {
		current.Drift = nil
	}
	previous := at > 0 && from == bar.Pills[at-1].SHA256
	if at+1 < len(bar.Pills) && !previous {
		next := bar.Pills[at+1].SHA256
		forward := to == next || at == 0 && current.Drift == nil
		if !forward && current.Drift == nil {
			forward = nextBaseline(ctx, bar.Pills[at+1].ID) == active
		}
		if forward {
			after, err := comparisonSample(ctx, next)
			if err != nil {
				return &driftView{driftRecord: &driftRecord{}, Status: "Next release unavailable."}
			}
			if after.Drift != nil {
				baselineCache.SetTTL(bar.Pills[at+1].ID, after.Drift.Baseline, verdictTTL)
			}
			after.Drift = compareFrom(after.Drift, active)
			bar.Pills[at+1].Compared = true
			bar.Pills[at+1].SelectedPair = true
			return compareDrift(ctx, &after, res)
		}
	}
	if at > 0 {
		prev := &bar.Pills[at-1]
		if current.Drift == nil || previous {
			current.Drift = compareFrom(current.Drift, prev.SHA256)
		}
		if current.Drift.Baseline == prev.SHA256 {
			bar.Pills[at].SelectedPair = true
			prev.Compared = true
		}
	}
	return loadDrift(ctx, &current)
}

// Overlap the indexed reads with decoding and rendering the current file.
// Only copy package coordinates across the goroutine boundary.
func prepareFileResult(r *http.Request, sha string, res *storedResult) resultData {
	base, version := res.PURLBase, res.Version
	if base == "" || version == "" || releasesCache == nil {
		return prepareResultData(res.Filename, sha, res)
	}
	ctx := r.Context()
	ready := make(chan []packageRelease, 1)
	go func() { ready <- packageReleases(ctx, base, version) }()
	data := prepareResultData(res.Filename, sha, res)
	prepareRibbon(r, res, &data, <-ready)
	return data
}

func prepareRibbon(r *http.Request, res *storedResult, data *resultData, releases []packageRelease) {
	current := packageRelease{Version: res.Version, SHA256: data.SHA256, Crit: data.RiskLevel}
	for _, r := range releases {
		if r.Version == res.Version {
			data.SingleArtifact = !r.Multiple && r.SHA256 == data.SHA256
			if r.SHA256 == data.SHA256 {
				current.ID = r.ID
			}
			break
		}
	}
	window, at := releaseWindow(releases, current)
	if at < 0 {
		return
	}
	q := r.URL.Query()
	drift := q.Get("tab") == "drift"
	data.Ribbon = newRibbon(res.PURLBase, releases, window, at, drift)
	data.Ribbon.Rates = prepareRates(data.SHA256, window, at)
	data.ShortProv = slices.DeleteFunc(data.ShortProv, func(g ProvenanceGroup) bool {
		if g.Title != "Package" {
			return false
		}
		data.Ribbon.Package = slices.DeleteFunc(g.Rows, func(row ProvenanceRow) bool { return row.Label == "Versions" })
		return true
	})
	data.HasDrift = true
	if drift {
		data.Drift = data.Ribbon.compare(r.Context(), res, at, q.Get("from"), q.Get("to"))
	}
}
