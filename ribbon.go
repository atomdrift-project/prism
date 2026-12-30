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

const ribbonSize = 5

// Optional navigation shares one deadline across all batches.
const releaseLookupTimeout = 250 * time.Millisecond

type packageRelease struct {
	Version, SHA256, Crit string
	ID                    int64
	Multiple              bool
}

type releasePill struct {
	Version, SHA256, Crit          string
	URL, CompareURL, Description   string
	ID                             int64
	Active, Detailed, SelectedPair bool
}

type releaseRibbon struct {
	Name, Ecosystem, Latest, Prev, Next, All, Rates string
	Forward                                         string // verified target when the open baseline lacks indexed neighbors
	Pills                                           []releasePill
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

// Look up two analyzed files by digest when one arrived without a package
// coordinate. The caller must verify the scanner recorded this comparison.
func recordedPair(ctx context.Context, sha, baseline string) (pair []packageRelease, base string) {
	pool := hopperReadPool.Load()
	if pool == nil || !validSHA256(baseline) || !validSHA256(sha) || baseline == sha || dbBreaker.allowBestEffort() != nil {
		return nil, ""
	}
	ctx, cancel := context.WithTimeout(ctx, releaseLookupTimeout)
	defer cancel()
	rows, err := pool.Query(ctx, `
		SELECT s.id, s.version, coalesce(n.name, ''), s.label::text,
			coalesce(s.label_source, ''), `+ribbonClassSQL+`::text
		FROM samples s
		LEFT JOIN names n ON n.id = s.name_id
		JOIN scans sc ON sc.sample_id = s.id
		JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = 1 AND v.class IS NOT NULL
		WHERE s.sha256 IN (decode($1, 'hex'), decode($2, 'hex')) AND s.file_type IS DISTINCT FROM 'registry'
		ORDER BY s.sha256 = decode($2, 'hex')`, baseline, sha)
	if err != nil {
		return nil, ""
	}
	defer rows.Close()
	pair = []packageRelease{{SHA256: baseline}, {SHA256: sha}}
	for i := range pair {
		var row store.FeedRow
		var name, source string
		r := &pair[i]
		if !rows.Next() || rows.Scan(&r.ID, &r.Version, &name, &row.Label, &source, &row.Class) != nil {
			return nil, ""
		}
		if base != "" && name != "" && base != name {
			return nil, ""
		}
		base = cmp.Or(base, name)
		row.Reviewed = store.Served(row.Label, source)
		r.Crit = verdictCrit(servedClass(&row), row.Label == hopper.ReviewDualUse)
		r.Version = cmp.Or(r.Version, r.SHA256[:12])
	}
	if rows.Next() || rows.Err() != nil {
		return nil, ""
	}
	if pair[0].Version == pair[1].Version {
		pair[0].Version = pair[0].SHA256[:12]
		pair[1].Version = pair[1].SHA256[:12]
	}
	return pair, base
}

// Preserve newer indexed releases when the open version is the first one
// the index knows. Don't displace a normal indexed predecessor.
func withRecordedPair(window, pair []packageRelease) []packageRelease {
	if len(pair) != 2 {
		return window
	}
	if len(window) < 2 {
		return pair
	}
	if window[0].SHA256 != pair[1].SHA256 || versionOrder(pair[0].Version, window[0].Version) >= 0 ||
		slices.ContainsFunc(window, func(r packageRelease) bool { return r.SHA256 == pair[0].SHA256 }) {
		return window
	}
	return append(pair, window[1:min(len(window), ribbonSize-1)]...)
}

func releaseURL(sha string, drift bool) string {
	if drift {
		return "/" + sha + "?tab=drift"
	}
	return "/" + sha
}

func (p *releasePill) connect(prev packageRelease) {
	p.CompareURL = releaseURL(p.SHA256, true) + "&from=" + prev.SHA256
	p.Description = prev.Version + " → " + p.Version + " · " + prev.Crit + " → " + p.Crit
}

func newRibbon(base string, releases, window []packageRelease, at int, drift bool) *releaseRibbon {
	eco, name, _, _ := purlCoords(base)
	bar := &releaseRibbon{Name: name, Ecosystem: eco, All: allVersionsURL(base)}
	// Show both neighbors of the open release, or the nearest two
	// comparisons at either end of the window.
	start := max(1, min(at, len(window)-2))
	var previous packageRelease
	for i, r := range window {
		pill := releasePill{ID: r.ID, Version: r.Version, SHA256: r.SHA256, Crit: r.Crit, URL: releaseURL(r.SHA256, drift), Active: i == at}
		if i > 0 {
			pill.connect(previous)
			pill.Detailed = i == start || i == start+1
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
		}
	}
	return loadDrift(ctx, &current)
}

// Overlap the indexed reads with decoding and rendering the current file.
// Only copy package coordinates across the goroutine boundary.
func prepareFileResult(r *http.Request, sha string, res *storedResult, viewOnly bool) resultData {
	base, version := res.PURLBase, res.Version
	var ready chan []packageRelease
	if base != "" && version != "" && releasesCache != nil {
		ctx := r.Context()
		ready = make(chan []packageRelease, 1)
		go func() { ready <- packageReleases(ctx, base, version) }()
	}
	var data resultData
	if viewOnly && r.URL.Query().Get("tab") == "drift" {
		// A Drift fragment needs the comparison, without highlighting the
		// Evidence view or drawing the shared header and rail.
		data = resultData{
			SHA256: sha, RiskLevel: res.Classification,
			HasDrift: res.Drift != nil && res.Drift.Baseline != sha,
		}
	} else {
		data = prepareResultData(res.Filename, sha, res)
	}
	var releases []packageRelease
	if ready != nil {
		releases = <-ready
	}
	prepareRibbon(r, res, &data, releases)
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
	q := r.URL.Query()
	drift := q.Get("tab") == "drift"
	base := res.PURLBase
	var forward string
	var addedBaseline bool
	if at <= 0 && res.Drift != nil {
		pair, name := recordedPair(r.Context(), data.SHA256, res.Drift.Baseline)
		window = withRecordedPair(window, pair)
		if len(window) >= 2 && window[1].SHA256 == data.SHA256 {
			if at < 0 {
				releases = window
			}
			at, addedBaseline = 1, true
			base = cmp.Or(base, name)
		}
	}
	// Follow a fallback pill back to the baseline without allowing an
	// arbitrary ?to= digest to become a comparison or inherit judgments.
	if to := q.Get("to"); at < 0 && validSHA256(to) {
		pair, name := recordedPair(r.Context(), to, data.SHA256)
		if len(pair) == 2 && nextBaseline(r.Context(), pair[1].ID) == data.SHA256 {
			window, releases, at, forward = pair, pair, 0, to
			base = cmp.Or(base, name)
		}
	}
	if at < 0 {
		return
	}
	window[at].Crit = data.RiskLevel
	// The verified pair may supply a heading, never a provenance claim.
	data.Ribbon = newRibbon(base, releases, window, at, drift)
	if forward != "" {
		data.Ribbon.Forward = forward
		data.Ribbon.Latest = "" // a recorded successor need not be the latest release
	}
	if addedBaseline || forward != "" {
		separator := "?"
		if drift {
			separator = "&"
		}
		data.Ribbon.Pills[0].URL += separator + "to=" + window[1].SHA256
		if addedBaseline {
			data.Ribbon.Prev = data.Ribbon.Pills[0].URL
		}
	}
	if data.Ribbon.Name == "" {
		data.Ribbon.Name = data.Headline
		data.Ribbon.Ecosystem = res.Ecosystem
	}
	if forward == "" {
		data.Ribbon.Rates = prepareRates(data.SHA256, window, at)
	}
	data.ShortProv = releaseProvenance(data, res)
	data.HasDrift = true
	if drift {
		data.Drift = data.Ribbon.compare(r.Context(), res, at, q.Get("from"), q.Get("to"))
		data.Drift.InRibbon = slices.ContainsFunc(data.Ribbon.Pills, func(p releasePill) bool { return p.SelectedPair })
	}
}
