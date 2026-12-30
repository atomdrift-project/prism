package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/codeGROOVE-dev/fido"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"
)

type releaseRate struct {
	From           string  `json:"from"`
	To             string  `json:"to"`
	Rate           float64 `json:"rate"`
	DifferentRules bool    `json:"differentRules"`
}

type rateTrait struct {
	ID   string  `json:"id"`
	Crit int     `json:"crit"`
	Conf float64 `json:"conf"`
}

// Scan's Cleave diff_traits score weights. Compare only changed paths,
// pooling both denominators before computing the rate. Confidence alone
// does not trigger a change.
func (t rateTrait) weight() float64 {
	switch t.Crit {
	case 5:
		return 120 * t.Conf
	case 4:
		return 40 * t.Conf
	case 3:
		return t.Conf
	default:
		return 0
	}
}

type traitTotals struct{ before, after, change float64 }

func (s *traitTotals) add(before, after []rateTrait) {
	old := make(map[string]rateTrait, len(before))
	for _, t := range before {
		old[t.ID] = t
		s.before += t.weight()
	}
	for _, t := range after {
		s.after += t.weight()
		if prev := old[t.ID]; prev.Crit != t.Crit {
			s.change += math.Abs(t.weight() - prev.weight())
		}
		delete(old, t.ID)
	}
	for _, t := range old {
		s.change += t.weight()
	}
}

func (s *traitTotals) rate() float64 {
	total := max(s.before, s.after)
	if total == 0 {
		return 0
	}
	return min(1, s.change/total)
}

// Keep the server-selected IDs briefly between the HTML response and its
// follow-up. A request landing on another process falls back to one small
// indexed identity lookup. Never accept arbitrary pairs from the browser.
var rateWindows = fido.New[string, []packageRelease](fido.Size(2048))

// A sliding window usually introduces only one new pair. Retain the small
// numeric result for each edge, never the reports. The existing whole-window
// cache still coalesces simultaneous requests for the same cold ribbon.
type ratePair struct{ from, to string }

var pairRates = fido.New[ratePair, releaseRate](fido.Size(16384))

func cachedRates(window []packageRelease) (rates []releaseRate, missing []int64) {
	rates = make([]releaseRate, 0, len(window))
	for i := 1; i < len(window); i++ {
		a, b := window[i-1], window[i]
		if rate, ok := pairRates.Get(ratePair{a.SHA256, b.SHA256}); ok {
			rates = append(rates, rate)
			continue
		}
		if len(missing) == 0 || missing[len(missing)-1] != a.ID {
			missing = append(missing, a.ID)
		}
		missing = append(missing, b.ID)
	}
	return rates, missing
}

func prepareRates(sha string, window []packageRelease, at int) string {
	rates, missing := cachedRates(window)
	if len(missing) == 0 {
		if encoded, err := json.Marshal(rates); err == nil {
			return string(encoded)
		}
	}
	if window[at].ID != 0 {
		rateWindows.SetTTL(sha, window, time.Minute)
	}
	return ""
}

func rateWindow(ctx context.Context, pool *pgxpool.Pool, sha string) []packageRelease {
	if window, ok := rateWindows.Get(sha); ok {
		return window
	}
	digest, err := hex.DecodeString(sha)
	if err != nil {
		return nil
	}
	var base string
	current := packageRelease{SHA256: sha}
	err = pool.QueryRow(ctx, `SELECT s.id, n.name, s.version FROM samples s
		JOIN names n ON n.id = s.name_id WHERE s.sha256 = $1`, digest).Scan(&current.ID, &base, &current.Version)
	if err != nil || current.Version == "" || !strings.HasPrefix(base, "pkg:") {
		return nil
	}
	window, _ := releaseWindow(packageReleases(ctx, base, current.Version), current)
	return window
}

// Bound background work independently of requests for evidence. Only the
// small set of rates is cached, never the reports or their source contexts.
var rateSlots = make(chan struct{}, 2)

func handleReleaseRates(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha256")
	if !validSHA256(sha) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pool := hopperReadPool.Load()
	if pool == nil || ratesCache == nil || dbBreaker.allowBestEffort() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	select {
	case rateSlots <- struct{}{}:
		defer func() { <-rateSlots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	window := rateWindow(ctx, pool, sha)
	if len(window) < 2 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var key strings.Builder
	for _, release := range window {
		key.WriteString(release.SHA256)
	}
	rates, err := ratesCache.FetchTTL(ctx, key.String(), verdictTTL, func(ctx context.Context) ([]releaseRate, error) {
		return measureReleases(ctx, pool, window)
	})
	if err != nil {
		logger.Debug("release comparison unavailable", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=300")
	if err := json.NewEncoder(w).Encode(rates); err != nil {
		logger.Debug("writing release rates", "error", err)
	}
}

type releasePaths map[string]int64

// Like store.Members, cap both the depth and the number of members per
// archive. Only fetch path and sample ID: IDs uniquely identify bytes.
func releaseIndexes(ctx context.Context, pool *pgxpool.Pool, roots []int64) (paths map[int64]releasePaths, rules map[int64]string, err error) {
	const maxPaths = 513 // root plus 512 archive members; read one more to detect overflow
	rows, err := pool.Query(ctx, `
		SELECT root.id, v.ruleset, m.id, m.path
		FROM unnest($1::bigint[]) root(id)
		JOIN verdicts v ON v.sample_id = root.id AND v.scanner_id = 1
		CROSS JOIN LATERAL (
			WITH RECURSIVE tree(id, path, depth) AS (
				SELECT root.id, ''::text, 0
				UNION ALL
				SELECT child.id, CASE WHEN t.depth = 0 THEN child.path ELSE t.path || '!!' || child.path END, t.depth + 1
				FROM tree t JOIN contents c ON c.parent_id = t.id,
					unnest(c.child_ids, c.paths) AS child(id, path)
				WHERE t.depth < 16
			) SELECT id, path FROM tree LIMIT $2
		) m`, roots, maxPaths+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	paths = map[int64]releasePaths{}
	rules = map[int64]string{}
	for rows.Next() {
		var root, id int64
		var path, rule string
		if err := rows.Scan(&root, &rule, &id, &path); err != nil {
			return nil, nil, err
		}
		if _, ok := paths[root]; !ok {
			paths[root] = releasePaths{}
			rules[root] = rule
		}
		if paths[root] == nil {
			continue
		}
		if len(paths[root]) >= maxPaths || paths[root][path] != 0 {
			paths[root] = nil
			continue
		}
		paths[root][path] = id
	}
	return paths, rules, rows.Err()
}

type changedIDs struct{ old, new int64 }

func changedMembers(a, b releasePaths) []changedIDs {
	var edits []changedIDs
	if a == nil || b == nil {
		return nil
	}
	for path, old := range a {
		if next := b[path]; old != next {
			edits = append(edits, changedIDs{old, next})
		}
	}
	for path, next := range b {
		if a[path] == 0 {
			edits = append(edits, changedIDs{0, next})
		}
	}
	return edits
}

// Fetch only changed reports, deduplicating across all six comparisons.
func measureReleases(ctx context.Context, pool *pgxpool.Pool, window []packageRelease) ([]releaseRate, error) {
	rates, roots := cachedRates(window)
	if len(roots) == 0 {
		return rates, nil
	}
	paths, rules, err := releaseIndexes(ctx, pool, roots)
	if err != nil {
		return nil, err
	}
	edits := make([][]changedIDs, len(window))
	wanted := map[int64]bool{}
	for i := 1; i < len(window); i++ {
		a, b := window[i-1], window[i]
		if slices.ContainsFunc(rates, func(r releaseRate) bool { return r.From == a.SHA256 && r.To == b.SHA256 }) {
			continue
		}
		edits[i] = changedMembers(paths[a.ID], paths[b.ID])
		for _, e := range edits[i] {
			wanted[e.old], wanted[e.new] = true, true
		}
	}
	delete(wanted, 0)
	if len(wanted) == 0 || len(wanted) > 1024 {
		return rates, nil
	}
	traits, err := readTraits(ctx, pool, slices.Collect(maps.Keys(wanted)))
	if err != nil {
		return nil, err
	}
	for i, pairs := range edits {
		if len(pairs) == 0 {
			continue
		}
		a, b := window[i-1], window[i]
		// Scan's stored diff treats a member without a report as having
		// no findings. Require both root reports before offering an estimate.
		_, left := traits[a.ID]
		_, right := traits[b.ID]
		if !left || !right {
			continue
		}
		var totals traitTotals
		for _, e := range pairs {
			totals.add(traits[e.old], traits[e.new])
		}
		rate := releaseRate{a.SHA256, b.SHA256, totals.rate(), rules[a.ID] != rules[b.ID]}
		pairRates.SetTTL(ratePair{a.SHA256, b.SHA256}, rate, verdictTTL)
		rates = append(rates, rate)
	}
	return rates, nil
}

// Stream rather than materialize hundreds of inflated reports at once.
// Oversized comparisons stay dashed instead of implying zero change.
func readTraits(ctx context.Context, pool *pgxpool.Pool, ids []int64) (map[int64][]rateTrait, error) {
	rows, err := pool.Query(ctx, `SELECT sample_id, detail FROM verdicts
		WHERE sample_id = ANY($1) AND scanner_id = 1 AND detail IS NOT NULL`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	traits := make(map[int64][]rateTrait, len(ids))
	budget := 96 << 20
	var body []byte
	for rows.Next() {
		var id int64
		var packed []byte
		if err := rows.Scan(&id, &packed); err != nil {
			return nil, err
		}
		body, err = dec.DecodeAll(packed, body[:0])
		if err != nil {
			return nil, err
		}
		budget -= len(body)
		if budget < 0 {
			return map[int64][]rateTrait{}, nil // cache unavailable rates for this window
		}
		var entry struct {
			Traits []rateTrait `json:"traits"`
			Legacy []rateTrait `json:"find"`
		}
		if err := json.Unmarshal(body, &entry); err != nil {
			return nil, err
		}
		if entry.Traits == nil {
			entry.Traits = entry.Legacy
		}
		traits[id] = entry.Traits
	}
	return traits, rows.Err()
}
