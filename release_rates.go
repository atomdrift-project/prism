package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codeGROOVE-dev/fido"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"
)

type releaseRate struct {
	From           string   `json:"from"`
	To             string   `json:"to"`
	Risk           *float64 `json:"risk,omitempty"`
	Direction      string   `json:"direction,omitempty"`
	Elapsed        string   `json:"elapsed,omitempty"`
	Rate           float64  `json:"rate"`
	DifferentRules bool     `json:"differentRules"`
	Unavailable    bool     `json:"unavailable,omitempty"`
}

type rateTrait struct {
	ID   string  `json:"id"`
	Crit int     `json:"crit"`
	Conf float64 `json:"conf"`
}

// Use Cleave's severity and confidence weights.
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

// Match Cleave's diff::behavior_family, used by atomscan drift. The first
// four directories distinguish e.g. HTTP downloads from uploads while
// folding language-specific matchers into the same behavior.
type behaviorFamilies map[string]rateTrait

func (families behaviorFamilies) add(findings []rateTrait) {
	for _, t := range findings {
		if t.Crit < minNotableCrit || (!strings.HasPrefix(t.ID, "micro-behaviors/") && !strings.HasPrefix(t.ID, "objectives/")) {
			continue
		}
		key := traitFamily(t.ID, 4)
		prev := families[key]
		if t.Crit > prev.Crit || (t.Crit == prev.Crit && t.Conf > prev.Conf) {
			families[key] = t
		}
	}
}

// Include unchanged members and the archive itself. A missing report makes
// the inventory incomplete, distinct from a report with no behaviors.
func packageBehaviors(ids []int64, reports map[int64][]rateTrait) behaviorFamilies {
	families := make(behaviorFamilies)
	for _, id := range ids {
		findings, ok := reports[id]
		if !ok {
			return nil
		}
		families.add(findings)
	}
	return families
}

// Apply Cleave's trait rate of change to each family's strongest finding
// once per package. A change in confidence alone contributes no change weight.
func behaviorChange(before, after behaviorFamilies) (rate float64, direction string) {
	var net float64
	var oldWeight, newWeight, change float64
	for id, old := range before {
		oldWeight += old.weight()
		if next := after[id]; next.Crit != old.Crit {
			delta := next.weight() - old.weight()
			change += math.Abs(delta)
			net += delta
		}
	}
	for id, next := range after {
		newWeight += next.weight()
		if _, exists := before[id]; !exists {
			change += next.weight()
			net += next.weight()
		}
	}
	total := max(oldWeight, newWeight)
	if total == 0 {
		return 0, ""
	}
	// Magnitude counts both gains and losses. A balanced replacement
	// still changes behavior even though the net weight stays level.
	switch {
	case net > 1e-9:
		direction = "↑"
	case net < -1e-9:
		direction = "↓"
	default:
		if change > 0 {
			direction = "↕"
		}
	}
	return min(1, change/total), direction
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
	err = pool.QueryRow(ctx, `SELECT s.id, coalesce(n.name, ''), s.version FROM samples s
		LEFT JOIN names n ON n.id = s.name_id WHERE s.sha256 = $1`, digest).Scan(&current.ID, &base, &current.Version)
	if err != nil {
		return nil
	}
	var window []packageRelease
	if current.Version != "" && strings.HasPrefix(base, "pkg:") {
		var at int
		window, at = releaseWindow(packageReleases(ctx, base, current.Version), current)
		if at > 0 {
			return window
		}
	}
	if baseline := nextBaseline(ctx, current.ID); baseline != "" {
		pair, _ := recordedPair(ctx, sha, baseline)
		return withRecordedPair(window, pair)
	}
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

type releaseFacts struct {
	prob         *float64
	rules, model string
	published    float64
}

func (a releaseFacts) compare(b releaseFacts) releaseRate {
	r := releaseRate{DifferentRules: a.rules != b.rules}
	if a.published > 0 && b.published > a.published {
		d := time.Unix(int64(b.published), 0).Sub(time.Unix(int64(a.published), 0))
		switch {
		case d < time.Minute:
			r.Elapsed = "<1m"
		case d >= 48*time.Hour:
			r.Elapsed = formatLatency(d.Truncate(time.Hour))
		default:
			h, m := int(d/time.Hour), int(d/time.Minute)%60
			if h > 0 {
				r.Elapsed = strconv.Itoa(h) + "h"
			}
			if m > 0 {
				r.Elapsed = strings.TrimSpace(r.Elapsed + " " + strconv.Itoa(m) + "m")
			}
		}
	}
	// drift_ml.prob is an unsigned score for changed content. Only
	// compare probabilities for the same whole-package model.
	if a.model != "" && a.model == b.model && a.prob != nil && b.prob != nil && *a.prob > 0 && *a.prob <= 1 && *b.prob >= 0 && *b.prob <= 1 {
		delta := (*b.prob - *a.prob) / *a.prob
		if math.Abs(delta) >= .0005 && !math.IsInf(delta*100, 0) {
			r.Risk = &delta
		}
	}
	return r
}

// Read publication times and ML probabilities with the member index.
// A comparison needs only IDs, without paths or duplicates at the same depth.
func releaseMembers(ctx context.Context, pool *pgxpool.Pool, roots []int64) (members map[int64][]int64, facts map[int64]releaseFacts, err error) {
	const maxMembers = 513 // root plus 512 members, with one extra row to detect overflow
	rows, err := pool.Query(ctx, `
		SELECT root.id, v.ruleset, coalesce(ml.summary->>'model', ml.summary->>'version', ''),
			CASE WHEN jsonb_typeof(ml.summary->'prob') = 'number' THEN (ml.summary->>'prob')::float8 END,
			CASE WHEN jsonb_typeof(s.provenance->'registry'->'record'->'published_at') = 'number'
				THEN (s.provenance->'registry'->'record'->>'published_at')::float8
				ELSE coalesce(extract(epoch from s.published_at)::float8, 0) END, ARRAY(
			WITH RECURSIVE tree(id, depth) AS (
				SELECT root.id, 0
				UNION
				SELECT child.id, t.depth + 1
				FROM tree t JOIN contents c ON c.parent_id = t.id,
					unnest(c.child_ids) AS child(id)
				WHERE t.depth < 16
			) SELECT id FROM tree LIMIT $2
		)
		FROM unnest($1::bigint[]) root(id)
		JOIN samples s ON s.id = root.id
		LEFT JOIN verdicts ml ON ml.sample_id = root.id AND ml.scanner_id = 3 AND ml.outcome = 'ok'
		JOIN verdicts v ON v.sample_id = root.id AND v.scanner_id = 1`, roots, maxMembers+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	members = make(map[int64][]int64, len(roots))
	facts = make(map[int64]releaseFacts, len(roots))
	for rows.Next() {
		var root int64
		var f releaseFacts
		var ids []int64
		if err := rows.Scan(&root, &f.rules, &f.model, &f.prob, &f.published, &ids); err != nil {
			return nil, nil, err
		}
		facts[root] = f
		if len(ids) <= maxMembers {
			members[root] = ids
		}
	}
	return members, facts, rows.Err()
}

// Read each distinct report once across the entire window, including the
// unchanged members that establish which traits persist across releases.
func measureReleases(ctx context.Context, pool *pgxpool.Pool, window []packageRelease) ([]releaseRate, error) {
	rates, roots := cachedRates(window)
	if len(roots) == 0 {
		return rates, nil
	}
	members, facts, err := releaseMembers(ctx, pool, roots)
	if err != nil {
		return nil, err
	}
	wanted := map[int64]bool{}
	for _, ids := range members {
		for _, id := range ids {
			wanted[id] = true
		}
	}
	packages := make(map[int64]behaviorFamilies, len(members))
	if len(wanted) > 0 && len(wanted) <= 1024 {
		reports, err := readTraits(ctx, pool, slices.Collect(maps.Keys(wanted)))
		if err != nil {
			return nil, err
		}
		for root, ids := range members {
			packages[root] = packageBehaviors(ids, reports)
		}
	}
	for i := 1; i < len(window); i++ {
		a, b := window[i-1], window[i]
		before, after := packages[a.ID], packages[b.ID]
		if slices.ContainsFunc(rates, func(r releaseRate) bool { return r.From == a.SHA256 && r.To == b.SHA256 }) {
			continue
		}
		rate := facts[a.ID].compare(facts[b.ID])
		rate.From, rate.To = a.SHA256, b.SHA256
		rate.Unavailable = before == nil || after == nil
		if !rate.Unavailable {
			rate.Rate, rate.Direction = behaviorChange(before, after)
		}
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
