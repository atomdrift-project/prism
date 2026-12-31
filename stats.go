package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codeGROOVE-dev/fido"
)

// indexStats is the number of rows in `samples`, published to the masthead
// counter: a lower bound, exact but for the rare row that commits after a
// poll has counted past its id (see queryDeltaSince). The masthead shows it
// rounded down to whole millions (roundedCount), where that shortfall never
// shows; /_/stats and the metrics serve it as counted. There is no ingest
// rate and no projection: neither the client nor the server invents digits.
type indexStats struct {
	GeneratedAt time.Time // when Total was last refreshed (server clock, UTC)
	Total       int64     // exact row count as of GeneratedAt
	// maxID is the highest samples.id included in Total. It is the watermark
	// the next incremental poll counts forward from; unexported because it is
	// poller bookkeeping, not something the page or /_/stats ever shows.
	maxID int64
}

// statsLatest is the most recent snapshot, published by statsPollLoop and read
// lock-free by the endpoint and the feed renderer. Every request just reads
// this pointer, so a client never triggers or blocks on a query.
var (
	statsLatest     atomic.Pointer[indexStats]
	hashStatsLatest atomic.Pointer[indexStats]
)

func refreshHashStats(ctx context.Context) {
	var count struct {
		Total int64 `json:"total"`
		AsOf  int64 `json:"as_of"`
	}
	if st := hopperStore.Load(); st != nil {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		value, err := st.KVGet(qctx, "known_hash_count")
		cancel()
		if err == nil && json.Unmarshal([]byte(value), &count) == nil && count.Total >= 0 && count.AsOf > 0 {
			hashStatsLatest.Store(&indexStats{Total: count.Total, GeneratedAt: time.UnixMilli(count.AsOf).UTC()})
			return
		}
	}
	// A server running the file-based publisher still exposes its snapshot over HTTP.
	if err := hopperReferenceJSON(ctx, "/v1/stats/hashes", &count); err == nil && count.Total >= 0 && count.AsOf > 0 {
		hashStatsLatest.Store(&indexStats{Total: count.Total, GeneratedAt: time.UnixMilli(count.AsOf).UTC()})
	}
}

func displayedIndexStats() (indexStats, bool) {
	if s := hashStatsLatest.Load(); s != nil {
		return *s, true
	}
	return cachedIndexStats()
}

// indexWatermark is a published total and the id it counted up to, as
// statsCache keeps it. A restart resumes counting forward from it, so the
// counter is back within one cheap delta read rather than waiting on the full
// recount, which on a busy replica can outrun statsBaselineQueryTimeout and
// leave the masthead blank for hours.
type indexWatermark struct {
	CountedAt time.Time
	Total     int64
	MaxID     int64
}

// statsCache persists the latest indexWatermark across restarts (on disk when
// localfs is enabled). Nil, or a miss, falls back to the full recount.
var statsCache *fido.TieredCache[string, indexWatermark]

const (
	// statsPollInterval is how often the published total moves. Each poll is
	// the incremental query below, not a full count.
	statsPollInterval = 20 * time.Minute
	// statsBaselineQueryTimeout bounds the full count, which runs only when
	// there is no saved watermark to resume from. It is an index-only scan of
	// samples_pkey (11 GB at 337M rows), cheap only while vacuum keeps the
	// visibility map current: at 71% all-visible (galadriel, 2026-12-10) a
	// third of its rows fetch the heap, and it outran this timeout under load.
	// hopper now vacuums samples at 1% dead rows to keep it so. Deliberately
	// generous. It is never re-run on a schedule:
	// besides the I/O, its snapshot holds back vacuum on every replica table
	// for as long as it runs, and the drift it would correct (see
	// queryDeltaSince) stays far below the million the masthead rounds to.
	statsBaselineQueryTimeout = 10 * time.Minute
	// statsDeltaQueryTimeout bounds the incremental poll. That query is a
	// primary-key range scan over one interval's worth of new rows (~40 k),
	// so it should finish in milliseconds; the timeout only catches a wedge.
	statsDeltaQueryTimeout = 30 * time.Second
	// statsCacheKey/statsCacheTTL name and bound the persisted watermark. Each
	// poll saves it again, so it lapses only after a month without one.
	statsCacheKey = "index-watermark"
	statsCacheTTL = 30 * 24 * time.Hour
)

// statsPollLoop keeps the published total exact and cheap. It counts the table
// once at startup to establish a baseline, then every statsPollInterval counts
// only the rows above the previous high-water id and adds them. That keeps the
// per-poll cost proportional to what was ingested rather than to the size of
// the table -- the whole point, since the old rate query seq-scanned all
// 208 GB every 15 minutes, took ~90 s against a 60 s timeout, and therefore
// never once succeeded. The loop runs for the life of ctx, so a failed read
// simply leaves the last snapshot in place and retries at the next tick.
func statsPollLoop(ctx context.Context) {
	refreshHashStats(ctx)
	refreshBaseline := func() {
		qctx, cancel := context.WithTimeout(ctx, statsBaselineQueryTimeout)
		defer cancel()
		total, maxID, err := queryExactTotal(qctx)
		if err != nil {
			logger.Warn("baseline stats poll failed", "error", err)
			return
		}
		publishStats(ctx, &indexStats{
			GeneratedAt: time.Now().UTC(),
			Total:       total,
			maxID:       maxID,
		})
	}
	refreshDelta := func() {
		previous, ok := cachedIndexStats()
		if !ok {
			refreshBaseline() // no baseline yet -- an earlier count must have failed
			return
		}
		qctx, cancel := context.WithTimeout(ctx, statsDeltaQueryTimeout)
		defer cancel()
		added, maxID, err := queryDeltaSince(qctx, previous.maxID)
		if err != nil {
			logger.Warn("incremental stats poll failed", "error", err)
			return
		}
		publishStats(ctx, &indexStats{
			GeneratedAt: time.Now().UTC(),
			Total:       previous.Total + added,
			maxID:       maxID,
		})
	}
	// Resume from the last watermark when there is one: it is a true lower
	// bound at once, and one delta read makes it current. Only a first start,
	// or a watermark past its TTL, waits on the full recount.
	if w, ok := savedWatermark(ctx); ok {
		statsLatest.Store(&indexStats{GeneratedAt: w.CountedAt, Total: w.Total, maxID: w.MaxID})
		logger.Info("index stats resumed from saved watermark", "total", w.Total, "max_id", w.MaxID, "counted_at", w.CountedAt)
		refreshDelta()
	} else {
		refreshBaseline() // establish the baseline; it may take a couple of minutes
	}
	ticker := time.NewTicker(statsPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshHashStats(ctx)
			refreshDelta()
		}
	}
}

// statsCount counts the samples above an id watermark through the store,
// gated behind the shared hopper-db breaker so a degraded hopper sheds the
// read fast, exactly like the feed and per-sample lookups.
func statsCount(ctx context.Context, operation string, after int64) (count, maxID int64, err error) {
	st := hopperStore.Load()
	if st == nil {
		return 0, 0, errors.New("hopper not connected")
	}
	if berr := dbBreaker.allow(); berr != nil {
		recordDep(ctx, "hopper-db", "stats", "rejected", time.Time{})
		return 0, 0, fmt.Errorf("hopper-db stats: %w", berr)
	}
	start := time.Now()
	count, maxID, err = st.Count(ctx, after)
	if err != nil {
		dbFailed(err)
		recordDep(ctx, "hopper-db", "stats", "error", start)
		return 0, 0, fmt.Errorf("%s stats query: %w", operation, err)
	}
	dbBreaker.success()
	recordDep(ctx, "hopper-db", "stats", "ok", start)
	return count, maxID, nil
}

// queryExactTotal reads the exact number of samples, plus the id watermark
// that the incremental polls count forward from. COUNT(*) is deliberately used
// instead of planner statistics: reltuples ran ~6% high on the replica
// (129.3 M against a true 122.1 M), and ANALYZE and VACUUM move it.
func queryExactTotal(ctx context.Context) (total, maxID int64, err error) {
	return statsCount(ctx, "exact", 0)
}

// queryDeltaSince counts the samples added above a previous high-water id and
// returns the new watermark: an index range over only the new rows, so its
// cost tracks the ingest rate and not the table. hopper's writers commit out
// of id order, so a row whose transaction commits after a poll has counted
// past its id is never counted: the total runs a few rows short per poll,
// which is why it is a lower bound and the masthead rounds it down. samples
// is insert-only, so there are no deletes to miss.
func queryDeltaSince(ctx context.Context, since int64) (added, maxID int64, err error) {
	return statsCount(ctx, "delta", since)
}

// publishStats makes s the served snapshot and saves its watermark for the
// next start. A failed save costs only that restart's head start.
func publishStats(ctx context.Context, s *indexStats) {
	statsLatest.Store(s)
	if statsCache == nil {
		return
	}
	w := indexWatermark{CountedAt: s.GeneratedAt, Total: s.Total, MaxID: s.maxID}
	if err := statsCache.SetTTL(ctx, statsCacheKey, w, statsCacheTTL); err != nil {
		logger.Warn("index stats watermark save failed", "error", err)
	}
}

// savedWatermark returns the watermark a previous run saved, if any.
func savedWatermark(ctx context.Context) (indexWatermark, bool) {
	if statsCache == nil {
		return indexWatermark{}, false
	}
	w, found, err := statsCache.Get(ctx, statsCacheKey)
	if err != nil {
		logger.Warn("index stats watermark read failed", "error", err)
		return indexWatermark{}, false
	}
	return w, found && w.MaxID > 0
}

// cachedIndexStats returns the latest published snapshot, if the poller has
// produced one yet.
func cachedIndexStats() (indexStats, bool) {
	s := statsLatest.Load()
	if s == nil {
		return indexStats{}, false
	}
	return *s, true
}

// handleStats serves the latest exact count as JSON for the masthead counter.
// It only ever reads statsLatest (published by statsPollLoop), so it never
// touches the database and can't block. Before the first poll completes it
// returns {"ready":false} and the client keeps polling.
func handleStats(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	snap, ok := displayedIndexStats()
	if !ok {
		_ = json.NewEncoder(w).Encode(map[string]any{"ready": false}) //nolint:errcheck,errchkjson // JSON-safe; client tolerates and retries
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:errcheck,errchkjson // primitive values are JSON-safe
		"total": snap.Total,
		"as_of": snap.GeneratedAt.UnixMilli(),
	})
}

// roundedCount is the masthead's figure: n rounded down to whole millions
// ("312 million"), or exact below one. Rounding down keeps it a lower bound,
// like the total it comes from. upload.js renders the same.
func roundedCount(n int64) string {
	if n < 1_000_000 {
		return commaInt(n)
	}
	return commaInt(n/1_000_000) + " million"
}

// commaInt formats a non-negative integer with thousands separators
// (2847213 → "2,847,213") for the counter's server-rendered initial value; the
// client counter takes over once /_/stats responds.
func commaInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
