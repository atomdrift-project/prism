package main

// Review, at /review, is the near-miss queue: the week's hostile catches a
// reader could trace to a supply chain (falloutTraceable) that the Fallout
// log still turns away, each row naming the bars it failed (falloutMisses).
// It reads the very snapshot the log renders from, so the two pages split
// one week's traceable catches between them and never disagree.

import (
	"log/slog"
	"net/http"
	"slices"
	"time"
)

func handleReview(w http.ResponseWriter, r *http.Request) {
	disableDiscoveryCaching(w)
	f, ok := listFilters(w, r, "/"+reviewList)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Link", fontPreloadLink)
	// The week is cut in the reader's zone, as on the log.
	w.Header().Add("Vary", "Cookie")
	start := time.Now()
	query := r.URL.Query()
	now := time.Now().In(viewerLocation(r))
	week, err := parseFalloutWeek(query.Get("week"), now)
	if err != nil {
		// As on the log: an unreadable or out-of-range week shows this one.
		week = falloutWeekOf(now, now)
	}
	data := feedPageData{
		Chrome:         newChrome(r, ""),
		FeedsOnly:      parseBoolQuery(query.Get("feeds")),
		Nonce:          nonceFor(r),
		StyleNonce:     styleNonceFor(r),
		BuildCommit:    buildCommit,
		SelectedEco:    f.eco,
		SelectedSource: f.source,
		SelectedFeed:   f.feed,
		Title:          "Review",
		Heading:        "Review",
		Lede:           "Traceable catches short of Fallout, " + week.label() + ".",
		HasHopper:      hopperStore.Load() != nil,
		List:           reviewList,
	}
	var all int
	if data.HasHopper {
		args := week.snapshotArgs()
		snapshot, diag, err := loadFeedSnapshot(r.Context(), &args, logger, isHardRefresh(r))
		if err != nil {
			logger.Warn("failed to load review rows", "week", week.Date, "error", err)
			data.FeedDegraded = true
		} else {
			data.diags = append(data.diags, diag)
			data.FeedDegraded = diag.Source == "stale"
			// Pills count what the source and feed filters leave, so each
			// pill's number is what clicking it shows.
			rows := slices.DeleteFunc(reviewRows(feedRowsWithDiscovery(r.Context(), snapshot), week, data.FeedsOnly), func(r feedRow) bool {
				return f.source != "" && !slices.Contains(r.Sources, f.source) ||
					f.feed != "" && !slices.Contains(r.Feeds, f.feed) ||
					f.shape != "" && r.Shape != f.shape
			})
			all = len(rows)
			counts := make(map[string]int, 16)
			for i := range rows {
				if eco := rows[i].Ecosystem; eco != "" {
					counts[eco]++
				}
			}
			link := func(g listFilter) string {
				return listURL("/"+reviewList, g, data.FeedsOnly, week.param(), sensDefault)
			}
			data.Pills = rankPills(counts, f.eco, func(eco string) string {
				g := f
				g.eco = eco
				return link(g)
			})
			if f.eco != "" {
				rows = slices.DeleteFunc(rows, func(r feedRow) bool { return r.Ecosystem != f.eco })
			}
			// A row's tag narrows this queue, not the firehose.
			for i := range rows {
				rows[i].BadgeURL = badgeURL(&rows[i], f, link)
			}
			data.Rows = rows
		}
	}
	shown := len(data.Rows)
	paginateFeed(&data, r)
	if err := uploadTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed", "template", "review", "error", err)
		return
	}
	level := slog.LevelDebug
	if time.Since(start) >= slowDetailThreshold {
		level = slog.LevelWarn
	}
	logger.Log(r.Context(), level, "review render",
		"week", week.Date,
		"current", week.Current,
		"near_misses", all, // after the source and feed filters
		"shown", shown,
		"degraded", data.FeedDegraded,
		"total_ms", time.Since(start).Milliseconds(),
	)
	writeQueryDiags(w, data.diags)
}

// reviewRows is the week's near-miss queue, newest first: the traceable
// catches falloutMisses keeps out of the log, each carrying its reasons and
// its verdict, since the queue mixes hostile catches with the suspicious ones
// an accuser brought in. feedsOnly keeps the ones a threat feed has sighted.
func reviewRows(rows []feedRow, week falloutWeek, feedsOnly bool) []feedRow {
	out := make([]feedRow, 0, len(rows)/2)
	for i := range rows {
		row := rows[i]
		if row.DualUse || !week.holds(row.AnalyzedAt) || !falloutTraceable(row.PURLBase, row.URLHost) ||
			falloutOld(row.AnalyzedAt, row.Published, row.ModTime) || feedsOnly && !row.Corroborated {
			continue
		}
		if row.Misses = falloutMisses(&row, sensDefault); row.Misses != nil {
			row.ShowVerdict = true
			out = append(out, row)
		}
	}
	sortFeedRows(out)
	return out
}
