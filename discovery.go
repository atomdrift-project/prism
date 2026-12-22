package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
)

var discoveryEnabled = os.Getenv("PRISM_DISCOVERY") == "1"

func liveDiscovery(ctx context.Context, hashes []string) map[string]*hopper.Discovery {
	if !discoveryEnabled || len(hashes) == 0 || hopperClient == nil || hopperAPIAddr == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	body, err := json.Marshal(hopper.DiscoveryHashes{SHA256: hashes})
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(hopperAPIAddr, "/")+"/v1/discovery", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	authorizeHopper(req)
	resp, err := hopperClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // response body cleanup
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var results map[string]*hopper.Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&results); err != nil {
		return nil
	}
	return results
}

// Attach awards after reading the cached feed snapshot. Failed reads leave a
// usable feed without awards, and stale snapshots never carry cached awards.
func feedRowsWithDiscovery(ctx context.Context, snap cachedFeedSnapshot) []feedRow {
	rows := feedRowsFromSnapshot(snap)
	applyDiscovery(ctx, rows)
	return rows
}

func applyDiscovery(ctx context.Context, rows []feedRow) {
	if !discoveryEnabled {
		return
	}
	var hashes []string
	for i := range rows {
		if discoveryEligible(&rows[i]) {
			hashes = append(hashes, rows[i].SHA256)
		}
	}
	d := liveDiscovery(ctx, hashes)
	for i := range rows {
		rows[i].Discovery = d[rows[i].SHA256]
	}
}

//nolint:gocritic // value receiver for html/template
func (r feedRow) DiscoveryBadge() string {
	if !discoveryEligible(&r) {
		return ""
	}
	return discoveryBadge(r.Discovery, time.Now())
}

func discoveryEligible(r *feedRow) bool {
	return r.Classification == "hostile" && !r.DualUse && !r.ReviewedGood &&
		!malwareCorpusFeeds[strings.ToLower(strings.TrimSpace(r.Feed))] &&
		!falloutOld(r.AnalyzedAt, r.Published, r.ModTime)
}

func discoveryBadge(d *hopper.Discovery, now time.Time) string {
	if d == nil || len(d.Sources) == 0 || d.CheckedAt.IsZero() || !d.ExpiresAt.After(now) {
		return ""
	}
	switch d.Status {
	case "first":
		return "1st"
	case "exclusive":
		return "Exclusive"
	}
	return ""
}

func discoveryTip(d *hopper.Discovery) string {
	if discoveryBadge(d, time.Now()) == "" {
		return ""
	}
	const layout = "2 Jan 2006 15:04:05 UTC"
	coverage := fmt.Sprintf("Checked through %s across %s (%s)", d.CheckedAt.UTC().Format(layout), strings.Join(d.Sources, ", "), d.Scope)
	if d.Status == "exclusive" {
		return "No matching public accusation in the monitored feeds. " + coverage
	}
	var tip strings.Builder
	fmt.Fprintf(&tip, "Independently detected %s, at least %s before %s. %s",
		d.DetectedAt.UTC().Format(layout), time.Duration(d.LeadSeconds)*time.Second, d.Source, coverage)
	for i := range d.Disputes {
		dispute := &d.Disputes[i]
		switch dispute.Reason {
		case "reported_before_verified_absence":
			fmt.Fprintf(&tip, ". %s reported %s, though the claim was absent at %s",
				dispute.Source, dispute.Timing.ReportedAt.UTC().Format(layout), dispute.Timing.LastAbsentAt.UTC().Format(layout))
		case "reported_after_observation":
			fmt.Fprintf(&tip, ". %s reported %s, though the claim was already visible at %s",
				dispute.Source, dispute.Timing.ReportedAt.UTC().Format(layout), dispute.Timing.ObservedAt.UTC().Format(layout))
		default:
			continue
		}
	}
	return tip.String()
}

func fileDiscovery(ctx context.Context, sha string, res *storedResult, class string) *hopper.Discovery {
	row := feedRow{
		Classification: class, Feed: res.Feed, AnalyzedAt: res.CreatedAt, ModTime: res.ModTime,
		DualUse: res.Label == hopper.ReviewDualUse, ReviewedGood: res.Label == hopper.ReviewGood && res.Reviewed != nil,
	}
	if sec := res.Registry.PublishedAt; sec > 0 {
		row.Published = time.Unix(int64(sec), 0).UTC()
	}
	if !discoveryEligible(&row) {
		return nil
	}
	return liveDiscovery(ctx, []string{sha})[sha]
}

func disableDiscoveryCaching(w http.ResponseWriter) {
	if discoveryEnabled {
		w.Header().Set("Cache-Control", "no-store")
	}
}

func showFileDiscovery(ctx context.Context, w http.ResponseWriter, sha string, res *storedResult, data *resultData) {
	d := fileDiscovery(ctx, sha, res, data.RiskLevel)
	data.DiscoveryBadge = discoveryBadge(d, time.Now())
	data.FirstSeenTip = discoveryTip(d)
	if data.DiscoveryBadge != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}
