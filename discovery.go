package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
)

var discoveryEnabled = os.Getenv("PRISM_DISCOVERY") != "0"

// discoveryTimeout bounds how long a page waits for its badges. Hopper gives up
// on the same read after five seconds, so a longer wait is for a stalled host.
const discoveryTimeout = 5 * time.Second

// liveDiscovery asks hopper for the current award of each hash. A failed read
// awards nothing, and is logged and counted: a page without badges looks the
// same as one where nothing was seen here first.
func liveDiscovery(ctx context.Context, hashes []string) map[string]*hopper.Discovery {
	if !discoveryEnabled || len(hashes) == 0 || hopperClient == nil || hopperAPIAddr == "" {
		return nil
	}
	start := time.Now()
	results, err := fetchDiscovery(ctx, hashes)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			recordDep(ctx, "hopper-api", "discovery", "error", start)
			logger.WarnContext(ctx, "discovery read failed; showing no first-seen badges",
				"error", err, "hashes", len(hashes), "hopper_api_addr", hopperAPIAddr,
				"duration_ms", time.Since(start).Milliseconds())
		}
		return nil
	}
	recordDep(ctx, "hopper-api", "discovery", "ok", start)
	return results
}

func fetchDiscovery(ctx context.Context, hashes []string) (map[string]*hopper.Discovery, error) {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	body, err := json.Marshal(hopper.DiscoveryHashes{SHA256: hashes})
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, backendURL(hopperAPIAddr, "/v1/discovery"), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorizeHopper(req)
	resp, err := hopperClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hopper request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // response body cleanup
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hopper answered %s", resp.Status)
	}
	var results map[string]*hopper.Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&results); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return results, nil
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
	if discoveryEnabled && hopperClient != nil && hopperAPIAddr != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}

// mergeReleaseDiscovery rolls up per-artifact discovery awards across a folded
// multi-artifact release. Any beaten artifact suppresses the release badge;
// otherwise the conservative combination of verified artifacts stands so a
// later manual upload of a sibling wheel does not erase an earlier catch.
func mergeReleaseDiscovery(group []feedRow) *hopper.Discovery {
	now := time.Now()
	var merged *hopper.Discovery
	for i := range group {
		d := group[i].Discovery
		if d != nil && d.Status == "beaten" {
			return nil
		}
		if group[i].DiscoveryBadge() == "" || d == nil {
			continue
		}
		if merged == nil {
			cp := *d
			cp.Sources = append([]string(nil), d.Sources...)
			merged = &cp
			continue
		}
		if !d.DetectedAt.IsZero() && (merged.DetectedAt.IsZero() || d.DetectedAt.Before(merged.DetectedAt)) {
			merged.DetectedAt = d.DetectedAt
		}
		if d.CheckedAt.Before(merged.CheckedAt) {
			merged.CheckedAt = d.CheckedAt
		}
		if d.ExpiresAt.Before(merged.ExpiresAt) {
			merged.ExpiresAt = d.ExpiresAt
		}
		if d.Status == "first" {
			if merged.Status != "first" || d.LeadSeconds < merged.LeadSeconds {
				merged.Status = "first"
				merged.LeadSeconds = d.LeadSeconds
				merged.Source = d.Source
				merged.Evidence = d.Evidence
			}
		}
	}
	if merged == nil || discoveryBadge(merged, now) == "" {
		return nil
	}
	return merged
}

// provenanceTime is how every UTC time in the Provenance group is written.
const provenanceTime = "2 Jan 2006 15:04 UTC"

// initialDetectionRow builds the "Initial detection" provenance row for a
// hostile or bad sample, with a mouseover showing the latency from publication
// time (or initial ingestion time when publication time is unknown).
func initialDetectionRow(detected time.Time, res *storedResult) (ProvenanceRow, bool) {
	if detected.IsZero() || res == nil {
		return ProvenanceRow{}, false
	}
	var tip string
	if res.Registry.PublishedAt > 0 {
		published := time.Unix(int64(res.Registry.PublishedAt), 0).UTC()
		if !detected.Before(published) {
			tip = fmt.Sprintf("Flagged %s after publication", formatLatency(detected.Sub(published)))
		}
	}
	if tip == "" && !res.CreatedAt.IsZero() && !detected.Before(res.CreatedAt) {
		tip = fmt.Sprintf("Flagged %s after ingestion", formatLatency(detected.Sub(res.CreatedAt)))
	}
	return ProvenanceRow{
		Label: "Initial detection",
		Value: detected.UTC().Format(provenanceTime),
		Title: tip,
	}, true
}

func formatLatency(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	if d < time.Hour {
		m := int(d / time.Minute)
		s := int((d % time.Minute) / time.Second)
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm %ds", m, s)
	}
	if d < 24*time.Hour {
		h := int(d / time.Hour)
		m := int((d % time.Hour) / time.Minute)
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh %dm", h, m)
	}
	days := int(d / (24 * time.Hour))
	h := int((d % (24 * time.Hour)) / time.Hour)
	if h == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd %dh", days, h)
}

func showFileDiscovery(ctx context.Context, w http.ResponseWriter, sha string, res *storedResult, data *resultData) {
	d := fileDiscovery(ctx, sha, res, data.RiskLevel)
	data.DiscoveryBadge = discoveryBadge(d, time.Now())
	data.FirstSeenTip = discoveryTip(d)
	if d != nil && !d.DetectedAt.IsZero() {
		if row, ok := initialDetectionRow(d.DetectedAt, res); ok {
			upsertProvenanceRow(data.Provenance, "Provenance", row)
			upsertProvenanceRow(data.ShortProv, "Provenance", row)
		}
	}
	if data.DiscoveryBadge != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}

func upsertProvenanceRow(groups []ProvenanceGroup, title string, row ProvenanceRow) {
	for i := range groups {
		if groups[i].Title != title {
			continue
		}
		for j := range groups[i].Rows {
			if groups[i].Rows[j].Label == row.Label {
				groups[i].Rows[j] = row
				return
			}
		}
		groups[i].Rows = append(groups[i].Rows, row)
		return
	}
}
