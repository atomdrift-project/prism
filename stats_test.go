package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCommaInt(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0"},
		{7, "7"},
		{42, "42"},
		{999, "999"},
		{1000, "1,000"},
		{12400, "12,400"},
		{999999, "999,999"},
		{2847213, "2,847,213"},
		{1000000, "1,000,000"},
		{-1234, "-1,234"},
		{-1000000, "-1,000,000"},
	}
	for _, tc := range cases {
		if got := commaInt(tc.in); got != tc.want {
			t.Errorf("commaInt(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestRoundedCount pins the masthead figure: whole millions, rounded down so
// it never claims more than was counted, and exact below a million.
func TestRoundedCount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   int64
		want string
	}{
		{0, "0"},
		{999_999, "999,999"},
		{1_000_000, "1 million"},
		{312_999_999, "312 million"},
		{1_312_400_000, "1,312 million"},
	} {
		if got := roundedCount(tc.in); got != tc.want {
			t.Errorf("roundedCount(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHandleStatsCold verifies that before the poller has published a snapshot
// the endpoint responds fast with {"ready":false} and the JSON + no-store
// headers — never a hang or a 5xx — so a polling client just keeps trying.
func TestHandleStatsCold(t *testing.T) {
	old := statsLatest.Load()
	statsLatest.Store(nil)
	t.Cleanup(func() { statsLatest.Store(old) })

	rec := httptest.NewRecorder()
	handleStats(rec, httptest.NewRequest(http.MethodGet, "/_/stats", http.NoBody))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not valid JSON: %v (%q)", err, rec.Body.String())
	}
	if ready, ok := body["ready"].(bool); !ok || ready {
		t.Errorf("expected ready=false, got %v", body)
	}
	if _, hasTotal := body["total"]; hasTotal {
		t.Errorf("cold response should not carry a total, got %v", body)
	}
}

// TestHandleStatsWarm verifies the JSON shape once the poller has published an
// exact snapshot: the total exactly as counted, and as_of in unix millis. The
// total is served verbatim — there is no rate and nothing is projected onto it.
func TestHandleStatsWarm(t *testing.T) {
	old := statsLatest.Load()
	statsLatest.Store(&indexStats{
		GeneratedAt: time.Now().UTC(),
		Total:       2847213,
	})
	t.Cleanup(func() { statsLatest.Store(old) })

	rec := httptest.NewRecorder()
	handleStats(rec, httptest.NewRequest(http.MethodGet, "/_/stats", http.NoBody))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not valid JSON: %v (%q)", err, rec.Body.String())
	}
	if got, ok := body["total"].(float64); !ok || int64(got) != 2847213 {
		t.Errorf("total = %v, want 2847213", body["total"])
	}
	if _, hasRate := body["rate_per_min"]; hasRate {
		t.Errorf("response should not carry a rate, got %v", body)
	}
	gotAsOf, ok := body["as_of"].(float64)
	if !ok {
		t.Fatalf("as_of missing: %v", body)
	}
	if drift := time.Since(time.UnixMilli(int64(gotAsOf))); drift > 2*time.Second || drift < -2*time.Second {
		t.Errorf("as_of drift = %s, want ~now", drift)
	}
}

// TestHandleStatsDoesNotProject pins the contract that replaced the old
// between-poll projection: however stale the snapshot is, /_/stats returns the
// counted total unchanged. The masthead rounds it down to whole millions; the
// server never invents digits.
func TestHandleStatsDoesNotProject(t *testing.T) {
	old := statsLatest.Load()
	statsLatest.Store(&indexStats{
		GeneratedAt: time.Now().UTC().Add(-3 * statsPollInterval),
		Total:       100000,
	})
	t.Cleanup(func() { statsLatest.Store(old) })

	rec := httptest.NewRecorder()
	handleStats(rec, httptest.NewRequest(http.MethodGet, "/_/stats", http.NoBody))

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not valid JSON: %v", err)
	}
	got, ok := body["total"].(float64)
	if !ok {
		t.Fatalf("total missing: %v", body)
	}
	if int64(got) != 100000 {
		t.Errorf("total = %v, want 100000 (stale snapshot served verbatim)", got)
	}
	asOf, ok := body["as_of"].(float64)
	if !ok {
		t.Fatalf("as_of missing: %v", body)
	}
	// as_of must report when the count was taken, not when it was served, so a
	// client (or /_/metrik) can tell a fresh number from a stuck poller.
	if age := time.Since(time.UnixMilli(int64(asOf))); age < 2*statsPollInterval {
		t.Errorf("as_of age = %s, want the snapshot's own age (~%s)", age, 3*statsPollInterval)
	}
}

// TestUploadTemplateRendersCounter renders the masthead with a populated Stats
// snapshot and asserts the counter's server-rendered value and the data-*
// attributes the client seeds from are present and correct.
func TestUploadTemplateRendersCounter(t *testing.T) {
	tmpl := uploadTemplateForTest(t)
	var buf bytes.Buffer
	data := feedPageData{
		HasHopper:    true,
		SelectedCrit: ">=1",
		Stats: &indexStats{
			GeneratedAt: time.Unix(1_700_000_000, 0).UTC(),
			Total:       2847213,
		},
	}
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`id="index-counter"`,
		`data-total="2847213"`, // published total, for the client's first paint
		`2 million`,            // rounded down to whole millions
		"Hashes indexed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered masthead is missing %q", want)
		}
	}
}

// TestStatsResumeFromWatermark checks that a restart serves the saved total at
// once instead of waiting on a full table count: with hopper unreachable the
// delta read fails, and the counter still shows the watermark it resumed from.
func TestStatsResumeFromWatermark(t *testing.T) {
	oldStats, oldCache, oldStore := statsLatest.Load(), statsCache, hopperStore.Load()
	t.Cleanup(func() {
		statsLatest.Store(oldStats)
		statsCache = oldCache
		hopperStore.Store(oldStore)
	})
	statsLatest.Store(nil)
	hopperStore.Store(nil)
	statsCache = openNullCache[indexWatermark]("test stats cache")

	ctx, cancel := context.WithCancel(t.Context())
	counted := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	publishStats(ctx, &indexStats{GeneratedAt: counted, Total: 122_100_000, maxID: 130_000_000})
	statsLatest.Store(nil) // a fresh process: nothing published yet

	cancel() // the loop resumes, fails its delta read, and returns at once
	statsPollLoop(ctx)

	got, ok := cachedIndexStats()
	if !ok {
		t.Fatal("no snapshot after resuming from a saved watermark")
	}
	if got.Total != 122_100_000 || got.maxID != 130_000_000 || !got.GeneratedAt.Equal(counted) {
		t.Errorf("resumed %+v, want total 122100000, maxID 130000000, counted %v", got, counted)
	}
}
