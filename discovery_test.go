package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
)

func testDiscovery(status string) *hopper.Discovery {
	now := time.Now()
	return &hopper.Discovery{
		Status: status, Scope: "pkg:npm", Sources: []string{"pilot"},
		DetectedAt: now.Add(-3 * time.Hour), CheckedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
}

func TestDiscoveryRenderedFromLiveEvidence(t *testing.T) {
	requests := 0
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/v1/discovery" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var req hopper.DiscoveryHashes
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.SHA256) != 2 {
			t.Errorf("expected a batched request, got %v, %v", req, err)
		}
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]*hopper.Discovery{
			testSHAHero: testDiscovery("exclusive"), testSHABare: testDiscovery("first"),
		}); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	oldAPI, oldClient, enabled := hopperAPIAddr, hopperClient, discoveryEnabled
	// A bare host:port, as production configures it.
	hopperAPIAddr, hopperClient, discoveryEnabled = strings.TrimPrefix(srv.URL, "http://"), srv.Client(), true
	t.Cleanup(func() { hopperAPIAddr, hopperClient, discoveryEnabled = oldAPI, oldClient, enabled })
	snap := cachedFeedSnapshot{Rows: []cachedFeedSample{
		{SHA256: testSHAHero, Classification: "hostile"},
		{SHA256: testSHABare, Classification: "hostile"},
	}}
	rows := feedRowsWithDiscovery(t.Context(), snap)
	if requests != 1 || rows[0].DiscoveryBadge() != "Exclusive" || !rows[0].FirstSeenHere() || !rows[1].FirstSeenHere() {
		t.Fatalf("wrong badge decisions on %d requests: %+v", requests, rows)
	}
	fail = true
	rows = feedRowsWithDiscovery(t.Context(), snap)
	if rows[0].DiscoveryBadge() != "" || rows[1].DiscoveryBadge() != "" {
		t.Fatal("failure must suppress both badges")
	}
}

func TestDiscoveryExpiryAndEligibility(t *testing.T) {
	r := feedRow{Classification: "hostile", Discovery: testDiscovery("first")}
	if !r.FirstSeenHere() {
		t.Fatal("expected verified first")
	}
	r.Feed = "bazaar"
	if r.DiscoveryBadge() != "" {
		t.Fatal("corpus artifact inherited a badge")
	}
	r.Feed = ""
	r.Discovery.ExpiresAt = time.Now().Add(-time.Second)
	if r.DiscoveryBadge() != "" {
		t.Fatal("expired discovery badge")
	}
}

func TestInitialDetectionRowLatency(t *testing.T) {
	pub := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	det := pub.Add(3*time.Minute + 12*time.Second)
	res := &storedResult{
		CreatedAt: pub.Add(2 * time.Minute),
		Registry:  registryInfo{PublishedAt: float64(pub.Unix())},
	}
	row, ok := initialDetectionRow(det, res)
	if !ok || row.Label != "Initial detection" || row.Value != "22 Dec 2026 10:03 UTC" || row.Title != "Flagged 3m 12s after publication" {
		t.Fatalf("publication latency = %+v, %v", row, ok)
	}
	res.Registry.PublishedAt = 0
	row, ok = initialDetectionRow(det, res)
	if !ok || row.Title != "Flagged 1m 12s after ingestion" {
		t.Fatalf("ingestion latency = %+v, %v", row, ok)
	}
}
