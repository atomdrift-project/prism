package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHashReferenceLookupAndCoverage(t *testing.T) {
	sha := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/lookup":
			if r.URL.Query().Get("sha256") != sha {
				t.Errorf("digest query = %q", r.URL.RawQuery)
				http.Error(w, "missing digest", http.StatusBadRequest)
				return
			}
			if err := json.NewEncoder(w).Encode(map[string]any{
				"sha256": sha, "state": "reference", "severity": "benign", "verdict_source": "nsrl",
				"evidence": []any{
					map[string]any{"source": "nsrl", "reference": map[string]any{"dataset": "Modern", "release": "2026.12.1"}},
					map[string]any{"source": "private-vendor", "note": "private text", "claim": "vulnerable"},
				},
			}); err != nil {
				t.Error(err)
			}
		case "/v1/stats/hashes":
			if err := json.NewEncoder(w).Encode(map[string]int64{"total": 123, "as_of": 1760000000000}); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected endpoint: %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	oldAddr, oldClient, oldStats := hopperAPIAddr, hopperClient, hashStatsLatest.Load()
	t.Cleanup(func() {
		hopperAPIAddr, hopperClient = oldAddr, oldClient
		hashStatsLatest.Store(oldStats)
	})
	hopperAPIAddr, hopperClient = server.URL, server.Client()
	details, err := hashReferenceLookup(t.Context(), sha)
	if err != nil {
		t.Fatal(err)
	}
	if details.VerdictSource != "nsrl" || len(details.Evidence) != 2 || details.Evidence[0].Reference.Release != "2026.12.1" {
		t.Fatalf("reference response = %+v", details)
	}
	if e := details.Evidence[1]; e.Source != "" || e.Note != "" || e.Claim != "vulnerable" {
		t.Fatalf("public sighting = %+v", e)
	}
	refreshHashStats(t.Context())
	count, ok := displayedIndexStats()
	if !ok || count.Total != 123 || count.GeneratedAt.UnixMilli() != 1760000000000 {
		t.Fatalf("hash count = %+v, %v", count, ok)
	}
}
