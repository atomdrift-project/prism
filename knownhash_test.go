package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestKnownHashMinimalResponses(t *testing.T) {
	const artifactURL = "https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/bsd"
	sha := shaRouteTestSHA
	fixture := fmt.Sprintf(`{
		"sha256": %q, "state": "reference", "severity": "benign", "verdict_source": "nsrl",
		"evidence": [
			{"source":"nsrl","reference":{"dataset":"modern","release":"2026.12.1","identities":[
				{"file_name":"example.dll","product":"Example Suite","product_version":"4","language":"English"},
				{"file_name":"alternate.dll"}]}},
			{"source":"openbsd","reference":{"dataset":"release-8.0","release":"8.0","identities":[
				{"file_name":"bsd","architecture":"amd64","download_url":%q}]}}
		]
	}`, sha, artifactURL)
	hopper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/lookup" || r.URL.Query().Get("sha256") != sha {
			t.Errorf("unexpected Hopper lookup: %s", r.URL)
			http.NotFound(w, r)
			return
		}
		if _, err := io.WriteString(w, fixture); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(hopper.Close)
	oldAddr, oldClient := hopperAPIAddr, hopperClient
	hopperAPIAddr, hopperClient = hopper.URL, hopper.Client()
	t.Cleanup(func() { hopperAPIAddr, hopperClient = oldAddr, oldClient })

	readJSON := func(t *testing.T) (lookupAnswer, string) {
		t.Helper()
		response := httptest.NewRecorder()
		newMux().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/"+sha, http.NoBody))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("lookup status %d, headers %v", response.Code, response.Header())
		}
		var answer lookupAnswer
		body := response.Body.String()
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatalf("lookup body %q: %v", body, err)
		}
		return answer, body
	}
	t.Run("catalog-only JSON", func(t *testing.T) {
		answer, body := readJSON(t)
		if answer.SHA256 != sha || answer.Status != "analyzed" || answer.Severity != "benign" || answer.VerdictSource != "nsrl" {
			t.Fatalf("catalog lookup = %s", body)
		}
		if answer.FiresAt != nil || answer.Likelihood != nil || answer.EngineVersion != "" || answer.AnalyzedAt != "" {
			t.Fatalf("catalog lookup carries scan measurements: %s", body)
		}
		if len(answer.Evidence) != 2 || answer.Evidence[0].Reference == nil || answer.Evidence[1].Reference == nil {
			t.Fatalf("missing catalog evidence: %s", body)
		}
		if nsrl := answer.Evidence[0].Reference; !nsrl.Truncated || len(nsrl.Identities) != 1 ||
			nsrl.Identities[0].FileName != "example.dll" || strings.Contains(body, "language") {
			t.Fatalf("NSRL identity projection: %s", body)
		}
		if openbsd := answer.Evidence[1].Reference; len(openbsd.Identities) != 1 ||
			openbsd.Identities[0].Architecture != "amd64" || openbsd.Identities[0].DownloadURL != artifactURL {
			t.Fatalf("OpenBSD identity projection: %s", body)
		}
	})
	t.Run("browser and local precedence", func(t *testing.T) {
		writer := newTestStore(t)
		oldCache, oldTemplate := cache, errorTemplate
		cache = openNullCache[storedResult]("known hash test")
		errorTemplate = parseForTest(t, "error.html")
		t.Cleanup(func() { cache, errorTemplate = oldCache, oldTemplate })

		request := httptest.NewRequest(http.MethodGet, "/"+sha, http.NoBody)
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		newMux().ServeHTTP(response, request)
		html := response.Body.String()
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(html, "Catalog match · benign") || !strings.Contains(html, "example.dll") ||
			!strings.Contains(html, artifactURL) || !strings.Contains(html, "amd64") || strings.Contains(html, "alternate.dll") {
			t.Fatalf("catalog page status %d, body %s", response.Code, html)
		}

		_, err := writer.AddSightings(t.Context(), []store.Sighting{
			{Subject: sha, Source: "fixture", Claim: "malicious", Basis: "reviewed"},
		})
		if err != nil {
			t.Fatal(err)
		}
		answer, body := readJSON(t)
		if answer.Status != "analyzed" || answer.Severity != "hostile" || answer.VerdictSource != "" ||
			answer.FiresAt == nil || len(answer.Evidence) == 0 {
			t.Fatalf("catalog evidence displaced a reviewed local sighting: %s", body)
		}
	})
}
