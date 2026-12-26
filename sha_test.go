package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

const shaRouteTestSHA = "dd46efaa38534ef67370ac3ebc6151e4cf475fdb4bb68f8e2003b432d11d92c2"

func TestAnswerFor(t *testing.T) {
	ptr := func(s string) *string { return &s }
	level := func(n int) *int { return &n }
	analyzed := func(fires *int) *hopper.LookupRecord {
		return &hopper.LookupRecord{
			SHA256:        ptr(shaRouteTestSHA),
			PURL:          ptr("pkg:npm/left-pad@1.3.0"),
			FiresAt:       fires,
			EngineVersion: ptr("2.8.0"),
			AnalyzedAt:    ptr("2026-08-01T00:00:00Z"),
			State:         hopper.StateAnalyzed,
			Findings:      []hopper.LookupFinding{{ID: "objectives/execution/shell/bash", Crit: 5}},
		}
	}
	tests := []struct {
		name     string
		rec      *hopper.LookupRecord
		err      error
		budget   int
		status   string
		severity string
		cause    string
	}{
		{"nothing known", nil, hopper.ErrNotFound, 25, "unanalyzed", "unknown", ""},
		{"store unreachable", nil, errors.New("dial tcp: refused"), 25, "unavailable", "unknown", "unreachable"},
		{"held but not judged", &hopper.LookupRecord{SHA256: ptr(shaRouteTestSHA), State: hopper.StatePending, Findings: []hopper.LookupFinding{}}, nil, 25, "unanalyzed", "unknown", ""},
		{"no level applies", analyzed(nil), nil, 25, "unanalyzed", "unknown", ""},
		{"never fires", analyzed(level(-1)), nil, 25, "analyzed", "benign", ""},
		{"within budget", analyzed(level(10)), nil, 25, "analyzed", "hostile", ""},
		{"at budget", analyzed(level(25)), nil, 25, "analyzed", "hostile", ""},
		{"past a strict budget", analyzed(level(10)), nil, 5, "analyzed", "suspicious", ""},
		{"at the suspicious ceiling", analyzed(level(800)), nil, 25, "analyzed", "suspicious", ""},
		// Where scan places a verdict a benign read cleared from L0: just past
		// its band, so it must read benign here too, not suspicious.
		{"just past the suspicious ceiling", analyzed(level(801)), nil, 25, "analyzed", "benign", ""},
		{"the old fixed ceiling", analyzed(level(3000)), nil, 25, "analyzed", "benign", ""},
		{"past the suspicious ceiling", analyzed(level(5000)), nil, 25, "analyzed", "benign", ""},
		// The ceiling scales with the budget, as scan's does with -l.
		{"past a strict budget's ceiling", analyzed(level(501)), nil, 10, "analyzed", "benign", ""},
		{"within a loose budget's ceiling", analyzed(level(3200)), nil, 100, "analyzed", "suspicious", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := answerAtPolicy(shaRouteTestSHA, tt.rec, tt.err, store.Opinion{}, fprSelection{value: tt.budget})
			if a.Status != tt.status || a.Severity != tt.severity || a.Cause != tt.cause {
				t.Errorf("got status=%q severity=%q cause=%q, want %q %q %q", a.Status, a.Severity, a.Cause, tt.status, tt.severity, tt.cause)
			}
			if a.SHA256 != shaRouteTestSHA {
				t.Errorf("sha256 = %q, want %q", a.SHA256, shaRouteTestSHA)
			}
			if a.Findings == nil {
				t.Error("findings is nil; the contract is an empty array")
			}
			if a.Status != "analyzed" && (a.FiresAt != nil || a.EngineVersion != "" || len(a.Findings) != 0) {
				t.Errorf("a %s answer carries a verdict: %+v", a.Status, a)
			}
		})
	}
}

func TestParseFPRSelection(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want int
		ok   bool
	}{
		{"", 3000, true},
		{"level=5", 3000, true},
		{"level=4", 1500, true},
		{"level=9", 5000, true},
		{"level=0", 94, true},
		{"fpr=0", 0, true},
		{"false_positive_budget=32767", 32767, true},
		{"fpr=32768", 0, false},
		{"fpr=", 0, false},
		{"fpr=+1", 0, false},
		{"fpr=2.5", 0, false},
		{"level=10", 0, false},
		{"level=4&fpr=0", 0, false},
		{"fpr=1&fpr=1", 0, false},
	} {
		query, err := url.ParseQuery(tt.raw)
		if err != nil {
			t.Fatal(err)
		}
		selection, ok := parseFPRSelection(query)
		if got := selection.budget(3000, 5000); ok != tt.ok || ok && got != tt.want {
			t.Errorf("policy %q = %d, %v; want %d, %v", tt.raw, got, ok, tt.want, tt.ok)
		}
	}
}

func TestSHAAnswerUsesStoredFPRAndKeepsWeakSightingSuspicious(t *testing.T) {
	atom := store.Opinion{Summary: json.RawMessage(`{"default_fpr":3000}`)}
	rec := &hopper.LookupRecord{FiresAt: new(2500), State: hopper.StateAnalyzed}
	for _, tt := range []struct {
		preset int
		want   string
	}{
		{4, "suspicious"}, {5, "hostile"},
	} {
		got := answerAtPolicy(shaRouteTestSHA, rec, nil, atom, fprSelection{value: tt.preset, preset: true})
		if got.Severity != tt.want || got.Cutoff == nil || *got.Cutoff != 3000 ||
			got.Likelihood == nil || *got.Likelihood != 0.83 {
			t.Fatalf("level %d got %+v", tt.preset, got)
		}
	}
	rec.FiresAt, rec.OwnFiresAt = new(100), new(-1)
	rec.Findings = []hopper.LookupFinding{{ID: "intel/feed/malicious", Crit: 4}}
	got := answerAtPolicy(shaRouteTestSHA, rec, nil, atom, fprSelection{value: 10000})
	if got.Severity != "suspicious" || got.FiresAt == nil || *got.FiresAt != -1 ||
		!got.UncorroboratedSighting {
		t.Fatalf("lone sighting got %+v", got)
	}
}

// With no hopper connected, a non-browser is told "unavailable" in a 200,
// never an HTML error page it cannot read.
func TestSHARouteAnswersScriptsWithJSON(t *testing.T) {
	mux := newMux()
	for _, path := range []string{"/" + shaRouteTestSHA, "/" + strings.ToUpper(shaRouteTestSHA)} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		req.Header.Set("Accept", "*/*")
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rr.Code)
		}
		if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		if v := rr.Header().Get("Vary"); v != "Accept" {
			t.Errorf("Vary = %q, want Accept", v)
		}
		var got map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("body is not JSON: %v: %s", err, rr.Body)
		}
		if got["status"] != "unavailable" || got["sha256"] != shaRouteTestSHA || got["severity"] != "unknown" {
			t.Errorf("body = %s", rr.Body)
		}
		if findings, ok := got["findings"].([]any); !ok || len(findings) != 0 {
			t.Errorf("findings = %v, want []", got["findings"])
		}
	}
}

func TestSHARouteRefusesABadBudget(t *testing.T) {
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/"+shaRouteTestSHA+"?false_positive_budget=65536", http.NoBody))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"code":"invalid_false_positive_budget"`) {
		t.Errorf("body = %s", rr.Body)
	}
}

// A browser at /{sha256} gets the same HTML the detail page serves; with no
// hopper connected that is the error page, not JSON.
func TestSHARouteServesBrowsersHTML(t *testing.T) {
	errorTemplate = parseForTest(t, "error.html")
	t.Cleanup(func() { errorTemplate = nil })
	prev := cache
	cache = openNullCache[storedResult]("result cache")
	t.Cleanup(func() { cache = prev })

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/"+shaRouteTestSHA, http.NoBody)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	newMux().ServeHTTP(rr, req)
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
}

// A single segment that is not a digest is still an ecosystem: the firehose
// filtered to it. A word that names none is not found.
func TestSHARouteLeavesEcosystemsAlone(t *testing.T) {
	errorTemplate = parseForTest(t, "error.html")
	t.Cleanup(func() { errorTemplate = nil })
	for _, tt := range []struct {
		path     string
		code     int
		location string
	}{
		{"/npm", http.StatusMovedPermanently, "/firehose?eco=javascript"},
		{"/npm/?criticality=hostile", http.StatusMovedPermanently, "/firehose?criticality=hostile&eco=javascript"},
		{"/openvsx/", http.StatusMovedPermanently, "/firehose?eco=vscode"},
		{"/wp-login.php", http.StatusNotFound, ""},
		{"/.env", http.StatusNotFound, ""},
		{"/wp-admin/setup-config.php", http.StatusNotFound, ""},
	} {
		rr := httptest.NewRecorder()
		newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tt.path, http.NoBody))
		if rr.Code != tt.code || rr.Header().Get("Location") != tt.location {
			t.Errorf("GET %s = %d %q, want %d %q", tt.path, rr.Code, rr.Header().Get("Location"), tt.code, tt.location)
		}
	}
}

// Old /file/{sha256} page links land on /{sha256}, query intact.
func TestLegacyFileRouteRedirects(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/file/" + shaRouteTestSHA, "/" + shaRouteTestSHA},
		{"/file/" + strings.ToUpper(shaRouteTestSHA) + "?refresh=1", "/" + shaRouteTestSHA + "?refresh=1"},
	}
	for _, tt := range tests {
		rr := httptest.NewRecorder()
		newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tt.path, http.NoBody))
		if rr.Code != http.StatusMovedPermanently || rr.Header().Get("Location") != tt.want {
			t.Errorf("GET %s = %d %q, want 301 %q", tt.path, rr.Code, rr.Header().Get("Location"), tt.want)
		}
	}
}

// suspiciousCeiling is scan's suspicious_ceiling: 32x the hostile cutoff,
// never under L500, never past the grid. The table is scan's own
// (model/tests.rs suspicious_ceiling_scales_with_the_hostile_level).
func TestSuspiciousCeilingMatchesScan(t *testing.T) {
	for _, tt := range []struct{ budget, want int }{
		{0, 500},
		{1, 500},
		{5, 500},
		{10, 500},
		{25, 800},
		{70, 2240},
		{100, 3200},
		{250, 8000},
		{1000, 25000},
	} {
		if got := suspiciousCeiling(tt.budget); got != tt.want {
			t.Errorf("suspiciousCeiling(%d) = %d, want %d", tt.budget, got, tt.want)
		}
	}
}

func TestAnswerForReviewed(t *testing.T) {
	reason := "Cleared by review: not malicious."
	review := &hopper.LookupReview{Label: hopper.ReviewGood, Source: "triage"}
	rec := &hopper.LookupRecord{FiresAt: new(-1), OwnFiresAt: new(25), Reason: &reason, State: hopper.StateAnalyzed, Reviewed: review}
	a := answerAtPolicy(shaRouteTestSHA, rec, nil, store.Opinion{}, fprSelection{value: 25})
	if a.Severity != "benign" || a.Reviewed != review || a.Reason != reason {
		t.Errorf("got severity=%q reviewed=%+v reason=%q, want benign, hopper's review and its reason", a.Severity, a.Reviewed, a.Reason)
	}
	b, err := json.Marshal(answerAtPolicy(shaRouteTestSHA, &hopper.LookupRecord{FiresAt: new(25), State: hopper.StateAnalyzed}, nil, store.Opinion{}, fprSelection{value: 25}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "reviewed") {
		t.Errorf("an unreviewed answer names a review: %s", b)
	}
}

func TestSHARouteReadsFPRPolicyFromHopper(t *testing.T) {
	w := newTestStore(t)
	const report = `{"mol":"H"}`
	// At a cutoff of 3000 and a firing level of 1000, the likelihood rounds
	// from 12000 / 13000 to 92%. Changing the request budget only changes severity.
	const wantLikelihood = 0.92
	sha := hexDigest("policy fixture")
	files := []map[string]any{{
		"sha256": sha, "size": 7, "type": "text", "report": sumOf(report),
		"verdict": map[string]any{"outcome": "ok", "class": "suspicious", "fires_at": 1000, "by": "ml"},
		"ml":      map[string]any{"outcome": "ok", "class": "suspicious", "fires_at": 1000, "prob": 0.9},
	}}
	body := bytes.Replace(resultBody(t, files, []string{report}), []byte(`"level":25`),
		[]byte(`"cutoff":3000`), 1)
	writeResultBody(t, w, body)
	for _, tc := range []struct {
		query    string
		severity string
	}{
		{"", "hostile"},
		{"?fpr=100", "suspicious"},
		{"?fpr=0", "benign"},
	} {
		rr := httptest.NewRecorder()
		newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/"+sha+tc.query, http.NoBody))
		var answer lookupAnswer
		if err := json.Unmarshal(rr.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		if rr.Code != http.StatusOK || answer.Cutoff == nil || *answer.Cutoff != 3000 ||
			answer.Likelihood == nil || *answer.Likelihood != wantLikelihood || answer.Severity != tc.severity {
			t.Errorf("GET %s got %d %s", tc.query, rr.Code, rr.Body.String())
		}
	}
}

func TestLookupPreservesAssignedClassAcrossFPRs(t *testing.T) {
	level := 100
	atom := store.Opinion{
		Class: "suspicious", FiresAt: &level,
		Summary: json.RawMessage(`{"by":"floor","default_fpr":3000}`),
	}
	rec := &hopper.LookupRecord{State: hopper.StateAnalyzed, FiresAt: &level}
	for _, budget := range []int{0, 3000, 32767} {
		a := answerAtPolicy("test", rec, nil, atom, fprSelection{value: budget})
		if a.Severity != "suspicious" {
			t.Fatalf("FPR %d yields %+v, want assigned suspicious", budget, a)
		}
	}
	if got := catalogClass(atom, atom.FiresAt); got != 1 {
		t.Fatalf("catalog decision = %d, want suspicious", got)
	}
	rec.FiresAt = new(0)
	if got := answerAtPolicy("test", rec, nil, atom, fprSelection{value: 0}).Severity; got != "hostile" {
		t.Fatalf("tightened evidence = %s, want hostile", got)
	}
}
