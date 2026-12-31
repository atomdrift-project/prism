package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// GET /{sha256} is a file's address. A browser gets the detail page that
// /file/{sha256} serves; anything else gets the record beamline's
// /v1/lookup?sha256= answers with, in the same shape, so a script can ask
// `curl https://sha256.is/<digest>` and branch on one field.

// lookupTimeout bounds the hopper read behind a JSON answer. The record is an
// indexed read; a caller waiting longer than this is better told
// "unavailable" and left to retry.
const lookupTimeout = 5 * time.Second

// lookupAnswer is one artifact as beamline's /v1/lookup reports it. Fields
// with nothing to say are omitted; findings is always present.
type lookupAnswer struct {
	FiresAt    *int     `json:"fires_at,omitempty"`
	Cutoff     *int     `json:"cutoff,omitempty"`
	Likelihood *float64 `json:"likelihood,omitempty"`
	// Reviewed is the review that settled the verdict, as hopper reports it;
	// omitted when none did.
	Reviewed          *hopper.LookupReview `json:"reviewed,omitempty"`
	Status            string               `json:"status"`
	PURL              string               `json:"purl,omitempty"`
	SHA256            string               `json:"sha256,omitempty"`
	Severity          string               `json:"severity"`
	Reason            string               `json:"reason,omitempty"`
	Cause             string               `json:"cause,omitempty"`
	EngineVersion     string               `json:"engine_version,omitempty"`
	AnalyzedAt        string               `json:"analyzed_at,omitempty"`
	VerdictSource     string               `json:"verdict_source,omitempty"`
	Findings          []lookupFinding      `json:"findings"`
	Evidence          []hashEvidence       `json:"evidence,omitempty"`
	EvidenceTruncated bool                 `json:"evidence_truncated,omitempty"`
	// UncorroboratedSighting is last only to keep the struct compact.
	UncorroboratedSighting bool `json:"uncorroborated_sighting,omitempty"`
}

type lookupFinding struct {
	ID   string `json:"id"`
	Desc string `json:"desc,omitempty"`
	Crit int    `json:"crit"`
}

// handleSHA serves GET /{sha256}; sha is validated lowercase hex.
func handleSHA(w http.ResponseWriter, r *http.Request, sha string) {
	w.Header().Add("Vary", "Accept")
	if acceptsHTML(r) {
		r.SetPathValue("sha256", sha)
		handleFile(w, r)
		return
	}
	serveLookup(w, r, sha)
}

// acceptsHTML reports whether the client asked for HTML. Every browser's
// navigation sends text/html in Accept; curl, wget and HTTP libraries send
// */* or nothing.
func acceptsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// serveLookup answers with sha's record as beamline's /v1/lookup would. As
// there, an answer is always a 200: "unanalyzed" and "unavailable" are
// statuses, not errors. Only a malformed request is refused.
func serveLookup(w http.ResponseWriter, r *http.Request, sha string) {
	start := time.Now()
	query, err := url.ParseQuery(r.URL.RawQuery)
	policy, ok := parseFPRSelection(query)
	if err != nil || !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]string{
			"code":    "invalid_false_positive_budget",
			"message": "Supply one level (0–9), fpr or false_positive_budget (0–32767).",
		}})
		return
	}
	rec, f, err := lookupFile(r.Context(), sha, false)
	var atom store.Opinion
	if f != nil && rec != nil && rec.State == hopper.StateAnalyzed && rec.EngineVersion != nil {
		atom = f.Opinions["atomscan"] // it states the policy the level is read at
	}
	details, lookupErr := hashReferenceLookup(r.Context(), sha)
	if errors.Is(err, hopper.ErrNotFound) {
		if lookupErr == nil {
			rec, err = &details.LookupRecord, nil
		} else if !errors.Is(lookupErr, hopper.ErrNotFound) {
			err = lookupErr
		}
	}
	a := answerAtPolicy(sha, rec, err, atom, policy)
	if details != nil {
		a.Evidence = details.Evidence
		a.EvidenceTruncated = details.EvidenceTruncated
		if a.Severity == "unknown" && f == nil && details.VerdictSource != "" && details.Severity == "benign" {
			a.Status, a.Severity, a.VerdictSource = "analyzed", details.Severity, details.VerdictSource
		}
	}
	level := slog.LevelDebug
	if err != nil {
		level = slog.LevelWarn
	}
	logger.Log(r.Context(), level, "sha lookup",
		"sha256", sha,
		"status", a.Status,
		"severity", a.Severity,
		"cutoff", a.Cutoff,
		"client_ip", clientIP(r),
		"user_agent", r.UserAgent(),
		"duration_ms", time.Since(start).Milliseconds(),
		"error", err,
	)
	if a.Status != "analyzed" || len(a.Evidence) > 0 {
		// A miss or an outage now is not one a minute from now.
		w.Header().Set("Cache-Control", "no-store")
	}
	writeJSON(w, http.StatusOK, a)
}

type fprSelection struct {
	value  int
	preset bool
}

func parseFPRSelection(query url.Values) (fprSelection, bool) {
	selected := fprSelection{value: 5, preset: true}
	seen := false
	for _, name := range []string{"fpr", "false_positive_budget", "level"} {
		values, ok := query[name]
		if !ok {
			continue
		}
		if seen || len(values) != 1 {
			return fprSelection{}, false
		}
		n, err := strconv.ParseUint(values[0], 10, 16)
		if err != nil || n > maxFalsePositiveBudget || name == "level" && n > 9 {
			return fprSelection{}, false
		}
		selected, seen = fprSelection{value: int(n), preset: name == "level"}, true
	}
	return selected, true
}

func (s fprSelection) budget(recommendation, maximum int) int {
	if !s.preset {
		return s.value
	}
	return presetFPR(s.value, recommendation, maximum)
}

func hostileLikelihood(firesAt *int, defaultFPR int, reviewed *hopper.LookupReview, assigned, lone bool) *float64 {
	if reviewed != nil {
		switch reviewed.Label {
		case hopper.ReviewBad:
			v := 1.0
			return &v
		case hopper.ReviewGood:
			v := 0.0
			return &v
		case hopper.ReviewDualUse:
			return nil
		}
	}
	if assigned || firesAt == nil {
		return nil
	}
	if *firesAt < 0 {
		if lone {
			return nil
		}
		v := 0.0
		return &v
	}
	v := float64(levelConfidenceFor(firesAt, defaultFPR)) / 100.0
	return &v
}

// lookupFile reads the record hopper's /v1/lookup serves for sha, and the file
// it is about: nil when hopper does not hold the bytes, and only the ledger
// can speak of them. A best-effort caller, checking a cached verdict,
// fast-fails when dbBreaker is open without tripping or probing the shared
// breaker on its tight lookupTimeout. hopper.ErrNotFound means nothing is
// known.
func lookupFile(ctx context.Context, sha string, bestEffort bool) (*hopper.LookupRecord, *store.File, error) {
	st := hopperStore.Load()
	if st == nil {
		return nil, nil, errors.New("hopper db not connected")
	}
	digest, err := hex.DecodeString(sha)
	if err != nil {
		return nil, nil, fmt.Errorf("lookup %q: %w", sha, err)
	}
	allow := dbBreaker.allow
	if bestEffort {
		allow = dbBreaker.allowBestEffort
	}
	if err := allow(); err != nil {
		recordDep(ctx, "hopper-db", "sha-lookup", "rejected", time.Time{})
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	start := time.Now()
	var rec *hopper.LookupRecord
	f, err := st.File(ctx, digest, filedReportType)
	switch {
	case errors.Is(err, store.ErrNotFound):
		rec, err = hopper.LookupLedger(ctx, st, sha, "", "")
	case err == nil:
		rec, err = hopper.LookupFile(ctx, st, f)
	default:
	}
	if err != nil && !errors.Is(err, hopper.ErrNotFound) {
		if !bestEffort {
			dbFailed(err)
		}
		recordDep(ctx, "hopper-db", "sha-lookup", "error", start)
		return nil, nil, err
	}
	if !bestEffort {
		dbBreaker.success()
	}
	recordDep(ctx, "hopper-db", "sha-lookup", "ok", start)
	return rec, f, err
}

// answerAtPolicy turns hopper's record into beamline's answer, the way scan and
// beamline do between them: a record with no level, or bytes nothing has
// judged yet, is "unanalyzed"; severity is fires_at read at budget.
func answerAtPolicy(sha string, rec *hopper.LookupRecord, err error, atom store.Opinion, selection fprSelection) lookupAnswer {
	a := lookupAnswer{Status: "unanalyzed", SHA256: sha, Severity: "unknown", Findings: []lookupFinding{}}
	switch {
	case errors.Is(err, hopper.ErrNotFound):
		return a
	case err != nil:
		a.Status, a.Cause = "unavailable", "unreachable"
		return a
	}
	if rec != nil {
		a.PURL = derefString(rec.PURL)
	}
	if rec == nil || rec.State == hopper.StatePending || rec.FiresAt == nil && atom.Class == "" && !weakSighting(rec) {
		return a
	}
	if s := derefString(rec.SHA256); s != "" {
		a.SHA256 = s
	}
	a.Status = "analyzed"
	recommendation, maximum, calibrated := opinionFPR(atom)
	if rec.Cutoff != nil {
		recommendation, maximum, calibrated = int(*rec.Cutoff), maxFalsePositiveBudget, true
	}
	budget := selection.budget(recommendation, maximum)
	if calibrated {
		a.Cutoff = &recommendation
	}
	a.FiresAt = rec.FiresAt
	lone := weakSighting(rec)
	if lone {
		a.FiresAt = rec.OwnFiresAt
		a.UncorroboratedSighting = true
	}
	_, assigned := assignedOpinionClass(atom, a.FiresAt)
	// An assigned class nobody reviewed or raised stands as atomscan put it;
	// otherwise the level decides, and the class only when there is none.
	pinned := assigned && rec.Reviewed == nil && len(rec.RaisedBy) == 0
	if a.FiresAt != nil && !pinned {
		a.Severity = severityWithin(*a.FiresAt, budget, suspiciousCeilingFor(budget, maximum))
	} else if pinned || atom.Class != "" {
		a.Severity = atom.Class
	}
	if lone && a.Severity != "hostile" {
		a.Severity = "suspicious"
	}
	a.Reason = derefString(rec.Reason)
	a.Reviewed = rec.Reviewed
	if a.Reviewed != nil && a.Reviewed.Label == hopper.ReviewDualUse {
		a.Severity = "dual-use"
	}
	a.Likelihood = hostileLikelihood(a.FiresAt, recommendation, a.Reviewed, assigned && len(rec.RaisedBy) == 0, lone)
	a.EngineVersion = derefString(rec.EngineVersion)
	a.AnalyzedAt = derefString(rec.AnalyzedAt)
	for _, f := range rec.Findings {
		a.Findings = append(a.Findings, lookupFinding{ID: f.ID, Desc: f.Desc, Crit: f.Crit})
	}
	return a
}

// severityWithin reads a measured level at a caller's budget and ceiling.
func severityWithin(level, budget, ceiling int) string {
	return classificationName(classAtLevel(&level, budget, ceiling))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		logger.Debug("json write failed", "error", err)
	}
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
