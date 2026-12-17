package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// maxFalsePositiveBudget is the loosest budget a caller may ask for, as
// beamline bounds it.
const maxFalsePositiveBudget = 32767

// lookupAnswer is one artifact as beamline's /v1/lookup reports it. Fields
// with nothing to say are omitted; findings is always present.
type lookupAnswer struct {
	FiresAt    *int     `json:"fires_at,omitempty"`
	Cutoff     *int     `json:"cutoff,omitempty"`
	Likelihood *float64 `json:"likelihood,omitempty"`
	// Reviewed is the review that settled the verdict, as hopper reports it;
	// omitted when none did.
	Reviewed      *hopper.LookupReview `json:"reviewed,omitempty"`
	Status        string               `json:"status"`
	PURL          string               `json:"purl,omitempty"`
	SHA256        string               `json:"sha256,omitempty"`
	Severity      string               `json:"severity"`
	Reason        string               `json:"reason,omitempty"`
	Cause         string               `json:"cause,omitempty"`
	EngineVersion string               `json:"engine_version,omitempty"`
	AnalyzedAt    string               `json:"analyzed_at,omitempty"`
	Findings      []lookupFinding      `json:"findings"`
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
	rec, atom, err := lookupWithOpinion(r.Context(), sha, true, false)
	a := answerAtPolicy(sha, rec, err, atom, policy)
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
	if a.Status != "analyzed" {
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
	if recommendation == 0 {
		return 0
	}
	if s.value >= 5 {
		return min(maximum, recommendation<<(s.value-5))
	}
	shift := 5 - s.value
	return min(maximum, max(1, (recommendation+(1<<(shift-1)))>>shift))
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

// lookupRecord reads the record hopper's /v1/lookup serves for sha for
// best-effort cached-verdict checks. It fast-fails when dbBreaker is open
// without tripping or probing the shared breaker on its tight lookupTimeout.
// hopper.ErrNotFound means nothing is known.
func lookupRecord(ctx context.Context, sha string) (*hopper.LookupRecord, error) {
	rec, _, err := lookupWithOpinion(ctx, sha, false, true)
	return rec, err
}

func lookupWithOpinion(ctx context.Context, sha string, withOpinion, bestEffort bool) (*hopper.LookupRecord, store.Opinion, error) {
	var atom store.Opinion
	st := hopperStore.Load()
	if st == nil {
		return nil, atom, errors.New("hopper db not connected")
	}
	var allowErr error
	if bestEffort {
		allowErr = dbBreaker.allowBestEffort()
	} else {
		allowErr = dbBreaker.allow()
	}
	if allowErr != nil {
		recordDep(ctx, "hopper-db", "sha-lookup", "rejected", time.Time{})
		return nil, atom, allowErr
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	start := time.Now()
	rec, err := hopper.LookupStore(ctx, st, sha, "", "")
	if err == nil && withOpinion && rec.State == hopper.StateAnalyzed && rec.EngineVersion != nil {
		atom, err = lookupAtomscanOpinion(ctx, st, sha)
	}
	if err != nil && !errors.Is(err, hopper.ErrNotFound) {
		if !bestEffort {
			dbFailed(err)
		}
		recordDep(ctx, "hopper-db", "sha-lookup", "error", start)
		return nil, atom, err
	}
	if !bestEffort {
		dbBreaker.success()
	}
	recordDep(ctx, "hopper-db", "sha-lookup", "ok", start)
	return rec, atom, err
}

// The pinned Hopper client returns the lookup verdict but not the FPR policy.
// Read the policy from the same schema through its public store API.
func lookupAtomscanOpinion(ctx context.Context, st *store.Store, sha string) (store.Opinion, error) {
	digest, err := hex.DecodeString(sha)
	if err != nil {
		return store.Opinion{}, err
	}
	row, err := st.BySHA256(ctx, digest)
	if err != nil {
		return store.Opinion{}, err
	}
	all, err := st.Opinions(ctx, []int64{row.ID})
	return all[row.ID]["atomscan"], err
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
		a.Severity = severityWithin(*a.FiresAt, budget, fprCeiling(budget, maximum))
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

// severityAt reads a measured level at a caller's budget: -1 never fires; at
// or under the budget is hostile; past it but within the budget's suspicious
// ceiling (scan's, which scales with the budget) is suspicious; looser still
// is benign.
func fprCeiling(budget, maximum int) int {
	return min(maximum, max(500, 100*budget))
}

func severityWithin(level, budget, ceiling int) string {
	switch {
	case level < 0:
		return "benign"
	case level <= budget:
		return "hostile"
	case level <= ceiling:
		return "suspicious"
	default:
		return "benign"
	}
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
