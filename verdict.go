package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep the individual calls before a review, dependency or other evidence
// changes the displayed verdict. An empty class means no judgment.
type sampleJudgments struct {
	Heuristics string
	ML         string
	LLM        string
	ClamAV     string
}

func recordedJudgments(opinions map[string]store.Opinion) *sampleJudgments {
	read := func(key string) string {
		op := opinions[key]
		if _, ok := classificationClass(op.Class); ok && op.Outcome == "ok" {
			return op.Class
		}
		return ""
	}
	return &sampleJudgments{Heuristics: read("floor"), ML: read("ml"), LLM: read("llm"), ClamAV: read("clamav")}
}

type judge struct {
	Code   string
	Name   string
	Class  string
	Source string
}

// Only a review that settled the verdict counts as triage. A pool label
// or a scanner's verdict alone leaves the box empty.
func triageJudge(review *hopper.LookupReview) judge {
	t := judge{Code: "T", Name: "Triage"}
	if review == nil {
		return t
	}
	switch review.Label {
	case hopper.ReviewGood:
		t.Class = "benign"
	case hopper.ReviewBad:
		t.Class = "hostile"
	case hopper.ReviewDualUse:
		t.Class = "dual-use"
	default:
		return t
	}
	t.Source = review.Source
	return t
}

func (j *sampleJudgments) board(drift *driftRecord, review *hopper.LookupReview) []judge {
	if j == nil {
		return nil // older cached result without individual judgments
	}
	board := []judge{
		{Code: "H", Name: "Heuristics", Class: j.Heuristics},
		{Code: "M", Name: "Machine learning", Class: j.ML},
		{Code: "L", Name: "LLM", Class: j.LLM},
	}
	if drift != nil {
		board = append(board,
			judge{Code: "DT", Name: "Drift Traits", Class: drift.Traits.Class},
			judge{Code: "DH", Name: "Drift Heuristics", Class: drift.Heuristic.Class},
			judge{Code: "DL", Name: "Drift LLM", Class: drift.LLM.Class},
			judge{Code: "DM", Name: "Drift ML", Class: drift.ML.Class},
		)
	}
	if j.ClamAV != "" {
		board = append(board, judge{Code: "C", Name: "ClamAV", Class: j.ClamAV})
	}
	return append(board, triageJudge(review))
}

type driftVote uint8

const (
	driftUnjudged driftVote = iota
	driftBenign
	driftSuspicious
	driftHostile
)

var driftVoteLabels = [...]string{"no judgment", "benign", "suspicious", "hostile"}

func driftVoteOf(class string) driftVote {
	switch class {
	case "benign":
		return driftBenign
	case "suspicious":
		return driftSuspicious
	case "hostile":
		return driftHostile
	default:
		return driftUnjudged
	}
}

func (v driftVote) String() string {
	return driftVoteLabels[v]
}

// judgeMarks marks a file whose verdict rose from benign since the release
// before it, with what each drift judge said of the change; or, for a listing
// row that folds several, the gravest of each.
type judgeMarks struct {
	Rise      driftVote // suspicious or hostile; unset leaves the row unmarked
	Traits    driftVote
	Heuristic driftVote
	LLM       driftVote
	ML        driftVote
}

type judgeVote struct {
	Name string
	Vote driftVote
}

// Votes lists every drift judge, in the order of the result page's board.
func (m judgeMarks) Votes() []judgeVote {
	return []judgeVote{
		{"Drift Traits", m.Traits},
		{"Drift Heuristics", m.Heuristic},
		{"Drift LLM", m.LLM},
		{"Drift ML", m.ML},
	}
}

func (m judgeMarks) Label() string {
	parts := []string{"Previous release · benign", "This release · " + m.Rise.String()}
	for _, v := range m.Votes() {
		parts = append(parts, v.Name+" · "+v.Vote.String())
	}
	return strings.Join(parts, " | ")
}

// worst keeps each judge's graver vote, for a row that folds several files.
func (m judgeMarks) worst(o judgeMarks) judgeMarks {
	return judgeMarks{
		Rise:      max(m.Rise, o.Rise),
		Traits:    max(m.Traits, o.Traits),
		Heuristic: max(m.Heuristic, o.Heuristic),
		LLM:       max(m.LLM, o.LLM),
		ML:        max(m.ML, o.ML),
	}
}

// riseMarks marks sha when it is shown as suspicious or hostile (crit) and the
// release it was compared with is shown as benign. baselines holds the verdict
// shown for each such release; one it lacks is unknown, and marks nothing.
func riseMarks(sha, crit string, opinions map[string]store.Opinion, baselines map[string]string) judgeMarks {
	rise := driftVoteOf(crit)
	if rise < driftSuspicious {
		return judgeMarks{}
	}
	d := recordedDrift(opinions)
	if d == nil || d.Baseline == sha || baselines[d.Baseline] != "benign" {
		return judgeMarks{}
	}
	return judgeMarks{
		Rise:      rise,
		Traits:    driftVoteOf(d.Traits.Class),
		Heuristic: driftVoteOf(d.Heuristic.Class),
		LLM:       driftVoteOf(d.LLM.Class),
		ML:        driftVoteOf(d.ML.Class),
	}
}

// The OFFSET 0 keeps the baseline's digest a column of its own, so Postgres
// reads a baseline once for all the judges that name it, not once a judge.
const listedOpinionsSQL = `
	SELECT o.sample_id, c.name, o.outcome::text, coalesce(o.class::text, ''), o.ruleset,
		jsonb_build_object('base', o.summary->>'base', 'patch', o.summary->>'patch'),
		coalesce(encode(k.sha256, 'hex'), ''), coalesce(b.label, ''), coalesce(b.label_source, ''), coalesce(b.class, '')
	FROM unnest($1::bigint[], $2::boolean[]) AS q (id, flagged)
	JOIN verdicts o ON o.sample_id = q.id
	JOIN scanners c ON c.id = o.scanner_id
	CROSS JOIN LATERAL (
		SELECT CASE WHEN q.flagged AND o.summary->>'base' ~ '^[0-9a-f]{64}$'
			THEN decode(o.summary->>'base', 'hex') END AS sha256
		OFFSET 0
	) k
	LEFT JOIN LATERAL (
		SELECT s.label::text AS label, s.label_source, ` + ribbonClassSQL + `::text AS class
		FROM samples s
		JOIN verdicts v ON v.sample_id = s.id AND v.scanner_id = 1 AND v.class IS NOT NULL
		WHERE s.sha256 = k.sha256
		LIMIT 1
	) b ON true
	WHERE c.name IN ('clamav', 'drift_heuristic', 'drift_llm', 'drift_ml', 'drift_traits')`

// listedOpinions reads, in one statement, the opinions listings mark rows with
// (ClamAV's and the drift judges'), by sample id and scanner; and, for the
// flagged rows, the verdict now shown for each release they were compared
// with, by digest. It is read here rather than stored with the comparison
// because a review or a rescan can change it at any time.
func listedOpinions(ctx context.Context, pool *pgxpool.Pool, rows []store.FeedRow) (
	opinions map[int64]map[string]store.Opinion, baselines map[string]string, err error,
) {
	opinions, baselines = make(map[int64]map[string]store.Opinion, len(rows)), make(map[string]string)
	if len(rows) == 0 {
		return opinions, baselines, nil
	}
	ids, flagged := make([]int64, len(rows)), make([]bool, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
		flagged[i] = driftVoteOf(verdictCrit(servedClass(&rows[i]), rows[i].Label == hopper.ReviewDualUse)) >= driftSuspicious
	}
	found, err := pool.Query(ctx, listedOpinionsSQL, ids, flagged)
	if err != nil {
		return nil, nil, fmt.Errorf("listed opinions: %w", err)
	}
	defer found.Close()
	for found.Next() {
		var (
			id                    int64
			scanner, base, source string
			op                    store.Opinion
			summary               []byte
			was                   store.FeedRow
		)
		if err := found.Scan(&id, &scanner, &op.Outcome, &op.Class, &op.Ruleset, &summary, &base, &was.Label, &source, &was.Class); err != nil {
			return nil, nil, fmt.Errorf("listed opinions: %w", err)
		}
		op.Summary = summary
		if opinions[id] == nil {
			opinions[id] = make(map[string]store.Opinion)
		}
		opinions[id][scanner] = op
		if was.Class != "" {
			was.Reviewed = store.Served(was.Label, source)
			baselines[base] = verdictCrit(servedClass(&was), was.Label == hopper.ReviewDualUse)
		}
	}
	if err := found.Err(); err != nil {
		return nil, nil, fmt.Errorf("listed opinions: %w", err)
	}
	return opinions, baselines, nil
}

func clamAVHostile(opinions map[string]store.Opinion) bool {
	clam := opinions["clamav"]
	return clam.Outcome == "ok" && clam.Class == "hostile"
}

// verdictTTL bounds how stale the verdict on a cached page may be. The page
// itself is cached far longer (hopperCacheTTL), but its verdict rests on
// things that change without the file changing: a dependency convicted or
// cleared, a review's ruling. Each is one lookup to check, so the verdict is
// checked this often and the page rebuilt only when it moved.
const verdictTTL = 10 * time.Minute

// verdictKey fingerprints what a page shows of hopper's lookup: the level,
// what raised it, the review that settled it, and the reason, which a
// reviewer's description replaces. "" when there was none.
func verdictKey(rec *hopper.LookupRecord) string {
	if rec == nil {
		return ""
	}
	b, err := json.Marshal(struct {
		FiresAt      *int                  `json:"f"`
		Reviewed     *hopper.LookupReview  `json:"v"`
		AnalyzedAt   *string               `json:"a"`
		Reason       *string               `json:"s,omitempty"`
		RaisedBy     []hopper.LookupRaiser `json:"r"`
		WeakSighting bool                  `json:"w,omitempty"`
	}{rec.FiresAt, rec.Reviewed, rec.AnalyzedAt, rec.Reason, rec.RaisedBy, weakSighting(rec)})
	if err != nil {
		return ""
	}
	return string(b)
}

// currentVerdict rebuilds res in place when hopper's verdict on sha has moved
// since res was built. It degrades to res as cached: a failed check or
// rebuild leaves it, and a request arriving while sha is already being
// rebuilt is served it rather than starting another rebuild.
func currentVerdict(ctx context.Context, sha string, res *storedResult, reqLogger *slog.Logger) {
	key, err := verdictCache.FetchTTL(ctx, sha, verdictTTL, func(lctx context.Context) (string, error) {
		rec, f, err := lookupFile(lctx, sha, true)
		if err != nil && !errors.Is(err, hopper.ErrNotFound) {
			return "", err
		}
		if f != nil {
			rememberClaims(lctx, sha, f)
		}
		return verdictKey(rec), nil
	})
	if err != nil {
		reqLogger.Warn("verdict check failed; serving the cached verdict", "error", err)
		return
	}
	// Rebuild pre-board cache entries once, even if the final verdict held.
	if key == res.VerdictKey && res.Judgments != nil {
		return
	}
	if _, busy := refreshInFlight.LoadOrStore(sha, struct{}{}); busy {
		return
	}
	defer refreshInFlight.Delete(sha)
	start := time.Now()
	fresh, err := fetchFromHopper(ctx, sha)
	if err != nil {
		reqLogger.Warn("verdict moved but the rebuild failed; serving the cached page", "error", err)
		return
	}
	reqLogger.Debug("verdict moved; page rebuilt",
		"was", res.VerdictKey, "now", fresh.VerdictKey, "duration_ms", time.Since(start).Milliseconds())
	if err := cache.SetAsync(ctx, sha, fresh); err != nil {
		reqLogger.Warn("rebuilt page not cached", "error", err)
	}
	// The rebuild's own lookup is the newest word; keeping the key that sent
	// us here would rebuild on every request until it expired.
	if err := verdictCache.SetTTL(ctx, sha, fresh.VerdictKey, verdictTTL); err != nil {
		reqLogger.Debug("verdict cache update failed", "error", err)
	}
	*res = fresh
}

// applyLabel marks the page's verdict with what the sample's label says of
// it. The check mark means the label agrees with the verdict shown: good with
// benign, bad with hostile, whoever set it. A pool's label (harvest, poppy,
// cyclotron) keeps the scanner's confidence and adds the agreement to the
// tip; a review's has set the verdict itself (hopper.LookupReview), so the
// scanner's confidence is dropped and the tip names the review. A dual-use
// label always leads, with its own purple badge apart from the scanners'
// suspicious amber: no scanner verdict says dual-use, and the label is a
// person's ruling.
func applyLabel(data *resultData, res *storedResult, class string) {
	switch {
	case res.Label == hopper.ReviewDualUse:
		data.Verdict, data.RiskLevel, data.RiskLabel = "DUAL-USE", "dual-use", "✓ Dual-use"
		data.VerdictTip, data.LevelConfidence = "Reviewed as dual-use: legitimate, but capable of misuse", 0
		return
	case res.Label == hopper.ReviewGood && class == "benign", res.Label == hopper.ReviewBad && class == "hostile":
	default:
		return
	}
	data.RiskLabel = "✓ " + data.RiskLabel
	if res.Reviewed != nil {
		data.VerdictTip, data.LevelConfidence = "Confirmed malicious by review", 0
		if res.Label == hopper.ReviewGood {
			data.VerdictTip = "Cleared by review: not malicious"
		}
		return
	}
	agrees := "Labelled " + res.Label
	if res.LabelSource != "" {
		agrees += " by " + res.LabelSource
	}
	if data.VerdictTip != "" {
		agrees = data.VerdictTip + " · " + agrees
	}
	data.VerdictTip = agrees
}
