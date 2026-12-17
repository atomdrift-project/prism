package main

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper"
)

func TestVerdictKey(t *testing.T) {
	sha := "2abff0d9fc4ddf18b9cc5ad9c6464065eadd8166dbf752ca8321f69932173975"
	base := func() *hopper.LookupRecord {
		return &hopper.LookupRecord{
			FiresAt:  new(25),
			RaisedBy: []hopper.LookupRaiser{{Kind: "dependency", Name: "pkg:pypi/grpcio", Version: "1.86.0", SHA256: &sha, FiresAt: new(2), Why: hopper.RaisedDetected}},
		}
	}
	if verdictKey(nil) != "" {
		t.Error("no record keys as empty")
	}
	if a, b := verdictKey(base()), verdictKey(base()); a != b {
		t.Error("the same verdict keys differently")
	}
	unraised := base()
	unraised.RaisedBy = nil
	reviewed := base()
	reviewed.FiresAt, reviewed.Reviewed = new(-1), &hopper.LookupReview{Label: hopper.ReviewGood, Source: "triage"}
	findings := base()
	findings.Findings = []hopper.LookupFinding{{ID: "x", Crit: 5}}
	described := base()
	described.Reason = new("dropper fetching a second stage")
	for name, rec := range map[string]*hopper.LookupRecord{
		"a raiser dropped": unraised, "a review": reviewed, "a reviewer's description": described,
	} {
		if verdictKey(rec) == verdictKey(base()) {
			t.Errorf("%s does not change the key", name)
		}
	}
	if verdictKey(findings) != verdictKey(base()) {
		t.Error("findings, which the page reads from the report, change the key")
	}
}

func TestCurrentVerdictDegrades(t *testing.T) {
	prevCache, prevVerdicts := cache, verdictCache
	cache, verdictCache = openNullCache[storedResult]("result test cache"), openNullCache[string]("verdict test cache")
	t.Cleanup(func() { cache, verdictCache = prevCache, prevVerdicts })
	// No store is connected, so every lookup and rebuild fails.
	ctx := t.Context()
	log := slog.New(slog.DiscardHandler)
	const sha = "4295df1e3d9d2f9c0df81d93caa1462e1eeb5d983c4273f8b40d6156a9751e6c"
	cached := storedResult{Filename: "sdk.zip", VerdictKey: `{"f":25}`}

	t.Run("a failed check serves the cached page", func(t *testing.T) {
		got := cached
		currentVerdict(ctx, sha, &got, log)
		if got.VerdictKey != cached.VerdictKey {
			t.Errorf("verdict key %q, want the cached %q", got.VerdictKey, cached.VerdictKey)
		}
	})
	t.Run("an unmoved verdict serves the cached page", func(t *testing.T) {
		if err := verdictCache.SetTTL(ctx, sha, cached.VerdictKey, verdictTTL); err != nil {
			t.Fatal(err)
		}
		got := cached
		currentVerdict(ctx, sha, &got, log)
		if got.Filename != cached.Filename {
			t.Errorf("got %+v, want the cached page", got)
		}
	})
	t.Run("a moved verdict whose rebuild fails serves the cached page", func(t *testing.T) {
		if err := verdictCache.SetTTL(ctx, sha, `{"f":-1}`, verdictTTL); err != nil {
			t.Fatal(err)
		}
		got := cached
		currentVerdict(ctx, sha, &got, log)
		if got.Filename != cached.Filename {
			t.Errorf("got %+v, want the cached page", got)
		}
		if _, busy := refreshInFlight.Load(sha); busy {
			t.Error("the rebuild left sha marked in flight")
		}
	})
	t.Run("a rebuild already in flight is not joined", func(t *testing.T) {
		refreshInFlight.Store(sha, struct{}{})
		defer refreshInFlight.Delete(sha)
		got := cached
		currentVerdict(ctx, sha, &got, log)
		if got.Filename != cached.Filename {
			t.Errorf("got %+v, want the cached page", got)
		}
	})
}

func TestApplyLabel(t *testing.T) {
	cleared := &hopper.LookupReview{Label: hopper.ReviewGood, Source: "triage"}
	convicted := &hopper.LookupReview{Label: hopper.ReviewBad, Source: "triage"}
	for _, tc := range []struct {
		name, label, source, class string
		review                     *hopper.LookupReview
		riskLabel, riskLevel, tip  string
		confidence                 int
	}{
		{"no label", "unknown", "", "hostile", nil, "Hostile", "hostile", "[L25] measured", 60},
		{"a pool's good agrees with benign", "good", "harvest", "benign", nil, "✓ Benign", "benign", "[L25] measured · Labelled good by harvest", 60},
		{"a pool's good disagrees with hostile", "good", "harvest", "hostile", nil, "Hostile", "hostile", "[L25] measured", 60},
		{"a pool's bad agrees with hostile", "bad", "forager", "hostile", nil, "✓ Hostile", "hostile", "[L25] measured · Labelled bad by forager", 60},
		{"a pool's bad disagrees with suspicious", "bad", "forager", "suspicious", nil, "Suspicious", "suspicious", "[L25] measured", 60},
		{"a label with no source", "good", "", "benign", nil, "✓ Benign", "benign", "[L25] measured · Labelled good", 60},
		{"a review cleared it", "good", "triage", "benign", cleared, "✓ Benign", "benign", "Cleared by review: not malicious", 0},
		{"a review convicted it", "bad", "triage", "hostile", convicted, "✓ Hostile", "hostile", "Confirmed malicious by review", 0},
		{"dual-use, whoever labelled it", "dual-use", "cyclotron", "hostile", nil, "✓ Dual-use", "dual-use", "Reviewed as dual-use: legitimate, but capable of misuse", 0},
		{"inconclusive", "inconclusive", "triage", "hostile", nil, "Hostile", "hostile", "[L25] measured", 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label := strings.ToUpper(tc.class[:1]) + tc.class[1:]
			data := resultData{Verdict: strings.ToUpper(tc.class), RiskLevel: tc.class, RiskLabel: label, LevelConfidence: 60, VerdictTip: "[L25] measured"}
			applyLabel(&data, &storedResult{Label: tc.label, LabelSource: tc.source, Reviewed: tc.review}, tc.class)
			if data.RiskLabel != tc.riskLabel || data.RiskLevel != tc.riskLevel || data.VerdictTip != tc.tip || data.LevelConfidence != tc.confidence {
				t.Errorf("got %q %q tip %q confidence %d, want %q %q tip %q confidence %d",
					data.RiskLabel, data.RiskLevel, data.VerdictTip, data.LevelConfidence, tc.riskLabel, tc.riskLevel, tc.tip, tc.confidence)
			}
		})
	}
}

func TestResultTemplateRendersDualUse(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := singleFileData()
	applyLabel(&data, &storedResult{Label: hopper.ReviewDualUse, LabelSource: "cyclotron"}, "hostile")
	var sb strings.Builder
	if err := tmpl.Execute(&sb, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	html := sb.String()
	if !strings.Contains(html, `<span class="verdict dual-use" title="Reviewed as dual-use: legitimate, but capable of misuse">✓ Dual-use<span class="sr-only">`) {
		t.Error("a dual-use review must render its own badge, with no confidence figure")
	}
	if !strings.Contains(html, ".verdict.dual-use { background: var(--dual-use); color: var(--dual-use-ink); }") {
		t.Error("the dual-use badge has no style")
	}
}
