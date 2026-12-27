package main

import "testing"

func TestVerdictTip(t *testing.T) {
	ptr := func(n int) *int { return &n }
	tests := []struct {
		name     string
		level    *int
		own      *int
		cutoff   *uint16
		rawClass *int
		llm      llmInterpretation
		want     string
	}{
		{
			name: "benign level renders no badge", level: ptr(-1),
			want: "",
		},
		{
			name: "nil level renders no badge", level: nil,
			want: "",
		},
		{
			name: "no llm pass states the level", level: ptr(250),
			rawClass: nil,
			want:     "Detected at S9 (FPR 250/100M)",
		},
		{
			name: "agreement states the level", level: ptr(100),
			rawClass: ptr(2),
			llm:      llmInterpretation{Grade: "hostile", Outcome: "hostile"},
			want:     "Detected at S7 (FPR 100/100M)",
		},
		{
			name: "safety-valve downgrade names the disagreement", level: ptr(250),
			rawClass: ptr(2),
			llm:      llmInterpretation{Grade: "benign", Outcome: "suspicious"},
			want:     "Detected at S9 (FPR 250/100M); ML rated as hostile, LLM downgraded to suspicious",
		},
		{
			name: "escalation names the disagreement", level: ptr(100),
			rawClass: ptr(0),
			llm:      llmInterpretation{Grade: "hostile", Outcome: "hostile"},
			want:     "Detected at S7 (FPR 100/100M); ML rated as benign, LLM escalated to hostile",
		},
		{
			name: "raised by other evidence", level: ptr(1), own: ptr(2288), cutoff: new(uint16(404)),
			rawClass: ptr(0),
			llm:      llmInterpretation{Grade: "hostile", Outcome: "suspicious"},
			want: "Raised to S0 (FPR 1/100M) by other evidence; atomscan alone: S8 (FPR 2288/100M); " +
				"ML rated as benign, LLM escalated to suspicious",
		},
		{
			name: "raised from benign", level: ptr(1), own: ptr(-1),
			want: "Raised to S0 (FPR 1/100M) by other evidence; atomscan alone: benign",
		},
		{
			name: "strictest level", level: ptr(0),
			want: "Detected at S0 (FPR 0/100M)",
		},
		{
			name: "sensitivity is relative to the model's cutoff", level: ptr(100), cutoff: new(uint16(6000)),
			want: "Detected at S0 (FPR 100/100M)",
		},
		{
			name: "at the model's cutoff", level: ptr(6000), cutoff: new(uint16(6000)),
			want: "Detected at S5 (FPR 6000/100M)",
		},
		{
			name: "looser than every sensitivity", level: ptr(500),
			want: "Detected past S9 (FPR 500/100M)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := verdictTip(tc.level, tc.own, tc.cutoff, tc.rawClass, tc.llm)
			if got != tc.want {
				t.Errorf("verdictTip = %q, want %q", got, tc.want)
			}
		})
	}
}
