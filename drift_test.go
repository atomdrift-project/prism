package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestDriftRecordedComparison(t *testing.T) {
	digest := strings.Repeat("a", 64)
	opinions := map[string]store.Opinion{
		"drift_heuristic": {Class: "hostile", Outcome: "ok", Ruleset: "traits-at-comparison", Summary: json.RawMessage(`{"base":"` + digest + `"}`)},
		"drift_llm":       {Class: "benign", Outcome: "ok", Ruleset: "newer-traits", Summary: json.RawMessage(`{"base":"` + digest + `"}`)},
	}
	record := recordedDrift(opinions)
	if record == nil || record.Baseline != digest || record.Ruleset != "traits-at-comparison" || record.Heuristic.Class != "hostile" || record.LLM.Class != "" {
		t.Fatalf("unexpected comparison: %+v", record)
	}
	before := cleaveFile{FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(10)), Data: []byte("open();\nclose();\n")}}}
	after := cleaveFile{FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(10)), Data: []byte("open();\nshow('<script>');\nclose();\n")}}}
	regions := diffDriftContexts(&before, &after)
	if len(regions) != 1 || len(regions[0]) != 3 || regions[0][1].Kind != "added" || regions[0][2].Old != 11 || regions[0][2].New != 12 {
		t.Fatalf("insertion did not align the following context: %+v", regions)
	}
	data := fileViewData()
	data.HasDrift = true
	data.Drift = &driftView{
		driftRecord: record, BaselineLabel: "1.0.0",
		Files: []driftFile{{Name: "index.js", Regions: regions}},
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, want := range []string{"/" + digest, `?tab=drift" aria-current="page"`, "Comparison ruleset <code>traits-at-comparison</code>", "Recorded context diff", "show(&#39;&lt;script&gt;&#39;);"} {
		if !strings.Contains(page, want) {
			t.Errorf("rendered page missing %q", want)
		}
	}
	if strings.Contains(page, "show('<script>');") {
		t.Error("source ran through the template without escaping")
	}

	after.Ctx[0].Line = new(int64(50))
	if regions := diffDriftContexts(&before, &after); len(regions) != 0 {
		t.Fatalf("disjoint windows were treated as a code change: %+v", regions)
	}
}
