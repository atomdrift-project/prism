package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/store"
)

func TestDriftBaselineLink(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	data := fileViewData()
	target := hexDigest("new release")
	for _, linked := range []bool{false, true} {
		if linked {
			data.DriftTarget = &driftTarget{SHA256: target, Version: "4.2.12"}
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		if strings.Contains(page, `href="/`+target+`?tab=drift"`) != linked || strings.Contains(page, "Baseline for 4.2.12") != linked {
			t.Errorf("expected baseline link present=%t", linked)
		}
		if strings.Contains(page, `class="detail-tabs"`) {
			t.Error("serving as a baseline should not add a Drift tab")
		}
	}
}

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
	before := cleaveFile{Path: "index.js", FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(10)), Data: []byte("open();\nclose();\n")}}}
	after := cleaveFile{Path: "index.js", FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(10)), Data: []byte("open();\nshow('<script>');\nclose();\n")}}}
	data := fileViewData()
	data.HasDrift = true
	data.Drift = &driftView{driftRecord: record, BaselineLabel: "1.0.0"}
	data.Drift.compare([]driftPair{{name: "index.js", old: &before, new: &after}})
	regions := data.Drift.FileViews[0].Windows
	if len(regions) != 1 || regions[0].Range != "lines 10–12" {
		t.Fatalf("unexpected regions: %+v", regions)
	}
	rows := regions[0].Blocks[0].Rows
	if len(rows) != 3 || rows[1].Drift.Kind != "added" || rows[2].Drift.Old != 11 || rows[2].Drift.New != 12 {
		t.Fatalf("insertion did not align the following context: %+v", regions)
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, want := range []string{"/" + digest, `?tab=drift" aria-current="page"`, "Recorded context diff", "&#39;&lt;script&gt;&#39;", `class="region file-card"`, `class="code chroma diff"`, `class="line hit added"`, "lines 10–12"} {
		if !strings.Contains(page, want) {
			t.Errorf("rendered page missing %q", want)
		}
	}
	if strings.Contains(page, "show('<script>');") {
		t.Error("source ran through the template without escaping")
	}

	after.Ctx[0].Line = new(int64(50))
	if regions := diffDriftContexts(&before, &after, nil, nil); len(regions) != 0 {
		t.Fatalf("disjoint windows were treated as a code change: %+v", regions)
	}
}

func TestDriftRanksBeforeLimiting(t *testing.T) {
	var pairs []driftPair
	for i := range maxMemberFetch + 2 {
		pairs = append(pairs, driftPair{name: fmt.Sprintf("a%d", i), old: &cleaveFile{}, new: &cleaveFile{}})
	}
	moved := finding{ID: "moved", Crit: 5}
	lost := finding{ID: "lost", Desc: "Old behavior", Crit: 4}
	strong := finding{ID: "z", Desc: "New behavior", Crit: 5, Conf: 0.9}
	pairs[0].old.Findings = []finding{moved, lost}
	pairs[1].new.Findings = []finding{moved}
	pairs[2].new.Findings = []finding{strong}
	before := cleaveFile{}
	after := cleaveFile{Findings: []finding{{ID: "a", Crit: 5, Conf: 0.5}, strong}}
	for i := range 10 {
		line := int64(1 + i*10)
		text := "change"
		if i == 9 {
			text = "https://added.example/test"
		}
		before.Ctx = append(before.Ctx, contextWindow{Line: &line, Data: []byte("old")})
		after.Ctx = append(after.Ctx, contextWindow{Line: &line, Data: []byte(text)})
	}
	pairs = append(pairs, driftPair{name: "z.js", old: &before, new: &after})
	v := driftView{driftRecord: &driftRecord{}}
	v.compare(pairs)
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, unsupported := range []string{"New behavior", "Old behavior", ">moved<", "<details", "Comparison ruleset"} {
		if strings.Contains(page, unsupported) {
			t.Errorf("unexpected %q without matched context", unsupported)
		}
	}
	if len(v.FileViews) != 1 || v.FileViews[0].Path != "z.js" || v.FileViews[0].Windows[0].Blocks[0].Rows[1].Loc != "91" {
		t.Fatalf("late high-priority change dropped: %+v", v)
	}
}

func TestDriftFlowOnAddedLine(t *testing.T) {
	flow := finding{ID: "micro-behaviors/communications/http/request/header-body-flow::post", Desc: "New request flow", Crit: 4, Spans: [][2]int64{{105, 3}}}
	before := cleaveFile{Ctx: []contextWindow{
		{Line: new(int64(1)), Data: []byte("https://existing.example")},
		{Line: new(int64(10)), Offset: 100, Data: []byte("same\nold")},
	}}
	after := cleaveFile{Findings: []finding{flow}, Ctx: []contextWindow{
		{Line: new(int64(1)), Data: []byte("https://new.example")},
		{Line: new(int64(10)), Offset: 100, Data: []byte("same\nnew")},
	}}
	hunks := diffDriftContexts(&before, &after, []*finding{&flow}, nil)
	if len(hunks) != 2 || !hunks[0].flow || hunks[0].title.Desc != flow.Desc || hunks[1].focus != 2 {
		t.Fatalf("expected gained flow before new host: %+v", hunks)
	}
	after.Findings[0].Spans[0][0] = 100
	after.Ctx[0].Data = []byte("https://EXISTING.example/path")
	for _, h := range diffDriftContexts(&before, &after, []*finding{&flow}, nil) {
		if h.flow || h.focus != 1 || h.title.ID != "" {
			t.Fatalf("unchanged evidence promoted: %+v", h)
		}
	}
}

func TestDriftBinary(t *testing.T) {
	before := cleaveFile{FileType: "elf", Ctx: []contextWindow{{Offset: 0x40, Data: make([]byte, 16*10)}}}
	after := cleaveFile{FileType: "elf", Ctx: []contextWindow{{Offset: 0x40, Data: make([]byte, 16*10)}}, Findings: []finding{{ID: "new", Crit: 4}}}
	copy(after.Ctx[0].Data[16*9:], "hello")
	v := driftView{DifferentTraits: true, driftRecord: &driftRecord{}}
	v.compare([]driftPair{{name: "lib.so", old: &before, new: &after}})
	if len(v.FileViews[0].Windows[0].Changes) != 0 {
		t.Fatal("trait versions differ")
	}
	w := v.FileViews[0].Windows[0]
	rows := w.Blocks[0].Rows
	last := rows[len(rows)-1]
	if !w.Blocks[0].Diff || !w.Blocks[0].Hex || rows[0].Gap == 0 || last.Loc != "0xd0" || last.Segs[0].Text != "68" || last.ASCII[0].Text != "h" {
		t.Fatalf("binary context not folded or formatted: %+v", w)
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`class="code hex diff"`, `class="line hit added"`, `class="line hit removed"`, `class="ascii">hello`, "Different trait versions"} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestDriftMemberSelection(t *testing.T) {
	files := driftFiles(&storedResult{RawLitmus: `{"raw":{"files":[{"sha":"root"},{"path":"p!!a.md","risk":1},{"path":"p!!z.py","risk":20},{"path":"p!!setup.py","risk":1}]}}`})
	pairs := changedDriftFiles(nil, files, "", "")
	if len(pairs) != 4 || pairs[1].name != "z.py" || pairs[2].name != "setup.py" {
		t.Fatalf("wrong fetch order: %+v", pairs)
	}
}

func TestDriftBinaryPriority(t *testing.T) {
	before, after := cleaveFile{FileType: "elf"}, cleaveFile{FileType: "elf"}
	for i, data := range []string{"\x00\x01", "new printable text", "matched string"} {
		offset := int64(i * 256)
		before.Ctx = append(before.Ctx, contextWindow{Offset: offset, Data: make([]byte, len(data))})
		after.Ctx = append(after.Ctx, contextWindow{Offset: offset, Data: []byte(data)})
	}
	after.Findings = []finding{{ID: "binary/new", Crit: 4, Desc: "New string", Spans: [][2]int64{{512, 14}}}}
	hunks := diffDriftContexts(&before, &after, driftChanges(&after, &before), nil)
	if len(hunks) != 3 || hunks[0].title.Desc != "New string" || hunks[1].rows[0].Old != 256 || hunks[2].rows[0].Old != 0 {
		t.Fatalf("expected gained span, printable bytes, then header: %+v", hunks)
	}
}

func TestDriftLabelsBothSidesOfReplacement(t *testing.T) {
	side := func(id, desc, source string) *cleaveFile {
		return &cleaveFile{
			FileType: "javascript",
			Findings: []finding{{ID: id, Desc: desc, Crit: 4, Spans: [][2]int64{{105, 3}}}},
			Ctx:      []contextWindow{{Offset: 100, Line: new(int64(10)), Data: []byte("same\n" + source + "\nend")}},
		}
	}
	v := driftView{driftRecord: &driftRecord{}}
	v.compare([]driftPair{{name: "app.js", old: side("a", "Old behavior", "old()"), new: side("b", "New behavior", "now()")}})
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, want := range []string{"Old behavior", "New behavior", `class="change-mark added"`, `class="change-mark removed"`, `class="line hit added"`, `class="line hit removed"`, "app.js", "old", "now"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q in %s", want, page)
		}
	}
	if strings.Contains(page, "<details") || strings.Contains(page, "badges") || strings.Count(page, "Recorded context diff") != 1 {
		t.Error("expected one visible diff with its own signed headings")
	}
}

func TestDriftFollowsCitedMemberAndRequiresProof(t *testing.T) {
	f := finding{ID: "shadow", Desc: "Attaches a shadow root", Crit: 3, From: []compactSource{{File: 36}}}
	root := cleaveFile{Findings: []finding{f}}
	member := cleaveFile{ID: 36, Path: "lib.so!!##javascript@0x123", FileType: "javascript"}
	before := []cleaveFile{{}}
	after := []cleaveFile{root, member}
	pairs := []driftPair{{name: "other", new: &cleaveFile{ID: 1, Risk: 100}}, {name: member.Path, new: &member}}
	prioritizeDriftSources(pairs, before, after)
	if pairs[0].new.ID != 36 {
		t.Fatal("missing cited member")
	}
	member.Findings = []finding{{ID: f.ID, Desc: f.Desc, Crit: f.Crit, Spans: [][2]int64{{605, 12}}}}
	compare := func() driftView {
		var v driftView
		v.compare([]driftPair{{name: "root", old: &before[0], new: &root}, {name: member.Path, new: &member}})
		return v
	}
	if v := compare(); len(v.FileViews) != 0 {
		t.Fatal("offset without source shown as a change")
	}
	code := strings.Repeat("next;\n", 100) + "node.attachShadow({});\n"
	member.Ctx = []contextWindow{{Line: new(int64(1)), Data: []byte(code)}}
	v := compare()
	if len(v.FileViews) != 1 || v.FileViews[0].Path != member.Path {
		t.Fatalf("wanted the member, got %+v", v.FileViews)
	}
	w := v.FileViews[0].Windows[0]
	if len(w.Changes) != 1 || w.Changes[0].Kind != "added" || w.Blocks[0].Diff || w.Blocks[0].Rows[2].Loc != "101" || w.Blocks[0].Rows[2].Crit != "notable" {
		t.Fatalf("expected actual matching line without claiming a two-sided diff: %+v", w)
	}
}

func TestHostileJudgeMarks(t *testing.T) {
	sha, base := hexDigest("new"), hexDigest("old")
	opinion := func(class string) store.Opinion {
		return store.Opinion{Class: class, Outcome: "ok", Ruleset: "r1", Summary: json.RawMessage(`{"base":"` + base + `"}`)}
	}
	stale := opinion("hostile")
	stale.Ruleset = "old"
	failed := opinion("hostile")
	failed.Outcome = "error"
	for _, tc := range []struct {
		name       string
		rules, llm store.Opinion
		want       judgeMarks
	}{
		{"neither", opinion("suspicious"), opinion("benign"), judgeMarks{}},
		{"rules", opinion("hostile"), stale, judgeMarks{Heuristic: true}},
		{"llm", store.Opinion{}, opinion("hostile"), judgeMarks{LLM: true}},
		{"both", opinion("hostile"), opinion("hostile"), judgeMarks{Heuristic: true, LLM: true}},
		{"failed", failed, store.Opinion{}, judgeMarks{}},
	} {
		ops := map[string]store.Opinion{"drift_heuristic": tc.rules, "drift_llm": tc.llm}
		if got := hostileJudges(sha, ops); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
		if got := hostileJudges(base, ops); got != (judgeMarks{}) {
			t.Errorf("%s: self comparison marked %+v", tc.name, got)
		}
	}
}

func TestJudgeMarksOnFiles(t *testing.T) {
	tmpl := parseForTest(t, "fallout.html")
	r := hostileRow(testSHAHero, "npm", "npm", "", "demo", 0)
	r.Version, r.PURLBase, r.Corroborated = "1", "pkg:npm/demo", true
	r.JudgeMarks = judgeMarks{Heuristic: true, LLM: true, ClamAV: true}
	const arrow = `aria-label="Drift Heuristics rated this file hostile"`
	const crystal = `aria-label="Drift LLM rated this file hostile"`
	const clam = `aria-label="ClamAV rated this file hostile"`
	home := parseForTest(t, "home.html")
	render := func(name string, data any) string {
		t.Helper()
		var b bytes.Buffer
		page := tmpl
		if name == "homerow" {
			page = home
		}
		if err := page.ExecuteTemplate(&b, name, data); err != nil {
			t.Fatal(err)
		}
		for _, mark := range []string{arrow, crystal, clam, "🦪", "🔮"} {
			if strings.Count(b.String(), mark) != 1 {
				t.Errorf("expected one %s in %s", mark, b.String())
			}
		}
		return b.String()
	}
	if !strings.Contains(render("listrow", r), `aria-label="Sighted elsewhere"`) {
		t.Error("lost sighting beside judge marks")
	}
	render("homerow", falloutRow{feedRow: r})
	s := r
	s.SHA256, s.Filename = testSHABare, "other.tgz"
	r.JudgeMarks.LLM, s.JudgeMarks.Heuristic, s.JudgeMarks.ClamAV = false, false, false
	folded := foldReleaseGroup([]feedRow{r, s})
	for _, page := range []string{
		render("listrow", folded),
		render("thread", falloutRow{feedRow: folded, Members: []feedRow{folded}}),
	} {
		for hash, mark := range map[string]string{r.SHA256: arrow, s.SHA256: crystal} {
			_, tail, ok := strings.Cut(page, hash+"</a>")
			line, _, _ := strings.Cut(tail, "</span>")
			if !ok || !strings.Contains(line, mark) {
				t.Errorf("missing %s on hash %s in %s", mark, hash, page)
			}
		}
	}
	render("thread", falloutRow{feedRow: r, Members: []feedRow{r, s}})
}
