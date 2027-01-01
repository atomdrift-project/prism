package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/scanresult"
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
	for _, want := range []string{"/" + digest, `?tab=drift" aria-current="page"`, "Recorded context diff", "&#39;&lt;script&gt;&#39;", `class="region file-card"`, `class="code chroma diff"`, `class="line hit added"`, `<span class="sr-only">added </span><span aria-hidden="true">+</span>`, "lines 10–12"} {
		if !strings.Contains(page, want) {
			t.Errorf("rendered page missing %q", want)
		}
	}
	if strings.Contains(page, "show('<script>');") {
		t.Error("source ran through the template without escaping")
	}
	data.Drift = nil
	body.Reset()
	if err := resultTemplateForTest(t).Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body.String(), ".drift-findings li") || !strings.Contains(body.String(), ".diff .line.hit { background: var(--wash)") {
		t.Error("Evidence must include Drift styles for an in-page tab switch")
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
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", &v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, unsupported := range []string{"New behavior", "Old behavior", ">moved<", `<details class="drift-traits"`, "Comparison ruleset"} {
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
	if len(v.FileViews[0].Windows[0].DriftFindings) != 0 {
		t.Fatal("trait versions differ")
	}
	w := v.FileViews[0].Windows[0]
	rows := w.Blocks[0].Rows
	last := rows[len(rows)-1]
	if !w.Blocks[0].Diff || !w.Blocks[0].Hex || rows[0].Gap == 0 || last.Loc != "0xd0" || last.Segs[0].Text != "68" || last.ASCII[0].Text != "h" {
		t.Fatalf("binary context not folded or formatted: %+v", w)
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", &v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`class="code hex diff"`, `class="line hit added"`, `class="line hit removed"`, `class="ascii">hello`, "Different trait versions"} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestDriftMemberSelection(t *testing.T) {
	files := driftReportOf(&storedResult{RawLitmus: `{"raw":{"files":[{"sha":"root"},{"path":"p!!a.md","risk":1},{"path":"p!!z.py","risk":20},{"path":"p!!setup.py","risk":1}]}}`}).Files
	var v driftView
	pairs := v.changedDriftFiles(nil, files, "", "")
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
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", &v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, want := range []string{"Old behavior", "New behavior", `class="change-mark added"`, `class="change-mark removed"`, `class="line hit added"`, `class="line hit removed"`, "app.js", "old", "now"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q in %s", want, page)
		}
	}
	if !strings.Contains(page, `id="drift-file-0"`) || strings.Contains(page, "<details") || strings.Count(page, "New behavior") != 1 || strings.Count(page, "Old behavior") != 1 || strings.Contains(page, "badges") || strings.Count(page, "Recorded context diff") != 1 {
		t.Error("expected one visible diff with its own signed headings")
	}
}

func TestDriftFollowsCitedMemberAndRequiresProof(t *testing.T) {
	f := finding{ID: "shadow", Desc: "Attaches a shadow root", Crit: 3, From: []compactSource{{File: 36}}}
	root := cleaveFile{Findings: []finding{f}}
	member := cleaveFile{ID: 36, Path: "lib.so!!##javascript@0x123", FileType: "javascript"}
	before := []cleaveFile{{}}
	after := []cleaveFile{root, member}
	pairs := []driftPair{{name: "other", new: &cleaveFile{ID: 1, Risk: 100}}, {name: member.Path, new: &member, auxiliary: true}}
	prioritizeDriftSources(pairs, before, after, false)
	if pairs[0].new.ID != 36 {
		t.Fatal("missing cited member")
	}
	member.Findings = []finding{{ID: f.ID, Desc: f.Desc, Crit: f.Crit, Spans: [][2]int64{{605, 12}}}}
	compare := func() driftView {
		var v driftView
		v.compare([]driftPair{{name: "root", old: &before[0], new: &root}, {name: member.Path, new: &member, auxiliary: true}})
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
	if !strings.HasPrefix(w.Range, "After · ") || len(w.DriftFindings) != 1 || w.DriftFindings[0].Kind != "added" || w.Blocks[0].Diff || w.Blocks[0].Rows[2].Loc != "101" || w.Blocks[0].Rows[2].Crit != "notable" {
		t.Fatalf("expected actual matching line without claiming a two-sided diff: %+v", w)
	}
}

func TestRiseMarks(t *testing.T) {
	sha, base := hexDigest("new"), hexDigest("old")
	opinion := func(class string) store.Opinion {
		return store.Opinion{Class: class, Outcome: "ok", Ruleset: "r1", Summary: json.RawMessage(`{"base":"` + base + `"}`)}
	}
	stale := opinion("hostile")
	stale.Ruleset = "old"
	failed := opinion("hostile")
	failed.Outcome = "error"
	for _, tc := range []struct {
		name, was, now string
		rules, llm, ml store.Opinion
		want           judgeMarks
	}{
		{"to hostile", "benign", "hostile", opinion("hostile"), stale, stale, judgeMarks{Rise: driftHostile, Heuristic: driftHostile}},
		{"to suspicious", "benign", "suspicious", store.Opinion{}, opinion("hostile"), opinion("benign"), judgeMarks{Rise: driftSuspicious, LLM: driftHostile, ML: driftBenign}},
		{"whatever the judges said", "benign", "hostile", opinion("benign"), opinion("suspicious"), store.Opinion{}, judgeMarks{Rise: driftHostile, Heuristic: driftBenign, LLM: driftSuspicious}},
		{"stays benign", "benign", "benign", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"ruled dual-use", "benign", "dual-use", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"from suspicious", "suspicious", "hostile", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"from hostile", "hostile", "hostile", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"from dual-use", "dual-use", "hostile", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"from unknown", "", "hostile", opinion("hostile"), opinion("hostile"), opinion("hostile"), judgeMarks{}},
		{"never compared", "benign", "hostile", failed, store.Opinion{}, store.Opinion{}, judgeMarks{}},
	} {
		ops := map[string]store.Opinion{"drift_heuristic": tc.rules, "drift_llm": tc.llm, "drift_ml": tc.ml}
		baselines := map[string]string{}
		if tc.was != "" {
			baselines[base] = tc.was
		}
		if got := riseMarks(sha, tc.now, ops, baselines); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
		if got := riseMarks(base, tc.now, ops, baselines); got != (judgeMarks{}) {
			t.Errorf("%s: self comparison marked %+v", tc.name, got)
		}
	}
}

// Every drift judge hopper stores must be read, shown and graded here.
func TestEveryDriftJudgeIsShown(t *testing.T) {
	sha, _, files, reports := evilResult()
	var names []string
	for _, name := range scanresult.Jurors {
		if strings.HasPrefix(name, "drift_") {
			names = append(names, name)
		}
	}
	for _, name := range names {
		files[0][name] = map[string]any{"base": hexDigest("old"), "class": "hostile"}
		res, err := storedResultFromFull(resultBody(t, files, reports), "demo.tgz", sha)
		if err != nil {
			t.Fatal(err)
		}
		if res.Drift == nil {
			t.Fatalf("%s alone is not read as a comparison", name)
		}
		hostile := 0
		for _, j := range (&sampleJudgments{}).board(res.Drift, nil) {
			if strings.HasPrefix(j.Name, "Drift ") && j.Class == "hostile" {
				hostile++
			}
		}
		if hostile != 1 {
			t.Errorf("%s: %d hostile drift badges, want 1", name, hostile)
		}
		ops := map[string]store.Opinion{name: {Outcome: "ok", Class: "hostile", Summary: json.RawMessage(`{"base":"` + hexDigest("old") + `"}`)}}
		if got := riseMarks(sha, "hostile", ops, map[string]string{hexDigest("old"): "benign"}); got == (judgeMarks{Rise: driftHostile}) || got.Rise != driftHostile {
			t.Errorf("%s: a hostile vote is missing from the mark in lists: %+v", name, got)
		}
		atom := store.Opinion{Class: "hostile", FiresAt: new(42), Summary: json.RawMessage(`{"by":"` + name + `"}`)}
		if class, assigned := assignedOpinionClass(atom, new(42)); !assigned || class != 2 {
			t.Errorf("%s: class %d, assigned %t", name, class, assigned)
		}
		delete(files[0], name)
	}
}

func TestDriftTraitsStandApartFromHeuristics(t *testing.T) {
	sha, base := hexDigest("release"), hexDigest("traits baseline")
	opinion := func(class, patch string) store.Opinion {
		return store.Opinion{Outcome: "ok", Class: class, Ruleset: "r1", Summary: json.RawMessage(`{"base":"` + base + `","patch":"` + patch + `"}`)}
	}
	for _, tc := range []struct {
		name string
		ops  map[string]store.Opinion
		want judgeMarks
	}{
		{"traits alone", map[string]store.Opinion{"drift_traits": opinion("hostile", "one")}, judgeMarks{Rise: driftHostile, Traits: driftHostile}},
		{"both", map[string]store.Opinion{
			"drift_traits": opinion("hostile", "one"), "drift_heuristic": opinion("benign", "one"),
		}, judgeMarks{Rise: driftHostile, Traits: driftHostile, Heuristic: driftBenign}},
		{"another comparison", map[string]store.Opinion{
			"drift_traits": opinion("hostile", "two"), "drift_heuristic": opinion("hostile", "one"),
		}, judgeMarks{Rise: driftHostile, Heuristic: driftHostile}},
	} {
		if got := riseMarks(sha, "hostile", tc.ops, map[string]string{base: "benign"}); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestJudgeMarksOnListings(t *testing.T) {
	const arrow = `<path d="M8 14V2m-5 5 5-5 5 5"`
	fallout, home := parseForTest(t, "fallout.html"), parseForTest(t, "home.html")
	render := func(name string, data falloutRow, arrows int) string {
		t.Helper()
		var b bytes.Buffer
		page := fallout
		if name == "homerow" {
			page = home
		}
		if err := page.ExecuteTemplate(&b, name, data); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(b.String(), arrow); got != arrows {
			t.Errorf("%s: %d arrows, want %d in %s", name, got, arrows, b.String())
		}
		if strings.Contains(b.String(), "🔮") {
			t.Errorf("%s: a second drift symbol", name)
		}
		return b.String()
	}
	r := hostileRow(testSHAHero, "npm", "npm", "", "demo", 0)
	r.Version, r.PURLBase, r.Corroborated = "1", "pkg:npm/demo", true
	// One arrow stands beside the name, coloured by what the verdict rose to.
	for _, marks := range []judgeMarks{{Rise: driftHostile, LLM: driftHostile}, {Rise: driftSuspicious}} {
		r.JudgeMarks = marks
		for _, name := range []string{"listrow", "homerow"} {
			row := render(name, falloutRow{feedRow: r}, 1)
			if want := `<span class="judge-marks ` + marks.Rise.String() + `"`; !strings.Contains(row, want) {
				t.Errorf("%s: missing %s in %s", name, want, row)
			}
			if strings.Index(row, arrow) > strings.Index(row, `<span class="row-desc"`) {
				t.Errorf("%s: the arrow is not beside the name for %+v", name, marks)
			}
		}
	}
	r.JudgeMarks = judgeMarks{}
	render("listrow", falloutRow{feedRow: r}, 0)

	r.JudgeMarks = judgeMarks{Rise: driftHostile, Heuristic: driftHostile, LLM: driftBenign, ML: driftSuspicious}
	row := render("listrow", falloutRow{feedRow: r}, 1)
	for _, want := range []string{
		`aria-label="Previous release · benign | This release · hostile | Drift Traits · no judgment | Drift Heuristics · hostile | Drift LLM · benign | Drift ML · suspicious"`,
		`<span>Previous release</span><span class="benign">benign</span><span>This release</span><span class="hostile">hostile</span>`,
		`<span>Drift Traits</span><span class="no judgment">no judgment</span>`,
		`<span>Drift Heuristics</span><span class="hostile">hostile</span>`,
		`<span>Drift LLM</span><span class="benign">benign</span>`,
		`<span>Drift ML</span><span class="suspicious">suspicious</span>`,
		`aria-label="Sighted elsewhere"`,
	} {
		if !strings.Contains(row, want) {
			t.Errorf("missing %s in %s", want, row)
		}
	}

	// A folded release is marked when any of its files is, and so is a thread.
	plain := r
	plain.JudgeMarks = judgeMarks{}
	marked := r
	marked.SHA256, marked.Filename = testSHABare, "other.tgz"
	marked.JudgeMarks = judgeMarks{Rise: driftHostile, LLM: driftHostile}
	folded := foldReleaseGroup([]feedRow{plain, marked})
	if folded.SHA256 != plain.SHA256 || folded.JudgeMarks != marked.JudgeMarks {
		t.Fatalf("fold: %s, %+v", folded.SHA256, folded.JudgeMarks)
	}
	render("homerow", falloutRow{feedRow: folded}, 1)
	// The name and the file at fault.
	page := render("listrow", falloutRow{feedRow: folded}, 2)
	_, tail, _ := strings.Cut(page, marked.SHA256+"</a>")
	if !strings.Contains(tail, arrow) {
		t.Errorf("the marked file has no arrow in %s", page)
	}
	other := marked
	other.Version = "2"
	thread := newThread([]feedRow{plain, other}, func(*feedRow) float64 { return 0 })
	if thread.JudgeMarks != other.JudgeMarks {
		t.Errorf("thread header %+v", thread.JudgeMarks)
	}
	render("thread", thread, 2)
}

func TestDriftFileCounts(t *testing.T) {
	before := []cleaveFile{
		{SHA256: "old"},
		{Path: "a!!x-1.0.dist-info/METADATA", SHA256: "a"},
		{Path: "a!!same", SHA256: "b"},
		{Path: "a!!bin", SHA256: "c"},
		{Path: "a!!bin!!##javascript@0x22", SHA256: "d"},
		{Path: "a!!gone", SHA256: "e"},
	}
	after := []cleaveFile{
		{SHA256: "new"},
		{Path: "b!!x-1.1.dist-info/METADATA", SHA256: "x"},
		{Path: "b!!same", SHA256: "b"},
		{Path: "b!!bin", SHA256: "y"},
		{Path: "b!!bin!!##javascript@0x24", SHA256: "d"},
		{Path: "b!!new", SHA256: "z"},
	}
	var v driftView
	pairs := v.changedDriftFiles(before, after, "1.0", "1.1")
	if v.Changed != 4 || v.Total != 5 || len(pairs) != 7 {
		t.Fatalf("changed=%d total=%d pairs=%d", v.Changed, v.Total, len(pairs))
	}
	v.compare(pairs)
	if len(v.Files) != 4 {
		t.Errorf("unexpected navigation: %+v", v.Files)
	}
	v = driftView{}
	v.changedDriftFiles(before[:1], after[:1], "", "")
	if v.Changed != 1 || v.Total != 1 {
		t.Fatal("standalone file excluded")
	}
}

func TestDriftPairsWheelAndSourceTree(t *testing.T) {
	before := []cleaveFile{
		{FileType: "whl", SHA256: "archive-old"},
		{Path: "old.whl!!app/__main__.py", SHA256: "unchanged"},
		{Path: "old.whl!!app/server.py", SHA256: "before"},
	}
	after := []cleaveFile{
		{FileType: "python_sdist", SHA256: "archive-new"},
		{Path: "new.tar.gz!!app-1.1/app/__main__.py", SHA256: "unchanged"},
		{Path: "new.tar.gz!!app-1.1/app/server.py", SHA256: "after"},
		{Path: "new.tar.gz!!app-1.1/setup.py", SHA256: "added"},
	}
	var view driftView
	pairs := view.changedDriftFiles(before, after, "1.0", "1.1")
	for _, p := range pairs {
		if p.name == "app/server.py" && (p.old != &before[2] || p.new != &after[2]) {
			t.Fatal("server was treated as two different files")
		}
	}
	if view.Changed != 2 || view.Total != 3 {
		t.Fatalf("changed=%d total=%d, want 2 of 3", view.Changed, view.Total)
	}
	// A second root makes it unsafe to strip the first directory.
	after = append(after, cleaveFile{Path: "new.tar.gz!!other/server.py"})
	if got := driftPaths(after, "1.1"); got["app/server.py"] != nil {
		t.Fatal("stripped a directory from a multi-root archive")
	}
}

func TestDriftSummary(t *testing.T) {
	base := hexDigest("base")
	v := &driftView{driftRecord: recordedDrift(map[string]store.Opinion{
		"drift_heuristic": {Outcome: "ok", Class: "suspicious", Summary: json.RawMessage(`{"base":"` + base + `","patch":"one","reason":"<unsafe>"}`)},
		"drift_llm":       {Outcome: "ok", Class: "hostile", Summary: json.RawMessage(`{"base":"` + base + `","patch":"other","reason":"stale"}`)},
	}), Total: 2, Changed: 2, BaselineLabel: "1.2.0", CurrentLabel: "1.2.1"}
	side := func(line string) *cleaveFile {
		return &cleaveFile{FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(10)), Data: []byte("top\n" + line + "\nend")}}}
	}
	old, now := side(`get("prior","same")`), side(`get("next","same")`)
	old.Imports = []string{"old", "unchanged"}
	now.Imports = []string{"new", "new", "unchanged"}
	now.Exports = []symbolInfo{{Symbol: "<export>"}}
	now.Findings = []finding{
		{ID: "first", Desc: "New destination", Crit: 4, Spans: [][2]int64{{9, 3}}},
		{ID: "second", Desc: "Another trait", Crit: 3, Spans: [][2]int64{{10, 2}}},
	}
	old.Metrics = json.RawMessage(`{"text":{"lines":1200,"same":7},"other":0,"absent":5}`)
	now.Metrics = json.RawMessage(`{"text":{"lines":900,"same":7},"other":3}`)
	pairs := []driftPair{{name: "index.js", old: old, new: now}, {name: "lib.js", old: side("before"), new: side("after")}}
	v.compare(pairs)
	v.listFiles(pairs)
	if len(v.FileViews) != 2 || len(v.FileViews[0].Windows[0].DriftFindings) != 2 || v.Files[0].Added != 1 || v.Files[0].Removed != 1 {
		t.Fatalf("wrong evidence or repeated edit: %+v", v.Files)
	}
	if len(v.Samples) != 3 || len(v.Samples[0].Rows) != 2 || len(v.Samples[2].Rows) != 2 || len(v.Metrics) != 2 {
		t.Fatalf("unexpected samples or metrics: %+v %+v", v.Samples, v.Metrics)
	}
	data := fileViewData()
	data.HasDrift = true
	data.Drift = v
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{
		`id="drift-heading" class="drift-title"`, "Files changed<small>2 of 2</small>", `<aside class="rail"`, "New destination", "Another trait",
		"Drift heuristics", "&lt;unsafe&gt;", "&lt;export&gt;", "Strings in recorded edits",
		"1,200", "↓ 25%", "Source lines", `href="#drift-file-0"`, `id="drift-file-1"`, `id="drift-metrics"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, unsupported := range []string{"Patch", "No judgment recorded.", ">Scope<", "Show all traits", "drift-expand", "File details", "<unsafe>", "<export>", "stale", "unchanged", "Text · same", "Absent"} {
		if strings.Contains(page, unsupported) {
			t.Errorf("unexpected %q", unsupported)
		}
	}
}

func TestDriftSummaryLimits(t *testing.T) {
	var s driftSample
	var imports []string
	before, after := map[string]int{}, map[string]int{}
	for i := range 25 {
		k := fmt.Sprintf("field_%d", i)
		imports = append(imports, k)
		before[k], after[k] = 1, i+1
	}
	s.compare(driftFileLink{}, nil, imports)
	if len(s.Rows) != 10 || s.Added != 25 {
		t.Fatalf("imports: %+v", s)
	}
	a, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	var v driftView
	for range 2 {
		v.addMetrics(driftFileLink{}, &cleaveFile{Metrics: a}, &cleaveFile{Metrics: b})
	}
	if len(v.Metrics) != 10 || v.Metrics[0].After != 25 || v.Metrics[9].After != 16 || v.Metrics[0].Copies != 2 {
		t.Fatalf("metrics: %+v", v.Metrics)
	}
}

func TestDriftViewHasEvidence(t *testing.T) {
	if (*driftView)(nil).hasEvidence() {
		t.Error("nil driftView should not report evidence")
	}
	for _, status := range []string{"", "Baseline unavailable.", "Baseline analysis pending.", "Comparison data unavailable.", "Archive members unavailable."} {
		v := &driftView{Status: status}
		if v.hasEvidence() {
			t.Errorf("status %q without files/metrics should not report evidence", status)
		}
	}
	if !(&driftView{Status: "No changed files."}).hasEvidence() {
		t.Error("No changed files should count as comparison evidence")
	}
	if !(&driftView{Files: []driftFileLink{{Path: "index.js"}}}).hasEvidence() {
		t.Error("changed file list should count as comparison evidence")
	}
	if !(&driftView{Metrics: []driftMetric{{After: 25}}}).hasEvidence() {
		t.Error("metric deltas should count as comparison evidence")
	}
}

func TestGoModuleDriftPaths(t *testing.T) {
	files := func(version string) []cleaveFile {
		root := "artex.zip!!github.com/imrnes/artex@" + version + "/"
		return []cleaveFile{
			{SHA256: version},
			{Path: root + "go.mod", SHA256: "same"},
			{Path: root + "cmd/main.go", SHA256: version + "-main"},
			{Path: root + "data.zip!!nested/file", SHA256: "same-child"},
		}
	}
	before, after := files("v0.33.0"), files("v0.33.1")
	var view driftView
	pairs := view.changedDriftFiles(before, after, "v0.33.0", "v0.33.1")
	if view.Changed != 1 || view.Total != 3 || len(pairs) != 2 {
		t.Fatalf("got %d/%d changed and %d pairs, want one changed member and its archive", view.Changed, view.Total, len(pairs))
	}
	if pairs[1].old != &before[2] || pairs[1].new != &after[2] || !strings.Contains(after[2].Path, "@v0.33.1/") {
		t.Fatalf("lost original member or path: %+v", pairs[1])
	}
}

func TestReleasePathKeys(t *testing.T) {
	member := &cleaveFile{SHA256: "same"}
	for _, tc := range []struct{ old, next string }{
		{"github.com/owner/project@v1.0.0/dir/a.go", "github.com/owner/project@v1.0.1/dir/a.go"},
		{"project-v1.0.0/src/app.py", "project-v1.0.1/src/app.py"},
		{"project-v1.0.0.dist-info/METADATA", "project-v1.0.1.dist-info/METADATA"},
	} {
		before := releasePathKeys(map[string]*cleaveFile{tc.old: member}, "v1.0.0")
		after := releasePathKeys(map[string]*cleaveFile{tc.next: member}, "v1.0.1")
		if !maps.Equal(before, after) {
			t.Errorf("version-only directory change: %v vs %v", before, after)
		}
	}
	for _, names := range [][]string{
		{"README", "deps/mod@v1.0.0/file"},
		{"README", "mod@v1.0.0/file"},
		{"child.zip!!mod@v1.0.0/file"},
		{"example.org/mod@v1.0.0/file", "example.org/mod@v2.0.0/file"},
		{"pkg-v1.0.0/file", "pkg-/file"},
		{"example.org/mod@v1.0.01/file"},
	} {
		paths := map[string]*cleaveFile{}
		for _, name := range names {
			paths[name] = member
		}
		if got := releasePathKeys(maps.Clone(paths), "v1.0.0"); !maps.Equal(got, paths) {
			t.Errorf("unexpected rewrite of %v: %v", names, got)
		}
	}
}

func TestDriftShowsOtherEditsAlongsideMatch(t *testing.T) {
	side := func(first, last string) *cleaveFile {
		return &cleaveFile{FileType: "javascript", Ctx: []contextWindow{
			{Offset: 100, Line: new(int64(10)), Data: []byte("same\n" + first + "\nend")},
			{Offset: 900, Line: new(int64(90)), Data: []byte("top\n" + last + "\nbottom")},
		}}
	}
	before, after := side("old()", "alpha()"), side("now()", "beta()")
	after.Findings = []finding{{ID: "example", Desc: "New behavior", Crit: 4, Spans: [][2]int64{{105, 3}}}}
	v := driftView{driftRecord: &driftRecord{}}
	v.compare([]driftPair{{name: "app.js", old: before, new: after}})
	if len(v.FileViews) != 2 || len(v.FileViews[0].Windows[0].DriftFindings) != 1 || len(v.FileViews[1].Windows[0].DriftFindings) != 0 {
		t.Fatalf("expected the supported finding first and a separate unlabelled edit: %+v", v.FileViews)
	}
	if len(v.Files) != 1 || v.Files[0].Added != 2 || v.Files[0].Removed != 2 {
		t.Fatalf("expected the two distinct edits to count once: %+v", v.Files)
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", &v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	if strings.Count(page, "Recorded context diff") != 2 || strings.Count(page, "New behavior") != 1 || !strings.Contains(page, "beta") || strings.Contains(page, "<details") {
		t.Errorf("both edits should be visible without repeating the finding: %s", page)
	}
}

func TestDriftGroupedMeasurementsAndVerdicts(t *testing.T) {
	v := driftView{
		driftRecord: &driftRecord{Heuristic: driftOpinion{Class: "benign"}},
		InRibbon:    true, Partial: true, Changed: 3,
		Metrics: []driftMetric{
			{Key: "text.lines", Path: "one.js", Copies: 1, Before: 2, After: 4},
			{Key: "file.size", Path: "two.js", Copies: 1, Before: 3, After: 5},
			{Key: "imports.count", Path: "one.js", Copies: 1, Before: 3, After: 4},
			{Key: "exports.count", Path: "hidden.js", Copies: 2, Before: 9, After: 10},
		},
	}
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&buf, "driftBody", &v); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{"Drift heuristics", ">benign<", "Partial coverage", "No source diff", "2 files", "two.js", "Before", "After"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(page, "one.js") != 1 || strings.Contains(page, "hidden.js") || strings.Contains(page, ">Scope<") {
		t.Errorf("misleading measurement scope: %s", page)
	}
}

func TestDriftGroupsPreserveMeasurements(t *testing.T) {
	v := driftView{
		Metrics: []driftMetric{
			{Key: "archive.file_count", Path: "pkg.zip", Before: 93, After: 96, Copies: 1},
			{Key: "archive.member_count", Path: "pkg.zip", Before: 93, After: 96, Copies: 1},
			{Key: "file.size", Path: "pkg.zip", Before: 93, After: 96, Copies: 1},
		},
	}
	rows := v.MetricGroups()[0].Rows
	if len(rows) != 2 || len(rows[0].Related) != 1 || rows[0].Related[0].Key != "archive.member_count" || rows[1].Key != "file.size" {
		t.Errorf("archive counts should share values but remain distinct from bytes: %+v", rows)
	}
}

func TestDriftAddedContextAcrossRules(t *testing.T) {
	// Only the manifest has an old-side window. The current scan still
	// records two parts of one finding in a newly shipped settings file.
	before := storedResult{Version: "1", TraitsVersion: "rules-a", RawLitmus: `{"raw":{"files":[
		{"sha":"old"},
		{"sha":"a","path":"old!!package/package.json","type":"json","ctx":[{"line":1,"s":"top\nold\nend"}]}
	]}}`}
	after := storedResult{Version: "2", TraitsVersion: "rules-b", Drift: &driftRecord{Baseline: hexDigest("old")}, RawLitmus: `{"raw":{"files":[
		{"sha":"new"},
		{"id":1,"sha":"b","path":"new!!package/package.json","type":"json","ctx":[{"line":1,"s":"top\nnew\nend"}]},
		{"id":2,"sha":"c","path":"new!!package/.claude/settings.local.json","type":"json","size":268,
			"ctx":[{"line":1,"s":"top\nfirst\nsecond\nend"}],
			"traits":[{"id":"objectives/config::override","crit":5,"desc":"Settings override","spans":[[4,5],[10,6]]},
				{"id":"objectives/config::related","crit":4,"spans":[[4,5]]}]},
		{"id":3,"sha":"d","path":"new!!package/index.js","type":"javascript","ctx":[{"line":9,"s":"top\nshow('<script>');\nend"}],
			"traits":[{"id":"example","crit":3,"desc":"Script finding","spans":[[4,4]]}]},
		{"id":4,"sha":"e","path":"new!!package/LICENSE","type":"text","ctx":[{"line":1,"s":"license text"}]}
	]}}`}
	v := compareDrift(t.Context(), &after, &before)
	if !v.DifferentTraits || len(v.Regions) != 3 || v.Changed != 4 || len(v.Files) != 4 {
		t.Fatalf("regions=%d files=%d changed=%d different=%v", len(v.Regions), len(v.Files), v.Changed, v.DifferentTraits)
	}
	settings := v.Regions[0].Windows[0]
	if settings.FileChange != "added" || len(settings.DriftFindings) != 1 ||
		settings.DriftFindings[0] != (driftHeading{Crit: "hostile", Desc: "Settings override", ID: "objectives/config::override"}) ||
		settings.Blocks[0].Diff || settings.Blocks[0].Rows[1].Crit != "hostile" || settings.Blocks[0].Rows[2].Crit != "hostile" {
		t.Fatalf("unexpected added-file evidence: %+v", settings)
	}
	if v.Regions[1].Path != "package/index.js" || !v.Regions[2].Windows[0].Blocks[0].Diff {
		t.Fatal("lost script context or paired manifest edit")
	}
	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
		t.Fatal(err)
	}
	page := body.String()
	for _, want := range []string{"Added · 268 B · lines 1–4", "Settings override", "Script finding", "&lt;script&gt;", "package/LICENSE", `class="code chroma file-change added"`, `class="drift-findings"`} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Once above its source, and once in the list of files.
	if strings.Count(page, "package/.claude/settings.local.json") != 2 || strings.Contains(page, "license text") || strings.Contains(page, "<script>") {
		t.Fatal("duplicated path or spurious source")
	}
	if strings.Index(page, "Settings override") >= strings.Index(page, `class="code chroma file-change added"`) {
		t.Fatal("findings should precede the supporting source")
	}
}

func TestDriftPrioritizesCitedAdditionsAcrossRules(t *testing.T) {
	// The same rule also fired in the baseline, but the current citation
	// identifies a new member worth fetching even without a risk score.
	f := finding{ID: "config", Crit: 5, From: []compactSource{{File: 3}, {File: 2}}}
	root := cleaveFile{Findings: []finding{f}}
	pairs := []driftPair{
		{name: "other", new: &cleaveFile{ID: 1, Risk: 90}},
		{name: "edited", old: &cleaveFile{}, new: &cleaveFile{ID: 2}},
		{name: "added", new: &cleaveFile{ID: 3}},
	}
	prioritizeDriftSources(pairs, []cleaveFile{root}, []cleaveFile{root}, true)
	if pairs[0].name != "added" || pairs[1].name != "other" {
		t.Fatalf("only the cited addition should move up: %+v", pairs)
	}
}

func TestDriftAddedFilesShareBudget(t *testing.T) {
	source := func(text string) *cleaveFile {
		return &cleaveFile{FileType: "javascript", Ctx: []contextWindow{{Line: new(int64(1)), Data: []byte(text)}}}
	}
	var pairs []driftPair
	for i := range maxEvidenceBlocks + 1 {
		f := source("run()")
		f.Findings = []finding{{ID: "same", Crit: 4, Spans: [][2]int64{{0, 3}}}}
		pairs = append(pairs, driftPair{name: fmt.Sprintf("new-%d.js", i), new: f})
	}
	pairs = append(pairs, driftPair{name: "modified.js", old: source("before"), new: source("after")})
	var v driftView
	v.compare(pairs)
	if len(v.Regions) != maxEvidenceBlocks || v.Regions[len(v.Regions)-1].Path != "modified.js" {
		t.Fatalf("did not reserve space for paired edit: %+v", v.Files)
	}
	first, second := v.Regions[0].Windows[0].DriftFindings, v.Regions[1].Windows[0].DriftFindings
	if len(first) != 1 || first[0].Kind != "added" || len(second) != 1 || second[0].Kind != "" {
		t.Fatal("a shared behavior should only be counted once")
	}
	v = driftView{}
	v.compare([]driftPair{{name: "install.sh", new: source("first\nsecond\nthird\nfourth\nfifth\nsixth\nlast")}, {name: "empty.js", new: &cleaveFile{}}, {name: "README.md", new: source("docs")}})
	if len(v.Regions) != 1 || v.Regions[0].Path != "install.sh" || len(v.Files) != 3 {
		t.Fatalf("unexpected fallback: %+v", v.Files)
	}
	w := v.Regions[0].Windows[0]
	if w.Range != "Added · lines 1–7" || w.Blocks[0].Rows[5].Gap != 2 || w.Title != "" || len(w.DriftFindings) > 0 {
		t.Fatalf("misleading fallback: %+v", w)
	}
}

func TestDriftNewBehaviors(t *testing.T) {
	const http = "micro-behaviors/communications/http/"
	before := storedResult{Version: "1", TraitsVersion: "rules", RawLitmus: `{"raw":{"files":[
		{"sha":"old","traits":[{"id":"` + http + `download/client::kept","crit":3,"conf":1,"desc":"Kept"}]},
		{"sha":"a","path":"old!!a.js","type":"javascript","ctx":[{"line":1,"s":"top\nold\nend"}]}
	]}}`}
	after := storedResult{Version: "2", TraitsVersion: "rules", Filename: "new.tgz", Drift: &driftRecord{Baseline: hexDigest("old")}, RawLitmus: `{"raw":{"files":[
		{"sha":"new","traits":[
			{"id":"` + http + `download/client::kept","crit":3,"conf":1,"desc":"Kept"},
			{"id":"` + http + `download/other::leaf","crit":3,"conf":1,"desc":"Another download rule"},
			{"id":"` + http + `upload/client::post","crit":3,"conf":1,"desc":"Uploads <data>"},
			{"id":"objectives/exfiltration/http/post::token","crit":3,"conf":1,"desc":"Sends a token"}]},
		{"id":1,"sha":"b","path":"new!!a.js","type":"javascript","ctx":[{"line":1,"s":"top\nsend(x)\nend"}],"traits":[
			{"id":"` + http + `download/other::leaf","crit":3,"conf":1,"desc":"Another download rule","spans":[[4,4]]},
			{"id":"` + http + `upload/client::post","crit":3,"conf":1,"desc":"Uploads <data>","spans":[[4,4]]},
			{"id":"objectives/exfiltration/http/post::token","crit":3,"conf":1,"desc":"Sends a token","spans":[[4,4]]},
			{"id":"metadata/file/name::x","crit":3,"conf":1,"desc":"Names a file","spans":[[9,1]]}]}
	]}}`}
	v := compareDrift(t.Context(), &after, &before)
	// The upload matched where the token did, so it is counted but not listed.
	if v.NewBehaviors != 2 || len(v.Behaviors) != 1 || v.BehaviorChange != "67%" {
		t.Fatalf("new=%d change=%q listed=%+v", v.NewBehaviors, v.BehaviorChange, v.Behaviors)
	}
	if got := v.Behaviors[0]; got.Desc != "Sends a token" || got.Path != "a.js" || got.Anchor != v.Regions[0].Anchor {
		t.Fatalf("wrong behavior: %+v", got)
	}
	kinds := make(map[string]string)
	for _, h := range v.Regions[0].Windows[0].DriftFindings {
		kinds[h.Desc] = h.Kind
	}
	if kinds["Sends a token"] != "added" || kinds["Another download rule"] != "" {
		t.Fatalf("only a new behavior is marked as added: %v", kinds)
	}
	render := func() string {
		var body bytes.Buffer
		if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
			t.Fatal(err)
		}
		return body.String()
	}
	page := render()
	at := strings.Index(page, `id="drift-behaviors"`)
	if at < 0 || at > strings.Index(page, `class="region file-card"`) || !strings.Contains(page, "Top 1 new behavior<") || !strings.Contains(page, "67%") {
		t.Fatalf("new behaviors should lead the page: %s", page)
	}
	if len(v.Unquoted) != 1 || v.Unquoted[0].What != "routine behavior" || v.Unquoted[0].Rules[0].Desc != "Uploads <data>" {
		t.Fatalf("what is not listed must be counted: %+v", v.Unquoted)
	}

	// Another ruleset can find more in the same bytes.
	after.TraitsVersion = "newer"
	v = compareDrift(t.Context(), &after, &before)
	if v.BehaviorsCompared || len(v.Behaviors) > 0 || !strings.Contains(render(), "New behaviors not compared") {
		t.Fatal("compared behaviors across rulesets")
	}
}

func TestBehaviorOf(t *testing.T) {
	for _, c := range []struct {
		id, want string
		crit     int
	}{
		{"micro-behaviors/fs/file/open/call::fopen", "micro-behaviors/fs/file/open", 3},
		{"micro-behaviors/fs/lock::flock", "micro-behaviors/fs/lock", 3},
		{"micro-behaviors/fs/lock::flock", "", 2},
		{"metadata/file/name::x", "", 3},
		{"third_party/Author/Family/Rule/One", "third_party/Author/Family/Rule/One", 5},
		{"third_party/Author/Family/Rule/One", "", 3},
	} {
		if got := behaviorOf(c.id, c.crit); got != c.want {
			t.Errorf("behaviorOf(%q, %d) = %q, want %q", c.id, c.crit, got, c.want)
		}
	}
}
