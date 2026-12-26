package main

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/mol"
)

func TestWorkflowEvidenceWithExtractedStep(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const report = `{"ml":{"v":"7","files":[]},"llm":{},"raw":{"v":8,"files":[
		{"id":0,"path":"workflow.yml","type":"github_actions","size":19,
		 "ctx":[{"ln":0,"line":1,"col":1,"s":"name: Test workflow"}],
		 "traits":[{"id":"objectives/test/workflow","desc":"Workflow finding","crit":5,"spans":[[6,4]]}]},
		{"id":1,"pid":0,"depth":1,"path":"workflow.yml!!/jobs/test/steps/0/run","type":"shell"}
	]}}`
	data := prepareResultData("workflow.yml", sha, &storedResult{RawLitmus: report, Classification: "hostile"})
	if len(data.FileViews) != 1 || data.FileViews[0].Filename != "workflow.yml" {
		t.Fatalf("expected evidence on the workflow, got %+v", data.FileViews)
	}
	var html bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&html, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, want := range []string{`class="line hit hit-hostile"`, "Workflow finding"} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("workflow evidence missing %q", want)
		}
	}
}

// TestResultPageFromRealScan drives the sample page from a real atomscan
// envelope (paysafe-kyc 1.0.2, a hostile npm package) through the same
// preparation the handler uses, then renders it: the badges name the hostile
// findings, the backbone draws the formula's categories, the evidence regions
// carry titles from the scan's own descriptions, and no trait id leaks into
// the page's prose.
func TestResultPageFromRealScan(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "paysafe-kyc-1.0.2.json"))
	if err != nil {
		t.Fatal(err)
	}
	const sha = "df02dfed9a7504c2024c915a1dc59e6038664e806504b34d151b769c563c1546"
	res := storedResult{
		RawLitmus:      string(raw),
		Classification: "hostile",
		Package:        "paysafe-kyc",
		Version:        "1.0.2",
		Ecosystem:      "javascript",
		Filename:       "paysafe-kyc-1.0.2.tgz",
		SourceURL:      "https://registry.npmjs.org/paysafe-kyc/-/paysafe-kyc-1.0.2.tgz",
		AnalyzedAt:     time.Date(2026, 9, 2, 23, 57, 59, 0, time.UTC),
		CachedAt:       time.Date(2026, 9, 2, 23, 57, 59, 0, time.UTC),
	}
	data := prepareResultData(res.Filename, sha, &res)

	if len(data.Badges) != 2 {
		t.Fatalf("badges = %+v, want the top two hostile findings", data.Badges)
	}
	for _, b := range data.Badges {
		if b.Crit != "hostile" || b.Desc == "" || strings.Contains(b.Desc, "/") {
			t.Errorf("badge %+v: want a hostile finding described in words", b)
		}
	}
	if !strings.Contains(string(data.Formula), "O") || !strings.Contains(desubscriptFormula(string(data.Formula)), "Eu2") {
		t.Errorf("formula = %q, want the scan's tiered formula", data.Formula)
	}
	// The formula links to every file of its shape, whatever its verdict.
	want := "/firehose?" + url.Values{"criticality": {"any"}, "mol": {mol.Shape(string(data.Formula))}}.Encode()
	if data.ShapeURL != want {
		t.Errorf("ShapeURL = %q, want %q", data.ShapeURL, want)
	}
	// The drawing names behaviours, not rule ids: an atom is a trait directory
	// truncated to maleculeDepth, and its hover text is that directory.
	for _, want := range []string{">Eu<", ">Al<", ">Ca<", "<title>objectives/exfiltration/stealer</title>", "stroke-dasharray"} {
		if !strings.Contains(string(data.MaleculeSVG), want) {
			t.Errorf("malecule missing %q", want)
		}
	}
	if data.Summary != "" {
		t.Errorf("summary = %q, want no generated count sentence", data.Summary)
	}
	var titled int
	for _, fv := range data.FileViews {
		for _, w := range fv.Windows {
			if w.Title == "" || w.Range == "" {
				t.Errorf("window in %s lacks a title or range: %+v", fv.Filename, w)
			}
			titled++
		}
	}
	if titled == 0 {
		t.Fatal("no evidence regions were built from the scan's context windows")
	}
	var folded bool
	for _, fv := range data.FileViews {
		for _, w := range fv.Windows {
			for _, b := range w.Blocks {
				for _, r := range b.Rows {
					if r.Gap > 0 {
						folded = true
					}
				}
			}
			if strings.Contains(w.Range, ":") {
				t.Errorf("range %q leaks a column", w.Range)
			}
		}
	}
	if !folded {
		t.Error("a 28-line window with three matches should fold its plain stretches")
	}
	for _, g := range data.ShortProv {
		for _, r := range g.Rows {
			if r.Label == "SHA-256" || r.Label == "URL" || r.Label == "Filename" {
				t.Errorf("rail provenance repeats the header: %+v", r)
			}
		}
	}

	data.Nonce, data.StyleNonce, data.BuildCommit = "n", "s", "test"
	var buf bytes.Buffer
	if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	page := buf.String()
	for _, want := range []string{
		`class="verdict hostile"`, `class="badge hostile"`, `class="region file-card"`, "line hit hit-", `class="compound"`,
		`<span class="v">` + sha + `</span>`, "registry.npmjs.org/paysafe-kyc",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(page, "/firehose?m=") {
		t.Error("page still links to disabled malecule search (/firehose?m=)")
	}
	if out := os.Getenv("PRISM_RENDER_OUT"); out != "" {
		if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLnkInZipShowsEvidence covers a shape that broke the page in review: an
// LNK inside a zip, whose traits match structural facts (lnk.target_path,
// lnk.arguments) rather than byte ranges, so cleave records no spans. The
// findings still have to reach the reader — as badges, and as the context
// window cleave chose to show, which holds the cmd.exe target.
func TestLnkInZipShowsEvidence(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "lnk-in-zip.json"))
	if err != nil {
		t.Fatal(err)
	}
	const sha = "9835e3f3fc652c542e1c33578181a49ebd69c61d35ca922bc53c7650257ab072"
	res := storedResult{
		RawLitmus: string(raw), Classification: "hostile", Filename: sha + ".zip",
		AnalyzedAt: time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC),
		CachedAt:   time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC),
	}
	data := prepareResultData(res.Filename, sha, &res)

	if len(data.Badges) == 0 {
		t.Fatal("a hostile sample must name its findings even when they carry no spans")
	}
	for _, b := range data.Badges {
		if b.Desc == "" || (b.Crit != "hostile" && b.Crit != "suspicious") {
			t.Errorf("badge %+v: want a described finding at suspicious or above", b)
		}
	}
	var lnk *fileView
	for i := range data.FileViews {
		if strings.HasSuffix(data.FileViews[i].Filename, ".lnk") {
			lnk = &data.FileViews[i]
		}
	}
	if lnk == nil {
		t.Fatalf("the LNK member must render its own evidence; views = %+v", data.FileViews)
	}
	if len(lnk.Windows) == 0 || lnk.Windows[0].Title == "" {
		t.Fatalf("the LNK's window must be titled by its strongest finding, got %+v", lnk.Windows)
	}
	for _, v := range data.FileViews {
		if strings.HasSuffix(v.Filename, ".zip") {
			t.Errorf("an archive container's own header is not evidence; got %+v", v)
		}
	}
	var buf bytes.Buffer
	data.Nonce, data.StyleNonce, data.BuildCommit = "n", "s", "test"
	if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	page := buf.String()
	for _, want := range []string{"cmd.exe", `class="badge`, `class="region file-card"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(page, "/firehose?m=") {
		t.Error("page still links to disabled malecule search (/firehose?m=)")
	}
	if out := os.Getenv("PRISM_LNK_OUT"); out != "" {
		if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
