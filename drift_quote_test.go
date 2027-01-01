package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	quotedWorkflow = "on:\n  push:\nenv:\n  VARIABLE_STORE: ${{ toJSON(secrets) }}\n"
	quotedManifest = "{\n\"scripts\": {\n\"preinstall\": \"node setup.js\"\n}\n}"
	quotedSetup    = "const fs = 1;\nrun('payload.js');\n"
)

// quotedRelease is an edited manifest that starts a new script, which starts
// another that hides a workflow.
func quotedRelease(t *testing.T) (v *driftView, payload string) {
	t.Helper()
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	if _, err := w.Write([]byte(quotedWorkflow)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	payload = "use('commonHelper');\nconst w = '" + base64.StdEncoding.EncodeToString(zipped.Bytes()) + "';\n"
	type object = map[string]any
	trait := func(id string, crit int, text, match string) object {
		at := strings.Index(text, match)
		if at < 0 {
			t.Fatalf("%q is not in %q", match, text)
		}
		return object{"id": "objectives/a/b/c/" + id, "crit": crit, "desc": id + ".", "spans": [][2]int{{at, len(match)}}}
	}
	file := func(id int, path, kind, text string, traits ...object) object {
		f := object{"id": id, "sha": hexDigest(text), "path": path, "type": kind, "size": len(text), "traits": traits}
		if text != "" {
			f["ctx"] = []object{{"line": 1, "col": 1, "s": text}}
		}
		return f
	}
	release := func(version string, files ...object) storedResult {
		raw, err := json.Marshal(object{"raw": object{"files": files}})
		if err != nil {
			t.Fatal(err)
		}
		return storedResult{Version: version, TraitsVersion: "rules", Filename: "demo-2.tgz", Classification: "benign", RawLitmus: string(raw)}
	}
	old := "{\n\"scripts\": {\n}\n}"
	before := release("1", file(0, "", "npm", ""), file(1, "old!!package.json", "json", old),
		file(2, "old!!lib.js", "javascript", "use('commonHelper');"))
	hook := trait("hook::starts", 4, quotedManifest, "preinstall")
	hidden := trait("dump::workflow", 5, payload, "';")
	// The match is somewhere in the encoded text.
	hidden["spans"] = [][2]int{{strings.Index(payload, "H4sI") + 30, 20}}
	after := release("2",
		object{"id": 0, "sha": hexDigest("new"), "type": "npm", "size": 9, "traits": []object{
			{"id": "objectives/a/b/c/both::release", "crit": 4, "desc": "Hook and payload", "uses": []int{1}},
			{"id": hook["id"], "crit": 4, "desc": "Starts", "from": []object{{"file": 1}}},
		}},
		file(1, "new!!package.json", "json", quotedManifest, hook),
		file(2, "new!!lib.js", "javascript", "use('commonHelper');"),
		file(3, "new!!setup.js", "javascript", quotedSetup),
		file(4, "new!!payload.js", "javascript", payload, hidden, trait("kept::known", 5, payload, "commonHelper")),
	)
	after.Drift, after.Classification = &driftRecord{Baseline: hexDigest("old")}, "hostile"
	return compareDrift(t.Context(), &after, &before), payload
}

func TestDriftQuotes(t *testing.T) {
	v, payload := quotedRelease(t)
	if !v.Quoted || len(v.Behaviors) != 2 {
		t.Fatalf("behaviors: %+v", v.Behaviors)
	}
	dump := v.Behaviors[0]
	start := strings.Index(payload, "H4sI")
	size := strings.LastIndex(payload, "'") - start
	if want := fmt.Sprintf("tar -xOf demo-2.tgz payload.js | tail -c +%d | head -c %d | base64 -d | gunzip", start+1, size); dump.Check != want {
		t.Errorf("check = %q, want %q", dump.Check, want)
	}
	if len(dump.Sources) != 1 || dump.Sources[0].Note != fmt.Sprintf("decoded from %d characters of base64, then gzip", size) {
		t.Fatalf("sources: %+v", dump.Sources)
	}
	for i, row := range dump.Sources[0].Rows {
		want := ""
		if i == 3 {
			want = "added"
		}
		if row.Kind != want {
			t.Errorf("line %s %q is %q, want %q", row.Loc, row.Text, row.Kind, want)
		}
	}

	// The hook leads to the file it starts, and that to what it runs.
	var steps []string
	for _, source := range v.Behaviors[1].Sources {
		for _, row := range source.Rows {
			steps = append(steps, source.Path+":"+row.Loc+" "+row.Text)
		}
	}
	if got, want := strings.Join(steps, "\n"), "package.json:3 \"preinstall\": \"node setup.js\"\nsetup.js:2 run('payload.js');"; got != want {
		t.Errorf("steps:\n%s\nwant:\n%s", got, want)
	}

	// What the baseline has proves nothing, and is not passed over in silence.
	said := make(map[string]string)
	for _, group := range v.Unquoted {
		for _, rule := range group.Rules {
			said[rule.Desc] = group.What
		}
	}
	if said["kept::known"] != "hostile rule with no line that proves it" {
		t.Errorf("unquoted: %+v", v.Unquoted)
	}

	ticket := v.Ticket()
	for _, want := range []string{"**Hostile: demo-2.tgz**", "1 was benign.", "    + VARIABLE_STORE: ${{ toJSON(secrets) }}", "    tar -xOf demo-2.tgz", "`setup.js`"} {
		if !strings.Contains(ticket, want) {
			t.Errorf("ticket lacks %q:\n%s", want, ticket)
		}
	}
	if strings.Contains(ticket, "push:") {
		t.Errorf("ticket quotes lines that say nothing:\n%s", ticket)
	}

	var body bytes.Buffer
	if err := resultTemplateForTest(t).ExecuteTemplate(&body, "driftBody", v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`was <strong class="benign">benign</strong>`, `data-copy="drift-ticket"`, `data-copy="drift-check-0"`, "Every + line below", "Not quoted", "New</span><span>"} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestDriftStatement(t *testing.T) {
	pad := strings.Repeat("a=1;", 100)
	for match, want := range map[string]string{
		"GUARD":   "if(process.env.GUARD)return!0x1;",
		"gh[op]_": "'token':/gh[op]_[A-Za-z0-9]{36}/g",
		"readAll": "fs.readAll",
	} {
		line := []byte(pad + "if(process.env.GUARD)return!0x1;" + pad + "'token':/gh[op]_[A-Za-z0-9]{36}/g,'next':1," + pad + "(0,fs.readAll)(x);" + pad)
		at := bytes.Index(line, []byte(match))
		from, to := driftStatement(line, at, at+len(match))
		if got := string(line[from:to]); got != want {
			t.Errorf("%s: %q, want %q", match, got, want)
		}
	}
}

func TestDriftMisplaced(t *testing.T) {
	const text = "x0=_0x2ab99e;_0x274884 from'crypto';import _0xd28961 from'https';authToken"
	for match, want := range map[string]bool{
		"x274884 from'crypto';import _0xd28961 fr": true,
		"b99e;": true, "'crypto'": false, "Token": false, "import": false,
	} {
		at := strings.Index(text, match)
		if got := misplaced([]byte(text), at, at+len(match)); got != want {
			t.Errorf("%q: %t, want %t", match, got, want)
		}
	}
}

func TestPrintableRun(t *testing.T) {
	const text = "3cx_auth_id=%s;3cx_auth_token_content=%s;__tutma=true"
	masked := []byte(text)
	for i := range masked {
		masked[i] ^= 0x7a
	}
	data := append(append(make([]byte, 9), masked...), make([]byte, 9)...)
	if from, to, key := printableRun(data, 23, 27); from != 9 || to != 9+len(text) || key != 0x7a {
		t.Errorf("masked text: %d..%d, key %#x", from, to, key)
	}
	if from, to, key := printableRun([]byte("\x00/bin/sh\x01"), 3, 5); from != 1 || to != 8 || key != 0 {
		t.Errorf("plain text: %d..%d, key %#x", from, to, key)
	}
	if from, to, _ := printableRun([]byte{0, 200, 3, 99, 250, 1, 0, 17}, 2, 4); from != to {
		t.Errorf("found text in noise: %d..%d", from, to)
	}
}

func TestDriftTelling(t *testing.T) {
	for text, want := range map[string]string{
		"process.env['AWS_SECRET_ACCESS_KEY']": "AWS_SECRET_ACCESS_KEY",
		"await this['updateTarball'](_0x4c77)": "updateTarball",
		"function _0x45ec4d(":                  "",
		"_0x59f5bc['lBHof']":                   "",
		"DxbKyxrLvgfYyMfSBa":                   "",
	} {
		if _, got := driftTelling(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// The artifact chose these names, and a reader pastes the command.
func TestDriftCheckRefusesNames(t *testing.T) {
	check := func(artifact, member string) string {
		return driftCheck(artifact, &driftQuote{file: &cleaveFile{Path: "a!!" + member}, start: 10, end: 30, layers: []string{"base64"}})
	}
	if got, want := check("a-1.0.whl", "x/b.py"), "unzip -p a-1.0.whl x/b.py | tail -c +11 | head -c 20 | base64 -d"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	for _, name := range []string{"", "a b", "$(id)", "$HOME", "a;id", "-rf", "a`id`", "a'b", "a\nb", "a!!b", "é"} {
		if got := check("a.tgz", name); got != "" {
			t.Errorf("member %q: %q", name, got)
		}
		if got := check(name+".tgz", "b"); name != "" && got != "" {
			t.Errorf("artifact %q: %q", name, got)
		}
	}
	if got := check("a.deb", "b"); got != "" {
		t.Errorf("unknown archive: %q", got)
	}
}

func TestDriftText(t *testing.T) {
	if got, want := driftText("a\x1b[2J\u202eb\tc\xff"), "a\\u{1b}[2J\\u{202e}b\tc\ufffd"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestDriftMeasures(t *testing.T) {
	side := func(size int64, metrics string) *cleaveFile {
		return &cleaveFile{Size: size, SHA256: "s", Metrics: json.RawMessage(metrics)}
	}
	before := side(2048, `{"archive":{"executable_count":0},"strings":{"url_count":100}}`)
	after := side(4096, `{"archive":{"executable_count":2},"strings":{"url_count":101}}`)
	pairs := []driftPair{
		{name: "demo.tgz", old: before, new: after, auxiliary: true},
		{name: "c.js", old: side(5, ""), new: side(4, "")},
		{name: "a/b.js", new: side(50000, `{"text":{"max_line_length":50000,"lines":1}}`)},
		{name: "gone.js", old: side(7, "")},
	}
	v := driftView{BehaviorChange: "<1%"}
	v.measure(before, after, pairs)
	want := []driftMeasure{
		{Label: "Behavior changed, by risk weight", After: "<1%"},
		{Label: "Package size", Before: "2.0 KiB", After: "4.0 KiB", Note: "+100%"},
		{Label: "Longest line in new b.js", After: "48.8 KiB", Note: "the whole file is one line", Odd: true},
		{Label: "Executable files", Before: "0", After: "2"},
	}
	if got := fmt.Sprintf("%+v", v.Measured); got != fmt.Sprintf("%+v", want) {
		t.Errorf("measured %s", got)
	}
	v.listFiles(pairs)
	if got, want := fmt.Sprint(v.Listed), "[{a/b.js s New 48.8 KiB} {c.js s Edited −1 byte} {gone.js s Removed 7 bytes}]"; got != want {
		t.Errorf("files %s, want %s", got, want)
	}
}
