package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

const testNoticeSHA = "cf20598a8f24e1f09a1891a03b271505226510db145d5775f6d40494f78e3a9a"

// TestTakedowns loads the shipped notices, so a malformed one fails the build
// rather than panicking prism at startup.
func TestTakedowns(t *testing.T) {
	if _, err := loadTakedowns(takedownFS); err != nil {
		t.Fatal(err)
	}
}

// notices is a takedowns folder holding index as takedowns.yaml beside files.
func notices(index string, files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{"takedowns/takedowns.yaml": {Data: []byte(index)}}
	for name, body := range files {
		fsys["takedowns/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	return fsys
}

func TestTakedownNotice(t *testing.T) {
	ix, err := loadTakedowns(notices(
		"- notice: 2026-12-Example.txt\n  purls:\n    - pkg:firefox/example\n    - pkg:npm/left-pad@1.3.0\n  files:\n    - "+testNoticeSHA+"\n",
		map[string]string{"2026-12-Example.txt": "The notice.\n"},
	))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("a", 64)
	for _, tc := range []struct {
		sha, purl, version, want string
	}{
		{testNoticeSHA, "", "", "2026-12-Example"},
		{other, "pkg:firefox/example", "100.155.0", "2026-12-Example"},
		{other, "pkg:npm/left-pad", "1.3.0", "2026-12-Example"},
		{other, "pkg:npm/left-pad", "1.3.1", ""},
		{other, "pkg:firefox/other", "1.0", ""},
		{other, "", "", ""},
	} {
		if got := ix.notice(tc.sha, tc.purl, tc.version); got != tc.want {
			t.Errorf("notice(%s, %q, %q) = %q, want %q", tc.sha[:8], tc.purl, tc.version, got, tc.want)
		}
	}
	n := ix.notices["2026-12-Example"]
	if n.Text != "The notice.\n" {
		t.Errorf("text = %q", n.Text)
	}
	want := []withdrawal{
		{Name: "pkg:firefox/example", Href: "/firefox/example", Scope: "every version"},
		{Name: "pkg:npm/left-pad@1.3.0", Href: "/npm/left-pad@1.3.0", Scope: "one version"},
		{Name: testNoticeSHA, Href: "/" + testNoticeSHA, Scope: "file"},
	}
	if len(n.Withdrawn) != len(want) {
		t.Fatalf("withdrawn = %+v", n.Withdrawn)
	}
	for i := range want {
		if n.Withdrawn[i] != want[i] {
			t.Errorf("withdrawn[%d] = %+v, want %+v", i, n.Withdrawn[i], want[i])
		}
	}
	if got := takedownURL("2026-12-Example"); got != "/notices/2026-12-Example" {
		t.Errorf("takedownURL = %q", got)
	}
	if takedownURL("") != "" {
		t.Error("no notice has no URL")
	}
}

func TestTakedownRejects(t *testing.T) {
	entry := func(notice, rest string) string { return "- notice: " + notice + "\n" + rest }
	files := "  files: [" + testNoticeSHA + "]\n"
	text := map[string]string{"a.txt": "The notice.\n"}
	for name, tc := range map[string]struct {
		index string
		files map[string]string
	}{
		"not a list":      {"notice: a.txt\n", text},
		"unknown field":   {entry("a.txt", "  file: ["+testNoticeSHA+"]\n"), text},
		"not .txt":        {entry("a.md", files), map[string]string{"a.md": "x"}},
		"path":            {entry("../a.txt", files), text},
		"hidden":          {entry(".a.txt", files), map[string]string{".a.txt": "x"}},
		"missing notice":  {entry("b.txt", files), text},
		"empty notice":    {entry("a.txt", files), map[string]string{"a.txt": " \n"}},
		"listed twice":    {entry("a.txt", files) + entry("a.txt", "  purls: [pkg:npm/x]\n"), text},
		"nothing":         {entry("a.txt", ""), text},
		"short hash":      {entry("a.txt", "  files: [cf20598a]\n"), text},
		"uppercase hash":  {entry("a.txt", "  files: ["+strings.ToUpper(testNoticeSHA)+"]\n"), text},
		"not a purl":      {entry("a.txt", "  purls: [firefox/linkumori]\n"), text},
		"qualified purl":  {entry("a.txt", "  purls: [pkg:npm/x?arch=x86]\n"), text},
		"claimed twice":   {entry("a.txt", files) + entry("b.txt", files), map[string]string{"a.txt": "x", "b.txt": "y"}},
		"unlisted notice": {entry("a.txt", files), map[string]string{"a.txt": "x", "b.txt": "y"}},
	} {
		if _, err := loadTakedowns(notices(tc.index, tc.files)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	if _, err := loadTakedowns(notices(entry("a.txt", files), text)); err != nil {
		t.Errorf("valid notice: %v", err)
	}
}

func TestNoticePage(t *testing.T) {
	saved, savedError := takedowns, errorTemplate
	noticeTemplate, errorTemplate = parseForTest(t, "notice.html"), parseForTest(t, "error.html")
	t.Cleanup(func() { takedowns, noticeTemplate, errorTemplate = saved, nil, savedError })
	var err error
	takedowns, err = loadTakedowns(notices(
		"- notice: 2026-12-Example.txt\n  purls: [pkg:firefox/example]\n",
		map[string]string{"2026-12-Example.txt": "From: A. Author\n\n<script>x</script>\n"},
	))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/notices/2026-12-Example", http.NoBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /notices/2026-12-Example = %d", rr.Code)
	}
	page := rr.Body.String()
	for _, want := range []string{
		"<h1>Takedown notice</h1>",
		`<a href="/firefox/example">pkg:firefox/example</a></span><span>every version</span>`,
		"From: A. Author\n\n&lt;script&gt;x&lt;/script&gt;",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/notices/nope", http.NoBody))
	if rr.Code != http.StatusNotFound {
		t.Errorf("GET /notices/nope = %d, want 404", rr.Code)
	}
}
