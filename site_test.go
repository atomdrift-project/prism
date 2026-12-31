package main

import (
	"html/template"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func parseForTest(t *testing.T, name string) *template.Template {
	t.Helper()
	tmpl, err := template.New(name).Funcs(templateFuncsForTest()).
		ParseFS(templatesFS, "templates/base.html", "templates/"+name)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return tmpl
}

func TestRegistryURL(t *testing.T) {
	for _, tt := range []struct{ base, version, want string }{
		{"pkg:pypi/cryptography", "48.0.0", "https://pypi.org/project/cryptography/48.0.0"},
		{"pkg:pypi/cryptography", "", "https://pypi.org/project/cryptography"},
		{"pkg:npm/%40scope/pkg", "1.2.3", "https://www.npmjs.com/package/@scope/pkg/v/1.2.3"},
		{"pkg:golang/github.com/user/repo", "v1.0.0", "https://pkg.go.dev/github.com/user/repo@v1.0.0"},
		{"pkg:gem/rails", "7.1.0", "https://rubygems.org/gems/rails/versions/7.1.0"},
		// A qualifier names some other registry than the default one.
		{"pkg:npm/lodash?repository_url=https://example.test", "1.0.0", ""},
		{"pkg:jsr/%40std/async", "1.0.0", "https://jsr.io/@std/async@1.0.0"},
		{"pkg:cran/ggplot2", "3.5.0", "https://cran.r-project.org/package=ggplot2"}, // no page for a release
		{"pkg:golang/github.com/docker/docker", "v28.0.0%2Bincompatible", "https://pkg.go.dev/github.com/docker/docker@v28.0.0%2Bincompatible"},
		{"pkg:golang/github.com/docker/docker", "v28.0.0+incompatible", "https://pkg.go.dev/github.com/docker/docker@v28.0.0%2Bincompatible"},
		{"pkg:maven/com.google.guava/guava", "33.0.0-jre", "https://central.sonatype.com/artifact/com.google.guava/guava/33.0.0-jre"},
		{"pkg:deb/debian/git", "1:2.47.1-1", "https://packages.debian.org/git"},
		{"pkg:alpm/aur/yay", "12.4.2-1", "https://aur.archlinux.org/packages/yay"},
		{"pkg:freebsd/vim", "", "https://ports.freebsd.org/cgi/ports.cgi?query=vim&stype=name"},
		{"pkg:freebsd/games/zoom", "", "https://www.freshports.org/games/zoom"},
		{"pkg:brew/netlify-cli", "1.0", "https://formulae.brew.sh/formula/netlify-cli"},
		{"pkg:brew/homebrew/cask/firefox", "1.0", "https://formulae.brew.sh/cask/firefox"},
		{"pkg:brew/someone/tap/tool", "1.0", ""},
		{"pkg:winget/Microsoft.PowerToys", "0.96.0", "https://github.com/microsoft/winget-pkgs/tree/master/manifests/m/Microsoft/PowerToys/0.96.0"},
		{"pkg:github/actions/checkout", "v4.1.0", "https://github.com/actions/checkout/tree/v4.1.0"},
		{"pkg:vscode-extension/ms-python/python", "1.0", "https://marketplace.visualstudio.com/items?itemName=ms-python.python"},
		{"pkg:vscode-extension/redhat/java?repository_url=https://open-vsx.org", "1.30.0", "https://open-vsx.org/extension/redhat/java/1.30.0"},
		{"pkg:vscode-extension/a/b?repository_url=https://example.test", "1.0", ""},
		{"pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx", "", "https://hub.docker.com/_/nginx"},
		{"pkg:oci/grafana?repository_url=docker.io/grafana/grafana", "", "https://hub.docker.com/r/grafana/grafana"},
		{"pkg:oci/uv?repository_url=ghcr.io/astral-sh/uv", "", "https://ghcr.io/astral-sh/uv"},
		{"pkg:oci/x?repository_url=registry.example.test/x", "", ""},
		{"pkg:unheard-of/thing", "1.0", ""},
		{"not-a-purl", "", ""},
	} {
		if got := registryURL(tt.base, tt.version); got != tt.want {
			t.Errorf("registryURL(%q, %q) = %q, want %q", tt.base, tt.version, got, tt.want)
		}
	}
}

// Every store /purl lists has a page to link to.
func TestRegistryURLCoversStores(t *testing.T) {
	for _, f := range purlFamilies {
		for _, e := range f.Ecosystems {
			for _, s := range e.Stores {
				for _, ex := range s.Examples {
					_, base, _ := normalizePURL(string(ex))
					got := registryURL(base, "")
					if !strings.HasPrefix(got, "https://") || strings.ContainsAny(got, "{}") {
						t.Errorf("registryURL(%q) = %q, want the page at %s", base, got, s.Name)
					}
				}
			}
		}
	}
}

func TestPURLPageURL(t *testing.T) {
	for _, tt := range []struct{ base, version, want string }{
		{"pkg:npm/lodash", "", "/npm/lodash"},
		{"pkg:npm/lodash", "4.17.21", "/npm/lodash@4.17.21"},
		{"pkg:npm/%40scope/pkg", "1.0.0", "/npm/@scope/pkg@1.0.0"},
		// The version goes before the qualifiers, and a qualified coordinate
		// cannot ride in a path.
		{
			"pkg:vscode-extension/pub/name?repository_url=https://open-vsx.org", "1.2.3",
			"/?purl=pkg%3Avscode-extension%2Fpub%2Fname%401.2.3%3Frepository_url%3Dhttps%3A%2F%2Fopen-vsx.org",
		},
	} {
		if got := purlPageURL(tt.base, tt.version); got != tt.want {
			t.Errorf("purlPageURL(%q, %q) = %q, want %q", tt.base, tt.version, got, tt.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	// Each is older than the next.
	order := []string{"2.9", "2.9.1", "2.10", "3.1", "3.4.5", "37.0.1", "48.0.0", "48.0.1", "50.0.2"}
	for i := range order[:len(order)-1] {
		a, b := order[i], order[i+1]
		if compareVersions(a, b) >= 0 || compareVersions(b, a) <= 0 {
			t.Errorf("want %s older than %s", a, b)
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0"}, {"1.01", "1.1"}} {
		if c := compareVersions(same[0], same[1]); c != 0 {
			t.Errorf("compareVersions(%q, %q) = %d, want 0", same[0], same[1], c)
		}
	}
}

func TestNewPackageView(t *testing.T) {
	file := func(version, class string) feedRow {
		return feedRow{Version: version, Classification: class}
	}
	var all []feedRow
	// Twelve releases, so the one asked for falls off the newest ten.
	for _, v := range []string{"1.0", "2.0", "3.0", "4.0", "5.0", "6.0", "7.0", "8.0", "9.0", "10.0", "11.0", "12.0"} {
		all = append(all, file(v, "benign"))
	}
	all = append(all, file("1.0", "hostile"))
	shown := []feedRow{all[0], all[len(all)-1]}
	shown[0].Users = "1,234"

	v := newPackageView("pkg:pypi/thing", "1.0", all, shown)
	if v.PURL != "pkg:pypi/thing@1.0" {
		t.Errorf("PURL = %q", v.PURL)
	}
	if v.Files != "2, 1 hostile" || v.Downloads != "1,234" {
		t.Errorf("Files = %q, Downloads = %q", v.Files, v.Downloads)
	}
	if v.RegistryLabel != "pypi.org/project/thing" {
		t.Errorf("RegistryLabel = %q", v.RegistryLabel)
	}
	labels := make([]string, 0, len(v.Versions))
	for _, p := range v.Versions {
		labels = append(labels, p.Label)
	}
	if got, want := strings.Join(labels, " "), "All 12.0 11.0 10.0 9.0 8.0 7.0 6.0 5.0 4.0 3.0 1.0"; got != want {
		t.Errorf("versions = %q, want %q", got, want)
	}
	last := v.Versions[len(v.Versions)-1]
	if !last.Active || last.Count != 2 || last.URL != "/pypi/thing@1.0" {
		t.Errorf("selected pill = %+v", last)
	}

	// One release is nothing to filter by, and no rows is nothing to count.
	lone := newPackageView("pkg:pypi/thing", "", all[:1], nil)
	if len(lone.Versions) != 0 || lone.Files != "" || lone.Downloads != "" {
		t.Errorf("lone package = %+v", lone)
	}
	if clean := newPackageView("pkg:pypi/thing", "", all[:2], all[:2]); clean.Files != "2, none hostile" {
		t.Errorf("clean Files = %q", clean.Files)
	}
}

func TestFeedRowName(t *testing.T) {
	for _, tt := range []struct {
		name string
		row  feedRow
		want string
	}{
		{"package and version", feedRow{Package: "lodash", Version: "4.17.21", Filename: "lodash-4.17.21.tgz"}, "lodash 4.17.21"},
		{"the page's label wins", feedRow{Label: "lodash-4.17.21.tgz", Package: "lodash", Version: "4.17.21"}, "lodash-4.17.21.tgz"},
		{"a hash is not a name", feedRow{Filename: testSHARow, SHA256: testSHARow}, ""},
		{"nor is nothing", feedRow{SHA256: testSHARow}, ""},
	} {
		if got := tt.row.Name(); got != tt.want {
			t.Errorf("%s: Name() = %q, want %q", tt.name, got, tt.want)
		}
	}
	if got := (feedRow{}).Badge(); got != "" {
		t.Errorf("a row with no ecosystem has badge %q, want none", got)
	}
	if got := (feedRow{Tag: "1.0", Ecosystem: "python"}).Badge(); got != "1.0" {
		t.Errorf("Badge() = %q, want the page's tag", got)
	}
	if got := (feedRow{FileType: "html"}).Badge(); got != "html" {
		t.Errorf("a page with no ecosystem has badge %q, want its file type", got)
	}
	if got := (feedRow{FileType: "unknown"}).Badge(); got != "" {
		t.Errorf("an unknown file type has badge %q, want none", got)
	}
}

// An age under a day, a date after: nobody subtracts timestamps in their head.
func TestFeedDate(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		age  time.Duration
		want string
	}{
		{48 * time.Minute, "48m"},
		{2 * time.Hour, "2h"},
		{23*time.Hour + 59*time.Minute, "23h"},
		{72 * time.Hour, now.Add(-72 * time.Hour).Local().Format("2 Jan")}, //nolint:gosmopolitan // mirrors feedDate
	} {
		if got := feedDate(now.Add(-tt.age), now); got != tt.want {
			t.Errorf("feedDate(%s ago) = %q, want %q", tt.age, got, tt.want)
		}
	}
}

// The list row, as every list page draws it.
func TestListRow(t *testing.T) {
	tmpl := uploadTemplateForTest(t)
	render := func(row feedRow) string {
		t.Helper()
		var sb strings.Builder
		if err := tmpl.Execute(&sb, feedPageData{HasHopper: true, Rows: []feedRow{row}}); err != nil {
			t.Fatalf("execute: %v", err)
		}
		html := sb.String()
		return html[strings.Index(html, `<li class="row">`):strings.Index(html, `</li>`)]
	}

	named := render(feedRow{
		SHA256: testSHARow, Package: "evil", Version: "1.0.0", Classification: "hostile",
		Why: "steals tokens", Corroborated: true, AnalyzedDate: "2h ago",
	})
	// The version sits beside the name, and the sighting mark follows them,
	// not the hash.
	name := strings.Index(named, `title="evil 1.0.0"><span class="nm">evil</span></a><span class="row-ver">1.0.0</span>`)
	mark := strings.Index(named, `aria-label="Sighted elsewhere"`)
	hash := strings.Index(named, `<span class="file-sha"`)
	if name < 0 || mark < name || hash < mark {
		t.Errorf("want name, then sighting mark, then hash:\n%s", named)
	}
	for _, want := range []string{`<span class="why">Steals tokens</span>`, `>2h ago</span>`} {
		if !strings.Contains(named, want) {
			t.Errorf("row missing %q:\n%s", want, named)
		}
	}
	// Malware and Fallout are all hostile; saying so on every row is noise.
	if strings.Contains(named, `class="crit`) {
		t.Errorf("a row that was not asked for its verdict shows one:\n%s", named)
	}

	// A long name is one line that gives way in the middle, not at the
	// version and extension; the link's title keeps the whole of it.
	long := render(feedRow{SHA256: testSHARow, Filename: "@scope/a-very-long-package-name-1.2.3.tgz"})
	if !strings.Contains(long, `title="@scope/a-very-long-package-name-1.2.3.tgz"><span class="nm">@scope/a-very-long-package-name</span><span class="nm nm-tail">-1.2.3.tgz</span></a>`) {
		t.Errorf("a long name must split into a head and a kept tail:\n%s", long)
	}

	// A Go module goes by its owner and repository; the title keeps the host.
	mod := render(feedRow{SHA256: testSHARow, Package: "github.com/corvus-gateway/spoor", Version: "v0.1.4"})
	if !strings.Contains(mod, `title="github.com/corvus-gateway/spoor v0.1.4"><span class="nm">corvus-gateway/spoor</span></a><span class="row-ver">v0.1.4</span>`) {
		t.Errorf("a Go module must drop its github.com/:\n%s", mod)
	}

	// A nameless row goes by its short hash, in the same type as a name.
	nameless := render(feedRow{SHA256: testSHARow, SHA256Short: shortSHA(testSHARow), Filename: testSHARow, Classification: "hostile", Corroborated: true})
	if !strings.Contains(nameless, `<span class="row-name"><a class="file-link" href="/`+testSHARow+`">`+shortSHA(testSHARow)+`…</a>`) {
		t.Errorf("a nameless row must name itself by its short hash:\n%s", nameless)
	}

	// With no rationale and no traits, the row still says what the thing is.
	bare := render(feedRow{SHA256: testSHARow, Package: "left-pad", Classification: "benign", Desc: "String left pad", Blurb: "String left pad", ShowVerdict: true})
	for _, want := range []string{`<span class="row-name"><span class="crit benign" title="benign">`, "String left pad"} {
		if !strings.Contains(bare, want) {
			t.Errorf("row missing %q:\n%s", want, bare)
		}
	}
	// A dual-use review outranks the scanner's word.
	if dual := render(feedRow{SHA256: testSHARow, Package: "nmap", Classification: "suspicious", DualUse: true, ShowVerdict: true}); !strings.Contains(dual, `<span class="crit dual-use"`) {
		t.Errorf("dual-use row lacks its mark:\n%s", dual)
	}
}

func TestPackagePageRenders(t *testing.T) {
	uploadTemplate = uploadTemplateForTest(t)
	t.Cleanup(func() { uploadTemplate = nil })
	for _, path := range []string{"/pypi/cryptography@48.0.0", "/pkg:pypi/cryptography@48.0.0", "/PKG:pypi/cryptography@48.0.0"} {
		rr := httptest.NewRecorder()
		newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rr.Code)
		}
		body := rr.Body.String()
		for _, want := range []string{
			`<dd class="mono"><a class="link" href="https://pypi.org/project/cryptography/48.0.0" rel="noopener">pkg:pypi/cryptography@48.0.0</a></dd>`,
			`href="https://pypi.org/project/cryptography/48.0.0"`,
			"No database.", // nothing is connected in this test
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: package page missing %q", path, want)
			}
		}
	}
}

// A PURL typed alone into the box is a lookup: it goes to the PURL's own
// address, however it reached the server. With anything else beside it, it
// stays a filter on the stream.
func TestPURLInSearchBoxIsALookup(t *testing.T) {
	for path, want := range map[string]string{
		"/firehose?q=pkg:npm/lodash":              "/pkg:npm/lodash",
		"/firehose?q=purl:npm/lodash@4.17.21":     "/pkg:npm/lodash@4.17.21",
		"/firehose?purl=pkg:npm/%40scope/x@1.0.0": "/pkg:npm/@scope/x@1.0.0",
	} {
		rr := httptest.NewRecorder()
		newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rr.Code != http.StatusFound || rr.Header().Get("Location") != want {
			t.Errorf("GET %s = %d %q, want 302 %q", path, rr.Code, rr.Header().Get("Location"), want)
		}
	}
	uploadTemplate = uploadTemplateForTest(t)
	t.Cleanup(func() { uploadTemplate = nil })
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/firehose?purl=pkg:npm/lodash&criticality=hostile", http.NoBody))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `aria-label="Provenance"`) {
		t.Errorf("a filtered PURL search = %d, want the package page in place", rr.Code)
	}
}

// Malware is the Fallout log under another filter, so it renders from the
// log's template: the same bar, with its own title, feed and sightings toggle,
// and no weeks to page through.
func TestMalwarePage(t *testing.T) {
	falloutTemplate = parseForTest(t, "fallout.html")
	t.Cleanup(func() { falloutTemplate = nil })
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/malware", http.NoBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"<title>Malware - ",
		"<h1>Malware</h1>",
		`<p class="lede">Recently discovered malware across the Internet.</p>`,
		`<a href="/malware" aria-current="page">Malware</a>`,
		`id="search-input" value=""`, // one fixed question: the box stays empty
		`title="OpenHash: Malware" href="/v2/malware.atom"`,
		`href="/v2/malware.atom">Atom feed</a>`,
		`<link rel="canonical" href="/malware" />`,
		`id="feeds-filter"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("malware page missing %q", want)
		}
	}
	// The verdict filter belongs to the index; here there is nothing to pick.
	// Nor is there a week: the page is the newest files.
	for _, unwanted := range []string{`id="criticality"`, `aria-label="Weeks"`, "/v2/fallout.atom"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("malware page has %q", unwanted)
		}
	}
}

// Review shares Malware's layout but is its own list: no nav entry, its own
// Atom feeds, and no verdict filter.
func TestReviewPage(t *testing.T) {
	uploadTemplate = uploadTemplateForTest(t)
	t.Cleanup(func() { uploadTemplate = nil })
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/review", http.NoBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"<h1>Review</h1>", "Traceable catches short of Fallout, in the last week.", `id="search-input" value=""`,
		`title="OpenHash: Review" href="/v2/review.atom"`,
		`title="OpenHash: Review (PURLs)" href="/v2/review-purl.atom"`,
		`href="/v2/review.atom">Atom feed</a>`,
		`href="/v2/review-purl.atom">Atom feed (PURLs)</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("review page missing %q", want)
		}
	}
	for _, unwanted := range []string{`id="criticality"`, `href="/v2/malware.atom">Atom feed`, `aria-current="page"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("review page has %q", unwanted)
		}
	}
}

// Malware must never share a snapshot with the plain hostile view.
func TestMalwareArgs(t *testing.T) {
	malware := malwareArgs(false)
	if malware.criticality != "hostile" || malware.label != "bad" || !malware.sighted || malware.exceptLabels != "" {
		t.Errorf("malware args %+v", malware)
	}
	if !malwareArgs(true).feedsOnly {
		t.Error("feedsOnly dropped")
	}
	hostile := feedQueryArgs{criticality: "hostile"}
	if feedCacheKey(&malware) == feedCacheKey(&hostile) {
		t.Error("malware and hostile share a cache key")
	}
}

// The home page's cards are the heads of the two logs: each wears its log's
// own heading and lede, and its rows speak the log's grammar.
func TestHomePreviews(t *testing.T) {
	seen := time.Date(2026, 12, 19, 4, 42, 0, 0, time.UTC)
	thread := falloutRow{
		feedRow: feedRow{
			SHA256: strings.Repeat("a", 64), Package: "aibcmedia/aibc", Ecosystem: "vscode",
			Why: "patches another extension's webview", AnalyzedAt: seen, AnalyzedDate: "7h ago",
		},
		Chip: "6 versions", ChipTitle: "Versions of vscode/aibcmedia/aibc",
		ChipURL: "/fallout#t-" + strings.Repeat("a", 64),
	}
	var sb strings.Builder
	err := parseForTest(t, "home.html").Execute(&sb, homePageData{
		HasHopper: true,
		Previews: []preview{
			{Slug: "fallout", Heading: falloutHeading, Lede: falloutLede, Rows: []falloutRow{thread}, Period: "in the last week", Count: 456, First: 101},
			{Slug: malwareList, Heading: malwareHeading, Lede: malwareLede, Empty: "Nothing yet."},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := sb.String()
	if strings.Contains(body, `class="hash-copy"`) {
		t.Error("home listing includes a per-hash copy button")
	}
	for _, want := range []string{
		`<h2 id="fallout-h">Fallout</h2>`,
		`<p>Supply-chain attacks.</p>`,
		`<a class="link" href="/fallout">456 in the last week</a>`,
		`<a class="firsts" href="/fallout?first=1" title="Verified first against monitored feeds">101 first discoveries</a>`,
		`<h2 id="malware-h">Malware</h2>`,
		`<p>Recently discovered malware across the Internet.</p>`,
		`<a class="link" href="/malware">All</a>`,
		`<a class="file-link" href="/` + strings.Repeat("a", 64) + `"`,
		// The row shows its whole hash, and the thread's count after it leads
		// to the thread on its log.
		`<span class="file-sha">` + strings.Repeat("a", 64) + `</span>`,
		`<a class="file-chip-more" href="/fallout#t-` + strings.Repeat("a", 64) + `" title="Versions of vscode/aibcmedia/aibc">6 versions</a>`,
		`title="2026-12-19 04:42 UTC"`,
		`<div class="empty">Nothing yet.</div>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("home missing %q", want)
		}
	}
	// The card once called every row confirmed; most are not.
	if strings.Contains(body, "Confirmed malicious") {
		t.Error(`home still says "Confirmed malicious"`)
	}
}

func TestStaticPages(t *testing.T) {
	homeTemplate = parseForTest(t, "home.html")
	apiTemplate = parseForTest(t, "api.html")
	aboutTemplate = parseForTest(t, "about.html")
	savedDonate, savedSponsor := donateURL, sponsorURL
	t.Cleanup(func() {
		homeTemplate, apiTemplate, aboutTemplate = nil, nil, nil
		donateURL, sponsorURL = savedDonate, savedSponsor
	})
	mux := newMux()
	get := func(path string) string {
		t.Helper()
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rr.Code)
		}
		return rr.Body.String()
	}

	home := get("/")
	for _, want := range []string{
		`<a href="/purl">PURL guide</a>`,
		`<a href="/help/query">Search syntax</a>`,
		`placeholder="SHA-256, PURL or filter"`,
		`<a href="/about">About</a>`,
		`<form method="GET" action="/firehose" class="search-form" id="search-form"`,
	} {
		if !strings.Contains(home, want) {
			t.Errorf("home missing %q", want)
		}
	}
	// One box per page: the home page has its own, so the header has none.
	if n := strings.Count(home, `id="search-input"`); n != 1 {
		t.Errorf("home has %d search boxes, want 1", n)
	}

	api := get("/api")
	for _, want := range []string{
		"<h1>JSON API</h1>",
		"Single file shortcut. No API key necessary.",
		sha256API + "{sha256}",
		`data-url="` + exampleLookup + `"`,
		"/static/js/api.js",
		`<a href="/api" aria-current="page">API</a>`,
		"2,048 requests a day (anonymous)",
		`4,096 requests a day (<a href="https://console.atomdrift.com/">with token</a>)`,
		`href="https://console.atomdrift.com/plans"`,
		"starting at $2/mo.",
		`href="https://api.atomdrift.org/#lookup-sha256"`,
		`href="https://api.atomdrift.org/#lookup-purl"`,
		`href="https://api.atomdrift.org/#lookup-url"`,
		`href="https://api.atomdrift.org/#analyze-purl"`,
		`href="https://api.atomdrift.org/#content-upload"`,
		"Upload a file (up to 100MB).",
		"Full API documentation",
		`href="/v2/fallout.atom"`,
		`href="/v2/malware.atom"`,
		`href="https://creativecommons.org/publicdomain/zero/1.0/"`,
		`<tr class="cta"><td>Need more?</td>`,
		`href="https://api.atomdrift.org/"`,
	} {
		if !strings.Contains(api, want) {
			t.Errorf("api page missing %q", want)
		}
	}
	for _, unwanted := range []string{"<h2>Response</h2>", "429 quota_exceeded", "SHA-256 only"} {
		if strings.Contains(api, unwanted) {
			t.Errorf("api page unexpectedly contains %q", unwanted)
		}
	}

	donateURL, sponsorURL = "", ""
	about := get("/about")
	for _, want := range []string{
		`<link rel="canonical" href="/about"`,
		`<a href="/about" aria-current="page">About</a>`,
		`<h1>About litmus</h1>`,
		"Uploads are public.",
		"openhash at atomdrift dot org",
		"curl " + exampleLookup,
		`href="/purl"`,
		`href="/api"`,
		`href="https://github.com/atomdrift-project/prism/issues"`,
		`href="https://console.atomdrift.com/me/plan"`,
	} {
		if !strings.Contains(about, want) {
			t.Errorf("about page missing %q", want)
		}
	}
	if strings.Contains(about, `id="logs"`) {
		t.Error("self-hosted about page shows the OpenHash retention policy")
	}
	aboutTemplate = parseForTest(t, "about.html").Funcs(template.FuncMap{"isPublic": func() bool { return true }})
	donateURL, sponsorURL = "https://example.test/donate", "https://example.test/sponsor"
	about = get("/about")
	if !strings.Contains(about, "<h1>About OpenHash</h1>") || !strings.Contains(about, `<a href="https://atomdrift.org/">Atomdrift Project</a>`) {
		t.Error("public about page missing OpenHash heading or Atomdrift Project homepage link")
	}
	if !strings.Contains(about, "Our request logs expire within a week.") {
		t.Error("public about page missing request log retention")
	}
	if strings.Contains(about, "openhash@atomdrift.org") {
		t.Error("about page exposes the full contact address in its HTML")
	}
	for _, link := range []string{donateURL, sponsorURL} {
		if !strings.Contains(about, `href="`+link+`"`) {
			t.Errorf("about page missing configured link %q", link)
		}
	}
	if strings.Contains(about, "https://console.atomdrift.com/me/plan") {
		t.Error("about page still shows the default sponsor link")
	}
}

func TestContributingRedirect(t *testing.T) {
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/contributing", http.NoBody))
	if got := rr.Header().Get("Location"); rr.Code != http.StatusMovedPermanently || got != "/about" {
		t.Errorf("GET /contributing = %d to %q, want 301 to /about", rr.Code, got)
	}
}

// "/" has been the firehose's home and the fallout log's; their links still
// arrive there with queries only those pages can answer. The firehose's own
// old names forward too.
func TestHomeForwardsOldQueries(t *testing.T) {
	mux := newMux()
	for path, want := range map[string]string{
		"/stream?ecosystem=npm":      "/firehose?ecosystem=npm",
		"/index":                     "/firehose",
		"/?q=lodash":                 "/firehose?q=lodash",
		"/?criticality=hostile":      "/firehose?criticality=hostile",
		"/?week=2026-07-27":          "/fallout?week=2026-07-27",
		"/?ecosystem=npm&verified=1": "/fallout?ecosystem=npm&verified=1",
	} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if got := rr.Header().Get("Location"); rr.Code != http.StatusMovedPermanently || got != want {
			t.Errorf("GET %s = %d to %q, want 301 to %q", path, rr.Code, got, want)
		}
	}
}

// The API page's Run buttons call the API from the browser, so the policy
// has to let them — and nothing else.
func TestCSPAllowsTheAPI(t *testing.T) {
	rr := httptest.NewRecorder()
	securityHeaders(http.NotFoundHandler()).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api", http.NoBody))
	csp := rr.Header().Get("Content-Security-Policy")
	if want := "connect-src 'self' https://sha256.is; "; !strings.Contains(csp, want) {
		t.Errorf("CSP = %q, want it to contain %q", csp, want)
	}
}

// TestReviewMarks checks that list and preview rows render at most one
// discovery/review mark in priority order (discovery, then confirmed verdict),
// while the Geiger sightings heat indicator renders independently on sighted
// non-benign rows.
func TestReviewMarks(t *testing.T) {
	tmpl := parseForTest(t, "home.html")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		row   feedRow
		wants []string
		nots  []string
	}{
		{
			name:  "verified exclusive renders an asterisk and beats confirmed malicious",
			row:   feedRow{Classification: "hostile", ReviewedBad: true, Discovery: testDiscovery("exclusive")},
			wants: []string{`class="first-badge is-exclusive"`, `role="img" aria-label="Exclusive discovery"`, `>*</span>`},
			nots:  []string{`Confirmed:`, `Sighted elsewhere`},
		},
		{
			name:  "first before external sighting beats confirmed and coexists with heat meter",
			row:   feedRow{Classification: "hostile", ReviewedBad: true, Corroborated: true, AnalyzedAt: now, Discovery: testDiscovery("first")},
			wants: []string{`class="first-badge"`, `>1st</span>`, `aria-label="Sighted elsewhere"`},
			nots:  []string{`Confirmed:`, `is-exclusive`},
		},
		{
			name:  "corpus import never claims first",
			row:   feedRow{Classification: "hostile", Feed: "bazaar", ReviewedBad: true},
			wants: []string{`aria-label="Confirmed: malicious"`},
			nots:  []string{`class="first-badge`, `Sighted elsewhere`},
		},
		{
			name:  "own accusing feed never claims first",
			row:   feedRow{Classification: "hostile", Feed: "aikido", Feeds: []string{"aikido"}, Corroborated: true, AnalyzedAt: now, SightedAt: now.Add(10 * time.Minute)},
			wants: []string{`aria-label="Sighted elsewhere"`},
			nots:  []string{`class="first-badge`, `Confirmed:`},
		},
		{
			name:  "confirmed malicious coexists with heat meter when sighted",
			row:   feedRow{Classification: "hostile", ReviewedBad: true, Corroborated: true, AnalyzedAt: now, SightedAt: now.Add(-time.Hour)},
			wants: []string{`<svg class="review-mark bad"`, `aria-label="Confirmed: malicious"`, `<title>Hostile · Confirmed by review</title>`, `aria-label="Sighted elsewhere"`},
			nots:  []string{`class="first-badge`, `Confirmed: benign`, `>Hostile</span>`},
		},
		{
			name:  "confirmed malicious uncorroborated non-hostile",
			row:   feedRow{ReviewedBad: true},
			wants: []string{`aria-label="Confirmed: malicious"`},
			nots:  []string{`class="first-badge`, `Confirmed: benign`, `Sighted elsewhere`},
		},
		{
			name:  "sighted alone when unreviewed and not first",
			row:   feedRow{Classification: "hostile", Corroborated: true, AnalyzedAt: now, SightedAt: now.Add(-time.Hour)},
			wants: []string{`aria-label="Sighted elsewhere"`},
			nots:  []string{`class="first-badge`, `Confirmed:`},
		},
		{
			name:  "confirmed benign never claims first or heat",
			row:   feedRow{Classification: "benign", ReviewedGood: true, Corroborated: true},
			wants: []string{`<svg class="review-mark good"`, `aria-label="Confirmed: benign"`, `<title>Benign · Confirmed by review</title>`},
			nots:  []string{`class="first-badge`, `Confirmed: malicious`, `Sighted elsewhere`, `>Benign</span>`},
		},
		{
			name: "benign uncited shows no mark",
			row:  feedRow{Classification: "benign"},
			nots: []string{`class="first-badge`, `Confirmed:`, `Sighted elsewhere`},
		},
		{
			name: "unreviewed",
			row:  feedRow{},
			nots: []string{`class="first-badge`, `Confirmed:`, `Sighted elsewhere`},
		},
	} {
		for _, def := range []string{"listrow", "homerow"} {
			t.Run(tc.name+"/"+def, func(t *testing.T) {
				row := tc.row
				row.SHA256, row.Package = testSHAHero, "left-pad"
				var b strings.Builder
				// The home page previews the logs, whose rows may be threads.
				if err := tmpl.ExecuteTemplate(&b, def, falloutRow{feedRow: row}); err != nil {
					t.Fatalf("execute: %v", err)
				}
				got := b.String()
				for _, want := range tc.wants {
					if !strings.Contains(got, want) {
						t.Errorf("%s row: missing %q in\n%s", tc.name, want, got)
					}
				}
				// A discovery belongs beside the name in both layouts.
				if mark := strings.Index(got, `class="first-badge`); mark >= 0 && mark > strings.Index(got, `<span class="row-desc"`) {
					t.Errorf("%s row: discovery badge must accompany the name in\n%s", tc.name, got)
				}
				for _, not := range tc.nots {
					if strings.Contains(got, not) {
						t.Errorf("%s row: unexpected %q in\n%s", tc.name, not, got)
					}
				}
			})
		}
	}
}

// TestLatestMalwareStableOrder confirms the frontpage Malware preview is a
// deterministic prefix of /malware even when rows share timestamps or arrive in
// different snapshot orders.
func TestLatestMalwareStableOrder(t *testing.T) {
	oldFeed, oldStale := feedCache, feedStaleCache
	feedCache = openNullCache[cachedFeedSnapshot]("test malware order cache")
	feedStaleCache = nil
	t.Cleanup(func() { feedCache, feedStaleCache = oldFeed, oldStale })

	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	mk := func(sha, purl, ver, fn string, age time.Duration) cachedFeedSample {
		return cachedFeedSample{
			SHA256:         sha,
			PURLBase:       purl,
			Version:        ver,
			Filename:       fn,
			Classification: "hostile",
			LabelBad:       true,
			CreatedAt:      now.Add(-age),
		}
	}
	base := []cachedFeedSample{
		mk(shaN(0), "", "", "newest.bin", 10*time.Minute),
		mk(shaN(5), "", "", "tie-c.html", 30*time.Minute),
		mk(shaN(3), "", "", "tie-a.html", 30*time.Minute),
		mk(shaN(4), "", "", "tie-b.html", 30*time.Minute),
		mk(shaN(6), "pkg:pypi/asyn-scan", "1.4.3", "asyn_scan-1.4.3.tar.gz", 60*time.Minute),
		mk(shaN(2), "pkg:pypi/asyn-scan", "1.4.3", "asyn_scan-1.4.3-py3-none-any.whl", 60*time.Minute),
		mk(shaN(7), "pkg:npm/%40linzumi/cli", "1.0.230", "cli-1.0.230.tgz", 60*time.Minute),
	}

	args := malwareArgs(false)
	key := feedCacheKey(&args)
	var want []string
	rng := rand.New(rand.NewPCG(11, 29))
	for trial := range 15 {
		perm := slices.Clone(base)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		snap := cachedFeedSnapshot{GeneratedAt: now, Rows: perm}
		if err := feedCache.Set(t.Context(), key, snap); err != nil {
			t.Fatal(err)
		}
		p := preview{Slug: malwareList}
		previewMalware(t.Context(), &p, now)
		gotRows := p.Rows
		if len(gotRows) != homeRows {
			t.Fatalf("trial %d: got %d rows, want %d", trial, len(gotRows), homeRows)
		}
		// Must match the exact top homeRows of /malware.
		pageRows := buildMalwareView(feedRowsFromSnapshot(snap), listFilter{}, sensDefault, now).Days[0].Rows
		var got []string
		for i := range gotRows {
			if gotRows[i].SHA256 != pageRows[i].SHA256 {
				t.Fatalf("trial %d row %d: home %s != malware page %s", trial, i, gotRows[i].SHA256, pageRows[i].SHA256)
			}
			got = append(got, gotRows[i].SHA256)
		}
		if trial == 0 {
			want = got
		} else if !slices.Equal(got, want) {
			t.Fatalf("trial %d: order changed:\n got: %v\nwant: %v", trial, got, want)
		}
	}
}
