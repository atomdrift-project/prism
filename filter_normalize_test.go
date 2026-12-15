package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// TestNormalizeSearch covers the ?q= canonicalization: trim, collapse internal
// whitespace, lowercase, and the control-byte / oversized hardening. The point
// is that the same logical search arriving with different casing or spacing
// resolves to one value (so one cache key, one query).
func TestNormalizeSearch(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"trim", "  requests  ", "requests"},
		{"lowercase", "Requests", "requests"},
		{"collapse internal whitespace", "foo   bar\tbaz", "foo bar baz"},
		{"case and space together", "  My  APP ", "my app"},
		{"tabs and newlines fold to space", "a\t\nb", "a b"},
		{"nul byte folds away", "ab\x00cd", "ab cd"},
		{"control bytes fold away", "ab\x01\x02cd", "ab cd"},
		{"empty", "", ""},
		{"whitespace only", " \t \n ", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeSearch(tt.in); got != tt.want {
				t.Errorf("normalizeSearch(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestNormalizeSearchLengthCap ensures a hostile oversized term is rune-capped
// (bounding the LIKE scan) and that the cap never splits a multi-byte rune —
// the result must stay valid UTF-8 or Postgres would reject the bind param.
func TestNormalizeSearchLengthCap(t *testing.T) {
	got := normalizeSearch(strings.Repeat("é", maxFilterLen+50))
	if r := []rune(got); len(r) > maxFilterLen {
		t.Errorf("got %d runes, want <= %d", len(r), maxFilterLen)
	}
	if !utf8.ValidString(got) {
		t.Errorf("normalizeSearch produced invalid UTF-8")
	}
}

// TestListFilters covers the ?eco=, ?source= and ?feed= spelling every list
// page takes: a canonical query renders, and any other spelling (an alias, a
// registry host, the older ?ecosystem= and ?domain=, a value no filter could
// match) is sent to the one address of its view.
func TestListFilters(t *testing.T) {
	tests := []struct {
		name, query  string
		want         listFilter
		wantLocation string // "" when the page renders
	}{
		{name: "none", query: ""},
		{name: "canonical", query: "eco=vscode&source=openvsx&feed=aikido", want: listFilter{eco: "vscode", source: "openvsx", feed: "aikido"}},
		{name: "an unknown ecosystem stays, to show nothing", query: "eco=zzz", want: listFilter{eco: "zzz"}},
		{name: "feed alias", query: "feed=bazaar", wantLocation: "/firehose?feed=malwarebazaar"},
		{name: "ecosystem alias", query: "eco=npm", wantLocation: "/firehose?eco=javascript"},
		{name: "source host", query: "source=open-vsx.org&page=2", wantLocation: "/firehose?page=2&source=openvsx"},
		{name: "older spellings", query: "ecosystem=NPM&domain=npmjs.org", wantLocation: "/firehose?eco=javascript&source=npm"},
		{name: "junk dropped", query: "eco=%2F%2Fevil&source=a%20b", wantLocation: "/firehose"},
		{name: "a shape", query: "mol=O%28SXe%29H", want: listFilter{shape: "O(SXe)H"}},
		{name: "a formula reads as its shape", query: "mol=O%E2%82%82%28XeS%29H3", wantLocation: "/firehose?mol=O%28SXe%29H"},
		{name: "older spellings of mol", query: "m=O2%28SXe%29", wantLocation: "/firehose?mol=O%28SXe%29"},
		{name: "no formula stays, to show nothing", query: "mol=zzz", want: listFilter{shape: "zzz"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/firehose?"+tt.query, http.NoBody)
			got, ok := listFilters(w, r, "/firehose")
			if tt.wantLocation != "" {
				if ok || w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != tt.wantLocation {
					t.Fatalf("got ok=%v %d %q, want a redirect to %q", ok, w.Code, w.Header().Get("Location"), tt.wantLocation)
				}
				return
			}
			if !ok || got != tt.want {
				t.Errorf("got ok=%v %+v, want %+v", ok, got, tt.want)
			}
		})
	}
}

// TestNormalizePURL covers the ?purl= canonicalization: the pkg: scheme is
// optional (prepended), the scheme and type are case-folded, ecosystems that
// require it lowercase the name, legacy types are remapped — so every spelling
// of one coordinate resolves to the base (indexed purl_base) and version the
// hopper filter matches. A string that isn't a real PURL drops to all-empty so
// a dead filter can't fragment the cache.
func TestNormalizePURL(t *testing.T) {
	tests := []struct {
		name        string
		in          string
		wantCanon   string
		wantBase    string
		wantVersion string
	}{
		{"full purl", "pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
		{"scheme optional", "npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
		{"scheme and type case-folded", "PKG:NPM/lodash@4.17.21", "pkg:npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
		{"npm scope stays escaped internally", "pkg:npm/@scope/pkg@1.0.0", "pkg:npm/%40scope/pkg@1.0.0", "pkg:npm/%40scope/pkg", "1.0.0"},
		{"versionless keeps every release", "pkg:npm/lodash", "pkg:npm/lodash", "pkg:npm/lodash", ""},
		{"pypi name lowercased", "pkg:pypi/Django@4.2", "pkg:pypi/django@4.2", "pkg:pypi/django", "4.2"},
		{"golang namespaced path", "pkg:golang/github.com/gorilla/mux@1.8.0", "pkg:golang/github.com/gorilla/mux@1.8.0", "pkg:golang/github.com/gorilla/mux", "1.8.0"},
		{"legacy vscode type remapped", "pkg:vscode/ms-python/python@2024.1", "pkg:vscode-extension/ms-python/python@2024.1", "pkg:vscode-extension/ms-python/python", "2024.1"},
		{"whitespace trimmed", "  pkg:npm/lodash@4.17.21  ", "pkg:npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
		{"not a purl drops to empty", "lodash-4.17.21.tgz", "", "", ""},
		{"scheme only drops to empty", "pkg:", "", "", ""},
		{"empty", "", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canon, base, version := normalizePURL(tt.in)
			if canon != tt.wantCanon || base != tt.wantBase || version != tt.wantVersion {
				t.Errorf("normalizePURL(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tt.in, canon, base, version, tt.wantCanon, tt.wantBase, tt.wantVersion)
			}
		})
	}
}

// TestPURLFromSearchQuery covers the no-JS / pasted-link sniffing that mirrors
// upload.js: an explicit purl: token (scheme optional) or a bare pkg: coordinate
// is a PURL; a filename or a multi-token box is not.
func TestPURLFromSearchQuery(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"explicit token with scheme", "purl:pkg:npm/lodash", "pkg:npm/lodash", true},
		{"explicit token without scheme", "purl:npm/lodash@1.2.3", "npm/lodash@1.2.3", true},
		{"bare pkg scheme", "pkg:npm/lodash@1.2.3", "pkg:npm/lodash@1.2.3", true},
		{"case-insensitive scheme", "PKG:npm/lodash", "PKG:npm/lodash", true},
		{"filename is not a bare purl", "lodash-4.17.21.tgz", "", false},
		{"sha-looking is not a purl", "e3b0c44298fc1c14", "", false},
		{"multi-token is not a bare purl", "pkg:npm/lodash extra", "", false},
		{"empty token value", "purl:", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := purlFromSearchQuery(tt.in)
			if got != tt.want || ok != tt.ok {
				t.Errorf("purlFromSearchQuery(%q) = (%q, %v), want (%q, %v)", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

// TestFeedCacheKeyCrossChannelConsistency is the core guarantee: the same
// logical query, however it arrives (dropdown vs search box vs hand-typed URL,
// with arbitrary casing and whitespace), must produce one cache key. We build
// feedQueryArgs the way renderFeed does — through the normalizers — and assert
// the keys match.
func TestFeedCacheKeyCrossChannelConsistency(t *testing.T) {
	argsFor := func(eco string, q url.Values) feedQueryArgs {
		_, purlBase, purlVersion := normalizePURL(q.Get("purl"))
		return feedQueryArgs{
			ecosystem:   canonicalEcosystem(eco),
			source:      pkgparse.FeedSource(q.Get("source")),
			criticality: normalizeCriticality(q.Get("criticality")),
			search:      normalizeSearch(q.Get("q")),
			purlBase:    purlBase,
			purlVersion: purlVersion,
		}
	}

	// Channel A: tidy, lowercase, canonical (what the JS buildURL emits).
	a := argsFor("npm", url.Values{
		"source":      {"github.com"},
		"criticality": {"hostile"},
		"q":           {"left-pad"},
		"purl":        {"pkg:npm/lodash@4.17.21"},
	})
	// Channel B: same intent, hand-typed URL with messy casing, spacing,
	// uppercase ecosystem path, and a purl pasted without the pkg: scheme
	// (which normalizePURL prepends).
	b := argsFor("NPM ", url.Values{
		"source":      {"GitHub.com"},
		"criticality": {"  Hostile "},
		"q":           {"  Left-Pad  "},
		"purl":        {"npm/lodash@4.17.21"},
	})

	if a != b {
		t.Fatalf("args diverged across channels:\n A=%+v\n B=%+v", a, b)
	}
	if feedCacheKey(&a) != feedCacheKey(&b) {
		t.Errorf("cache keys diverged:\n A=%q\n B=%q", feedCacheKey(&a), feedCacheKey(&b))
	}
}

// A no-JS search box that holds one mol: token filters by its shape.
func TestMolTokenFromSearchQuery(t *testing.T) {
	for _, tc := range []struct {
		q, want string
		ok      bool
	}{
		{"mol:O₂(SXe)H₃", "O(SXe)H", true},
		{"  Formula:O2(XeS) ", "O(SXe)", true},
		{"m:zzz", "zzz", true},
		{"mol:", "", false},
		{"mol:O(C) lodash", "", false},
		{"name:O(C)", "", false},
		{"O(C)", "", false},
	} {
		got, ok := molTokenFromSearchQuery(tc.q)
		if got != tc.want || ok != tc.ok {
			t.Errorf("molTokenFromSearchQuery(%q) = %q, %v; want %q, %v", tc.q, got, ok, tc.want, tc.ok)
		}
	}
}

func TestComposeSearchQueryMol(t *testing.T) {
	if got := composeSearchQuery("", "", listFilter{eco: "python", shape: "O(SXe)"}, "req"); got != "eco:python mol:O(SXe) req" {
		t.Errorf("composeSearchQuery = %q", got)
	}
}
