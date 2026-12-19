package main

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// Every example is a PURL in good form that leads to its own page, and no two
// stores share one.
func TestPURLExamples(t *testing.T) {
	stores := map[string]bool{}
	pages := map[string]string{}
	for _, f := range purlFamilies {
		for _, e := range f.Ecosystems {
			for _, s := range e.Stores {
				if stores[s.Name] {
					t.Errorf("%s is listed twice", s.Name)
				}
				stores[s.Name] = true
				if n := len(s.Examples); n < 1 || n > 2 {
					t.Errorf("%s has %d examples, want 1 or 2", s.Name, n)
				}
				for _, p := range s.Examples {
					if canonical, base, _ := normalizePURL(string(p)); base == "" || canonical != pkgparse.CanonicalizePURL(canonical) {
						t.Errorf("%s: %s is not a valid PURL", s.Name, p)
					}
					href := p.Href()
					if !strings.HasPrefix(href, "/") || href == "/" {
						t.Errorf("%s: %s leads to %q", s.Name, p, href)
					}
					if other := pages[href]; other != "" {
						t.Errorf("%s and %s share the page %s", s.Name, other, href)
					}
					pages[href] = s.Name
				}
			}
		}
	}
}

func TestPURLExampleHref(t *testing.T) {
	for _, tt := range []struct {
		purl purlExample
		want string
	}{
		{"pkg:npm/axios", "/npm/axios"},
		{"pkg:npm/@types/node", "/npm/@types/node"},
		{"pkg:deb/debian/git", "/deb/debian/git"},
		// A type that is no ecosystem's name keeps its scheme.
		{"pkg:alpm/arch/curl", "/pkg:alpm/arch/curl"},
		{"pkg:macports/curl", "/macports/curl"},
		// A store's other name leads to the page of the one it is filed under.
		{"pkg:homebrew/netlify-cli", "/brew/netlify-cli"},
		// A qualifier cannot ride in a path.
		{
			"pkg:vscode-extension/redhat/java?repository_url=https://open-vsx.org",
			"/?purl=pkg%3Avscode-extension%2Fredhat%2Fjava%3Frepository_url%3Dhttps%3A%252F%252Fopen-vsx.org",
		},
	} {
		if got := tt.purl.Href(); got != tt.want {
			t.Errorf("%s leads to %q, want %q", tt.purl, got, tt.want)
		}
	}
}

func TestPURLPage(t *testing.T) {
	purlTemplate = parseForTest(t, "purl.html")
	t.Cleanup(func() { purlTemplate = nil })
	rr := httptest.NewRecorder()
	newMux().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/purl", http.NoBody))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := html.UnescapeString(rr.Body.String())
	n := 0
	for _, f := range purlFamilies {
		for _, e := range f.Ecosystems {
			for _, s := range e.Stores {
				n++
				for _, p := range s.Examples {
					if !strings.Contains(body, `>`+string(p)+`</a>`) {
						t.Errorf("page does not link %s", p)
					}
				}
			}
		}
	}
	if want := "Search " + strconv.Itoa(n) + " package stores"; !strings.Contains(body, want) {
		t.Errorf("page missing %q", want)
	}
}
