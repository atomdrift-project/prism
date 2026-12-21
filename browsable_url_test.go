package main

import (
	"strings"
	"testing"
)

func TestBrowsableURL(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("ab", 32)
	for raw, want := range map[string]string{
		// tria.ge: the API download becomes the report.
		"https://tria.ge/api/v0/samples/261006-snwdsacx8l/sample":  "https://tria.ge/261006-snwdsacx8l",
		"https://tria.ge/261006-snwdsacx8l":                        "https://tria.ge/261006-snwdsacx8l",
		"https://tria.ge/api/v0/samples/261006-snwdsacx8l/summary": "https://tria.ge/261006-snwdsacx8l",
		"https://tria.ge/api/v0/samples//sample":                   "https://tria.ge/api/v0/samples//sample",
		"https://tria.ge/api/v0/search?query=x":                    "https://tria.ge/api/v0/search?query=x",
		// URLhaus: the digest in the download URL becomes a search.
		"https://urlhaus-api.abuse.ch/v1/download/" + sha + "/":                  "https://urlhaus.abuse.ch/browse.php?search=" + sha,
		"https://urlhaus-api.abuse.ch/v1/download/" + strings.ToUpper(sha) + "/": "https://urlhaus.abuse.ch/browse.php?search=" + sha,
		"https://urlhaus-api.abuse.ch/v1/download/not-a-digest/":                 "https://urlhaus-api.abuse.ch/v1/download/not-a-digest/",
		"https://urlhaus-api.abuse.ch/v1/payload/":                               "https://urlhaus.abuse.ch/browse.php?search=" + sha,
		"https://urlhaus.abuse.ch/url/4250271/":                                  "https://urlhaus.abuse.ch/url/4250271/",
		// MalwareBazaar: one endpoint for every sample; the page's digest names it.
		"https://mb-api.abuse.ch/api/v1/": "https://bazaar.abuse.ch/sample/" + sha + "/",
		// Anything else is left alone.
		"https://evil.example/api/v0/samples/261006-x/sample":      "https://evil.example/api/v0/samples/261006-x/sample",
		"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
		"": "",
	} {
		if got := browsableURL(raw, sha); got != want {
			t.Errorf("browsableURL(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := browsableURL("https://mb-api.abuse.ch/api/v1/", "nope"); got != "https://mb-api.abuse.ch/api/v1/" {
		t.Errorf("MalwareBazaar link built from an invalid digest: %q", got)
	}
}
