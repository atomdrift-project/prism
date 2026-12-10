package main

import "testing"

// The embedded list parses, and carries the sources Fallout must keep: code
// hosts, distro user repos and upstream vendor sites forager probes.
func TestSourceSites(t *testing.T) {
	sites, err := parseSites(sourceSitesYAML)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"github.com",
		"objects.githubusercontent.com",
		"aur.archlinux.org",
		"registry.npmjs.org",
		"updates.signal.org",
		"www.wireshark.org",
		"download.ccleaner.com",
	} {
		if !hostUnder(host, sites) {
			t.Errorf("%s is not a source site", host)
		}
	}
	for _, host := range []string{
		"5.231.240.207",
		"urlhaus.abuse.ch",
		"tria.ge",
		"web.archive.org",
		"evil.github.io",
		"notgithub.com",
	} {
		if hostUnder(host, sites) {
			t.Errorf("%s is a source site", host)
		}
	}
}

func TestParseSitesRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":     "",
		"not a map": "- github.com\n",
		"scheme":    "a:\n  - https://github.com\n",
		"path":      "a:\n  - github.com/x\n",
		"port":      "a:\n  - github.com:443\n",
		"uppercase": "a:\n  - GitHub.com\n",
		"wildcard":  "a:\n  - '*.github.com'\n",
		"ip":        "a:\n  - 10.0.0.1\n",
		"one label": "a:\n  - localhost\n",
		"dup":       "a:\n  - github.com\nb:\n  - github.com\n",
	} {
		if _, err := parseSites([]byte(doc)); err == nil {
			t.Errorf("%s: parsed %q", name, doc)
		}
	}
}

func TestHostUnder(t *testing.T) {
	sites := []string{"npmjs.org"}
	for host, want := range map[string]bool{
		"npmjs.org":              true,
		"registry.npmjs.org":     true,
		"REGISTRY.NPMJS.ORG:443": true,
		"registry.npmjs.org.":    true,
		"notnpmjs.org":           false,
		"npmjs.org.evil.example": false,
		"":                       false,
	} {
		if got := hostUnder(host, sites); got != want {
			t.Errorf("hostUnder(%q) = %v, want %v", host, got, want)
		}
	}
}
