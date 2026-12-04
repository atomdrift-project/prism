package main

import (
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// packageSearchPURLs tries the identities the catalog's registries would assign
// to this name, for the language registries and every source the feed has seen.
// SourcePURLIdentity is the same resolver used at ingestion; no suffix scan or
// package-name index is needed. A source is a registry key, which the resolver
// reads as an ecosystem; Open VSX alone is told from the VS Code marketplace by
// its host.
func packageSearchPURLs(name string, ecosystems, sources []string) []string {
	if name == "" || strings.ContainsAny(name, " \t\r\n") {
		return nil
	}
	var candidates []string
	add := func(ecosystem, domain string) {
		if purl, ok := pkgparse.SourcePURLIdentity(ecosystem, domain, name); ok {
			candidates = append(candidates, purl)
		}
	}
	for _, ecosystem := range []string{"npm", "pypi", "gem", "cargo", "golang", "maven", "nuget", "composer"} {
		add(ecosystem, "")
	}
	for _, ecosystem := range ecosystems {
		add(ecosystem, "")
	}
	for _, source := range sources {
		if source == "openvsx" {
			add("vscode", "open-vsx.org")
			continue
		}
		add(source, "")
	}
	slices.Sort(candidates)
	return slices.Compact(candidates)
}
