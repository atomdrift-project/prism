package main

import (
	_ "embed"
	"errors"
	"fmt"
	"net"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed sourcesites.yaml
var sourceSitesYAML []byte

// sourceSites are the hosts forager collects from, read from
// sourcesites.yaml: the only URLs that put a catch without a PURL in the
// Fallout log (falloutTraceable). Each covers its subdomains.
var sourceSites = mustParseSites(sourceSitesYAML)

// mustParseSites parses sourcesites.yaml, panicking on a malformed file: the
// file is embedded, so a bad entry is a build defect that TestSourceSites
// catches before it ships.
func mustParseSites(b []byte) []string {
	sites, err := parseSites(b)
	if err != nil {
		panic(err)
	}
	return sites
}

// parseSites flattens the YAML's groups of hosts into one list, rejecting
// anything that is not a bare lowercase host and any host listed twice.
func parseSites(b []byte) ([]string, error) {
	var groups map[string][]string
	if err := yaml.Unmarshal(b, &groups); err != nil {
		return nil, fmt.Errorf("sourcesites.yaml: %w", err)
	}
	seen := make(map[string]string)
	var sites []string
	for group, hosts := range groups {
		for _, h := range hosts {
			if !bareHost(h) {
				return nil, fmt.Errorf("sourcesites.yaml: %s: %q is not a bare lowercase host", group, h)
			}
			if prev, dup := seen[h]; dup {
				return nil, fmt.Errorf("sourcesites.yaml: %q listed in both %s and %s", h, prev, group)
			}
			seen[h] = group
			sites = append(sites, h)
		}
	}
	if len(sites) == 0 {
		return nil, errors.New("sourcesites.yaml: no hosts")
	}
	return sites, nil
}

// bareHost reports whether h is a lowercase DNS name with at least two labels:
// no scheme, port, path or wildcard, and no IP address.
func bareHost(h string) bool {
	if !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// hostUnder reports whether host, which may carry a port, is one of sites or
// under one.
func hostUnder(host string, sites []string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	for _, site := range sites {
		if host == site || strings.HasSuffix(host, "."+site) {
			return true
		}
	}
	return false
}
