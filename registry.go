package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// registryInfo is a provenance document's registry record: filefacts'
// Registry, the normalized account of a release that forager and fletch
// write. Counts are float64 so a producer that writes 51.0 for 51 still
// parses; a zero count, like an empty string, means the registry gave none.
// The pointer flags are the ones whose false is itself a signal.
type registryInfo struct {
	PublisherInMaintainers *bool   `json:"publisher_in_maintainers"`
	PublisherVerified      *bool   `json:"publisher_verified"`
	Title                  string  `json:"title"`
	Description            string  `json:"description"`
	Version                string  `json:"version"`
	LatestVersion          string  `json:"latest_version"`
	Author                 string  `json:"author"`
	Homepage               string  `json:"homepage"`
	Repository             string  `json:"repository"`
	RepositoryCommit       string  `json:"repository_commit"`
	License                string  `json:"license"`
	Deprecated             string  `json:"deprecated"`
	Publisher              string  `json:"publisher"`
	PublisherEmailDomain   string  `json:"publisher_email_domain"`
	PublishedAt            float64 `json:"published_at"`
	FirstPublishedAt       float64 `json:"first_published_at"`
	PreviousPublishedAt    float64 `json:"previous_published_at"`
	ReleaseCount           float64 `json:"release_count"`
	Releases24h            float64 `json:"releases_24h"`
	Releases48h            float64 `json:"releases_48h"`
	Maintainers            float64 `json:"maintainers"`
	DownloadsTotal         float64 `json:"downloads_total"`
	DownloadsRecent        float64 `json:"downloads_recent"`
	Rating                 float64 `json:"rating"`
	RatingCount            float64 `json:"rating_count"`
	Favorites              float64 `json:"favorites"`
	UnpackedSize           float64 `json:"unpacked_size"`
	FileCount              float64 `json:"file_count"`
	VulnerabilityCount     float64 `json:"vulnerability_count"`
	SecurityHold           bool    `json:"security_hold"`
	VersionRemoved         bool    `json:"version_removed"`
	HasInstallScript       bool    `json:"has_install_script"`
}

// provenanceFacts is what the page reads from a provenance sidecar: the
// registry's record of the release, the report that prompted the fetch, and
// where the bytes were first published when they were recovered elsewhere.
type provenanceFacts struct {
	Feed struct {
		URL string `json:"url"`
	} `json:"feed"`
	Fetch struct {
		OriginalURL string `json:"original_url"`
	} `json:"fetch"`
	Registry struct {
		Record registryInfo `json:"record"`
	} `json:"registry"`
}

// readProvenance parses a provenance sidecar; the zero value when there is
// none or it does not parse.
func readProvenance(raw json.RawMessage) provenanceFacts {
	var p provenanceFacts
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		return provenanceFacts{}
	}
	return p
}

// rows are the registry's facts about a release, for the rail's Package
// block. What the header already shows (title, description, total installs)
// and what the PURL spells (name, version) are left out, as are the ages,
// which the dates say, and a previous release that was the first. Empty
// values are dropped by the caller.
func (r *registryInfo) rows() []ProvenanceRow {
	repo := repoURL(r.Repository)
	home := ""
	if repo == "" {
		home = webURL(r.Homepage)
	}
	latest := r.LatestVersion
	if latest == r.Version {
		latest = ""
	}
	previous := r.PreviousPublishedAt
	if previous == r.FirstPublishedAt {
		previous = 0
	}
	return []ProvenanceRow{
		{Label: "License", Value: strings.TrimSpace(r.License)},
		{Label: "Repository", Value: webAddress(repo), Href: repo, External: true},
		{Label: "Commit", Value: r.RepositoryCommit, Mono: true},
		{Label: "Homepage", Value: webAddress(home), Href: home, External: true},
		{Label: "Author", Value: r.Author},
		{Label: "Publisher", Value: r.publisher()},
		{Label: "Maintainers", Value: count(r.Maintainers)},
		{Label: "Published", Value: unixDate(r.PublishedAt)},
		{Label: "Previous release", Value: unixDate(previous)},
		{Label: "First release", Value: unixDate(r.FirstPublishedAt)},
		{Label: "Releases", Value: r.releases()},
		{Label: "Latest", Value: latest, Mono: true},
		{Label: "Recent downloads", Value: count(r.DownloadsRecent)},
		{Label: "Rating", Value: r.rating()},
		{Label: "Favorites", Value: count(r.Favorites)},
		{Label: "Unpacked", Value: r.unpacked()},
		{Label: "Vulnerabilities", Value: count(r.VulnerabilityCount)},
		{Label: "Deprecated", Value: strings.TrimSpace(r.Deprecated)},
		{Label: "Flags", Value: r.flags()},
	}
}

// publisher is who pushed this release, when that is not the author, with
// what the registry says of them: "mallory · gmail.com · not a maintainer".
func (r *registryInfo) publisher() string {
	name := r.Publisher
	if strings.EqualFold(name, r.Author) {
		name = ""
	}
	parts := []string{name, r.PublisherEmailDomain}
	if v := r.PublisherVerified; v != nil {
		parts = append(parts, map[bool]string{true: "verified", false: "unverified"}[*v])
	}
	if m := r.PublisherInMaintainers; m != nil && !*m {
		parts = append(parts, "not a maintainer")
	}
	return joinParts(parts...)
}

// releases is the release count with any recent burst: "41 · 3 in 24h".
func (r *registryInfo) releases() string {
	burst := ""
	if r.Releases24h > 0 {
		burst = count(r.Releases24h) + " in 24h"
	} else if r.Releases48h > 0 {
		burst = count(r.Releases48h) + " in 48h"
	}
	return joinParts(count(r.ReleaseCount), burst)
}

// rating is the score and how many rated it: "4.5 · 120 ratings".
func (r *registryInfo) rating() string {
	if r.Rating <= 0 {
		return ""
	}
	score := strings.TrimSuffix(fmt.Sprintf("%.1f", r.Rating), ".0")
	switch {
	case r.RatingCount == 1:
		return score + " · 1 rating"
	case r.RatingCount > 1:
		return score + " · " + count(r.RatingCount) + " ratings"
	}
	return score
}

// unpacked is the release's unpacked size and file count: "1.2 MB · 34 files".
func (r *registryInfo) unpacked() string {
	size := ""
	if r.UnpackedSize > 0 {
		size = formatBytes(int64(r.UnpackedSize))
	}
	files := ""
	if r.FileCount > 0 {
		files = count(r.FileCount) + " files"
	}
	return joinParts(size, files)
}

// flags names what the registry marked on the release.
func (r *registryInfo) flags() string {
	var parts []string
	if r.SecurityHold {
		parts = append(parts, "security hold")
	}
	if r.VersionRemoved {
		parts = append(parts, "removed")
	}
	if r.HasInstallScript {
		parts = append(parts, "install script")
	}
	return joinParts(parts...)
}

// count renders a registry count; empty when it is not positive.
func count(n float64) string {
	return formatCount(int64(n))
}

// unixDate renders Unix seconds as a UTC date; empty when unset.
func unixDate(sec float64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(int64(sec), 0).UTC().Format("2 Jan 2006")
}

// joinParts joins the non-empty parts with a middle dot.
func joinParts(parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, " · ")
}

// repoShorthands are the hosts npm's "host:owner/repo" repository shorthand
// names.
var repoShorthands = []struct{ prefix, host string }{
	{"github:", "github.com"},
	{"gitlab:", "gitlab.com"},
	{"bitbucket:", "bitbucket.org"},
}

// repoURL turns a registry's repository field into a browsable URL. It reads
// the forms registries hand back: "git+https://host/owner/repo.git",
// "git://…", "ssh://git@…", "git@host:owner/repo", npm's "github:owner/repo"
// and its bare "owner/repo" (GitHub). Empty when the result is not a web URL.
func repoURL(s string) string {
	s = strings.TrimPrefix(strings.TrimSpace(s), "git+")
	for _, sh := range repoShorthands {
		if rest, ok := strings.CutPrefix(s, sh.prefix); ok {
			s = "https://" + sh.host + "/" + rest
		}
	}
	if rest, ok := strings.CutPrefix(s, "git@"); ok {
		host, repo, _ := strings.Cut(rest, ":")
		s = "https://" + host + "/" + repo
	} else if rest, ok := strings.CutPrefix(s, "ssh://git@"); ok {
		s = "https://" + rest
	} else if rest, ok := strings.CutPrefix(s, "git://"); ok {
		s = "https://" + rest
	} else if !strings.Contains(s, ":") && strings.Count(s, "/") == 1 {
		s = "https://github.com/" + s
	}
	return webURL(strings.TrimSuffix(s, ".git"))
}

// webURL is s when it is an http or https URL with a host, else empty: a
// publisher writes these fields, and a page must never link a javascript: or
// file: value. User info is dropped, since it can carry a token.
func webURL(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	u.User = nil
	return u.String()
}

// webAddress spells a URL as host and path, without scheme, query or user
// info: "github.com/o/r". Empty when raw has no host.
func webAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host + strings.TrimRight(u.Path, "/")
}
