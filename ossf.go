package main

// Reports to OSSF. A hostile release that ossf/malicious-packages does not
// know gets a button on its page. It opens a review page holding the report
// OSSF asks for (an OSV record), the pull request's text, and a link that
// opens both the fork and the new file in GitHub's editor. Whoever clicks
// files it under their own account: prism holds no GitHub credential and
// writes nothing.
//
// The record follows OSSF's CONTRIBUTING.md and docs/schema_additions.md, and
// what its maintainers ask for in review: live URLs defanged in prose,
// indicators no broader than the payload, no registry links, and nothing about
// how the package was found.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codeGROOVE-dev/fido"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

const (
	ossfRepo = "https://github.com/ossf/malicious-packages"
	// ossfOperator is the body of evidence OSSF's reports belong to, whichever
	// feed relayed them: osv (merged) or ossf (open pull requests).
	ossfOperator = "ossf-malpkgs"
	// ossfStrong is the lowest criticality (suspicious) whose evidence a
	// report cites.
	ossfStrong = 4
	// maxOSSFFiles and maxOSSFURLs keep a report to what a reviewer reads.
	maxOSSFFiles = 10
	maxOSSFURLs  = 20
	// maxOSSFNote is OSSF's limit on iocs.files[].note, in bytes.
	maxOSSFNote = 512
	// maxPrefillURL bounds the link that carries the report to GitHub, which
	// was measured to accept 6,000 characters and refuse 7,500 (2026-12-19).
	// A longer report is pasted instead.
	maxPrefillURL = 6000
	// maxOSSFRecords bounds the existing reports read for one package.
	maxOSSFRecords = 5

	ossfPRTTL     = 15 * time.Minute
	ossfRecordTTL = 5 * time.Minute
	ossfTimeout   = 8 * time.Second
)

var (
	ossfTemplate *template.Template

	ossfClient = &http.Client{Timeout: ossfTimeout}
	// githubAPI and githubRaw are variables so tests can stand in for GitHub.
	githubAPI = "https://api.github.com"
	githubRaw = "https://raw.githubusercontent.com"
	// ossfLimiter keeps prism inside the 60 requests an hour GitHub allows an
	// address that sends no token.
	ossfLimiter = newTokenBucket(50.0/3600, 20)

	ossfPRs     = fido.New[int, prState](fido.Size(1024))
	ossfRecords = fido.New[string, ossfUpstream](fido.Size(1024))

	errGitHubLimited = errors.New("github request budget spent")
)

// osvEcosystems maps PURL types to the OSV ecosystems OSSF accepts reports for.
var osvEcosystems = map[string]string{
	"cargo":            "crates.io",
	"composer":         "Packagist",
	"gem":              "RubyGems",
	"golang":           "Go",
	"maven":            "Maven",
	"npm":              "npm",
	"nuget":            "NuGet",
	"pypi":             "PyPI",
	"vscode-extension": "VSCode",
}

// osvPackage is the package a report is about, as OSV names it.
type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

var (
	osvNameRE = regexp.MustCompile(`^[A-Za-z0-9@._~:/+-]+$`)
	pep503RE  = regexp.MustCompile(`[-_.]+`)
	malIDRE   = regexp.MustCompile(`\bMAL-\d{4}-\d+\b`)
	slugRE    = regexp.MustCompile(`[^a-z0-9]+`)
)

// osvPackageOf names purlBase as OSV does. It reports false for an ecosystem
// OSSF does not take, or a name no registry would.
func osvPackageOf(purlBase string) (osvPackage, bool) {
	rest, ok := strings.CutPrefix(purlBase, "pkg:")
	if !ok {
		return osvPackage{}, false
	}
	rest, qualifier, _ := strings.Cut(rest, "?")
	typ, name, _ := strings.Cut(rest, "/")
	eco, ok := osvEcosystems[typ]
	if !ok {
		return osvPackage{}, false
	}
	name, err := url.PathUnescape(name)
	if err != nil || !osvNameRE.MatchString(name) || !fs.ValidPath(name) || name == "." {
		return osvPackage{}, false
	}
	switch typ {
	case "maven":
		name = strings.Replace(name, "/", ":", 1)
	case "pypi":
		name = strings.ToLower(pep503RE.ReplaceAllString(name, "-"))
	case "vscode-extension":
		name = strings.Replace(name, "/", ".", 1)
		if strings.Contains(qualifier, "open-vsx.org") {
			eco, qualifier = eco+":https://open-vsx.org", ""
		}
	default:
	}
	// Any other qualifier names a registry that is not the ecosystem's own.
	return osvPackage{Ecosystem: eco, Name: name}, qualifier == ""
}

// dir is where OSSF files reports about p (its Report.Path).
func (p osvPackage) dir() string {
	name := strings.ToLower(p.Name)
	if p.Ecosystem == "crates.io" {
		name = strings.ReplaceAll(name, "-", "_")
	}
	return "osv/malicious/" + strings.ToLower(strings.Replace(p.Ecosystem, "https://", "", 1)) + "/" + name
}

// osvVersion spells version as OSV does: Go's carry no "v".
func (p osvPackage) osvVersion(version string) string {
	if p.Ecosystem == "Go" {
		return strings.TrimPrefix(version, "v")
	}
	return version
}

// ossfStanding is what our ledger says OSSF knows of a release.
type ossfStanding struct {
	ID    string // the published report's, MAL-<year>-<n>; empty if its claim names none
	PRs   []int  // pull requests reporting the release, when we last looked
	Filed bool   // a published report covers the release
}

// ossfStandingOf reads OSSF's claims about a package against one release.
func ossfStandingOf(claims []hopper.Sighting, pkg osvPackage, version string) ossfStanding {
	var st ossfStanding
	for i := range claims {
		c := &claims[i]
		if c.Operator != ossfOperator || c.Claim != hopper.ClaimMalicious || !strings.HasPrefix(c.Subject, "pkg:") {
			continue
		}
		if !c.Covers(version) && !c.Covers(pkg.osvVersion(version)) {
			continue // about other releases
		}
		num, isPR := strings.CutPrefix(c.URL, ossfRepo+"/pull/")
		n, err := strconv.Atoi(num)
		if c.Source == "ossf" && isPR && err == nil {
			st.PRs = append(st.PRs, n)
			continue
		}
		st.Filed = true
		st.ID = cmp.Or(st.ID, malIDRE.FindString(c.Note), malIDRE.FindString(c.URL))
	}
	return st
}

// ossfAccusers counts the distinct sources accusing the release, as Fallout's
// grade does.
func ossfAccusers(claims []hopper.Sighting, version string) int {
	by := map[string]bool{}
	for i := range claims {
		c := &claims[i]
		if accuses(&store.Sighting{Claim: string(c.Claim), Subject: c.Subject, Affected: c.Affected}, version) {
			by[c.Source] = true
		}
	}
	return len(by)
}

// ossfAction is the report item in the actions menu on a file's page: the offer to report it,
// or the report it already has. Title is the line under Label saying what a
// click does. URL is empty when OSSF would take no report: the item is shown
// greyed, and Title says why.
type ossfAction struct {
	Label  string
	URL    string
	Title  string
	Exists bool // the report is made; URL is it, on another site
}

// ossfActionFor decides what a file's page offers, nil for nothing. Reporting
// costs a volunteer's time, so a hostile verdict alone does not earn the
// button: a review ruled the file bad, or it makes Fallout's grade.
//
// A pull request prism has not looked up reads as open until the lookup this
// starts comes back; the page never waits for GitHub.
func ossfActionFor(ctx context.Context, sha string, res *storedResult, data *resultData, claims []hopper.Sighting) *ossfAction {
	if res.Version == "" || data.RiskLevel != "hostile" {
		return nil
	}
	reviewedBad := res.Reviewed != nil && res.Reviewed.Label == hopper.ReviewBad
	worthy := falloutQualifies(data.LLMInterpretation, data.LLMGrade, reviewedBad) &&
		falloutGraded(data.RiskLevel, data.Level, data.Cutoff, res.Label == hopper.ReviewBad, ossfAccusers(claims, res.Version), sensDefault)
	pkg, ok := osvPackageOf(res.PURLBase)
	if !ok {
		// A package worth reporting, of a type OSSF has no place for: say so
		// where the offer would be, so nobody wonders where it went.
		rest, isPURL := strings.CutPrefix(res.PURLBase, "pkg:")
		typ, _, _ := strings.Cut(rest, "/")
		if _, taken := osvEcosystems[typ]; !worthy || !isPURL || taken {
			return nil
		}
		return &ossfAction{Label: "Report", Title: "Incompatible PURL (" + typ + ")"}
	}
	st := ossfStandingOf(claims, pkg, res.Version)
	if st.Filed {
		a := &ossfAction{
			Label: "Reported", Title: "View the OSSF record", Exists: true,
			URL: ossfRepo + "/tree/main/" + (&url.URL{Path: pkg.dir()}).EscapedPath(),
		}
		if st.ID != "" {
			a.Label, a.URL = "Reported ("+st.ID+")", "https://osv.dev/vulnerability/"+st.ID
		}
		return a
	}
	for _, n := range st.PRs {
		pull := ossfRepo + "/pull/" + strconv.Itoa(n)
		state, known := ossfPRs.Get(n)
		if !known {
			go func() {
				lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ossfTimeout)
				defer cancel()
				if _, err := lookupPR(lctx, n); err != nil {
					logger.Debug("ossf pull request lookup failed", "pr", n, "error", err)
				}
			}()
		}
		switch state {
		case prMerged:
			// OSV has yet to relay the number it was given.
			return &ossfAction{Label: "Reported", URL: pull, Title: "View the merged pull request", Exists: true}
		case prClosed:
			continue
		default:
			return &ossfAction{Label: "Report pending", URL: pull, Title: "View the open pull request", Exists: true}
		}
	}
	if !worthy {
		return nil
	}
	return &ossfAction{Label: "Report", URL: "/file/" + sha + "/ossf", Title: "Open a pull request at OSSF"}
}

// prState is where a pull request stands; empty when unknown.
type prState string

const (
	prOpen   prState = "open"
	prClosed prState = "closed" // without merging
	prMerged prState = "merged"
)

// lookupPR asks GitHub where one of OSSF's pull requests stands. Our ledger
// records that a report was proposed and never that it was turned down.
func lookupPR(ctx context.Context, n int) (prState, error) {
	return ossfPRs.FetchTTL(n, ossfPRTTL, func() (prState, error) {
		var pr struct {
			MergedAt *string `json:"merged_at"`
			State    string  `json:"state"`
		}
		if err := githubGet(ctx, githubAPI+"/repos/ossf/malicious-packages/pulls/"+strconv.Itoa(n), &pr); err != nil {
			return "", err
		}
		switch {
		case pr.MergedAt != nil:
			return prMerged, nil
		case pr.State == "closed":
			return prClosed, nil
		default:
			return prOpen, nil
		}
	})
}

// ossfRecord is a report OSSF has published about a package.
type ossfRecord struct {
	ID       string
	URL      string
	Versions []string
	All      bool // covers every version
}

type ossfPull struct {
	Title string `json:"title"`
	URL   string `json:"html_url"`
}

// ossfUpstream is what OSSF's repository holds about a package right now.
type ossfUpstream struct {
	Records []ossfRecord
	Pulls   []ossfPull // open pull requests whose text names it
}

// covering returns the published report that already covers version, or nil.
func (u ossfUpstream) covering(version string) *ossfRecord {
	for i := range u.Records {
		if u.Records[i].All || slices.Contains(u.Records[i].Versions, version) {
			return &u.Records[i]
		}
	}
	return nil
}

// lookupOSSF reads what OSSF holds about pkg from its repository, which is
// ahead of our ledger by as long as the feeds take to relay it.
func lookupOSSF(ctx context.Context, pkg osvPackage) (ossfUpstream, error) {
	return ossfRecords.FetchTTL(pkg.dir(), ossfRecordTTL, func() (ossfUpstream, error) {
		var up ossfUpstream
		dir := (&url.URL{Path: pkg.dir()}).EscapedPath()
		var files []struct {
			Name string `json:"name"`
			URL  string `json:"html_url"`
		}
		err := githubGet(ctx, githubAPI+"/repos/ossf/malicious-packages/contents/"+dir, &files)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return up, err
		}
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name, ".json")
			if !ok || len(up.Records) == maxOSSFRecords {
				continue
			}
			var osv struct {
				Affected []struct {
					Versions []string `json:"versions"`
					Ranges   []struct {
						Events []map[string]string `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
			}
			if err := githubGet(ctx, githubRaw+"/ossf/malicious-packages/main/"+dir+"/"+url.PathEscape(f.Name), &osv); err != nil {
				return up, err
			}
			rec := ossfRecord{ID: id, URL: f.URL}
			for _, a := range osv.Affected {
				rec.Versions = append(rec.Versions, a.Versions...)
				for _, r := range a.Ranges {
					// From the beginning, with no event that ends it.
					rec.All = rec.All || len(r.Events) == 1 && r.Events[0]["introduced"] == "0"
				}
			}
			up.Records = append(up.Records, rec)
		}
		var found struct {
			Items []ossfPull `json:"items"`
		}
		q := url.Values{"per_page": {"5"}, "q": {`repo:ossf/malicious-packages is:pr is:open "` + pkg.Name + `"`}}
		if err := githubGet(ctx, githubAPI+"/search/issues?"+q.Encode(), &found); err != nil {
			return up, err
		}
		up.Pulls = found.Items
		return up, nil
	})
}

// githubGet decodes one public GitHub document into v. A missing one is
// fs.ErrNotExist.
func githubGet(ctx context.Context, rawURL string, v any) error {
	// Files come from a host that does not count against the API's allowance.
	if strings.HasPrefix(rawURL, githubAPI) && !ossfLimiter.Allow() {
		return errGitHubLimited
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("build github request: %w", err)
	}
	req.Header.Set("User-Agent", "prism")
	start := time.Now()
	resp, err := ossfClient.Do(req)
	if err != nil {
		recordDep(ctx, "github", "ossf", "error", start)
		return fmt.Errorf("github request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		recordDep(ctx, "github", "ossf", "ok", start)
		return fs.ErrNotExist
	default:
		recordDep(ctx, "github", "ossf", "error", start)
		return fmt.Errorf("github: %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v); err != nil {
		recordDep(ctx, "github", "ossf", "error", start)
		return fmt.Errorf("decode github response: %w", err)
	}
	recordDep(ctx, "github", "ossf", "ok", start)
	return nil
}

// osvReport is a report as OSSF takes it. id and summary are theirs to set.
//
//nolint:govet // field order is the order a reviewer reads the JSON in
type osvReport struct {
	SchemaVersion string         `json:"schema_version"`
	Published     string         `json:"published"`
	Modified      string         `json:"modified"`
	Details       string         `json:"details"`
	Affected      []osvAffected  `json:"affected"`
	References    []osvReference `json:"references"`
	Credits       []osvCredit    `json:"credits"`
	Specific      *osvSpecific   `json:"database_specific,omitempty"`
}

type osvAffected struct {
	Package  osvPackage `json:"package"`
	Versions []string   `json:"versions"`
	Specific osvCWEs    `json:"database_specific"`
}

type osvCWEs struct {
	CWEs []osvCWE `json:"cwes"`
}

type osvCWE struct {
	ID          string `json:"cweId"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvCredit struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Contact []string `json:"contact"`
}

type osvSpecific struct {
	IOCs osvIOCs `json:"iocs"`
}

type osvIOCs struct {
	Domains []string  `json:"domains,omitempty"`
	IPs     []string  `json:"ips,omitempty"`
	URLs    []string  `json:"urls,omitempty"`
	Files   []osvFile `json:"files,omitempty"`
}

//nolint:govet // field order is the order a reviewer reads the JSON in
type osvFile struct {
	Paths   []string          `json:"paths"`
	Digests map[string]string `json:"digests"`
	Source  string            `json:"source"`
	Note    string            `json:"note,omitempty"`
}

var (
	liveURLRE = regexp.MustCompile("(?i)\\b(?:https?|wss?)://[^\\s\"'`<>\\\\(){}|^\\[\\]]+")
	ipv4RE    = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	// callbackRE matches hosts of the out-of-band callback services, whose
	// subdomain is the attacker's own and so is worth listing.
	callbackRE = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+` +
		`(?:oast\.(?:fun|live|me|online|pro|site)|oastify\.com|burpcollaborator\.net|interact\.sh)\b`)
)

// commonHosts are sites ordinary code names, never an indicator.
var commonHosts = []string{
	"apache.org", "crates.io", "creativecommons.org", "example.com", "example.net", "example.org",
	"golang.org", "json-schema.org", "mozilla.org", "nodejs.org", "npmjs.com", "npmjs.org", "nuget.org",
	"opensource.org", "packagist.org", "pypi.org", "python.org", "rubygems.org", "w3.org",
	// Names reserved from the public DNS.
	"example", "internal", "invalid", "lan", "local", "localhost", "test",
}

// publicIP reports whether host is an address anyone could reach.
func publicIP(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsGlobalUnicast() && !addr.IsPrivate()
}

// addIndicators collects the network indicators in text, a window of evidence.
// Only what is written there whole is taken: a URL a template or a format
// string completes, or one the window's end may have cut, is not evidence of
// any address.
func (c *osvIOCs) addIndicators(text string, own []string) {
	add := func(list *[]string, s string) {
		if len(*list) < maxOSSFURLs && !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, host := range callbackRE.FindAllString(text, -1) {
		add(&c.Domains, strings.ToLower(host))
	}
	for _, loc := range liveURLRE.FindAllStringIndex(text, -1) {
		if loc[1] == len(text) || text[loc[1]] == '{' {
			continue
		}
		raw := strings.TrimRight(text[loc[0]:loc[1]], ".,;:!?*$")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := u.Hostname()
		if publicIP(host) {
			add(&c.IPs, host)
		} else if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") || hostUnder(host, commonHosts) {
			continue
		}
		// A bare host is OSSF's domains or ips, and a domain alone is too
		// broad to list unasked.
		if strings.Trim(u.Path, "/") == "" && u.RawQuery == "" {
			continue
		}
		if slices.ContainsFunc(own, func(o string) bool { return o != "" && strings.HasPrefix(raw, strings.TrimSuffix(o, ".git")) }) {
			continue
		}
		add(&c.URLs, raw)
	}
}

// defang spells the addresses in s so that no renderer links them.
func defang(s string) string {
	s = liveURLRE.ReplaceAllStringFunc(s, func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		host, path, slash := strings.Cut(rest, "/")
		if slash {
			path = "/" + path
		}
		return strings.Replace(strings.ToLower(scheme), "tt", "xx", 1) + "://" + strings.ReplaceAll(host, ".", "[.]") + path
	})
	dots := func(host string) string { return strings.ReplaceAll(host, ".", "[.]") }
	return callbackRE.ReplaceAllStringFunc(ipv4RE.ReplaceAllStringFunc(s, func(ip string) string {
		if !publicIP(ip) {
			return ip
		}
		return dots(ip)
	}), dots)
}

// evidenceOf gathers the indicators in a release's own files. What the
// release merely fetched or referenced was not published in it, and the
// archive itself OSSF identifies by package.
func evidenceOf(files []cleaveFile, own []string) osvIOCs {
	byID := make(map[int]*cleaveFile, len(files))
	for i := range files {
		byID[files[i].ID] = &files[i]
	}
	shipped := func(f *cleaveFile) bool {
		for range files {
			if !containmentRel(f.Rel) || f.Role != "" {
				return false
			}
			if f.Parent == nil || byID[*f.Parent] == nil {
				return true
			}
			f = byID[*f.Parent]
		}
		return false
	}

	type cited struct {
		file osvFile
		crit int
	}
	var iocs osvIOCs
	var found []cited
	for i := range files {
		f := &files[i]
		if f.Container || f.Depth == 0 || !shipped(f) {
			continue
		}
		var top *finding
		var spans [][2]int64
		for j := range f.Findings {
			t := &f.Findings[j]
			// A finding inherited from another file is that file's to cite.
			if t.Crit < ossfStrong || slices.ContainsFunc(t.From, func(s compactSource) bool { return s.File != f.ID }) {
				continue
			}
			spans = append(spans, t.Spans...)
			if top == nil || t.Crit > top.Crit || t.Crit == top.Crit && t.Conf > top.Conf {
				top = t
			}
		}
		if top == nil {
			continue
		}
		for j := range f.Ctx {
			w := &f.Ctx[j]
			text := string(w.Data)
			if text == "" {
				text = w.Text
			}
			lo := w.byteBase()
			hi := lo + int64(len(text))
			if slices.ContainsFunc(spans, func(s [2]int64) bool { return s[0] < hi && s[0]+s[1] > lo }) {
				iocs.addIndicators(text, own)
			}
		}
		if carvedPath(f.Path) || !validSHA256(f.SHA256) {
			continue
		}
		found = append(found, cited{crit: top.Crit, file: osvFile{
			Paths:   []string{strings.TrimPrefix(displayPath(f.Path), "package/")},
			Digests: map[string]string{"sha256": f.SHA256},
			Source:  "PACKAGE_ARCHIVE",
			Note:    strings.ToValidUTF8(top.Desc[:min(len(top.Desc), maxOSSFNote)], ""),
		}})
	}
	slices.SortStableFunc(found, func(a, b cited) int { return cmp.Compare(b.crit, a.crit) })
	for _, c := range found[:min(len(found), maxOSSFFiles)] {
		iocs.Files = append(iocs.Files, c.file)
	}
	return iocs
}

// ossfReport is a report ready to file.
type ossfReport struct {
	Path  string // in OSSF's repository
	JSON  string
	Title string // the pull request's
	Body  string
}

// handoff is the GitHub page that forks OSSF's repository and opens the new
// file, and whether it carries the report or leaves it to be pasted.
func (r *ossfReport) handoff() (link string, prefilled bool) {
	link = ossfRepo + "/new/main?filename=" + url.QueryEscape(r.Path)
	if full := link + "&value=" + url.QueryEscape(r.JSON); len(full) <= maxPrefillURL {
		return full, true
	}
	return link, false
}

// buildOSSFReport writes the report on the release res describes. description
// is the one line we have on what it does.
func buildOSSFReport(
	sha, description string, res *storedResult, pkg osvPackage, iocs osvIOCs, now time.Time,
) (*ossfReport, error) {
	version := pkg.osvVersion(res.Version)
	what := defang(strings.TrimRight(strings.Join(strings.Fields(description), " "), ". "))
	if what == "" {
		what = "Contains malicious code"
	}
	page := sha256API + sha
	stamp := now.UTC().Format(time.RFC3339)
	osv := osvReport{
		SchemaVersion: "1.7.4",
		Published:     stamp,
		Modified:      stamp,
		Details:       fmt.Sprintf("%s %s: %s. Archive SHA-256: %s.", pkg.Name, version, what, sha),
		Affected: []osvAffected{{
			Package:  pkg,
			Versions: []string{version},
			Specific: osvCWEs{CWEs: []osvCWE{{
				ID:          "CWE-506",
				Name:        "Embedded Malicious Code",
				Description: "The product contains code that appears to be malicious in nature.",
			}}},
		}},
		References: []osvReference{{Type: "REPORT", URL: page}},
		Credits:    []osvCredit{{Name: "Atomdrift", Type: "FINDER", Contact: []string{"https://atomdrift.org"}}},
	}
	if len(iocs.Domains)+len(iocs.IPs)+len(iocs.URLs)+len(iocs.Files) > 0 {
		osv.Specific = &osvSpecific{IOCs: iocs}
	}
	var doc strings.Builder
	enc := json.NewEncoder(&doc)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(osv); err != nil {
		return nil, fmt.Errorf("encode osv report: %w", err)
	}

	// Paths come out of the archive, so they are the attacker's to choose.
	code := func(s string) string {
		return "`" + strings.Map(func(r rune) rune {
			if r < ' ' || r == '`' || r == '|' {
				return -1
			}
			return r
		}, s) + "`"
	}
	var body strings.Builder
	fmt.Fprintf(&body, "## Summary\n\n%s.\n\n## Packages\n\n"+
		"| Package | Ecosystem | Version | Archive SHA-256 |\n| --- | --- | --- | --- |\n| %s | %s | %s | %s |\n",
		what, code(pkg.Name), pkg.Ecosystem, code(version), code(sha))
	if len(iocs.Files) > 0 {
		body.WriteString("\n## Evidence\n\n")
		for _, f := range iocs.Files {
			fmt.Fprintf(&body, "- %s (SHA-256 %s): %s\n", code(f.Paths[0]), code(f.Digests["sha256"]), defang(f.Note))
		}
	}
	if len(iocs.Domains)+len(iocs.IPs)+len(iocs.URLs) > 0 {
		body.WriteString("\n## Indicators\n\n")
		for _, s := range slices.Concat(iocs.URLs, iocs.Domains, iocs.IPs) {
			fmt.Fprintf(&body, "- %s\n", code(defang(s)))
		}
	}
	fmt.Fprintf(&body, "\nAnalysis: %s\n", page)

	slug := strings.Trim(slugRE.ReplaceAllString(strings.ToLower(pkg.Name), "-"), "-")
	return &ossfReport{
		Path:  pkg.dir() + "/MAL-0000-atomdrift-" + slug + ".json",
		JSON:  doc.String(),
		Title: fmt.Sprintf("%s %s (%s): %s", pkg.Name, version, pkg.Ecosystem, what),
		Body:  body.String(),
	}, nil
}

// handleOSSFReport serves GET /file/{sha256}/ossf: the report on a release,
// to read before filing it.
func handleOSSFReport(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		renderError(w, r, http.StatusBadRequest, errorData{Title: "Invalid hash", Message: "Not a SHA-256 hash."})
		return
	}
	log := logger.With("sha256", sha, "client_ip", clientIP(r))
	_, res, err := lookupResult(ctx, sha, log)
	if err != nil {
		status, msg := http.StatusServiceUnavailable, "Could not load this result. Try again."
		if strings.Contains(err.Error(), "not found") {
			status, msg = http.StatusNotFound, "No such result."
		}
		log.Warn("ossf report: result lookup failed", "error", err)
		renderError(w, r, status, errorData{Title: "No report", Message: msg})
		return
	}
	claims, err := claimsAbout(ctx, sha, res.PURLBase)
	if err != nil {
		log.Warn("ossf report: sightings lookup failed", "error", err)
		renderError(w, r, http.StatusServiceUnavailable, errorData{Title: "No report", Message: "Could not check who has reported this. Try again."})
		return
	}
	if membersDeferred(res.RawLitmus) {
		enriched, err := enrichMembers(ctx, sha, res.RawLitmus)
		if err != nil {
			// The evidence is in the members: a report without it wastes the
			// reader's time and OSSF's.
			log.Warn("ossf report: member lookup failed", "error", err)
			renderError(w, r, http.StatusServiceUnavailable, errorData{Title: "No report", Message: "Could not load the evidence. Try again."})
			return
		}
		res.RawLitmus = cmp.Or(enriched, res.RawLitmus)
	}
	data := prepareResultData(res.Filename, sha, &res)
	action := ossfActionFor(ctx, sha, &res, &data, claims)
	switch {
	case action == nil || action.URL == "":
		renderError(w, r, http.StatusNotFound, errorData{Title: "No report", Message: "OSSF does not take it, or we are not sure of it."})
		return
	case action.Exists:
		http.Redirect(w, r, action.URL, http.StatusFound)
		return
	default:
	}

	pkg, _ := osvPackageOf(res.PURLBase) // ossfActionFor has checked it
	var env litmusFullResponse
	var raw cleaveReport
	if err := json.Unmarshal([]byte(res.RawLitmus), &env); err != nil {
		log.Warn("ossf report: envelope unreadable", "error", err)
	} else if err := json.Unmarshal(env.Raw, &raw); err != nil {
		log.Warn("ossf report: evidence unreadable", "error", err)
	}
	markContainers(raw.Files)
	iocs := evidenceOf(raw.Files, []string{res.Registry.Homepage, res.Registry.Repository})
	report, err := buildOSSFReport(sha, cmp.Or(data.Summary, data.MetaDesc), &res, pkg, iocs, time.Now())
	if err != nil {
		log.Error("ossf report failed", "error", err)
		renderError(w, r, http.StatusInternalServerError, errorData{Title: "No report", Message: "Could not write the report."})
		return
	}
	upstream, upErr := lookupOSSF(ctx, pkg)
	filed := upstream.covering(pkg.osvVersion(res.Version))
	link, prefilled := report.handoff()

	page := struct {
		Chrome            chrome
		Report            *ossfReport
		Filed             *ossfRecord
		Nonce, StyleNonce string
		BuildCommit       string
		SHA256, Headline  string
		Handoff, Search   string
		Upstream          ossfUpstream
		Prefilled         bool
		Unchecked         bool
	}{
		Chrome: newChrome(r, ""), Report: report, Filed: filed,
		Nonce: nonceFor(r), StyleNonce: styleNonceFor(r), BuildCommit: buildCommit,
		SHA256: sha, Headline: data.Headline,
		Handoff: link, Prefilled: prefilled,
		Search:   ossfRepo + "/pulls?" + url.Values{"q": {`is:pr "` + pkg.Name + `"`}}.Encode(),
		Upstream: upstream, Unchecked: upErr != nil,
	}
	level := slog.LevelInfo
	if upErr != nil {
		level = slog.LevelWarn
	}
	log.Log(ctx, level, "ossf report",
		"purl", res.PURLBase, "version", res.Version, "filed", filed != nil,
		"records", len(upstream.Records), "open_prs", len(upstream.Pulls),
		"files", len(iocs.Files), "urls", len(iocs.URLs), "domains", len(iocs.Domains), "ips", len(iocs.IPs),
		"prefilled", prefilled, "duration_ms", time.Since(start).Milliseconds(), "error", upErr)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.Header().Set("Link", fontPreloadLink)
	if err := ossfTemplate.Execute(w, page); err != nil {
		log.Error("template execution failed", "template", "ossf", "error", err)
	}
}
