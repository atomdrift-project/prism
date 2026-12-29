package main

// The Atom feeds: the Malware list (/v2/malware.atom), the newest Fallout
// (/v2/fallout.atom) and the Review queue (/v2/review.atom, and
// /v2/review-purl.atom for its packages alone) as subscription surfaces. The
// unversioned paths serve the first two in the format they began with
// (atom_v1.go). Each is served from the same cached snapshot its page renders
// from. When discovery is enabled, the v2 feeds check the selected entries
// against Hopper before publishing badges.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// atomFeedLimit caps entries per fetch; feed readers keep their own history,
// so the subscription only needs the recent tail, not the whole snapshot.
const atomFeedLimit = 50

// atomReasonRunes caps the reason in an entry's title; the summary has it all.
const atomReasonRunes = 100

// atomScheme prefixes the category schemes. It is an identifier, the same
// whichever host serves the feed.
const atomScheme = "https://sha256.is/ns/"

// atomRights puts the feeds' data in the public domain.
const atomRights = "CC0 1.0 https://creativecommons.org/publicdomain/zero/1.0/"

// atomFeed names one feed: its title, its own path, the page it mirrors, the
// path that is its permanent id, and how it renders an entry.
type atomFeed struct {
	Entry  func(row *feedRow, base string) atomEntry
	Title  string
	Path   string
	Page   string
	ID     string
	Rights string
}

var (
	malwareFeed = atomFeed{
		Title: "OpenHash: Malware", Path: "/v2/malware.atom", Page: "/malware", ID: "/v2/malware.atom",
		Rights: atomRights, Entry: atomEntryV2,
	}
	falloutFeed = atomFeed{
		Title: "OpenHash: Fallout", Path: "/v2/fallout.atom", Page: "/fallout", ID: "/v2/fallout.atom",
		Rights: atomRights, Entry: atomEntryV2,
	}
	reviewFeed = atomFeed{
		Title: "OpenHash: Review", Path: "/v2/review.atom", Page: "/review", ID: "/v2/review.atom",
		Rights: atomRights, Entry: atomEntryV2,
	}
	reviewPURLFeed = atomFeed{
		Title: "OpenHash: Review (PURLs)", Path: "/v2/review-purl.atom", Page: "/review", ID: "/v2/review-purl.atom",
		Rights: atomRights, Entry: atomEntryV2,
	}
	malwareFeedV1 = atomFeed{
		Title: "OpenHash: Malware", Path: "/malware.atom", Page: "/malware", ID: "/malware", Entry: atomEntryV1,
	}
	falloutFeedV1 = atomFeed{
		Title: "OpenHash: Fallout", Path: "/fallout.atom", Page: "/fallout", ID: "/fallout", Entry: atomEntryV1,
	}
)

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
}

type atomAuthor struct {
	Name string `xml:"name"`
}

type atomCategory struct {
	Scheme string `xml:"scheme,attr,omitempty"`
	Term   string `xml:"term,attr"`
	Label  string `xml:"label,attr,omitempty"`
}

type atomEntry struct {
	Title      string         `xml:"title"`
	ID         string         `xml:"id"`
	Updated    string         `xml:"updated"`
	Links      []atomLink     `xml:"link"`
	Summary    string         `xml:"summary"`
	Categories []atomCategory `xml:"category"`
}

// atomReason is why the row is listed: the line its page's row shows, else
// its strongest traits, else "".
func atomReason(row *feedRow) string {
	if why := strings.Fields(cmp.Or(row.Why, row.Blurb)); len(why) > 0 {
		return strings.Join(why, " ")
	}
	return atomTraits(row)
}

// atomTraits lists the row's strongest traits, a flagged dependency by name.
func atomTraits(row *feedRow) string {
	ids := make([]string, len(row.TopTraits))
	for i, trait := range row.TopTraits {
		ids[i] = trait.ID
	}
	return strings.Join(ids, ", ")
}

// atomObjectives are the attack objectives the file's formula counts, in its
// order: "command-and-control", "exfiltration".
func atomObjectives(row *feedRow) []string {
	var out []string
	for _, tier := range formulaTiers(row.Formula) {
		if tier.Tier != namespaceSymbols["objectives"] {
			continue
		}
		for _, atom := range tier.Atoms {
			out = append(out, atom.Name)
		}
	}
	return out
}

// atomConfidence is the percentage the file's page shows beside its verdict,
// 0 for none: a review settles the verdict, so the scanner's odds go.
func atomConfidence(row *feedRow) int {
	if row.FiresAt == nil || row.ReviewedBad || row.ReviewedGood || row.DualUse {
		return 0
	}
	return levelConfidenceFor(row.FiresAt, effectiveCutoff(row.Cutoff))
}

// atomTitle says where, what and why, since an alert often shows nothing else:
// "[npm] left-pad 1.0.0: preinstall hook steals tokens". Where is the
// registry, or the platform of a file no registry published. The verdict
// appears only when it is not the hostile these feeds are made of.
func atomTitle(row *feedRow, reason string) string {
	name := row.Headline()
	// A file named for its own digest has no name; the summary has it in full.
	if stem, _, _ := strings.Cut(name, "."); isHashName(stem) {
		name = shortSHA(row.SHA256)
	}
	where := row.Ecosystem
	if purl, ok := strings.CutPrefix(row.PURLBase, "pkg:"); ok {
		where, _, _ = strings.Cut(purl, "/")
		where = strings.TrimSuffix(where, "-extension")
	}
	title := name
	if where != "" {
		title = "[" + where + "] " + name
	}
	if row.Classification != "hostile" {
		title += " (" + row.Classification + ")"
	}
	if reason == "" {
		return title
	}
	if short := truncateRunes(reason, atomReasonRunes); short != reason {
		if i := strings.LastIndexByte(short, ' '); i > 0 {
			short = short[:i]
		}
		reason = strings.TrimRight(short, " ,;:.…") + "…"
	}
	return title + ": " + reason
}

// atomSummary is the whole reason, then one "key: value" line for each fact a
// researcher weighs or looks up: how sure we are, what the file does, what to
// search for, since when, and how far it spread. Only a Review entry, the one
// kind with Misses, names the feeds that sighted it, by code.
func atomSummary(row *feedRow, reason string) string {
	lines := []string{cmp.Or(reason, "Classified "+row.Classification+" by litmus analysis.")}
	add := func(key, value string) {
		if value != "" {
			lines = append(lines, key+": "+value)
		}
	}
	if len(row.Misses) > 0 {
		add("missed fallout", strings.Join(row.Misses, "; "))
		if row.Corroborated {
			add("sighted by", row.SightedBy())
		}
	}
	switch {
	case row.ReviewedBad:
		add("reviewed", "bad")
	case row.ReviewedGood:
		add("reviewed", "good")
	default:
	}
	if conf := atomConfidence(row); conf > 0 {
		add("confidence", strconv.Itoa(conf)+"%")
	}
	if row.FiresAt != nil && *row.FiresAt >= 0 {
		add("level", fmt.Sprintf("%s, %d false positives per 100M benign files", sensitivityLabel(*row.FiresAt, row.Cutoff), *row.FiresAt))
	}
	add("llm", row.LLMGrade)
	add("objectives", strings.Join(atomObjectives(row), ", "))
	if traits := atomTraits(row); traits != reason {
		add("traits", traits)
	}
	if row.DiscoveryBadge() != "" {
		add("discovery", row.Discovery.Status)
	}
	if row.PURLBase != "" {
		add("purl", purlWithVersion(row.PURLBase, row.Version))
	} else {
		add("fetched from", row.URLHost)
	}
	if !row.Published.IsZero() {
		add("published", row.Published.UTC().Format(time.RFC3339))
	}
	add("installs", row.Users)
	add("sha256", row.SHA256)
	return strings.Join(lines, "\n")
}

// atomCategories are the fields a consumer filters on. The PURL is the
// canonical spelling, an npm scope's @ as %40, not the one pages display.
// A shape is shared by files built alike, so it groups a campaign.
func atomCategories(row *feedRow) []atomCategory {
	var out []atomCategory
	add := func(scheme, term string) {
		if term != "" {
			out = append(out, atomCategory{Scheme: atomScheme + scheme, Term: term})
		}
	}
	if row.PURLBase != "" {
		add("purl", purlWithVersion(row.PURLBase, row.Version))
	}
	add("verdict", row.Classification)
	add("ecosystem", row.Ecosystem)
	if conf := atomConfidence(row); conf > 0 {
		add("confidence", strconv.Itoa(conf))
	}
	if row.FiresAt != nil && *row.FiresAt >= 0 {
		add("level", sensitivityLabel(*row.FiresAt, row.Cutoff))
		add("fpr", strconv.Itoa(*row.FiresAt)) // per 100M benign files
	}
	for _, objective := range atomObjectives(row) {
		add("objective", objective)
	}
	for _, trait := range row.TopTraits {
		if trait.Href == "" { // a dependency's is a link instead
			add("trait", trait.Full)
		}
	}
	add("shape", row.Shape)
	if row.ReviewedBad {
		out = append(out, atomCategory{Term: "reviewed-bad", Label: "Reviewed: bad"})
	} else if row.ReviewedGood {
		out = append(out, atomCategory{Term: "reviewed-good", Label: "Reviewed: good"})
	}
	if badge := row.DiscoveryBadge(); badge != "" {
		label := badge
		if row.Discovery.Status == "exclusive" {
			label = "Exclusive"
		}
		out = append(out, atomCategory{Scheme: atomScheme + "discovery", Term: row.Discovery.Status, Label: label})
	}
	return out
}

type atomDoc struct {
	XMLName xml.Name    `xml:"feed"`
	Xmlns   string      `xml:"xmlns,attr"`
	Title   string      `xml:"title"`
	ID      string      `xml:"id"`
	Updated string      `xml:"updated"`
	Author  atomAuthor  `xml:"author"`
	Rights  string      `xml:"rights,omitempty"`
	Links   []atomLink  `xml:"link"`
	Entries []atomEntry `xml:"entry"`
}

// buildAtomFeed renders newest-first rows as Atom 1.0 for feed. base is the
// request origin ("https://sha256.is"); entry ids use the urn:sha256 form so
// they stay stable across hosts, reorderings, and feeds.
func buildAtomFeed(feed atomFeed, rows []feedRow, base string, now time.Time) ([]byte, error) {
	if len(rows) > atomFeedLimit {
		rows = rows[:atomFeedLimit]
	}
	updated := now
	if len(rows) > 0 {
		updated = rows[0].AnalyzedAt
	}
	doc := atomDoc{
		Xmlns:   "http://www.w3.org/2005/Atom", //nolint:revive // the Atom namespace is an identifier, not a URL; https is a different namespace
		Title:   feed.Title,
		ID:      base + feed.ID,
		Updated: updated.UTC().Format(time.RFC3339),
		Author:  atomAuthor{Name: "OpenHash"},
		Rights:  feed.Rights,
		Links: []atomLink{
			{Href: base + feed.Path, Rel: "self", Type: "application/atom+xml"},
			{Href: base + feed.Page, Rel: "alternate", Type: "text/html"},
		},
	}
	for i := range rows {
		doc.Entries = append(doc.Entries, feed.Entry(&rows[i], base))
	}
	return xml.MarshalIndent(doc, "", "  ")
}

// atomEntryV2 renders row for a security engineer: see atomTitle, atomSummary
// and atomCategories. Its links are the file's page, the full analysis behind
// it as JSON, and the page of each flagged dependency.
func atomEntryV2(row *feedRow, base string) atomEntry {
	reason := atomReason(row)
	page := base + "/" + row.SHA256
	links := []atomLink{
		{Href: page, Rel: "alternate", Type: "text/html"},
		{Href: page + ".json", Rel: "alternate", Type: "application/json"},
	}
	for _, dep := range row.DependencyTraits() {
		links = append(links, atomLink{Href: base + dep.Href, Rel: "related", Type: "text/html"})
	}
	return atomEntry{
		Title:      atomTitle(row, reason),
		ID:         "urn:sha256:" + row.SHA256,
		Updated:    row.AnalyzedAt.UTC().Format(time.RFC3339),
		Links:      links,
		Summary:    atomSummary(row, reason),
		Categories: atomCategories(row),
	}
}

// requestBaseURL reconstructs the request origin for the feed's absolute
// links: the proxy's X-Forwarded-Proto when present, else the connection's
// own scheme.
func requestBaseURL(r *http.Request) string {
	scheme := "https"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto == "http" || proto == "https" {
		scheme = proto
	} else if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

// handleMalwareAtom serves the Malware list as feed: every known-bad sample,
// newest first.
func handleMalwareAtom(feed atomFeed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hopperStore.Load() == nil {
			http.Error(w, "feed unavailable", http.StatusServiceUnavailable)
			return
		}
		args := malwareArgs(false)
		snapshot, _, err := loadFeedSnapshot(r.Context(), &args, logger, false)
		if err != nil {
			logger.Warn("atom feed: snapshot unavailable", "feed", feed.Path, "error", err)
			http.Error(w, "feed unavailable", http.StatusServiceUnavailable)
			return
		}
		writeAtomFeed(w, r, feed, malwareRows(feedRowsFromSnapshot(snapshot), sensDefault))
	}
}

// weekRows picks a feed's rows from a week's snapshot, newest first.
type weekRows func(rows []feedRow, week falloutWeek) []feedRow

// falloutFeedRows picks the Fallout page's catches at its default settings.
func falloutFeedRows(rows []feedRow, week falloutWeek) []feedRow {
	return falloutRowsInWindow(rows, week, falloutAny, sensDefault)
}

// reviewFeedRows picks the Review page's near misses.
func reviewFeedRows(rows []feedRow, week falloutWeek) []feedRow {
	return reviewRows(rows, week, false)
}

// reviewPURLFeedRows picks the near misses that have a PURL.
func reviewPURLFeedRows(rows []feedRow, week falloutWeek) []feedRow {
	return slices.DeleteFunc(reviewRows(rows, week, false), func(r feedRow) bool { return r.PURLBase == "" })
}

// handleWeeklyAtom serves as feed the newest rows pick takes from the last
// weeks rolling seven-day windows, one entry per file.
func handleWeeklyAtom(feed atomFeed, weeks int, pick weekRows) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hopperStore.Load() == nil {
			http.Error(w, "feed unavailable", http.StatusServiceUnavailable)
			return
		}
		rows, err := recentWeekRows(r.Context(), time.Now().UTC(), weeks, pick)
		if err != nil {
			logger.Warn("atom feed: snapshot unavailable", "feed", feed.Path, "error", err)
			http.Error(w, "feed unavailable", http.StatusServiceUnavailable)
			return
		}
		writeAtomFeed(w, r, feed, rows)
	}
}

// recentWeekRows returns the rows pick takes from the last seven days, newest
// first, then from the seven-day windows before it, up to weeks in all, until
// there are enough to fill a feed. Any window failing is an error: a short
// feed would read as catches withdrawn.
func recentWeekRows(ctx context.Context, now time.Time, weeks int, pick weekRows) ([]feedRow, error) {
	var rows []feedRow
	for i := range weeks {
		if len(rows) >= atomFeedLimit {
			break
		}
		week := falloutWeekOf(now.AddDate(0, 0, -7*i), now)
		args := week.snapshotArgs()
		snapshot, _, err := loadFeedSnapshot(ctx, &args, logger, false)
		if err != nil {
			return nil, fmt.Errorf("week %s: %w", week.Date, err)
		}
		rows = append(rows, pick(feedRowsFromSnapshot(snapshot), week)...)
	}
	return rows, nil
}

// handleLegacyAtom keeps subscriptions to the old single feed alive: it was
// the Malware list, so that is where it now points.
func handleLegacyAtom(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, malwareFeedV1.Path, http.StatusMovedPermanently)
}

func writeAtomFeed(w http.ResponseWriter, r *http.Request, feed atomFeed, rows []feedRow) {
	live := discoveryEnabled && strings.HasPrefix(feed.Path, "/v2/")
	if live {
		rows = rows[:min(len(rows), atomFeedLimit)]
		applyDiscovery(r.Context(), rows)
	}
	out, err := buildAtomFeed(feed, rows, requestBaseURL(r), time.Now())
	if err != nil {
		logger.Error("atom feed: marshal failed", "feed", feed.Path, "error", err)
		http.Error(w, "feed unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	// The live tier refreshes the rows every feedHeadInterval; a max-age no
	// longer than that keeps a reader's cache from doubling their age.
	cacheShared(w, "public, max-age=60")
	if live {
		disableDiscoveryCaching(w)
	}
	body := append([]byte(xml.Header), out...)
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	if strings.Contains(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if _, err := w.Write(body); err != nil {
		logger.Debug("atom feed: write failed", "feed", feed.Path, "error", err)
	}
}
