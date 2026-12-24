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
	Link       atomLink       `xml:"link"`
	Summary    string         `xml:"summary"`
	Categories []atomCategory `xml:"category"`
}

// atomReason is why the row is listed: the rationale, else its strongest
// traits, else "".
func atomReason(row *feedRow) string {
	if row.Why != "" || len(row.TopTraits) == 0 {
		return strings.Join(strings.Fields(row.Why), " ")
	}
	ids := make([]string, len(row.TopTraits))
	for i, trait := range row.TopTraits {
		ids[i] = trait.ID
	}
	return strings.Join(ids, ", ")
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
// responder looks up: what to search for, since when, and how far it spread.
// A Review entry also says which Fallout bars it missed.
func atomSummary(row *feedRow, reason string) string {
	lines := []string{cmp.Or(reason, "Classified "+row.Classification+" by litmus analysis.")}
	if len(row.Misses) > 0 {
		lines = append(lines, "missed fallout: "+strings.Join(row.Misses, "; "))
	}
	if row.PURLBase != "" {
		lines = append(lines, "purl: "+purlWithVersion(row.PURLBase, row.Version))
	}
	if !row.Published.IsZero() {
		lines = append(lines, "published: "+row.Published.UTC().Format(time.RFC3339))
	}
	if row.Users != "" {
		lines = append(lines, "installs: "+row.Users)
	}
	return strings.Join(append(lines, "sha256: "+row.SHA256), "\n")
}

// atomCategories are the fields a consumer filters on. The PURL is the
// canonical spelling, an npm scope's @ as %40, not the one pages display.
func atomCategories(row *feedRow) []atomCategory {
	var out []atomCategory
	if row.PURLBase != "" {
		out = append(out, atomCategory{Scheme: atomScheme + "purl", Term: purlWithVersion(row.PURLBase, row.Version)})
	}
	out = append(out, atomCategory{Scheme: atomScheme + "verdict", Term: row.Classification})
	if row.Ecosystem != "" {
		out = append(out, atomCategory{Scheme: atomScheme + "ecosystem", Term: row.Ecosystem})
	}
	if row.ReviewedBad {
		out = append(out, atomCategory{Term: "reviewed-bad", Label: "Reviewed: bad"})
	} else if row.ReviewedGood {
		out = append(out, atomCategory{Term: "reviewed-good", Label: "Reviewed: good"})
	}
	if badge := row.DiscoveryBadge(); badge != "" {
		out = append(out, atomCategory{Scheme: atomScheme + "discovery", Term: row.Discovery.Status, Label: badge})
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
// and atomCategories.
func atomEntryV2(row *feedRow, base string) atomEntry {
	reason := atomReason(row)
	summary := atomSummary(row, reason)
	if row.DiscoveryBadge() != "" {
		if tip := row.FirstSeenTip(); tip != "" {
			summary += "\n" + tip
		}
	}
	return atomEntry{
		Title:      atomTitle(row, reason),
		ID:         "urn:sha256:" + row.SHA256,
		Updated:    row.AnalyzedAt.UTC().Format(time.RFC3339),
		Link:       atomLink{Href: base + "/" + row.SHA256, Rel: "alternate", Type: "text/html"},
		Summary:    summary,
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
// weeks calendar weeks, one entry per file.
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

// recentWeekRows returns the rows pick takes from this week, newest first,
// then from the weeks before it, up to weeks in all, until there are enough to
// fill a feed: with one week, Monday empties it. Any week failing is an error:
// a short feed would read as catches withdrawn.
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
