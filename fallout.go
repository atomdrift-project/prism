package main

// The Fallout log is the damage feed at /fallout: every hostile catch of a
// rolling seven-day window, grouped into day bands, campaigns folded into
// threads. /fallout is the last seven calendar days ending today;
// /fallout?week=2026-08-24 is the seven days beginning on that date, back to
// falloutArchiveWeeks. A dated URL names the same catches forever, which is
// what makes a window citable in a writeup.
//
// The log asks hopper for a period, not for a page of rows: its snapshot is
// the created_at window the week covers, paged in whole (see
// feedSamplesInWindow). Reading the shared feed page instead is what once
// capped the "week" at whatever the newest 500 hostile rows spanned — twelve
// hours, at the 2026 catch rate, under a masthead that still said "this week".
//
// Day bands are calendar days in the reader's own time zone, not UTC: "TODAY"
// has to mean the reader's today, and grouping in UTC titles a New Yorker's
// Friday evening "YESTERDAY" because it is already Saturday in Greenwich. The
// zone arrives in the tz cookie (see viewerLocation) and reaches every band
// through the location carried on the now passed to buildFalloutView.
//
// Rows read newest first. Releases sharing an exact versioned PURL fold into
// one row with several hashes; a thread then gathers the week's connected
// releases, those sharing a provider and behavioral malecule shape or one
// version-less package PURL (three catches or more, or two versions of one
// package), into a single row at its newest catch. The week is threaded
// whole, not a day at a time: a campaign that runs Tuesday to Friday is one
// row under Friday, not a row under each day. A thread is titled by its best
// exemplar — the top-downloaded member when install counts are known, the
// hottest otherwise — because 23 typosquats of one drainer kit are one
// event, not 23.
//
// Malware (/malware, site.go) is the same log without the supply-chain bars:
// buildLogView draws both, so the two pages differ only in what they admit.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// falloutArchiveWeeks is how far back ?week= reaches. It bounds the log's
	// history to something a reader plausibly wants and, more to the point,
	// bounds the set of week snapshots a visitor can ask the cache to hold:
	// each is a week of hostile rows, and without a floor a crawler walking
	// ?week= backwards would mint them forever.
	falloutArchiveWeeks = 12
	// falloutZonePad widens the window prism asks hopper for so one snapshot
	// serves every reader. A week is cut at midnight in the *reader's* zone,
	// which lands anywhere from 12 hours before to 14 hours after midnight UTC
	// on the same date; padding both ends by 14 hours makes the fetched window
	// a superset of every zone's version of that week, so the snapshot — and
	// its cache key — depend only on the week's date, and the reader's own
	// boundaries are applied to the rows in memory.
	falloutZonePad = 14 * time.Hour
	// falloutWeekLayout is how a seven-day window is spelled in a URL and a
	// cache key: its first calendar date.
	falloutWeekLayout = "2006-01-02"
	// threadMinSize is the smallest multi-package campaign worth folding:
	// below three members, unrelated packages read better individually than
	// as one row. Distinct versions of one package PURL still fold at two.
	threadMinSize = 3
)

// falloutWeek is one page of the log: the seven calendar days [Start, End) in
// the reader's own zone, and the start date that names it in a URL and in the
// cache. Start/End are instants — a reader in Auckland and one in Los Angeles
// asking for the same Date get different instants, which is correct: each sees
// their own seven days.
type falloutWeek struct {
	Start time.Time
	End   time.Time
	// Date is the first calendar day, "2006-01-02". It is the same string for
	// every reader, so it addresses one snapshot rather than one per zone.
	Date string
	// Prev/Next are the Dates the older/newer links point at (stepping seven
	// days at a time), empty when there is nowhere to go: Prev at the archive
	// floor, Next on the current rolling window. Next clamps to the current
	// window and is empty on it so the log never offers future days.
	Prev string
	Next string
	// Current marks the rolling seven-day window ending today — the one
	// /fallout shows with no ?week=, still filling, and the only one whose
	// snapshot goes stale.
	Current bool
}

// falloutDayStart returns midnight of t's calendar day in t's own location.
func falloutDayStart(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

// falloutWeekStart returns the midnight that begins the rolling seven-day
// window ending on t's calendar day, in t's own location.
func falloutWeekStart(t time.Time) time.Time {
	return falloutDayStart(t).AddDate(0, 0, -6)
}

// falloutWeekFrom builds the seven-day window starting on start's calendar
// day, relative to now (both in the reader's location). Boundaries move by
// calendar days rather than by 168 hours so a window spanning a DST change is
// still seven midnights.
func falloutWeekFrom(start, now time.Time) falloutWeek {
	start = falloutDayStart(start)
	current := falloutWeekStart(now)
	w := falloutWeek{
		Start:   start,
		End:     start.AddDate(0, 0, 7),
		Date:    start.Format(falloutWeekLayout),
		Current: start.Equal(current),
	}
	if !w.Current {
		next := start.AddDate(0, 0, 7)
		if next.After(current) {
			next = current
		}
		w.Next = next.Format(falloutWeekLayout)
	}
	if prev := start.AddDate(0, 0, -7); !prev.Before(current.AddDate(0, 0, -7*falloutArchiveWeeks)) {
		w.Prev = prev.Format(falloutWeekLayout)
	}
	return w
}

// falloutWeekOf builds the rolling seven-day window ending on t's calendar
// day, in t's location.
func falloutWeekOf(t, now time.Time) falloutWeek {
	return falloutWeekFrom(falloutWeekStart(t), now)
}

// parseFalloutWeek resolves ?week= to the seven-day window starting on that
// date, read in now's zone. Empty selects the rolling seven days ending today.
// A window extending into the future, or older than the archive reaches, is an
// error: those are the values that would otherwise mint an unbounded set of
// cache keys.
func parseFalloutWeek(raw string, now time.Time) (falloutWeek, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return falloutWeekOf(now, now), nil
	}
	day, err := time.ParseInLocation(falloutWeekLayout, raw, now.Location())
	if err != nil {
		return falloutWeek{}, errors.New("week must be a date, YYYY-MM-DD")
	}
	week := falloutWeekFrom(day, now)
	current := falloutWeekStart(now)
	switch {
	case week.Start.After(current):
		return falloutWeek{}, errors.New("week is in the future")
	case week.Start.Before(current.AddDate(0, 0, -7*falloutArchiveWeeks)):
		return falloutWeek{}, fmt.Errorf("week is older than the log keeps (%d weeks)", falloutArchiveWeeks)
	}
	return week, nil
}

// snapshotArgs is the hopper query behind the week: every hostile catch in the
// window, padded so the one snapshot covers the week as any zone cuts it. The
// padding is why the window is derived from the Date read in UTC rather than
// from Start/End, which are the reader's own instants. A file hopper labels
// good stays out whatever atomscan says: someone has looked and cleared it.
// Hopper makes a coarse cut of what falloutTraceable admits, so the week's
// pages are not spent on corpus files the log would drop.
func (w falloutWeek) snapshotArgs() feedQueryArgs {
	day, err := time.ParseInLocation(falloutWeekLayout, w.Date, time.UTC)
	if err != nil {
		// Unreachable: Date is always written by Format with this layout.
		day = w.Start.UTC()
	}
	return feedQueryArgs{
		criticality:  "hostile",
		exceptLabels: "good",
		traceable:    true,
		accusers:     true,
		since:        day.Add(-falloutZonePad),
		until:        day.AddDate(0, 0, 7).Add(falloutZonePad),
	}
}

// param is how the week is spelled in a link: empty for the week in progress,
// which lives at the bare /fallout, so the log's front door never carries a
// date that goes stale the moment the week turns over.
func (w falloutWeek) param() string {
	if w.Current {
		return ""
	}
	return w.Date
}

// label names the period the masthead and the survey rule state. The rolling
// seven-day window ending today is "in the last week" — it is still filling,
// and a date range would read as though it had already closed.
func (w falloutWeek) label() string {
	if w.Current {
		return "in the last week"
	}
	return w.Start.Format("2 Jan") + " – " + w.End.AddDate(0, 0, -1).Format("2 Jan")
}

// falloutURL is the log's canonical link: the current week is bare /fallout,
// every other week carries its date, and the reader's filters ride along so a
// link out of the strip or the week nav keeps the view they are looking at.
func falloutURL(week string, f listFilter, verified string, sens sensitivity) string {
	q := make(url.Values, 8)
	if week != "" {
		q.Set("week", week)
	}
	for k, v := range map[string]string{"eco": f.eco, "source": f.source, "feed": f.feed, "mol": f.shape, "sort": f.sort} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if f.first {
		q.Set("first", "1")
	}
	if f.unreported {
		q.Set("unreported", "1")
	}
	if verified != "" {
		q.Set("verified", verified)
	}
	if p := sens.param(); p != "" {
		q.Set("sensitivity", p)
	}
	if len(q) == 0 {
		return "/fallout"
	}
	return "/fallout?" + q.Encode()
}

type falloutVerificationFilter uint8

const (
	falloutAny falloutVerificationFilter = iota
	falloutUncorroborated
	falloutCorroborated
)

// parseFalloutVerification keeps verification as a presentation filter. It
// must not become a feedQueryArgs field: verified=0 and the regular fallout
// page intentionally consume the same hostile snapshot cache entry.
func parseFalloutVerification(raw string) (falloutVerificationFilter, error) {
	switch raw {
	case "":
		return falloutAny, nil
	case "0":
		return falloutUncorroborated, nil
	case "1":
		return falloutCorroborated, nil
	default:
		return falloutAny, errors.New("verified must be 0 or 1")
	}
}

func (f falloutVerificationFilter) matches(corroborated bool) bool {
	switch f {
	case falloutUncorroborated:
		return !corroborated
	case falloutCorroborated:
		return corroborated
	default:
		return true
	}
}

// falloutRow is one line of the log: a single catch, or a thread of them
// represented by its exemplar. The embedded feedRow is the exemplar itself,
// so a thread reads in the same grammar as a single catch.
//
//nolint:govet // fieldalignment: embedded-first reads better on a struct built a page at a time
type falloutRow struct {
	feedRow

	// HeatClass buckets the row's age for the decay halo: "heat-2" under six
	// hours, "heat-1" under a day, "heat-0" once the particle has cooled.
	HeatClass string
	// Ribbon/RibbonTip carry the row's earned superlative, when it won one
	// ("biggest blast radius", "first seen anywhere"). Computed, never written.
	Ribbon    string
	RibbonTip string
	// Chip counts what a thread folds, beside its name ("9 versions",
	// "+4"), and ChipTitle spells that out (threadChip).
	Chip      string
	ChipTitle string
	// ChipURL is the thread on its own log, for a page that shows the row
	// without its catches: the home page.
	ChipURL string
	// Hunt is the search for every file of the exemplar's malecule shape,
	// offered inside an opened thread; empty when it has no shape.
	Hunt string
	// Members are a thread's catches, newest first, each a line of its own
	// once the thread is opened; nil for a single catch.
	Members []feedRow
}

// IsThread reports whether the row folds several catches. Value receiver on
// purpose: html/template calls it on the non-addressable copies a {{range}}
// yields, which cannot reach a pointer receiver's method set.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r falloutRow) IsThread() bool { return len(r.Members) > 0 }

// Hashes counts the SHA-256s an opened thread lists: every file of every
// member release.
//
//nolint:gocritic // a value receiver, as on IsThread
func (r falloutRow) Hashes() int {
	n := 0
	for i := range r.Members {
		n += max(1, len(r.Members[i].Artifacts))
	}
	return n
}

// threadGroup is one name's catches in an open thread, its newest version
// first. Name is what the thread calls it, on the line of its first catch:
// empty for the thread's own package, which the thread's row already names,
// and a short hash for a file with no name. Title is the name in full.
// Linked marks a name with one catch and no version: the name is that
// catch's link. At and Date are when its newest catch was seen.
type threadGroup struct {
	Name    string
	Title   string
	Date    string
	At      time.Time
	Members []feedRow
	Linked  bool
}

// Groups lists a thread's catches as the page sets them out, one a line and
// gathered by name: the thread's own package first, then each lookalike at
// its newest catch. A member's Label is the version that tells it apart from
// its name's others, empty when it has none.
//
//nolint:gocritic // a value receiver, as on IsThread
func (r falloutRow) Groups() []threadGroup {
	own := catchName(&r.feedRow)
	var groups []threadGroup
	at := make(map[string]int, len(r.Members))
	for i := range r.Members {
		m := r.Members[i]
		key := catchName(&m)
		g, seen := at[key]
		if !seen {
			g = len(groups)
			at[key] = g
			group := threadGroup{Date: m.AnalyzedDate, At: m.AnalyzedAt}
			if name := threadMemberName(&m); key != own && name != "" {
				group.Name, group.Title = listName(name), name
			} else if key != own {
				group.Name, group.Title = m.SHA256Short+"…", m.SHA256
			}
			groups = append(groups, group)
		}
		m.Label = memberVersion(&m)
		groups[g].Members = append(groups[g].Members, m)
	}
	for i := range groups {
		g := &groups[i]
		g.Linked = g.Name != "" && len(g.Members) == 1 && g.Members[0].Label == ""
		// Releases published in one hour are in no order by time; by version
		// they are. The sort is stable, so catches with no version stay
		// newest first.
		slices.SortStableFunc(g.Members, func(a, b feedRow) int { return compareVersions(b.Label, a.Label) })
	}
	slices.SortStableFunc(groups, func(a, b threadGroup) int { return cmp.Compare(min(len(a.Name), 1), min(len(b.Name), 1)) })
	return groups
}

// memberVersion is the version that tells a catch apart from its name's
// others. A file that goes by its filename has none: what hopper reads off
// "Software-v2.5-a7b6577.zip" is in the name already (identityHeadline). Nor
// is the start of the file's own hash a version, since the whole hash is
// beside it.
func memberVersion(r *feedRow) string {
	if name := threadMemberName(r); name == "" || name != r.RegistryTitle && name != r.Package {
		return ""
	}
	v := strings.ToLower(r.Version)
	if len(v) >= 7 && strings.HasPrefix(r.SHA256, v) {
		return ""
	}
	return r.Version
}

// falloutDay is one day band of the log.
type falloutDay struct {
	Label   string // "Today", "Yesterday", or a weekday
	Summary string // "18 packages · 30 catches", or "9 catches" when none fold
	// ID anchors the band so a link can cite it; Count is the catches it
	// holds, a thread's members each counted, and First those seen here first.
	ID   string
	Date string
	// day is the band's calendar date, "2006-01-02", which the chart reads.
	day   string
	Rows  []falloutRow
	Count int
	First int
	Today bool
}

// falloutBar is one day of the chart over the log: its catches as a bar that
// links to the day's band.
type falloutBar struct {
	Label string // "Mon"
	Title string // "Mon 14 Dec: 58 catches"
	// URL is the day's band; empty for a day with none.
	URL   string
	Count int
	// Y and H place the bar in the chart's falloutBarMax-tall box.
	Y, H  int
	Today bool
	// Ahead marks a day that has not happened yet.
	Ahead bool
}

// falloutBarMax is the chart's height in pixels: its busiest day's bar.
const falloutBarMax = 44

// falloutChart draws the seven days from start as bars of the catches each
// band holds, so a bar says what the band it links to says. now carries the
// reader's zone. When baseURL is non-empty (e.g. when sorted by popularity
// without day bands on the page), bar links navigate to that URL's day anchor.
func falloutChart(days []falloutDay, start, now time.Time, baseURL string) []falloutBar {
	byDay := make(map[string]*falloutDay, len(days))
	busiest := 1
	for i := range days {
		byDay[days[i].day] = &days[i]
		busiest = max(busiest, days[i].Count)
	}
	today := now.Format("2006-01-02")
	bars := make([]falloutBar, 0, 7)
	for i := range 7 {
		date := start.AddDate(0, 0, i)
		key := date.Format("2006-01-02")
		bar := falloutBar{Label: date.Format("Mon"), Today: key == today, Ahead: key > today}
		bar.Title = date.Format("Mon 2 Jan") + ": nothing"
		if d := byDay[key]; d != nil {
			bar.Count, bar.URL = d.Count, baseURL+"#"+d.ID
			bar.Title = date.Format("Mon 2 Jan") + ": " + d.Summary
			// A day with one catch still shows a bar.
			bar.H = max(2, int(math.Round(falloutBarMax*float64(d.Count)/float64(busiest))))
		}
		bar.Y = falloutBarMax - bar.H
		bars = append(bars, bar)
	}
	return bars
}

// falloutSector is one choice in the ecosystem menu: a sector with damage in
// the window. Sectors with nothing to report get none. An ecosystem holds
// many marketplaces (javascript: npm, jsr); a row's tag names its own, and
// ?source= narrows the page to one.
type falloutSector struct {
	Ecosystem string
	Color     string
	// URL is where the choice goes: into the sector, or back out of it when it
	// is the active one. Built in Go rather than in the template because it
	// has to carry the week and the verification filter with it.
	URL    string
	Count  int
	Active bool
}

type sortOption struct {
	Label  string
	URL    string
	Active bool
}

type falloutPageData struct {
	// Heading and Lede title the page and Feed is its Atom feed's path: the
	// log's own on Fallout, Malware's on Malware.
	Heading     string
	Lede        string
	Feed        string
	CurrentURL  string
	Nonce       string
	SelectedEco string
	// SelectedSource and SelectedFeed are the ?source= and ?feed= filters;
	// AllSourcesURL and AllFeedsURL the view without each.
	SelectedSource string
	AllSourcesURL  string
	SelectedFeed   string
	AllFeedsURL    string
	// SelectedShape is the ?mol= filter, and AllShapesURL the view without it.
	SelectedShape string
	AllShapesURL  string
	// ReportedURL is the view without the ?unreported= filter.
	ReportedURL string
	// CanonicalURL is the view's one address, the week aside.
	CanonicalURL  string
	Verified      string
	WindowLabel   string
	AllSectorsURL string
	OlderURL      string
	NewerURL      string
	StyleNonce    string
	BuildCommit   string
	// FirstURL turns the first-seen filter on, or off when FirstOnly says it
	// is on.
	FirstURL string
	Days     []falloutDay
	Sectors  []falloutSector
	// Chart is the seven days the page covers, as bars.
	Chart       []falloutBar
	SensMeter   []sensStep
	SortOptions []sortOption
	MeterSegs   []bool
	Chrome      chrome
	// WeeklyCount is every catch the page admits, ShownCount those its
	// ecosystem, marketplace and first-seen choices leave in view, and
	// FirstCount those of WeeklyCount seen here first.
	WeeklyCount int
	ShownCount  int
	FirstCount  int
	FirstOnly   bool
	// Unreported says the page leaves out what OSV or OSSF has a report of.
	Unreported   bool
	HasHopper    bool
	CurrentWeek  bool
	FeedDegraded bool
	Filtered     bool
	// Malware marks the Malware page: no weeks to page through, and the
	// sightings toggle, which FeedsOnly holds.
	Malware   bool
	FeedsOnly bool
}

const falloutMeterSegs = 6

func handleFallout(w http.ResponseWriter, r *http.Request) {
	disableDiscoveryCaching(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The day bands differ by the reader's tz cookie, so the page is not one
	// shared document.
	w.Header().Add("Vary", "Cookie")
	f, ok := listFilters(w, r, "/fallout")
	if !ok {
		return
	}
	verifiedRaw := r.URL.Query().Get("verified")
	verified, verifiedErr := parseFalloutVerification(verifiedRaw)
	if verifiedErr != nil {
		// The HTML page has historically ignored unknown filter values. Keep
		// that forgiving behavior.
		verified, verifiedRaw = falloutAny, ""
	}
	sens, sensErr := parseSensitivity(r.URL.Query().Get("sensitivity"))
	if sensErr != nil {
		logger.Debug("fallout: ignoring sensitivity", "error", sensErr)
	}
	// Phase timing, mirroring the detail page's: an archive week renders cold
	// for whoever arrives first, and without this a slow one is invisible.
	start := time.Now()
	var snapshotMS, convertMS, viewMS int64
	var rowCount int
	now := time.Now().In(viewerLocation(r))
	week, weekErr := parseFalloutWeek(r.URL.Query().Get("week"), now)
	if weekErr != nil {
		// Same forgiveness as the filters above: an unreadable or out-of-range
		// week shows the week in progress rather than an error page.
		week = falloutWeekOf(now, now)
	}
	canonical := f
	canonical.sort = ""
	data := falloutPageData{
		Heading:        falloutHeading,
		Lede:           falloutLede,
		Feed:           falloutFeed.Path,
		Nonce:          nonceFor(r),
		StyleNonce:     styleNonceFor(r),
		BuildCommit:    buildCommit,
		SelectedEco:    f.eco,
		SelectedSource: f.source,
		SelectedFeed:   f.feed,
		SelectedShape:  f.shape,
		Verified:       verifiedRaw,
		Filtered:       f != listFilter{} || verified != falloutAny || sens != sensDefault,
		FirstOnly:      f.first,
		Unreported:     f.unreported,
		HasHopper:      hopperStore.Load() != nil,
		Chrome:         newChrome(r, "fallout"),
		CurrentWeek:    week.Current,
		// The period the page names is a property of the URL, not of the
		// query: a degraded or hopper-less page still says which week the
		// reader is looking at. A snapshot that fell short of the window
		// narrows this in buildFalloutView.
		WindowLabel:  week.label(),
		CurrentURL:   falloutURL("", f, verifiedRaw, sens),
		CanonicalURL: falloutURL("", canonical, "", sensDefault),
		SensMeter: sensMeter(sens, func(s sensitivity) string {
			return falloutURL(week.param(), f, verifiedRaw, s)
		}),
	}
	link := func(g listFilter) string { return falloutURL(week.param(), g, verifiedRaw, sens) }
	data.linkFilters(f, link)
	if week.Prev != "" {
		data.OlderURL = falloutURL(week.Prev, f, verifiedRaw, sens)
	}
	if week.Next != "" {
		next := week.Next
		if next == falloutWeekStart(now).Format(falloutWeekLayout) {
			next = "" // the week in progress lives at the bare /fallout
		}
		data.NewerURL = falloutURL(next, f, verifiedRaw, sens)
	}
	var diags []queryDiag
	if data.HasHopper {
		args := week.snapshotArgs()
		snapStart := time.Now()
		snapshot, diag, err := loadFeedSnapshot(
			r.Context(), &args, logger, isHardRefresh(r),
		)
		snapshotMS = time.Since(snapStart).Milliseconds()
		if err != nil {
			logger.Warn("failed to load fallout rows", "error", err)
			data.FeedDegraded = true
		} else {
			diags = append(diags, diag)
			data.FeedDegraded = diag.Source == "stale"
			convStart := time.Now()
			rows := feedRowsWithDiscovery(r.Context(), snapshot)
			rowCount = len(rows)
			convertMS = time.Since(convStart).Milliseconds()
			viewStart := time.Now()
			view := buildFalloutView(
				rows, snapshot.Truncated, now, week, f, verified, sens,
			)
			viewMS = time.Since(viewStart).Milliseconds()
			data.show(&view, f, link)
			chartAnchor := ""
			if f.sort == "popular" {
				newest := f
				newest.sort = ""
				chartAnchor = link(newest)
			}
			data.Chart = falloutChart(view.ChartDays, week.Start, now, chartAnchor)
			data.MeterSegs = view.MeterSegs
			data.WindowLabel = view.WindowLabel
		}
	}
	w.Header().Set("Link", fontPreloadLink)
	tmplStart := time.Now()
	if err := falloutTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed", "template", "fallout", "error", err)
		return
	}
	level := slog.LevelDebug
	if time.Since(start) >= slowDetailThreshold {
		level = slog.LevelWarn
	}
	logger.Log(r.Context(), level, "fallout render timing",
		"week", week.param(),
		"current", week.Current,
		"sensitivity", int(sens),
		"rows", rowCount,
		"snapshot_ms", snapshotMS,
		"convert_ms", convertMS,
		"view_ms", viewMS,
		"template_ms", time.Since(tmplStart).Milliseconds(),
		"total_ms", time.Since(start).Milliseconds(),
	)
	writeQueryDiags(w, diags)
}

// tzCookieName carries the reader's IANA zone name, written once by the small
// script at the foot of the fallout page. maxTZNameLen bounds it: the longest
// name the database actually carries is "America/Argentina/ComodRivadavia" at
// 32 bytes, so 64 leaves room without letting a cookie grow unbounded.
const (
	tzCookieName = "tz"
	maxTZNameLen = 64
)

// viewerLocation resolves the reader's time zone from the tz cookie, falling
// back to UTC whenever the cookie is missing, malformed, or names a zone this
// binary's database doesn't carry — the log renders in UTC rather than not at
// all. The value is untrusted: LoadLocation rejects traversal on its own, and
// validTZName keeps anything that isn't shaped like a zone name away from it.
func viewerLocation(r *http.Request) *time.Location {
	c, err := r.Cookie(tzCookieName)
	if err != nil || !validTZName(c.Value) {
		return time.UTC
	}
	loc, err := time.LoadLocation(c.Value)
	if err != nil {
		logger.Debug("unknown viewer time zone", "tz", c.Value, "error", err)
		return time.UTC
	}
	return loc
}

// validTZName reports whether s is shaped like an IANA zone name — "UTC",
// "America/New_York", "Etc/GMT+5". "Local" is refused by name: LoadLocation
// would honor it and hand back the server's zone, which is nobody's answer to
// the question this cookie asks.
func validTZName(s string) bool {
	if s == "" || len(s) > maxTZNameLen || s == "Local" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '/', r == '_', r == '-', r == '+':
		default:
			return false
		}
	}
	return true
}

// falloutCurrentWeek reads the week in progress out of the cache, in loc's
// zone. It never builds: a miss means the week's snapshot is not warm yet, and
// the callers — the index page's badge and the reliability gauges — must not
// be the ones to pay for a week of hopper queries on the request path. The
// pre-cache loop keeps this entry warm (see feedLivePrecacheLoop), and the
// first visitor to the log builds it if it isn't.
func falloutCurrentWeek(ctx context.Context, loc *time.Location) (cachedFeedSnapshot, falloutWeek, bool) {
	now := time.Now().In(loc)
	week := falloutWeekOf(now, now)
	if hopperStore.Load() == nil || feedCache == nil {
		return cachedFeedSnapshot{}, week, false
	}
	args := week.snapshotArgs()
	snapshot, found, err := feedCache.Get(ctx, feedCacheKey(&args))
	if err != nil || !found {
		return cachedFeedSnapshot{}, week, false
	}
	return snapshot, week, true
}

// weeklyHostileCount is the number behind the Fallout nav pill's badge on the
// index page: hostile catches in the reader's current week, counted off the
// same snapshot the log itself renders from and gated by the same bar, so the
// badge can never disagree with the page it links to. A cold or failing
// snapshot degrades to zero, which simply hides the badge.
func weeklyHostileCount(ctx context.Context, loc *time.Location) int {
	snapshot, week, ok := falloutCurrentWeek(ctx, loc)
	if !ok {
		return 0
	}
	n := 0
	seen := make(map[string]bool)
	for i := range snapshot.Rows {
		row := &snapshot.Rows[i]
		if !row.DualUse && falloutGraded(row.Classification, row.FiresAt, row.Cutoff, row.LabelBad || row.Vetted, len(row.Accusers), sensDefault) &&
			week.holds(row.CreatedAt) && !falloutOld(row.CreatedAt, row.Published, row.ModTime) &&
			falloutQualifies(row.Why, row.LLMGrade, row.ReviewedBad || row.Vetted) && falloutTraceable(row.PURLBase, row.URLHost) &&
			(row.Vetted || !falloutOffTopic(row.Feed, row.Ecosystem, row.FileType)) {
			if key := releaseKey(row.PURLBase, row.Version); key != "" {
				if seen[key] {
					continue
				}
				seen[key] = true
			}
			n++
		}
	}
	return n
}

// falloutTraceable reports a catch someone else can trace to a supply chain:
// a package with a PURL that was fetched from some URL, or a file fetched from
// one of the registries, mirrors or vendor sites forager collects from
// (sourceSites). A PURL alone does not count: hopper names an uploaded wheel
// from its filename, so a simulation nobody ever published can carry one. Nor
// does a sighting alone: the sightings ledger also cites reconstructions, so
// it is too noisy to vouch for anything in the wild. Nor does any other URL
// without a PURL: a malware download site is where a collector picked the file
// up by hash, and a bare IP or a dropper's host (URLhaus) is where a botnet
// serves its payload, not where anyone published a package.
func falloutTraceable(purlBase, urlHost string) bool {
	return purlBase != "" && urlHost != "" || hostUnder(urlHost, sourceSites)
}

// malwareSites are the malware download sites: the corpora forager pulls
// samples from by hash (see malwareCorpusFeeds), and the other public sample
// stores. hopper drops their URLs before prism sees a row (FeedQuery's
// UntracedHosts), which keeps the bulk of a week's corpus files off the wire;
// falloutTraceable then admits only sourceSites. Each entry covers its
// subdomains.
var malwareSites = []string{
	"abuse.ch", // MalwareBazaar, URLhaus
	"filescan.io",
	"hybrid-analysis.com",
	"malshare.com",
	"reversinglabs.com",
	"tria.ge",
	"virusshare.com",
	"virussign.com",
	"virustotal.com",
	"vx-underground.org",
}

// publicationKnown reports whether anything we hold shows that a release was
// published: a registry's record of it, or a fetch from some URL. A malware
// download site is no evidence, since it serves whatever it was sent. Without
// either the PURL is theoretical: hopper names a wheel from its filename
// alone, so a simulation nobody ever published can carry one.
func publicationKnown(urlHost string, onRecord bool) bool {
	return onRecord || urlHost != "" && !hostUnder(urlHost, malwareSites)
}

// falloutQualifies gates a hostile catch into the log. Beyond the hostile
// verdict (which the blend may reach on ML weight alone), the log shows a
// catch only when a review ruled it bad, ours or the one behind an OSV or GHSA
// malware report (feedRow.Vetted), or when the LLM interpretation pass
// ran, agreed the sample looks hostile (its own grade), and left a summary to
// display — and only when the catch is on-topic (falloutOffTopic, applied by
// each caller alongside this bar). A reviewed catch with no summary shows its
// top traits instead. The nav badge (weeklyHostileCount) applies the same
// gates so its count never disagrees with the log the reader lands on.
func falloutQualifies(why, llmGrade string, reviewedBad bool) bool {
	return reviewedBad || why != "" && llmGrade == "hostile"
}

// falloutGraded is the fallout log's detection bar: the less independent
// evidence stands behind a catch, the stricter atomscan's FPR level must be
// relative to its model's cutoff (sens is a 0–9 preset where 5 = 1× cutoff).
// A catch makes the grade when it is
//
//   - labelled bad, or named in an OSV or GHSA malware report, or
//   - accused by two or more distinct sources, or
//   - accused by one and fired at (sens+accusedSlack)'s FPR budget or stricter, or
//   - fired at sens's FPR budget or stricter.
//
// Only a suspicious or hostile catch is graded at all. A catch with no level
// (none given, or the -1 benign sentinel) passes on its label or its accusers
// alone. falloutQualifies, applied beside this, still asks the LLM to agree.
func falloutGraded(class string, level *int, cutoff *uint16, labelBad bool, accusers int, sens sensitivity) bool {
	switch {
	case class != "hostile" && class != "suspicious":
		return false
	case labelBad || accusers >= 2:
		return true
	case level == nil || *level < 0:
		return false
	case accusers == 1:
		return *level <= (sens + accusedSlack).budget(cutoff)
	default:
		return *level <= sens.budget(cutoff)
	}
}

// malwareCorpusFeeds names the collector channels that are commodity-malware
// corpora: providers publishing bytes keyed by hash alone (abuse.ch's
// MalwareBazaar, tria.ge, MalShare, VirusSign, VirusTotal, vx-underground,
// Objective-See) rather than artifacts fetched from a package registry. Feeds
// that speak about packages — osm, aikido, datadog, backstabbers, and the
// registry crawls — are deliberately absent: their catches are the
// supply-chain story the log exists to tell.
var malwareCorpusFeeds = map[string]bool{
	"bazaar":       true,
	"clamav":       true,
	"malshare":     true,
	"objectivesee": true,
	"triage":       true,
	"virussign":    true,
	"virustotal":   true,
	"vxug":         true,
}

// offTopicEcosystems are the platforms a commodity corpus is mostly made of
// and a supply-chain compromise almost never is. A crimeware dropper or a
// maldoc is real malware, but it says nothing about what a dependency did on
// install, so it stays out of the log rather than crowding out the catches
// that do.
//
// These four are what a sample gets when there is no registry to name it:
// forager tags a hash-corpus sample by its file type, and hopper's pkgparse
// resolves that to the platform running the bytes ("dll" → windows, "macho" →
// macos, "docx" → document). The taxonomy itself stays in pkgparse; this is
// only the policy of which of its answers the log has no use for.
//
// Note that the Windows package managers (winget, scoop, chocolatey) also
// resolve to "windows" — which is why the feed check comes first. A poisoned
// winget package is exactly the story the log exists to tell.
var offTopicEcosystems = map[string]bool{
	"windows":  true,
	"document": true,
	"macos":    true,
	"android":  true,
}

// offTopicFileTypes are the executable formats that carry no registry
// artifact of their own: a bare OS binary is the shape a commodity corpus
// publishes and the shape a poisoned dependency almost never has, since a
// package arrives as an archive (npm tarball, wheel, crx, jar) even when it
// drops a binary later.
//
// This is the same policy as offTopicEcosystems, read off the bytes instead
// of off hopper's ecosystem resolution — which is what catches the bulk of a
// corpus, whose rows carry no ecosystem at all. Archives stay on-topic
// wherever they come from: an unpacked-in-place tarball from a corpus feed is
// still the supply-chain story.
var offTopicFileTypes = map[string]bool{
	"pe":    true,
	"macho": true,
	"elf":   true,
	"lnk":   true,
	"msi":   true,
	"ole":   true,
	"cfb":   true,
}

// offTopicFeeds are the collector channels the log has no use for at all,
// whatever a sample from them turns out to be. tria.ge is a sandbox
// submission queue: what arrives is whatever an analyst somewhere pushed at a
// detonation service that hour, and none of it is a claim about a dependency
// — an archive from it is an archive someone wanted detonated, not a package
// a registry served. The other corpora are worth reading through the two
// filters below; this one is not worth reading at all.
var offTopicFeeds = map[string]bool{
	"triage": true,
}

// falloutOffTopic reports a catch that is malware but not supply-chain
// malware: anything at all from a feed the log has no use for, or a Windows
// payload, a maldoc, or another loose OS binary lifted from a
// commodity-malware corpus.
//
// The feed decides first, so a trojaned installer taken off a vendor's own
// download page, a poisoned winget package, or a Go module that ships an ELF
// is untouched — only a hash-corpus channel can be off-topic at all, and none
// of the file-type or ecosystem policy below is ever consulted for one of
// forager's vendor sources (which file under the source's own name, with the
// "vendor" ecosystem). Within one that is worth reading, a catch is off-topic when either
// hopper's ecosystem or the sniffed file type says "loose OS binary"; a
// corpus sample that is neither (an archive, a script) stays in the log, so
// the gate still errs toward showing a supply-chain catch rather than hiding
// one.
func falloutOffTopic(feed, ecosystem, fileType string) bool {
	feed = strings.ToLower(strings.TrimSpace(feed))
	if offTopicFeeds[feed] {
		return true
	}
	if !malwareCorpusFeeds[feed] {
		return false
	}
	return offTopicEcosystems[strings.ToLower(strings.TrimSpace(ecosystem))] ||
		offTopicFileTypes[strings.ToLower(strings.TrimSpace(fileType))]
}

// falloutView is the assembled log: what buildFalloutView hands the handler.
type falloutView struct {
	// WindowLabel names the period the log actually covers: "in the last week"
	// when the snapshot reaches the full window, "since Aug 1" when catch volume
	// outruns the snapshot's depth before the window's edge — the label must
	// never claim more history than the page shows.
	WindowLabel string
	Days        []falloutDay
	ChartDays   []falloutDay
	Sectors     []falloutSector
	MeterSegs   []bool
	// WeeklyCount is every catch the page admits, ShownCount those the
	// ecosystem and first-seen choices leave in its day bands, and FirstCount
	// those of WeeklyCount seen here first.
	WeeklyCount int
	ShownCount  int
	FirstCount  int
}

// linkFilters gives the page the addresses that drop one of its filters, and
// the one that turns the first-seen filter on or off. link is the page's
// address for a filter.
func (d *falloutPageData) linkFilters(f listFilter, link func(listFilter) string) {
	without := func(drop func(*listFilter)) string {
		keep := f
		drop(&keep)
		return link(keep)
	}
	d.AllSectorsURL = without(func(f *listFilter) { f.eco = "" })
	d.AllSourcesURL = without(func(f *listFilter) { f.source = "" })
	d.AllFeedsURL = without(func(f *listFilter) { f.feed = "" })
	d.AllShapesURL = without(func(f *listFilter) { f.shape = "" })
	d.ReportedURL = without(func(f *listFilter) { f.unreported = false })
	newest, popular := f, f
	newest.sort, popular.sort = "", "popular"
	d.SortOptions = []sortOption{
		{Label: "Newest", URL: link(newest), Active: f.sort != "popular"},
		{Label: "Popularity", URL: link(popular), Active: f.sort == "popular"},
	}
	f.first = !f.first
	d.FirstURL = link(f)
}

// show puts a built view on the page, each sector and each row's tag linked
// to the page narrowed to it.
func (d *falloutPageData) show(view *falloutView, f listFilter, link func(listFilter) string) {
	d.Days, d.Sectors = view.Days, view.Sectors
	d.WeeklyCount, d.ShownCount, d.FirstCount = view.WeeklyCount, view.ShownCount, view.FirstCount
	linkSectors(d.Sectors, f, link)
	for i := range d.Days {
		for j := range d.Days[i].Rows {
			row := &d.Days[i].Rows[j]
			row.BadgeURL = badgeURL(&row.feedRow, f, link)
		}
	}
}

// buildFalloutView assembles the log from the week's snapshot rows: the
// catches that clear its bars in the reader's own week, drawn by
// buildLogView.
//
// now carries the reader's zone, and every calendar date the page states —
// band label, window label, the meter's notion of the newest day — is read in
// that zone, as are the week's own boundaries. Instants (the window edges, row
// ages) are absolute and need no conversion.
//
// truncated is the snapshot's own report that it stopped short of the window
// (see feedSamplesInWindow). It is the only way to tell a quiet Monday from a
// week too big to page in, and without it the label would claim a whole week
// it cannot show.
func buildFalloutView(
	rows []feedRow, truncated bool, now time.Time, week falloutWeek,
	f listFilter, verified falloutVerificationFilter, sens sensitivity,
) falloutView {
	shown := falloutRowsInWindow(rows, week, verified, sens)
	// A truncated snapshot reached its page cap before the far edge of the
	// window, so the log covers less than the week it names — the label says
	// exactly how much rather than overstating the period. Read before the
	// view folds the rows.
	label := week.label()
	if truncated && len(shown) > 0 {
		oldest := slices.MinFunc(shown, func(a, b feedRow) int { return a.AnalyzedAt.Compare(b.AnalyzedAt) })
		label = "since " + oldest.AnalyzedAt.In(now.Location()).Format("2 Jan")
	}
	view := buildLogView(shown, f, now)
	view.WindowLabel = label
	return view
}

// buildLogView draws a log from the rows a page admits: the sector strip, and
// the day bands in newest-first order. It is the whole of what Fallout and
// Malware share; each page decides only which rows come in. f.eco narrows the
// day bands to one sector; the strip always shows every sector with damage,
// so the filter chips stay navigable.
func buildLogView(shown []feedRow, f listFilter, now time.Time) falloutView {
	loc := now.Location()
	// pool is what the reader asked to see: one source's, one feed's or one
	// malecule shape's catches, or all of them. Filter before folding so a
	// ?mol= or ?feed= match on one artifact of a release is not lost behind
	// its sibling, then fold exact versioned PURLs into one row per release so
	// counts, threads, and the nav badge agree.
	var pool []feedRow
	if f.source != "" || f.feed != "" || f.shape != "" {
		filtered := slices.DeleteFunc(slices.Clone(shown), func(r feedRow) bool {
			return f.source != "" && !slices.Contains(r.Sources, f.source) ||
				f.feed != "" && !slices.Contains(r.Feeds, f.feed) ||
				f.shape != "" && r.Shape != f.shape
		})
		shown = foldReleaseRows(shown)
		pool = foldReleaseRows(filtered)
	} else {
		shown = foldReleaseRows(shown)
		pool = shown
	}
	// After the fold: a report about one file of a release is about them all.
	if f.unreported {
		pool = slices.DeleteFunc(slices.Clone(pool), func(r feedRow) bool { return r.Reported })
	}

	view := falloutView{
		WeeklyCount: len(pool),
		Sectors:     falloutSectors(pool, f.eco),
	}
	for i := range pool {
		if pool[i].FirstSeenHere() {
			view.FirstCount++
		}
	}

	// Heat needs distribution counts over the whole pool — not the filtered
	// one — so a run of common typosquats dilutes its own formula even when
	// the reader is looking at one sector.
	ecoCount := make(map[string]int, 16)
	formulaCount := make(map[string]int, len(shown))
	perDay := make(map[string]int, 8)
	newest := ""
	for i := range shown {
		day := shown[i].AnalyzedAt.In(loc).Format("2006-01-02")
		ecoCount[shown[i].Ecosystem]++
		formulaCount[shown[i].Formula]++
		perDay[day]++
		if day > newest {
			newest = day
		}
	}
	// The meter reads the newest day in view against the busiest — for the
	// week in progress that is today, and for an archive week the day it
	// finished on, so one rule covers both.
	view.MeterSegs = falloutMeter(perDay[newest], perDay)

	banded := pool
	if f.eco != "" || f.first {
		banded = slices.DeleteFunc(slices.Clone(pool), func(r feedRow) bool {
			return f.eco != "" && r.Ecosystem != f.eco || f.first && !r.FirstSeenHere()
		})
	}
	view.ShownCount = len(banded)
	threaded := threadRows(banded, ecoCount, formulaCount, len(shown))
	dayBands := falloutDays(threaded, now)
	view.ChartDays = dayBands
	if f.sort == "popular" {
		view.Days = falloutPopularDays(threaded, now)
	} else {
		view.Days = dayBands
	}
	return view
}

// linkSectors gives each chip of the strip its address: into the sector, or
// back out of it when it is the active one. link is the page's URL for a
// filter, so the reader's other choices ride along.
func linkSectors(sectors []falloutSector, f listFilter, link func(listFilter) string) {
	for i := range sectors {
		target := f
		target.eco = sectors[i].Ecosystem
		if sectors[i].Active {
			target.eco = ""
		}
		sectors[i].URL = link(target)
	}
}

// falloutRowsInWindow is the uncollapsed fallout set: the snapshot's rows
// narrowed to the reader's own week. The snapshot spans a padded window (see
// falloutZonePad), so this is where a shared set of rows becomes one zone's
// week — half-open, [Start, End), so a catch at midnight belongs to the day
// that is starting and to exactly one week. The HTML view folds the result
// into threads; the Atom feeds keep every row, one per file. Both use the
// same gates.
func falloutRowsInWindow(rows []feedRow, week falloutWeek, verified falloutVerificationFilter, sens sensitivity) []feedRow {
	out := make([]feedRow, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		if !row.DualUse && week.holds(row.AnalyzedAt) && !falloutOld(row.AnalyzedAt, row.Published, row.ModTime) &&
			falloutTraceable(row.PURLBase, row.URLHost) &&
			verified.matches(row.Corroborated) && len(falloutMisses(row, sens)) == 0 {
			out = append(out, *row)
		}
	}
	sortFeedRows(out)
	return out
}

// holds reports whether t falls in the week: half-open, [Start, End).
func (w falloutWeek) holds(t time.Time) bool {
	return !t.Before(w.Start) && t.Before(w.End)
}

// falloutMisses names each bar a catch fails on its way into the log, nil
// when it clears them all: the detection grade (falloutGraded) at sens, the
// LLM's agreement (falloutQualifies) and the off-topic policy
// (falloutOffTopic). A suspicious or hostile catch OSV or GHSA has vetted
// clears them all. The log keeps the catches with none; Review lists the
// traceable ones with some at the default sensitivity, and shows these as the
// reasons.
func falloutMisses(r *feedRow, sens sensitivity) []string {
	var misses []string
	if !falloutGraded(r.Classification, r.FiresAt, r.Cutoff, r.LabelBad || r.Vetted, len(r.Accusers), sens) {
		switch {
		case r.Classification != "hostile" && r.Classification != "suspicious":
			misses = append(misses, cmp.Or(r.Classification, "unrated"))
		case r.FiresAt == nil || *r.FiresAt < 0:
			misses = append(misses, "no level")
		case len(r.Accusers) == 1:
			misses = append(misses, fmt.Sprintf("%s, 1 sighting [%s]", sensitivityLabel(*r.FiresAt, r.Cutoff), feedCodes(r.Accusers)))
		default:
			misses = append(misses, sensitivityLabel(*r.FiresAt, r.Cutoff)+" alone")
		}
	}
	if !falloutQualifies(r.Why, r.LLMGrade, r.ReviewedBad || r.Vetted) {
		switch {
		case r.LLMGrade == "":
			misses = append(misses, "no LLM read")
		case r.LLMGrade != "hostile":
			misses = append(misses, "LLM: "+r.LLMGrade)
		default:
			misses = append(misses, "no summary")
		}
	}
	if !r.Vetted && falloutOffTopic(r.Feed, r.Ecosystem, r.FileType) {
		misses = append(misses, "off-topic")
	}
	return misses
}

// falloutMaxAge is how long before hopper first saw a file it may have
// existed and still be a catch. Older ones are samples added to the corpus
// after the fact, not something the feeds just surfaced.
const falloutMaxAge = 7 * 24 * time.Hour

// falloutOld reports a file known to have existed more than falloutMaxAge
// before firstSeen, by any of existed: the registry's publication date, or
// the oldest mtime of its bytes on our disk, which a dataset imported long
// after the fact keeps. A zero time says nothing, so a file with no date is
// not old. Such a catch is in neither the Fallout nor the Malware log, nor a
// near miss for Review, and it never claims to have been seen here first.
func falloutOld(firstSeen time.Time, existed ...time.Time) bool {
	for _, t := range existed {
		if !t.IsZero() && firstSeen.Sub(t) > falloutMaxAge {
			return true
		}
	}
	return false
}

// falloutMeter lights today's share of the week's busiest day across the
// masthead's segments — the static Geiger reading behind the weekly count.
func falloutMeter(today int, perDay map[string]int) []bool {
	busiest := 1
	for _, n := range perDay {
		busiest = max(busiest, n)
	}
	lit := 0
	if today > 0 {
		lit = max(1, int(math.Round(float64(falloutMeterSegs)*float64(today)/float64(busiest))))
	}
	segs := make([]bool, falloutMeterSegs)
	for i := range min(lit, falloutMeterSegs) {
		segs[i] = true
	}
	return segs
}

// falloutSectors builds the strip: every sector with damage in the week,
// count-descending. Sectors with nothing to report get no chip.
func falloutSectors(rows []feedRow, selectedEco string) []falloutSector {
	counts := make(map[string]int, 16)
	for i := range rows {
		if rows[i].Ecosystem != "" {
			counts[rows[i].Ecosystem]++
		}
	}
	sectors := make([]falloutSector, 0, len(counts))
	for eco, n := range counts {
		sectors = append(sectors, falloutSector{
			Ecosystem: eco,
			Color:     ecosystemColor(eco),
			Count:     n,
			Active:    eco == selectedEco,
		})
	}
	slices.SortFunc(sectors, func(a, b falloutSector) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	return sectors
}

// falloutDays bands the log's rows by day, newest day first. rows are newest
// first, and each sits in the day of its newest catch in now's zone: a thread
// that began earlier in the week appears once, under the day it last moved,
// and a catch lands in the day the reader saw it happen.
func falloutDays(rows []falloutRow, now time.Time) []falloutDay {
	loc := now.Location()
	dayOf := func(r *falloutRow) string { return r.AnalyzedAt.In(loc).Format("2006-01-02") }
	var days []falloutDay
	for start := 0; start < len(rows); {
		day := dayOf(&rows[start])
		end := start + 1
		for end < len(rows) && dayOf(&rows[end]) == day {
			end++
		}
		band := rows[start:end]
		start = end
		decorateFalloutRows(band, now)
		// The band counts what it holds: every catch of a thread that sits in
		// it, whichever day that catch arrived on, so the bands add up to the
		// week's count.
		var catches []feedRow
		for i := range band {
			if band[i].IsThread() {
				catches = append(catches, band[i].Members...)
			} else {
				catches = append(catches, band[i].feedRow)
			}
		}
		names := make(map[string]struct{}, len(catches))
		first := 0
		for i := range catches {
			names[catchName(&catches[i])] = struct{}{}
			if catches[i].FirstSeenHere() {
				first++
			}
		}
		date := band[0].AnalyzedAt.In(loc)
		days = append(days, falloutDay{
			Label:   falloutDayLabel(date, now),
			Summary: falloutDaySummary(len(names), len(catches)),
			ID:      "day-" + day,
			Date:    date.Format("Mon 2 Jan"),
			Count:   len(catches),
			First:   first,
			Today:   day == now.Format("2006-01-02"),
			Rows:    band,
			day:     day,
		})
	}
	return days
}

// falloutPopularDays places the log's rows in one ranked band ordered by
// sightings count (including ClamAV), then downloads, then newest first.
func falloutPopularDays(rows []falloutRow, now time.Time) []falloutDay {
	if len(rows) == 0 {
		return nil
	}
	ranked := slices.Clone(rows)
	slices.SortStableFunc(ranked, func(a, b falloutRow) int {
		return cmp.Or(
			cmp.Compare(b.SightingCount(), a.SightingCount()),
			cmp.Compare(b.Downloads, a.Downloads),
			b.AnalyzedAt.Compare(a.AnalyzedAt),
			cmp.Compare(a.SHA256, b.SHA256),
			cmp.Compare(a.Filename, b.Filename),
		)
	})
	decorateFalloutRows(ranked, now)
	var catches []feedRow
	for i := range ranked {
		if ranked[i].IsThread() {
			catches = append(catches, ranked[i].Members...)
		} else {
			catches = append(catches, ranked[i].feedRow)
		}
	}
	names := make(map[string]struct{}, len(catches))
	first := 0
	for i := range catches {
		names[catchName(&catches[i])] = struct{}{}
		if catches[i].FirstSeenHere() {
			first++
		}
	}
	return []falloutDay{{
		Label:   "Most popular",
		Summary: falloutDaySummary(len(names), len(catches)),
		ID:      "popular",
		Count:   len(catches),
		First:   first,
		Rows:    ranked,
	}}
}

// falloutDaySummary is the count in a day card's header: its catches, led by
// the packages they are when threads fold several catches of one.
func falloutDaySummary(packages, catches int) string {
	if packages == catches {
		return plural(catches, "catch", "catches")
	}
	return plural(packages, "package", "packages") + " · " + plural(catches, "catch", "catches")
}

// threadRows turns the log's folded release rows into its lines, newest first:
// a thread for each campaign, placed at its newest catch with its members
// newest first, and a line for every catch in none. Releases form connected
// components across two equivalence keys:
//
//  1. Same provider and behavioral malecule shape (falloutThreadKey, checking
//     the primary shape and any sibling shapes folded under the same release).
//  2. Same version-less package PURL (PURLBase), so versions of one package
//     never split across separate threads or stray singles when their shape
//     drifts between releases.
//
// A component is a thread when it holds at least threadMinSize folded
// releases, or at least two distinct versions of the same package PURL. A
// single version shipping multiple files was already folded into one row by
// foldReleaseRows, so it stays a single with multiple hashes unless other
// versions or matching PURLs join it. Every row lands in exactly one line, so
// the log holds as many catches as it counts.
func threadRows(rows []feedRow, ecoCount, formulaCount map[string]int, poolSize int) []falloutRow {
	n := len(rows)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}

	byShape := make(map[string]int, n)
	byPkg := make(map[string]int, n)
	connectShape := func(key string, i int) {
		if key == "" {
			return
		}
		if first, seen := byShape[key]; seen {
			union(first, i)
		} else {
			byShape[key] = i
		}
	}
	for i := range rows {
		connectShape(falloutThreadKey(&rows[i]), i)
		for _, shape := range rows[i].foldedShapes {
			connectShape(falloutThreadKeyForShape(&rows[i], shape), i)
		}
		if base := purlDisplayString(rows[i].PURLBase); base != "" {
			if first, seen := byPkg[base]; seen {
				union(first, i)
			} else {
				byPkg[base] = i
			}
		}
	}

	comps := make(map[int][]feedRow, n)
	var roots []int
	for i := range rows {
		r := find(i)
		if _, seen := comps[r]; !seen {
			roots = append(roots, r)
		}
		comps[r] = append(comps[r], rows[i])
	}

	heat := func(r *feedRow) float64 { return falloutHeat(r, ecoCount, formulaCount, poolSize) }
	out := make([]falloutRow, 0, len(roots))
	for _, r := range roots {
		members := comps[r]
		if len(members) < threadMinSize && !hasSamePURLVersions(members) {
			for i := range members {
				out = append(out, falloutRow{feedRow: members[i]})
			}
			continue
		}
		sortFeedRows(members)
		out = append(out, newThread(members, heat))
	}
	sortFalloutRows(out)
	return out
}

// catchName is what a catch goes by when the log counts names: its package,
// else its filename; a file with neither is a name of its own.
func catchName(r *feedRow) string {
	return cmp.Or(purlDisplayString(r.PURLBase), r.Package, r.RegistryTitle, r.Filename, r.SHA256)
}

// newThread folds members, newest first, into the one row that stands for
// them. Its chip counts what it folds: the names including the
// exemplar, the versions of one package, or the variants of one name.
//
// A thread of one name is its newest catch: that hash and that rationale,
// under the name without a version. A thread of several names needs a face,
// and takes its best exemplar's (threadExemplar), set at the newest catch's
// time, since that is where the thread sits.
func newThread(members []feedRow, heat func(*feedRow) float64) falloutRow {
	names := make(map[string]struct{}, len(members))
	for i := range members {
		names[catchName(&members[i])] = struct{}{}
	}
	ex := members[0]
	row := falloutRow{Members: members}
	switch n := len(names); {
	case n > 1:
		ex = threadExemplar(members, heat)
		ex.AnalyzedAt, ex.AnalyzedDate, ex.TimeAgo = members[0].AnalyzedAt, members[0].AnalyzedDate, members[0].TimeAgo
		row.Chip = plural(n, "name", "names")
		row.ChipTitle = fmt.Sprintf("%d catches under %d names that behave alike", len(members), n)
	case hasSamePURLVersions(members):
		row.Chip = plural(len(members), "version", "versions")
		row.ChipTitle = "Versions of " + purlDisplayString(ex.PURLBase)
		// Under the package's name, a member is told apart by its version.
		for i := range members {
			if v := members[i].Version; v != "" {
				members[i].Label = v
			}
		}
	default:
		row.Chip, row.ChipTitle = plural(len(members), "variant", "variants"), "One name, different bytes"
	}
	if name := threadMemberName(&ex); name != "" {
		ex.Label = name
	}
	if ex.Shape != "" {
		row.Hunt = listURL("/firehose", listFilter{shape: ex.Shape}, false, "", sensDefault)
	}
	// Roll up sightings across the campaign's members so the thread header
	// reflects the distinct sources that caught the campaign.
	ex.Accusers = slices.Clone(ex.Accusers)
	ex.Feeds = slices.Clone(ex.Feeds)
	for i := range members {
		m := &members[i]
		if m.Corroborated {
			ex.Corroborated = true
		}
		if m.ClamAVHostile {
			ex.ClamAVHostile = true
		}
		ex.JudgeMarks = ex.JudgeMarks.worst(m.JudgeMarks)
		for _, a := range m.Accusers {
			if !slices.Contains(ex.Accusers, a) {
				ex.Accusers = append(ex.Accusers, a)
			}
		}
		for _, f := range m.Feeds {
			if !slices.Contains(ex.Feeds, f) {
				ex.Feeds = append(ex.Feeds, f)
			}
		}
	}
	slices.Sort(ex.Accusers)
	slices.Sort(ex.Feeds)
	row.feedRow = ex
	return row
}

// hasSamePURLVersions reports whether members contain at least two distinct
// non-empty versions of the same package PURL. Two versions of one package
// thread together even below threadMinSize, whereas multiple files of a single
// version (or versionless rows) do not.
func hasSamePURLVersions(members []feedRow) bool {
	seen := make(map[string]string, len(members))
	for i := range members {
		base, ver := purlDisplayString(members[i].PURLBase), members[i].Version
		if base == "" || ver == "" {
			continue
		}
		if prev, ok := seen[base]; ok && prev != ver {
			return true
		}
		seen[base] = ver
	}
	return false
}

// sortFalloutRows orders fallout rows newest first, breaking ties
// deterministically by SHA-256 so refreshes never shuffle rows that share a
// timestamp.
func sortFalloutRows(rows []falloutRow) {
	slices.SortStableFunc(rows, func(a, b falloutRow) int {
		return cmp.Or(
			b.AnalyzedAt.Compare(a.AnalyzedAt),
			cmp.Compare(a.SHA256, b.SHA256),
			cmp.Compare(a.Filename, b.Filename),
		)
	})
}

// falloutThreadKey is what one campaign's catches share: where they were
// published (the PURL's type, else the host a source site served them from,
// else, for a file Malware lists with neither, what it runs on) and the
// behavioral shape of their malecule, ignoring packaging metadata (Md) and
// counts. A shape with no objective describes too much of the corpus to make
// two catches one campaign, so it forms no thread, nor does a catch with no
// malecule. "" for a catch that threads with nothing.
func falloutThreadKey(r *feedRow) string {
	return falloutThreadKeyForShape(r, r.Shape)
}

func falloutThreadKeyForShape(r *feedRow, shape string) string {
	if !hasObjective(shape) {
		return ""
	}
	provider := cmp.Or(r.URLHost, r.Ecosystem)
	if t, _, ok := strings.Cut(strings.TrimPrefix(r.PURLBase, "pkg:"), "/"); ok && r.PURLBase != "" {
		provider = t
	}
	if provider == "" {
		return ""
	}
	ws := threadShape(shape)
	if !hasObjective(ws) {
		return ""
	}
	return provider + "\x00" + ws
}

// threadShape drops the packaging-metadata tier (Md) from a canonical mol.Shape
// so builds that differ only in container metadata (e.g. a PyPI sdist with Bk
// versus its wheel without it) share one campaign shape while preserving
// objectives (O), micro-behaviors (H), well-known (K), and third-party (Th).
func threadShape(shape string) string {
	var b strings.Builder
	for i := 0; i < len(shape); {
		j := i + 1
		for j < len(shape) && shape[j] >= 'a' && shape[j] <= 'z' {
			j++
		}
		sym := shape[i:j]
		end := j
		if end < len(shape) && shape[end] == '(' {
			closeIdx := strings.IndexByte(shape[end:], ')')
			if closeIdx < 0 {
				return shape
			}
			end += closeIdx + 1
		}
		if sym != "Md" {
			b.WriteString(shape[i:end])
		}
		i = end
	}
	return b.String()
}

// hasObjective reports whether a shape (mol.Shape) holds the objective
// element O, which a shape always lists first: O(…) or a bare O, not Os.
func hasObjective(shape string) bool {
	return strings.HasPrefix(shape, "O") && (len(shape) == 1 || shape[1] < 'a' || shape[1] > 'z')
}

// hexWall reports whether a display name is dominated by a long hex run —
// a sha-derived filename that would render as an unreadable wall.
func hexWall(name string) bool {
	run := 0
	for _, c := range name {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			run++
			if run >= 40 {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// falloutHeat is a row's interestingness: ecosystem surprisal plus formula
// novelty (each -log2 of the row's share of the weekly pool), the blast-
// radius term, and a point for an uncorroborated first-seen-here catch.
func falloutHeat(row *feedRow, ecoCount, formulaCount map[string]int, poolSize int) float64 {
	if poolSize == 0 {
		return 0
	}
	total := float64(poolSize)
	score := math.Log2(total / float64(max(ecoCount[row.Ecosystem], 1)))
	score += math.Log2(total / float64(max(formulaCount[row.Formula], 1)))
	score += math.Log10(1 + float64(row.Downloads))
	if !row.Corroborated {
		score++
	}
	return score
}

// threadMemberName returns a row's display name without its version, skipping
// bare hash names.
func threadMemberName(r *feedRow) string {
	for _, cand := range []string{r.RegistryTitle, r.Package, r.Filename} {
		if cand != "" && !isHashName(cand) && !hexWall(cand) {
			return cand
		}
	}
	return ""
}

// threadExemplar picks the member that titles the thread: among members with a
// real identity (a marketplace title or package attribution — a bare
// sha-named file makes an unreadable title), the top-downloaded, heat as the
// tiebreak. Only a thread of wholly anonymous members falls back to the lot.
func threadExemplar(members []feedRow, heat func(*feedRow) float64) feedRow {
	if len(members) == 0 {
		return feedRow{}
	}
	pool := make([]int, 0, len(members))
	for i := range members {
		if members[i].RegistryTitle != "" || members[i].Package != "" {
			pool = append(pool, i)
		}
	}
	if len(pool) == 0 {
		for i := range members {
			pool = append(pool, i)
		}
	}
	best := pool[0]
	bestHeat := heat(&members[best])
	for _, i := range pool[1:] {
		candHeat := heat(&members[i])
		if betterThreadExemplar(&members[i], &members[best], candHeat, bestHeat) {
			best, bestHeat = i, candHeat
		}
	}
	return members[best]
}

// betterThreadExemplar reports whether a outranks b as a thread's exemplar:
// top-downloaded first, then highest heat, then newest timestamp, then lowest
// SHA-256 so the choice is independent of input order.
func betterThreadExemplar(a, b *feedRow, heatA, heatB float64) bool {
	if a.Downloads != b.Downloads {
		return a.Downloads > b.Downloads
	}
	if heatA != heatB {
		return heatA > heatB
	}
	if !a.AnalyzedAt.Equal(b.AnalyzedAt) {
		return a.AnalyzedAt.After(b.AnalyzedAt)
	}
	return a.SHA256 < b.SHA256
}

// normalizeFalloutIdentity rescues rows whose leading identity is a hash:
// threat-feed imports (MalwareBazaar and kin) often carry the sha as the
// package name while the real filename sits behind it. Prefer the readable
// filename; a wholly anonymous row shortens to its sha prefix — the row
// still links to the full record.
func normalizeFalloutIdentity(r *feedRow) {
	if !hexWall(r.Title()) {
		return
	}
	r.RegistryTitle, r.Package, r.Version = "", "", ""
	if r.Filename == "" || hexWall(r.Filename) {
		r.Filename = shortSHA(r.SHA256) + "…"
	}
}

// decorateFalloutRows applies the presentation layer to a finished day band:
// identity cleanup, decay classes, trimmed chips, and the day's ribbons.
func decorateFalloutRows(rows []falloutRow, now time.Time) {
	for i := range rows {
		row := &rows[i]
		normalizeFalloutIdentity(&row.feedRow)
		row.HeatClass = decayClass(now.Sub(row.AnalyzedAt))
		row.Fresh = now.Sub(row.AnalyzedAt) < freshAge
		for j := range row.Members {
			normalizeFalloutIdentity(&row.Members[j])
		}
		if len(row.TopTraits) > 2 {
			row.TopTraits = row.TopTraits[:2]
		}
	}
	// Ribbons go to singles only (threads already stand out) and at most one
	// of each per day — scarcity is what makes them read as awards.
	blast, first := -1, -1
	var blastDownloads int64
	for i := range rows {
		if rows[i].IsThread() {
			continue
		}
		if rows[i].Downloads > blastDownloads {
			blast, blastDownloads = i, rows[i].Downloads
		}
		if !rows[i].Corroborated && first == -1 {
			first = i // rows are heat-sorted, so the first hit is the hottest
		}
	}
	if blast >= 0 {
		rows[blast].Ribbon = "biggest blast radius"
		rows[blast].RibbonTip = "most installs exposed of any catch this day"
	}
	if first >= 0 && first != blast {
		rows[first].Ribbon = "first seen anywhere"
		rows[first].RibbonTip = "no external threat feed has this sample"
	}
}

// decayClass buckets a particle's age for the toxic halo: hot under six
// hours, warm under a day, cooled after.
func decayClass(age time.Duration) string {
	switch {
	case age < 6*time.Hour:
		return "heat-2"
	case age < 24*time.Hour:
		return "heat-1"
	default:
		return "heat-0"
	}
}

// falloutDayLabel names a day band relative to now. Both carry the reader's
// zone, so the comparison is between wall-clock dates the reader recognizes.
func falloutDayLabel(day, now time.Time) string {
	switch day.Format("2006-01-02") {
	case now.Format("2006-01-02"):
		return "Today"
	case now.AddDate(0, 0, -1).Format("2006-01-02"):
		return "Yesterday"
	default:
		return day.Format("Monday")
	}
}

func plural(n int, one, many string) string {
	return fmt.Sprintf("%d %s", n, pluralWord(n, one, many))
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---------------------------------------------------------------------------
// Skeletal-formula thumbnails
//
// A malecule formula like "O3(CCa2)H2" reads: one composite objective built
// from a c2 atom and two credential-access atoms, plus two micro-behavior
// atoms. The thumbnail draws it in bond-line style: the parenthesized group
// is a ring with its members at the vertices, standalone elements are a
// zigzag chain, and severity-bearing atoms carry their element letter in the
// litmus palette while the rest stay as bare vertices — implicit, like carbon
// in a real skeletal formula.

// molGroup is one parsed unit of a formula: a parenthesized composite (Lead
// carries its identity element — O, H, Md, K, Th) or a run of standalone
// atoms (Lead empty). Members are expanded by their counts.
type molGroup struct {
	Lead    string
	Members []string
}

// parseFormulaGroups splits a formula into its groups. The parser is
// deliberately permissive: element = capital + optional lowercase, optional
// count, parentheses open a composite. Anything unexpected just ends the
// parse — a half-drawn thumbnail beats a 500.
func parseFormulaGroups(formula string) []molGroup {
	formula = desubscriptFormula(formula)
	var groups []molGroup
	inRing := false
	appendAtom := func(sym string, count int) {
		if len(groups) == 0 || (groups[len(groups)-1].Lead != "" && !inRing) {
			groups = append(groups, molGroup{})
		}
		g := &groups[len(groups)-1]
		// Cap the expansion: a Cm₆₅ subscript would otherwise mint 65
		// members nobody can draw.
		for range min(count, molRingMax) {
			g.Members = append(g.Members, sym)
		}
	}
	for i := 0; i < len(formula); {
		c := formula[i]
		switch {
		case c == '(':
			inRing = true
			i++
		case c == ')':
			inRing = false
			i++
		case c >= 'A' && c <= 'Z':
			j := i + 1
			for j < len(formula) && formula[j] >= 'a' && formula[j] <= 'z' {
				j++
			}
			sym := formula[i:j]
			count := 0
			for j < len(formula) && formula[j] >= '0' && formula[j] <= '9' {
				count = count*10 + int(formula[j]-'0')
				j++
			}
			// A lead element immediately before an open paren names the
			// composite; it contributes no member of its own.
			if j < len(formula) && formula[j] == '(' {
				groups = append(groups, molGroup{Lead: sym})
				i = j
				continue
			}
			appendAtom(sym, max(count, 1))
			i = j
		default:
			return groups
		}
	}
	return groups
}

// molRingMax caps how many members one subscript may expand to: a Cm₆₅ would
// otherwise mint 65 tiles nobody can read.
const molRingMax = 5

// tierTiles is one tier of a formula rendered as tiles: the tier symbol (O, H,
// Md, K, Th), its name, and the atoms it holds with their subscripts.
type tierTiles struct {
	Tier  string
	Name  string
	Atoms []tileAtom
}

// tileAtom is one element tile: its symbol, the category it stands for, and
// how many subcategories the formula counted under it.
type tileAtom struct {
	Symbol string
	Name   string
	Count  int
}

// tierName spells out a tier symbol for a title attribute.
func tierName(tier string) string {
	switch tier {
	case "O":
		return "objectives"
	case "H":
		return "behaviours"
	case "Md":
		return "metadata"
	case "K":
		return "well-known"
	case "Th":
		return "third-party"
	default:
		return ""
	}
}

// formulaTiers turns a formula like "O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa)"
// into tile rows, one per tier, preserving the formula's order. Standalone
// atoms outside any parenthesis become a row with no tier symbol. Counts are
// read from the subscripts; parseFormulaGroups expands them into repeated
// members, so they are folded back here.
func formulaTiers(formula string) []tierTiles {
	var out []tierTiles
	for _, g := range parseFormulaGroups(formula) {
		t := tierTiles{Tier: g.Lead, Name: tierName(g.Lead)}
		idx := make(map[string]int, len(g.Members))
		for _, sym := range g.Members {
			if i, ok := idx[sym]; ok {
				t.Atoms[i].Count++
				continue
			}
			name := sym
			if n, ok := symbolNames[sym]; ok {
				name = n
			}
			idx[sym] = len(t.Atoms)
			t.Atoms = append(t.Atoms, tileAtom{Symbol: sym, Name: name, Count: 1})
		}
		if len(t.Atoms) > 0 {
			out = append(out, t)
		}
	}
	return out
}
