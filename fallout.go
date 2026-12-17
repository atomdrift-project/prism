package main

// The Fallout log is the damage feed at /fallout: every hostile catch of one
// calendar week, grouped into day bands, campaigns collapsed into waves.
// /fallout is the week in progress; /fallout?week=2026-08-24 is the week that
// Monday began, back to falloutArchiveWeeks. A dated URL names the same
// catches forever, which is what makes a week citable in a writeup.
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
// Within a day, every row — waves and singles alike — reads newest first: a
// wave sits at its newest catch's timestamp, and its own members sort newest
// first too. Releases sharing an exact versioned PURL fold into one row with
// multiple hashes first; a wave then groups connected releases on the same day
// that share a provider + behavioral malecule shape or the same version-less
// package PURL (three catches or more, or two or more distinct versions of the
// same package). Its row is titled by its best exemplar — the top-downloaded
// member when install counts are known, the hottest otherwise — because 23
// typosquats of one drainer kit are one event, not 23.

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
	// falloutWeekLayout is how a week is spelled in a URL and a cache key: the
	// date of the Monday it starts on.
	falloutWeekLayout = "2006-01-02"
	// waveMinSize is the smallest multi-package campaign worth collapsing:
	// below three members, unrelated packages read better individually than
	// as a wave row. Multiple distinct versions of the same package PURL
	// still collapse at two or more.
	waveMinSize = 3
)

// falloutWeek is one page of the log: the calendar week [Start, End) in the
// reader's own zone, and the Monday date that names it in a URL and in the
// cache. Start/End are instants — a reader in Auckland and one in Los Angeles
// asking for the same Date get different instants, which is correct: each sees
// their own week.
type falloutWeek struct {
	Start time.Time
	End   time.Time
	// Date is the Monday, "2006-01-02". It is the same string for every
	// reader, so it addresses one snapshot rather than one per zone.
	Date string
	// Prev/Next are the Dates the older/newer links point at, empty when
	// there is nowhere to go: Prev at the archive floor, Next on the current
	// week. Next is empty rather than a future date so the log never offers a
	// week that cannot have happened yet.
	Prev string
	Next string
	// Current marks the week in progress — the one /fallout shows with no
	// ?week=, still filling, and the only one whose snapshot goes stale.
	Current bool
}

// falloutWeekStart returns the midnight that begins t's calendar week, in t's
// own location. Weeks start on Monday: Go's Weekday counts from Sunday, so the
// shift by 6 rotates Sunday to the end of the week rather than the start of it.
func falloutWeekStart(t time.Time) time.Time {
	y, m, d := t.Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, t.Location())
	return midnight.AddDate(0, 0, -((int(midnight.Weekday()) + 6) % 7))
}

// falloutWeekOf builds the week containing t, in t's location. Boundaries move
// by calendar days rather than by 168 hours so a week spanning a DST change is
// still seven midnights.
func falloutWeekOf(t, now time.Time) falloutWeek {
	start := falloutWeekStart(t)
	current := falloutWeekStart(now)
	w := falloutWeek{
		Start:   start,
		End:     start.AddDate(0, 0, 7),
		Date:    start.Format(falloutWeekLayout),
		Current: start.Equal(current),
	}
	if !w.Current {
		w.Next = start.AddDate(0, 0, 7).Format(falloutWeekLayout)
	}
	if prev := start.AddDate(0, 0, -7); !prev.Before(current.AddDate(0, 0, -7*falloutArchiveWeeks)) {
		w.Prev = prev.Format(falloutWeekLayout)
	}
	return w
}

// parseFalloutWeek resolves ?week= to the week it names, read in now's zone.
// Empty selects the week in progress. Any date inside a week resolves to that
// week, so a hand-shortened or mid-week date still lands somewhere real. A
// future week, or one older than the archive reaches, is an error: those are
// the values that would otherwise mint an unbounded set of cache keys.
func parseFalloutWeek(raw string, now time.Time) (falloutWeek, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return falloutWeekOf(now, now), nil
	}
	day, err := time.ParseInLocation(falloutWeekLayout, raw, now.Location())
	if err != nil {
		return falloutWeek{}, errors.New("week must be a date, YYYY-MM-DD")
	}
	week := falloutWeekOf(day, now)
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
// Hopper keeps only what falloutTraceable admits, so the week's pages are
// not spent on corpus files the log would drop.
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

// label names the period the masthead and the survey rule state. The week in
// progress is "this week" — it is still happening, and a date range would read
// as though it had already closed.
func (w falloutWeek) label() string {
	if w.Current {
		return "this week"
	}
	return w.Start.Format("Jan 2") + " – " + w.End.AddDate(0, 0, -1).Format("Jan 2")
}

// falloutURL is the log's canonical link: the current week is bare /fallout,
// every other week carries its date, and the reader's filters ride along so a
// link out of the strip or the week nav keeps the view they are looking at.
func falloutURL(week string, f listFilter, verified string, sens sensitivity) string {
	q := make(url.Values, 7)
	if week != "" {
		q.Set("week", week)
	}
	for k, v := range map[string]string{"eco": f.eco, "source": f.source, "feed": f.feed, "mol": f.shape} {
		if v != "" {
			q.Set(k, v)
		}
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

// falloutRow is one line of the log: a single catch, or a wave of them
// represented by its exemplar. The embedded feedRow is the exemplar itself,
// so identity, rationale, and chips render with the ledger's grammar.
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
	// WaveLabel/WaveLabelTitle name what tied a wave's members together on its
	// sub-line (their behavioral malecule shape, or their shared package PURL
	// for a same-package burst). Empty falls back to Shape in the template.
	WaveLabel      string
	WaveLabelTitle string
	// Members are a wave's catches, newest first, each a row of its own
	// once the wave is opened, and WaveSize their count; both zero for a
	// single catch.
	Members  []feedRow
	WaveSize int
}

// IsWave reports whether the row represents a collapsed campaign. Value
// receiver on purpose: html/template calls it on the non-addressable copies a
// {{range}} yields, which cannot reach a pointer receiver's method set.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r falloutRow) IsWave() bool { return r.WaveSize >= 2 }

// falloutEcoSeg is one slice of a day card's 4px ecosystem composition bar.
type falloutEcoSeg struct {
	Ecosystem string
	Color     string
	Count     int
	X         int
	W         int
}

// falloutDay is one day band of the log.
type falloutDay struct {
	Label   string // "TODAY", "YESTERDAY", or an uppercase weekday
	Sub     string // "Mon Aug 4 · 21 catches · 2 waves · 4 singles"
	Summary string // "21 catches · 2 waves · 4 singles" or "9 catches"
	// ID anchors the band so the week strip can jump to it; Date and Count
	// feed the header and strip without re-parsing Sub.
	ID          string
	Date        string
	EcoBarLabel string
	EcoBar      []falloutEcoSeg
	Rows        []falloutRow
	Count       int
	Waves       int // how many of Rows are waves: the band's "Collapse all" needs one
	Today       bool
}

// falloutSector is one chip in the ecosystem strip: a sector with damage in
// the window. Sectors with nothing to report get no chip.
type falloutSector struct {
	Ecosystem string
	Color     string
	// URL is where the chip goes: into the sector, or back out of it when it
	// is the active one. Built in Go rather than in the template because it
	// has to carry the week and the verification filter with it.
	URL    string
	Count  int
	Active bool
}

type falloutPageData struct {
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
	// CanonicalURL is the view's one address, the week aside.
	CanonicalURL  string
	Verified      string
	WindowLabel   string
	AllSectorsURL string
	OlderURL      string
	NewerURL      string
	StyleNonce    string
	BuildCommit   string
	Days          []falloutDay
	Sectors       []falloutSector
	SensMeter     []sensStep
	MeterSegs     []bool
	Chrome        chrome
	WeeklyCount   int
	HasHopper     bool
	CurrentWeek   bool
	FeedDegraded  bool
	Filtered      bool
}

const falloutMeterSegs = 6

func handleFallout(w http.ResponseWriter, r *http.Request) {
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
		// that forgiving behavior; the JSON endpoint reports a bad parameter.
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
	data := falloutPageData{
		Nonce:          nonceFor(r),
		StyleNonce:     styleNonceFor(r),
		BuildCommit:    buildCommit,
		SelectedEco:    f.eco,
		SelectedSource: f.source,
		SelectedFeed:   f.feed,
		SelectedShape:  f.shape,
		Verified:       verifiedRaw,
		Filtered:       f != listFilter{} || verified != falloutAny || sens != sensDefault,
		HasHopper:      hopperStore.Load() != nil,
		Chrome:         newChrome(r, "fallout"),
		CurrentWeek:    week.Current,
		// The period the page names is a property of the URL, not of the
		// query: a degraded or hopper-less page still says which week the
		// reader is looking at. A snapshot that fell short of the window
		// narrows this in buildFalloutView.
		WindowLabel:   week.label(),
		AllSectorsURL: falloutURL(week.param(), listFilter{source: f.source, feed: f.feed, shape: f.shape}, verifiedRaw, sens),
		AllSourcesURL: falloutURL(week.param(), listFilter{eco: f.eco, feed: f.feed, shape: f.shape}, verifiedRaw, sens),
		AllFeedsURL:   falloutURL(week.param(), listFilter{eco: f.eco, source: f.source, shape: f.shape}, verifiedRaw, sens),
		AllShapesURL:  falloutURL(week.param(), listFilter{eco: f.eco, source: f.source, feed: f.feed}, verifiedRaw, sens),
		CurrentURL:    falloutURL("", f, verifiedRaw, sens),
		CanonicalURL:  falloutURL("", f, "", sensDefault),
		SensMeter: sensMeter(sens, func(s sensitivity) string {
			return falloutURL(week.param(), f, verifiedRaw, s)
		}),
	}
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
			rows := feedRowsFromSnapshot(snapshot)
			rowCount = len(rows)
			convertMS = time.Since(convStart).Milliseconds()
			viewStart := time.Now()
			view := buildFalloutView(
				rows, snapshot.Truncated, now, week, f, verified, sens,
			)
			viewMS = time.Since(viewStart).Milliseconds()
			data.Days = view.Days
			data.Sectors = view.Sectors
			data.WeeklyCount = view.WeeklyCount
			data.MeterSegs = view.MeterSegs
			data.WindowLabel = view.WindowLabel
			for i := range data.Sectors {
				chip := &data.Sectors[i]
				target := f
				target.eco = chip.Ecosystem
				if chip.Active {
					target.eco = ""
				}
				chip.URL = falloutURL(week.param(), target, verifiedRaw, sens)
			}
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
		if falloutGraded(row.Classification, row.FiresAt, row.LabelBad, row.Accusers, sensDefault) &&
			week.holds(row.CreatedAt) && !falloutOld(row.Published, row.CreatedAt) &&
			falloutQualifies(row.Why, row.LLMGrade, row.ReviewedBad) && falloutTraceable(row.PURLBase, row.URLHost) &&
			!falloutOffTopic(row.Feed, row.Ecosystem, row.FileType) {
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
// a package with a PURL, or a file fetched from one of the registries,
// mirrors or vendor sites forager collects from (sourceSites). A sighting alone does not
// count: the sightings ledger also cites reconstructions, so it is too noisy
// to vouch for anything in the wild. Neither does any other URL: a malware
// download site is where a collector picked the file up by hash, and a bare
// IP or a dropper's host (URLhaus) is where a botnet serves its payload, not
// where anyone published a package.
func falloutTraceable(purlBase, urlHost string) bool {
	return purlBase != "" || hostUnder(urlHost, sourceSites)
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

// falloutQualifies gates a hostile catch into the log. Beyond the hostile
// verdict (which the blend may reach on ML weight alone), the log shows a
// catch only when a review ruled it bad, or when the LLM interpretation pass
// ran, agreed the sample looks hostile (its own grade), and left a summary to
// display — and only when the catch is on-topic (falloutOffTopic, applied by
// each caller alongside this bar). A reviewed catch with no summary shows its
// top traits instead. The nav badge (weeklyHostileCount) applies the same
// gates so its count never disagrees with the log the reader lands on.
func falloutQualifies(why, llmGrade string, reviewedBad bool) bool {
	return reviewedBad || why != "" && llmGrade == "hostile"
}

// falloutGraded is the fallout log's detection bar, stricter than the
// suspicious and hostile verdicts themselves: the less independent evidence
// stands behind a catch, the stricter atomscan's level must be. A catch makes
// the grade when it is
//
//   - labelled bad, or
//   - accused by two or more distinct sources, or
//   - accused by one and fired at sens+accusedSlack or stricter, or
//   - fired at sens or stricter.
//
// Only a suspicious or hostile catch is graded at all. A catch with no level
// (none given, or the -1 benign sentinel) passes on its label or its accusers
// alone. falloutQualifies, applied beside this, still asks the LLM to agree.
func falloutGraded(class string, level *int, labelBad bool, accusers int, sens sensitivity) bool {
	switch {
	case class != "hostile" && class != "suspicious":
		return false
	case labelBad || accusers >= 2:
		return true
	case level == nil || *level < 0:
		return false
	case accusers == 1:
		return *level <= int(sens)+accusedSlack
	default:
		return *level <= int(sens)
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
	// WindowLabel names the period the log actually covers: "this week" when
	// the snapshot reaches the full window, "since Aug 1" when catch volume
	// outruns the snapshot's depth before the window's edge — the label must
	// never claim more history than the page shows.
	WindowLabel string
	Days        []falloutDay
	Sectors     []falloutSector
	MeterSegs   []bool
	WeeklyCount int
}

// buildFalloutView assembles the log from the week's snapshot rows: the
// window, the sector strip, and the day bands in newest-first order. selectedEco,
// when set, narrows the day bands to one sector; the strip always shows every
// sector with damage so the filter chips stay navigable.
//
// now carries the reader's zone, and every calendar date the page states —
// band label, band subtitle, window label, the meter's notion of the newest
// day — is read in that zone, as are the week's own boundaries. Instants (the
// window edges, row ages) are absolute and need no conversion.
//
// truncated is the snapshot's own report that it stopped short of the window
// (see feedSamplesInWindow). It is the only way to tell a quiet Monday from a
// week too big to page in, and without it the label would claim a whole week
// it cannot show.
func buildFalloutView(
	rows []feedRow, truncated bool, now time.Time, week falloutWeek,
	f listFilter, verified falloutVerificationFilter, sens sensitivity,
) falloutView {
	loc := now.Location()
	selectedEco := f.eco
	shown := falloutRowsInWindow(rows, week, verified, sens)
	oldest := week.End
	for i := range shown {
		if shown[i].AnalyzedAt.Before(oldest) {
			oldest = shown[i].AnalyzedAt
		}
	}
	// pool is what the reader asked to see of the week: one source's, one
	// feed's or one malecule shape's catches, or all of them. Filter before
	// folding so a ?mol= or ?feed= match on one artifact of a release is not
	// lost behind its sibling, then fold exact versioned PURLs into one row
	// per release so counts, waves, and the nav badge agree.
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

	view := falloutView{
		WeeklyCount: len(pool),
		WindowLabel: week.label(),
	}
	// A truncated snapshot reached its page cap before the far edge of the
	// window, so the log covers less than the week it names — the label says
	// exactly how much rather than overstating the period.
	if truncated && len(shown) > 0 {
		view.WindowLabel = "since " + oldest.In(loc).Format("Jan 2")
	}
	view.Sectors = falloutSectors(pool, selectedEco)

	// Heat needs distribution counts over the whole weekly pool — not the
	// filtered one — so a wave of common typosquats dilutes its own formula
	// even when the reader is looking at one sector.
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
	// The meter reads the newest day in view against the week's busiest — for
	// the week in progress that is today, and for an archive week the day it
	// finished on, so one rule covers both.
	view.MeterSegs = falloutMeter(perDay[newest], perDay)

	banded := pool
	if selectedEco != "" {
		banded = slices.DeleteFunc(slices.Clone(pool), func(r feedRow) bool {
			return r.Ecosystem != selectedEco
		})
	}
	view.Days = falloutDays(banded, ecoCount, formulaCount, len(shown), now)
	return view
}

// falloutRowsInWindow is the uncollapsed fallout set: the snapshot's rows
// narrowed to the reader's own week. The snapshot spans a padded window (see
// falloutZonePad), so this is where a shared set of rows becomes one zone's
// week — half-open, [Start, End), so a catch at midnight belongs to the day
// that is starting and to exactly one week. The HTML view groups the result
// into waves and caps singles; JSON keeps every row so a triage client
// receives every exact SHA-256/PURL pair. Both views use the same gates.
func falloutRowsInWindow(rows []feedRow, week falloutWeek, verified falloutVerificationFilter, sens sensitivity) []feedRow {
	out := make([]feedRow, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		if week.holds(row.AnalyzedAt) && !falloutOld(row.Published, row.AnalyzedAt) &&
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
// (falloutOffTopic). The log keeps the catches with none; Review lists the
// traceable ones with some at the default sensitivity, and shows these as the
// reasons.
func falloutMisses(r *feedRow, sens sensitivity) []string {
	var misses []string
	if !falloutGraded(r.Classification, r.FiresAt, r.LabelBad, r.Accusers, sens) {
		switch {
		case r.Classification != "hostile" && r.Classification != "suspicious":
			misses = append(misses, cmp.Or(r.Classification, "unrated"))
		case r.FiresAt == nil || *r.FiresAt < 0:
			misses = append(misses, "no level")
		case r.Accusers == 1:
			misses = append(misses, fmt.Sprintf("L%d, 1 accuser", *r.FiresAt))
		default:
			misses = append(misses, fmt.Sprintf("L%d alone", *r.FiresAt))
		}
	}
	if !falloutQualifies(r.Why, r.LLMGrade, r.ReviewedBad) {
		switch {
		case r.LLMGrade == "":
			misses = append(misses, "no LLM read")
		case r.LLMGrade != "hostile":
			misses = append(misses, "LLM: "+r.LLMGrade)
		default:
			misses = append(misses, "no summary")
		}
	}
	if falloutOffTopic(r.Feed, r.Ecosystem, r.FileType) {
		misses = append(misses, "off-topic")
	}
	return misses
}

// falloutMaxAge is how long before hopper first saw a release it may have
// been published and still be a catch. Older ones are samples added to the
// corpus after the fact, not something the feeds just surfaced.
const falloutMaxAge = 7 * 24 * time.Hour

// falloutOld reports a release the registry published more than falloutMaxAge
// before firstSeen. A release the registry gave no date for is not old. Such a
// catch is neither Fallout nor a near miss for Review, which lists the ones
// that fall short of the bars, so each list leaves it out.
func falloutOld(published, firstSeen time.Time) bool {
	return !published.IsZero() && firstSeen.Sub(published) > falloutMaxAge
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

// falloutDays groups the shown rows into day bands, newest day first, with
// waves and singles together in newest-first order (each wave placed at its
// newest member's timestamp). Bands break at midnight in now's zone, so a
// catch lands in the day the reader saw it happen.
func falloutDays(shown []feedRow, ecoCount, formulaCount map[string]int, poolSize int, now time.Time) []falloutDay {
	loc := now.Location()
	byDay := make(map[string][]feedRow, 8)
	var order []string
	for i := range shown {
		day := shown[i].AnalyzedAt.In(loc).Format("2006-01-02")
		if _, seen := byDay[day]; !seen {
			order = append(order, day)
		}
		byDay[day] = append(byDay[day], shown[i])
	}
	slices.SortFunc(order, func(a, b string) int { return cmp.Compare(b, a) })

	days := make([]falloutDay, 0, len(order))
	for _, day := range order {
		rows := byDay[day]
		waves, singles := splitWaves(rows, ecoCount, formulaCount, poolSize)
		waveCount := len(waves)
		bandRows := make([]falloutRow, 0, len(waves)+len(singles))
		bandRows = append(bandRows, waves...)
		bandRows = append(bandRows, singles...)
		sortFalloutRows(bandRows)
		if len(bandRows) == 0 {
			continue
		}
		decorateFalloutRows(bandRows, now)
		date, err := time.ParseInLocation("2006-01-02", day, loc)
		if err != nil {
			continue // impossible: the key came from Format with this layout
		}
		ecoBar, ecoBarLabel := falloutEcoBar(rows)
		days = append(days, falloutDay{
			Label: falloutDayLabel(date, now),
			Sub: fmt.Sprintf("%s · %s · %d %s · %d %s",
				date.Format("Mon Jan 2"),
				plural(len(rows), "catch", "catches"),
				waveCount, pluralWord(waveCount, "wave", "waves"),
				len(singles), pluralWord(len(singles), "single", "singles")),
			Summary:     falloutDaySummary(len(rows), waveCount, len(singles)),
			ID:          "day-" + day,
			Date:        date.Format("Mon 2 Jan"),
			EcoBarLabel: ecoBarLabel,
			EcoBar:      ecoBar,
			Count:       len(rows),
			Waves:       waveCount,
			Today:       day == now.Format("2006-01-02"),
			Rows:        bandRows,
		})
	}
	return days
}

const falloutEcoBarWidth = 1000

// falloutDaySummary formats the compact breakdown in a day card's header,
// omitting wave/single splits when there are no waves to fold.
func falloutDaySummary(catches, waves, singles int) string {
	base := plural(catches, "catch", "catches")
	if waves == 0 {
		return base
	}
	if singles == 0 {
		return fmt.Sprintf("%s · %s", base, plural(waves, "wave", "waves"))
	}
	return fmt.Sprintf("%s · %s · %s",
		base, plural(waves, "wave", "waves"), plural(singles, "single", "singles"))
}

// falloutEcoBar computes proportional SVG segments (summing to
// falloutEcoBarWidth) for one day's ecosystem mix, sorted count-descending.
func falloutEcoBar(rows []feedRow) (segs []falloutEcoSeg, label string) {
	if len(rows) == 0 {
		return nil, ""
	}
	counts := make(map[string]int, 8)
	for i := range rows {
		eco := rows[i].Ecosystem
		if eco == "" {
			eco = "other"
		}
		counts[eco]++
	}
	segs = make([]falloutEcoSeg, 0, len(counts))
	for eco, n := range counts {
		segs = append(segs, falloutEcoSeg{
			Ecosystem: eco,
			Color:     ecosystemColor(eco),
			Count:     n,
		})
	}
	slices.SortFunc(segs, func(a, b falloutEcoSeg) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	total := len(rows)
	minW := min(8, falloutEcoBarWidth/len(segs))
	x := 0
	parts := make([]string, len(segs))
	for i := range segs {
		parts[i] = fmt.Sprintf("%s %d", segs[i].Ecosystem, segs[i].Count)
		var w int
		if i == len(segs)-1 {
			w = max(1, falloutEcoBarWidth-x)
		} else {
			w = int(math.Round(float64(falloutEcoBarWidth) * float64(segs[i].Count) / float64(total)))
			rem := len(segs) - 1 - i
			w = max(minW, min(w, falloutEcoBarWidth-x-rem*minW))
		}
		segs[i].X = x
		segs[i].W = w
		x += w
	}
	return segs, "Ecosystem mix: " + strings.Join(parts, ", ")
}

// splitWaves partitions one day's folded release rows into collapsed waves and
// singles, both newest first (with each wave's timestamp taken from its newest
// member, and its members sorted newest first). Releases on the same day form
// connected components across two equivalence keys:
//
//  1. Same provider and behavioral malecule shape (falloutWaveKey, checking
//     the primary shape and any sibling shapes folded under the same release).
//  2. Same version-less package PURL (PURLBase), so versions of one package
//     never split across separate waves or stray singles when their shape
//     drifts between releases.
//
// A component collapses into a wave when it holds at least waveMinSize folded
// releases, or at least two distinct versions of the same package PURL. A
// single version shipping multiple files was already folded into one row by
// foldReleaseRows, so it stays a single with multiple hashes unless other
// versions or matching PURLs join it. Every row lands in one of waves or
// singles, so the band holds as many catches as it counts.
func splitWaves(rows []feedRow, ecoCount, formulaCount map[string]int, poolSize int) (waves, singles []falloutRow) {
	n := len(rows)
	if n == 0 {
		return nil, nil
	}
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
		connectShape(falloutWaveKey(&rows[i]), i)
		for _, shape := range rows[i].foldedShapes {
			connectShape(falloutWaveKeyForShape(&rows[i], shape), i)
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
	for _, r := range roots {
		members := comps[r]
		if len(members) < waveMinSize && !hasSamePURLVersions(members) {
			for i := range members {
				singles = append(singles, falloutRow{feedRow: members[i]})
			}
			continue
		}
		sortFeedRows(members)
		// The exemplar names the wave; the wave is as recent as its newest
		// catch.
		ex := waveExemplar(members, heat)
		ex.AnalyzedAt, ex.AnalyzedDate, ex.TimeAgo = members[0].AnalyzedAt, members[0].AnalyzedDate, members[0].TimeAgo
		if heading := waveHeading(members, &ex); heading != "" {
			ex.Label = heading
		}
		label, title := waveSubLabel(members, &ex)
		waves = append(waves, falloutRow{
			feedRow:        ex,
			WaveLabel:      label,
			WaveLabelTitle: title,
			Members:        members,
			WaveSize:       len(members),
		})
	}

	sortFalloutRows(waves)
	sortFalloutRows(singles)
	return waves, singles
}

// hasSamePURLVersions reports whether members contain at least two distinct
// non-empty versions of the same package PURL. Two versions of one package
// wave together even below waveMinSize, whereas multiple files of a single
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

// waveSubLabel chooses the secondary label under a wave's heading: when every
// member belongs to one package PURL and their shapes differ or are absent,
// show that package PURL ("Same package"); otherwise show the shared or
// dominant behavioral malecule shape ("Malecule shape"). Deterministic across
// input orders.
func waveSubLabel(members []feedRow, ex *feedRow) (label, title string) {
	singlePkg := true
	pkgBase := ""
	allSameShape := true
	sharedKey := ""
	shapeCounts := make(map[string]int, len(members))

	for i := range members {
		base := purlDisplayString(members[i].PURLBase)
		if base == "" || (pkgBase != "" && base != pkgBase) {
			singlePkg = false
		} else if pkgBase == "" {
			pkgBase = base
		}

		key := falloutWaveKey(&members[i])
		if key == "" || (sharedKey != "" && key != sharedKey) {
			allSameShape = false
		} else if sharedKey == "" {
			sharedKey = key
		}

		// Count each distinct objective waveShape a member exhibits (at most
		// once per member so a multi-artifact release doesn't double-count).
		seenForMember := make(map[string]struct{}, 1+len(members[i].foldedShapes))
		addShape := func(shape string) {
			if !hasObjective(shape) {
				return
			}
			ws := waveShape(shape)
			if !hasObjective(ws) {
				return
			}
			if _, dup := seenForMember[ws]; !dup {
				seenForMember[ws] = struct{}{}
				shapeCounts[ws]++
			}
		}
		addShape(members[i].Shape)
		for _, s := range members[i].foldedShapes {
			addShape(s)
		}
	}

	if singlePkg && pkgBase != "" && !allSameShape {
		return pkgBase, "Same package"
	}
	if allSameShape && sharedKey != "" {
		return waveShape(ex.Shape), "Malecule shape"
	}
	exShape := ""
	if hasObjective(ex.Shape) {
		exShape = waveShape(ex.Shape)
	}
	bestShape := ""
	bestCount := 0
	for s, count := range shapeCounts {
		if count > bestCount ||
			(count == bestCount && s == exShape) ||
			(count == bestCount && bestShape != exShape && (bestShape == "" || s < bestShape)) {
			bestShape, bestCount = s, count
		}
	}
	if bestShape != "" {
		return bestShape, "Malecule shape"
	}
	if pkgBase != "" {
		return pkgBase, "Same package"
	}
	return "", ""
}

// sortFalloutRows orders fallout rows newest first, breaking ties
// deterministically by SHA-256 and wave label so refreshes never shuffle rows
// that share a timestamp.
func sortFalloutRows(rows []falloutRow) {
	slices.SortStableFunc(rows, func(a, b falloutRow) int {
		return cmp.Or(
			b.AnalyzedAt.Compare(a.AnalyzedAt),
			cmp.Compare(a.SHA256, b.SHA256),
			cmp.Compare(a.WaveLabel, b.WaveLabel),
			cmp.Compare(a.Filename, b.Filename),
		)
	})
}

// falloutWaveKey is what one campaign's catches share: where they were
// published (the PURL's type, else the host a source site served them from)
// and the behavioral shape of their malecule, ignoring packaging metadata (Md)
// and counts. A shape with no objective describes too much of the corpus to
// make two catches one campaign, so it forms no wave, nor does a catch with no
// malecule. "" for a catch that waves with nothing.
func falloutWaveKey(r *feedRow) string {
	return falloutWaveKeyForShape(r, r.Shape)
}

func falloutWaveKeyForShape(r *feedRow, shape string) string {
	if !hasObjective(shape) {
		return ""
	}
	provider := r.URLHost
	if t, _, ok := strings.Cut(strings.TrimPrefix(r.PURLBase, "pkg:"), "/"); ok && r.PURLBase != "" {
		provider = t
	}
	if provider == "" {
		return ""
	}
	ws := waveShape(shape)
	if !hasObjective(ws) {
		return ""
	}
	return provider + "\x00" + ws
}

// waveShape drops the packaging-metadata tier (Md) from a canonical mol.Shape
// so builds that differ only in container metadata (e.g. a PyPI sdist with Bk
// versus its wheel without it) share one campaign shape while preserving
// objectives (O), micro-behaviors (H), well-known (K), and third-party (Th).
func waveShape(shape string) string {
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

// waveMemberName returns a row's display name without its version, skipping
// bare hash names.
func waveMemberName(r *feedRow) string {
	for _, cand := range []string{r.RegistryTitle, r.Package, r.Filename} {
		if cand != "" && !isHashName(cand) && !hexWall(cand) {
			return cand
		}
	}
	return ""
}

// waveHeading titles a collapsed wave without pinning a version number: when
// every member belongs to one package (PURL), it shows just that package name;
// when a wave spans multiple packages, it shows "<oldest> and friends" using
// the oldest named catch in the wave.
func waveHeading(members []feedRow, ex *feedRow) string {
	pkgs := make(map[string]struct{}, len(members))
	for i := range members {
		if id := cmp.Or(purlDisplayString(members[i].PURLBase), members[i].Package, members[i].RegistryTitle); id != "" {
			pkgs[id] = struct{}{}
		}
	}
	if len(pkgs) <= 1 {
		return waveMemberName(ex)
	}
	oldestIdx := -1
	for i := range members {
		if waveMemberName(&members[i]) == "" {
			continue
		}
		if oldestIdx < 0 ||
			members[i].AnalyzedAt.Before(members[oldestIdx].AnalyzedAt) ||
			(members[i].AnalyzedAt.Equal(members[oldestIdx].AnalyzedAt) && members[i].SHA256 < members[oldestIdx].SHA256) {
			oldestIdx = i
		}
	}
	if oldestIdx < 0 {
		return waveMemberName(ex)
	}
	return waveMemberName(&members[oldestIdx]) + " and friends"
}

// waveExemplar picks the member that titles the wave: among members with a
// real identity (a marketplace title or package attribution — a bare
// sha-named file makes an unreadable title), the top-downloaded, heat as the
// tiebreak. Only a wave of wholly anonymous members falls back to the lot.
func waveExemplar(members []feedRow, heat func(*feedRow) float64) feedRow {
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
		if betterWaveExemplar(&members[i], &members[best], candHeat, bestHeat) {
			best, bestHeat = i, candHeat
		}
	}
	return members[best]
}

// betterWaveExemplar reports whether a outranks b as a wave's exemplar:
// top-downloaded first, then highest heat, then newest timestamp, then lowest
// SHA-256 so the choice is independent of input order.
func betterWaveExemplar(a, b *feedRow, heatA, heatB float64) bool {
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
// identity cleanup, skeletal thumbnails, decay classes, trimmed chips, and
// the day's ribbons.
func decorateFalloutRows(rows []falloutRow, now time.Time) {
	for i := range rows {
		normalizeFalloutIdentity(&rows[i].feedRow)
		rows[i].HeatClass = decayClass(now.Sub(rows[i].AnalyzedAt))
		rows[i].Fresh = rows[i].HeatClass == "heat-2"
		for j := range rows[i].Members {
			normalizeFalloutIdentity(&rows[i].Members[j])
			rows[i].Members[j].Fresh = decayClass(now.Sub(rows[i].Members[j].AnalyzedAt)) == "heat-2"
		}
		if len(rows[i].TopTraits) > 2 {
			rows[i].TopTraits = rows[i].TopTraits[:2]
		}
	}
	// Ribbons go to singles only (waves already stand out) and at most one
	// of each per day — scarcity is what makes them read as awards.
	blast, first := -1, -1
	var blastDownloads int64
	for i := range rows {
		if rows[i].IsWave() {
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
		return "TODAY"
	case now.AddDate(0, 0, -1).Format("2006-01-02"):
		return "YESTERDAY"
	default:
		return strings.ToUpper(day.Format("Monday"))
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
