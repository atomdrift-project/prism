package main

// Multi-artifact releases: a single versioned Package URL (such as a PyPI
// release shipping both an sdist .tar.gz and one or more .whl wheels) can map
// to several distinct SHA-256 samples. This file handles both halves of the
// experience consistently:
//
//  1. Feed folding (foldReleaseRows): collapse rows that share a versioned
//     PURL into one release row carrying its Artifacts, so /fallout, /malware,
//     and the home previews show one entry per release with direct links to
//     each artifact instead of duplicate identical headlines.
//  2. Detail-page switching (lookupReleaseSiblings / selectReleaseFiles):
//     query hopper's indexed samples_release (name_id, version, id) set for
//     the open sample's exact release and build a compact pill switcher with
//     distinguishing labels and per-file verdicts.

import (
	"cmp"
	"context"
	"encoding/hex"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

const (
	// feedArtifactCap is how many per-file chips a folded feed row lists
	// inline before collapsing the tail into "+N more" linking to the release
	// index page.
	feedArtifactCap = 3
	// maxReleasePills is how many sibling artifact pills the detail page shows
	// inline before collapsing the rest into "+N more →" linking to the
	// versioned package page.
	maxReleasePills = 6
	// maxReleaseSiblings bounds the store.Feed query for sibling artifacts on
	// the detail page. A PyPI release with 25+ platform wheels still shows the
	// top pills and links out to the full release page.
	maxReleaseSiblings = 25
)

// releaseArtifact is one file belonging to a versioned release (one SHA-256
// under a shared PURLBase+Version). Used both for folded rows in feeds and
// for the sample switcher on the detail page.
type releaseArtifact struct {
	SHA256     string
	Filename   string
	Label      string // distinguishing chip label (common prefix trimmed, or short SHA)
	Crit       string // verdict class for the dot ("hostile", "suspicious", "dual-use", "benign", "")
	Active     bool   // true for the file currently open on the detail page
	JudgeMarks judgeMarks
}

// cachedSiblings wraps the []releaseArtifact returned by
// lookupReleaseSiblings so an empty/single-file result caches cleanly.
type cachedSiblings struct {
	Entries []releaseArtifact
}

// releaseKey identifies one versioned package release. Empty when either
// coordinate is missing, so unattributed uploads and versionless rows never
// fold together. Normalizing with purlDisplayString ensures escaped and
// unescaped npm scopes (pkg:npm/%40scope/pkg vs pkg:npm/@scope/pkg) match.
func releaseKey(purlBase, version string) string {
	if purlBase == "" || version == "" {
		return ""
	}
	return purlDisplayString(purlBase) + "\x00" + version
}

// foldReleaseRows collapses feed rows that share an exact versioned PURL
// (PURLBase + Version) into one row per release, sorted newest first with
// deterministic SHA-256 tie-breaking. Single-artifact releases and rows
// without a versioned PURL pass through unchanged.
func foldReleaseRows(rows []feedRow) []feedRow {
	if len(rows) < 2 {
		return rows
	}
	groups := make(map[string][]feedRow, len(rows))
	type slot struct {
		key string
		idx int // index in rows when key == ""
	}
	order := make([]slot, 0, len(rows))
	for i := range rows {
		key := releaseKey(rows[i].PURLBase, rows[i].Version)
		if key == "" {
			order = append(order, slot{idx: i})
			continue
		}
		if _, seen := groups[key]; !seen {
			order = append(order, slot{key: key})
		}
		groups[key] = append(groups[key], rows[i])
	}
	out := make([]feedRow, 0, len(order))
	for _, s := range order {
		if s.key == "" {
			out = append(out, rows[s.idx])
			continue
		}
		g := groups[s.key]
		if len(g) == 1 {
			out = append(out, g[0])
			continue
		}
		out = append(out, foldReleaseGroup(g))
	}
	sortFeedRows(out)
	return out
}

// foldReleaseGroup picks one representative row for a multi-artifact release
// and rolls up release-level signals (newest timestamp, corroboration, review
// ruling, downloads, facets, and the labeled artifact list).
func foldReleaseGroup(group []feedRow) feedRow {
	best := 0
	for i := 1; i < len(group); i++ {
		if betterReleaseExemplar(&group[i], &group[best]) {
			best = i
		}
	}
	rep := group[best]
	rep.Discovery = mergeReleaseDiscovery(group)
	rep.Sources = slices.Clone(rep.Sources)
	rep.Feeds = slices.Clone(rep.Feeds)
	rep.Accusers = slices.Clone(rep.Accusers)
	var extraShapes []string
	for i := range group {
		r := &group[i]
		if r.AnalyzedAt.After(rep.AnalyzedAt) {
			rep.AnalyzedAt = r.AnalyzedAt
			rep.AnalyzedDate = r.AnalyzedDate
			rep.TimeAgo = r.TimeAgo
		}
		if r.Corroborated {
			rep.Corroborated = true
		}
		if r.ClamAVHostile {
			rep.ClamAVHostile = true
		}
		rep.JudgeMarks = rep.JudgeMarks.worst(r.JudgeMarks)
		if !r.SightedAt.IsZero() && (rep.SightedAt.IsZero() || r.SightedAt.Before(rep.SightedAt)) {
			rep.SightedAt = r.SightedAt
		}
		if !r.ModTime.IsZero() && (rep.ModTime.IsZero() || r.ModTime.Before(rep.ModTime)) {
			rep.ModTime = r.ModTime
		}
		if r.ReviewedBad {
			rep.ReviewedBad = true
		}
		if r.LabelBad {
			rep.LabelBad = true
		}
		if r.Downloads > rep.Downloads {
			rep.Downloads = r.Downloads
			rep.Users = r.Users
		}
		if r.Reported {
			rep.Reported = true
		}
		for _, source := range r.Accusers {
			if !slices.Contains(rep.Accusers, source) {
				rep.Accusers = append(rep.Accusers, source)
			}
		}
		if r.Shape != "" && r.Shape != rep.Shape && !slices.Contains(extraShapes, r.Shape) {
			extraShapes = append(extraShapes, r.Shape)
		}
		for _, src := range r.Sources {
			if !slices.Contains(rep.Sources, src) {
				rep.Sources = append(rep.Sources, src)
			}
		}
		for _, feed := range r.Feeds {
			if !slices.Contains(rep.Feeds, feed) {
				rep.Feeds = append(rep.Feeds, feed)
			}
		}
	}
	slices.Sort(rep.Sources)
	slices.Sort(rep.Feeds)
	slices.Sort(rep.Accusers)
	slices.Sort(extraShapes)
	rep.foldedShapes = extraShapes

	// Order artifacts with the representative first, then the rest by filename
	// and digest so the chip bar stays deterministic across renders.
	artifacts := make([]releaseArtifact, 0, len(group))
	artifacts = append(artifacts, releaseArtifactFromFeedRow(&group[best]))
	rest := make([]releaseArtifact, 0, len(group)-1)
	for i := range group {
		if i == best {
			continue
		}
		rest = append(rest, releaseArtifactFromFeedRow(&group[i]))
	}
	slices.SortFunc(rest, func(a, b releaseArtifact) int {
		return cmp.Or(cmp.Compare(a.Filename, b.Filename), cmp.Compare(a.SHA256, b.SHA256))
	})
	artifacts = append(artifacts, rest...)
	artifactLabels(artifacts)

	rep.Artifacts = artifacts
	rep.ReleaseURL = purlPageURL(rep.PURLBase, rep.Version)
	return rep
}

func releaseArtifactFromFeedRow(r *feedRow) releaseArtifact {
	return releaseArtifact{
		SHA256:     r.SHA256,
		Filename:   r.Filename,
		Crit:       verdictCrit(r.Classification, r.DualUse),
		JudgeMarks: r.JudgeMarks,
	}
}

func verdictCrit(class string, dualUse bool) string {
	if dualUse {
		return hopper.ReviewDualUse
	}
	return class
}

// betterReleaseExemplar reports whether a is a better primary representative
// for a folded release than b: reviewed-bad first, then highest severity,
// richest explanation (LLM rationale, malecule shape), stricter level,
// downloads, and newest timestamp.
func betterReleaseExemplar(a, b *feedRow) bool {
	if a.ReviewedBad != b.ReviewedBad {
		return a.ReviewedBad
	}
	if ca, cb := classIndex(a.Classification), classIndex(b.Classification); ca != cb {
		return ca > cb
	}
	if (a.Why != "") != (b.Why != "") {
		return a.Why != ""
	}
	if (a.Shape != "") != (b.Shape != "") {
		return a.Shape != ""
	}
	if fa, fb := firesRank(a.FiresAt, a.Cutoff), firesRank(b.FiresAt, b.Cutoff); fa != fb {
		return fa < fb
	}
	if a.Downloads != b.Downloads {
		return a.Downloads > b.Downloads
	}
	if !a.AnalyzedAt.Equal(b.AnalyzedAt) {
		return a.AnalyzedAt.After(b.AnalyzedAt)
	}
	if a.Filename != b.Filename {
		return a.Filename < b.Filename
	}
	return a.SHA256 < b.SHA256
}

// firesRank orders atomscan levels strictest-first by cutoff-normalized ratio
// (FiresAt / max(cutoff, 1)), then nil/unmeasured, then -1 benign sentinel.
func firesRank(level *int, cutoff *uint16) float64 {
	switch {
	case level == nil:
		return 1e9
	case *level < 0:
		return 2e9
	default:
		return float64(*level) / float64(max(effectiveCutoff(cutoff), 1))
	}
}

// artifactLabels fills Label on each artifact so sibling chips stay short and
// distinguishable. When all filenames share a common package/version prefix
// ending on a token separator (e.g. "asyn_scan-1.4.3"), the prefix is stripped
// so "asyn_scan-1.4.3.tar.gz" and "asyn_scan-1.4.3-py3-none-any.whl" read as
// ".tar.gz" and "py3-none-any.whl". Colliding or missing filenames fall back
// to an 8-hex digest suffix so two pills never look identical.
func artifactLabels(files []releaseArtifact) {
	if len(files) == 0 {
		return
	}
	names := make([]string, len(files))
	nonEmpty := 0
	for i := range files {
		fn := strings.TrimSpace(files[i].Filename)
		if isHashName(fn) {
			fn = ""
		}
		names[i] = fn
		if fn != "" {
			nonEmpty++
		}
	}

	prefix := ""
	if nonEmpty == len(files) && len(files) >= 2 {
		prefix = commonArtifactPrefix(names)
	}

	counts := make(map[string]int, len(files))
	for i := range files {
		label := trimArtifactLabel(names[i], prefix)
		if label == "" {
			label = shortHex(files[i].SHA256, 8) + "…"
		}
		files[i].Label = label
		counts[label]++
	}
	for i := range files {
		if counts[files[i].Label] > 1 && files[i].SHA256 != "" {
			files[i].Label += " (" + shortHex(files[i].SHA256, 8) + ")"
		}
	}
}

// commonArtifactPrefix returns the longest separator-aligned prefix shared by
// every filename in names, leaving every suffix non-empty. Empty when no clean
// prefix exists or when all names are identical.
func commonArtifactPrefix(names []string) string {
	lcp := names[0]
	allSame := true
	for _, name := range names[1:] {
		if name != names[0] {
			allSame = false
		}
		n := min(len(lcp), len(name))
		i := 0
		for i < n && lcp[i] == name[i] {
			i++
		}
		lcp = lcp[:i]
		if lcp == "" {
			return ""
		}
	}
	if allSame {
		return ""
	}
	// Verify whether lcp already sits right before a separator in every name
	// (e.g. "asyn_scan-1.4.3" before ".tar.gz" and "-py3-none-any.whl").
	atBoundary := true
	for _, name := range names {
		if len(name) == len(lcp) || !isArtifactSep(name[len(lcp)]) {
			atBoundary = false
			break
		}
	}
	if !atBoundary {
		// Walk back to the last separator inside lcp so we never split a token
		// like "cp311" / "cp312" into "1" / "2".
		cut := strings.LastIndexAny(lcp, "-_./ ")
		if cut < 0 {
			return ""
		}
		lcp = lcp[:cut+1]
	}
	for _, name := range names {
		if trimArtifactLabel(name, lcp) == "" {
			return ""
		}
	}
	return lcp
}

func isArtifactSep(c byte) bool {
	return c == '-' || c == '_' || c == '.' || c == '/' || c == ' '
}

// trimArtifactLabel strips prefix from name and removes any leading dash,
// underscore, slash, or space while preserving a leading dot (".tar.gz").
func trimArtifactLabel(name, prefix string) string {
	if name == "" {
		return ""
	}
	s := strings.TrimPrefix(name, prefix)
	s = strings.TrimLeft(s, "-_/ ")
	return s
}

func shortHex(sha string, n int) string {
	if len(sha) <= n {
		return sha
	}
	return sha[:n]
}

// lookupReleaseSiblings fetches every top-level sample filed under the exact
// versioned PURL (purlBase + version), cached briefly in siblingsCache so
// toggling between artifacts on the detail page hits memory. Returns nil on
// error (best-effort metadata).
func lookupReleaseSiblings(ctx context.Context, purlBase, version string, log *slog.Logger) []releaseArtifact {
	key := releaseKey(purlBase, version)
	if key == "" || siblingsCache == nil || hopperStore.Load() == nil {
		return nil
	}
	cached, err := siblingsCache.FetchTTL(ctx, key, auxCacheTTL, func(lctx context.Context) (cachedSiblings, error) {
		entries := lookupReleaseSiblingsFromHopper(lctx, purlBase, version, log)
		return cachedSiblings{Entries: entries}, nil
	})
	if err != nil {
		log.Debug("release siblings cache fetch failed", "purl", purlBase, "version", version, "error", err)
		return nil
	}
	return cached.Entries
}

// lookupReleaseSiblingsFromHopper runs one indexed query on hopper's
// samples_release (name_id, version, id) index — the same query path
// soleSampleByPURL uses, without a criticality filter so analysts see every
// artifact of the release (e.g. a hostile sdist beside a benign wheel).
func lookupReleaseSiblingsFromHopper(ctx context.Context, purlBase, version string, log *slog.Logger) []releaseArtifact {
	st := hopperStore.Load()
	if st == nil {
		return nil
	}
	if err := dbBreaker.allowBestEffort(); err != nil {
		recordDep(ctx, "hopper-db", "siblings", "rejected", time.Time{})
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, parentLookupTimeout)
	defer cancel()
	start := time.Now()
	rows, err := st.Feed(qctx, &store.FeedQuery{
		Name:     store.NameOf(purlBase),
		Version:  version,
		TopLevel: true,
		Limit:    maxReleaseSiblings,
	})
	if err != nil {
		recordDep(ctx, "hopper-db", "siblings", "error", start)
		log.Debug("release siblings lookup failed", "purl", purlBase, "version", version, "error", err)
		return nil
	}
	recordDep(ctx, "hopper-db", "siblings", "ok", start)
	if len(rows) < 2 {
		return nil
	}
	out := make([]releaseArtifact, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		sha := hex.EncodeToString(r.SHA256)
		var loc *store.Location
		if r.Path != "" {
			loc = &store.Location{Path: r.Path}
		}
		filename := catalogFilename(r.Filename, r.Name, r.Version, r.URL, loc)
		out = append(out, releaseArtifact{
			SHA256:   sha,
			Filename: filename,
			Crit:     verdictCrit(servedClass(r), r.Label == hopper.ReviewDualUse),
		})
	}
	return out
}

// selectReleaseFiles prepares the detail page's artifact switcher from the
// release's sibling list: returns nil when fewer than two files exist, marks
// activeSHA as Active, orders the pills (highest severity then filename),
// guarantees the active file stays visible under the maxReleasePills cap, and
// assigns distinguishing labels.
func selectReleaseFiles(
	siblings []releaseArtifact, activeSHA, activeFilename, activeCrit, purlBase, version string,
) (shown []releaseArtifact, hidden int, allURL string) {
	if len(siblings) < 2 {
		return nil, 0, ""
	}
	list := slices.Clone(siblings)
	foundActive := false
	for i := range list {
		if strings.EqualFold(list[i].SHA256, activeSHA) {
			list[i].Active = true
			if list[i].Filename == "" {
				list[i].Filename = activeFilename
			}
			foundActive = true
			break
		}
	}
	if !foundActive && activeSHA != "" {
		list = append(list, releaseArtifact{
			SHA256:   activeSHA,
			Filename: activeFilename,
			Crit:     activeCrit,
			Active:   true,
		})
	}

	slices.SortStableFunc(list, func(a, b releaseArtifact) int {
		return cmp.Or(
			cmp.Compare(critOrder(b.Crit), critOrder(a.Crit)),
			cmp.Compare(a.Filename, b.Filename),
			cmp.Compare(a.SHA256, b.SHA256),
		)
	})
	artifactLabels(list)

	if len(list) <= maxReleasePills {
		return list, 0, purlPageURL(purlBase, version)
	}
	shown = slices.Clone(list[:maxReleasePills])
	if !slices.ContainsFunc(shown, func(a releaseArtifact) bool { return a.Active }) {
		if idx := slices.IndexFunc(list, func(a releaseArtifact) bool { return a.Active }); idx >= 0 {
			shown[len(shown)-1] = list[idx]
		}
	}
	return shown, len(list) - len(shown), purlPageURL(purlBase, version)
}

func critOrder(crit string) int {
	switch crit {
	case "hostile":
		return 4
	case "suspicious":
		return 3
	case hopper.ReviewDualUse:
		return 2
	case "benign":
		return 1
	default:
		return 0
	}
}
