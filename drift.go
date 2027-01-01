package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

const (
	driftRegionLimit = 4
	driftRowLimit    = 48
	driftLineLimit   = 300
)

type driftOpinion struct {
	Base    string `json:"base"`
	Patch   string `json:"patch"`
	Class   string `json:"-"`
	Reason  string `json:"reason"`
	Risk    *int   `json:"risk"`
	Ruleset string `json:"-"`
}

type driftRecord struct {
	Baseline  string
	Ruleset   string
	Traits    driftOpinion
	Heuristic driftOpinion
	LLM       driftOpinion
	ML        driftOpinion
}

func recordedDrift(opinions map[string]store.Opinion) *driftRecord {
	read := func(key string) driftOpinion {
		stored := opinions[key]
		if stored.Outcome != "ok" {
			return driftOpinion{}
		}
		opinion := driftOpinion{Class: stored.Class, Ruleset: stored.Ruleset}
		if json.Unmarshal(stored.Summary, &opinion) != nil || !validSHA256(opinion.Base) {
			return driftOpinion{}
		}
		switch opinion.Class {
		case "benign", "suspicious", "hostile":
			return opinion
		}
		return driftOpinion{}
	}
	heuristic, llm, ml, traits := read("drift_heuristic"), read("drift_llm"), read("drift_ml"), read("drift_traits")
	var comparison driftOpinion
	for _, vote := range []driftOpinion{heuristic, llm, ml, traits} {
		if vote.Base != "" {
			comparison = vote
			break
		}
	}
	if comparison.Base == "" {
		return nil
	}
	matching := func(vote driftOpinion) driftOpinion {
		if vote.Base != comparison.Base || vote.Ruleset != comparison.Ruleset || vote.Patch != comparison.Patch {
			return driftOpinion{}
		}
		return vote
	}
	return &driftRecord{
		Baseline: comparison.Base, Ruleset: comparison.Ruleset,
		Traits: matching(traits), Heuristic: heuristic, LLM: matching(llm), ML: matching(ml),
	}
}

type driftTarget struct {
	SHA256  string
	Version string
}

// Key by the exact baseline bytes, since one version can have many builds.
type driftTargets map[string]*driftTarget

func lookupDriftTarget(ctx context.Context, sha, purl string, log *slog.Logger) *driftTarget {
	pool := hopperReadPool.Load()
	if pool == nil || driftTargetsCache == nil || purl == "" {
		return nil
	}
	name := store.NameOf(purl)
	targets, err := driftTargetsCache.FetchTTL(ctx, name, verdictTTL, func(ctx context.Context) (driftTargets, error) {
		if err := dbBreaker.allowBestEffort(); err != nil {
			recordDep(ctx, "hopper-db", "drift-targets", "rejected", time.Time{})
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, parentLookupTimeout)
		defer cancel()
		start := time.Now()
		found, err := catalogDriftTargets(ctx, pool, name)
		if err != nil {
			recordDep(ctx, "hopper-db", "drift-targets", "error", start)
			return nil, err
		}
		recordDep(ctx, "hopper-db", "drift-targets", "ok", start)
		return found, nil
	})
	if err != nil {
		log.Debug("drift comparison lookup failed", "purl", name, "error", err)
		return nil
	}
	return targets[sha]
}

type driftView struct {
	*driftRecord

	BaselineLabel, CurrentLabel                    string
	ArtifactTransition                             string
	Status, BehaviorChange                         string
	Filename, SHA256, Class, BaselineClass         string
	Regions                                        []driftRegion
	FileViews                                      []fileView
	Files                                          []driftFileLink
	Samples                                        []driftSample
	Metrics                                        []driftMetric
	Behaviors                                      []driftBehavior
	Unquoted                                       []driftUnquoted
	Measured                                       []driftMeasure
	Listed                                         []driftFile
	Changed, Total, NewBehaviors                   int
	InRibbon, DifferentTraits, Partial, Incomplete bool
	BehaviorsCompared                              bool
	Quoted                                         bool // Behaviors come with the lines that show them
}

type driftRow struct {
	Text             string
	Kind             string
	offset, Old, New int64
}

type driftPair struct {
	old, new     *cleaveFile
	name         string
	gained, lost []*finding
	hunks        []driftHunk
	risk, weight int
	auxiliary    bool
}

// hasAnalyzedBaseline reports whether Hopper already holds an analyzed result
// for the drift baseline so the UI can avoid showing an empty Drift tab before
// comparison evidence exists.
func hasAnalyzedBaseline(ctx context.Context, sha string) bool {
	st := hopperStore.Load()
	if st == nil {
		return true
	}
	if err := dbBreaker.allowBestEffort(); err != nil {
		return false
	}
	qctx, cancel := context.WithTimeout(ctx, parentLookupTimeout)
	defer cancel()
	at, err := analyzedAt(qctx, st, sha)
	return err == nil && !at.IsZero()
}

// hasEvidence reports whether loadDrift produced comparison evidence rather
// than failing before comparing the two releases.
func (v *driftView) hasEvidence() bool {
	if v == nil {
		return false
	}
	if len(v.FileViews) > 0 || len(v.Files) > 0 || len(v.Samples) > 0 || len(v.Metrics) > 0 {
		return true
	}
	return v.Status == "No changed files."
}

// Use the same cached parent and freshness checks as Evidence. Stepping
// from one release to the next often makes the previous page the baseline.
func comparisonSample(ctx context.Context, sha string) (storedResult, error) {
	if cache == nil || verdictCache == nil {
		return loadParentSample(ctx, sha)
	}
	_, res, err := lookupResult(ctx, sha, logger)
	return res, err
}

// loadDrift reads a baseline only on the Drift tab. The matching archive
// members are fetched in one batch per release, under the evidence size cap.
func loadDrift(ctx context.Context, current *storedResult) *driftView {
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	base, err := comparisonSample(ctx, current.Drift.Baseline)
	if err != nil {
		view := newDriftView(current)
		if _, ok := errors.AsType[*pendingAnalysisError](err); ok {
			view.Status = "Baseline analysis pending."
		} else {
			view.Status = "Baseline unavailable."
		}
		return view
	}
	return compareDrift(ctx, current, &base)
}

func newDriftView(current *storedResult) *driftView {
	return &driftView{
		driftRecord: current.Drift, BaselineLabel: current.Drift.Baseline[:12], CurrentLabel: current.Version,
		Filename: current.Filename, Class: current.Classification,
	}
}

func compareDrift(ctx context.Context, current, base *storedResult) *driftView {
	view := newDriftView(current)
	if base.Version != "" {
		view.BaselineLabel = base.Version
	} else if base.Filename != "" {
		view.BaselineLabel = base.Filename
	}
	view.BaselineClass = base.Classification
	view.DifferentTraits = base.TraitsVersion != "" && current.TraitsVersion != "" && base.TraitsVersion != current.TraitsVersion
	before, after := driftReportOf(base), driftReportOf(current)
	baselineFiles, currentFiles := before.Files, after.Files
	if oldKind, newKind := pythonArtifactKind(baselineFiles), pythonArtifactKind(currentFiles); oldKind != "" && newKind != "" && oldKind != newKind {
		view.ArtifactTransition = oldKind + " → " + newKind
	}
	view.Incomplete = before.Omitted > 0 || after.Omitted > 0
	if len(baselineFiles) == 0 || len(currentFiles) == 0 {
		view.Status = "Comparison data unavailable."
		return view
	}
	view.SHA256 = currentFiles[0].SHA256
	pairs := view.changedDriftFiles(baselineFiles, currentFiles, base.Version, current.Version)
	// The parent is already present. Use Evidence's member budget for
	// deferred reports, then rank the actual changes before the display cap.
	baseDeferred, currentDeferred := before.Truncated, after.Truncated
	if baseDeferred || currentDeferred {
		prioritizeDriftSources(pairs, baselineFiles, currentFiles, view.DifferentTraits)
		limit := maxMemberFetch
		if len(pairs) > 0 && pairs[0].name == "" {
			limit++
		}
		view.Partial = len(pairs) > limit
		pairs = pairs[:min(len(pairs), limit)]
	}

	if st := hopperStore.Load(); st != nil {
		for _, side := range []struct {
			result        *storedResult
			old, deferred bool
		}{{base, true, baseDeferred}, {current, false, currentDeferred}} {
			if !side.deferred {
				continue
			}
			var wanted []string
			for i := range pairs {
				pair := &pairs[i]
				file := pair.new
				if side.old {
					file = pair.old
				}
				if file != nil && strings.Contains(file.Path, "!!") {
					wanted = append(wanted, file.SHA256)
				}
			}
			if len(wanted) == 0 {
				continue
			}
			envelope, err := spliceMembers(ctx, st, side.result.RawLitmus, wanted)
			if err != nil {
				// Don't compare one release's stubs with the other's
				// findings if a member lookup fails.
				pairs = slices.DeleteFunc(pairs, func(p driftPair) bool { return p.name != "" })
				view.Status = "Archive members unavailable."
				break
			}
			loaded := storedResult{RawLitmus: envelope}
			files := driftReportOf(&loaded).Files
			paths := driftPaths(files, side.result.Version)
			for i := range pairs {
				p := &pairs[i]
				if side.old {
					p.old = paths[p.name]
				} else {
					p.new = paths[p.name]
				}
			}
		}
	}

	for i := range pairs {
		p := &pairs[i]
		// Pair on normalized paths, but display the original member name.
		if p.name == "" {
			p.name = cmp.Or(current.Filename, "Artifact")
		} else if file := cmp.Or(p.new, p.old); file != nil {
			_, p.name, _ = strings.Cut(file.Path, "!!")
		}
	}
	view.compare(pairs)
	if !view.DifferentTraits && len(pairs) > 0 {
		view.compareBehaviors(baselineFiles, currentFiles, pairs)
	}
	view.measure(&baselineFiles[0], &currentFiles[0], pairs)
	view.listFiles(pairs)
	return view
}

func (v *driftView) compare(pairs []driftPair) {
	if len(pairs) == 0 {
		v.Status = cmp.Or(v.Status, "No changed files.")
		return
	}
	if !v.DifferentTraits {
		driftTraits(pairs)
	}
	// Fully stored archives may have many more members than we can diff.
	// Bound the line comparisons after ranking all available findings.
	if len(pairs) > maxMemberFetch+1 {
		// Do not evict high-risk additions just because they have no old
		// side from which to compute a trait delta or a paired hunk.
		if !v.DifferentTraits {
			slices.SortStableFunc(pairs, compareDriftPairs)
		}
		v.Partial = true
		pairs = pairs[:maxMemberFetch+1]
	}
	var files []cleaveFile
	for i := range pairs {
		p := &pairs[i]
		if p.new != nil {
			files = append(files, *p.new)
		}
	}
	ranker := newTraitRanker(files)
	for i := range pairs {
		p := &pairs[i]
		if p.old != nil && p.new != nil {
			p.hunks = diffDriftContexts(p.old, p.new, p.gained, ranker)
		}
	}
	slices.SortStableFunc(pairs, compareDriftPairs)
	// A finding can cover just one of several edits in a file. Reserve
	// space for the strongest matches, then show other recorded hunks.
	var shown map[*driftHunk]int
	v.FileViews, shown = driftProofs(pairs)
	left := maxEvidenceBlocks - len(v.FileViews)
	for i := range pairs {
		p := &pairs[i]
		if left == 0 {
			break
		}
		var edits []driftHunk
		for j := range p.hunks {
			if _, ok := shown[&p.hunks[j]]; !ok {
				edits = append(edits, p.hunks[j])
				if len(edits) == min(left, driftRegionLimit) {
					break
				}
			}
		}
		if len(edits) > 0 {
			v.FileViews = append(v.FileViews, p.fileView(edits))
			left -= len(edits)
		}
	}
	v.FileViews = append(v.FileViews, addedPreviews(pairs, v.FileViews, left)...)
	v.describe(pairs)
}

func (p *driftPair) fileView(edits []driftHunk) fileView {
	view := fileView{Path: p.name, Filename: extractBasename(p.name)}
	// Unlabelled edits in one file share its heading. A single range
	// would imply we had also compared the gaps between blocks.
	var w fileWindow
	for _, h := range edits {
		block := driftWindow(h.rows, view.Filename, isBinaryType(p.new.FileType))
		if len(edits) == 1 {
			w.Range = block.Range
		}
		w.Blocks = append(w.Blocks, block.Blocks...)
	}
	view.Windows = []fileWindow{w}
	return view
}

// Read the member flags with the files, avoiding a second decode of both
// reports. Truncated requests lazy member loading. Omitted means the
// archive index itself is incomplete, even after that loading succeeds.
type driftReport struct {
	Files     []cleaveFile `json:"files"`
	Omitted   int          `json:"omitted_files"`
	Truncated bool         `json:"truncated"`
}

func driftReportOf(result *storedResult) driftReport {
	var envelope struct {
		Raw driftReport `json:"raw"`
	}
	if json.Unmarshal([]byte(result.RawLitmus), &envelope) != nil {
		return driftReport{}
	}
	return envelope.Raw
}

const sourceDistribution = "Source distribution"

func pythonArtifactKind(files []cleaveFile) string {
	if len(files) == 0 {
		return ""
	}
	switch files[0].FileType {
	case "whl":
		return "Wheel"
	case "python_sdist", "sdist":
		return sourceDistribution
	default:
		return ""
	}
}

func driftPaths(files []cleaveFile, version string) map[string]*cleaveFile {
	paths := make(map[string]*cleaveFile, len(files))
	for i := range files {
		file := &files[i]
		name := ""
		if i != 0 {
			var member bool
			_, name, member = strings.Cut(file.Path, "!!")
			if !member || name == "" {
				continue
			}
		}
		paths[name] = file
	}
	if pythonArtifactKind(files) == sourceDistribution {
		if prefix := sdistWrapper(paths, version); prefix != "" {
			return releasePathKeys(stripDriftWrapper(paths, prefix, ""), version)
		}
	}
	return releasePathKeys(paths, version)
}

// A Python source distribution wraps its tree in <name>-<version>/.
// Wheel packages can contain the same source paths directly. Only unwrap a
// single versioned root shared by every member of a detected sdist.
func sdistWrapper(paths map[string]*cleaveFile, version string) string {
	if version == "" {
		return ""
	}
	var prefix string
	for name := range paths {
		if name == "" {
			continue
		}
		if prefix == "" {
			root, rest, ok := strings.Cut(name, "/")
			if !ok || rest == "" || strings.Contains(root, "!!") || !strings.HasSuffix(root, "-"+version) {
				return ""
			}
			prefix = root + "/"
		}
		if !strings.HasPrefix(name, prefix) || name == prefix {
			return ""
		}
	}
	return prefix
}

func stripDriftWrapper(paths map[string]*cleaveFile, prefix, replacement string) map[string]*cleaveFile {
	normalized := make(map[string]*cleaveFile, len(paths))
	for name, value := range paths {
		if name != "" {
			name = replacement + name[len(prefix):]
		}
		normalized[name] = value
	}
	return normalized
}

// A Go module ZIP places every member under <module path>@<version>/.
// The module path may span several directories. Only match a shared
// wrapper, never a versioned dependency or a path inside a nested archive.
func moduleWrapper(paths map[string]*cleaveFile, version string) string {
	var prefix string
	for name := range paths {
		if name == "" {
			continue // the archive itself
		}
		if prefix == "" {
			outer, _, _ := strings.Cut(name, "!!")
			module, _, ok := strings.Cut(outer, "@"+version+"/")
			if !ok || module == "" {
				return ""
			}
			prefix = module + "@" + version + "/"
		}
		if !strings.HasPrefix(name, prefix) {
			return ""
		}
	}
	return prefix
}

// Normalize comparison keys while retaining original paths for display and evidence.
func releasePathKeys(paths map[string]*cleaveFile, version string) map[string]*cleaveFile {
	if version == "" {
		return paths
	}
	if wrapper := moduleWrapper(paths, version); wrapper != "" {
		prefix := strings.TrimSuffix(wrapper, version+"/") + "/"
		return stripDriftWrapper(paths, wrapper, prefix)
	}
	// Versioned directories such as wheel metadata can coexist with
	// unversioned entries. Only copy when a key changes.
	var paired map[string]*cleaveFile
	for name, value := range paths {
		root, _, ok := strings.Cut(name, "/")
		stem := strings.TrimSuffix(root, ".dist-info")
		if !ok || strings.Contains(root, "!!") || !strings.HasSuffix(stem, "-"+version) {
			continue
		}
		key := strings.TrimSuffix(stem, version) + name[len(stem):]
		if paired == nil {
			paired = maps.Clone(paths)
		}
		if _, exists := paired[key]; exists {
			return paths // never collapse two distinct members
		}
		delete(paired, name)
		paired[key] = value
	}
	if paired != nil {
		return paired
	}
	return paths
}

func (v *driftView) changedDriftFiles(baselineFiles, currentFiles []cleaveFile, oldVersion, newVersion string) []driftPair {
	before, after := driftPaths(baselineFiles, oldVersion), driftPaths(currentFiles, newVersion)
	// Embedded regions move as offsets change. Keep their evidence, but
	// count the enclosing file only once, before applying any display cap.
	v.Total, v.Changed = 0, 0
	var pairs []driftPair
	for name, file := range after {
		if name != "" && !carvedPath(name) {
			v.Total++
		}
		if prev := before[name]; prev == nil || prev.SHA256 != file.SHA256 {
			pairs = append(pairs, driftPair{name: name, old: prev, new: file})
		}
	}
	for name, file := range before {
		if after[name] == nil {
			if name != "" && !carvedPath(name) {
				v.Total++
			}
			pairs = append(pairs, driftPair{name: name, old: file})
		}
	}
	archive := v.Total > 0
	if !archive {
		v.Total = 1
	}
	for i := range pairs {
		p := &pairs[i]
		p.auxiliary = carvedPath(p.name) || (archive && p.name == "")
		if !p.auxiliary {
			v.Changed++
		}
		p.weight = driftPathWeight(p.name)
		if p.new != nil {
			p.risk = p.new.Risk
		} else {
			p.risk = p.old.Risk
		}
	}
	slices.SortFunc(pairs, func(a, b driftPair) int {
		if a.name == "" || b.name == "" {
			return strings.Compare(a.name, b.name)
		}
		return cmp.Or(cmp.Compare(b.risk, a.risk), compareDriftPairs(a, b))
	})
	return pairs
}

type driftLine struct {
	text        string
	pos, offset int64
}

func driftRegions(file *cleaveFile) [][]driftLine {
	var regions [][]driftLine
	binary := isBinaryType(file.FileType)
	for _, group := range groupCtxWindows(file.Ctx, file.FileType) {
		var lines []driftLine
		for _, win := range group {
			if binary {
				data := win.Data[:min(len(win.Data), hexStride*driftRowLimit)]
				for i := 0; i < len(data); i += hexStride {
					pos := win.byteBase() + int64(i)
					lines = append(lines, driftLine{pos: pos, offset: pos, text: string(data[i:min(i+hexStride, len(data))])})
				}
				continue
			}
			// Fragments beginning mid-line do not give comparable whole lines.
			if win.Col != nil && *win.Col > 1 {
				continue
			}
			n := win.Offset
			if win.Line != nil {
				n = *win.Line
			}
			offset := win.byteBase()
			for row := range bytes.SplitSeq(win.Data, []byte{'\n'}) {
				if len(lines) == driftRowLimit {
					break
				}
				lines = append(lines, driftLine{pos: n, offset: offset, text: string(row)})
				offset += int64(len(row) + 1)
				n++
			}
			if len(win.Data) > 0 && win.Data[len(win.Data)-1] == '\n' && len(lines) > 0 && lines[len(lines)-1].text == "" {
				lines = lines[:len(lines)-1]
			}
		}
		if len(lines) != 0 {
			regions = append(regions, lines)
		}
		if len(regions) == maxContextRows {
			break
		}
	}
	return regions
}

func diffDriftContexts(old, current *cleaveFile, gains []*finding, ranker traitRanker) []driftHunk {
	if isBinaryType(old.FileType) != isBinaryType(current.FileType) {
		return nil
	}
	before, after := driftRegions(old), driftRegions(current)
	var regions []driftHunk
	findings := nativeFindings(current)
	gained := make(map[string]bool)
	for _, f := range gains {
		gained[f.ID] = true
	}
	known := make(map[string]bool)
	if !isBinaryType(current.FileType) {
		for _, lines := range before {
			for _, line := range lines {
				for _, host := range driftHosts(line.text) {
					known[host] = true
				}
			}
		}
	}
	for _, next := range after {
		for _, left := range before {
			right := next
			if left[0].pos > right[len(right)-1].pos || right[0].pos > left[len(left)-1].pos {
				continue
			}
			binary := isBinaryType(old.FileType)
			if binary {
				// Differently aligned captures have no comparable hex rows.
				if left[0].pos%hexStride != right[0].pos%hexStride {
					continue
				}
				start := max(left[0].pos, right[0].pos)
				end := min(left[len(left)-1].pos, right[len(right)-1].pos)
				left, right = withinDriftRange(left, start, end), withinDriftRange(right, start, end)
				last := len(left) - 1
				if len(left[last].text) != len(right[last].text) {
					left, right = left[:last], right[:last]
				}
			}
			rows := diffDriftLines(left, right, binary)
			if slices.ContainsFunc(rows, func(row driftRow) bool { return row.Kind != "" }) {
				regions = append(regions, rankDriftHunk(rows, current, findings, gained, known, ranker))
			}
			break
		}
	}
	slices.SortStableFunc(regions, compareDriftHunks)
	return regions
}

func withinDriftRange(lines []driftLine, start, end int64) []driftLine {
	first := 0
	for first < len(lines) && lines[first].pos < start {
		first++
	}
	last := first
	for last < len(lines) && lines[last].pos <= end {
		last++
	}
	return lines[first:last]
}

// diffDriftLines uses a bounded longest common subsequence to line up inserted
// and removed text inside one pair of captured windows.
func diffDriftLines(before, after []driftLine, binary bool) []driftRow {
	if len(before) == 0 || len(after) == 0 || len(before) > driftRowLimit || len(after) > driftRowLimit {
		return nil
	}
	equal := func(a, b driftLine) bool { return a.text == b.text && (!binary || a.pos == b.pos) }
	var common [driftRowLimit + 1][driftRowLimit + 1]uint8
	for i := len(before) - 1; i >= 0; i-- {
		for j := len(after) - 1; j >= 0; j-- {
			if equal(before[i], after[j]) {
				common[i][j] = 1 + common[i+1][j+1]
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	rows := make([]driftRow, 0, len(before)+len(after))
	for i, j := 0, 0; i < len(before) || j < len(after); {
		switch {
		case i < len(before) && j < len(after) && equal(before[i], after[j]):
			rows = append(rows, driftRow{Old: before[i].pos, New: after[j].pos, Text: truncateRunes(after[j].text, driftLineLimit)})
			i++
			j++
		//nolint:gosec // G602: both input lengths are capped at driftRowLimit, and common includes the extra row and column.
		case i < len(before) && (j == len(after) || common[i+1][j] >= common[i][j+1]):
			rows = append(rows, driftRow{
				Old: before[i].pos, offset: before[i].offset, Text: truncateRunes(before[i].text, driftLineLimit), Kind: "removed",
			})
			i++
		default:
			rows = append(rows, driftRow{
				New: after[j].pos, offset: after[j].offset, Text: truncateRunes(after[j].text, driftLineLimit), Kind: "added",
			})
			j++
		}
	}
	// The ends of a window are capture boundaries. When the boundaries differ,
	// keep edits between shared lines and leave out unmatched edge fragments.
	first, last := 0, len(rows)
	if before[0].pos != after[0].pos {
		for first < last && rows[first].Kind != "" {
			first++
		}
	}
	if before[len(before)-1].pos != after[len(after)-1].pos {
		for last > first && rows[last-1].Kind != "" {
			last--
		}
	}
	return rows[first:last]
}

// Keep both line numbers for source edits. Binary rows already align by
// offset, so a single address suffices, as on the Evidence tab.
func driftWindow(rows []driftRow, filename string, binary bool) fileWindow {
	block := contextBlock{Hex: binary, Diff: true}
	var first, last string
	for i := range rows {
		change := &rows[i]
		row := contextRow{Drift: change, Loc: cmp.Or(change.NewLine(), change.OldLine())}
		if binary {
			row.Loc = "0x" + strconv.FormatInt(cmp.Or(change.New, change.Old), 16)
			row.Segs, row.ASCII = renderHexCells([]byte(change.Text), nil)
		} else {
			row.Segs = highlightedSegs(change.Text, nil, filename)
		}
		if change.Kind != "removed" {
			first, last = cmp.Or(first, row.Loc), row.Loc
		}
		block.Rows = append(block.Rows, row)
	}
	if first == "" {
		first, last = block.Rows[0].Loc, block.Rows[len(rows)-1].Loc
	}
	return fileWindow{Range: locationRange(first, last, binary), Blocks: []contextBlock{foldContext(block)}}
}

func (row driftRow) OldLine() string {
	if row.Kind == "added" {
		return ""
	}
	return strconv.FormatInt(row.Old, 10)
}

func (row driftRow) NewLine() string {
	if row.Kind == "removed" {
		return ""
	}
	return strconv.FormatInt(row.New, 10)
}
