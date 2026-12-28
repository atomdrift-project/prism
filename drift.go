package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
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
	Class   string `json:"-"`
	Reason  string `json:"reason"`
	Risk    *int   `json:"risk"`
	Ruleset string `json:"-"`
}

type driftRecord struct {
	Baseline  string
	Ruleset   string
	Heuristic driftOpinion
	LLM       driftOpinion
}

// driftMarks keeps only the hostile calls for a file in the weekly snapshot.
type driftMarks struct {
	Heuristic bool
	LLM       bool
}

func hostileDrift(sha string, opinions map[string]store.Opinion) driftMarks {
	d := recordedDrift(opinions)
	if d == nil || d.Baseline == sha {
		return driftMarks{}
	}
	return driftMarks{Heuristic: d.Heuristic.Class == "hostile", LLM: d.LLM.Class == "hostile"}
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
	rules, llm := read("drift_heuristic"), read("drift_llm")
	comparison := rules
	if comparison.Base == "" {
		comparison = llm
	}
	if comparison.Base == "" {
		return nil
	}
	if llm.Base != comparison.Base || llm.Ruleset != comparison.Ruleset {
		llm = driftOpinion{}
	}
	return &driftRecord{Baseline: comparison.Base, Ruleset: comparison.Ruleset, Heuristic: rules, LLM: llm}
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

	BaselineLabel   string
	CurrentLabel    string
	Status          string
	FileViews       []fileView
	DifferentTraits bool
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
}

// loadDrift reads a baseline only on the Drift tab. The matching archive
// members are fetched in one batch per release, under the evidence size cap.
func loadDrift(ctx context.Context, current *storedResult) *driftView {
	view := &driftView{driftRecord: current.Drift, BaselineLabel: current.Drift.Baseline[:12], CurrentLabel: current.Version}
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	base, err := loadParentSample(ctx, current.Drift.Baseline)
	if err != nil {
		view.Status = "Baseline unavailable."
		return view
	}
	if base.Version != "" {
		view.BaselineLabel = base.Version
	} else if base.Filename != "" {
		view.BaselineLabel = base.Filename
	}
	view.DifferentTraits = base.TraitsVersion != "" && current.TraitsVersion != "" && base.TraitsVersion != current.TraitsVersion
	baselineFiles, currentFiles := driftFiles(&base), driftFiles(current)
	pairs := changedDriftFiles(baselineFiles, currentFiles, base.Version, current.Version)
	// The parent is already present. Use Evidence's member budget for
	// deferred reports, then rank the actual changes before the display cap.
	baseDeferred, currentDeferred := membersDeferred(base.RawLitmus), membersDeferred(current.RawLitmus)
	if baseDeferred || currentDeferred {
		if !view.DifferentTraits {
			prioritizeDriftSources(pairs, baselineFiles, currentFiles)
		}
		limit := maxMemberFetch
		if len(pairs) > 0 && pairs[0].name == "" {
			limit++
		}
		pairs = pairs[:min(len(pairs), limit)]
	}

	if st := hopperStore.Load(); st != nil {
		for _, side := range []struct {
			result        *storedResult
			old, deferred bool
		}{{&base, true, baseDeferred}, {current, false, currentDeferred}} {
			if !side.deferred {
				continue
			}
			var wanted []string
			for _, pair := range pairs {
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
			files := driftFiles(&loaded)
			if side.old {
				baselineFiles = files
			} else {
				currentFiles = files
			}
		}
	}

	oldPaths, newPaths := driftPaths(baselineFiles, base.Version), driftPaths(currentFiles, current.Version)
	for i := range pairs {
		p := &pairs[i]
		p.old, p.new = oldPaths[p.name], newPaths[p.name]
		p.name = cmp.Or(p.name, current.Filename)
	}
	view.compare(pairs)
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
		slices.SortStableFunc(pairs, compareDriftPairs)
		pairs = pairs[:maxMemberFetch+1]
	}
	var files []cleaveFile
	for _, p := range pairs {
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
	v.FileViews = driftProofs(pairs)
	if len(v.FileViews) > 0 {
		return
	}
	// Even when no trait has a location, two overlapping captures can
	// demonstrate a literal edit. Don't attach a finding to it by proximity.
	left := maxEvidenceBlocks
	for i := range pairs {
		p := &pairs[i]
		if len(p.hunks) > 0 && left > 0 {
			count := min(left, driftRegionLimit, len(p.hunks))
			v.FileViews = append(v.FileViews, p.fileView(count))
			left -= count
		}
	}
	if len(v.FileViews) == 0 && v.Status == "" {
		v.Status = "No recorded context for these changes."
	}
}

func (p *driftPair) fileView(count int) fileView {
	view := fileView{Path: p.name, Filename: extractBasename(p.name)}
	// Unlabelled edits in one file share its heading. A single range
	// would imply we had also compared the gaps between blocks.
	var w fileWindow
	for _, h := range p.hunks[:count] {
		block := driftWindow(h.rows, view.Filename, isBinaryType(p.new.FileType))
		if count == 1 {
			w.Range = block.Range
		}
		w.Blocks = append(w.Blocks, block.Blocks...)
	}
	view.Windows = []fileWindow{w}
	return view
}

func driftFiles(result *storedResult) []cleaveFile {
	var envelope struct {
		Raw struct {
			Files []cleaveFile `json:"files"`
		} `json:"raw"`
	}
	if json.Unmarshal([]byte(result.RawLitmus), &envelope) != nil {
		return nil
	}
	return envelope.Raw.Files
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
			root, parts, hasWrapper := strings.Cut(name, "/")
			if hasWrapper && version != "" && (strings.HasSuffix(root, "-"+version) || strings.HasSuffix(root, "@"+version)) {
				name = root[:len(root)-len(version)] + "/" + parts
			}
		}
		paths[name] = file
	}
	return paths
}

func changedDriftFiles(baselineFiles, currentFiles []cleaveFile, oldVersion, newVersion string) []driftPair {
	before, after := driftPaths(baselineFiles, oldVersion), driftPaths(currentFiles, newVersion)
	var pairs []driftPair
	for name, file := range after {
		if prev := before[name]; prev == nil || prev.SHA256 != file.SHA256 {
			pairs = append(pairs, driftPair{name: name, old: prev, new: file})
		}
	}
	for name, file := range before {
		if after[name] == nil {
			pairs = append(pairs, driftPair{name: name, old: file})
		}
	}
	for i := range pairs {
		p := &pairs[i]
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
