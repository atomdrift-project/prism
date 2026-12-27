package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/atomdrift-project/hopper/store"
)

const (
	driftFileLimit   = 8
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

type driftView struct {
	*driftRecord

	BaselineLabel   string
	Status          string
	Files           []driftFile
	DifferentTraits bool
	Omitted         int
}

type driftFile struct {
	Name    string
	State   string
	Regions [][]driftRow
	Gained  []string
	Lost    []string
}

type driftRow struct {
	Text     string
	Kind     string
	Marker   string
	Old, New int64
}

type driftPair struct {
	old, new *cleaveFile
	name     string
}

// loadDrift reads a baseline only on the Drift tab. The matching archive
// members are fetched in one batch per release, under the evidence size cap.
func loadDrift(ctx context.Context, current *storedResult) *driftView {
	view := &driftView{driftRecord: current.Drift, BaselineLabel: current.Drift.Baseline[:12]}
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	base, err := loadParentSample(ctx, current.Drift.Baseline)
	if err != nil {
		view.Status = "The baseline's scan is unavailable."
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
	if len(pairs) > driftFileLimit {
		view.Omitted = len(pairs) - driftFileLimit
		pairs = pairs[:driftFileLimit]
	}

	if st := hopperStore.Load(); st != nil {
		for _, side := range []struct {
			result *storedResult
			old    bool
		}{{&base, true}, {current, false}} {
			if !membersDeferred(side.result.RawLitmus) {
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
			if err == nil {
				loaded := storedResult{RawLitmus: envelope}
				files := driftFiles(&loaded)
				if side.old {
					baselineFiles = files
				} else {
					currentFiles = files
				}
			}
		}
	}

	oldPaths, newPaths := driftPaths(baselineFiles, base.Version), driftPaths(currentFiles, current.Version)
	for _, pair := range pairs {
		file := driftFile{Name: pair.name}
		if file.Name == "" {
			file.Name = current.Filename
		}
		before, after := oldPaths[pair.name], newPaths[pair.name]
		switch {
		case before == nil:
			file.State = "Recorded in the newer release"
		case after == nil:
			file.State = "Recorded in the baseline"
		default:
			file.Regions = diffDriftContexts(before, after)
			if !view.DifferentTraits {
				file.Gained = driftFindings(after, before)
				file.Lost = driftFindings(before, after)
			}
			if len(file.Regions) == 0 {
				file.State = "No changed lines in overlapping recorded contexts"
			}
		}
		view.Files = append(view.Files, file)
	}
	if len(view.Files) == 0 {
		view.Status = "The stored reports show no changed files."
	}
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
	slices.SortFunc(pairs, func(a, b driftPair) int {
		// Comparable members come first, with the root before other pairs.
		amissing, bmissing := a.old == nil || a.new == nil, b.old == nil || b.new == nil
		if amissing != bmissing {
			if amissing {
				return 1
			}
			return -1
		}
		return strings.Compare(a.name, b.name)
	})
	return pairs
}

func driftFindings(current, baseline *cleaveFile) []string {
	seen := make(map[string]bool, len(baseline.Findings))
	for i := range baseline.Findings {
		seen[baseline.Findings[i].ID] = true
	}
	var names []string
	for i := range current.Findings {
		finding := &current.Findings[i]
		if finding.Crit >= minFileCrit && !seen[finding.ID] {
			seen[finding.ID] = true
			names = append(names, finding.ID)
		}
	}
	slices.Sort(names)
	return names[:min(len(names), 6)]
}

type driftLine struct {
	text string
	pos  int64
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
					lines = append(lines, driftLine{pos: win.byteBase() + int64(i), text: hex.EncodeToString(data[i:min(i+hexStride, len(data))])})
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
			for row := range bytes.SplitSeq(win.Data, []byte{'\n'}) {
				if len(lines) == driftRowLimit {
					break
				}
				lines = append(lines, driftLine{pos: n, text: string(row)})
				n++
			}
			if len(win.Data) > 0 && win.Data[len(win.Data)-1] == '\n' && len(lines) > 0 && lines[len(lines)-1].text == "" {
				lines = lines[:len(lines)-1]
			}
		}
		if len(lines) != 0 {
			regions = append(regions, lines)
		}
		if len(regions) == driftRegionLimit*2 {
			break
		}
	}
	return regions
}

func diffDriftContexts(old, current *cleaveFile) [][]driftRow {
	if isBinaryType(old.FileType) != isBinaryType(current.FileType) {
		return nil
	}
	before, after := driftRegions(old), driftRegions(current)
	var regions [][]driftRow
	for _, right := range after {
		for _, left := range before {
			if left[0].pos > right[len(right)-1].pos || right[0].pos > left[len(left)-1].pos {
				continue
			}
			binary := isBinaryType(old.FileType)
			if binary {
				start := max(left[0].pos, right[0].pos)
				end := min(left[len(left)-1].pos, right[len(right)-1].pos)
				left, right = withinDriftRange(left, start, end), withinDriftRange(right, start, end)
			}
			rows := diffDriftLines(left, right, binary)
			if slices.ContainsFunc(rows, func(row driftRow) bool { return row.Kind != "" }) {
				regions = append(regions, rows)
				if len(regions) == driftRegionLimit {
					return regions
				}
			}
			break
		}
	}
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
			rows = append(rows, driftRow{Old: before[i].pos, Text: truncateRunes(before[i].text, driftLineLimit), Kind: "removed", Marker: "−"})
			i++
		default:
			rows = append(rows, driftRow{New: after[j].pos, Text: truncateRunes(after[j].text, driftLineLimit), Kind: "added", Marker: "+"})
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
