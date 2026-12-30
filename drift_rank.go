package main

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Scan's crates/drift/src/llm.rs ranks the full patch. Prism has only the
// recorded windows. Use the same priorities within that evidence, and
// Evidence's ranking for matches inside a window.
func driftPathWeight(name string) int {
	name = strings.ToLower(name)
	base := extractBasename(name)
	switch base {
	case "preinst", "postinst", "prerm", "postrm", "rules", "setup.py", "package.json", "build.rs", "makefile", "configure", "install.sh":
		return 3
	case "copyright", "md5sums", "license", "authors":
		return 1
	}
	switch path.Ext(base) {
	case ".service", ".timer", ".cron", ".m4", ".gyp":
		return 3
	case ".md", ".txt", ".rst", ".po", ".pot", ".html", ".css", ".svg", ".lock", ".map", ".1", ".5", ".8":
		return 1
	}
	if strings.Contains(name, "/cron.") {
		return 3
	}
	if strings.Contains(name, "/test") {
		return 1
	}
	return 2
}

// Prioritize a new destination over other additions, then deletions. A
// destination seen anywhere in the captured baseline is already known.
var driftHost = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)

// Scan selects printable strings at gained binary spans. Prefer windows
// containing such bytes over opaque header changes when both are captured.
var driftPrintable = regexp.MustCompile(`[[:print:]]{8}`)

func driftHosts(text string) []string {
	var hosts []string
	for _, m := range driftHost.FindAllStringSubmatch(text, -1) {
		if strings.Contains(m[1], ".") {
			hosts = append(hosts, strings.ToLower(m[1]))
		}
	}
	return hosts
}

// Keep in sync with gained_flows in scan/crates/drift/src/patch.rs.
func driftFlow(id string) bool {
	for _, prefix := range []string{
		"micro-behaviors/communications/http/request/credential-body-flow",
		"micro-behaviors/communications/http/request/header-body-flow",
		"micro-behaviors/process/deploy/interpreter-stdin/network",
	} {
		if rest, ok := strings.CutPrefix(id, prefix); ok && (strings.HasPrefix(rest, "::") || strings.HasPrefix(rest, "/")) {
			return true
		}
	}
	return false
}

type driftHunk struct {
	rows              []driftRow
	title             ctxNoteRef
	flow              bool
	focus, tier, size int
	gain              float64
}

func rankDriftHunk(rows []driftRow, file *cleaveFile, findings map[string]*finding, gained, known map[string]bool, ranker traitRanker) driftHunk {
	h := driftHunk{rows: rows}
	var added []contextWindow
	for _, row := range rows {
		h.size += len(row.Text)
		if row.Kind != "added" {
			continue
		}
		added = append(added, contextWindow{Offset: row.offset, Data: []byte(row.Text)})
		if isBinaryType(file.FileType) {
			if driftPrintable.MatchString(row.Text) {
				h.focus = 1
			}
			continue
		}
		if strings.TrimSpace(row.Text) != "" {
			h.focus = max(h.focus, 1)
		}
		for _, host := range driftHosts(row.Text) {
			if !known[host] {
				h.focus = 2
			}
		}
	}
	// A finding elsewhere in a captured window doesn't explain this edit.
	lw := labeledWindow{Notes: windowNotes(added, findings), Bytes: h.size}
	for _, note := range lw.Notes {
		if !gained[note.ID] {
			continue
		}
		if driftFlow(note.ID) {
			h.flow = true
		}
		if isBinaryType(file.FileType) {
			h.focus = 2
		}
	}
	h.title = lw.headNote(gained)
	r := newRegion(&lw, file.ID, ranker, gained)
	h.tier, h.gain = r.tier, r.gain(nil)
	return h
}

func compareDriftHunks(a, b driftHunk) int {
	if a.flow != b.flow {
		if a.flow {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(b.focus, a.focus), cmp.Compare(b.tier, a.tier),
		cmp.Compare(b.gain, a.gain), cmp.Compare(a.size, b.size))
}

// As in Scan's gained / worst_first, compare by ID, count a member and
// its archive once, and don't call a move between files a new behavior.
func driftChanges(from, other *cleaveFile) []*finding {
	if from == nil {
		return nil
	}
	seen := make(map[string]bool)
	if other != nil {
		for i := range other.Findings {
			seen[other.Findings[i].ID] = true
		}
	}
	var changes []*finding
	for i := range from.Findings {
		f := &from.Findings[i]
		if f.Crit >= minNotableCrit && !seen[f.ID] && !isOffsetZeroNoise(f) {
			changes = append(changes, f)
		}
	}
	return changes
}

func compareDriftFindings(a, b *finding) int {
	return cmp.Or(cmp.Compare(b.Crit, a.Crit), cmp.Compare(b.Conf, a.Conf), strings.Compare(a.ID, b.ID))
}

// Archive-level traits can cite a decoded member with no risk score of
// its own. Fetch that member before spending the budget on unrelated files.
func prioritizeDriftSources(pairs []driftPair, before, after []cleaveFile, differentTraits bool) {
	if len(before) == 0 || len(after) == 0 {
		return
	}
	sources := func(from, other *cleaveFile) map[int]int {
		out := make(map[int]int)
		for _, f := range driftChanges(from, other) {
			for _, src := range f.From {
				out[src.File] = max(out[src.File], f.Crit)
			}
		}
		return out
	}
	// With different rules only the new file's identity is comparable.
	// A citation still helps pick which new members to hydrate.
	var old, current map[int]int
	if differentTraits {
		current = sources(&after[0], nil)
	} else {
		old, current = sources(&before[0], &after[0]), sources(&after[0], &before[0])
	}
	priority := func(p driftPair) int {
		if p.name == "" {
			return 6
		}
		var score int
		if p.new != nil && (!differentTraits || p.addedFile()) {
			score = current[p.new.ID]
		}
		if p.old != nil {
			score = max(score, old[p.old.ID])
		}
		return score
	}
	slices.SortStableFunc(pairs, func(a, b driftPair) int {
		return cmp.Compare(priority(b), priority(a))
	})
}

func driftTraits(pairs []driftPair) {
	added, removed := make(map[string]bool), make(map[string]bool)
	for i := range pairs {
		p := &pairs[i]
		p.gained, p.lost = driftChanges(p.new, p.old), driftChanges(p.old, p.new)
		for _, f := range p.gained {
			added[f.ID] = true
		}
		for _, f := range p.lost {
			removed[f.ID] = true
		}
	}
	for i := range pairs {
		p := &pairs[i]
		p.gained = slices.DeleteFunc(p.gained, func(f *finding) bool { return removed[f.ID] })
		p.lost = slices.DeleteFunc(p.lost, func(f *finding) bool { return added[f.ID] })
		slices.SortFunc(p.gained, compareDriftFindings)
	}
}

// Within a severity tier, the best hunk's focus precedes confidence
// (the criticality multiplier is constant within a tier), then file kind.
func compareDriftPairs(a, b driftPair) int {
	score := func(p driftPair) (crit, focus int, conf float64) {
		if len(p.gained) != 0 {
			crit, conf = p.gained[0].Crit, p.gained[0].Conf
		}
		if len(p.hunks) != 0 {
			focus = p.hunks[0].focus
		} else if p.old == nil || p.new == nil {
			focus = -1
		}
		return crit, focus, conf
	}
	ac, af, aw := score(a)
	bc, bf, bw := score(b)
	return cmp.Or(cmp.Compare(bc, ac), cmp.Compare(bf, af), cmp.Compare(bw, aw),
		cmp.Compare(b.weight, a.weight), strings.Compare(a.name, b.name))
}
