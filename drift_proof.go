package main

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
)

// A signed heading describes a change in the findings. Gutter signs mark
// observed edits or excerpts from a file known to be added or removed.
type driftMatch struct {
	pair *driftPair
	file *cleaveFile
	f    *finding
	kind string
}

func driftCandidates(pairs []driftPair) []driftMatch {
	var candidates []driftMatch
	add := func(p *driftPair, file *cleaveFile, changes []*finding, kind string) {
		if file == nil || len(file.Ctx) == 0 || len(changes) == 0 {
			return
		}
		native := nativeFindings(file)
		for _, f := range changes {
			if native[f.ID] == f && len(f.Spans) > 0 {
				candidates = append(candidates, driftMatch{p, file, f, kind})
			}
		}
	}
	for i := range pairs {
		p := &pairs[i]
		// File identity comes from the archive index. Even when the scans
		// used different rules (or a trait moved), the new file's own
		// recorded matches are evidence. They need not be package gains.
		if p.addedFile() {
			add(p, p.new, driftChanges(p.new, nil), "added")
			continue
		}
		add(p, p.new, p.gained, "added")
		add(p, p.old, p.lost, "removed")
	}
	slices.SortStableFunc(candidates, func(a, b driftMatch) int {
		return cmp.Or(strings.Compare(a.kind, b.kind), compareDriftFindings(a.f, b.f))
	})

	return candidates
}

func (p *driftPair) addedFile() bool {
	return p.old == nil && p.new != nil && !p.auxiliary
}

func driftFileRange(label string, size int64, block contextBlock) string {
	if size > 0 {
		label += " · " + commaInt(size) + " B"
	}
	return label + " · " + windowRange(block)
}

func driftProofs(pairs []driftPair) (views []fileView, shown map[*driftHunk]int) {
	seen := make(map[string]bool)
	covered := make(map[*driftPair]bool)
	shown = make(map[*driftHunk]int)
	// Keep room for an actual edit when there are many new files.
	hasEdits := slices.ContainsFunc(pairs, func(p driftPair) bool { return len(p.hunks) > 0 })
	for _, m := range driftCandidates(pairs) {
		addition := m.pair.addedFile()
		if addition {
			if covered[m.pair] || (hasEdits && len(shown) == 0 && len(views) >= maxEvidenceBlocks-1) {
				continue
			}
		} else if seen[m.f.ID] {
			continue
		}
		h := m.hunk()
		if i, ok := shown[h]; ok {
			// A replacement can remove one trait and add another.
			w := &views[i].Windows[0]
			if len(w.DriftFindings) < driftDetailLimit {
				w.DriftFindings = append(w.DriftFindings, m.heading())
			}
			seen[m.f.ID] = true
			continue
		}
		if len(views) == maxEvidenceBlocks {
			continue
		}
		name := extractBasename(m.pair.name)
		lexerName := name
		if strings.HasPrefix(name, "##javascript@") {
			lexerName = "embedded.js"
			name = "JavaScript · " + strings.TrimPrefix(name, "##javascript@")
		}
		var w fileWindow
		if h != nil {
			shown[h] = len(views)
			w = driftWindow(h.rows, lexerName, isBinaryType(m.file.FileType))
		} else {
			// One scan may have captured this match without a comparable
			// window on the other side. Show only the actual Evidence match.
			block, ok := m.context(lexerName)
			if !ok {
				continue
			}
			side := "After"
			if m.kind == "removed" {
				side = "Before"
			}
			w = fileWindow{Range: side + " · " + windowRange(block), Blocks: []contextBlock{block}}
		}
		if addition {
			covered[m.pair] = true
			w.FileChange = "added"
			w.Range = driftFileRange("Added", m.file.Size, w.Blocks[0])
		} else if m.pair.new == nil && !m.pair.auxiliary {
			w.FileChange = "removed"
			w.Range = driftFileRange("Removed", m.file.Size, w.Blocks[0])
		}
		heading := m.heading()
		if addition && (seen[m.f.ID] || !slices.Contains(m.pair.gained, m.f)) {
			heading.Kind = ""
		} else {
			seen[m.f.ID] = true
		}
		w.DriftFindings = []driftHeading{heading}
		views = append(views, fileView{Path: m.pair.name, Filename: name, Windows: []fileWindow{w}})
	}
	return views, shown
}

type driftHeading struct {
	Kind, Crit, Desc, ID string
}

func (m driftMatch) heading() driftHeading {
	return driftHeading{m.kind, critIntToString(m.f.Crit), cmp.Or(m.f.Desc, traitChipID(m.f.ID)), m.f.ID}
}

func (m driftMatch) hunk() *driftHunk {
	for i := range m.pair.hunks {
		h := &m.pair.hunks[i]
		for _, row := range h.rows {
			if row.Kind != m.kind {
				continue
			}
			for _, sp := range m.f.Spans {
				if sp[1] > 0 && sp[0] >= row.offset && sp[0]-row.offset < int64(len(row.Text)) {
					return h
				}
			}
		}
	}
	return nil
}

func (m driftMatch) context(name string) (contextBlock, bool) {
	for _, sp := range m.f.Spans {
		if sp[1] <= 0 {
			continue
		}
		for _, group := range groupCtxWindows(m.file.Ctx, m.file.FileType) {
			for i := range group {
				win := &group[i]
				start := sp[0] - win.byteBase()
				if start < 0 || start >= int64(len(win.Data)) {
					continue
				}
				windows := group[max(0, i-contextKeep):min(len(group), i+contextKeep+1)]
				if !win.isSourceLine() {
					windows = []contextWindow{driftExcerpt(*win, int(start), isBinaryType(m.file.FileType))}
				}
				// Highlight all nearby legs of a new file's finding. For a
				// changed file isolate the occurrence supporting this edit.
				f := *m.f
				if !m.pair.addedFile() {
					f.Spans = [][2]int64{sp}
				}
				block, ok := renderWindow(windows, f.ID, name, m.file.FileType, m.file.Size, map[string]*finding{f.ID: &f}, nil)
				if ok && slices.ContainsFunc(block.Rows, func(row contextRow) bool { return row.Crit != "" && !row.Cont }) {
					return foldContext(block), true
				}
			}
		}
	}
	return contextBlock{}, false
}

// Center a large captured chunk on the match before the renderer's row cap.
func driftExcerpt(w contextWindow, at int, binary bool) contextWindow {
	if binary {
		base := (at / hexStride) * hexStride
		start := max(0, base-contextKeepHex*hexStride)
		w.Data = w.Data[start:min(len(w.Data), base+(contextKeepHex+1)*hexStride)]
		w.Offset += int64(start)
		return w
	}
	start, end := at, at
	for range contextKeep + 1 {
		start = bytes.LastIndexByte(w.Data[:start], '\n')
		if start < 0 {
			break
		}
	}
	start++
	for range contextKeep + 1 {
		n := bytes.IndexByte(w.Data[end:], '\n')
		if n < 0 {
			end = len(w.Data)
			break
		}
		end += n + 1
	}
	if w.Line != nil {
		w.Line = new(*w.Line + int64(bytes.Count(w.Data[:start], []byte{'\n'})))
	}
	if start > 0 {
		w.Col = new(int64(1))
	}
	w.Offset += int64(start)
	w.Data = w.Data[start:end]
	return w
}

// After ranked evidence and paired edits, use spare space for short
// previews of new source files even if the scan found no notable spans.
// Only show stored text. Binary, container and documentation entries
// without a matched finding stay in the file inventory.
func addedPreviews(pairs []driftPair, views []fileView, limit int) []fileView {
	if limit <= 0 {
		return nil
	}
	covered := make(map[string]bool)
	for i := range views {
		covered[views[i].Path] = true
	}
	var out []fileView
	for i := range pairs {
		p := &pairs[i]
		if !p.addedFile() || covered[p.name] || driftPathWeight(p.name) < 2 || p.new.Container || isBinaryType(p.new.FileType) {
			continue
		}
		f := p.new
		for _, group := range groupCtxWindows(f.Ctx, f.FileType) {
			if !group[0].isTextChunk() && !group[0].isSourceLine() {
				continue
			}
			name := extractBasename(p.name)
			block, ok := renderWindow(group, "", name, f.FileType, f.Size, nil, nil)
			if !ok || len(block.Rows) == 0 {
				continue
			}
			w := fileWindow{FileChange: "added", Range: driftFileRange("Added", f.Size, block), Blocks: []contextBlock{foldContext(block)}}
			out = append(out, fileView{Path: p.name, Filename: name, Windows: []fileWindow{w}})
			if len(out) == limit {
				return out
			}
			break
		}
	}
	return out
}
