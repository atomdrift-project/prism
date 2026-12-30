package main

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
)

// A signed heading describes a change in the findings. Signs in the gutter
// are reserved for edits we can compare against the other scan.
type driftMatch struct {
	pair *driftPair
	file *cleaveFile
	f    *finding
	kind string
}

func driftProofs(pairs []driftPair) (views []fileView, shown map[*driftHunk]int) {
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
		add(p, p.new, p.gained, "added")
		add(p, p.old, p.lost, "removed")
	}
	slices.SortStableFunc(candidates, func(a, b driftMatch) int {
		return cmp.Or(strings.Compare(a.kind, b.kind), compareDriftFindings(a.f, b.f))
	})

	seen := make(map[string]bool)
	shown = make(map[*driftHunk]int)
	for _, m := range candidates {
		if seen[m.f.ID] {
			continue
		}
		h := m.hunk()
		if i, ok := shown[h]; ok {
			// A replacement can remove one trait and add another.
			w := &views[i].Windows[0]
			if len(w.Changes) < driftDetailLimit {
				w.Changes = append(w.Changes, m.heading())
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
		w.Changes = []driftHeading{m.heading()}
		views = append(views, fileView{Path: m.pair.name, Filename: name, Windows: []fileWindow{w}})
		seen[m.f.ID] = true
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
				// Isolate this occurrence so another span of the same trait
				// can't displace it on a clipped line.
				f := *m.f
				f.Spans = [][2]int64{sp}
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
