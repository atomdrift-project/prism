package main

import (
	"cmp"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const driftDetailLimit = 10

func (v *driftView) Limits() string {
	var notes []string
	if !v.hasEvidence() {
		return ""
	}
	if len(v.FileViews) == 0 && v.Changed > 0 {
		notes = append(notes, "No source diff")
	}
	if v.Incomplete {
		notes = append(notes, "Incomplete index (recorded paths only)")
	} else if v.Partial {
		notes = append(notes, "Partial coverage")
	}
	return strings.Join(notes, " · ")
}

type driftFileLink struct {
	Path, Anchor, State, Size string
	Added, Removed            int
}

func signedBytes(n int64) string {
	if n > 0 {
		return "+" + commaInt(n) + " B"
	}
	return strings.Replace(commaInt(n), "-", "−", 1) + " B"
}

// The context is a selection of recorded edits. Compare displayed bytes
// with the file delta only for a single region of paired text lines.
type driftRegion struct {
	*fileView

	Excerpt        string
	Added, Removed int
}

func (r *driftRegion) describe(link *driftFileLink, literals *driftSample) {
	var bytes int64
	for _, w := range r.Windows {
		for _, block := range w.Blocks {
			for j := range block.Rows {
				d := block.Rows[j].Drift
				if d == nil {
					continue
				}
				switch d.Kind {
				case "added":
					r.Added++
					bytes += int64(len(d.Text))
				case "removed":
					r.Removed++
					bytes -= int64(len(d.Text))
				default:
					continue
				}
			}
			if block.Diff && !block.Hex {
				literals.compare(*link, quotedStrings(block, "removed"), quotedStrings(block, "added"))
			}
		}
	}
	if r.Added+r.Removed == 0 {
		return
	}
	link.Added += r.Added
	link.Removed += r.Removed
	r.Excerpt = "Partial diff"
	if r.Added == r.Removed && len(r.Windows) == 1 && len(r.Windows[0].Blocks) == 1 && !r.Windows[0].Blocks[0].Hex {
		r.Excerpt += " · Shown edit " + signedBytes(bytes)
	}
}

type driftFileGroup struct {
	Prefix, State string
	Files         []driftFileLink
}

// Factor out shared directories within each run of the same file status.
// Don't clean the original paths or reorder the ranked files.
func (v *driftView) FileGroups() []driftFileGroup {
	var groups []driftFileGroup
	// Files with recorded regions already have a path and edit counts.
	files := slices.DeleteFunc(slices.Clone(v.Files), func(f driftFileLink) bool { return f.Anchor != "" })
	for len(files) > 0 {
		n := 1
		for n < len(files) && files[n].State == files[0].State {
			n++
		}
		group := driftFileGroup{Files: slices.Clone(files[:n])}
		if n > 1 {
			prefix := files[0].Path
			for _, file := range files[1:n] {
				i := 0
				for i < len(prefix) && i < len(file.Path) && file.Path[i] == prefix[i] {
					i++
				}
				prefix = prefix[:i]
			}
			group.Prefix = prefix[:strings.LastIndexByte(prefix, '/')+1]
			if group.Prefix != "" {
				group.State = files[0].State
				for i := range group.Files {
					f := &group.Files[i]
					f.Path = strings.TrimPrefix(f.Path, group.Prefix)
					f.State = ""
				}
			}
		}
		groups = append(groups, group)
		files = files[n:]
	}
	return groups
}

type driftExample struct {
	Value, Path, Anchor, Kind string
}

type driftSample struct {
	ID, Title      string
	Rows           []driftExample
	Added, Removed int
}

func (s *driftSample) Count() int { return s.Added + s.Removed }

// Use signed rows only for a two-sided diff. The file counts
// describe the displayed windows, never the unseen rest of a member.
func (v *driftView) describe(pairs []driftPair) {
	imports := driftSample{ID: "drift-imports", Title: "Imported symbols"}
	exports := driftSample{ID: "drift-exports", Title: "Exported symbols"}
	literals := driftSample{ID: "drift-strings", Title: "Strings in recorded edits"}
	index := make(map[string]int)
	for i := range v.FileViews {
		file := &v.FileViews[i]
		n, ok := index[file.Path]
		if !ok {
			n = len(v.Files)
			index[file.Path] = n
			v.Files = append(v.Files, driftFileLink{Path: file.Path, Anchor: "drift-file-" + strconv.Itoa(i)})
		}
		file.Anchor = "drift-file-" + strconv.Itoa(i)
		region := driftRegion{fileView: file}
		region.describe(&v.Files[n], &literals)
		v.Regions = append(v.Regions, region)
	}
	for i := range pairs {
		p := &pairs[i]
		link := driftFileLink{Path: p.name}
		if n, ok := index[p.name]; ok {
			link = v.Files[n]
		} else if len(v.Files) < driftDetailLimit && !p.auxiliary {
			switch {
			case p.old == nil:
				link.State = "Added"
				if p.new.Size > 0 {
					link.Size = commaInt(p.new.Size) + " B"
				}
			case p.new == nil:
				link.State = "Removed"
				if p.old.Size > 0 {
					link.Size = commaInt(p.old.Size) + " B"
				}
			default:
				link.State = "Changed"
			}
			v.Files = append(v.Files, link)
		}
		// An added or deleted file can introduce or drop symbols even
		// though there are no paired measurements for that path.
		var empty cleaveFile
		old, now := cmp.Or(p.old, &empty), cmp.Or(p.new, &empty)
		imports.compare(link, old.Imports, now.Imports)
		exports.compare(link, exportNames(old), exportNames(now))
		if p.old != nil && p.new != nil {
			if link.Anchor != "" && p.old.Size > 0 && p.new.Size > 0 {
				for j := range v.Regions {
					region := &v.Regions[j]
					if region.Path == link.Path && region.Excerpt != "" {
						region.Excerpt += " · File total " + signedBytes(p.new.Size-p.old.Size)
						break
					}
				}
			}
			v.addMetrics(link, p.old, p.new)
		}
	}
	// A manifest edit that just echoes the two release labels is already
	// visible in the source diff and the history.
	if literals.Count() == 2 && len(literals.Rows) == 2 && literals.Rows[0].Value == v.CurrentLabel && literals.Rows[1].Value == v.BaselineLabel {
		literals.Rows = nil
	}
	for _, s := range []driftSample{imports, exports, literals} {
		if len(s.Rows) > 0 {
			v.Samples = append(v.Samples, s)
		}
	}
}

func exportNames(f *cleaveFile) []string {
	names := make([]string, 0, len(f.Exports))
	for _, e := range f.Exports {
		names = append(names, cmp.Or(e.Symbol, e.Name))
	}
	return names
}

// Compact v8 has no full string inventory. Only quote complete literals
// present on the signed source lines of a recorded edit.
var driftQuoted = regexp.MustCompile(`"((?:[^"\\]|\\.)+)"|'((?:[^'\\]|\\.)+)'`)

func quotedStrings(block contextBlock, kind string) []string {
	var values []string
	for j := range block.Rows {
		row := &block.Rows[j]
		if row.Drift == nil || row.Drift.Kind != kind {
			continue
		}
		for _, match := range driftQuoted.FindAllStringSubmatch(row.Drift.Text, -1) {
			values = append(values, cmp.Or(match[1], match[2]))
		}
	}
	return values
}

func (s *driftSample) compare(file driftFileLink, before, after []string) {
	if len(before)+len(after) == 0 {
		return
	}
	seen := make(map[string]uint8, len(before)+len(after))
	for _, v := range before {
		seen[v] |= 1
	}
	for _, v := range after {
		seen[v] |= 2
	}
	for _, side := range []struct {
		kind   string
		values []string
		bit    uint8
	}{{"added", after, 2}, {"removed", before, 1}} {
		for _, v := range side.values {
			if v == "" || seen[v] != side.bit {
				continue
			}
			delete(seen, v)
			if side.bit == 2 {
				s.Added++
			} else {
				s.Removed++
			}
			if len(s.Rows) < driftDetailLimit {
				s.Rows = append(s.Rows, driftExample{truncateRunes(v, 160), file.Path, file.Anchor, side.kind})
			}
		}
	}
}

type driftMetric struct {
	Key, Path, Anchor   string
	Before, After, rank float64
	Copies              int
}

type driftMetricGroup struct {
	Path, Anchor string
	Rows         []driftMetricRow
}

type driftMetricRow struct {
	*driftMetric

	Related []driftMetric
}

func (m driftMetric) archiveCount() bool {
	return strings.HasPrefix(m.Key, "archive.") && (strings.HasSuffix(m.Key, "_count") || strings.Contains(m.Key, ".method_counts."))
}

// ZIP counts often move together. Keep each label and print the shared
// values once, only when the path and both measurements agree.
func (g *driftMetricGroup) add(m driftMetric) {
	if m.Copies == 1 && m.archiveCount() {
		for i := range g.Rows {
			row := &g.Rows[i]
			if row.archiveCount() && row.Before == m.Before && row.After == m.After {
				row.Related = append(row.Related, m)
				return
			}
		}
	}
	g.Rows = append(g.Rows, driftMetricRow{driftMetric: &m})
}

// Keep the highest-ranked file first. A delta shared by multiple files
// must not inherit the path of the first copy.
func (v *driftView) MetricGroups() []driftMetricGroup {
	var groups []driftMetricGroup
	byPath := make(map[string]int)
	for _, m := range v.Metrics {
		path, anchor := m.Path, m.Anchor
		if m.Copies > 1 {
			path, anchor = "", ""
		}
		i, found := byPath[path]
		if !found {
			i = len(groups)
			byPath[path] = i
			groups = append(groups, driftMetricGroup{Path: path, Anchor: anchor})
		}
		groups[i].add(m)
	}
	return groups
}

func (m driftMetric) Label() string {
	switch m.Key {
	case "archive.script_count":
		return "Scripts"
	case "archive.hidden_file_count":
		return "Hidden files"
	case "archive.file_count":
		return "Files"
	case "archive.member_count":
		return "Archive members"
	case "archive.compression.method_counts.deflate":
		return "Deflated entries"
	case "archive.format.regular_count":
		return "Regular files"
	case "archive.local_header_signature_count":
		return "Local header signatures"
	case "archive.timing.mtime_dominant_count":
		return "Entries with the most common timestamp"
	case "archive.timing.sentinel_mtime_count":
		return "Entries with sentinel timestamps"
	case "text.lines":
		return "Source lines"
	case "file.size":
		return "File size (bytes)"
	case "strings.url_count":
		return "URLs"
	case "ast.call_count":
		return "Function calls"
	case "imports.count":
		return "Imports"
	case "exports.count":
		return "Exports"
	}
	label := strings.ReplaceAll(strings.ReplaceAll(m.Key, ".", " · "), "_", " ")
	if label != "" && label[0] >= 'a' && label[0] <= 'z' {
		return strings.ToUpper(label[:1]) + label[1:]
	}
	return label
}

func (m driftMetric) Change() string {
	if m.Before == 0 {
		return "New"
	}
	arrow := "↑ "
	if m.After < m.Before {
		arrow = "↓ "
	}
	if m.rank < 0.0001 {
		return arrow + "<0.01%"
	}
	value := strconv.FormatFloat(m.rank*100, 'f', 2, 64)
	return arrow + strings.TrimRight(strings.TrimRight(value, "0"), ".") + "%"
}

func (driftMetric) Value(n float64) string {
	if math.Trunc(n) == n && math.Abs(n) < math.MaxInt64 {
		return commaInt(int64(n))
	}
	return strconv.FormatFloat(n, 'g', -1, 64)
}

func driftNumbers(file *cleaveFile) map[string]float64 {
	var root map[string]any
	numbers := make(map[string]float64)
	if json.Unmarshal(file.Metrics, &root) == nil {
		flattenDriftNumbers(numbers, "", root, 0)
	}
	if file.Size > 0 {
		numbers["file.size"] = float64(file.Size)
	}
	return numbers
}

func flattenDriftNumbers(dst map[string]float64, prefix string, fields map[string]any, depth int) {
	for k, value := range fields {
		if k == "" || len(k) > 128 {
			continue
		}
		key := prefix + k
		switch n := value.(type) {
		case float64:
			dst[key] = n
		case map[string]any:
			if depth < 4 {
				flattenDriftNumbers(dst, key+".", n, depth+1)
			}
		default:
			continue
		}
	}
}

// Match Scan's relative ranking and collapse repeated generated-file
// deltas. A missing measurement is not a recorded zero.
func (v *driftView) addMetrics(file driftFileLink, old, current *cleaveFile) {
	before := driftNumbers(old)
	for key, b := range driftNumbers(current) {
		a, ok := before[key]
		if !ok || a == b {
			continue
		}
		rank := 1.0
		if a != 0 {
			rank = math.Abs((b - a) / a)
		}
		if math.IsInf(rank*100, 0) {
			continue
		}
		m := driftMetric{key, file.Path, file.Anchor, a, b, rank, 1}
		i, found := slices.BinarySearchFunc(v.Metrics, m, func(x, y driftMetric) int {
			return cmp.Or(cmp.Compare(y.rank, x.rank), strings.Compare(x.Key, y.Key), cmp.Compare(x.Before, y.Before), cmp.Compare(x.After, y.After))
		})
		if found {
			v.Metrics[i].Copies++
		} else if i < driftDetailLimit {
			v.Metrics = slices.Insert(v.Metrics, i, m)
			v.Metrics = v.Metrics[:min(len(v.Metrics), driftDetailLimit)]
		}
	}
}
