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

// Only classify plain numeric releases. Never infer a patch from a digest,
// a filename, or a distributor's version suffix.
func driftRelease(before, after string) string {
	if before == "" || after == "" {
		return ""
	}
	if before == after {
		return "Same version"
	}
	parse := func(s string) []uint64 {
		var numbers []uint64
		s, _, _ = strings.Cut(strings.TrimLeft(s, "vV="), "+")
		for part := range strings.SplitSeq(s, ".") {
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return nil
			}
			numbers = append(numbers, n)
		}
		return numbers
	}
	a, b := parse(before), parse(after)
	if len(a) == 0 || len(b) == 0 {
		return ""
	}
	for i := range max(len(a), len(b)) {
		var old, now uint64
		if i < len(a) {
			old = a[i]
		}
		if i < len(b) {
			now = b[i]
		}
		if now == old {
			continue
		}
		if now < old {
			return "Downgrade"
		}
		label := [...]string{"Major", "Minor", "Patch"}[min(i, 2)]
		if now-old > 1 {
			label += " +" + strconv.FormatUint(now-old, 10)
		}
		return label
	}
	return "Same version"
}

type driftFileLink struct {
	Path, Anchor, Crit, State string
	Added, Removed            int
}

type driftExample struct {
	Value, Path, Anchor, Kind string
}

type driftSample struct {
	ID, Title      string
	Rows           []driftExample
	Added, Removed int
}

// Use signed rows only for a two-sided diff. The file navigator's counts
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
		link := &v.Files[n]
		v.FileViews[i].Anchor = "drift-file-" + strconv.Itoa(i)
		for _, w := range file.Windows {
			if len(w.Changes) > 0 {
				v.HasTraits = true
				if v.Headline == "" && w.Changes[0].Kind == "added" {
					v.Headline = w.Changes[0].Desc
				}
				link.Crit = cmp.Or(link.Crit, w.Changes[0].Crit)
			}
			for _, block := range w.Blocks {
				for j := range block.Rows {
					row := &block.Rows[j]
					if row.Drift == nil {
						continue
					}
					switch row.Drift.Kind {
					case "added":
						link.Added++
					case "removed":
						link.Removed++
					default:
						continue
					}
				}
				if block.Diff && !block.Hex {
					literals.compare(*link, quotedStrings(block, "removed"), quotedStrings(block, "added"))
				}
			}
		}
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
			case p.new == nil:
				link.State = "Removed"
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
			v.addMetrics(link, p.old, p.new)
		}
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

func (m driftMetric) Label() string {
	switch m.Key {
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
