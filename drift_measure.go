package main

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// A driftMeasure is a figure a release is judged by.
type driftMeasure struct {
	Label, Before, After, Note string
	Odd                        bool // an ordinary release would not have it
}

// A driftFile is a changed file, and how much of it changed.
type driftFile struct {
	Path, SHA256, State, Size string
}

// measure lists the figures that say something: an ordinary release has most
// of them too. Keep in sync with scan/src/drift/card/measured.rs.
func (v *driftView) measure(before, after *cleaveFile, pairs []driftPair) {
	const slight, longLine = 0.05, 10_000
	if v.BehaviorChange != "" && v.BehaviorChange != "0%" {
		v.Measured = append(v.Measured, driftMeasure{Label: "Behavior changed, by risk weight", After: v.BehaviorChange})
	}
	old, now := driftNumbers(before), driftNumbers(after)
	add := func(label, key string, show func(float64) string, growth bool) {
		a, known := old[key]
		b, ok := now[key]
		if !known || !ok || a == b || (a != 0 && math.Abs((b-a)/a) < slight) {
			return
		}
		m := driftMeasure{Label: label, Before: show(a), After: show(b)}
		if change := (b - a) / a * 100; growth && a != 0 {
			m.Note = strings.Replace(strconv.FormatFloat(change, 'f', 0, 64), "-", "−", 1) + "%"
			if change > 0 {
				m.Note = "+" + m.Note
			}
		}
		v.Measured = append(v.Measured, m)
	}
	count := func(n float64) string { return commaInt(int64(n)) }
	size := func(n float64) string { return binarySize(int64(n)) }
	label := "File size"
	if slices.ContainsFunc(pairs, func(p driftPair) bool { return !p.auxiliary && p.name != "" && p.new != after }) {
		label = "Package size"
	}
	add(label, "file.size", size, true)
	var longest driftMeasure
	most := float64(longLine)
	for i := range pairs {
		if p := &pairs[i]; p.addedFile() {
			numbers := driftNumbers(p.new)
			if n := numbers["text.max_line_length"]; n >= most {
				most = n
				longest = driftMeasure{Label: "Longest line in new " + extractBasename(p.name), After: size(n), Odd: true}
				if numbers["text.lines"] == 1 {
					longest.Note = "the whole file is one line"
				}
			}
		}
	}
	if longest.Odd {
		v.Measured = append(v.Measured, longest)
	}
	add("Executable files", "archive.executable_count", count, false)
	add("Imports", "imports.count", count, true)
	add("Strings", "binary.string_count", count, true)
	add("High-entropy strings", "binary.high_entropy_string_count", count, true)
	add("URLs", "strings.url_count", count, true)
	add("Unused dependencies", "consistency.unused_runtime_deps", count, true)
}

// listFiles lists the files that differ: first those quoted, then the new ones.
func (v *driftView) listFiles(pairs []driftPair) {
	quoted := make(map[string]int)
	for i := range v.Behaviors {
		for _, source := range v.Behaviors[i].Sources {
			if _, ok := quoted[source.Path]; !ok {
				quoted[source.Path] = len(quoted)
			}
		}
	}
	rank := func(p *driftPair) int {
		if at, ok := quoted[p.name]; ok {
			return at
		}
		switch {
		case p.old == nil:
			return len(quoted)
		case p.new != nil:
			return len(quoted) + 1
		default:
			return len(quoted) + 2
		}
	}
	var changed []*driftPair
	for i := range pairs {
		if !pairs[i].auxiliary {
			changed = append(changed, &pairs[i])
		}
	}
	slices.SortStableFunc(changed, func(a, b *driftPair) int { return cmp.Compare(rank(a), rank(b)) })
	for _, p := range changed[:min(len(changed), driftDetailLimit)] {
		f := driftFile{Path: p.name}
		switch {
		case p.old == nil:
			f.State, f.SHA256 = "New", p.new.SHA256
			if p.new.Size > 0 {
				f.Size = binarySize(p.new.Size)
			}
		case p.new == nil:
			f.State, f.SHA256 = "Removed", p.old.SHA256
			if p.old.Size > 0 {
				f.Size = binarySize(p.old.Size)
			}
		default:
			f.State, f.SHA256 = "Edited", p.new.SHA256
			if p.old.Size > 0 && p.new.Size > 0 {
				f.Size = "same size"
				if n := p.new.Size - p.old.Size; n != 0 {
					f.Size = strings.TrimSuffix(signedBytes(n), " B") + pluralWord(int(max(n, -n)), " byte", " bytes")
				}
			}
		}
		v.Listed = append(v.Listed, f)
	}
}

func binarySize(n int64) string {
	size, unit := float64(n), ""
	for _, next := range []string{"KiB", "MiB", "GiB"} {
		if size < 1024 {
			break
		}
		size, unit = size/1024, next
	}
	if unit == "" {
		return plural(int(n), "byte", "bytes")
	}
	return fmt.Sprintf("%.1f %s", size, unit)
}

// Ticket is the comparison as text that can be pasted where a reader has
// nothing else to go by.
func (v *driftView) Ticket() string {
	const claims = 3
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	name := strings.NewReplacer("*", "", "`", "", "\n", " ")
	verdict := v.Class
	if verdict != "" {
		verdict = strings.ToUpper(verdict[:1]) + verdict[1:] + ": "
	}
	line("**%s%s**", verdict, name.Replace(driftText(v.Filename)))
	if v.BaselineClass != "" {
		line("%s was %s.", name.Replace(driftText(v.BaselineLabel)), v.BaselineClass)
	}
	line("SHA-256 %s", v.SHA256)
	for i := range v.Behaviors[:min(len(v.Behaviors), claims)] {
		told := &v.Behaviors[i]
		line("\n**%s**", name.Replace(driftText(told.Desc)))
		for _, source := range told.Sources {
			note := ""
			if source.Note != "" {
				note = ", " + source.Note
			}
			line("`%s`%s", name.Replace(driftText(source.Path+source.Place)), note)
			for _, row := range source.Rows {
				switch row.Kind {
				case "added":
					line("    + %s", strings.TrimSpace(row.Text))
				case "removed":
					line("    - %s", strings.TrimSpace(row.Text))
				default:
				}
			}
		}
		if told.Check != "" {
			line("Check it yourself:\n    %s", told.Check)
		}
	}
	return b.String()
}
