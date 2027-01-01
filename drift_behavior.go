package main

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
)

// A driftBehavior is something the release does that its baseline did not,
// with the lines that show it.
type driftBehavior struct {
	Crit, Desc, ID, Path, Anchor string
	Check                        string // a command that prints what Sources decoded
	Sources                      []driftSource
}

// A driftUnquoted counts the new behaviors that have no lines of their own.
type driftUnquoted struct {
	What  string
	Rules []driftBehavior
}

// behaviorOf names the behavior a finding shows, or is empty for one that
// describes what a file is instead. Outside the behavior taxonomy only a severe
// rule says the file misbehaves, and a third-party rule's directories name its
// author, so its whole ID counts. Keep in sync with tells_behavior and behavior
// in scan/crates/drift/src/lib.rs.
func behaviorOf(id string, crit int) string {
	switch {
	case crit < minNotableCrit:
		return ""
	case strings.HasPrefix(id, "micro-behaviors/"), strings.HasPrefix(id, "objectives/"):
		return traitFamily(id, 4)
	case crit < minSuspiciousCrit:
		return ""
	case strings.HasPrefix(id, "third_party/"):
		return id
	default:
		return traitFamily(id, 4)
	}
}

// compareBehaviors lists what the release newly does, and measures how much of
// what it does changed. An archive's own findings include those of members
// that were not loaded or did not change. Call it after compare, which ranks
// the regions this links to, and only when both sides used the same rules.
func (v *driftView) compareBehaviors(before, after []cleaveFile, pairs []driftPair) {
	known := make(map[string]bool)
	old, now := make(behaviorFamilies), make(behaviorFamilies)
	tally := func(families behaviorFamilies, file *cleaveFile) {
		traits := make([]rateTrait, len(file.Findings))
		for i := range file.Findings {
			f := &file.Findings[i]
			traits[i] = rateTrait{ID: f.ID, Crit: f.Crit, Conf: f.Conf}
		}
		families.add(traits)
	}
	learn := func(file *cleaveFile) {
		tally(old, file)
		for i := range file.Findings {
			known[behaviorOf(file.Findings[i].ID, file.Findings[i].Crit)] = true
		}
	}
	var found []behaviorMatch
	add := func(file *cleaveFile, path string) {
		for i := range file.Findings {
			if f := &file.Findings[i]; behaviorOf(f.ID, f.Crit) != "" && !isOffsetZeroNoise(f) {
				found = append(found, behaviorMatch{f: f, file: file, path: path})
			}
		}
	}
	for i := range before {
		learn(&before[i])
	}
	for i := range after {
		tally(now, &after[i])
	}
	add(&after[0], "")
	for i := range pairs {
		p := &pairs[i]
		if p.old != nil {
			learn(p.old)
		}
		if p.new != nil && strings.Contains(p.new.Path, "!!") {
			tally(now, p.new)
			add(p.new, p.name)
		}
	}
	found = slices.DeleteFunc(found, func(c behaviorMatch) bool { return known[behaviorOf(c.f.ID, c.f.Crit)] })

	// A finding gained in a region may be one more rule about behavior the
	// baseline had. It still explains the edit, but is not marked as new.
	anchors := make(map[string]string)
	for i := range v.Regions {
		region := &v.Regions[i]
		for _, w := range region.Windows {
			for j := range w.DriftFindings {
				h := &w.DriftFindings[j]
				if h.Kind == "removed" {
					continue
				}
				if anchors[h.ID] == "" {
					anchors[h.ID] = region.Anchor
				}
				if h.Kind == "added" && !slices.ContainsFunc(found, func(c behaviorMatch) bool { return c.f.ID == h.ID }) {
					h.Kind = ""
				}
			}
		}
	}

	// Objectives say more than the primitives they are made of, and a member
	// more than the archive that inherits its findings.
	order := func(first bool) int {
		if first {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(found, func(a, b behaviorMatch) int {
		return cmp.Or(
			cmp.Compare(b.f.Crit, a.f.Crit),
			cmp.Compare(order(strings.HasPrefix(a.f.ID, "objectives/")), order(strings.HasPrefix(b.f.ID, "objectives/"))),
			compareDriftFindings(a.f, b.f),
			cmp.Compare(order(a.path != ""), order(b.path != "")),
		)
	})
	v.listBehaviors(found, newDriftQuoter(before, after, pairs), anchors)
	v.BehaviorsCompared = true
	if len(old)+len(now) > 0 {
		rate, _ := behaviorChange(old, now)
		v.BehaviorChange = percentChanged(rate)
	}
}

// percentChanged never rounds a trace of change to none.
func percentChanged(rate float64) string {
	if rate > 0 && rate < 0.01 {
		return "<1%"
	}
	return strconv.FormatFloat(rate*100, 'f', 0, 64) + "%"
}

func (v *driftView) notQuoted(rules []driftBehavior, one, many string) {
	if len(rules) == 0 {
		return
	}
	hostile := 0
	for i := range rules {
		if rules[i].Crit == "hostile" {
			hostile++
		}
	}
	grade := "hostile or suspicious"
	switch hostile {
	case 0:
		grade = "suspicious"
	case len(rules):
		grade = "hostile"
	default:
	}
	what := grade + " " + pluralWord(len(rules), "rule "+one, "rules "+many)
	v.Unquoted = append(v.Unquoted, driftUnquoted{what, rules})
}

// A behaviorMatch is a finding that shows a new behavior, and all the quotes
// there are of it.
type behaviorMatch struct {
	f      *finding
	file   *cleaveFile
	path   string
	quotes []driftQuote
}

func (m *behaviorMatch) pick(shown []driftQuote) []driftQuote {
	return pickQuotes(m.f.Crit, m.path == "", m.quotes, shown)
}

// listBehaviors lists what was found, the worst first, with the lines that
// show it, and counts the rest.
func (v *driftView) listBehaviors(found []behaviorMatch, quoter *driftQuoter, anchors map[string]string) {
	// Keep each once. Several rules can name a behavior, and an archive repeats
	// its member's, so quote the first that has lines to show.
	var behaviors []behaviorMatch
	index := make(map[string]int)
	for _, c := range found {
		// A severe rule makes a claim of its own.
		name := c.f.ID
		if c.f.Crit < minSuspiciousCrit {
			name = behaviorOf(c.f.ID, c.f.Crit)
		}
		i, told := index[name]
		if !told {
			i = len(behaviors)
			index[name] = i
			behaviors = append(behaviors, c)
		}
		if b := &behaviors[i]; len(b.quotes) == 0 && c.f.Crit == b.f.Crit {
			if c.quotes = quoter.quotes(c.file, c.f); len(c.quotes) > 0 {
				*b = c
			}
		}
	}
	v.NewBehaviors = len(behaviors)

	// What is routine elsewhere matters beside what is not.
	var shown []driftQuote
	named := make(map[*cleaveFile]bool) // new files that a quoted line names
	slices.SortStableFunc(behaviors, func(a, b behaviorMatch) int {
		if a.f.Crit < minSuspiciousCrit || a.f.Crit != b.f.Crit {
			return cmp.Compare(b.f.Crit, a.f.Crit)
		}
		return cmp.Compare(driftStrength(b.pick(nil)), driftStrength(a.pick(nil)))
	})
	var all, more, repeated, unproven, routine []driftBehavior
	for len(behaviors) > 0 {
		next := 0
		if behaviors[0].f.Crit < minSuspiciousCrit && len(v.Behaviors) < driftDetailLimit {
			next = nearestBehavior(behaviors, shown, named)
		}
		b := behaviors[next]
		behaviors = slices.Delete(behaviors, next, next+1)
		told := driftBehavior{
			Crit: critIntToString(b.f.Crit), Desc: cmp.Or(strings.TrimSuffix(b.f.Desc, "."), traitChipID(b.f.ID)), ID: b.f.ID,
			Path: b.path, Anchor: anchors[b.f.ID],
		}
		all = append(all, told)
		quotes := b.pick(shown)
		switch {
		case len(quotes) > 0 && len(v.Behaviors) < driftDetailLimit:
			if b.f.Crit >= minSuspiciousCrit {
				quotes = quoter.follow(quotes, shown, named)
			}
			shown = append(shown, quotes...)
			told.Sources = quoter.sources(quotes)
			for i := range quotes {
				told.Check = cmp.Or(told.Check, driftCheck(v.Filename, &quotes[i]))
			}
			v.Behaviors = append(v.Behaviors, told)
		case b.f.Crit < minSuspiciousCrit:
			routine = append(routine, told)
		case len(quotes) > 0:
			more = append(more, told)
		case len(b.pick(nil)) > 0:
			repeated = append(repeated, told)
		default:
			unproven = append(unproven, told)
		}
	}
	if len(v.Behaviors) == 0 {
		// With nothing to quote, name them all the same.
		v.Behaviors = all[:min(len(all), driftDetailLimit)]
	} else {
		v.Quoted = true
		v.notQuoted(more, "with lines of its own", "with lines of their own")
		v.notQuoted(repeated, "that matches the lines above", "that match the lines above")
		v.notQuoted(unproven, "with no line that proves it", "with no line that proves them")
		if len(routine) > 0 {
			v.Unquoted = append(v.Unquoted, driftUnquoted{pluralWord(len(routine), "routine behavior", "routine behaviors"), routine})
		}
	}
}

// nearestBehavior is the one whose quotes are nearest to those shown, or are
// in a file that one of them names.
func nearestBehavior(behaviors []behaviorMatch, shown []driftQuote, named map[*cleaveFile]bool) int {
	best, at, strongest := int64(math.MaxInt64), 0, 0.0
	for i := range behaviors {
		quotes := behaviors[i].pick(shown)
		away := int64(math.MaxInt64)
		for j := range quotes {
			for k := range shown {
				if quotes[j].file == shown[k].file {
					away = min(away, max(quotes[j].start-shown[k].start, shown[k].start-quotes[j].start))
				}
			}
			if named[quotes[j].file] {
				away = 0
			}
		}
		if strength := driftStrength(quotes); away < best || (away == best && strength > strongest) {
			best, at, strongest = away, i, strength
		}
	}
	return at
}
