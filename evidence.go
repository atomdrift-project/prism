package main

// The sample page reads as a brief: a verdict, a summary, the strongest
// findings as badges, then the evidence — each matched region titled by its
// strongest finding, with the matched lines lit whole. These helpers derive
// that page from data prism already carries; nothing here consults hopper.

import (
	"slices"
	"strings"
	"time"
)

// minNotableCrit is the floor for a finding worth naming on the page.
const minNotableCrit = 3

// maxBadges is how many traits the header names outright.
const maxBadges = 2

// resultBadges picks the strongest few findings for the header, in the order
// buildFileViews ranked them. A sample whose
// findings carry no byte spans gets no file views at all, so fall back to
// ranking the report's own findings — the badges state the verdict's reasons
// and must never depend on whether cleave recorded a location.
func resultBadges(top []topTrait, files []cleaveFile) []topTrait {
	out := make([]topTrait, 0, maxBadges)
	seen := make(map[string]bool, maxBadges)
	add := func(desc, crit string) bool {
		if desc == "" || seen[desc] {
			return false
		}
		seen[desc] = true
		out = append(out, topTrait{Desc: desc, Crit: crit})
		return len(out) == maxBadges
	}
	for _, t := range top {
		if add(t.Desc, t.Crit) {
			return out
		}
	}
	for _, c := range headlineTraits(files, newTraitRanker(files), maxBadges) {
		if add(c.desc, critIntToString(c.crit)) {
			return out
		}
	}
	return out
}

// railHidden are the provenance rows the rail leaves out: the header shows
// the URL and label, and the rest add nothing a reader needs.
var railHidden = map[string]bool{"Domain": true, "URL": true, "First analyzed": true, "Last updated": true, "Label": true}

// Newer Scan cache stamps carry the trait fingerprint after "-r".
// Keep the full stamp in the tooltip and preserve short legacy revisions.
func shortTraits(stamp string) string {
	if _, tail, ok := strings.Cut(stamp, "-r"); ok {
		fingerprint, _, _ := strings.Cut(tail, "-")
		if len(fingerprint) == 16 && strings.Trim(fingerprint, "0123456789abcdef") == "" {
			return fingerprint[:6]
		}
	}
	if len(stamp) >= 6 && strings.Trim(stamp, "0123456789abcdefABCDEF") == "" {
		return stamp[:6]
	}
	return stamp
}

// shortProvenance is the rail's record: the Package and Provenance groups,
// without the identity the header shows or the rows in railHidden, and with
// the file's size, when known, closing the Provenance block. The PURL loses its
// label and its pkg: scheme: npm/lodash@4.17.21 under "Package" names itself.
func shortProvenance(groups []ProvenanceGroup, size string) []ProvenanceGroup {
	if !slices.ContainsFunc(groups, func(g ProvenanceGroup) bool { return g.Title == "Provenance" }) {
		groups = append(slices.Clip(groups), ProvenanceGroup{Title: "Provenance"})
	}
	var out []ProvenanceGroup
	for _, g := range groups {
		if g.Title != "Package" && g.Title != "Provenance" {
			continue
		}
		var rows []ProvenanceRow
		for _, r := range g.Rows {
			if railHidden[r.Label] {
				continue
			}
			if r.Label == "Traits" && len(r.Value) > 6 {
				r.Title = r.Value
				r.Value = shortTraits(r.Value)
			}
			if r.Label == "PURL" {
				r.Label, r.Value = "", strings.TrimPrefix(r.Value, "pkg:")
			}
			rows = append(rows, r)
		}
		if g.Title == "Provenance" && size != "" {
			rows = append(rows, ProvenanceRow{Label: "Size", Value: size})
		}
		if len(rows) > 0 {
			out = append(out, ProvenanceGroup{Title: g.Title, Rows: rows})
		}
	}
	return out
}

// windowRange spells the lines (or offsets) a context block covers, for the
// region header: "lines 32–37", "line 12", or "0x40–0x80".
func windowRange(block contextBlock) string {
	if len(block.Rows) == 0 {
		return ""
	}
	return locationRange(block.Rows[0].Loc, block.Rows[len(block.Rows)-1].Loc, block.Hex)
}

func locationRange(first, last string, hex bool) string {
	if !hex {
		first, _, _ = strings.Cut(first, ":")
		last, _, _ = strings.Cut(last, ":")
	}
	if hex {
		if first == last {
			return first
		}
		return first + "–" + last
	}
	if first == last {
		return "line " + first
	}
	return "lines " + first + "–" + last
}

// contextKeep is how many plain rows stay on each side of a matched row when a
// block is folded. Source gets two — an assignment above and a call below carry
// meaning. Hex gets one: a neighbouring 16-byte row is rarely the reason a rule
// fired, and a screen of dot-columns buries the row that is.
const (
	contextKeep    = 2
	contextKeepHex = 1
)

// foldContext contracts a block to what earns its space: every matched row, a
// row or two of surrounding context, and a gap marker standing in for the run
// it dropped. A block with no match is left whole — it is already the bytes
// cleave chose to show.
func foldContext(block contextBlock) contextBlock {
	keepN := contextKeep
	if block.Hex {
		keepN = contextKeepHex
	}
	if len(block.Rows) <= 2*keepN+1 {
		return block
	}
	keep := make([]bool, len(block.Rows))
	matched := false
	for i := range block.Rows {
		r := &block.Rows[i]
		if (r.Crit == "" || r.Cont) && (r.Drift == nil || r.Drift.Kind == "") {
			continue
		}
		matched = true
		for j := max(0, i-keepN); j <= min(len(block.Rows)-1, i+keepN); j++ {
			keep[j] = true
		}
	}
	if !matched {
		// Nothing is lit, so nothing earns a full screen. Keep the head of the
		// window — enough to show the shape of the bytes — and mark the rest.
		head := 2*keepN + 1
		out := contextBlock{Hex: block.Hex, Diff: block.Diff, Rows: make([]contextRow, 0, head+1)}
		out.Rows = append(out.Rows, block.Rows[:head]...)
		out.Rows = append(out.Rows, contextRow{Gap: len(block.Rows) - head})
		return out
	}
	// A run shorter than the marker would be is not worth folding.
	for i := 0; i < len(keep); {
		if keep[i] {
			i++
			continue
		}
		j := i
		for j < len(keep) && !keep[j] {
			j++
		}
		if j-i <= keepN+1 {
			for k := i; k < j; k++ {
				keep[k] = true
			}
		}
		i = j
	}
	out := contextBlock{Hex: block.Hex, Diff: block.Diff, Rows: make([]contextRow, 0, len(block.Rows))}
	gap := 0
	flush := func() {
		if gap > 0 {
			out.Rows = append(out.Rows, contextRow{Gap: gap})
			gap = 0
		}
	}
	for i := range block.Rows {
		if keep[i] {
			flush()
			out.Rows = append(out.Rows, block.Rows[i])
			continue
		}
		gap++
	}
	flush()
	return out
}

// releaseProvenance keeps the package header and the rail complementary.
// Preserve registry links, publication warnings and source attribution.
func releaseProvenance(data *resultData, res *storedResult) []ProvenanceGroup {
	prov := ProvenanceGroup{Title: "Provenance"}
	file := ProvenanceGroup{Title: "File"}
	reg := ProvenanceGroup{Title: "Registry record"}
	if data.Filename != "" {
		file.Rows = append(file.Rows, ProvenanceRow{Label: "Name", Value: data.Filename, Mono: true})
	}
	if data.SizeBytes > 0 {
		file.Rows = append(file.Rows, ProvenanceRow{Label: "Size", Value: commaInt(data.SizeBytes) + " B"})
	}
	if t := res.Registry.PublishedAt; t > 0 {
		file.Rows = append(file.Rows, ProvenanceRow{Label: "Published", Value: time.Unix(int64(t), 0).UTC().Format(provenanceTime)})
	}
	for _, group := range data.ShortProv {
		for _, r := range group.Rows {
			switch group.Title {
			case "Package":
				switch r.Label {
				case "Versions", "Published":
				case "":
					r.Value = data.PURL
					file.Rows = append(file.Rows, r)
				default:
					reg.Rows = append(reg.Rows, r)
				}
			case "Provenance":
				if r.Label != "Size" {
					prov.Rows = append(prov.Rows, r)
				}
			default:
				continue
			}
		}
	}
	if data.SourceURL != "" {
		file.Rows = append(file.Rows, ProvenanceRow{Label: "URL", Value: data.SourceURL, Href: data.SourceURL, External: true, Mono: true})
	}
	return slices.DeleteFunc([]ProvenanceGroup{prov, file, reg}, func(g ProvenanceGroup) bool { return len(g.Rows) == 0 })
}

// Compact groups timestamps only when every visible event falls on the same UTC day.
// Discovery can update Initial detection after the page has been prepared.
func (g ProvenanceGroup) Compact() ProvenanceGroup {
	if g.Title != "Provenance" {
		return g
	}
	date := ""
	for _, r := range g.Rows {
		if r.Label != "First seen" && r.Label != "Initial detection" && r.Label != "Last analyzed" {
			continue
		}
		t, err := time.Parse(provenanceTime, r.Value)
		if err != nil {
			return g
		}
		d := t.Format("2 Jan 2006")
		if date != "" && date != d {
			return g
		}
		date = d
	}
	if date == "" {
		return g
	}
	g.Date = date + " · UTC"
	g.Rows = slices.Clone(g.Rows)
	for i, r := range g.Rows {
		if t, err := time.Parse(provenanceTime, r.Value); err == nil {
			g.Rows[i].Value = t.Format("15:04")
			if r.Title == "" {
				g.Rows[i].Title = r.Value
			}
		}
	}
	return g
}
