package main

import (
	"cmp"
	"slices"
	"strings"

	"github.com/atomdrift-project/hopper"
)

// maxFlaggedDeps bounds how many dependency chips lead the hero's findings. A
// crafted sample can declare an unbounded number of hostile references; the
// row explains the verdict at a glance, so it shows the worst few and counts
// the rest rather than growing without limit.
const maxFlaggedDeps = 3

// flaggedDep is one reference whose own verdict raised the sample's: the chip's
// text, the record it links to, and nothing the analysis itself owns.
type flaggedDep struct {
	// Label is the chip text: "npm: zaboodle v1.49" for a package, "x.y.z/x.exe"
	// for a bare URL. Capped for display; Locator keeps the whole thing.
	Label string
	// Locator is the full PURL/URL the reference names, shown as the chip's
	// tooltip. Attacker-authored, so it is never used for layout.
	Locator string
	SHA256  string
	// Href is the dependency's own record, empty when its sha is missing or
	// malformed — the chip then renders as a plain span.
	Href  string
	Crit  string // "hostile" / "suspicious"
	critN int
}

// flaggedDeps names the references hopper's lookup says raised the verdict
// (raised_by), worst first, capped at maxFlaggedDeps; dropped counts the rest
// so the row can say so instead of silently truncating. They come from the
// same lookup as the verdict beside them, so the two always agree. Members are
// left to the evidence view, which already shows them.
func flaggedDeps(raisers []hopper.LookupRaiser) (flagged []flaggedDep, dropped int) {
	var deps []flaggedDep
	seen := make(map[string]bool, len(raisers))
	for _, r := range raisers {
		if r.Kind == "member" || r.Name == "" {
			continue
		}
		crit := classFromLevelAt(r.FiresAt, r.Cutoff)
		if crit < 1 {
			continue
		}
		locator := r.Name
		if r.Version != "" && strings.HasPrefix(locator, "pkg:") {
			locator += "@" + r.Version
		}
		dep := flaggedDep{Locator: locator, Label: depLabel(locator), Crit: classificationName(crit), critN: crit}
		if r.SHA256 != nil && validSHA256(*r.SHA256) {
			dep.SHA256 = *r.SHA256
			dep.Href = "/" + dep.SHA256
		}
		// The same payload reached twice (two manifests, one tarball) is one
		// dependency, not two chips.
		key := cmp.Or(dep.SHA256, locator)
		if seen[key] {
			continue
		}
		seen[key] = true
		deps = append(deps, dep)
	}

	slices.SortStableFunc(deps, func(a, b flaggedDep) int {
		return cmp.Or(cmp.Compare(b.critN, a.critN), cmp.Compare(a.Label, b.Label))
	})
	if len(deps) > maxFlaggedDeps {
		return deps[:maxFlaggedDeps], len(deps) - maxFlaggedDeps
	}
	return deps, 0
}

// depLabel is a dependency chip's text: "npm: zaboodle v1.49" for a PURL,
// "x.y.z/x.exe" for a URL, capped for display.
func depLabel(locator string) string {
	eco, name, version, isPURL := purlCoords(locator)
	if !isPURL {
		return truncateRunes(urlCoords(locator), 60)
	}
	label := eco + ": " + name
	if version != "" {
		label += " v" + strings.TrimPrefix(version, "v") // Go versions carry their own
	}
	return truncateRunes(label, 60)
}
