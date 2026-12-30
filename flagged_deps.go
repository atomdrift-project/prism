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
	// Href prefers fetched bytes, then the package coordinate. A paired
	// advisory keeps a second link to the unversioned package.
	Href        string
	PackageHref string
	Pin         string
	Crit        string // "hostile" / "suspicious"
	critN       int
	Advisory    bool
}

// Only group advisory references without fetched bytes. A versionless
// reference and a single version can share a row, but neither proves that
// the declaration resolved to those bytes. Keep both links.
type advisoryKey struct {
	name string
	crit int
}

func pairedAdvisories(raisers []hopper.LookupRaiser) map[advisoryKey]bool {
	bare := make(map[advisoryKey]bool)
	pins := make(map[advisoryKey]string)
	for _, r := range raisers {
		if r.Kind != "dependency" || r.Why != hopper.RaisedCorroborated || r.SHA256 != nil {
			continue
		}
		key := advisoryKey{r.Name, classFromLevelAt(r.FiresAt, r.Cutoff)}
		if r.Version == "" {
			bare[key] = true
		} else if pin, ok := pins[key]; !ok || pin == r.Version {
			pins[key] = r.Version
		} else {
			pins[key] = "" // ambiguous
		}
	}
	for key := range bare {
		if pins[key] == "" {
			delete(bare, key)
		}
	}
	return bare
}

// flaggedDeps names the references hopper's lookup says raised the verdict
// (raised_by), worst first, capped at maxFlaggedDeps; dropped counts the rest
// so the row can say so instead of silently truncating. They come from the
// same lookup as the verdict beside them, so the two always agree. Members are
// left to the evidence view, which already shows them.
func flaggedDeps(raisers []hopper.LookupRaiser) (flagged []flaggedDep, dropped int) {
	var deps []flaggedDep
	seen := make(map[string]bool, len(raisers))
	paired := pairedAdvisories(raisers)
	for _, r := range raisers {
		if r.Kind == "member" || r.Name == "" {
			continue
		}
		crit := classFromLevelAt(r.FiresAt, r.Cutoff)
		if crit < 1 {
			continue
		}
		locator := r.Name
		_, _, _, pkg := purlCoords(locator)
		if pkg {
			locator = purlWithVersion(r.Name, r.Version)
		}
		dep := flaggedDep{Locator: locator, Label: depLabel(locator), Crit: classificationName(crit), critN: crit}
		dep.Advisory = pkg && r.Why == hopper.RaisedCorroborated && r.Kind == "dependency"
		if r.SHA256 != nil && validSHA256(*r.SHA256) {
			dep.SHA256 = *r.SHA256
			dep.Href = "/" + dep.SHA256
		} else if pkg && r.SHA256 == nil {
			pair := dep.Advisory && paired[advisoryKey{r.Name, crit}]
			switch {
			case pair && r.Version == "":
				continue
			case r.Version == "":
				dep.Href = allVersionsURL(r.Name)
			default:
				dep.Href = purlPageURL(r.Name, r.Version)
				if pair {
					dep.PackageHref = allVersionsURL(r.Name)
					dep.Label = depLabel(r.Name)
					dep.Pin = truncateRunes("v"+strings.TrimPrefix(r.Version, "v"), 36)
				}
			}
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
