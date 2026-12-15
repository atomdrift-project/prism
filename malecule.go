package main

import "strings"

// Severity levels for coloring atoms.
type Severity int

const (
	SeverityNeutral Severity = iota
	SeverityNotable
	SeveritySuspicious
	SeverityHostile
)

func (s Severity) String() string {
	switch s {
	case SeverityHostile:
		return "hostile"
	case SeveritySuspicious:
		return "suspicious"
	case SeverityNotable:
		return "notable"
	default:
		return "neutral"
	}
}

func (s Severity) Color() string {
	switch s {
	case SeverityHostile:
		return "#ef4444"
	case SeveritySuspicious:
		return "#eab308"
	case SeverityNotable:
		return "#3b82f6"
	default:
		return "#9ca3af"
	}
}

// Element symbols for trait categories, mirroring the formula table in
// cleave's src/formula/elements.rs: a sample page draws the same symbols its
// formula spells. Keep the two in step.
//
// Mnemonic guide for security engineers reading formulas:
//
// Top-level: O(bjectives) H(micro-behaviors) Md(metadata) K(nown) Th(ird-party)
//
// Objectives: Al(anti-analysis) As(anti-static) C(2/c&c) Ca(credential-access)
// Co(llection) Dy(discoverY) Er(vasion) Eu(xfiltration) I(mpact) La(teral)
// P(ersistence) Pr(ivilege) S(upply-chain) Xe(xecution)
//
// Micro-behaviors: Br(owser-extension) Cm(comms) Cr(ypto) Db(data)
// Ds(dylib/shared) F(ilesystem) Hf(hardware) Mg(memory) Mt(metaprogramming)
// N(etwork) Os(operating-system) Po(process) Rg(revision-control/git) Ti(me) U(I)
//
// Metadata: Ar(ch) Bi(nary) Bk(build) He(hardening) In(import)
// Ir(image) Ne(archive) Pa(ckage) Pd(ocument) Pm(ermission) Pt(lang)
// Re(gistry) Si(gnature) Ts(installer) V(endor)
//
// Well-known: Am(pp) Ga(me) Li(b) Lu(duaL-Use) Mc(malware-code) Nd(uNwanteD) Te(ool).

// namespaceSymbols are the top-level trait directories.
var namespaceSymbols = map[string]string{
	"objectives":      "O",
	"micro-behaviors": "H",
	"metadata":        "Md",
	"well-known":      "K",
	"third-party":     "Th",
}

// categorySymbols are the second-level trait directories, keyed by both
// segments: a name means different things under different parents.
var categorySymbols = map[string]string{
	"objectives/anti-analysis":        "Al",
	"objectives/anti-static":          "As",
	"objectives/collection":           "Co",
	"objectives/command-and-control":  "C",
	"objectives/credential-access":    "Ca",
	"objectives/discovery":            "Dy",
	"objectives/evasion":              "Er",
	"objectives/execution":            "Xe",
	"objectives/exfiltration":         "Eu",
	"objectives/impact":               "I",
	"objectives/lateral-movement":     "La",
	"objectives/persistence":          "P",
	"objectives/privilege-escalation": "Pr",
	"objectives/supply-chain":         "S",

	"micro-behaviors/browser-extension": "Br",
	"micro-behaviors/communications":    "Cm",
	"micro-behaviors/crypto":            "Cr",
	"micro-behaviors/data":              "Db",
	"micro-behaviors/dylib":             "Ds",
	"micro-behaviors/fs":                "F",
	"micro-behaviors/hardware":          "Hf",
	"micro-behaviors/mem":               "Mg",
	"micro-behaviors/metaprogramming":   "Mt",
	"micro-behaviors/network":           "N",
	"micro-behaviors/os":                "Os",
	"micro-behaviors/process":           "Po",
	"micro-behaviors/revision-control":  "Rg",
	"micro-behaviors/time":              "Ti",
	"micro-behaviors/ui":                "U",

	"metadata/arch":       "Ar",
	"metadata/archive":    "Ne",
	"metadata/binary":     "Bi",
	"metadata/build":      "Bk",
	"metadata/document":   "Pd",
	"metadata/hardening":  "He",
	"metadata/image":      "Ir",
	"metadata/import":     "In",
	"metadata/installer":  "Ts",
	"metadata/lang":       "Pt",
	"metadata/package":    "Pa",
	"metadata/permission": "Pm",
	"metadata/registry":   "Re",
	"metadata/signature":  "Si",
	"metadata/vendor":     "V",

	"well-known/app":      "Am",
	"well-known/dual-use": "Lu",
	"well-known/game":     "Ga",
	"well-known/lib":      "Li",
	"well-known/malware":  "Mc",
	"well-known/tool":     "Te",
	"well-known/unwanted": "Nd",
}

// excludedCategories are left out of formulas, so they are left out of the
// drawings too: they describe a file's name, location and raw content shape,
// not what it does.
var excludedCategories = map[string]bool{
	"metadata/file":     true,
	"metadata/filename": true,
	"metadata/path":     true,
}

// symbolNames maps each symbol back to the directory name it stands for, for
// hover text and tile titles. Every symbol is unique, so this is one-to-one.
var symbolNames = func() map[string]string {
	m := make(map[string]string, len(namespaceSymbols)+len(categorySymbols))
	for dir, sym := range namespaceSymbols {
		m[sym] = dir
	}
	for dir, sym := range categorySymbols {
		_, name, _ := strings.Cut(dir, "/")
		m[sym] = name
	}
	return m
}()

// traitSymbols returns the namespace and category symbols for a trait
// directory; either is "" when the table has none. ok is false for an
// excluded category, which the formula leaves out.
func traitSymbols(dir string) (nsSym, catSym string, ok bool) {
	parts := strings.SplitN(dir, "/", 3)
	ns := parts[0]
	if ns == "third_party" { // older spelling
		ns = "third-party"
	}
	if len(parts) == 1 {
		return namespaceSymbols[ns], "", true
	}
	category := ns + "/" + parts[1]
	if excludedCategories[category] {
		return "", "", false
	}
	return namespaceSymbols[ns], categorySymbols[category], true
}

// critIntToString maps v4 criticality ordinal to display string.
func critIntToString(crit int) string {
	switch crit {
	case 5:
		return "hostile"
	case 4:
		return "suspicious"
	case 3:
		return "notable"
	case 2:
		return "baseline"
	case 1:
		return "component"
	default:
		return "filtered"
	}
}
