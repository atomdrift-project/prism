package main

// The malecule drawing. A trait id is two things joined by "::": the directory
// names the behaviour, the leaf names one way to search for it. Two rules that
// depend on different matchers of one behaviour depend on the same thing, so
// the atom is the directory — truncated, because the deepest segments split
// hairs no reader is asking about.
//
// Two kinds of line, kept apart on purpose. A bond is a dependency: some rule
// required this behaviour, drawn solid in the requiring rule's severity. A tie
// is kinship: two behaviours sit under one category, drawn thin, grey and
// dashed. Confusing the two would be the worst thing this picture could do.

import (
	"slices"
	"strings"
)

// maleculeDepth is how much of a trait's directory names the atom. Three keeps
// "objectives/anti-static/obfuscation" whole while folding its sixteen matchers
// into one atom; four splits hairs the index row has no room for.
const maleculeDepth = 3

// maleculeAtom is one behaviour: every finding whose directory truncates here.
type maleculeAtom struct {
	Key      string // the truncated directory, e.g. "objectives/anti-static/obfuscation"
	Category string // its first two segments, the level kinship is judged at
	Symbol   string
	Crit     string
	Uses     []int
	UsedBy   []int
	conf     float64
	Members  int // matchers behind this atom
	Internal int // dependencies between its own members, invisible at this depth
	IsRule   bool
}

// maleculeGraph is a file's behaviours and the dependencies between them. The
// drawing order lives in the renderer (maleculeRank), not here: what earns ink
// is a question about the picture, not about the report.
type maleculeGraph struct {
	Atoms []maleculeAtom
}

func maleculeKey(id string) string {
	dir, _, _ := strings.Cut(id, "::")
	parts := strings.Split(dir, "/")
	return strings.Join(parts[:min(len(parts), maleculeDepth)], "/")
}

// categorySymbol is the element an atom is drawn as: its category's, else its
// namespace's, else the initials of its last segment.
func categorySymbol(key string) string {
	nsSym, catSym, _ := traitSymbols(key)
	if catSym != "" {
		return catSym
	}
	if nsSym != "" {
		return nsSym
	}
	parts := strings.Split(key, "/")
	last := parts[len(parts)-1]
	if len(last) > 2 {
		last = last[:2]
	}
	return strings.ToUpper(last[:1]) + last[1:]
}

// buildMaleculeGraph folds a file's findings into behaviours and reads the two
// relations off them. Findings below baseline are dropped: they are matcher
// fragments, and drawing them buries the ones that carry the verdict.
func buildMaleculeGraph(file *cleaveFile) maleculeGraph {
	var graph maleculeGraph
	index := make(map[string]int, len(file.Findings))
	for i := range file.Findings {
		f := &file.Findings[i]
		if f.Crit < 2 {
			continue
		}
		key := maleculeKey(f.ID)
		if _, _, ok := traitSymbols(key); !ok {
			continue // excluded from the formula, so from the drawing
		}
		at, ok := index[key]
		if !ok {
			at = len(graph.Atoms)
			index[key] = at
			cat := key
			if parts := strings.Split(key, "/"); len(parts) > 2 {
				cat = strings.Join(parts[:2], "/")
			}
			graph.Atoms = append(graph.Atoms, maleculeAtom{Key: key, Category: cat, Symbol: categorySymbol(key), Crit: critIntToString(f.Crit)})
		}
		a := &graph.Atoms[at]
		a.Members++
		if f.Crit > critFromString(a.Crit) {
			a.Crit = critIntToString(f.Crit)
		}
		a.conf = max(a.conf, f.Conf)
		if len(f.Uses) > 0 {
			a.IsRule = true
		}
	}
	// Dependencies. An edge inside one atom is internal at this depth: the
	// behaviour is assembled from a finer grain of itself, which earns a ring
	// rather than a bond going nowhere.
	seen := make(map[[2]int]bool)
	for i := range file.Findings {
		f := &file.Findings[i]
		if f.Crit < 2 {
			continue
		}
		from, ok := index[maleculeKey(f.ID)]
		if !ok {
			continue
		}
		for _, j := range f.Uses {
			if j < 0 || j >= len(file.Findings) {
				continue // a stale index names a finding this report does not carry
			}
			to, ok := index[maleculeKey(file.Findings[j].ID)]
			if !ok {
				continue
			}
			if to == from {
				graph.Atoms[from].Internal++
				continue
			}
			if seen[[2]int{from, to}] {
				continue
			}
			seen[[2]int{from, to}] = true
			graph.Atoms[from].Uses = append(graph.Atoms[from].Uses, to)
			graph.Atoms[to].UsedBy = append(graph.Atoms[to].UsedBy, from)
		}
	}
	return graph
}

func critFromString(s string) int {
	switch s {
	case "hostile":
		return 5
	case "suspicious":
		return 4
	case "notable":
		return 3
	case "baseline":
		return 2
	default:
		return 1
	}
}

// maleculeFromFormula builds the drawing a feed row can afford. Hopper's feed
// carries a formula string and the sample's few strongest trait ids, not its
// findings, so the row has categories and severities but no dependencies: the
// same atoms, drawn without bonds. That is the honest picture of what the feed
// knows, and it is the same shape the sample page shows for a scan that
// recorded no relations at all.
//
// Giving the list real bonds means teaching hopper to carry the graph; until
// then a reader who wants the structure opens the sample.
func maleculeFromFormula(formula string, traits []feedTrait) maleculeGraph {
	var graph maleculeGraph
	// Severity per element, from the row's top traits — the only per-atom
	// severity the feed projection carries.
	sev := make(map[string]string, len(traits))
	for _, t := range traits {
		dir, _, _ := strings.Cut(t.Full, "::")
		nsSym, catSym, _ := traitSymbols(dir)
		for _, sym := range [...]string{nsSym, catSym} {
			if sym != "" && critFromString(t.Crit) > critFromString(sev[sym]) {
				sev[sym] = t.Crit
			}
		}
	}
	crit := func(sym string) string {
		if c := sev[sym]; c != "" {
			return c
		}
		return "notable"
	}
	// Atoms are keyed by their path so a symbol appearing under two leads is
	// one behaviour with two users — which is what makes it a coordination
	// centre rather than two unrelated dots.
	index := make(map[string]int, 8)
	atom := func(key, symbol, crit string, members int) int {
		if at, ok := index[key]; ok {
			a := &graph.Atoms[at]
			a.Members += members
			if critFromString(crit) > critFromString(a.Crit) {
				a.Crit = crit
			}
			return at
		}
		at := len(graph.Atoms)
		index[key] = at
		cat := key
		if ns, _, ok := strings.Cut(key, "/"); ok {
			cat = ns
		}
		graph.Atoms = append(graph.Atoms, maleculeAtom{
			Key: key, Category: cat, Symbol: symbol, Crit: crit, Members: members,
		})
		return at
	}

	for _, group := range parseFormulaGroups(formula) {
		counts := map[string]int{}
		order := []string{}
		for _, sym := range group.Members {
			if counts[sym] == 0 {
				order = append(order, sym)
			}
			counts[sym]++
		}
		// A lead element names the composite the group belongs to — the same
		// composite-depends-on-atomic relation the sample page reads off
		// cleave's uses edges. Spending it here is what gives a feed row a
		// skeleton instead of a flat star of unrelated dots.
		//
		// Only the group's first member earns that edge. The feed carries no
		// dependency graph, so an edge from the lead to every member is a
		// guess repeated a dozen times, and it draws as a dozen bonds out of
		// one atom — a shape no molecule has. The rest of the group shares the
		// lead's path, so the drawing gathers them as kin anyway, which is the
		// weaker claim and the true one.
		lead := -1
		leadPath := ""
		if group.Lead != "" {
			leadPath = elementCategory(group.Lead)
			lead = atom(leadPath, group.Lead, crit(group.Lead), 1)
			graph.Atoms[lead].IsRule = true
		}
		for _, sym := range order {
			key := elementCategory(sym)
			if leadPath != "" {
				// Two segments, so the drawing gets the namespace ranking and
				// the branch depth the sample page has.
				key = leadPath + "/" + key
			}
			at := atom(key, sym, crit(sym), counts[sym])
			if lead < 0 || at == lead || len(graph.Atoms[lead].Uses) > 0 {
				continue
			}
			if !slices.Contains(graph.Atoms[lead].Uses, at) {
				graph.Atoms[lead].Uses = append(graph.Atoms[lead].Uses, at)
				graph.Atoms[at].UsedBy = append(graph.Atoms[at].UsedBy, lead)
			}
		}
		// A composite is at least as bad as the worst thing under it.
		if lead >= 0 {
			for _, at := range graph.Atoms[lead].Uses {
				if critFromString(graph.Atoms[at].Crit) > critFromString(graph.Atoms[lead].Crit) {
					graph.Atoms[lead].Crit = graph.Atoms[at].Crit
				}
			}
		}
	}
	return graph
}

// elementCategory names the category an element symbol stands for, for the
// hover text on a feed row's atom. Unknown symbols name themselves.
func elementCategory(symbol string) string {
	if name, ok := symbolNames[symbol]; ok {
		return name
	}
	return symbol
}
