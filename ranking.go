package main

// One ranking decides what the sample page shows, so the header's chips and
// the evidence regions below them tell the same story. It follows atomscan's
// interpret view (scan's src/interpret/payload/select.rs), which solves the
// same problem for an LLM's byte budget; keep the two in step:
//
//   - criticality wins, and a trait counts as severe as the gravest composite
//     drawing on it;
//   - within a tier, confidence, raised for each composite the trait backs;
//   - a family of traits already shown counts for half, so the slots spread
//     across what the sample does;
//   - a metadata trait no composite draws on yields to everything else.
//
// prism differs in two ways. It shows composites, where interpret withholds
// them from the grader; and its chips, which have no bytes to weigh, prefer a
// telling branch of the taxonomy (traitIsTelling) over a hair of confidence.

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

// traitKey names a trait where it matched: the file's report ID and the
// trait's ID.
type traitKey struct {
	id   string
	file int
}

// backing is what the composites drawing on a trait say about it.
type backing struct {
	crit       int // the gravest composite's criticality
	composites int // how many draw on it
}

// traitRanker holds the backing of every trait in a report. A nil ranker ranks
// traits on their own merits.
type traitRanker map[traitKey]backing

// maxBackers caps how many composites raise a trait's weight, and backerWeight
// is how much each one adds.
const (
	maxBackers   = 4
	backerWeight = 0.25
)

func newTraitRanker(files []cleaveFile) traitRanker {
	idToFile := make(map[int]*cleaveFile, len(files))
	for i := range files {
		idToFile[files[i].ID] = &files[i]
	}
	r := make(traitRanker)
	for i := range files {
		host := &files[i]
		for j := range host.Findings {
			f := &host.Findings[j]
			// A container's copy of a member's composite would count twice.
			if len(f.Uses) == 0 || inherited(f, idToFile) {
				continue
			}
			for key := range legKeys(f, host) {
				b := r[key]
				r[key] = backing{crit: max(b.crit, f.Crit), composites: b.composites + 1}
			}
		}
	}
	return r
}

// legKeys is every trait a composite rests on, through nested composites: on
// the host that recorded the composite, and in each member a leg came from.
func legKeys(f *finding, host *cleaveFile) map[traitKey]bool {
	keys := make(map[traitKey]bool)
	visited := make(map[int]bool)
	var walk func(g *finding)
	walk = func(g *finding) {
		for _, j := range g.Uses {
			if j < 0 || j >= len(host.Findings) || visited[j] || &host.Findings[j] == f {
				continue // stale index, or a malformed report's cycle
			}
			visited[j] = true
			leg := &host.Findings[j]
			for key := range ownKeys(leg, host) {
				keys[key] = true
			}
			walk(leg)
		}
	}
	walk(f)
	return keys
}

// ownKeys is where a finding itself matched: its host and each file it came
// from.
func ownKeys(f *finding, host *cleaveFile) map[traitKey]bool {
	keys := map[traitKey]bool{{f.ID, host.ID}: true}
	for _, s := range f.From {
		keys[traitKey{f.ID, s.File}] = true
	}
	return keys
}

// standing is a trait's place in the ranking: its tier, then its weight.
type standing struct {
	tier   int
	weight float64
}

func (r traitRanker) standing(file int, id string, crit int, conf float64) standing {
	b := r[traitKey{id, file}]
	s := standing{
		tier:   max(crit, b.crit),
		weight: conf * (1 + backerWeight*float64(min(b.composites, maxBackers))),
	}
	if b.composites == 0 && crit < minSuspiciousCrit && strings.HasPrefix(id, "metadata/") {
		// A README's name, an import: true of any package, evidence of nothing.
		s.tier = 0
	}
	if traitIsVendor(id) {
		s.tier = min(s.tier, minNotableCrit)
	}
	return s
}

// familyDecay discounts trait families already shown. A family is a trait's
// first three path segments, and again its first four.
type familyDecay map[string]float64

func (d familyDecay) of(id string) float64 {
	v := 1.0
	for _, depth := range []int{3, 4} {
		if x, ok := d[traitFamily(id, depth)]; ok {
			v *= x
		}
	}
	return v
}

// show halves each family among the ids of one shown item, once.
func (d familyDecay) show(ids ...string) {
	families := make(map[string]bool, 2*len(ids))
	for _, id := range ids {
		families[traitFamily(id, 3)] = true
		families[traitFamily(id, 4)] = true
	}
	for f := range families {
		if x, ok := d[f]; ok {
			d[f] = x / 2
		} else {
			d[f] = 0.5
		}
	}
}

// traitFamily is the first n path segments of a trait ID. A shorter path is
// its own family.
func traitFamily(id string, n int) string {
	path, _, _ := strings.Cut(id, "::")
	for i := range len(path) {
		if path[i] != '/' {
			continue
		}
		n--
		if n == 0 {
			return path[:i]
		}
	}
	return path
}

// headlineTraits picks the sample's limit most significant traits, notable or
// above, across every file, one per trait ID. They are the header's chips, and
// pickRegions shows their evidence first. Links are resolved later
// (traitSources).
func headlineTraits(files []cleaveFile, ranker traitRanker, limit int) []topCand {
	type scored struct {
		topCand
		standing

		telling bool
	}
	compare := func(a, b *scored, aDecay, bDecay float64) int {
		return cmp.Or(
			cmp.Compare(a.crit, b.crit),
			cmp.Compare(a.tier, b.tier),
			compareBool(a.telling, b.telling),
			cmp.Compare(a.weight*aDecay, b.weight*bDecay),
			// Of two equals, what it is for says more than how it does it.
			compareBool(strings.HasPrefix(a.f.ID, "objectives/"), strings.HasPrefix(b.f.ID, "objectives/")),
		)
	}
	best := make(map[string]*scored)
	for i := range files {
		for j := range files[i].Findings {
			f := &files[i].Findings[j]
			if f.Crit < minNotableCrit || isOffsetZeroNoise(f) {
				continue
			}
			s := &scored{
				topCand:  topCand{f: f, host: &files[i], desc: cmp.Or(f.Desc, traitDisplayID(f.ID)), crit: f.Crit},
				standing: ranker.standing(files[i].ID, f.ID, f.Crit, f.Conf),
				telling:  traitIsTelling(f.ID),
			}
			// Backing speaks for evidence milder than the composite. A
			// suspicious finding is a conclusion of its own, and between
			// equals backing would put a leg ahead of what it supports.
			if f.Crit >= minSuspiciousCrit || s.tier <= f.Crit {
				s.tier, s.weight = min(s.tier, f.Crit), f.Conf
			}
			if e, ok := best[f.ID]; !ok || compare(s, e, 1, 1) > 0 {
				best[f.ID] = s
			}
		}
	}

	decay := make(familyDecay)
	out := make([]topCand, 0, min(limit, len(best)))
	for len(out) < limit && len(best) > 0 {
		var top *scored
		for id, s := range best {
			if top == nil {
				top = s
				continue
			}
			// The ID settles ties, so map order never shows.
			if c := compare(s, top, decay.of(id), decay.of(top.f.ID)); c > 0 || c == 0 && id < top.f.ID {
				top = s
			}
		}
		out = append(out, top.topCand)
		decay.show(top.f.ID)
		delete(best, top.f.ID)
	}
	return out
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

// region is one context window competing for a place on the page.
type region struct {
	lw    *labeledWindow
	head  string // the trait it would be titled by (headNote)
	ids   []string
	gains []float64 // each id's weight
	file  int       // the file's report ID
	tier  int
}

func newRegion(lw *labeledWindow, file int, ranker traitRanker, wanted map[string]bool) *region {
	r := &region{lw: lw, file: file, head: lw.headNote(wanted).ID}
	standings := make([]standing, len(lw.Notes))
	atomic := false
	for i, n := range lw.Notes {
		standings[i] = ranker.standing(file, n.ID, n.Crit, n.Conf)
		r.tier = max(r.tier, standings[i].tier)
		atomic = atomic || n.Atomic
	}
	for i, n := range lw.Notes {
		// A composite is weighed through its legs, where any are here, and
		// noise adds nothing to a region that has better.
		if atomic && !n.Atomic || standings[i].tier < min(r.tier, minNotableCrit) {
			continue
		}
		r.ids = append(r.ids, n.ID)
		r.gains = append(r.gains, standings[i].weight)
	}
	return r
}

// gain is what showing the region adds to what is already shown, over the
// square root of its size: a compact region showing several things beats a
// sprawling one.
func (r *region) gain(decay familyDecay) float64 {
	sum := 0.0
	for i, id := range r.ids {
		sum += r.gains[i] * decay.of(id)
	}
	return sum / math.Sqrt(float64(max(r.lw.Bytes, 1)))
}

// carries reports whether any of the traits in keys matched in the region.
func (r *region) carries(keys map[traitKey]bool) bool {
	return slices.ContainsFunc(r.lw.Notes, func(n ctxNoteRef) bool { return keys[traitKey{n.ID, r.file}] })
}

// pickRegions trims the page to maxEvidenceBlocks regions across every file,
// left in file order. Each chip first claims the best region holding its
// evidence, so a reader finds every chip's reason below it; the best of the
// rest fill the page. It returns how many regions it dropped.
//
// No trait heads two regions of one file, nor more than two on the page, and
// the second only once every other trait has had its turn: five copies of one
// sentence teach nothing the first did not.
func pickRegions(datas []fileData, chips []topCand, ranker traitRanker, wanted map[string]bool) int {
	var pool []*region
	for d := range datas {
		for w := range datas[d].lws {
			pool = append(pool, newRegion(&datas[d].lws[w], datas[d].file.ID, ranker, wanted))
		}
	}

	decay := make(familyDecay)
	heads := make(map[string]int, maxEvidenceBlocks)
	headed := make(map[traitKey]bool, maxEvidenceBlocks)
	taken := 0
	// take shows the best region left that holds one of keys (any, when nil)
	// and whose heading has been used at most repeats times.
	take := func(keys map[traitKey]bool, repeats int) *region {
		if taken == maxEvidenceBlocks {
			return nil
		}
		var best *region
		bestGain := 0.0
		for _, r := range pool {
			if r.lw.Pick > 0 || heads[r.head] > repeats || headed[traitKey{r.head, r.file}] ||
				keys != nil && !r.carries(keys) {
				continue
			}
			gain := r.gain(decay)
			if best == nil || r.tier > best.tier || r.tier == best.tier && gain > bestGain {
				best, bestGain = r, gain
			}
		}
		if best == nil {
			return nil
		}
		taken++
		best.lw.Pick = taken
		heads[best.head]++
		headed[traitKey{best.head, best.file}] = true
		decay.show(best.ids...)
		return best
	}

	for _, c := range chips {
		own := ownKeys(c.f, c.host)
		// An earlier chip's region may show this one too. That is enough for
		// a plain match; a composite still titles a region of its own if it
		// can.
		shown := slices.ContainsFunc(pool, func(r *region) bool { return r.lw.Pick > 0 && r.carries(own) })
		if shown && len(c.f.Uses) == 0 || take(own, 1) != nil || shown {
			continue
		}
		// A composite drawn from several files has no bytes of its own, so one
		// of its legs stands for it, under its name.
		leg := take(legKeys(c.f, c.host), 1)
		if leg != nil && crossFile(compositeSources(c.f, c.host), c.host.ID) {
			leg.lw.Lead = &ctxNoteRef{ID: c.f.ID, Desc: c.desc, Crit: c.crit}
		}
	}
	for repeats := range 2 {
		for more := true; more; {
			more = take(nil, repeats) != nil
		}
	}

	for d := range datas {
		datas[d].lws = slices.DeleteFunc(datas[d].lws, func(lw labeledWindow) bool { return lw.Pick == 0 })
		slices.SortStableFunc(datas[d].lws, func(a, b labeledWindow) int { return cmp.Compare(a.Start, b.Start) })
	}
	return len(pool) - taken
}
