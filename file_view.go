package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// The Content tab is the default view. It mirrors cleave's content-centric
// shape: per file, each context window is shown once, headed by the traits
// whose notes fall inside it, with every match lit in its severity color. A
// trait is either highlighted inside a window or it does not appear — cleave
// dedups overlapping matches to the strongest, so weaker/unlocated traits have
// no window and are dropped here too.
//
// Files are ordered by criticality. A cross-file composite has no local window
// (its evidence lives in the members it fired on); its name is folded inline
// into the primary member's source, and it surfaces whole in the top-traits
// headline with a clickable member trail. Inherited findings render in their
// origin member, not on the container. There are no standalone composite cards.
//
// Only files carrying current-format context drive this view; legacy reports
// return nil and the page keeps the Traits tab as its default.

// minFileCrit is the criticality floor for cross-file composites listed without
// a window: notable and above. (Window traits are shown whenever cleave kept a
// note for them, which already encodes its own threshold.)
const minFileCrit = 3

// minContentCrit is the criticality floor for rendering an archive member's
// content (hex/source context) at all. Members whose top trait is below baseline
// (component/filtered) are noise inside a large archive, so their content view is
// skipped entirely. The top-level file the user navigated to (depth 0) is always
// shown regardless.
const minContentCrit = 2

// maxWindowsPerFile caps the context windows shown for a single file — its
// strongest, in file order. maxFilesShown caps how many files render at all;
// the rest (lower criticality) are omitted with a note, so a large archive
// stays legible instead of rendering hundreds of windows.
const (
	maxWindowsPerFile = 5
	maxFilesShown     = 5
)

// maxMemberFetch bounds how many archive members the detail page pulls from
// hopper. Above maxFilesShown to leave room for the members a cross-file
// composite points at, which render regardless of their own criticality, but
// nowhere near unbounded: every member fetched is a row read, a JSON parse and
// a slice of envelope that the caps above may never render.
const maxMemberFetch = 12

// maxEvidenceBlocks caps the whole page, not just one file. Five regions is
// what a reader actually reads; a five-file archive allowed five each turned
// the evidence list into a scroll. The five kept are the highest-scoring
// across every file (windowScore), so a strong region in the third member
// outranks a weak one in the first.
const maxEvidenceBlocks = 5

// windowScore ranks a region for both the per-file cap and the page-wide one:
// the selected composite legs dominate, ordered by criticality×confidence,
// then first-party traits and severity. Ordering by one number keeps the two
// caps agreeing on what "strongest" means.
func windowScore(lw *labeledWindow, wanted map[string]bool, priority map[string]float64) int {
	head := lw.headNote(wanted)
	rank := 0
	if score, ok := priority[head.ID]; ok {
		// Keep the five atomic legs of the headline composites ahead of other
		// behaviours, then preserve their confidence×criticality order.
		rank += 10000 + int(score*1000)
	} else if wanted[head.ID] {
		rank += 2000
	}
	if !traitIsVendor(head.ID) {
		rank += 100
	}
	score := rank*8 + lw.Crit*100
	// A quarter step each way, so even together these only order regions
	// that tie on everything else. A metadata note backing no headline
	// finding (a README's headings, an import) is the weakest thing a region
	// can show; cleave's interpret view gives one no window at all.
	if traitIsTelling(head.ID) {
		score += 25
	} else if strings.HasPrefix(head.ID, "metadata/") && !wanted[head.ID] {
		score -= 25
	}
	return score
}

// tellingPrefixes are the parts of the taxonomy malware leans on: objectives,
// known families, process execution, networking, eval and decoding. Regions
// they head get a minor lift so that, among otherwise equal regions, the
// first ones a reader sees are where the malware is rather than a README's
// headings. Keep in step with cleave's window prior (src/output/select.rs),
// which ranks the windows of atomscan's interpret prompt.
var tellingPrefixes = []string{
	"objectives/",
	"well-known/",
	"micro-behaviors/process/",
	"micro-behaviors/communications/",
	"micro-behaviors/network/",
	"micro-behaviors/metaprogramming/",
	"micro-behaviors/data/decode",
	"micro-behaviors/data/decompress",
	"micro-behaviors/data/encoding",
}

// traitIsTelling reports whether a trait sits in a tellingPrefixes branch.
func traitIsTelling(id string) bool {
	for _, p := range tellingPrefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// contentOmitted counts what the file cap dropped from the Content tab: how many
// files, and how many results (context windows + composite findings) those files
// held — both surfaced in the "results limited" note.
type contentOmitted struct {
	Files   int
	Results int
}

// fileView is one file's section in the Content tab.
type fileView struct {
	Path     string
	Filename string
	FileType string
	SHA256   string
	Anchor   string // in-page link target, "file-<sha>"
	Crit     string // severity class of the file's strongest finding
	Windows  []fileWindow
	// Solo is true when this is the only file on the page, so its regions drop
	// the filename from their location line — the hero already carries it.
	Solo bool
}

// fileWindow is one rendered context window. Its traits are labeled inline on
// the rows their matches begin on (see rowAnno), so no separate header is kept.
// Blocks always holds exactly one block (a slice so the shared ctxblocks
// template renders it).
type fileWindow struct {
	// Title names the region by its strongest finding; Crit is that
	// finding's severity class; Range is the lines the region covers.
	Title  string
	Crit   string
	Range  string
	Blocks []contextBlock
}

// compositeLink points a cross-file composite at one member it drew from. Anchor
// is set only when that member has its own rendered section, so links never
// dangle.
type compositeLink struct {
	Label  string
	Anchor string
	Loc    string
}

// fileData is one file's windows while the caps are still being applied: the
// evidence list is chosen across files, so the per-file sets have to outlive
// the loop that builds them.
type fileData struct {
	file    *cleaveFile
	lws     []labeledWindow
	maxCrit int
}

// capEvidenceBlocks trims the whole page to maxEvidenceBlocks regions, keeping
// the highest-scoring across every file and leaving each file's survivors in
// file order. Returns how many it dropped, for the "results limited" note.
func capEvidenceBlocks(datas []fileData, wanted map[string]bool, priority map[string]float64) int {
	total := 0
	for d := range datas {
		total += len(datas[d].lws)
	}

	type ref struct{ file, win, score int }
	refs := make([]ref, 0, total)
	for d := range datas {
		for w := range datas[d].lws {
			refs = append(refs, ref{d, w, windowScore(&datas[d].lws[w], wanted, priority)})
		}
	}
	slices.SortStableFunc(refs, func(a, b ref) int { return cmp.Compare(b.score, a.score) })
	// capWindows already keeps one region per behaviour within a file, but the
	// page is assembled across files and a trait that fired in five members
	// took all five slots — five copies of one sentence, and no room for the
	// eval() call or the webshell signature sitting in the same bytes. A third
	// region of a trait teaches nothing the first two did not, so the rest of
	// the budget goes to traits not yet seen.
	keep := make([]map[int]bool, len(datas))
	seen := make(map[string]int, maxEvidenceBlocks)
	taken := 0
	for pass := range 2 {
		for _, r := range refs {
			if taken == maxEvidenceBlocks {
				break
			}
			head := datas[r.file].lws[r.win].headNote(wanted).ID
			// First pass takes one region per trait, so every distinct trait
			// on the page is represented before any is repeated; the second
			// allows a single repeat, which is where a trait that really did
			// fire in several places earns its second showing.
			if seen[head] > pass {
				continue
			}
			if keep[r.file] == nil {
				keep[r.file] = make(map[int]bool)
			}
			if keep[r.file][r.win] {
				continue
			}
			keep[r.file][r.win] = true
			seen[head]++
			taken++
		}
	}
	for d := range datas {
		kept := make([]labeledWindow, 0, len(keep[d]))
		for w := range datas[d].lws {
			if keep[d][w] {
				kept = append(kept, datas[d].lws[w])
			}
		}
		datas[d].lws = kept
	}
	return total - taken
}

// hasAnyRichContext reports whether any file in the report carries decoded
// per-line or hex context windows.
func hasAnyRichContext(files []cleaveFile) bool {
	for i := range files {
		if hasRichContext(&files[i]) {
			return true
		}
	}
	return false
}

// buildFileViews assembles the Content tab from cleave's per-file context and
// findings. The second return reports what the maxFilesShown cap dropped, for
// the "results limited" note. When no file carries current-format context
// windows, it falls back to inline evidence snippets carried by pre-ctx reports.
func buildFileViews(files []cleaveFile) ([]fileView, []topTrait, contentOmitted) {
	if !hasAnyRichContext(files) {
		return buildInlineFileViews(files)
	}

	idToFile := make(map[int]*cleaveFile, len(files))
	for i := range files {
		idToFile[files[i].ID] = &files[i]
	}

	forced, composites := compositeLegs(files)

	// Pick the headline traits up front and force-render the files they point at,
	// so every top-trait location resolves to a real, clickable section instead of
	// dangling past the file cap.
	tcands := headlineTraits(files)
	wanted, priority := headlineAtomicPriority(tcands, maxPriorityTraits)
	headline := make(map[string]int, len(tcands)) // trait id → chip position, from 1
	for i, c := range tcands {
		headline[c.f.ID] = i + 1
	}
	for _, c := range tcands {
		for _, id := range traitTargetIDs(c.f, c.host) {
			if c.crit > forced[id] {
				forced[id] = c.crit
			}
		}
	}

	var datas []fileData

	for i := range files {
		file := &files[i]

		fd := fileData{file: file}
		for _, lw := range labeledWindowsWithPriority(file, priority) {
			fd.lws = append(fd.lws, lw)
			if lw.Crit > fd.maxCrit {
				fd.maxCrit = lw.Crit
			}
		}

		// Composites are folded into the source view, not shown as separate cards:
		// a composite's primary leg carries the composite name inline on the row at
		// its first source location (the other legs keep the native trait that
		// fired there). Cross-file composites surface as a whole in the top-traits
		// headline (with a member trail), so there are no bare composite cards.
		// No span landed in any window, so nothing got labeled. When the file
		// carries a suspicious finding of its own, its windows are still the
		// bytes cleave chose to show, so show them rather than dropping the
		// file's evidence entirely (unlabeledWindows decides).
		if len(fd.lws) == 0 {
			for _, lw := range unlabeledWindows(file) {
				fd.lws = append(fd.lws, lw)
				if lw.Crit > fd.maxCrit {
					fd.maxCrit = lw.Crit
				}
			}
		}

		// Inside-archive members below the content-criticality floor are noise;
		// skip building their content view entirely. The top-level file (depth 0)
		// is what the user navigated to, so it always renders. A member that a
		// cross-file composite drew from is evidence for that composite, so it
		// renders regardless of its own crit and sorts up to the composite's, so
		// its window survives the file cap and the composite's trail links land.
		lowCrit := file.Depth > 0 && maxCritInFile(file) < minContentCrit
		if c, ok := forced[file.ID]; ok {
			lowCrit = false
			if c > fd.maxCrit {
				fd.maxCrit = c
			}
		}
		if !lowCrit && len(fd.lws) > 0 {
			datas = append(datas, fd)
		}
	}
	if len(datas) == 0 {
		return nil, nil, contentOmitted{}
	}
	attachComposites(datas, composites)

	slices.SortStableFunc(datas, func(a, b fileData) int { return cmp.Compare(b.maxCrit, a.maxCrit) })

	// Show the top maxFilesShown files (by criticality); the rest are omitted
	// with a note tallying the files and the results (windows + composites) they
	// held. Cap each shown file to its strongest maxWindowsPerFile windows.
	// Record which files render first so composite member links only point at
	// sections that exist.
	var omitted contentOmitted
	if len(datas) > maxFilesShown {
		for _, fd := range datas[maxFilesShown:] {
			omitted.Files++
			omitted.Results += len(fd.lws)
		}
		datas = datas[:maxFilesShown]
	}
	for d := range datas {
		datas[d].lws = capWindows(datas[d].lws, wanted, priority)
	}
	omitted.Results += capEvidenceBlocks(datas, wanted, priority)
	datas = slices.DeleteFunc(datas, func(fd fileData) bool { return len(fd.lws) == 0 })
	// Recorded after both caps: a composite's member trail must only link files
	// that still have a section to land on.
	rendered := make(map[string]bool, len(datas))
	for d := range datas {
		rendered[datas[d].file.SHA256] = true
	}

	views := make([]fileView, 0, len(datas))
	for d := range datas {
		fd := &datas[d]
		view := fileView{
			Path:     displayPath(fd.file.Path),
			Filename: extractBasename(fd.file.Path),
			FileType: fd.file.FileType,
			SHA256:   fd.file.SHA256,
			Anchor:   "file-" + fd.file.SHA256,
			Crit:     critIntToString(fd.maxCrit),
		}
		titles := regionTitles(fd.lws, wanted, priority, headline)
		for i, lw := range fd.lws {
			w := fileWindow{Blocks: []contextBlock{foldContext(lw.Block)}, Range: windowRange(lw.Block)}
			if title := titles[i]; title.ID != "" {
				w.Title = title.Desc
				if w.Title == "" {
					w.Title = traitChipID(title.ID)
				}
				w.Crit = critIntToString(title.Crit)
			}
			view.Windows = append(view.Windows, w)
		}
		views = append(views, view)
	}
	if len(views) == 1 {
		views[0].Solo = true
	}
	top := make([]topTrait, len(tcands))
	for i, c := range tcands {
		top[i] = topTrait{
			Desc:    c.desc,
			Crit:    critIntToString(c.crit),
			Sources: traitSources(c.f, c.host, idToFile, rendered),
		}
	}
	return views, top, omitted
}

// topTrait is one entry in the Content tab's headline: a most-significant trait,
// shown as its description plus a clickable "filename:loc" trail (Sources). Every
// entry — atomic, single-leg, or cross-file composite — carries the location so
// it reads the same and its navigability is obvious.
type topTrait struct {
	Desc    string
	Crit    string // severity class for coloring
	Sources []compositeLink
}

// topCand is a selected headline trait before its links are resolved against the
// finally-rendered file set. buildFileViews force-renders each candidate's target
// files (traitTargetIDs) so the resolved links land.
type topCand struct {
	f    *finding
	host *cleaveFile
	desc string
	crit int
}

// maxTopTraits caps the headline. Three keeps it a glanceable summary, not a
// second trait list.
const maxTopTraits = 3

// maxPriorityTraits is the number of atomic evidence traits promoted from the
// headline composites. Evidence itself has the same five-region cap, so this
// gives each promoted trait a chance to claim a region before ordinary traits.
const maxPriorityTraits = 5

// headlineTraits picks the sample's most significant traits — highest
// crit×confidence, suspicious or above — across every file, atomic and composite
// alike, deduped by trait ID and capped at maxTopTraits. Offset-0 noise is
// excluded, matching the content view. Links are resolved later (traitSources).
func headlineTraits(files []cleaveFile) []topCand {
	return headlineTraitsAtLeast(files, minSuspiciousCrit, maxTopTraits)
}

// headlineTraitsAtLeast is the shared ranking path for the content headline
// and the compact header trait chips. The content view stays at suspicious+
// while the header can also name notable traits when that is all the scan
// found.
func headlineTraitsAtLeast(files []cleaveFile, minCrit, limit int) []topCand {
	type scored struct {
		topCand

		score float64
	}
	best := make(map[string]scored)
	for i := range files {
		for j := range files[i].Findings {
			f := &files[i].Findings[j]
			if f.Crit < minCrit || isOffsetZeroNoise(f) {
				continue
			}
			score := float64(f.Crit) * f.Conf
			if e, ok := best[f.ID]; ok && e.score >= score {
				continue
			}
			desc := f.Desc
			if desc == "" {
				desc = traitDisplayID(f.ID)
			}
			best[f.ID] = scored{topCand{f: f, host: &files[i], desc: desc, crit: f.Crit}, score}
		}
	}
	all := make([]scored, 0, len(best))
	for _, s := range best {
		all = append(all, s)
	}
	slices.SortStableFunc(all, func(a, b scored) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.desc, b.desc))
	})
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	out := make([]topCand, len(all))
	for i, s := range all {
		out[i] = s.topCand
	}
	return out
}

// traitTargetIDs lists the file IDs a top trait points at — every leg of a
// composite/inherited finding, or the host for a native one — so buildFileViews
// can force-render them and keep the headline's links live.
func traitTargetIDs(f *finding, host *cleaveFile) []int {
	srcs := traitSourceList(f, host)
	if len(srcs) == 0 {
		return []int{host.ID}
	}
	ids := make([]int, 0, len(srcs))
	for _, s := range srcs {
		ids = append(ids, s.File)
	}
	return ids
}

// traitSources renders a top trait's "filename:loc" trail: every leg of a
// composite/inherited finding, or the host file for a native one. A leg links to
// its section when that file rendered (force-rendering the targets keeps these
// live); otherwise the location shows as plain text.
func traitSources(f *finding, host *cleaveFile, idToFile map[int]*cleaveFile, rendered map[string]bool) []compositeLink {
	if srcs := traitSourceList(f, host); len(srcs) > 0 {
		return compositeLinks(srcs, idToFile, rendered)
	}
	link := compositeLink{Label: extractBasename(host.Path)}
	if rendered[host.SHA256] {
		link.Anchor = "file-" + host.SHA256
	}
	if len(f.Spans) > 0 {
		link.Loc = "0x" + strconv.FormatInt(f.Spans[0][0], 16)
	}
	return []compositeLink{link}
}

// traitSourceList is where a finding's evidence lives, for the headline trail:
// its own From when that names every file a leg matched in (cleave's entries
// carry locations), else the legs. Empty means native to the host, as is a
// finding mapped onto the host's bytes, whose From names shards with nothing
// to show.
func traitSourceList(f *finding, host *cleaveFile) []compactSource {
	if mappedHere(f) {
		return nil
	}
	legs := compositeSources(f, host)
	covered := func(l legSource) bool {
		return l.src.File == host.ID || slices.ContainsFunc(f.From, func(s compactSource) bool { return s.File == l.src.File })
	}
	if !crossFile(legs, host.ID) || !slices.ContainsFunc(legs, func(l legSource) bool { return !covered(l) }) {
		return f.From
	}
	srcs := make([]compactSource, len(legs))
	for i, l := range legs {
		srcs[i] = l.src
	}
	return srcs
}

// legSource is one file a composite drew evidence from, located as precisely
// as cleave recorded it, with the atomic leg that matched there.
type legSource struct {
	src  compactSource
	id   string // the leg's trait ID
	desc string // the leg's description: what its row is annotated with
}

// maxLegDepth bounds the walk through nested composites. Rules nest a few
// levels at most; the bound keeps a malformed report's cyclic Uses finite.
const maxLegDepth = 4

// compositeSources lists the files a finding's evidence lives in, one entry per
// file, in leg order. For a composite it walks Uses down to the atomic legs and
// takes each leg's From (the host itself for a leg native to it). The legs are
// the authority: cleave hoists a cross-file composite onto its container with a
// From naming one member and no location, while the legs it Uses still say
// where every match was. A finding without Uses, or whose Uses name nothing
// this report carries, falls back to its own From.
func compositeSources(f *finding, host *cleaveFile) []legSource {
	var legs []legSource
	files := map[int]bool{}
	add := func(s compactSource, leg *finding) {
		if !files[s.File] {
			files[s.File] = true
			legs = append(legs, legSource{src: s, id: leg.ID, desc: leg.Desc})
		}
	}
	visited := map[int]bool{}
	var walk func(g *finding, depth int)
	walk = func(g *finding, depth int) {
		if len(g.Uses) > 0 && depth < maxLegDepth {
			for _, j := range g.Uses {
				if j < 0 || j >= len(host.Findings) || visited[j] {
					continue // a stale index names a finding this report does not carry
				}
				visited[j] = true
				walk(&host.Findings[j], depth+1)
			}
			return
		}
		if len(g.From) == 0 {
			add(compactSource{File: host.ID}, g)
		}
		for _, s := range g.From {
			add(s, g)
		}
	}
	if len(f.Uses) > 0 {
		walk(f, 0)
	}
	if len(legs) == 0 {
		for _, s := range f.From {
			add(s, f)
		}
	}
	return legs
}

// crossFile reports whether any leg lies outside the host file.
func crossFile(legs []legSource, host int) bool {
	return slices.ContainsFunc(legs, func(l legSource) bool { return l.src.File != host })
}

// compositeAnno is a cross-file composite to name inline in the evidence view:
// its description and severity, and its legs in order. It is attached once, on
// the first leg whose row rendered (see attachComposites).
type compositeAnno struct {
	desc string
	legs []legSource
	crit int
}

// compositeLegs scans every file for cross-file composites at notable+ and
// returns what the Content tab needs to show them. forced maps a leg's file to
// the strongest composite crit referencing it, so the member renders even below
// the content floor and sorts up to its composite. composites lists each one
// for attachComposites to name on its first rendered leg.
//
// An inherited finding is skipped: a container's copy of a member's own
// composite (one From, held natively by that member) already renders in the
// member. A single From is not proof of inheritance on its own — cleave writes
// one for a composite whose legs span several members, too.
func compositeLegs(files []cleaveFile) (forced map[int]int, composites []compositeAnno) {
	forced = map[int]int{}
	idToFile := make(map[int]*cleaveFile, len(files))
	for i := range files {
		idToFile[files[i].ID] = &files[i]
	}
	for i := range files {
		host := &files[i]
		for j := range host.Findings {
			f := &host.Findings[j]
			// A composite mapped onto the host's own bytes titles a region
			// there (regionTitles); naming it on a row too would say it twice.
			if f.Crit < minFileCrit || inherited(f, idToFile) || mappedHere(f) {
				continue
			}
			legs := compositeSources(f, host)
			if !crossFile(legs, host.ID) {
				continue
			}
			for _, l := range legs {
				if c, ok := forced[l.src.File]; !ok || f.Crit > c {
					forced[l.src.File] = f.Crit
				}
			}
			desc := f.Desc
			if desc == "" {
				desc = traitDisplayID(f.ID)
			}
			composites = append(composites, compositeAnno{desc: desc, crit: f.Crit, legs: legs})
		}
	}
	return forced, composites
}

// inherited reports whether f is a container's copy of a finding its single
// source member holds natively.
func inherited(f *finding, idToFile map[int]*cleaveFile) bool {
	if len(f.From) != 1 {
		return false
	}
	member, ok := idToFile[f.From[0].File]
	if !ok {
		return false
	}
	return slices.ContainsFunc(member.Findings, func(g finding) bool { return g.ID == f.ID && len(g.From) == 0 })
}

// attachComposites names each cross-file composite inline on its first leg
// whose row rendered, so a composite never vanishes from the evidence view
// because its primary leg's file had no window to carry it. The file sorts up
// to the composite's severity.
func attachComposites(datas []fileData, composites []compositeAnno) {
	byFile := make(map[int]*fileData, len(datas))
	for d := range datas {
		byFile[datas[d].file.ID] = &datas[d]
	}
	for _, c := range composites {
		for _, l := range c.legs {
			fd, ok := byFile[l.src.File]
			if ok && attachComposite(fd.lws, l, c.desc, c.crit) {
				fd.maxCrit = max(fd.maxCrit, c.crit)
				break
			}
		}
	}
}

// attachComposite annotates the window row at the leg's location with the
// composite's description, so a composite's member carries the composite name
// inline. Per cleave's one-comment-per-line rule it replaces the row's native
// annotation. A leg cleave recorded without a location is found by its own
// trait instead: the row annotated with the leg's description, else the first
// highlighted row of a window the leg's note falls in. Reports whether a row
// took the annotation.
func attachComposite(lws []labeledWindow, leg legSource, desc string, crit int) bool {
	located := leg.src.Line != nil || leg.src.Offset != nil
	var fallback *contextRow
	for w := range lws {
		rows := lws[w].Block.Rows
		holdsLeg := !located && slices.ContainsFunc(lws[w].Notes, func(n ctxNoteRef) bool { return n.ID == leg.id })
		for r := range rows {
			row := &rows[r]
			if (located && legAtRow(leg.src, row)) || (holdsLeg && annotatedWith(row, leg.desc)) {
				row.Annos = []rowAnno{{Desc: desc, Crit: critIntToString(crit)}}
				return true
			}
			if holdsLeg && fallback == nil && highlighted(row) {
				fallback = row
			}
		}
	}
	if fallback == nil {
		return false
	}
	fallback.Annos = []rowAnno{{Desc: desc, Crit: critIntToString(crit)}}
	return true
}

// annotatedWith reports whether a row carries a written note with desc.
func annotatedWith(row *contextRow, desc string) bool {
	return desc != "" && slices.ContainsFunc(row.Annos, func(a rowAnno) bool { return a.Desc == desc })
}

// highlighted reports whether any of a row's segments is a matched span.
func highlighted(row *contextRow) bool {
	return slices.ContainsFunc(row.Segs, func(sg contextSeg) bool { return sg.Crit != "" })
}

// legAtRow reports whether a composite leg's location falls on a context row: a
// source leg matches by line number, a binary leg by the hex row's byte range.
func legAtRow(s compactSource, row *contextRow) bool {
	switch {
	case s.Line != nil:
		return row.Loc == strconv.FormatInt(*s.Line, 10)
	case s.Offset != nil:
		base, err := strconv.ParseInt(strings.TrimPrefix(row.Loc, "0x"), 16, 64)
		if err != nil {
			return false
		}
		return *s.Offset >= base && *s.Offset < base+hexStride
	}
	return false
}

// capWindows keeps a file's strongest maxWindowsPerFile windows but renders them
// in file order, so the most important context survives the cap while the view
// still reads top-to-bottom by offset.
func capWindows(lws []labeledWindow, wanted map[string]bool, priority map[string]float64) []labeledWindow {
	// One region per behaviour. A composite that fired on eight scattered
	// matches used to produce eight regions carrying one identical sentence;
	// the reader learns nothing from the second. Keep the strongest window for
	// each heading and let the rest go.
	kept := make([]labeledWindow, 0, len(lws))
	best := make(map[string]int, len(lws))
	for i := range lws {
		head := lws[i].headNote(wanted)
		at, seen := best[head.ID]
		if !seen {
			best[head.ID] = len(kept)
			kept = append(kept, lws[i])
			continue
		}
		if windowScore(&lws[i], wanted, priority) > windowScore(&kept[at], wanted, priority) {
			kept[at] = lws[i]
		}
	}
	lws = kept
	if len(lws) <= maxWindowsPerFile {
		slices.SortStableFunc(lws, func(a, b labeledWindow) int { return cmp.Compare(a.Start, b.Start) })
		return lws
	}
	// Rank what survives by whether it backs a headline trait, then by
	// severity, so the regions shown are the evidence for the verdict above.
	slices.SortStableFunc(lws, func(a, b labeledWindow) int {
		return cmp.Compare(windowScore(&b, wanted, priority), windowScore(&a, wanted, priority))
	})
	lws = lws[:maxWindowsPerFile]
	slices.SortStableFunc(lws, func(a, b labeledWindow) int { return cmp.Compare(a.Start, b.Start) })
	return lws
}

// traitIsVendor reports whether a trait is an imported third-party signature
// rather than one of our own behaviour rules. A vendor rule is an attribution —
// "SigBase thinks this is Cobalt Strike" — and its match is a string set, not a
// behaviour, so it makes weak evidence and a poor region heading. It stays
// eligible (on some samples it is all there is) but yields to a first-party
// trait wherever one covers the same bytes.
func traitIsVendor(id string) bool { return strings.HasPrefix(id, "third_party/") }

// headNote picks the note a region is titled by: the strongest atomic backing a
// headline trait, else the strongest atomic, else whatever is left. Composites
// are demoted on purpose — the verdict and the badges already name them, and
// what a reader needs beside the bytes is which matcher hit them.
func (lw *labeledWindow) headNote(wanted map[string]bool) ctxNoteRef {
	// Preference, strongest term first: a note that reaches notable outranks
	// one that does not, then our own traits outrank vendor signatures, then a
	// note backing a headline finding outranks one that does not, then
	// severity, then a telling branch of the taxonomy (traitIsTelling) over an
	// id that merely sorts first.
	//
	// Notability leads because it is the term that was missing. A headline
	// composite's legs are marked wanted whatever their severity, and a
	// composite can rest on a leg that is pure formatting: "extreme leading
	// whitespace hides source code" (crit 4) is built on a crit-1 metrics
	// note. Ranking on backing alone let that crit-1 note title regions whose
	// bytes also carried an eval() call and a hostile webshell signature — the
	// weakest thing in the window naming the strongest.
	best, bestScore := (*ctxNoteRef)(nil), -1
	for i := range lw.Notes {
		n := &lw.Notes[i]
		if !n.Atomic {
			continue
		}
		score := n.Crit * 2
		if n.Crit >= minNotableCrit {
			score += 128
		}
		if !traitIsVendor(n.ID) {
			score += 32
		}
		if wanted[n.ID] {
			score += 16
		}
		if traitIsTelling(n.ID) {
			score++
		}
		if score > bestScore {
			best, bestScore = n, score
		}
	}
	if best != nil {
		return *best
	}
	// Nothing atomic landed here, so the composite that did has to name it.
	if len(lw.Notes) > 0 {
		return lw.Notes[0]
	}
	return ctxNoteRef{}
}

// regionTitles names each of a file's regions, indexed like lws, by the
// composite whose evidence it holds: the conclusion a headline chip states, so
// the chips and the regions read alike, with the matches that back it noted on
// their rows. A composite covers every region its legs touch, so each titles
// only one: regions choose in score order (ties in file order), headline
// composites first in the order their chips show (headline maps an id to its
// chip position, from 1), then the most severe. A region left with no
// unclaimed composite, or none at least notable and as severe as its strongest
// match, keeps that match (headNote) as its title.
func regionTitles(lws []labeledWindow, wanted map[string]bool, priority map[string]float64, headline map[string]int) []ctxNoteRef {
	order := make([]int, len(lws))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(windowScore(&lws[b], wanted, priority), windowScore(&lws[a], wanted, priority))
	})
	titles := make([]ctxNoteRef, len(lws))
	claimed := make(map[string]bool, len(lws))
	for _, i := range order {
		titles[i] = lws[i].headNote(wanted)
		floor := max(titles[i].Crit, minNotableCrit)
		var best *ctxNoteRef
		for j := range lws[i].Notes {
			n := &lws[i].Notes[j]
			if n.Atomic || claimed[n.ID] || n.Crit < floor || traitIsVendor(n.ID) {
				continue
			}
			// Notes arrive most severe first, so the first of a kind wins.
			chip, bestChip := headline[n.ID], 0
			if best != nil {
				bestChip = headline[best.ID]
			}
			if best == nil || chip > 0 && (bestChip == 0 || chip < bestChip) {
				best = n
			}
		}
		if best != nil {
			titles[i] = *best
			claimed[best.ID] = true
		}
	}
	return titles
}

// headlineAtomicPriority resolves the selected headline composites to their
// atomic legs, scores those legs by criticality×confidence, and keeps the
// strongest n. A composite may itself be used by another composite, so the
// walk is transitive. The returned bool map is used for heading selection;
// priority carries the score used for evidence ordering. A non-positive n
// keeps every resolved leg for callers that need the complete set.
func headlineAtomicPriority(cands []topCand, n int) (wanted map[string]bool, priority map[string]float64) {
	wanted = make(map[string]bool, len(cands)*4)
	scores := make(map[string]float64, len(cands)*4)
	var walk func(f *finding, host *cleaveFile, depth int)
	walk = func(f *finding, host *cleaveFile, depth int) {
		if len(f.Uses) == 0 || depth > 4 {
			score := float64(f.Crit) * f.Conf
			if previous, ok := scores[f.ID]; !ok || score > previous {
				scores[f.ID] = score
			}
			return
		}
		for _, j := range f.Uses {
			if j < 0 || j >= len(host.Findings) {
				continue // a stale index names a finding this report does not carry
			}
			walk(&host.Findings[j], host, depth+1)
		}
	}
	for i := range cands {
		walk(cands[i].f, cands[i].host, 0)
	}
	type scored struct {
		id    string
		score float64
	}
	all := make([]scored, 0, len(scores))
	for id, score := range scores {
		all = append(all, scored{id: id, score: score})
	}
	slices.SortStableFunc(all, func(a, b scored) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.id, b.id))
	})
	if n > 0 && len(all) > n {
		all = all[:n]
	}
	priority = make(map[string]float64, len(all))
	for _, item := range all {
		wanted[item.id] = true
		priority[item.id] = item.score
	}
	return wanted, priority
}

// contentLocCh returns the widest Loc string for source line numbers and for
// hex offsets separately, across every rendered context row. The Content tab
// applies each as the loc-column width for its kind, so columns align within and
// between files of the same kind without a hex offset bloating source gutters.
func contentLocCh(views []fileView) (src, hex int) {
	for i := range views {
		for _, w := range views[i].Windows {
			for _, b := range w.Blocks {
				n := &src
				if b.Hex {
					n = &hex
				}
				for _, r := range b.Rows {
					if len(r.Loc) > *n {
						*n = len(r.Loc)
					}
				}
			}
		}
	}
	return src, hex
}

// compositeLinks resolves a composite's member sources into display rows,
// linking to a member's section when it is itself rendered.
func compositeLinks(sources []compactSource, idToFile map[int]*cleaveFile, rendered map[string]bool) []compositeLink {
	if len(sources) == 0 {
		return nil
	}
	links := make([]compositeLink, 0, len(sources))
	for _, s := range sources {
		member, ok := idToFile[s.File]
		if !ok {
			continue
		}
		link := compositeLink{Label: extractBasename(member.Path), Loc: sourceLoc(s)}
		if rendered[member.SHA256] {
			link.Anchor = "file-" + member.SHA256
		}
		links = append(links, link)
	}
	return links
}

// sourceLoc formats a composite source's anchor for the "file:loc" trail: a
// 1-based line when known, else a hex byte offset, else empty.
func sourceLoc(s compactSource) string {
	switch {
	case s.Line != nil:
		return strconv.FormatInt(*s.Line, 10)
	case s.Offset != nil:
		return "0x" + strconv.FormatInt(*s.Offset, 16)
	default:
		return ""
	}
}

// traitDisplayID drops the top-level category prefix from a full trait ID for
// display, matching the Traits tab (e.g. "objectives/execution/eval" ->
// "execution/eval"). The leading segment is the category, shown elsewhere.
func traitDisplayID(id string) string {
	if _, rest, found := strings.Cut(id, "/"); found {
		return rest
	}
	return id
}
