package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file renders cleave's per-line context (`ctx`) into the source and hex
// views shown in the File tab and the per-trait expansion. It mirrors cleave's
// own rendering semantics (numbered source lines with the matched span lit by
// severity; `hex  ascii` rows with the matched bytes lit) so the web view reads
// like the CLI. Legacy text-window reports carry no per-line bytes and fall
// back to the older inline-evidence path; nothing here runs for them.

// z85Alphabet is the ZeroMQ RFC 32 digit set, in value order (0..=84). It backs
// the reverse table used to decode the raw context bytes cleave carries in "b".
const z85Alphabet = "0123456789abcdefghijklmnopqrstuvwxyz" +
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"

var z85Decode = func() func(string) ([]byte, error) {
	var table [256]int16
	for i := range table {
		table[i] = -1
	}
	for i := range len(z85Alphabet) {
		table[z85Alphabet[i]] = int16(i)
	}
	errInvalid := errors.New("invalid z85 input")

	// decode inverts cleave's arbitrary-length Z85: a trailing group of 2–4
	// characters yields 1–3 bytes (the padded high bytes decode unchanged). A
	// group of exactly one character is unreachable from a valid encoder and is
	// rejected, matching the Rust side.
	return func(s string) ([]byte, error) {
		out := make([]byte, 0, len(s)/5*4)
		for i := 0; i < len(s); i += 5 {
			chunk := s[i:min(i+5, len(s))]
			if len(chunk) == 1 {
				return nil, errInvalid
			}
			var value uint64
			for j := range 5 {
				digit := int16(84) // pad short groups with the max digit
				if j < len(chunk) {
					if digit = table[chunk[j]]; digit < 0 {
						return nil, errInvalid
					}
				}
				value = value*85 + uint64(digit)
			}
			if value > 0xFFFFFFFF {
				return nil, errInvalid
			}
			group := [4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
			keep := 4
			if len(chunk) < 5 {
				keep = len(chunk) - 1
			}
			out = append(out, group[:keep]...)
		}
		return out, nil
	}
}()

// byteTextDecode inverts cleave's v9 byte text carried in "s": byte b in
// 0x01..0xFF is the code point U+00bb, and 0x00 is U+0100 so the JSON string
// never holds a NUL. Any other code point — U+0000, or anything above U+0100
// (including the U+FFFD that stands in for invalid UTF-8) — is rejected.
func byteTextDecode(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r > 0 && r < 0x100:
			out = append(out, byte(r))
		case r == 0x100:
			out = append(out, 0)
		default:
			return nil, fmt.Errorf("invalid byte-text code point %U", r)
		}
	}
	return out, nil
}

// contextBlock is one rendered context window: a contiguous run of source lines
// or a single hex unit. It is the shared shape behind the File tab and the
// per-trait expansion.
type contextBlock struct {
	Rows []contextRow
	Hex  bool
}

// contextRow is one display row — a source line or a hex row. Loc is the line
// number (source) or the byte offset (hex). Crit is the severity class of the
// strongest match on the row, empty for a pure-context row. Segs holds the
// source text split into plain/highlighted runs, or the hex byte cells; ASCII
// holds the hex row's printable gutter. Annos are the trailing trait
// annotations for matches that begin on this row (File view only).
type contextRow struct {
	Loc   string
	Crit  string
	Segs  []contextSeg
	ASCII []contextSeg
	Annos []rowAnno
	// Lead/Trail mark a source line clipped to a window around its match — the
	// template renders a leading/trailing ellipsis so a long minified line stays
	// focused on the match instead of burying the annotation off-screen.
	// Gap, when non-zero, makes this a fold marker standing in for that many
	// plain context rows the region left out between two matches.
	Gap   int
	Lead  bool
	Trail bool
	// Cont marks a row that only continues a span begun on an earlier row —
	// a multi-line match's tail. It carries the span's edge but not its
	// highlight, and folds away like plain context.
	Cont bool
}

// rowAnno is one trailing annotation on a context row: a trait's description in
// its severity color, shown once on the line where its match begins — cleave's
// inline `// desc` comment, brought to the web.
type rowAnno struct {
	Desc string
	Crit string
}

// contextSeg is one run of row content. A non-empty Crit marks it as part of a
// matched span, rendered highlighted at that severity. Class is the chroma
// syntax-highlight class for source segments (empty for hex and unlexable text).
type contextSeg struct {
	Text  string
	Crit  string
	Class string
}

// hexStride is the bytes-per-row of the hex view, matching cleave's default.
const hexStride = 16

// maxContextRows caps a single block so a pathologically large merged window
// can't blow up the page. Comfortably above cleave's per-match line budgets.
const maxContextRows = 48

// isBinaryType reports whether a file type is rendered in hex (binary) rather
// than as source text.
func isBinaryType(fileType string) bool {
	switch fileType {
	case "elf", "pe", "macho", "java_class", "python_bytecode", "beam",
		// Structured binaries whose evidence is a byte region, not a line:
		// an LNK's target and arguments are UTF-16 inside a record, which
		// reads as mojibake in a source view and as text in a hex one.
		"lnk", "ole", "cfb", "msi", "reg", "dex", "wasm":
		return true
	}
	return false
}

// groupCtxWindows splits a file's `ctx` into render groups. Only v7 single-line
// source entries merge, into a contiguous run by line number; binary units and
// v8 byte-addressed text chunks (which already span their own lines) each stand
// alone. Entries with no decoded bytes (legacy windows) are skipped. Each
// returned slice is a sub-slice of file.Ctx in file order.
func groupCtxWindows(ctx []contextWindow, fileType string) [][]contextWindow {
	var groups [][]contextWindow
	for i := 0; i < len(ctx); {
		if ctx[i].Data == nil {
			i++
			continue
		}
		if isBinaryType(fileType) || !ctx[i].isSourceLine() {
			groups = append(groups, ctx[i:i+1])
			i++
			continue
		}
		j := i + 1
		for j < len(ctx) && ctx[j].Data != nil && ctx[j].isSourceLine() &&
			ctx[j].Offset == ctx[j-1].Offset+1 {
			j++
		}
		groups = append(groups, ctx[i:j])
		i = j
	}
	return groups
}

// buildContextBlocks renders a file's `ctx` windows. When filterID is non-empty
// only windows carrying a note for that trait are kept and only that trait's
// spans are lit; an empty filterID keeps every window and lights every note.
// Returns nil when the file has no current-format context, so callers fall back
// to the legacy inline-evidence path.
func buildContextBlocks(file *cleaveFile, filterID string) []contextBlock {
	if !hasRichContext(file) {
		return nil
	}
	filename := extractBasename(file.Path)
	findingsByID := nativeFindings(file)
	var blocks []contextBlock
	for _, g := range groupCtxWindows(file.Ctx, file.FileType) {
		if block, ok := renderWindow(g, filterID, filename, file.FileType, file.Size, findingsByID, nil); ok {
			blocks = append(blocks, block)
		}
	}
	return blocks
}

// ctxNoteRef is one trait whose notes fall inside a context window: its full id,
// the strongest severity it carries there, and a description when the note (or
// caller) supplies one.
type ctxNoteRef struct {
	ID   string
	Desc string
	Crit int
	Conf float64
	// Atomic is true for a plain matcher and false for a composite rule (one
	// with Uses). A composite fires wherever any of its legs do, so titling a
	// region with it repeats the same sentence down the page; the atomic that
	// actually matched those bytes is what the region is evidence of.
	Atomic bool
}

// labeledWindow is a rendered context window plus the traits annotating it — the
// content-centric unit the File tab renders: show the content once, label it
// with every trait whose note lands inside.
type labeledWindow struct {
	// Lead is the cross-file chip this window stands for, if any: the chip has
	// no bytes of its own, so one of its legs shows it.
	Lead  *ctxNoteRef
	Notes []ctxNoteRef
	Block contextBlock
	Start int64 // first window offset, for file-order placement
	Crit  int   // strongest note severity in the window
	Bytes int   // size of the content shown
	Pick  int   // order pickRegions chose it in, from 1; 0 means not shown
}

// groupBytes is how much content a window group holds.
func groupBytes(group []contextWindow) int {
	n := 0
	for i := range group {
		n += len(group[i].Data)
	}
	return n
}

// labeledWindows renders a file's context windows once each, every note lit, and
// pairs each with the distinct traits whose notes fall inside it (severity-desc).
// Windows that carry no note are dropped — pure surrounding context belongs to a
// neighboring matched window, not on its own. Returns nil without rich context.
func labeledWindows(file *cleaveFile) []labeledWindow {
	return labeledWindowsWithPriority(file, nil, nil)
}

// labeledWindowsWithPriority is the Content-tab path with optional evidence
// priorities supplied by the headline composites. Promoted atomic legs are
// guaranteed a written annotation when they occur in this file, so the reader
// can tell why those regions were selected instead of seeing only their color.
func labeledWindowsWithPriority(file *cleaveFile, priority map[string]float64, ranker traitRanker) []labeledWindow {
	if !hasRichContext(file) {
		return nil
	}
	filename := extractBasename(file.Path)
	findingsByID := nativeFindings(file)
	// Written descriptions are capped to the file's strongest few traits so the
	// context trait column stays scannable — every trait still highlights its
	// span (that path is separate), only the top ones carry a note.
	descByID := topDescByIDPrioritized(findingsByID, maxAnnotatedTraits, priority, file.ID, ranker)
	var out []labeledWindow
	for _, g := range groupCtxWindows(file.Ctx, file.FileType) {
		notes := windowNotes(g, findingsByID)
		if len(notes) == 0 {
			continue
		}
		block, ok := renderWindow(g, "", filename, file.FileType, file.Size, findingsByID, descByID)
		if !ok {
			continue
		}
		out = append(out, labeledWindow{Notes: notes, Block: block, Start: g[0].Offset, Crit: notes[0].Crit, Bytes: groupBytes(g)})
	}
	return out
}

// unlabeledWindows renders a file's context windows when no finding's span
// falls inside any of them — a shape cleave produces whenever a trait matched
// a structural fact rather than a byte range (an LNK's target and arguments,
// say, which filefacts parses without recording where it found them). The
// windows are still the bytes cleave chose to show, so the page shows them,
// titled by the file's strongest finding rather than by a note. Returns nil
// when the file has no context or its windows are already labeled.
func unlabeledWindows(file *cleaveFile) []labeledWindow {
	if !hasRichContext(file) {
		return nil
	}
	filename := extractBasename(file.Path)
	findingsByID := nativeFindings(file)
	// Only the file's own findings justify showing its bytes. A finding
	// inherited from a member describes the member, and a container's context
	// is its archive header, which says nothing about either.
	var lead ctxNoteRef
	crit := -1
	for _, f := range findingsByID {
		if f.Crit < minSuspiciousCrit {
			continue
		}
		if f.Crit > crit || (f.Crit == crit && f.ID < lead.ID) {
			lead, crit = ctxNoteRef{ID: f.ID, Desc: f.Desc, Crit: f.Crit, Conf: f.Conf}, f.Crit
		}
	}
	if lead.ID == "" {
		return nil
	}
	var out []labeledWindow
	for _, g := range groupCtxWindows(file.Ctx, file.FileType) {
		block, ok := renderWindow(g, "", filename, file.FileType, file.Size, findingsByID, nil)
		if !ok {
			continue
		}
		out = append(out, labeledWindow{Notes: []ctxNoteRef{lead}, Block: block, Start: g[0].Offset, Crit: crit, Bytes: groupBytes(g)})
	}
	return out
}

// maxAnnotatedTraits caps how many of a file's traits carry a written
// description in the context trait column. Every matched trait still highlights
// its span; only the strongest few get a note, so a busy file's column stays
// scannable instead of repeating a description down every line.
const maxAnnotatedTraits = 5

// topDescByID returns descriptions for the strongest n findings — by the page's
// ranking (traitRanker), then id for a stable order — and drops the rest. The
// dropped traits still highlight; they just carry no written note.
func topDescByID(findings map[string]*finding, n int) map[string]string {
	return topDescByIDPrioritized(findings, n, nil, 0, nil)
}

func topDescByIDPrioritized(
	findings map[string]*finding, n int, priority map[string]float64, file int, ranker traitRanker,
) map[string]string {
	type ranked struct {
		id, desc string
		standing standing
		priority float64
		promoted bool
	}
	items := make([]ranked, 0, len(findings))
	for id, f := range findings {
		// No-Desc traits still count toward the top-N — rowAnnos falls back to
		// the short trait id for their label, so they must be in the set.
		promotedScore, promoted := priority[id]
		items = append(items, ranked{
			id: id, desc: f.Desc, priority: promotedScore, promoted: promoted,
			standing: ranker.standing(file, id, f.Crit, f.Conf),
		})
	}
	slices.SortFunc(items, func(a, b ranked) int {
		if a.promoted != b.promoted {
			if a.promoted {
				return -1
			}
			return 1
		}
		if a.promoted && a.priority != b.priority {
			return cmp.Compare(b.priority, a.priority)
		}
		return cmp.Or(
			cmp.Compare(b.standing.tier, a.standing.tier),
			cmp.Compare(b.standing.weight, a.standing.weight),
			cmp.Compare(a.id, b.id),
		)
	})
	if len(items) > n {
		items = items[:n]
	}
	out := make(map[string]string, len(items))
	for _, it := range items {
		out[it.id] = it.desc
	}
	return out
}

// windowNotes collects the distinct traits annotating a window group by
// intersecting each finding's Spans against the group's byte ranges, keeping
// the strongest severity and description per trait, ordered severity-desc then
// id-asc for a stable, scannable header.
func windowNotes(group []contextWindow, findings map[string]*finding) []ctxNoteRef {
	byID := make(map[string]*ctxNoteRef)
	var order []string
	for id, f := range findings {
		for w := range group {
			win := &group[w]
			base := win.byteBase()
			n := len(win.Data)
			for _, sp := range f.Spans {
				off, length := sp[0], sp[1]
				if length <= 0 {
					length = 1
				}
				if off < base+int64(n) && off+length > base {
					// This finding intersects this window.
					ref, ok := byID[id]
					if !ok {
						order = append(order, id)
						byID[id] = &ctxNoteRef{ID: id, Desc: f.Desc, Crit: f.Crit, Conf: f.Conf, Atomic: len(f.Uses) == 0}
					} else {
						if f.Crit > ref.Crit {
							ref.Crit = f.Crit
						}
						if ref.Desc == "" {
							ref.Desc = f.Desc
						}
					}
					break // one span match is enough to include this finding
				}
			}
		}
	}
	refs := make([]ctxNoteRef, 0, len(order))
	for _, id := range order {
		refs = append(refs, *byID[id])
	}
	slices.SortFunc(refs, func(a, b ctxNoteRef) int {
		return cmp.Or(cmp.Compare(b.Crit, a.Crit), cmp.Compare(a.ID, b.ID))
	})
	return refs
}

// contextForTraits gathers the rendered context windows for a set of full trait
// IDs within one file — a Traits-tab card aggregates several sub-traits, each of
// which may anchor its own window. Windows shared by more than one sub-trait are
// deduped, and the total is capped so one busy trait can't flood the card.
// Returns nil when the file carries no current-format context.
//
// A window is rendered at most once, for the first id that lights it, and
// rendering stops at the cap. Rendering every id's windows and deduping after
// (buildContextBlocks per id) syntax-highlighted each shared window once per
// sub-trait and every window past the cap only to discard it: on 2026-12-01
// that was 38% of prism's CPU while a crawler walked the catalog.
func contextForTraits(file *cleaveFile, ids []string) []contextBlock {
	if !hasRichContext(file) {
		return nil
	}
	const maxBlocks = 6
	filename := extractBasename(file.Path)
	findingsByID := nativeFindings(file)
	groups := groupCtxWindows(file.Ctx, file.FileType)
	rendered := make([]bool, len(groups))
	seen := make(map[string]bool)
	var out []contextBlock
	for _, id := range ids {
		for i, g := range groups {
			if len(out) >= maxBlocks {
				return out
			}
			if rendered[i] {
				continue
			}
			block, ok := renderWindow(g, id, filename, file.FileType, file.Size, findingsByID, nil)
			if !ok {
				continue
			}
			rendered[i] = true
			key := blockKey(block)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, block)
		}
	}
	return out
}

// blockKey identifies a window by its first and last row location, so the same
// window surfaced by two sub-traits collapses to one.
func blockKey(b contextBlock) string {
	if len(b.Rows) == 0 {
		return ""
	}
	return b.Rows[0].Loc + "-" + b.Rows[len(b.Rows)-1].Loc
}

// nativeFindings indexes the findings native to a file by ID. A finding with a
// non-empty From is a rollup inherited from one or more embedded members; its
// spans are relative to those members' bytes, not this file's, so intersecting
// them against this file's own context windows lights spurious matches. For an
// archive container — whose ctx is only a short header sample of the compressed
// stream — that surfaces a member's trait (e.g. an Arabic-script note from an
// inner test fixture) annotating the container's gzip header. Keeping only
// native findings confines a window's annotations to traits that actually fired
// on its bytes; inherited findings are attributed to their member elsewhere.
func nativeFindings(file *cleaveFile) map[string]*finding {
	// A packed archive container has no meaningful byte view of its own — its
	// bytes are compressed/packed member data — so no trait is windowed against
	// them; each trait is attributed to the member it fired in (the Traits tab
	// and the top-trait trail). Binary-content containers (elf/pe/macho with a
	// genuine own-byte view, e.g. an installer with an appended archive) keep
	// windowing their own code.
	if file.Container && !isBinaryType(file.FileType) {
		return nil
	}
	byID := make(map[string]*finding, len(file.Findings))
	for i := range file.Findings {
		if !locatedHere(&file.Findings[i]) {
			continue
		}
		if isOffsetZeroNoise(&file.Findings[i]) {
			continue
		}
		byID[file.Findings[i].ID] = &file.Findings[i]
	}
	return byID
}

// locatedHere reports whether a finding's evidence is on its host's own bytes:
// it names no other file, or cleave located it here anyway. A composite over a
// file's decoded payloads names those payloads in From, yet cleave maps their
// matches back onto the encoded text and records those spans on the host; that
// text is the only place the evidence can be shown, since the decoded shards
// carry no windows. Only a copy with no spans of its own belongs to the file it
// names.
func locatedHere(f *finding) bool {
	return len(f.From) == 0 || len(f.Spans) > 0
}

// mappedHere reports a finding that names other files yet was located on its
// host's own bytes (see locatedHere). It is shown in the host's regions and
// linked there, not attributed to the files it names.
func mappedHere(f *finding) bool {
	return len(f.From) > 0 && len(f.Spans) > 0
}

// minSuspiciousCrit is the criticality at and above which a finding is taken
// seriously enough to survive the offset-0 filter — "suspicious" (4) per
// critIntToString.
const minSuspiciousCrit = 4

// isOffsetZeroNoise reports whether a finding is a likely false positive anchored
// at byte 0: a sub-suspicious trait whose every span begins at offset 0. Format
// markers and whole-file metrics (e.g. a "JavaScript built bundle marker" on a
// zip's "PK" header) match at offset 0 on almost any container, so below the
// suspicious bar they are dropped from the content view rather than lighting the
// first row of every archive. A finding with no spans is not offset-anchored and
// is never filtered here.
func isOffsetZeroNoise(f *finding) bool {
	if f.Crit >= minSuspiciousCrit || len(f.Spans) == 0 {
		return false
	}
	for _, sp := range f.Spans {
		if sp[0] != 0 {
			return false
		}
	}
	return true
}

// markContainers flags every file whose own bytes are packed member data (an
// archive/compressed container), so nativeFindings never windows a trait against
// those bytes. A file is a container when some file names it as parent via a
// *containment* pid edge — an extracted archive member — or, for reports
// predating `pid` or whose members were omitted, when its own type is a known
// archive/compressed format. A "fetched" dependency or a "registry" sidecar also
// carries a pid, but it names the file that *declared* it, not a container, so
// those edges are excluded — otherwise a PKGBUILD that fetched a tarball would be
// marked a container and lose its own findings. The signals are unioned and
// neither is a false positive, so together they survive messy `!!`/`!` paths and
// truncated file lists.
func markContainers(files []cleaveFile) {
	idToIdx := make(map[int]int, len(files))
	for i := range files {
		idToIdx[files[i].ID] = i
	}
	for i := range files {
		if p := files[i].Parent; p != nil && containmentRel(files[i].Rel) && !carvedPath(files[i].Path) {
			if j, ok := idToIdx[*p]; ok {
				files[j].Container = true
			}
		}
		if isContainerType(files[i].FileType) {
			files[i].Container = true
		}
	}
}

// carvedPath reports whether a file was decoded or carved out of its parent's
// readable bytes rather than unpacked from an archive: cleave names a decoded
// payload `<parent>##base64@0x…` and a carved one `<parent>!!embedded:…`. Such a
// parent is source or a binary with a blob inside, and its own bytes are still
// the evidence, so it is no container. This is cleave's own test
// (archive_container_paths), which counts only `!!` members that are not
// `embedded:`; hopper may join the `##` leaf with a `!!`, so the last `##`
// winning over the last `!!` is what marks the edge.
func carvedPath(path string) bool {
	cut := strings.LastIndex(path, "!!")
	leaf := path
	if cut >= 0 {
		leaf = path[cut+len("!!"):]
	}
	return strings.LastIndex(path, "##") > cut || strings.HasPrefix(leaf, "embedded:")
}

// containmentRel reports whether a child's pid edge means its parent physically
// packs it. Fetched and registry edges point at a declaring/described file, not a
// packed container; every other edge (an archive member, an unpacked layer) does.
func containmentRel(rel string) bool {
	return rel != "fetched" && rel != "registry"
}

// isContainerType reports whether a file type's own bytes are packed/compressed
// member data rather than the file's own content — the fallback signal used when
// the structural `pid` edge is absent. Covers the archive families cleave
// extracts (composite_rules/types.rs) plus the standalone-compression formats.
func isContainerType(fileType string) bool {
	switch fileType {
	case "archive", "zip", "7z", "rar", "cab", "chm", "ar", "cpio", "iso", "img", "dmg", "msi",
		"tar", "tgz", "tar.gz", "tar.bz2", "tar.xz",
		"gz", "gzip", "bz2", "bzip2", "xz", "zst", "zstd", "lz4",
		"npm", "nupkg", "crate", "conda", "egg", "gem", "whl", "python_sdist", "sdist",
		"deb", "rpm", "apk", "apk_android", "apk_alpine", "pkg_macos", "pkg_freebsd", "pkg_arch",
		"jar", "war", "ear", "asar", "ipa", "crx", "xpi", "vsix":
		return true
	}
	return false
}

// hasRichContext reports whether any window carries current-format per-line
// bytes (and thus can render the source/hex view).
func hasRichContext(file *cleaveFile) bool {
	for i := range file.Ctx {
		if file.Ctx[i].Data != nil {
			return true
		}
	}
	return false
}

// renderWindow renders one window (a run of source lines, or a single hex/text
// unit). It reports false when filtering to a trait the window never mentions.
// descByID, when non-nil, enables trailing trait annotations (the File view);
// the Traits-tab expansion passes nil since its card already names the trait.
func renderWindow(
	windows []contextWindow, filterID, filename, fileType string, fileSize int64,
	findingsByID map[string]*finding, descByID map[string]string,
) (contextBlock, bool) {
	if filterID != "" && !windowsMatchTrait(windows, filterID, findingsByID) {
		return contextBlock{}, false
	}
	annotated := map[string]bool{} // a trait annotates once per window, on its first line
	if isBinaryType(fileType) {
		return renderHexWindow(&windows[0], filterID, findingsByID, descByID, annotated), true
	}
	return renderSourceWindow(windows, filterID, filename, fileSize, findingsByID, descByID, annotated), true
}

// rowAnnos returns the single trailing annotation for a row — cleave's rule: one
// comment per line, the strongest match that begins within [base, base+n), even
// though every match on the line stays highlighted. A trait annotates at most
// once per window (tracked in annotated), so a match spanning rows or repeating
// doesn't echo. desc falls back finding-desc → short id. Returns nil when
// descByID is nil (annotations disabled) or no fresh match begins on the row.
func rowAnnos(findings map[string]*finding, base int64, n int, descByID map[string]string, annotated map[string]bool) []rowAnno {
	if descByID == nil {
		return nil
	}
	var bestID string
	bestCrit := -1
	for id, f := range findings {
		if annotated[id] {
			continue
		}
		if _, ok := descByID[id]; !ok {
			continue // outside the top-N annotate set — highlighted, but no note
		}
		for _, sp := range f.Spans {
			off := sp[0] - base
			if off < 0 || off >= int64(n) {
				continue // span doesn't begin on this row
			}
			if f.Crit > bestCrit {
				bestCrit = f.Crit
				bestID = id
			}
			break
		}
	}
	if bestID == "" {
		return nil
	}
	annotated[bestID] = true
	f := findings[bestID]
	desc := f.Desc
	if desc == "" {
		desc = descByID[bestID]
	}
	if desc == "" {
		desc = traitDisplayID(bestID)
	}
	return []rowAnno{{Desc: desc, Crit: critIntToString(f.Crit)}}
}

// windowsMatchTrait checks if the finding with ID==filterID has any span
// intersecting any window's byte range.
func windowsMatchTrait(windows []contextWindow, filterID string, findings map[string]*finding) bool {
	f, ok := findings[filterID]
	if !ok {
		return false
	}
	for w := range windows {
		win := &windows[w]
		base := win.byteBase()
		n := len(win.Data)
		for _, sp := range f.Spans {
			off, length := sp[0], sp[1]
			if length <= 0 {
				length = 1
			}
			if off < base+int64(n) && off+length > base {
				return true
			}
		}
	}
	return false
}

// renderSourceWindow renders a run of source lines: each line numbered, its
// code syntax-highlighted, and its matched span(s) lit by severity. Lit notes
// are restricted to filterID when set; filename selects the chroma lexer.
func renderSourceWindow(
	windows []contextWindow, filterID, filename string, fileSize int64,
	findingsByID map[string]*finding, descByID map[string]string, annotated map[string]bool,
) contextBlock {
	block := contextBlock{}
	for w := range windows {
		if len(block.Rows) >= maxContextRows {
			break
		}
		win := &windows[w]
		if win.isTextChunk() {
			appendTextChunkRows(
				&block, win, filterID, filename, fileSize, findingsByID, descByID, annotated,
			)
			continue
		}
		base := win.byteBase()
		spans, crit := spansForRow(findingsByID, base, len(win.Data), filterID)
		// Clip a long line to a window around its match so the highlighted span
		// (and the trailing annotation) stay in view; short lines pass through.
		clip := clipSourceLine(string(win.Data), primaryMatchCol(findingsByID, base, len(win.Data), filterID))
		spans = shiftSpans(spans, clip.Off, len(clip.Text))
		block.Rows = append(block.Rows, contextRow{
			Loc:   strconv.FormatInt(win.Offset, 10),
			Crit:  crit,
			Cont:  crit != "" && !spanStartsInRow(findingsByID, base, len(win.Data), filterID),
			Segs:  highlightedSegs(clip.Text, spans, filename),
			Annos: rowAnnos(findingsByID, base, len(win.Data), descByID, annotated),
			Lead:  clip.Lead,
			Trail: clip.Trail,
		})
	}
	return block
}

// appendTextChunkRows renders a unified textual byte window as one row per
// physical source line. The chunk's starting line and column come from Cleave;
// embedded newlines advance the line number locally, so Prism never needs the
// omitted source bytes to reconstruct positions.
func appendTextChunkRows(
	block *contextBlock, win *contextWindow, filterID, filename string, fileSize int64,
	findingsByID map[string]*finding, descByID map[string]string, annotated map[string]bool,
) {
	base := win.byteBase()
	rows := bytes.Split(win.Data, []byte{'\n'})
	rowBase := base
	// A v8 text chunk carries its own starting line; `ln` here is a byte offset,
	// not a line number. Embedded newlines advance the line locally below.
	line := win.Offset
	if win.Line != nil {
		line = *win.Line
	}
	startCol := int64(1)
	if win.Col != nil {
		startCol = *win.Col
	}
	for i, data := range rows {
		if len(block.Rows) >= maxContextRows {
			return
		}
		if i == len(rows)-1 && len(data) == 0 {
			break
		}
		spans, crit := spansForRow(findingsByID, rowBase, len(data), filterID)
		clip := clipSourceLine(
			string(data),
			primaryMatchCol(findingsByID, rowBase, len(data), filterID),
		)
		spans = shiftSpans(spans, clip.Off, len(clip.Text))
		loc := strconv.FormatInt(line, 10)
		if i == 0 && startCol > 1 {
			loc += ":" + strconv.FormatInt(startCol, 10)
		}
		last := i == len(rows)-1
		block.Rows = append(block.Rows, contextRow{
			Loc:   loc,
			Crit:  crit,
			Cont:  crit != "" && !spanStartsInRow(findingsByID, rowBase, len(data), filterID),
			Segs:  highlightedSegs(clip.Text, spans, filename),
			Annos: rowAnnos(findingsByID, rowBase, len(data), descByID, annotated),
			Lead:  clip.Lead || (i == 0 && startCol > 1),
			Trail: clip.Trail || (last && base+int64(len(win.Data)) < fileSize),
		})
		rowBase += int64(len(data)) + 1
		line++
	}
}

// maxSrcCols caps how much of a source line is shown. The code column wraps, so
// a long line is fully visible; only a pathologically long (minified) line
// beyond this clips to a window around the match. srcLeadCols is the minimum
// lead kept before the match so it isn't flush against the left ellipsis.
const (
	maxSrcCols  = 2000
	srcLeadCols = 28
)

// clippedLine is a source line bounded to maxSrcCols: Text is the view, Off the
// byte it starts at, and Lead/Trail report whether content was elided on each
// side (the template renders an ellipsis).
type clippedLine struct {
	Text  string
	Off   int
	Lead  bool
	Trail bool
}

// clipSourceLine returns a view of text bounded to maxSrcCols. When the line is
// longer it clips to a window holding the match (matchCol, a byte index, or -1
// for a context line with none), keeping ≥srcLeadCols of lead where possible.
// Clip points snap to rune boundaries so multibyte characters are never split.
func clipSourceLine(text string, matchCol int) clippedLine {
	if len(text) <= maxSrcCols {
		return clippedLine{Text: text}
	}
	w0 := 0
	if matchCol >= 0 {
		w0 = max(matchCol-srcLeadCols, 0)
	}
	w1 := w0 + maxSrcCols
	if w1 >= len(text) {
		w1 = len(text)
		w0 = max(len(text)-maxSrcCols, 0)
	}
	for w0 > 0 && !utf8.RuneStart(text[w0]) {
		w0--
	}
	for w1 < len(text) && !utf8.RuneStart(text[w1]) {
		w1++
	}
	return clippedLine{Text: text[w0:w1], Off: w0, Lead: w0 > 0, Trail: w1 < len(text)}
}

// primaryMatchCol returns the byte index, within a line of length n starting at
// base, of the strongest span start within [base, base+n) — the anchor the clip
// centers on. Returns -1 when no (matching) finding begins on this row.
func primaryMatchCol(findings map[string]*finding, base int64, n int, filterID string) int {
	best, bestCrit := -1, -1
	for id, f := range findings {
		if filterID != "" && id != filterID {
			continue
		}
		for _, sp := range f.Spans {
			off := int(sp[0] - base)
			if off < 0 || off >= n {
				continue
			}
			if f.Crit > bestCrit {
				bestCrit, best = f.Crit, off
			}
		}
	}
	return best
}

// shiftSpans rebases match spans onto a clipped line: each span moves left by
// off and is clamped to [0, n); spans fully outside the window drop out.
func shiftSpans(spans []rowSpan, off, n int) []rowSpan {
	if off == 0 && len(spans) == 0 {
		return spans
	}
	out := make([]rowSpan, 0, len(spans))
	for _, s := range spans {
		st, en := s.Start-off, s.End-off
		if en <= 0 || st >= n {
			continue
		}
		out = append(out, rowSpan{Crit: s.Crit, Start: max(st, 0), End: min(en, n)})
	}
	return out
}

// highlightedSegs lexes a source line with chroma and overlays the match spans,
// so each run carries both its syntax class and (when matched) its severity. It
// falls back to a plain match-only split when no lexer matches the filename.
//
// Chroma can emit slightly more or fewer bytes than the input line — most
// lexers append a trailing newline — so token offsets are clamped to the line's
// own length and any unlexed remainder is rendered plain. Trusting the token
// lengths verbatim panicked on every such line (slice out of range).
func highlightedSegs(text string, spans []rowSpan, filename string) []contextSeg {
	tokens := highlightEvidence(text, filename)
	if len(tokens) == 0 {
		return splitSpans(text, spans)
	}
	var segs []contextSeg
	pos := 0
	for _, tok := range tokens {
		if pos >= len(text) {
			break
		}
		end := min(pos+len(tok.Text), len(text))
		segs = appendSpanSegs(segs, text, spans, pos, end, tok.Class)
		pos = end
	}
	// Chroma reproduced fewer bytes than the line: render the tail uncolored
	// but still match-lit, so no content is dropped.
	if pos < len(text) {
		segs = appendSpanSegs(segs, text, spans, pos, len(text), "")
	}
	return segs
}

// appendSpanSegs splits text[start:end) into runs at each change in match
// severity, tagging every run with class, and appends them to segs. Callers
// guarantee 0 <= start <= end <= len(text).
func appendSpanSegs(segs []contextSeg, text string, spans []rowSpan, start, end int, class string) []contextSeg {
	for i := start; i < end; {
		sev := spanSeverityAt(spans, i)
		j := i
		for j < end && spanSeverityAt(spans, j) == sev {
			j++
		}
		segs = append(segs, contextSeg{Text: text[i:j], Crit: sev, Class: class})
		i = j
	}
	return segs
}

// renderHexWindow renders one hex unit as `hexStride`-byte rows with the matched
// bytes lit. The unit's bytes begin at win.Offset.
func renderHexWindow(
	win *contextWindow, filterID string,
	findingsByID map[string]*finding, descByID map[string]string, annotated map[string]bool,
) contextBlock {
	block := contextBlock{Hex: true}
	for start := 0; start < len(win.Data); start += hexStride {
		if len(block.Rows) >= maxContextRows {
			break
		}
		row := win.Data[start:min(start+hexStride, len(win.Data))]
		rowBase := win.Offset + int64(start)
		spans, crit := spansForRow(findingsByID, rowBase, len(row), filterID)
		// Always emit hexStride cells, padding a short final row with blanks
		// ("  " = the width of a hex pair, " " for ascii). Every hex window then
		// has an identical, fully-populated grid, so the offset / hex / ascii
		// columns line up within a window and across files.
		hexCells := make([]contextSeg, hexStride)
		asciiCells := make([]contextSeg, hexStride)
		for k := range hexStride {
			if k >= len(row) {
				hexCells[k] = contextSeg{Text: "  "}
				asciiCells[k] = contextSeg{Text: " "}
				continue
			}
			b := row[k]
			sev := spanSeverityAt(spans, k)
			hexCells[k] = contextSeg{Text: fmt.Sprintf("%02x", b), Crit: sev}
			asciiCells[k] = contextSeg{Text: printableByte(b), Crit: sev}
		}
		block.Rows = append(block.Rows, contextRow{
			Loc:   fmt.Sprintf("0x%x", rowBase),
			Crit:  crit,
			Segs:  hexCells,
			ASCII: asciiCells,
			Annos: rowAnnos(findingsByID, rowBase, len(row), descByID, annotated),
		})
	}
	return block
}

// rowSpan is a matched byte range within a row's content [Start, End) at the
// given severity.
type rowSpan struct {
	Crit  string
	Start int
	End   int
}

// spansForRow resolves the finding spans that intersect a row whose content
// starts at byte offset base and is n bytes long, into row-relative spans.
// filterID, when set, keeps only that finding's spans. The second return is
// the strongest severity class touching the row (for the gutter), empty when
// none do.
func spansForRow(findings map[string]*finding, base int64, n int, filterID string) (spans []rowSpan, crit string) {
	topCrit := -1
	for id, f := range findings {
		if filterID != "" && id != filterID {
			continue
		}
		for _, sp := range f.Spans {
			off, length := sp[0], sp[1]
			if length <= 0 {
				length = 1
			}
			start := int(off - base)
			end := start + int(length)
			if end <= 0 || start >= n {
				continue
			}
			start = max(start, 0)
			end = min(end, n)
			sev := critIntToString(f.Crit)
			spans = append(spans, rowSpan{Start: start, End: end, Crit: sev})
			if f.Crit > topCrit {
				topCrit = f.Crit
				crit = sev
			}
		}
	}
	return spans, crit
}

// spanStartsInRow reports whether any span begins inside the row at base of
// length n, as opposed to merely running through it from an earlier row.
func spanStartsInRow(findings map[string]*finding, base int64, n int, filterID string) bool {
	for id, f := range findings {
		if filterID != "" && id != filterID {
			continue
		}
		for _, sp := range f.Spans {
			if sp[0] >= base && sp[0] < base+int64(n) {
				return true
			}
		}
	}
	return false
}

// spanSeverityAt returns the severity class of the span covering byte index k,
// or empty when none does. Used per-cell by the hex renderer.
func spanSeverityAt(spans []rowSpan, k int) string {
	for _, s := range spans {
		if k >= s.Start && k < s.End {
			return s.Crit
		}
	}
	return ""
}

// splitSpans cuts text into alternating plain and highlighted runs at the span
// boundaries. Overlapping or out-of-order spans are normalized by walking the
// text once and asking which span (if any) covers each rune boundary.
func splitSpans(text string, spans []rowSpan) []contextSeg {
	if len(spans) == 0 {
		return []contextSeg{{Text: text}}
	}
	var segs []contextSeg
	var b strings.Builder
	cur := ""
	flush := func() {
		if b.Len() > 0 {
			segs = append(segs, contextSeg{Text: b.String(), Crit: cur})
			b.Reset()
		}
	}
	for i := range len(text) {
		sev := spanSeverityAt(spans, i)
		if sev != cur {
			flush()
			cur = sev
		}
		b.WriteByte(text[i])
	}
	flush()
	return segs
}

// printableByte renders one byte for the hex view's ascii gutter: the character
// itself when printable ASCII, a dot otherwise — the hex-editor convention.
func printableByte(b byte) string {
	if b >= 0x20 && b < 0x7f {
		return string(rune(b))
	}
	return "."
}
