package main

// Pre-ctx cleave reports (versions 4–6 `ts` and early version 7 `find`) store
// matched snippets inline on each finding (`e` / `ev`) paired with compact
// location strings (`el` / `loc`) instead of Z85/byte-text `ctx` windows.
//
// These helpers turn those inline snippets into the same fileView / fileWindow
// evidence regions that modern reports render, ranked by severity and taxonomy
// signal, syntax-highlighted with chroma, and capped to maxEvidenceBlocks so
// legacy samples in hopper read like modern ones without extra database reads.

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// maxInlineMatches bounds how many distinct snippets a single legacy finding
// renders inside one region; any remainder collapses into a fold gap row.
const maxInlineMatches = 4

// maxGutterCh is the widest token that fits in the 40px `.ln` gutter at 11px
// monospace without encroaching on the source column; wider offsets appear in
// the region header's Range instead.
const maxGutterCh = 6

type inlineLoc struct {
	sourceGroup string
	memberPath  string
	memberSHA   string
	memberType  string
	headerPos   string
	gutterLoc   string
	dedupeKey   string
	isLine      bool
	isMember    bool
}

type inlineMatch struct {
	sourceGroup string
	joined      string
	headerPos   string
	gutterLoc   string
	dedupeKey   string
	lines       []string
	isLine      bool
}

type inlineCand struct {
	f          *finding
	host       *cleaveFile
	targetKey  string
	targetPath string
	targetSHA  string
	targetType string
	title      string
	matches    []inlineMatch
	score      int
	crit       int
	isMember   bool
}

type inlineFileGroup struct {
	key      string
	path     string
	filename string
	fileType string
	sha      string
	anchor   string
	windows  []fileWindow
	maxCrit  int
	maxScore int
	isMember bool
}

// buildInlineFileViews synthesizes evidence regions from findings that carry
// legacy inline snippets (`e` / `ev`). Returns nil when no notable+ finding
// carries usable inline evidence.
func buildInlineFileViews(files []cleaveFile) ([]fileView, []topTrait, contentOmitted) {
	idToFile := make(map[int]*cleaveFile, len(files))
	pathToFile := make(map[string]*cleaveFile, len(files))
	for i := range files {
		idToFile[files[i].ID] = &files[i]
		if files[i].Depth > 0 {
			pathToFile[displayPath(files[i].Path)] = &files[i]
		}
	}

	cands := collectInlineCands(files, pathToFile, idToFile)
	if len(cands) == 0 {
		return nil, nil, contentOmitted{}
	}

	selected, droppedResults := selectInlineCands(cands)
	if len(selected) == 0 {
		return nil, nil, contentOmitted{}
	}

	groups := groupInlineByFile(selected)
	var omitted contentOmitted
	omitted.Results = droppedResults
	if len(groups) > maxFilesShown {
		for i := maxFilesShown; i < len(groups); i++ {
			omitted.Files++
			omitted.Results += len(groups[i].windows)
		}
		groups = groups[:maxFilesShown]
	}

	renderedBySHA := make(map[string]string, len(groups))
	renderedByPath := make(map[string]string, len(groups))
	views := make([]fileView, 0, len(groups))
	for i := range groups {
		g := &groups[i]
		if g.sha != "" {
			renderedBySHA[g.sha] = g.anchor
		}
		if g.path != "" {
			renderedByPath[g.path] = g.anchor
		}
		views = append(views, fileView{
			Path:     g.path,
			Filename: g.filename,
			FileType: g.fileType,
			SHA256:   g.sha,
			Anchor:   g.anchor,
			Crit:     critIntToString(g.maxCrit),
			Windows:  g.windows,
		})
	}
	if len(views) == 1 && !groups[0].isMember {
		views[0].Solo = true
	}

	top := buildInlineTopTraits(files, idToFile, pathToFile, renderedBySHA, renderedByPath)
	return views, top, omitted
}

func collectInlineCands(
	files []cleaveFile, pathToFile map[string]*cleaveFile, idToFile map[int]*cleaveFile,
) []inlineCand {
	best := make(map[string]*inlineCand)
	for i := range files {
		host := &files[i]
		if host.Depth > 0 && maxCritInFile(host) < minContentCrit {
			continue
		}
		for j := range host.Findings {
			f := &host.Findings[j]
			if f.Crit < minNotableCrit || len(f.Evidence) == 0 || isOffsetZeroNoise(f) || inherited(f, idToFile) {
				continue
			}
			cand, ok := buildInlineCand(f, host, pathToFile, idToFile)
			if !ok {
				continue
			}
			if prev, exists := best[f.ID]; exists && prev.score >= cand.score {
				continue
			}
			best[f.ID] = &cand
		}
	}
	out := make([]inlineCand, 0, len(best))
	for _, cand := range best {
		out = append(out, *cand)
	}
	slices.SortStableFunc(out, func(a, b inlineCand) int {
		return cmp.Or(
			cmp.Compare(b.score, a.score),
			cmp.Compare(a.title, b.title),
			cmp.Compare(a.f.ID, b.f.ID),
		)
	})
	return out
}

func buildInlineCand(
	f *finding, host *cleaveFile, pathToFile map[string]*cleaveFile, idToFile map[int]*cleaveFile,
) (inlineCand, bool) {
	type parsedPair struct {
		loc   inlineLoc
		lines []string
	}
	pairs := make([]parsedPair, 0, len(f.Evidence))
	primaryGroup := ""
	var primaryLoc inlineLoc
	hasPrimary := false

	for k, rawEv := range f.Evidence {
		lines := cleanInlineSnippet(rawEv)
		if len(lines) == 0 {
			continue
		}
		rawLoc := ""
		if k < len(f.Locations) {
			rawLoc = f.Locations[k]
		}
		loc := parseInlineLoc(rawLoc, host, pathToFile, idToFile)
		pairs = append(pairs, parsedPair{loc: loc, lines: lines})
		if !hasPrimary || (!primaryLoc.isMember && loc.isMember) {
			primaryGroup = loc.sourceGroup
			primaryLoc = loc
			hasPrimary = true
		}
	}
	if len(pairs) == 0 {
		return inlineCand{}, false
	}

	seen := make(map[string]bool, len(pairs))
	matches := make([]inlineMatch, 0, len(pairs))
	for i := range pairs {
		p := &pairs[i]
		if p.loc.sourceGroup != primaryGroup {
			continue
		}
		joined := strings.Join(p.lines, "\n")
		mk := joined + "\x00" + p.loc.headerPos
		if seen[mk] {
			continue
		}
		seen[mk] = true
		matches = append(matches, inlineMatch{
			sourceGroup: p.loc.sourceGroup,
			joined:      joined,
			headerPos:   p.loc.headerPos,
			gutterLoc:   p.loc.gutterLoc,
			dedupeKey:   p.loc.dedupeKey,
			lines:       p.lines,
			isLine:      p.loc.isLine,
		})
	}
	if len(matches) == 0 {
		return inlineCand{}, false
	}

	title := f.Desc
	if title == "" {
		title = traitChipID(f.ID)
	}
	cand := inlineCand{
		f:       f,
		host:    host,
		title:   title,
		matches: matches,
		crit:    f.Crit,
		score:   inlineScore(f, matches),
	}
	if primaryLoc.isMember {
		cand.isMember = true
		cand.targetPath = primaryLoc.memberPath
		cand.targetSHA = primaryLoc.memberSHA
		cand.targetType = primaryLoc.memberType
		if cand.targetSHA != "" {
			cand.targetKey = "sha:" + cand.targetSHA
		} else {
			cand.targetKey = "member:" + cand.targetPath
		}
	} else {
		cand.isMember = host.Depth > 0
		cand.targetPath = displayPath(host.Path)
		cand.targetSHA = host.SHA256
		cand.targetType = host.FileType
		if host.SHA256 != "" {
			cand.targetKey = "sha:" + host.SHA256
		} else {
			cand.targetKey = "host:" + strconv.Itoa(host.ID)
		}
	}
	return cand, true
}

func inlineScore(f *finding, matches []inlineMatch) int {
	score := f.Crit * 1000000
	if !traitIsVendor(f.ID) {
		score += 100000
	}
	conf := f.Conf
	if conf <= 0 {
		conf = 0.5
	}
	score += int(conf*1000+0.5) * 50
	if !allMetricMatches(matches) {
		score += 20
	}
	if traitIsTelling(f.ID) {
		score += 10
	} else if strings.HasPrefix(f.ID, "metadata/") {
		score -= 10
	}
	return score
}

// selectInlineCands picks up to maxEvidenceBlocks distinct findings, skipping
// weaker findings whose every snippet or pinpointed match location is already
// shown by a higher-ranked region.
func selectInlineCands(cands []inlineCand) (kept []inlineCand, omitted int) {
	seenTitles := make(map[string]bool, maxEvidenceBlocks)
	seenLocs := make(map[string]bool, maxEvidenceBlocks*2)
	seenSnippets := make(map[string]bool, maxEvidenceBlocks*2)

	eligible := 0
	for i := range cands {
		cand := cands[i]
		if seenTitles[cand.title] {
			continue
		}
		fresh := make([]inlineMatch, 0, len(cand.matches))
		for _, m := range cand.matches {
			if (m.dedupeKey != "" && seenLocs[m.dedupeKey]) || seenSnippets[m.joined] {
				continue
			}
			fresh = append(fresh, m)
		}
		if len(fresh) == 0 {
			continue
		}
		eligible++
		if len(kept) == maxEvidenceBlocks {
			continue
		}
		cand.matches = fresh
		seenTitles[cand.title] = true
		for _, m := range fresh {
			if m.dedupeKey != "" {
				seenLocs[m.dedupeKey] = true
			}
			seenSnippets[m.joined] = true
		}
		kept = append(kept, cand)
	}
	return kept, max(eligible-len(kept), 0)
}

func groupInlineByFile(selected []inlineCand) []inlineFileGroup {
	byKey := make(map[string]int, len(selected))
	groups := make([]inlineFileGroup, 0, len(selected))

	for i := range selected {
		cand := &selected[i]
		idx, ok := byKey[cand.targetKey]
		if !ok {
			idx = len(groups)
			byKey[cand.targetKey] = idx
			filename := extractBasename(cand.targetPath)
			groups = append(groups, inlineFileGroup{
				key:      cand.targetKey,
				path:     cand.targetPath,
				filename: filename,
				fileType: cand.targetType,
				sha:      cand.targetSHA,
				anchor:   inlineAnchor(cand.targetSHA, cand.targetPath, idx),
				maxCrit:  cand.crit,
				maxScore: cand.score,
				isMember: cand.isMember,
			})
		}
		g := &groups[idx]
		if cand.crit > g.maxCrit {
			g.maxCrit = cand.crit
		}
		if cand.score > g.maxScore {
			g.maxScore = cand.score
		}
		g.windows = append(g.windows, renderInlineWindow(cand, g.filename, g.fileType))
	}

	slices.SortStableFunc(groups, func(a, b inlineFileGroup) int {
		return cmp.Or(cmp.Compare(b.maxCrit, a.maxCrit), cmp.Compare(b.maxScore, a.maxScore))
	})
	return groups
}

func renderInlineWindow(cand *inlineCand, filename, fileType string) fileWindow {
	crit := critIntToString(cand.crit)
	lexFile := lexerFilename(filename, fileType)
	shown := cand.matches
	omitted := 0
	if len(shown) > maxInlineMatches {
		omitted = len(shown) - maxInlineMatches
		shown = shown[:maxInlineMatches]
	}

	rows := make([]contextRow, 0, len(shown)+1)
	for _, m := range shown {
		baseLine, hasLine := int64(0), false
		if m.isLine {
			if parsed, err := strconv.ParseInt(m.gutterLoc, 10, 64); err == nil {
				baseLine, hasLine = parsed, true
			}
		}
		for li, text := range m.lines {
			if len(rows) >= maxContextRows {
				break
			}
			loc := ""
			if li == 0 {
				loc = m.gutterLoc
			} else if hasLine {
				loc = fitGutter(strconv.FormatInt(baseLine+int64(li), 10))
			}
			clip := clipSourceLine(text, 0)
			rows = append(rows, contextRow{
				Loc:   loc,
				Crit:  crit,
				Segs:  highlightedSegs(clip.Text, nil, lexFile),
				Lead:  clip.Lead,
				Trail: clip.Trail,
			})
		}
	}
	if omitted > 0 {
		rows = append(rows, contextRow{Gap: omitted})
	}

	return fileWindow{
		Title:  cand.title,
		Crit:   crit,
		Range:  inlineWindowRange(shown),
		Blocks: []contextBlock{{Rows: rows}},
	}
}

func inlineWindowRange(matches []inlineMatch) string {
	var positions []string
	for _, m := range matches {
		if m.headerPos != "" && !slices.Contains(positions, m.headerPos) {
			positions = append(positions, m.headerPos)
		}
	}
	if len(positions) == 0 {
		return ""
	}
	if len(positions) == 1 {
		return positions[0]
	}
	allLines := true
	var minLine, maxLine int64
	for i, p := range positions {
		numStr, ok := strings.CutPrefix(p, "line ")
		if !ok {
			allLines = false
			break
		}
		n, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			allLines = false
			break
		}
		if i == 0 || n < minLine {
			minLine = n
		}
		if i == 0 || n > maxLine {
			maxLine = n
		}
	}
	if allLines {
		if minLine == maxLine {
			return "line " + strconv.FormatInt(minLine, 10)
		}
		return "lines " + strconv.FormatInt(minLine, 10) + "–" + strconv.FormatInt(maxLine, 10)
	}

	allHex := true
	var minOff, maxOff uint64
	for i, p := range positions {
		hexStr, ok := strings.CutPrefix(p, "0x")
		if !ok {
			allHex = false
			break
		}
		n, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			allHex = false
			break
		}
		if i == 0 || n < minOff {
			minOff = n
		}
		if i == 0 || n > maxOff {
			maxOff = n
		}
	}
	if allHex {
		if minOff == maxOff {
			return "0x" + strconv.FormatUint(minOff, 16)
		}
		return "0x" + strconv.FormatUint(minOff, 16) + "–0x" + strconv.FormatUint(maxOff, 16)
	}
	return positions[0]
}

func buildInlineTopTraits(
	files []cleaveFile,
	idToFile map[int]*cleaveFile,
	pathToFile map[string]*cleaveFile,
	renderedBySHA map[string]string,
	renderedByPath map[string]string,
) []topTrait {
	tcands := headlineTraits(files, newTraitRanker(files), maxTopTraits)
	top := make([]topTrait, len(tcands))
	for i, c := range tcands {
		top[i] = topTrait{
			Desc:    c.desc,
			Crit:    critIntToString(c.crit),
			Sources: inlineTraitSources(c.f, c.host, pathToFile, idToFile, renderedBySHA, renderedByPath),
		}
	}
	return top
}

func inlineTraitSources(
	f *finding,
	host *cleaveFile,
	pathToFile map[string]*cleaveFile,
	idToFile map[int]*cleaveFile,
	renderedBySHA map[string]string,
	renderedByPath map[string]string,
) []compositeLink {
	for _, rawLoc := range f.Locations {
		loc := parseInlineLoc(rawLoc, host, pathToFile, idToFile)
		if loc.isMember {
			anchor := renderedByPath[loc.memberPath]
			if anchor == "" && loc.memberSHA != "" {
				anchor = renderedBySHA[loc.memberSHA]
			}
			return []compositeLink{{
				Label:  extractBasename(loc.memberPath),
				Anchor: anchor,
				Loc:    strings.TrimPrefix(loc.headerPos, "line "),
			}}
		}
		if loc.headerPos != "" {
			return []compositeLink{{
				Label:  extractBasename(host.Path),
				Anchor: renderedBySHA[host.SHA256],
				Loc:    strings.TrimPrefix(loc.headerPos, "line "),
			}}
		}
	}
	rendered := make(map[string]bool, len(renderedBySHA))
	for sha := range renderedBySHA {
		rendered[sha] = true
	}
	return traitSources(f, host, idToFile, rendered)
}

// cleanInlineSnippet trims outer newlines, removes trailing horizontal
// whitespace, and strips common leading indentation across non-empty lines so
// isolated single-line regex captures align cleanly in the code block while
// multi-line snippets preserve their relative indentation.
func cleanInlineSnippet(raw string) []string {
	trimmed := strings.Trim(raw, "\r\n")
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, "\n")
	lines := make([]string, 0, len(parts))
	for _, p := range parts {
		lines = append(lines, strings.TrimRight(p, " \t\r"))
	}
	for len(lines) > 0 && lines[0] == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	indent := -1
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		n := 0
		for n < len(ln) && (ln[n] == ' ' || ln[n] == '\t') {
			n++
		}
		if indent < 0 || n < indent {
			indent = n
		}
	}
	if indent > 0 {
		for i, ln := range lines {
			if len(ln) >= indent {
				lines[i] = ln[indent:]
			}
		}
	}
	return lines
}

// parseInlineLoc interprets every compact location form emitted by pre-ctx
// cleave reports (`archive:<path>[:…]`, `<file-id>[:<hex>]`, `embedded@…`,
// `value:<key>`, `offset:<n>`, and hex offsets).
func parseInlineLoc(
	raw string, host *cleaveFile, pathToFile map[string]*cleaveFile, idToFile map[int]*cleaveFile,
) inlineLoc {
	loc := strings.TrimSpace(raw)
	if loc == "" || loc == "unknown" {
		return inlineLoc{sourceGroup: "host"}
	}
	if after, ok := strings.CutPrefix(loc, "archive:"); ok {
		return parseArchiveInlineLoc(after, pathToFile)
	}
	if id, ok := parseLocationID(loc); ok {
		out := inlineLoc{sourceGroup: "id:" + strconv.Itoa(id)}
		if target := idToFile[id]; target != nil && target.ID != host.ID {
			out.memberPath = displayPath(target.Path)
			out.memberSHA = target.SHA256
			out.memberType = target.FileType
			out.isMember = out.memberPath != ""
			if out.isMember {
				out.sourceGroup = "member:" + out.memberPath
			}
		}
		if fileTok, rest, hasColon := strings.Cut(loc, ":"); hasColon {
			if off := normalizeHexOffset(rest); off != "" {
				out.headerPos = off
				out.gutterLoc = fitGutter(off)
				out.dedupeKey = fileTok + ":" + off
			}
		}
		return out
	}
	if emb, ok := strings.CutPrefix(loc, "embedded@"); ok {
		out := inlineLoc{sourceGroup: "host"}
		if off := parseEmbeddedOffset(emb); off != "" {
			out.headerPos = off
			out.gutterLoc = fitGutter(off)
			out.dedupeKey = "emb:" + off
		}
		return out
	}
	if key, ok := strings.CutPrefix(loc, "value:"); ok && key != "" {
		return inlineLoc{sourceGroup: "host", headerPos: key, dedupeKey: "value:" + key}
	}
	if offStr, ok := strings.CutPrefix(loc, "offset:"); ok {
		out := inlineLoc{sourceGroup: "host"}
		if off := normalizeOffsetToken(offStr); off != "" {
			out.headerPos = off
			out.gutterLoc = fitGutter(off)
			out.dedupeKey = "off:" + off
		}
		return out
	}
	if strings.HasPrefix(loc, "0x") || strings.HasPrefix(loc, "0X") || isBareHexWithAlpha(loc) {
		if off := normalizeHexOffset(loc); off != "" {
			return inlineLoc{
				sourceGroup: "host",
				headerPos:   off,
				gutterLoc:   fitGutter(off),
				dedupeKey:   "off:" + off,
			}
		}
	}
	return inlineLoc{sourceGroup: "host"}
}

func parseArchiveInlineLoc(after string, pathToFile map[string]*cleaveFile) inlineLoc {
	member := after
	var out inlineLoc

	switch {
	case strings.Contains(after, ":value:"):
		var key string
		member, key, _ = strings.Cut(after, ":value:")
		if key != "" {
			out.headerPos = key
			out.dedupeKey = "archive:" + member + ":value:" + key
		}
	case strings.Contains(after, ":embedded@"):
		var emb string
		member, emb, _ = strings.Cut(after, ":embedded@")
		if off := parseEmbeddedOffset(emb); off != "" {
			out.headerPos = off
			out.gutterLoc = fitGutter(off)
			out.dedupeKey = "archive:" + member + ":" + off
		}
	default:
		if prefix, lineStr, ok := cutTrailingLineCol(after); ok {
			member = prefix
			out.headerPos = "line " + lineStr
			out.gutterLoc = fitGutter(lineStr)
			out.isLine = out.gutterLoc != ""
			out.dedupeKey = "archive:" + after
		} else if idx := strings.LastIndex(after, ":0x"); idx > 0 {
			if off := normalizeHexOffset(after[idx+1:]); off != "" {
				member = after[:idx]
				out.headerPos = off
				out.gutterLoc = fitGutter(off)
				out.dedupeKey = "archive:" + member + ":" + off
			}
		}
	}

	target := pathToFile[member]
	if target == nil {
		target = pathToFile[strings.ReplaceAll(member, "!", "!!")]
	}
	if target != nil {
		out.memberPath = displayPath(target.Path)
		out.memberSHA = target.SHA256
		out.memberType = target.FileType
	} else {
		out.memberPath = displayPath(strings.ReplaceAll(member, "!", "!!"))
	}
	out.isMember = out.memberPath != ""
	if out.isMember {
		out.sourceGroup = "member:" + out.memberPath
	} else {
		out.sourceGroup = "host"
	}
	return out
}

func cutTrailingLineCol(s string) (prefix, lineStr string, ok bool) {
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon <= 0 {
		return "", "", false
	}
	col := s[lastColon+1:]
	if !isPositiveDecimal(col) {
		return "", "", false
	}
	prevColon := strings.LastIndexByte(s[:lastColon], ':')
	if prevColon <= 0 {
		return "", "", false
	}
	line := s[prevColon+1 : lastColon]
	if !isPositiveDecimal(line) {
		return "", "", false
	}
	return s[:prevColon], line, true
}

func isPositiveDecimal(s string) bool {
	if s == "" {
		return false
	}
	hasNonZero := false
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		if s[i] != '0' {
			hasNonZero = true
		}
	}
	return hasNonZero
}

func parseEmbeddedOffset(emb string) string {
	outer, inner, hasColon := strings.Cut(emb, ":")
	if hasColon && inner != "" && inner != "unknown" {
		if off := normalizeHexOffset(inner); off != "" {
			return off
		}
	}
	if off := normalizeHexOffset(outer); off != "" && off != "0x0" {
		return off
	}
	return ""
}

func normalizeOffsetToken(tok string) string {
	if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") || isBareHexWithAlpha(tok) {
		return normalizeHexOffset(tok)
	}
	n, err := strconv.ParseUint(tok, 10, 64)
	if err != nil {
		return ""
	}
	return "0x" + strconv.FormatUint(n, 16)
}

func normalizeHexOffset(tok string) string {
	hexPart := strings.TrimPrefix(strings.TrimPrefix(tok, "0x"), "0X")
	if hexPart == "" {
		return ""
	}
	n, err := strconv.ParseUint(hexPart, 16, 64)
	if err != nil {
		return ""
	}
	return "0x" + strconv.FormatUint(n, 16)
}

func isBareHexWithAlpha(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	hasAlpha := false
	for i := range len(s) {
		ch := s[i]
		switch {
		case ch >= '0' && ch <= '9':
		case ch >= 'a' && ch <= 'f', ch >= 'A' && ch <= 'F':
			hasAlpha = true
		default:
			return false
		}
	}
	return hasAlpha
}

func fitGutter(s string) string {
	if len(s) <= maxGutterCh {
		return s
	}
	return ""
}

func allMetricMatches(matches []inlineMatch) bool {
	for _, m := range matches {
		if len(m.lines) != 1 || !looksLikeMetricLine(m.lines[0]) {
			return false
		}
	}
	return len(matches) > 0
}

// looksLikeMetricLine detects cleave's synthetic `<group>.<metric> = <number>`
// diagnostic strings so real code matches tiebreak ahead of metrics.
func looksLikeMetricLine(line string) bool {
	lhs, rhs, ok := strings.Cut(line, " = ")
	if !ok || !strings.Contains(lhs, ".") || strings.ContainsAny(lhs, " \t'\"()") {
		return false
	}
	_, err := strconv.ParseFloat(rhs, 64)
	return err == nil
}

func inlineAnchor(sha, path string, idx int) string {
	if sha != "" {
		return "file-" + sha
	}
	var b strings.Builder
	b.WriteString("file-")
	for i := range len(path) {
		ch := path[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
			b.WriteByte(ch)
		default:
			b.WriteByte('-')
		}
	}
	if b.Len() == len("file-") {
		b.WriteString(strconv.Itoa(idx))
	}
	return b.String()
}

// lexerFilename selects a filename chroma can lex: the file's own name when it
// has a recognized extension, else a synthetic filename derived from cleave's
// detected file type (for hash-named samples with no extension).
func lexerFilename(filename, fileType string) string {
	if filename != "" && matchLexer(filename) != nil {
		return filename
	}
	switch strings.ToLower(fileType) {
	case "python":
		return "sample.py"
	case "javascript", "js":
		return "sample.js"
	case "typescript", "ts":
		return "sample.ts"
	case "perl":
		return "sample.pl"
	case "shell", "sh", "bash", "zsh":
		return "sample.sh"
	case "php":
		return "sample.php"
	case "ruby":
		return "sample.rb"
	case "go":
		return "sample.go"
	case "rust":
		return "sample.rs"
	case "c":
		return "sample.c"
	case "cpp", "c++":
		return "sample.cpp"
	case "java":
		return "sample.java"
	case "csharp", "c#":
		return "sample.cs"
	case "powershell", "ps1":
		return "sample.ps1"
	case "lua":
		return "sample.lua"
	case "yaml", "yml":
		return "sample.yaml"
	case "json", "pkginfo", "pkg-info", "package.json":
		return "sample.json"
	case "html":
		return "sample.html"
	case "xml":
		return "sample.xml"
	default:
		return filename
	}
}
