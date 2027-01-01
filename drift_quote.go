package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	quoteLimit   = 3         // lines shown for one behavior
	quoteNear    = 32 << 10  // how far apart the lines of one behavior may be
	quoteLine    = 200       // a longer line is quoted by the statement
	quoteTelling = 2.0       // what a match must say to be worth a line
	quoteWord    = 12        // a longer word says no more
	quoteShort   = 5         // a shorter word can be a generated name
	quoteSpans   = 32        // places read for one rule in one file
	quoteDecoded = 20        // lines shown of decoded text
	quoteBlob    = 64        // shortest base64 worth decoding
	quoteMasked  = 12        // shortest text believed to be masked
	quoteMaxText = 256 << 10 // most text decoded from one blob
)

// A driftCite quotes a line for the behavior it shows, where the reader will
// find it. One with no Kind only stands beside those that show it.
type driftCite struct {
	Loc, Kind, Text string
}

// A driftSource is what one file shows of a behavior.
type driftSource struct {
	Path, SHA256, Place, Note string
	Rows                      []driftCite
}

// A driftQuote is a match that can be quoted.
type driftQuote struct {
	file       *cleaveFile
	path       string
	was        string // the line this replaced
	text, word string
	layers     []string
	line, col  int64 // col is 0 when the whole line is quoted
	start, end int64 // bytes of the file
	telling    float64
	key        byte
}

func (q *driftQuote) overlaps(other *driftQuote) bool {
	return q.file == other.file && q.start < other.end && other.start < q.end
}

// A driftQuoter finds the lines that show a behavior. Reports keep the bytes
// around a match but not what the rule looked for, and a match in decoded text
// can carry an offset into that text, so what is at a match has to speak for
// itself.
type driftQuoter struct {
	files  map[int]*cleaveFile // the newer release, by report ID
	pairs  map[*cleaveFile]*driftPair
	known  map[string]bool // rules the baseline matched too
	absent map[string]bool
	found  map[*finding][]driftQuote
	sorted map[*cleaveFile][]contextWindow
	counts map[driftWord]int
	before [][]byte // what was recorded of the baseline
}

type driftWord struct {
	file *cleaveFile
	word string
}

func newDriftQuoter(before, after []cleaveFile, pairs []driftPair) *driftQuoter {
	q := &driftQuoter{
		files: make(map[int]*cleaveFile), pairs: make(map[*cleaveFile]*driftPair), known: make(map[string]bool),
		absent: make(map[string]bool), found: make(map[*finding][]driftQuote), sorted: make(map[*cleaveFile][]contextWindow),
		counts: make(map[driftWord]int),
	}
	learn := func(file *cleaveFile) {
		for i := range file.Findings {
			q.known[file.Findings[i].ID] = true
		}
		for i := range file.Ctx {
			q.before = append(q.before, file.Ctx[i].Data)
		}
	}
	for i := range before {
		learn(&before[i])
	}
	for i := range after {
		q.files[after[i].ID] = &after[i]
	}
	for i := range pairs {
		p := &pairs[i]
		if p.old != nil {
			learn(p.old)
		}
		if p.new != nil {
			q.files[p.new.ID] = p.new
			q.pairs[p.new] = p
		}
	}
	return q
}

// quotes lists what f and the rules it is made of matched in file, or in the
// members an archive's finding came from.
func (q *driftQuoter) quotes(file *cleaveFile, f *finding) []driftQuote {
	type step struct {
		file *cleaveFile
		f    *finding
	}
	var all []driftQuote
	seen := make(map[*finding]bool)
	for next := []step{{file, f}}; len(next) > 0; {
		s := next[len(next)-1]
		next = next[:len(next)-1]
		if seen[s.f] {
			continue
		}
		seen[s.f] = true
		parts := 0
		for _, i := range s.f.Uses {
			if i >= 0 && i < len(s.file.Findings) {
				next = append(next, step{s.file, &s.file.Findings[i]})
				parts++
			}
		}
		if parts > 0 {
			continue
		}
		if len(s.f.Spans) > 0 {
			all = append(all, q.matches(s.file, s.f)...)
			continue
		}
		for _, from := range s.f.From {
			member := q.files[from.File]
			if member == nil || member == s.file {
				continue
			}
			for i := range member.Findings {
				if member.Findings[i].ID == s.f.ID {
					next = append(next, step{member, &member.Findings[i]})
				}
			}
		}
	}
	// Check the few that say most, as each is looked for in all of the baseline.
	slices.SortStableFunc(all, func(a, b driftQuote) int { return cmp.Compare(b.telling, a.telling) })
	all = slices.DeleteFunc(all[:min(len(all), 8*quoteLimit)], func(quote driftQuote) bool { return !q.isNew(quote.text) })
	slices.SortStableFunc(all, compareDriftQuotes)
	return all
}

func compareDriftQuotes(a, b driftQuote) int {
	return cmp.Or(strings.Compare(a.path, b.path), cmp.Compare(a.start, b.start), cmp.Compare(b.telling, a.telling))
}

// matches quotes what one rule matched in one file.
func (q *driftQuoter) matches(file *cleaveFile, f *finding) []driftQuote {
	if found, ok := q.found[f]; ok {
		return found
	}
	var found []driftQuote
	pair := q.pairs[file]
	if pair != nil {
		for _, span := range f.Spans[:min(len(f.Spans), quoteSpans)] {
			quote, ok := q.quote(file, span)
			if !ok {
				continue
			}
			// A rule the baseline matched as well can match a new place, but
			// in an old file only a recorded edit says that it is one.
			if pair.old != nil && !pair.edit(&quote) && q.known[f.ID] {
				continue
			}
			quote.path = pair.name
			if len(quote.layers) == 0 {
				quote.telling /= 1 + math.Log2(float64(q.count(file, quote.word)))
			}
			if q.known[f.ID] {
				quote.telling /= 3
			}
			if quote.telling >= quoteTelling || (len(quote.layers) > 0 && quote.key == 0) {
				found = append(found, quote)
			}
		}
	}
	q.found[f] = found
	return found
}

// count is how often a word was recorded in a file: a common one says little.
func (q *driftQuoter) count(file *cleaveFile, word string) int {
	key := driftWord{file, word}
	n, ok := q.counts[key]
	if !ok {
		for i := range file.Ctx {
			n += bytes.Count(file.Ctx[i].Data, []byte(word))
		}
		n = max(n, 1)
		q.counts[key] = n
	}
	return n
}

// isNew reports whether nothing recorded of the baseline has text.
func (q *driftQuoter) isNew(text string) bool {
	absent, checked := q.absent[text]
	if !checked {
		absent = !slices.ContainsFunc(q.before, func(data []byte) bool { return bytes.Contains(data, []byte(text)) })
		q.absent[text] = absent
	}
	return absent
}

// follow adds the next step of a release that starts one new file from
// another: where a quoted line names a new file, the line of that file which
// names a further one. It marks each file so named.
func (q *driftQuoter) follow(quotes, shown []driftQuote, named map[*cleaveFile]bool) []driftQuote {
	const shortest = 5 // a shorter name occurs by chance
	names := func(text string, self *cleaveFile) (files []*driftPair) {
		for _, pair := range q.pairs {
			base := extractBasename(pair.name)
			if pair.addedFile() && pair.new != self && len(base) >= shortest && strings.Contains(text, base) {
				files = append(files, pair)
			}
		}
		slices.SortFunc(files, func(a, b *driftPair) int { return strings.Compare(a.name, b.name) })
		return files
	}
	steps := quotes
	for i := range quotes {
		for _, target := range names(quotes[i].text, quotes[i].file) {
			named[target.new] = true
			step, ok := q.step(target, names)
			known := slices.Concat(shown, steps)
			if ok && !slices.ContainsFunc(known, func(other driftQuote) bool { return other.overlaps(&step) }) {
				steps = append(slices.Clip(steps), step)
			}
		}
	}
	return steps
}

// step quotes the last line of a file that names another new one.
func (q *driftQuoter) step(from *driftPair, names func(string, *cleaveFile) []*driftPair) (step driftQuote, ok bool) {
	for i := range from.new.Ctx {
		w := &from.new.Ctx[i]
		for _, pair := range names(string(w.Data), from.new) {
			base := extractBasename(pair.name)
			at := bytes.LastIndex(w.Data, []byte(base))
			quote, quoted := q.quote(from.new, [2]int64{w.byteBase() + int64(at), int64(len(base))})
			if quoted && len(quote.layers) == 0 && q.isNew(quote.text) {
				quote.path = from.name
				step, ok = quote, true
			}
		}
	}
	return step, ok
}

// edit reports whether a recorded edit added the quoted line, and notes the
// line of the same name that it replaced.
func (p *driftPair) edit(quote *driftQuote) bool {
	name := func(line string) string {
		at := strings.IndexAny(line, ":=")
		if at < 0 {
			return ""
		}
		return strings.TrimSpace(line[:at])
	}
	for i := range p.hunks {
		rows := p.hunks[i].rows
		if !slices.ContainsFunc(rows, func(row driftRow) bool {
			return row.Kind == "added" && row.offset <= quote.start && quote.start < row.offset+int64(len(row.Text))
		}) {
			continue
		}
		if same := name(quote.text); same != "" && quote.col == 0 {
			for _, row := range rows {
				if row.Kind == "removed" && name(row.Text) == same {
					quote.was = strings.TrimSpace(row.Text)
				}
			}
		}
		return true
	}
	return false
}

// quote reads the line at a match out of the recorded context.
func (q *driftQuoter) quote(file *cleaveFile, span [2]int64) (driftQuote, bool) {
	windows, ok := q.sorted[file]
	if !ok {
		windows = slices.DeleteFunc(slices.Clone(file.Ctx), func(w contextWindow) bool { return len(w.Data) == 0 })
		slices.SortStableFunc(windows, func(a, b contextWindow) int { return cmp.Compare(a.byteBase(), b.byteBase()) })
		q.sorted[file] = windows
	}
	i, _ := slices.BinarySearchFunc(windows, span[0]+1, func(w contextWindow, at int64) int { return cmp.Compare(w.byteBase(), at) })
	if i == 0 || span[1] <= 0 {
		return driftQuote{}, false
	}
	w := &windows[i-1]
	base, data := w.byteBase(), w.Data
	if span[0]-base >= int64(len(data)) {
		return driftQuote{}, false
	}
	start := int(span[0] - base)
	end := start + int(min(span[1], quoteLine, int64(len(data)-start)))
	quote := driftQuote{file: file}

	if isBinaryType(file.FileType) {
		start, end, quote.key = printableRun(data, start, end)
		text := slices.Clone(data[start:end])
		for i := range text {
			text[i] ^= quote.key
		}
		quote.text = strings.TrimSpace(string(text))
		quote.telling, quote.word = driftTelling(quote.text)
		if quote.key != 0 {
			quote.layers = []string{fmt.Sprintf("xor %#02x", quote.key)}
		}
		quote.start, quote.end = base+int64(start), base+int64(end)
		return quote, len(text) >= 4 && quote.telling > 0
	}

	first := bytes.LastIndexByte(data[:start], '\n') + 1
	last := len(data)
	if n := bytes.IndexByte(data[start:], '\n'); n >= 0 {
		last = start + n
	}
	quote.line, quote.col = w.Offset, 1
	if w.Line != nil {
		quote.line = *w.Line + int64(bytes.Count(data[:start], []byte{'\n'}))
		if first == 0 && w.Col != nil {
			quote.col = *w.Col
		}
	}
	if text, blob, layers := decodeAround(data[first:last], start-first); text != "" {
		quote.text, quote.layers, quote.word, quote.telling = text, layers, text, 2*quoteWord
		quote.col += int64(blob[0])
		quote.start, quote.end = base+int64(first+blob[0]), base+int64(first+blob[1])
		return quote, true
	}
	if misplaced(data, start, end) {
		return driftQuote{}, false
	}
	quote.telling, quote.word = driftTelling(string(data[start:min(end, last)]))
	// A window can begin or end inside a line, which is then a long one.
	cut := (first == 0 && quote.col > 1) || (last == len(data) && base+int64(last) < file.Size)
	from, to := first, last
	if cut || last-first > quoteLine {
		from, to = driftStatement(data[first:last], start-first, min(end, last)-first)
		from, to = first+from, first+to
		quote.col += int64(from - first)
	} else {
		quote.col = 0
		quote.telling *= 1.5
	}
	quote.start, quote.end = base+int64(from), base+int64(to)
	quote.text = strings.TrimSpace(string(data[from:to]))
	// Generated names stand beside letters that an obfuscator picked.
	if len(quote.word) <= quoteShort && strings.Contains(quote.text, "_0x") {
		quote.telling /= 2
	}
	return quote, quote.telling > 0 && quote.text != ""
}

// driftStrength is how much quotes say together.
func driftStrength(quotes []driftQuote) (sum float64) {
	for i := range quotes {
		sum += quotes[i].telling
	}
	return sum
}

// pickQuotes chooses the quotes that show a behavior best, in order, leaving out
// what is shown already. None means they do not amount to it. Keep the rules
// in sync with pick in scan/crates/drift/src/proof.rs.
func pickQuotes(crit int, apart bool, all, shown []driftQuote) []driftQuote {
	if len(all) == 0 {
		return nil
	}
	// A severe claim needs more than one line to rest on, unless one thing is
	// all its rule looks for.
	single := !slices.ContainsFunc(all, func(quote driftQuote) bool { return quote.word != all[0].word })
	enough := 1
	if crit >= minSuspiciousCrit && !apart && !single && !isBinaryType(all[0].file.FileType) && len(all[0].layers) == 0 {
		enough = 2
	}
	var best []driftQuote
	for i := range all {
		near := slices.Clone(all[i:])
		if !apart {
			near = slices.DeleteFunc(near, func(quote driftQuote) bool {
				return quote.file != all[i].file || quote.start-all[i].start > quoteNear
			})
		}
		slices.SortStableFunc(near, func(a, b driftQuote) int { return cmp.Compare(b.telling, a.telling) })
		var group []driftQuote
		for j := range near {
			quote := &near[j]
			// The same word again says nothing more, unless it is all there is.
			if !slices.ContainsFunc(group, func(kept driftQuote) bool {
				return kept.overlaps(quote) || (!single && (strings.Contains(kept.word, quote.word) || strings.Contains(quote.word, kept.word)))
			}) {
				group = append(group, *quote)
			}
		}
		if len(group) >= enough {
			group = slices.DeleteFunc(group, func(quote driftQuote) bool {
				return slices.ContainsFunc(shown, func(other driftQuote) bool { return other.overlaps(&quote) })
			})
			// A line that says far less than another only distracts from it.
			group = slices.DeleteFunc(group, func(quote driftQuote) bool { return 2*quote.telling < group[0].telling })
			group = group[:min(len(group), quoteLimit)]
			if driftStrength(group) > driftStrength(best) {
				best = group
			}
		}
		if apart {
			break
		}
	}
	// What is routine has to be plain to be worth showing.
	if crit < minSuspiciousCrit && !slices.ContainsFunc(best, func(quote driftQuote) bool { return quote.telling >= 2*quoteTelling }) {
		return nil
	}
	slices.SortStableFunc(best, compareDriftQuotes)
	return best
}

// sources lays quotes out by file.
func (q *driftQuoter) sources(quotes []driftQuote) []driftSource {
	var sources []driftSource
	for i := range quotes {
		quote := &quotes[i]
		source := driftSource{Path: quote.path, SHA256: quote.file.SHA256}
		decoded := len(quote.layers) > 0 && quote.key == 0
		switch {
		case decoded:
			source.Place = fmt.Sprintf(":%d:%d", quote.line, quote.col)
			source.Note = fmt.Sprintf("decoded from %s characters of %s", commaInt(quote.end-quote.start), strings.Join(quote.layers, ", then "))
		case quote.key != 0:
			source.Note = "hidden by " + quote.layers[0]
		case quote.col > 0:
			source.Note = fmt.Sprintf("line %s, by column", commaInt(quote.line))
		default:
		}
		if n := len(sources); decoded || n == 0 || sources[n-1].Path != source.Path || sources[n-1].Note != source.Note {
			sources = append(sources, source)
		}
		rows := &sources[len(sources)-1].Rows
		switch {
		case decoded:
			n := 0
			for line := range strings.Lines(quote.text) {
				n++
				if n > quoteDecoded {
					break
				}
				// The rest of it is there to be read, and could be anyone's.
				line = strings.TrimRight(line, "\r\n")
				kind := ""
				if telling, _ := driftTelling(line); telling >= quoteWord && q.isNew(strings.TrimSpace(line)) {
					kind = "added"
				}
				*rows = append(*rows, driftCite{strconv.Itoa(n), kind, driftText(line)})
			}
		case isBinaryType(quote.file.FileType):
			*rows = append(*rows, driftCite{"0x" + strconv.FormatInt(quote.start, 16), "added", driftText(quote.text)})
		default:
			if quote.was != "" {
				*rows = append(*rows, driftCite{"", "removed", driftText(quote.was)})
			}
			*rows = append(*rows, driftCite{strconv.FormatInt(cmp.Or(quote.col, quote.line), 10), "added", driftText(quote.text)})
		}
	}
	return sources
}

// driftText spells out what would not print, or would reorder what does.
func driftText(s string) string {
	var b strings.Builder
	for _, r := range truncateRunes(strings.ToValidUTF8(s, string(utf8.RuneError)), quoteLine) {
		if r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	return b.String()
}

// driftStatement is the part of a long line around a match, from where its
// statement or entry begins to where that ends. Keep in sync with excerpt in
// scan/crates/drift/src/proof.rs.
func driftStatement(line []byte, from, to int) (start, end int) {
	const left, right, shortest = 40, 72, 16
	start = from
	if at := bytes.LastIndexAny(line[max(0, from-left):from], ";{},"); at >= 0 {
		start = max(0, from-left) + at + 1
	}
	limit := min(len(line), max(to, start+right))
	end, depth := limit, 0
	for i := start; i < limit; i++ {
		c := line[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		default:
		}
		if i < to {
			continue
		}
		// The bracket that held all of this is not part of it.
		if depth < 0 && (c == ')' || c == ']') {
			return start, i
		}
		if !strings.ContainsRune(";,}{", rune(c)) {
			continue
		}
		end = i
		if c != ',' {
			end++
		}
		if i-start >= shortest && (depth < 0 || (depth == 0 && c != '}')) {
			break
		}
	}
	return start, end
}

func isWordByte[C byte | rune](c C) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// misplaced reports whether a match splits the words at both of its ends, or
// begins inside a generated name. No rule asks for that: its offset belongs to
// text decoded from the file.
func misplaced(data []byte, start, end int) bool {
	if start == 0 || !isWordByte(data[start-1]) || !isWordByte(data[start]) {
		return false
	}
	if end < len(data) && isWordByte(data[end-1]) && isWordByte(data[end]) {
		return true
	}
	first := start
	for first > 0 && isWordByte(data[first-1]) {
		first--
	}
	return bytes.Contains(data[first:start], []byte("0x")) || (first == start-1 && data[first] == '0' && data[start] == 'x')
}

// decodeAround decodes the base64 literal around at, and what that compresses,
// when it holds text.
func decodeAround(line []byte, at int) (text string, blob [2]int, layers []string) {
	encoded := func(c byte) bool { return c != '_' && c != '$' && (isWordByte(c) || c == '+' || c == '/' || c == '=') }
	from, to := at, at
	for from > 0 && encoded(line[from-1]) {
		from--
	}
	for to < len(line) && encoded(line[to]) {
		to++
	}
	// What is cut off cannot be told from what is whole.
	if to-from < quoteBlob || from == 0 || to == len(line) {
		return "", blob, nil
	}
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(line[from:to]), "="))
	if err != nil {
		return "", blob, nil
	}
	layers = []string{"base64"}
	if r, err := gzip.NewReader(bytes.NewReader(data)); err == nil {
		if data, err = io.ReadAll(io.LimitReader(r, quoteMaxText)); err != nil {
			return "", blob, nil
		}
		layers = append(layers, "gzip")
	}
	if !utf8.Valid(data) || bytes.ContainsFunc(data, func(r rune) bool { return r < ' ' && !strings.ContainsRune("\t\r\n", r) }) {
		return "", blob, nil
	}
	return strings.TrimSpace(string(data)), [2]int{from, to}, layers
}

// printableRun widens a match in a binary to the text around it, which one
// byte may mask.
func printableRun(data []byte, start, end int) (from, to int, key byte) {
	widen := func(key byte) (int, int) {
		// Masked or not, text ends where the file has a zero.
		shown := func(c byte) bool { return c != 0 && c^key >= ' ' && c^key <= '~' }
		if slices.ContainsFunc(data[start:end], func(c byte) bool { return !shown(c) }) {
			return start, start
		}
		a, b := start, end
		for a > 0 && shown(data[a-1]) {
			a--
		}
		for b < len(data) && shown(data[b]) {
			b++
		}
		return a, b
	}
	if from, to = widen(0); from < to {
		return from, to, 0
	}
	best := 0
	for k := 1; k < 256; k++ {
		a, b := widen(byte(k))
		if b-a < quoteMasked {
			continue
		}
		text := make([]byte, b-a)
		score := 0
		for i, c := range data[a:b] {
			text[i] = c ^ byte(k)
			// Any key turns text into characters, but not into the usual ones.
			if (text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z') || (text[i] >= '0' && text[i] <= '9') || strings.IndexByte(" _/.:;=%,()-", text[i]) >= 0 {
				score++
			} else {
				score -= 4
			}
		}
		if telling, _ := driftTelling(string(text)); telling > 0 && 2*score > len(text) && score > best {
			best, from, to, key = score, a, b, byte(k)
		}
	}
	return from, to, key
}

// driftTelling measures the most telling word of a match: one that someone
// chose, and not one that a language or a tool put there.
func driftTelling(text string) (telling float64, word string) {
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return !isWordByte(r) && !strings.ContainsRune("./:%-", r)
	}) {
		w = strings.Trim(w, ".:-")
		letters := 0
		for _, r := range w {
			if r|0x20 >= 'a' && r|0x20 <= 'z' {
				letters++
			}
		}
		if len(w) <= 2 || strings.HasPrefix(w, "0x") || strings.Contains(w, "_0x") || (len(w) < quoteWord && 2*letters <= len(w)) ||
			strings.Contains(strings.ToLower(w), "abcdefgh") || isEncodedWord(w) {
			continue
		}
		switch w {
		case "function", "return", "const", "while", "true", "false", "async", "await", "this", "null", "void", "else",
			"typeof", "undefined", "value", "import", "export", "require", "default", "var", "let", "new":
			continue
		default:
		}
		if n := float64(min(len(w), quoteWord)); n > telling {
			telling, word = n, w
		}
	}
	return telling, word
}

// isEncodedWord reports whether a word changes case, or from letters to
// digits, too often to have been written by a person. Obfuscators also name
// things with a few letters of either case.
func isEncodedWord(w string) bool {
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	changes := 0
	for i := 1; i < len(w); i++ {
		a, b := w[i-1], w[i]
		if (lower(a) && upper(b)) || ((lower(a) || upper(a)) && b >= '0' && b <= '9') {
			changes++
		}
	}
	if len(w) <= quoteShort && strings.ContainsFunc(w[1:], unicode.IsUpper) && strings.ContainsFunc(w, unicode.IsLower) {
		return true
	}
	return changes > 1 && 4*changes > len(w)
}

// driftCheck is a shell command that prints what a quote hides in the artifact.
// It is empty when a name in it would need quoting: the artifact chose those
// names, and a reader will paste this. Keep in sync with command in
// scan/src/drift/card/evidence.rs.
func driftCheck(artifact string, quote *driftQuote) string {
	plain := func(name string) bool {
		return name != "" && name[0] != '-' && !strings.ContainsFunc(name, func(r rune) bool {
			return (!isWordByte(r) && !strings.ContainsRune("./@+~-", r)) || r == '$'
		})
	}
	if !plain(artifact) || len(quote.layers) == 0 {
		return ""
	}
	start := strconv.FormatInt(quote.start+1, 10)
	var open string
	switch {
	case strings.Contains(quote.file.Path, "!!"):
		_, member, _ := strings.Cut(quote.file.Path, "!!")
		if !plain(member) {
			return ""
		}
		name := artifact
		if path.Ext(name) == ".gz" || path.Ext(name) == ".xz" || path.Ext(name) == ".bz2" {
			name = strings.TrimSuffix(name, path.Ext(name))
		}
		switch path.Ext(name) {
		case ".tgz", ".tar", ".crate":
			open = "tar -xOf " + artifact + " " + member
		case ".zip", ".whl", ".jar", ".vsix", ".nupkg":
			open = "unzip -p " + artifact + " " + member
		default:
			return ""
		}
		open += " | tail -c +" + start
	default:
		open = "tail -c +" + start + " " + artifact
	}
	steps := []string{open, "head -c " + strconv.FormatInt(quote.end-quote.start, 10)}
	if quote.key != 0 {
		return strings.Join(append(steps, fmt.Sprintf(`perl -pe '$_^="\x%02x"x length'`, quote.key)), " | ")
	}
	for _, layer := range quote.layers {
		steps = append(steps, map[string]string{"base64": "base64 -d", "gzip": "gunzip"}[layer])
	}
	return strings.Join(steps, " | ")
}
