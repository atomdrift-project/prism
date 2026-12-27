package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Each bar a catch fails is named once, in the order the log applies them.
func TestFalloutMisses(t *testing.T) {
	c500 := uint16(500)
	tests := []struct {
		name string
		edit func(*feedRow)
		want []string
	}{
		{"clears every bar", func(*feedRow) {}, nil},
		{"L500 clears at cutoff 500", func(r *feedRow) { r.FiresAt, r.Cutoff = new(500), &c500 }, nil},
		{"L30 alone (legacy cutoff 25)", func(r *feedRow) { r.FiresAt = new(30) }, []string{"S6 alone"}},
		{"L501 alone (cutoff 500)", func(r *feedRow) { r.FiresAt, r.Cutoff = new(501), &c500 }, []string{"S6 alone"}},
		{"L900 alone (past S9=400)", func(r *feedRow) { r.FiresAt = new(900) }, []string{"past S9 alone"}},
		{"L120 with one accuser (legacy S7=100)", func(r *feedRow) { r.FiresAt, r.Accusers = new(120), []string{"osm"} }, []string{"S8, 1 sighting [OM]"}},
		{"no level", func(r *feedRow) { r.FiresAt = nil }, []string{"no level"}},
		{"benign sentinel", func(r *feedRow) { r.FiresAt = new(-1) }, []string{"no level"}},
		{"benign class", func(r *feedRow) { r.Classification = "benign" }, []string{"benign"}},
		{"no LLM read", func(r *feedRow) { r.LLMGrade = "" }, []string{"no LLM read"}},
		{"LLM disagrees", func(r *feedRow) { r.LLMGrade = "suspicious" }, []string{"LLM: suspicious"}},
		{"no summary", func(r *feedRow) { r.Why = "" }, []string{"no summary"}},
		{"reviewed bad needs no LLM", func(r *feedRow) { r.Why, r.LLMGrade, r.ReviewedBad = "", "", true }, nil},
		{"vetted clears every bar", func(r *feedRow) {
			r.Classification, r.FiresAt, r.LLMGrade, r.Why, r.Feed, r.FileType, r.Vetted = "suspicious", new(900), "suspicious", "", "bazaar", "pe", true
		}, nil},
		{"vetted but benign", func(r *feedRow) { r.Classification, r.Vetted = "benign", true }, []string{"benign"}},
		{"off-topic", func(r *feedRow) { r.Feed, r.FileType = "bazaar", "pe" }, []string{"off-topic"}},
		{
			"every bar",
			func(r *feedRow) { r.FiresAt, r.LLMGrade, r.Feed, r.FileType = new(50), "benign", "bazaar", "pe" },
			[]string{"S6 alone", "LLM: benign", "off-topic"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "evil", time.Hour)
			tc.edit(&r)
			if got := falloutMisses(&r, sensDefault); !slices.Equal(got, tc.want) {
				t.Errorf("falloutMisses = %q, want %q", got, tc.want)
			}
		})
	}
}

// Review and the log split the week's traceable catches between them: every
// one lands on exactly one page. Untraceable catches and other weeks' land on
// neither.
func TestReviewRowsComplementFallout(t *testing.T) {
	row := func(n byte, age time.Duration, edit func(*feedRow)) feedRow {
		r := hostileRow(shaN(n), "npm", "javascript", "O1(C)", string('a'+rune(n)), age)
		edit(&r)
		return r
	}
	rows := []feedRow{
		row(0, time.Hour, func(*feedRow) {}),                                // fallout
		row(1, 3*time.Hour, func(r *feedRow) { r.FiresAt = new(40) }),       // review
		row(2, 2*time.Hour, func(r *feedRow) { r.LLMGrade = "suspicious" }), // review, newer
		row(3, time.Hour, func(r *feedRow) { r.FiresAt, r.URLHost = new(40), "5.231.240.207" }),
		row(4, 10*24*time.Hour, func(r *feedRow) { r.FiresAt = new(40) }), // last week
		row(5, time.Hour, func(r *feedRow) { r.Why, r.Corroborated = "", true }),
	}
	week := falloutWeekOf(falloutTestNow, falloutTestNow)
	snapshot := slices.Clone(rows)

	got := reviewRows(rows, week, false)
	var shas []string
	for _, r := range got {
		shas = append(shas, r.SHA256)
		if len(r.Misses) == 0 || !r.ShowVerdict {
			t.Errorf("%s: misses %q, verdict shown %v", r.SHA256[:1], r.Misses, r.ShowVerdict)
		}
	}
	// Newest first.
	if want := []string{shaN(5), shaN(2), shaN(1)}; !slices.Equal(shas, want) {
		t.Errorf("review = %q, want %q", shas, want)
	}
	for _, r := range falloutRowsInWindow(rows, week, falloutAny, sensDefault) {
		if slices.Contains(shas, r.SHA256) {
			t.Errorf("%s is on both pages", r.SHA256[:1])
		}
	}
	if !slices.EqualFunc(rows, snapshot, func(a, b feedRow) bool { return a.Misses == nil && a.ShowVerdict == b.ShowVerdict }) {
		t.Error("reviewRows wrote to the snapshot's rows")
	}

	sighted := reviewRows(rows, week, true)
	if len(sighted) != 1 || sighted[0].SHA256 != shaN(5) {
		t.Errorf("sighted review = %v, want only the sighted catch", sighted)
	}
}

// A Review row shows each bar it missed ahead of its description.
func TestReviewRowRendersMisses(t *testing.T) {
	r := hostileRow(testSHAHero, "npm", "javascript", "O1(C)", "evil", time.Hour)
	r.Misses = []string{"S7 alone", "LLM: suspicious"}
	var b strings.Builder
	data := feedPageData{Title: "Review", Heading: "Review", List: reviewList, HasHopper: true, Rows: []feedRow{r}}
	if err := uploadTemplateForTest(t).Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if want := `<span class="miss">S7 alone</span><span class="miss">LLM: suspicious</span>`; !strings.Contains(b.String(), want) {
		t.Errorf("row missing %q", want)
	}
}

// Both Review feeds carry the page's near misses and why each missed Fallout;
// one drops the files with no PURL.
func TestReviewAtomFeeds(t *testing.T) {
	pkg := hostileRow(shaN(1), "npm", "javascript", "O1(C)", "evil", time.Hour)
	pkg.LLMGrade, pkg.FiresAt, pkg.PURLBase = "suspicious", new(40), "pkg:npm/evil"
	file := hostileRow(shaN(2), "npm", "javascript", "O1(C)", "dropper", 2*time.Hour)
	file.LLMGrade, file.FiresAt = "suspicious", new(40)
	caught := hostileRow(shaN(3), "npm", "javascript", "O1(C)", "caught", time.Hour)
	rows := []feedRow{file, caught, pkg}
	week := falloutWeekOf(falloutTestNow, falloutTestNow)

	tests := []struct {
		feed atomFeed
		pick weekRows
		want []string
	}{
		{reviewFeed, reviewFeedRows, []string{shaN(1), shaN(2)}},
		{reviewPURLFeed, reviewPURLFeedRows, []string{shaN(1)}},
	}
	for _, tt := range tests {
		t.Run(tt.feed.Path, func(t *testing.T) {
			picked := tt.pick(rows, week)
			var shas []string
			for i := range picked {
				shas = append(shas, picked[i].SHA256)
			}
			if !slices.Equal(shas, tt.want) {
				t.Fatalf("rows = %q, want %q", shas, tt.want)
			}
			out, err := buildAtomFeed(tt.feed, picked, "https://sha256.is", falloutTestNow)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"<title>" + tt.feed.Title + "</title>",
				"<id>https://sha256.is" + tt.feed.Path + "</id>",
				`href="https://sha256.is/review" rel="alternate"`,
				"missed fallout: S6 alone; LLM: suspicious",
			} {
				if !strings.Contains(string(out), want) {
					t.Errorf("feed missing %q", want)
				}
			}
		})
	}
}
