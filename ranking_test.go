package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// scripalFiles mirrors how cleave reports npm scripal 1.0.11 (sha 878962d1…):
// one hostile composite hoisted onto the tarball, its legs in two members, and
// a crowd of notable traits. The page named "Basename is uppercase README.md"
// second, because ties broke on the description's first letter (2026-12-20).
func scripalFiles() []cleaveFile {
	const (
		ffiID  = "micro-behaviors/dylib/load/ffi::ffi-library-bind"
		getID  = "micro-behaviors/communications/http/get::https-get"
		archID = "micro-behaviors/os/sysinfo/platform/arch::arch-x64"
		readme = "metadata/path/base/identity::uppercase-readme-md-basename"
	)
	return []cleaveFile{
		{
			ID: 0, SHA256: "tgz", Path: "scripal-1.0.11.tgz", FileType: "tgz",
			Findings: []finding{
				{ID: ffiID, Desc: "Binds a shared library through ffi.Library", Crit: 3, Conf: 0.9, From: []compactSource{{File: 1}}},
				{ID: getID, Desc: "Calls HTTP GET", Crit: 3, Conf: 0.9, From: []compactSource{{File: 2}}},
				{
					ID:   "objectives/execution/file-exec/download/native/script-stager::npm-install-hook-native-library-ffi-load",
					Desc: "Install hook fetches a native library that package code loads via FFI", Crit: 5, Conf: 0.95,
					From: []compactSource{{File: 1}}, Uses: []int{0, 1},
				},
			},
			Ctx: []contextWindow{{Offset: 0, Data: []byte{0x1f, 0x8b}}},
		},
		{
			ID: 1, Depth: 1, SHA256: "scripal", Path: "scripal-1.0.11.tgz!!package/scripal.js", FileType: "javascript",
			Findings: []finding{
				{ID: ffiID, Desc: "Binds a shared library through ffi.Library", Crit: 3, Conf: 0.9, Spans: [][2]int64{{900, 11}}},
				{ID: archID, Desc: "AMD64 architecture string", Crit: 3, Conf: 1, Spans: [][2]int64{{10, 3}}},
			},
			Ctx: []contextWindow{
				{Offset: 1, Addr: ptrInt64(10), Data: []byte("x64")},
				{Offset: 109, Addr: ptrInt64(900), Data: []byte("ffi.Library(libPath, {")},
			},
		},
		{
			ID: 2, Depth: 1, SHA256: "install", Path: "scripal-1.0.11.tgz!!package/install.js", FileType: "javascript",
			Findings: []finding{{ID: getID, Desc: "Calls HTTP GET", Crit: 3, Conf: 0.9, Spans: [][2]int64{{700, 9}}}},
			Ctx:      []contextWindow{{Offset: 31, Addr: ptrInt64(700), Data: []byte("https.get(currentUrl, (res) => {")}},
		},
		{
			ID: 3, Depth: 1, SHA256: "readme", Path: "scripal-1.0.11.tgz!!package/README.md", FileType: "markdown",
			Findings: []finding{{ID: readme, Desc: "Basename is uppercase README.md", Crit: 3, Conf: 1}},
		},
	}
}

func TestChipsPreferCompositeLegs(t *testing.T) {
	files := scripalFiles()
	markContainers(files)
	views, top, _ := buildFileViews(files)
	badges := resultBadges(top, files)
	if len(badges) != maxBadges {
		t.Fatalf("badges = %+v, want %d", badges, maxBadges)
	}
	if badges[0].Crit != "hostile" {
		t.Errorf("first badge = %+v, want the hostile composite", badges[0])
	}
	legs := []string{"Calls HTTP GET", "Binds a shared library through ffi.Library"}
	if !slices.Contains(legs, badges[1].Desc) {
		t.Errorf("second badge = %q, want a leg of the hostile composite", badges[1].Desc)
	}

	// The chips and the regions tell one story.
	var titles []string
	for _, v := range views {
		for _, w := range v.Windows {
			titles = append(titles, w.Title)
		}
	}
	for _, b := range badges {
		if !slices.Contains(titles, b.Desc) {
			t.Errorf("chip %q titles no region: %q", b.Desc, titles)
		}
	}
}

// Every chip of a sample with regions enough to go round titles one of them.
func TestChipsTitleRegions(t *testing.T) {
	for _, name := range []string{"paysafe-kyc-1.0.2.json", "solana-vigil-0.1.0.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		res := storedResult{RawLitmus: string(raw), Classification: "hostile"}
		data := prepareResultData(name, strings.Repeat("a", 64), &res)
		var titles []string
		for _, v := range data.FileViews {
			for _, w := range v.Windows {
				titles = append(titles, w.Title)
			}
		}
		if len(data.Badges) != maxBadges {
			t.Errorf("%s: badges = %+v, want %d", name, data.Badges, maxBadges)
		}
		for _, b := range data.Badges {
			if !slices.Contains(titles, b.Desc) {
				t.Errorf("%s: chip %q titles no region: %q", name, b.Desc, titles)
			}
		}
	}
}

// Beyond its three conclusions, a real sample's next chips are the evidence
// they rest on, not the facts of any package. This module has 226 notable
// traits; its README's name and an architecture string used to lead them.
func TestHeadlinePrefersBackedTraits(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "solana-vigil-0.1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var full litmusFullResponse
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}
	var report cleaveReport
	if err := json.Unmarshal(full.Raw, &report); err != nil {
		t.Fatal(err)
	}
	ranker := newTraitRanker(report.Files)
	notable := 0
	for _, c := range headlineTraits(report.Files, ranker, 8) {
		if c.crit > minNotableCrit {
			continue
		}
		notable++
		if b := ranker[traitKey{c.f.ID, c.host.ID}]; b.crit < minSuspiciousCrit {
			t.Errorf("chip %q (%s) backs no suspicious composite", c.desc, c.f.ID)
		}
	}
	if notable == 0 {
		t.Error("no notable trait ranked; the test checks nothing")
	}
}

func TestHeadlineUsesHierarchyWeightsWithinATier(t *testing.T) {
	findings := []finding{
		{ID: "well-known/app/utility::identity", Crit: 3, Conf: 0.90},
		{ID: "micro-behaviors/fs/write::write", Crit: 3, Conf: 0.93},
		{ID: "objectives/execution::launch", Crit: 3, Conf: 0.89},
		{ID: "well-known/malware/backdoor::identity", Crit: 3, Conf: 0.82},
		{ID: "micro-behaviors/fs/read::read", Crit: 3, Conf: 0.99},
		{ID: "metadata/signature/invalid::tampered", Crit: 4, Conf: 0.50},
	}
	chips := headlineTraits([]cleaveFile{{Findings: findings}}, nil, len(findings))
	got := make([]string, 0, len(chips))
	for _, chip := range chips {
		got = append(got, chip.f.ID)
	}
	want := []string{findings[5].ID, findings[4].ID, findings[3].ID, findings[2].ID, findings[0].ID, findings[1].ID}
	if !slices.Equal(got, want) {
		t.Errorf("headline order: got %q, want %q", got, want)
	}
}

func TestTraitStanding(t *testing.T) {
	composite := func(crit int, uses ...int) finding {
		return finding{ID: "objectives/x::c" + string(rune('0'+crit)), Crit: crit, Conf: 0.9, Uses: uses}
	}
	files := []cleaveFile{{ID: 7, Findings: []finding{
		{ID: "metadata/package/scripts::postinstall", Crit: 3, Conf: 0.8},
		{ID: "metadata/path/base::readme", Crit: 3, Conf: 1},
		{ID: "micro-behaviors/fs/write::w", Crit: 1, Conf: 0.8},
		composite(4, 0),
		composite(5, 3, 2), // rests on the suspicious composite, so on its leg too
		{ID: "objectives/x::cycle", Crit: 4, Conf: 1, Uses: []int{5, 99}},
	}}}
	r := newTraitRanker(files)
	for _, tc := range []struct {
		id   string
		crit int
		want standing
	}{
		{"metadata/package/scripts::postinstall", 3, standing{tier: 5, weight: 1.35}},
		{"metadata/path/base::readme", 3, standing{tier: 0, weight: 0.90}},
		{"metadata/path/base::forged", 4, standing{tier: 4, weight: 0.90}},
		{"micro-behaviors/fs/write::w", 1, standing{tier: 5, weight: 1.25}},
		{"third_party/SigBase/WEBSHELL", 5, standing{tier: 3, weight: 1}},
	} {
		if got := r.standing(7, tc.id, tc.crit, 1); got != tc.want {
			t.Errorf("standing(%s) = %+v, want %+v", tc.id, got, tc.want)
		}
	}
}

func TestTraitFamily(t *testing.T) {
	const id = "objectives/command-and-control/infrastructure/paste::pastebin/raw"
	for n, want := range map[int]string{
		3: "objectives/command-and-control/infrastructure",
		4: "objectives/command-and-control/infrastructure/paste",
		9: "objectives/command-and-control/infrastructure/paste",
	} {
		if got := traitFamily(id, n); got != want {
			t.Errorf("traitFamily(%d) = %q, want %q", n, got, want)
		}
	}
	decay := familyDecay{}
	decay.show(id)
	if got := decay.of(id); got != 0.25 {
		t.Errorf("a repeat weighs %v, want 0.25", got)
	}
	if got := decay.of(strings.Replace(id, "paste", "dns", 1)); got != 0.5 {
		t.Errorf("a sibling weighs %v, want 0.5", got)
	}
}
