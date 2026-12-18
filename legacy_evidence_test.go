package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestPrepareResultDataV6InlineArchive covers stripped v6 archive reports in
// hopper (such as Mojolicious-9.46.tar.gz, fe473d2…6aac), where `raw.files`
// holds only the depth-0 archive entry with `ts`, inline `e` snippets, and `el`
// member/offset references (`"14"`, `"14:3ab5"`).
func TestPrepareResultDataV6InlineArchive(t *testing.T) {
	sha := "fe473d2cae6d2defe950180282073656825ad05db44f0bc8c484215e2d716aac"
	raw := `{
		"ml":{"v":"7","lvl":0,"prob":1,"files":[{"id":0,"lvl":0,"prob":1}]},
		"raw":{"v":8,"files":[{
			"id":0,"depth":0,"path":"Mojolicious-9.46.tar.gz","type":"tar.gz",
			"sha":"` + sha + `","size":964283,"f":"O₃(As₃C₃Xe)",
			"ts":[
				{
					"i":"objectives/command-and-control/beacon/network/http::direct-http-c2-ip-url",
					"d":"Direct HTTP C2 infrastructure with IP URL","l":4,"c":0.90,
					"e":["->url","->cookie(","  $tx->req->url->parse('http://213.133.102.53/perldoc/Mojolicious"],
					"el":["14","14","14"]
				},
				{
					"i":"micro-behaviors/communications/http/url/external-ip::url-external-ip-script",
					"d":"URL pinned to external IPv4","l":4,"c":0.90,
					"e":["http://213.133.102.53/"],"el":["14:3ab5"]
				},
				{
					"i":"micro-behaviors/communications/ip/literal::external-ipv4-script",
					"d":"Hardcoded external IPv4 address","l":4,"c":0.85,
					"e":["213.133.102.53"],"el":["14:3b3e"]
				},
				{
					"i":"micro-behaviors/communications/ip/literal::http-ip-url-source-literal",
					"d":"HTTP URL with IP address","l":3,"c":0.95,
					"e":["http://213.133.102.53"],"el":["14:3ab5"]
				},
				{
					"i":"objectives/anti-static/obfuscation/code-metrics/identifiers::perl-excessive-single-char-vars",
					"d":"High Perl single-character identifier ratio","l":4,"c":0.70,
					"e":["identifiers.single_char_ratio = 0.56"],"el":["12"]
				},
				{
					"i":"micro-behaviors/data/db/influxdb::influxdb-token-auth-header",
					"d":"InfluxDB token authorization header","l":3,"c":0.92,
					"e":["Authorization => 'Token"],"el":["29"]
				},
				{
					"i":"metadata/import/perl::io-socket-unix",
					"d":"imports IO::Socket::UNIX","l":2,
					"e":["IO::Socket::UNIX"],"el":["40"]
				}
			]
		}]}
	}`

	data := prepareResultData("Mojolicious-9.46.tar.gz", sha, &storedResult{
		RawLitmus:      raw,
		Classification: "hostile",
		SizeBytes:      964283,
	})

	if len(data.FileViews) != 1 {
		t.Fatalf("FileViews = %d, want 1 solo view", len(data.FileViews))
	}
	view := data.FileViews[0]
	if !view.Solo {
		t.Error("stripped container fallback should mark Solo so the archive name is not repeated on every card")
	}
	if len(view.Windows) != maxEvidenceBlocks {
		t.Fatalf("Windows = %d, want %d", len(view.Windows), maxEvidenceBlocks)
	}

	var titles []string
	for _, w := range view.Windows {
		titles = append(titles, w.Title)
	}
	// All four crit-4 suspicious findings lead, and the redundant crit-3 match
	// at 14:3ab5 yields its slot to a distinct notable finding.
	wantTitles := []string{
		"Direct HTTP C2 infrastructure with IP URL",
		"URL pinned to external IPv4",
		"Hardcoded external IPv4 address",
		"High Perl single-character identifier ratio",
		"InfluxDB token authorization header",
	}
	for i, want := range wantTitles {
		if titles[i] != want {
			t.Errorf("window[%d].Title = %q, want %q (all=%q)", i, titles[i], want, titles)
		}
	}

	// Bare numeric member ID "14" must not leak as a bogus line number, while
	// "14:3ab5" normalizes to hex offset 0x3ab5.
	if view.Windows[0].Range != "" || view.Windows[0].Blocks[0].Rows[0].Loc != "" {
		t.Errorf("bare file id 14 leaked as location: range=%q loc=%q",
			view.Windows[0].Range, view.Windows[0].Blocks[0].Rows[0].Loc)
	}
	if got := view.Windows[0].Blocks[0].Rows[2].Segs[0].Text; strings.HasPrefix(got, "  ") {
		t.Errorf("leading orphan indent was not stripped: %q", got)
	}
	if view.Windows[1].Range != "0x3ab5" || view.Windows[1].Blocks[0].Rows[0].Loc != "0x3ab5" {
		t.Errorf("14:3ab5 location = range %q / loc %q, want 0x3ab5",
			view.Windows[1].Range, view.Windows[1].Blocks[0].Rows[0].Loc)
	}

	if len(data.Badges) != 2 || data.Badges[0].Desc != wantTitles[0] || data.Badges[1].Desc != wantTitles[1] {
		t.Errorf("Badges = %+v, want top two suspicious findings", data.Badges)
	}

	// Render through the real result.html template to ensure no empty-evidence
	// fallback or legacy findings list appears.
	tmpl := resultTemplateForTest(t)
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("template execute: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		`class="region file-card"`,
		"Direct HTTP C2 infrastructure with IP URL",
		"http://213.133.102.53/perldoc/Mojolicious",
		"0x3ab5",
		"line hit hit-suspicious",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}
	if strings.Contains(html, "No evidence locations recorded") {
		t.Error("rendered HTML still shows 'No evidence locations recorded'")
	}
}

// TestInlineArchiveMemberAttribution verifies v5 `archive:<path>` locations
// (with `:value:<key>`, `:<line>:<col>`, and `:0x<hex>` suffixes) and resolved
// v6 `<id>:<hex>` member references attribute regions to their member files and
// apply syntax highlighting.
func TestInlineArchiveMemberAttribution(t *testing.T) {
	sha := strings.Repeat("a", 64)
	memberSHA := strings.Repeat("b", 64)
	raw := `{
		"ml":{"v":"7","lvl":10,"prob":0.98,"files":[{"id":0,"lvl":10,"prob":0.98},{"id":1,"lvl":10,"prob":0.98}]},
		"raw":{"v":8,"files":[
			{
				"id":0,"depth":0,"path":"bundle.tar.gz","type":"tar.gz","sha":"` + sha + `",
				"ts":[
					{
						"i":"objectives/persistence/login/account/create::useradd-command-base",
						"d":"Creates a system user account","l":4,"c":0.85,
						"e":["\n             useradd -m attacker\n"],
						"el":["archive:pkg/scripts/setup.sh:12:5"]
					},
					{
						"i":"objectives/execution/interpreter/script/npm::npm-postinstall-script",
						"d":"npm postinstall hook present","l":3,"c":1.0,
						"e":["node install.js"],
						"el":["archive:pkg/package.json:value:scripts.postinstall"]
					},
					{
						"i":"micro-behaviors/process/create/shell::node-exec",
						"d":"Spawns shell command","l":4,"c":0.95,
						"e":["child_process.exec(cmd)"],
						"el":["1:1a0"]
					}
				]
			},
			{
				"id":1,"depth":1,"pid":0,"path":"bundle.tar.gz!!pkg/install.js","type":"javascript","sha":"` + memberSHA + `"
			}
		]}
	}`

	data := prepareResultData("bundle.tar.gz", sha, &storedResult{
		RawLitmus:      raw,
		Classification: "hostile",
	})
	if len(data.FileViews) != 3 {
		t.Fatalf("FileViews = %d, want 3 member views: %+v", len(data.FileViews), data.FileViews)
	}
	byFile := make(map[string]fileView, len(data.FileViews))
	for _, v := range data.FileViews {
		if v.Solo {
			t.Errorf("archive member view %q must not set Solo", v.Filename)
		}
		byFile[v.Filename] = v
	}

	js, ok := byFile["install.js"]
	if !ok || js.SHA256 != memberSHA || len(js.Windows) != 1 || js.Windows[0].Range != "0x1a0" {
		t.Fatalf("install.js view = %+v, want SHA %s and range 0x1a0", js, memberSHA)
	}
	hasClass := false
	for _, seg := range js.Windows[0].Blocks[0].Rows[0].Segs {
		if seg.Class != "" {
			hasClass = true
			break
		}
	}
	if !hasClass {
		t.Errorf("install.js snippet was not chroma-highlighted: %+v", js.Windows[0].Blocks[0].Rows[0].Segs)
	}

	sh, ok := byFile["setup.sh"]
	if !ok || len(sh.Windows) != 1 || sh.Windows[0].Range != "line 12" || sh.Windows[0].Blocks[0].Rows[0].Loc != "12" {
		t.Fatalf("setup.sh view = %+v, want line 12", sh)
	}

	pkg, ok := byFile["package.json"]
	if !ok || len(pkg.Windows) != 1 || pkg.Windows[0].Range != "scripts.postinstall" {
		t.Fatalf("package.json view = %+v, want range scripts.postinstall", pkg)
	}
}

// TestEarlyV7InlineEvAndDeferredGuard covers early-v7 `find` entries carrying
// `ev` on a hash-named script (chroma lexer chosen from FileType), duplicate
// snippet suppression, per-region match folding, and the deferred-members guard.
func TestEarlyV7InlineEvAndDeferredGuard(t *testing.T) {
	sha := strings.Repeat("e", 64)
	body := func(truncated string) string {
		return `{
			"ml":{"v":"7","lvl":0,"prob":0.99,"files":[{"id":0,"lvl":0,"prob":0.99}]},
			"raw":{` + truncated + `"files":[{
				"id":0,"depth":0,"path":"` + sha + `","type":"shell","sha":"` + sha + `",
				"find":[
					{
						"id":"micro-behaviors/communications/ip/literal::external-ipv4-http-url",
						"desc":"HTTP URL with raw external IPv4 host","crit":4,"conf":0.9,
						"ev":["http://188.132.232.81/"]
					},
					{
						"id":"micro-behaviors/fs/chmod/executable/dangerous::generic-shell-chmod",
						"desc":"Dangerous chmod values (world-writable)","crit":3,"conf":1.0,
						"ev":["chmod 777 M"]
					},
					{
						"id":"micro-behaviors/fs/chmod/executable/dangerous::shell-777",
						"desc":"chmod 777 (world-writable+executable)","crit":3,"conf":0.8,
						"ev":["chmod 777 M"]
					},
					{
						"id":"micro-behaviors/process/create/local-exec::local-execution",
						"desc":"Executes files from current directory","crit":3,"conf":0.95,
						"ev":["./m1","./m2","./m3","./m4","./m5","./m6"]
					}
				]
			}]}
		}`
	}

	// While truncated is true (waiting on /file/{sha}/members), prepareResultData
	// holds off on inline fallback so the hydrated append will not duplicate cards.
	deferred := prepareResultData(sha, sha, &storedResult{
		RawLitmus:      body(`"truncated":true,`),
		Classification: "hostile",
	})
	if len(deferred.FileViews) != 0 {
		t.Fatalf("deferred FileViews = %d, want 0 until members hydrate", len(deferred.FileViews))
	}

	ready := prepareResultData(sha, sha, &storedResult{
		RawLitmus:      body(""),
		Classification: "hostile",
	})
	if len(ready.FileViews) != 1 {
		t.Fatalf("ready FileViews = %d, want 1", len(ready.FileViews))
	}
	wins := ready.FileViews[0].Windows
	// Duplicate "chmod 777 M" rule is suppressed, leaving 3 distinct regions.
	if len(wins) != 3 {
		t.Fatalf("Windows = %d, want 3 (duplicate snippet suppressed): %+v", len(wins), wins)
	}
	// The 6-match finding folds after maxInlineMatches (4) with a Gap of 2.
	var execRows []contextRow
	for _, w := range wins {
		if w.Title == "Executes files from current directory" {
			execRows = w.Blocks[0].Rows
		}
	}
	if len(execRows) != maxInlineMatches+1 || execRows[maxInlineMatches].Gap != 2 {
		t.Fatalf("folded rows = %+v, want %d rows plus Gap=2", execRows, maxInlineMatches)
	}
}

// TestV7WindowNotesBackfillSpans covers mid-June 2026 v7 reports where `ctx`
// carries Z85 bytes (`b`) and match spans live in `ctx[].n` (`{i, o, z}`)
// rather than `find[].spans`.
func TestV7WindowNotesBackfillSpans(t *testing.T) {
	// Z85("HelloWorld") decodes to 8 bytes: 86 4f d2 6f b5 59 f7 5b.
	sha := strings.Repeat("f", 64)
	raw := `{
		"ml":{"v":"7","lvl":5,"prob":0.97,"files":[{"id":0,"lvl":5,"prob":0.97}]},
		"raw":{"files":[{
			"id":0,"dp":0,"path":"loader.exe","type":"pe","sha":"` + sha + `","sz":1024,
			"find":[
				{
					"id":"objectives/command-and-control/channel/tunnel/dns::dotnet-udp-dns-client",
					"desc":".NET UDP DNS client","crit":4,"conf":0.9
				}
			],
			"ctx":[
				{
					"l":64,"b":"HelloWorld","x":true,
					"n":[{"i":"objectives/command-and-control/channel/tunnel/dns::dotnet-udp-dns-client","c":4,"o":66,"z":4}]
				}
			]
		}]}
	}`

	data := prepareResultData("loader.exe", sha, &storedResult{
		RawLitmus:      raw,
		Classification: "hostile",
	})
	if len(data.FileViews) != 1 || len(data.FileViews[0].Windows) != 1 {
		t.Fatalf("FileViews = %+v, want 1 PE hex region", data.FileViews)
	}
	win := data.FileViews[0].Windows[0]
	if win.Title != ".NET UDP DNS client" || win.Crit != "suspicious" {
		t.Errorf("window title/crit = %q/%q, want .NET UDP DNS client / suspicious", win.Title, win.Crit)
	}
	row := win.Blocks[0].Rows[0]
	if row.Loc != "0x40" || row.Crit != "suspicious" {
		t.Fatalf("hex row loc/crit = %q/%q, want 0x40/suspicious", row.Loc, row.Crit)
	}
	// Bytes 2..5 (offset 66..70 relative to base 64) must be lit suspicious.
	if row.Segs[1].Crit != "" || row.Segs[2].Crit != "suspicious" || row.Segs[5].Crit != "suspicious" || row.Segs[6].Crit != "" {
		t.Errorf("hex cells lit wrong: %+v", row.Segs[:8])
	}
}

// TestLegacyTsDefaultConfidence confirms omitted `"c"` in v4–v6 `ts` entries
// unmarshals as cleave's 0.5 default rather than 0, while explicit 0 stays 0.
func TestLegacyTsDefaultConfidence(t *testing.T) {
	var implicit, explicit finding
	if err := json.Unmarshal([]byte(`{"i":"objectives/x::y","l":4,"e":["tok"]}`), &implicit); err != nil {
		t.Fatalf("unmarshal implicit: %v", err)
	}
	if implicit.Conf != 0.5 {
		t.Errorf("implicit ts Conf = %v, want 0.5", implicit.Conf)
	}
	if err := json.Unmarshal([]byte(`{"id":"objectives/x::y","crit":4,"conf":0}`), &explicit); err != nil {
		t.Fatalf("unmarshal explicit: %v", err)
	}
	if explicit.Conf != 0 {
		t.Errorf("explicit v8 Conf = %v, want 0", explicit.Conf)
	}
}
