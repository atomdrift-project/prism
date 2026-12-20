package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// A PURL beside no evidence of publication is called theoretical on the file's
// page. The first case is 504f4c97…, a simulation hopper named from the
// wheel's filename.
func TestTheoreticalPURLNote(t *testing.T) {
	const purl = "pkg:pypi/solana-rpc-helpers"
	for _, tt := range []struct {
		name string
		res  storedResult
		want bool
	}{
		{"nothing but a PURL", storedResult{PURLBase: purl, Version: "0.3.2"}, true},
		{"malware download site", storedResult{PURLBase: purl, SourceURL: "https://mb-api.abuse.ch/api/v1/"}, true},
		{"fetched", storedResult{PURLBase: purl, SourceURL: "https://files.pythonhosted.org/packages/x.whl"}, false},
		{"on record", storedResult{PURLBase: purl, Registry: registryInfo{Author: "alice"}}, false},
		{"recovered", storedResult{PURLBase: purl, OriginalURL: "https://files.pythonhosted.org/packages/x.whl"}, false},
		{"no PURL", storedResult{}, false},
	} {
		data := singleFileData()
		data.ShortProv = shortProvenance(provenanceGroups(testSHARow, "x.whl", &tt.res), "")
		var buf bytes.Buffer
		if err := resultTemplateForTest(t).Execute(&buf, data); err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := strings.Contains(buf.String(), `<p class="prov-note">Theoretical PURL`); got != tt.want {
			t.Errorf("%s: warned = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestTheoreticalPackage(t *testing.T) {
	bare := feedRow{Version: "1.0"}
	fetched := feedRow{Version: "1.0", URLHost: "files.pythonhosted.org"}
	corpus := feedRow{Version: "1.0", URLHost: "mb-api.abuse.ch"}
	dated := feedRow{Version: "1.0", Published: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	for _, tt := range []struct {
		name  string
		shown []feedRow
		want  bool
	}{
		{"no files", nil, false},
		{"no evidence", []feedRow{bare, corpus}, true},
		{"one fetched", []feedRow{bare, fetched}, false},
		{"one dated", []feedRow{bare, dated}, false},
	} {
		v := newPackageView("pkg:pypi/thing", "1.0", tt.shown, tt.shown)
		if v.Theoretical != tt.want {
			t.Errorf("%s: Theoretical = %v, want %v", tt.name, v.Theoretical, tt.want)
		}
		var buf bytes.Buffer
		if err := uploadTemplateForTest(t).Execute(&buf, feedPageData{Package: v}); err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := strings.Contains(buf.String(), `<dd class="warn">Theoretical PURL`); got != tt.want {
			t.Errorf("%s: warned = %v, want %v", tt.name, got, tt.want)
		}
	}
}
