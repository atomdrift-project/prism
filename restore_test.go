package main

import (
	"bytes"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// An upload of a file hopper knows is sent on only when hopper has no copy of
// it, its own or inside an archive; once hopper has stored it, a rescan is
// asked for. The upload's own answer, graded under a name the uploader chose,
// never becomes the page's.
func TestUploadRestoresLostFile(t *testing.T) {
	w := newTestStore(t)
	pkg, script := evilPackage(t, w)
	const content, path = "package bytes", "bad/npm/evil-1.0.0.tgz"

	sent, refreshed := make(chan string, 1), make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/x-ndjson")
		if r.URL.Query().Get("refresh") == "1" {
			if notStored(r.Context(), pkg) {
				t.Error("a rescan was asked for before hopper had the bytes")
			}
			refreshed <- r.URL.Query().Get("sha256")
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upload: %v", err)
		}
		sent <- string(body)
		if _, err := rw.Write(resultBody(t, []map[string]any{{"sha256": pkg, "size": 13, "type": "text"}}, nil)); err != nil {
			t.Errorf("write answer: %v", err)
		}
	}))
	defer srv.Close()
	oldAddr, oldClient, oldCache := beamlineAPIAddr, beamlineClient, cache
	oldPoll := restorePoll
	beamlineAPIAddr, beamlineClient, restorePoll = srv.URL, srv.Client(), time.Millisecond
	cache = openLocalFSCache[storedResult]("restore-test", t.TempDir(), "restore test cache")
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Errorf("close cache: %v", err)
		}
		beamlineAPIAddr, beamlineClient, cache, restorePoll = oldAddr, oldClient, oldCache, oldPoll
	})

	upload := func() {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		file, err := mw.CreateFormFile("file", "notes.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, content); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		part, err := multipart.NewReader(&body, mw.Boundary()).NextPart()
		if err != nil {
			t.Fatal(err)
		}
		rw := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/upload", http.NoBody)
		serveUploadedFile(t.Context(), rw, r, part, maxUploadSize, time.Now(), slog.New(slog.DiscardHandler))
		if rw.Code != http.StatusSeeOther || rw.Header().Get("Location") != "/"+pkg {
			t.Errorf("upload answered %d to %q, want a redirect to the file's page", rw.Code, rw.Header().Get("Location"))
		}
	}

	if notStored(t.Context(), pkg) || notStored(t.Context(), script) {
		t.Error("a stored archive, or its member, reads as not stored")
	}
	upload()
	if len(sent) != 0 {
		t.Error("an upload of a stored file was sent on")
	}

	if err := w.Unlocate(t.Context(), pkg, path); err != nil {
		t.Fatal(err)
	}
	if !notStored(t.Context(), pkg) || !notStored(t.Context(), script) {
		t.Error("a lost archive, or its member, reads as stored")
	}
	upload()
	if got := <-sent; got != content {
		t.Errorf("sent on %q, want the uploaded bytes", got)
	}
	if _, ok := restoring.Load(pkg); !ok {
		t.Error("the file's page does not say it is being restored")
	}
	if _, found, err := cache.Get(t.Context(), pkg); err != nil || found {
		t.Errorf("the upload's own analysis became the page's (found %v, err %v)", found, err)
	}
	// Scan hands the bytes to hopper some time after it answers.
	if _, err := w.Ingest(t.Context(), []store.Arrival{{SHA256: digest(content), Size: 13, Path: path}}, store.QueueNew); err != nil {
		t.Fatal(err)
	}
	if got := <-refreshed; got != pkg {
		t.Errorf("rescan asked for %q, want %q", got, pkg)
	}
	for range 1000 {
		if _, busy := restoring.Load(pkg); !busy {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, busy := restoring.Load(pkg); busy {
		t.Error("still restoring after the rescan was asked for")
	}
	if _, found, err := cache.Get(t.Context(), pkg); err != nil || found {
		t.Errorf("the upload's own analysis became the page's (found %v, err %v)", found, err)
	}
	if _, inFlight := uploadsInFlight.Load(pkg); inFlight {
		t.Error("a file with a verdict shows as being analyzed")
	}
}

// A hostile or suspicious verdict older than five months says it may be wrong,
// and offers what can be done about it: a rescan, or an upload of a file
// hopper no longer has.
func TestOutdatedVerdictBanner(t *testing.T) {
	tmpl := resultTemplateForTest(t)
	const warning, rescan, upload, sorry = "ancient version of Atomdrift", `id="outdated-rescan"`, `<label for="file-input">Upload</label>`, "Sorry, we no longer have the original"
	old, recent := time.Now().AddDate(0, -5, -1), time.Now().AddDate(0, -5, 1)
	for _, tc := range []struct {
		name      string
		class     string
		at        time.Time
		reviewed  bool
		notStored bool
		restoring bool
		uploads   bool
		want      []string
	}{
		{name: "old hostile", class: "hostile", at: old, uploads: true, want: []string{warning, rescan}},
		{name: "old suspicious", class: "suspicious", at: old, uploads: true, want: []string{warning, rescan}},
		{name: "old benign", class: "benign", at: old, uploads: true},
		{name: "recent hostile", class: "hostile", at: recent, uploads: true},
		{name: "old, settled by a review", class: "hostile", at: old, reviewed: true, uploads: true},
		{name: "old and lost", class: "hostile", at: old, notStored: true, uploads: true, want: []string{warning, upload, sorry}},
		{name: "old and lost, uploads off", class: "hostile", at: old, notStored: true, want: []string{warning, sorry}},
		{name: "being restored", class: "hostile", at: old, notStored: true, restoring: true, uploads: true, want: []string{`id="restoring"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &storedResult{
				Classification: tc.class, AnalyzedAt: tc.at, CreatedAt: tc.at, CachedAt: time.Now(), SizeBytes: 149790,
				RawLitmus: `{"raw":{"files":[{"sha":"root","type":"png"}]}}`,
			}
			if tc.reviewed {
				res.Reviewed = &hopper.LookupReview{}
			}
			d := prepareResultData("sample.exe", strings.Repeat("a", 64), res)
			d.NotStored, d.Restoring, d.Chrome.UploadEnabled = tc.notStored, tc.restoring, tc.uploads
			d.RefreshAllowed = d.RefreshAllowed && !tc.notStored
			var buf bytes.Buffer
			if err := tmpl.Execute(&buf, d); err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{warning, rescan, upload, sorry, `id="restoring"`} {
				if got := strings.Contains(buf.String(), s); got != slices.Contains(tc.want, s) {
					t.Errorf("page contains %q = %v", s, got)
				}
			}
		})
	}
}
