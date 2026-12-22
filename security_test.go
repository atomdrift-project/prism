package main

import (
	"bytes"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A redirect after the challenge stays here, however a browser reads the path.
func TestSanitizeNextBrowserSpellings(t *testing.T) {
	for in, want := range map[string]string{
		`/\evil.com`:            "/",
		`/\/evil.com`:           "/",
		"/\t/evil.com":          "/",
		"/\n/evil.com":          "/",
		"//evil.com?x=1":        "/",
		`/firehose?q=a\b`:       `/firehose?q=a\b`,
		"/npm/lodash?q=//x.com": "/npm/lodash?q=//x.com",
	} {
		if got := sanitizeNext(in); got != want {
			t.Errorf("sanitizeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// Only a direct local connection reaches the operator's endpoints; no header
// makes a remote one local, and the tunnel's loopback address is not enough.
func TestLocalOnly(t *testing.T) {
	h := localOnly(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range []struct {
		remote, header, value string
		want                  int
	}{
		{remote: "127.0.0.1:1", want: http.StatusOK},
		{remote: "[::1]:1", want: http.StatusOK},
		{remote: "10.1.2.3:1", want: http.StatusOK},
		{remote: "203.0.113.9:1", want: http.StatusNotFound},
		{remote: "203.0.113.9:1", header: "Cf-Connecting-Ip", value: "127.0.0.1", want: http.StatusNotFound},
		{remote: "10.1.2.3:1", header: "Cf-Connecting-Ip", value: "10.0.0.1", want: http.StatusNotFound},
		{remote: "127.0.0.1:1", header: "Cf-Connecting-Ip", value: "203.0.113.9", want: http.StatusNotFound},
		{remote: "127.0.0.1:1", header: "Cf-Connecting-Ip", value: "", want: http.StatusNotFound},
		{remote: "127.0.0.1:1", header: "X-Forwarded-For", value: "127.0.0.1", want: http.StatusNotFound},
		{remote: "garbage", want: http.StatusNotFound},
	} {
		r := httptest.NewRequest(http.MethodGet, "/_/pprof/", http.NoBody)
		r.RemoteAddr = tc.remote
		if tc.header != "" {
			r.Header.Set(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != tc.want {
			t.Errorf("from %s with %s %q: got %d, want %d", tc.remote, tc.header, tc.value, w.Code, tc.want)
		}
	}
}

// The metrics are the operator's, like the profiler.
func TestMetricsAreLocal(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/_/metrik", http.NoBody)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Cf-Connecting-Ip", "203.0.113.9")
	w := httptest.NewRecorder()
	newMux().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("metrics through the tunnel: got %d, want 404", w.Code)
	}
}

// What a shared cache may keep sets no cookie; everything else is private.
func TestSharedCachesNeverHoldASession(t *testing.T) {
	h := securityHeaders(newMux())
	for _, path := range []string{"/static/upload.js", "/favicon.ico", "/robots.txt", "/.well-known/security.txt"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if got := w.Header().Get("Cache-Control"); !strings.HasPrefix(got, "public") {
			t.Errorf("%s: Cache-Control = %q, want public", path, got)
		}
		if got := w.Header().Get("Set-Cookie"); got != "" {
			t.Errorf("%s: a public response sets a cookie: %q", path, got)
		}
	}
	w := httptest.NewRecorder()
	securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/npm/x.css", http.NoBody))
	if got := w.Header().Get("Cache-Control"); got != "private" {
		t.Errorf("default Cache-Control = %q, want private", got)
	}
	if w.Header().Get("Set-Cookie") == "" {
		t.Error("a private response should still mint the CSRF cookie")
	}
}

// Every host answers with the organization's one security.txt.
func TestSecurityTxtRedirects(t *testing.T) {
	w := httptest.NewRecorder()
	newMux().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", http.NoBody))
	const want = "https://isotope13.io/.well-known/security.txt"
	if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != want {
		t.Errorf("got %d to %q, want 302 to %q", w.Code, got, want)
	}
}

// Another site's POST is refused before a handler sees it; the page's own and
// a script's (neither header) are not.
func TestCrossOriginPOSTRefused(t *testing.T) {
	h := withMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), nil)
	for _, tc := range []struct {
		name, header, value string
		want                int
	}{
		{"same origin", "Sec-Fetch-Site", "same-origin", http.StatusNoContent},
		{"same origin, plain HTTP", "Origin", "http://example.com", http.StatusNoContent},
		{"script", "", "", http.StatusNoContent},
		{"sibling subdomain", "Sec-Fetch-Site", "same-site", http.StatusForbidden},
		{"another site", "Sec-Fetch-Site", "cross-site", http.StatusForbidden},
		{"another origin", "Origin", "https://evil.example", http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodPost, "/upload", http.NoBody)
		if tc.header != "" {
			r.Header.Set(tc.header, tc.value)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, w.Code, tc.want)
		}
	}
}

// The challenge page is as locked down as any other.
func TestShedRequestsCarrySecurityHeaders(t *testing.T) {
	h := withMiddleware(http.NotFoundHandler(), newRateLimiter(1, time.Minute))
	var w *httptest.ResponseRecorder
	for range 2 {
		r := reqWithIP("/malware", "5.5.5.5")
		r.Header.Set("Accept", "text/html")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: got %d, want 429", w.Code)
	}
	for _, name := range []string{"Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security"} {
		if w.Header().Get(name) == "" {
			t.Errorf("challenge page lacks %s", name)
		}
	}
}

// A right answer earns a pass, but not from a body past the cap.
func TestChallengeBodyIsBounded(t *testing.T) {
	for _, tc := range []struct{ pad, want int }{
		{0, http.StatusSeeOther},
		{maxChallengeBody, http.StatusTooManyRequests},
	} {
		exp := time.Now().Add(challengeMaxAge).Unix()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for _, f := range [][2]string{
			{"token", strconv.FormatInt(exp, 10) + "." + challengeMAC("1.1.1.1", 7, exp)},
			{"answer", "7"},
			{"pad", strings.Repeat("x", tc.pad)},
		} {
			if err := mw.WriteField(f[0], f[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/_/challenge", &body)
		r.Header.Set("Cf-Connecting-Ip", "1.1.1.1")
		r.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		handleChallenge(w, r)
		if w.Code != tc.want {
			t.Errorf("%d bytes of padding: got %d, want %d", tc.pad, w.Code, tc.want)
		}
	}
}

// A filename no filesystem would hold is refused before anything is spooled.
func TestUploadFilenameIsBounded(t *testing.T) {
	errorTemplate = parseForTest(t, "error.html")
	t.Cleanup(func() { errorTemplate = nil })
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if _, err := mw.CreateFormFile("file", strings.Repeat("a", maxUploadFilename+1)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/upload", http.NoBody)
	part, err := multipart.NewReader(&body, mw.Boundary()).NextPart()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	serveUploadedFile(t.Context(), w, r, part, maxUploadSize, time.Now(), slog.New(slog.DiscardHandler))
	if w.Code != http.StatusBadRequest {
		t.Errorf("got %d, want 400", w.Code)
	}
}

// The access log keeps the console's signed assertion out.
func TestRequestLogOmitsAssertion(t *testing.T) {
	var buf bytes.Buffer
	prev := logger
	logger = slog.New(slog.NewTextHandler(&buf, nil))
	t.Cleanup(func() { logger = prev })
	q := url.Values{"sub": {"someone"}, "sig": {"secret-signature"}}
	requestLogger(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/_/auth?"+q.Encode(), http.NoBody))
	if line := buf.String(); !strings.Contains(line, "path=/_/auth ") || strings.Contains(line, "secret-signature") {
		t.Errorf("access log line: %s", line)
	}
}
