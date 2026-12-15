package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// appealServer points prism's Beamline client at handler with appeals
// configured and a fresh rate limiter. Globals are restored on cleanup.
func appealServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	oldAddr, oldClient, oldToken, oldLimiter := beamlineAPIAddr, beamlineClient, beamlineToken, appealLimiter
	beamlineAPIAddr, beamlineClient, beamlineToken = srv.URL, srv.Client(), "test-token"
	appealLimiter = newTokenBucket(0, 5)
	t.Cleanup(func() {
		beamlineAPIAddr, beamlineClient, beamlineToken, appealLimiter = oldAddr, oldClient, oldToken, oldLimiter
	})
}

// appealRequest runs one POST /file/{sha}/appeal through handleAppeal from a
// browser session, carrying a CSRF token for action, and returns the response.
func appealRequest(t *testing.T, sha, action string) *httptest.ResponseRecorder {
	t.Helper()
	session := ensureCSRFCookie(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	form := url.Values{"csrf_token": {csrfToken(session, action)}}
	r := httptest.NewRequest(http.MethodPost, "/file/"+sha+"/appeal", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(session.Context())
	r.SetPathValue("sha256", sha)
	w := httptest.NewRecorder()
	handleAppeal(w, r)
	return w
}

// errorCode decodes writeJSONError's envelope.
func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct{ Code string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", w.Body.String(), err)
	}
	return body.Code
}

// Every answer Beamline gives is relayed to the browser as {"status": S}, and
// the request carries the bearer token to /v1/appeal?sha256=<sha>&ip=<visitor>.
func TestAppealRelaysBeamlineStatus(t *testing.T) {
	sha := strings.Repeat("c", 64)
	for _, status := range []string{"queued", "upheld", "cleared", "unanalyzed", "unavailable"} {
		t.Run(status, func(t *testing.T) {
			var gotMethod, gotPath, gotSHA, gotIP, gotAuth string
			appealServer(t, func(w http.ResponseWriter, r *http.Request) {
				gotMethod, gotPath, gotSHA, gotIP = r.Method, r.URL.Path, r.URL.Query().Get("sha256"), r.URL.Query().Get("ip")
				gotAuth = r.Header.Get("Authorization")
				w.Header().Set("Content-Type", "application/json")
				body := `{"status":"` + status + `","sha256":"` + sha + `"`
				if status == "unavailable" {
					body += `,"cause":"queue down"`
				}
				if _, err := w.Write([]byte(body + "}")); err != nil {
					t.Errorf("write response: %v", err)
				}
			})
			w := appealRequest(t, sha, "appeal")
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body %s", w.Code, w.Body)
			}
			var got map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(got) != 1 || got["status"] != status {
				t.Errorf("body = %v, want {status: %s}", got, status)
			}
			// httptest's RemoteAddr, as clientIP reads it without Cloudflare.
			if gotMethod != http.MethodPost || gotPath != "/v1/appeal" || gotSHA != sha || gotIP != "192.0.2.1" {
				t.Errorf("beamline saw %s %s sha256=%q ip=%q", gotMethod, gotPath, gotSHA, gotIP)
			}
			if gotAuth != "Bearer test-token" {
				t.Errorf("Authorization = %q", gotAuth)
			}
		})
	}
}

// The postdoc host Beamline names is kept for the log, never sent on to the
// browser.
func TestAppealRecordsWorker(t *testing.T) {
	sha := strings.Repeat("d", 64)
	appealServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Beamline-Worker", "scan-7.example")
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"status":"unavailable","cause":"unreachable"}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	})
	reply, err := requestAppeal(t.Context(), sha, "192.0.2.1")
	if err != nil {
		t.Fatalf("requestAppeal: %v", err)
	}
	if reply.Worker != "scan-7.example" || reply.Cause != "unreachable" {
		t.Errorf("reply = %+v, want worker scan-7.example, cause unreachable", reply)
	}
	w := appealRequest(t, sha, "appeal")
	if strings.Contains(w.Body.String(), "scan-7") {
		t.Errorf("worker leaked to the browser: %s", w.Body)
	}
}

func TestAppealRejections(t *testing.T) {
	sha := strings.Repeat("d", 64)
	called := false
	appealServer(t, func(w http.ResponseWriter, _ *http.Request) {
		called = true
		if _, err := w.Write([]byte(`{"status":"queued"}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	})

	t.Run("bad sha", func(t *testing.T) {
		w := appealRequest(t, "not-a-sha", "appeal")
		if w.Code != http.StatusBadRequest || errorCode(t, w) != "invalid_sha" {
			t.Fatalf("status = %d, body %s", w.Code, w.Body)
		}
	})
	t.Run("bad csrf", func(t *testing.T) {
		// A token minted for another action does not file an appeal.
		w := appealRequest(t, sha, "refresh")
		if w.Code != http.StatusForbidden || errorCode(t, w) != "bad_csrf" {
			t.Fatalf("status = %d, body %s", w.Code, w.Body)
		}
	})
	t.Run("unconfigured", func(t *testing.T) {
		old := beamlineToken
		beamlineToken = ""
		defer func() { beamlineToken = old }()
		w := appealRequest(t, sha, "appeal")
		if w.Code != http.StatusServiceUnavailable || errorCode(t, w) != "appeal_unavailable" {
			t.Fatalf("status = %d, body %s", w.Code, w.Body)
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		appealLimiter = newTokenBucket(0, 0)
		w := appealRequest(t, sha, "appeal")
		if w.Code != http.StatusTooManyRequests || errorCode(t, w) != "rate_limited" {
			t.Fatalf("status = %d, body %s", w.Code, w.Body)
		}
		if w.Header().Get("Retry-After") == "" {
			t.Error("missing Retry-After")
		}
	})
	if called {
		t.Error("a rejected appeal reached beamline")
	}
}

func TestAppealBeamlineFailures(t *testing.T) {
	sha := strings.Repeat("e", 64)
	cases := []struct {
		name     string
		handler  http.HandlerFunc
		wantCode int
		wantErr  string
	}{
		{
			name: "beamline 429",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, `{"error":{"code":"rate_limited","message":"slow down"}}`, http.StatusTooManyRequests)
			},
			wantCode: http.StatusTooManyRequests, wantErr: "rate_limited",
		},
		{
			name: "beamline 500",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "boom", http.StatusInternalServerError)
			},
			wantCode: http.StatusBadGateway, wantErr: "appeal_failed",
		},
		{
			name: "beamline 401",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"error":{"code":"unauthorized","message":"bad token"}}`, http.StatusUnauthorized)
			},
			wantCode: http.StatusBadGateway, wantErr: "appeal_failed",
		},
		{
			name: "unknown status",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				if _, err := w.Write([]byte(`{"status":"<script>"}`)); err != nil {
					t.Errorf("write response: %v", err)
				}
			},
			wantCode: http.StatusBadGateway, wantErr: "appeal_failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			appealServer(t, tc.handler)
			w := appealRequest(t, sha, "appeal")
			if w.Code != tc.wantCode || errorCode(t, w) != tc.wantErr {
				t.Fatalf("status = %d, body %s; want %d %s", w.Code, w.Body, tc.wantCode, tc.wantErr)
			}
		})
	}
}

func TestLoadBeamlineToken(t *testing.T) {
	// A home of its own, so the developer's real ~/.tok/beamline stays out.
	home := t.TempDir()
	t.Setenv("HOME", home)
	write := func(path, body string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	flag := write(filepath.Join(t.TempDir(), "beamline-token"), "\nfile-token\n")
	empty := write(filepath.Join(t.TempDir(), "empty"), "\n")
	missing := filepath.Join(t.TempDir(), "missing")

	t.Setenv("BEAMLINE_TOKEN", "")
	if got := loadBeamlineToken(""); got != "" {
		t.Errorf("unconfigured: %q, want empty", got)
	}
	write(filepath.Join(home, ".tok", "beamline"), "home-token\n")
	if got := loadBeamlineToken(""); got != "home-token" {
		t.Errorf("default: %q, want home-token from ~/.tok/beamline", got)
	}
	t.Setenv("BEAMLINE_TOKEN", "env-token")
	for _, tc := range []struct{ path, want string }{
		{flag, "file-token"}, // the first non-empty line
		{"", "env-token"},    // the environment beats ~/.tok/beamline
		{missing, "env-token"},
		{empty, "env-token"}, // an empty credential falls through, too
	} {
		if got := loadBeamlineToken(tc.path); got != tc.want {
			t.Errorf("loadBeamlineToken(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// The visitor's address goes with the appeal as Cloudflare names it, an
// IPv4-mapped one as IPv4, and one that is not an address is left out.
func TestAppealNamesTheVisitor(t *testing.T) {
	for header, want := range map[string]string{
		"2001:DB8::7":        "2001:db8::7",
		"::ffff:203.0.113.9": "203.0.113.9",
		"not an address":     "",
	} {
		var got string
		var sent bool
		appealServer(t, func(w http.ResponseWriter, r *http.Request) {
			got, sent = r.URL.Query().Get("ip"), r.URL.Query().Has("ip")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"queued"}`)) //nolint:errcheck // test server
		})
		r := httptest.NewRequest(http.MethodPost, "/", http.NoBody)
		r.Header.Set("Cf-Connecting-Ip", header)
		if _, err := requestAppeal(t.Context(), strings.Repeat("c", 64), clientIP(r)); err != nil {
			t.Fatalf("%q: %v", header, err)
		}
		if got != want || sent != (want != "") {
			t.Errorf("Cf-Connecting-Ip %q: beamline saw ip=%q (sent %v), want %q", header, got, sent, want)
		}
	}
}
