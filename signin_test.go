package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atomdrift-project/hopper/store"
)

const testSSOKey = "test-lab-sso-key-of-at-least-32-chars"

// withSSO enforces download sign-in against the console at console.test.
func withSSO(t *testing.T) {
	t.Helper()
	oldKey, oldOrigin := ssoKey, consoleOrigin
	ssoKey, consoleOrigin = []byte(testSSOKey), "https://console.test"
	t.Cleanup(func() { ssoKey, consoleOrigin = oldKey, oldOrigin })
}

// testOrigin is the origin httptest requests reach prism on.
const testOrigin = "http://example.com"

// vouch is the console's assertion for sub on testOrigin, as dash signs it.
func vouch(state, sub string, exp time.Time) url.Values {
	return vouchFor(testOrigin, state, sub, exp)
}

func vouchFor(origin, state, sub string, exp time.Time) url.Values {
	e := strconv.FormatInt(exp.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(testSSOKey))
	mac.Write([]byte("lab." + origin + "." + state + "." + sub + "." + e))
	return url.Values{"state": {state}, "sub": {sub}, "exp": {e}, "sig": {base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}}
}

func cookieNamed(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// A sign-in goes to the console with a state this browser holds, and comes
// back a session only with an assertion for that state.
func TestSignIn(t *testing.T) {
	logger = slog.New(slog.DiscardHandler)
	withSSO(t)
	errorTemplate = parseForTest(t, "error.html")
	t.Cleanup(func() { errorTemplate = nil })
	sha := strings.Repeat("ab", 32)
	const sub = "pseudonym0123456789abc"

	start := func() (state string, cookie *http.Cookie) {
		t.Helper()
		rec := httptest.NewRecorder()
		handleSignin(rec, httptest.NewRequest(http.MethodGet, "/_/signin?sha="+sha, http.NoBody))
		res := rec.Result()
		defer res.Body.Close() //nolint:errcheck // a recorder's body
		to, err := url.Parse(res.Header.Get("Location"))
		if res.StatusCode != http.StatusSeeOther || err != nil || to.Host != "console.test" || to.Path != "/auth/lab" ||
			to.Query().Get("origin") != testOrigin {
			t.Fatalf("sign-in start: %d to %q, want 303 to the console's /auth/lab, naming %s", res.StatusCode, res.Header.Get("Location"), testOrigin)
		}
		cookie = cookieNamed(res, signinCookieName)
		if cookie == nil || cookie.SameSite != http.SameSiteLaxMode || !cookie.HttpOnly || cookie.Path != "/_/auth" {
			t.Fatalf("state cookie %+v, want HttpOnly, Lax, for /_/auth", cookie)
		}
		return to.Query().Get("state"), cookie
	}
	// finish returns the status, the redirect, and the session cookie set.
	finish := func(q url.Values, cookie *http.Cookie) (int, string, *http.Cookie) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/_/auth?"+q.Encode(), http.NoBody)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handleAuth(rec, req)
		res := rec.Result()
		defer res.Body.Close() //nolint:errcheck // a recorder's body
		return res.StatusCode, res.Header.Get("Location"), cookieNamed(res, sessionCookieName)
	}

	state, cookie := start()
	status, location, session := finish(vouch(state, sub, time.Now().Add(time.Minute)), cookie)
	if status != http.StatusSeeOther || location != "/"+sha {
		t.Fatalf("sign-in finish: %d to %q, want 303 back to the file", status, location)
	}
	if session == nil || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie %+v, want HttpOnly, Lax", session)
	}
	req := httptest.NewRequest(http.MethodGet, "/"+sha+".dl", http.NoBody)
	req.AddCookie(session)
	if got := signedIn(req); got != sub {
		t.Errorf("signed in as %q, want %q", got, sub)
	}

	other, _ := start()
	tampered := vouch(state, sub, time.Now().Add(time.Minute))
	tampered.Set("sub", "someoneelse0123456789a")
	for name, tc := range map[string]struct {
		q      url.Values
		cookie *http.Cookie
	}{
		"no state cookie":         {vouch(state, sub, time.Now().Add(time.Minute)), nil},
		"another browser's state": {vouch(other, sub, time.Now().Add(time.Minute)), cookie},
		"tampered":                {tampered, cookie},
		"expired":                 {vouch(state, sub, time.Now().Add(-time.Second)), cookie},
		"expiring too far ahead":  {vouch(state, sub, time.Now().Add(time.Hour)), cookie},
		"malformed sub":           {vouch(state, "short", time.Now().Add(time.Minute)), cookie},
		"no assertion":            {url.Values{}, cookie},
		"for another host":        {vouchFor("https://sha256.is", state, sub, time.Now().Add(time.Minute)), cookie},
		"another key's signature": {func() url.Values { q := vouch(state, sub, time.Now().Add(time.Minute)); q.Set("sig", "AAAA"); return q }(), cookie},
	} {
		if status, _, session := finish(tc.q, tc.cookie); status != http.StatusBadRequest || session != nil {
			t.Errorf("%s: %d, session %v; want 400 and none", name, status, session)
		}
	}

	for name, value := range map[string]string{
		"forged mac": sub + "." + strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + ".AAAA",
		"expired":    sub + ".1." + sessionMAC(sub, "1"),
		"no expiry":  sub,
		"other sub":  "someoneelse0123456789a" + strings.TrimPrefix(session.Value, sub),
	} {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
		if got := signedIn(req); got != "" {
			t.Errorf("%s session: signed in as %q, want nobody", name, got)
		}
	}

	ssoKey = nil
	rec := httptest.NewRecorder()
	handleSignin(rec, httptest.NewRequest(http.MethodGet, "/_/signin?sha="+sha, http.NoBody))
	if rec.Code != http.StatusNotFound {
		t.Errorf("sign-in without a key: %d, want 404", rec.Code)
	}
}

// The gate withholds what only an upload brought in, unless it is a type
// researchers come for, small enough, and nothing was unpacked from it; a
// signed-in visitor gets everything; not knowing withholds; and without a key
// what needs sign-in is withheld from everyone, and nothing else is.
func TestDownloadGate(t *testing.T) {
	w := newTestStore(t)
	withSSO(t)
	ctx := t.Context()
	arrive := func(name, source, feed string, size int64) string {
		t.Helper()
		if _, err := w.Ingest(ctx, []store.Arrival{{
			SHA256: digest(name), Size: size, Path: "incoming/scan/" + name, Source: source, Feed: feed,
		}}, store.QueueNew); err != nil {
			t.Fatal(err)
		}
		return hexDigest(name)
	}
	file := func(name, fileType string, size int64) map[string]any {
		return map[string]any{
			"sha256": hexDigest(name), "size": size, "type": fileType,
			"verdict": map[string]any{"outcome": "ok", "class": "benign", "fires_at": -1},
		}
	}
	elf := arrive("elf", "upload", "website", 900)
	bigELF := arrive("big elf", "upload", "api", binaryCap+1)
	pe := arrive("pe", "upload", "api", 900)
	crawled := arrive("crawled pe", "forager", "npm", 900)
	zip := arrive("zip", "upload", "website", 2000)
	archive := file("zip", "zip", 2000)
	archive["contents"] = map[string]any{"children": []int{1}, "paths": []string{"a/run"}}
	fileResult(t, w, []map[string]any{
		file("elf", "elf", 900), file("big elf", "elf", binaryCap+1), file("pe", "pe", 900), file("crawled pe", "pe", 900),
	}, nil)
	fileResult(t, w, []map[string]any{archive, file("member", "elf", 300)}, nil)
	member := hexDigest("member")

	session := func() *http.Cookie {
		exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
		const sub = "pseudonym0123456789abc"
		return &http.Cookie{Name: sessionCookieName, Value: sub + "." + exp + "." + sessionMAC(sub, exp)}
	}()
	withheld := func(sha string, signedIn bool) bool {
		req := httptest.NewRequest(http.MethodGet, "/"+sha+".dl", http.NoBody)
		if signedIn {
			req.AddCookie(session)
		}
		return downloadGate(req, sha, logger)
	}
	for _, tc := range []struct {
		name     string
		sha      string
		withheld bool
	}{
		{"an uploaded ELF", elf, false},
		{"an uploaded ELF over its cap", bigELF, true},
		{"an uploaded Windows executable", pe, true},
		{"a crawled Windows executable", crawled, false},
		{"an uploaded archive", zip, true},
		{"an ELF inside an uploaded archive", member, false},
		{"a file hopper does not know", hexDigest("nowhere"), true},
	} {
		if got := withheld(tc.sha, false); got != tc.withheld {
			t.Errorf("%s: withheld %v, want %v", tc.name, got, tc.withheld)
		}
		if withheld(tc.sha, true) {
			t.Errorf("%s: withheld from someone signed in", tc.name)
		}
	}

	ssoKey = nil
	for _, signedIn := range []bool{false, true} {
		if !withheld(pe, signedIn) {
			t.Errorf("without a key (signed in: %v): an uploaded Windows executable is not withheld", signedIn)
		}
		for name, sha := range map[string]string{"an uploaded ELF": elf, "a crawled Windows executable": crawled} {
			if withheld(sha, signedIn) {
				t.Errorf("without a key (signed in: %v): %s is withheld", signedIn, name)
			}
		}
	}

	ssoKey = []byte(testSSOKey)
	hopperStore.Store(nil)
	if !withheld(pe, false) {
		t.Error("not withheld with hopper's database gone: not knowing must withhold")
	}
}

// The key comes from PRISM_SSO_KEY_FILE, else PRISM_SSO_KEY, else
// ~/.tok/lab-sso; one too short is none.
func TestLoadSSO(t *testing.T) {
	logger = slog.New(slog.DiscardHandler)
	withSSO(t)
	home := t.TempDir() // not the developer's, whose ~/.tok may hold a real key
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".tok"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, key string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	homeKey, envKey, fileKey := strings.Repeat("h", 32), strings.Repeat("e", 32), strings.Repeat("f", 32)
	homeFile := filepath.Join(home, ".tok", "lab-sso")
	keyFile := write(filepath.Join(home, "key"), fileKey)
	empty := write(filepath.Join(home, "empty"), "")
	for _, tc := range []struct{ name, file, env, home, want string }{
		{"nothing", "", "", "", ""},
		{"home", "", "", homeKey, homeKey},
		{"environment over home", "", envKey, homeKey, envKey},
		{"file over both", keyFile, envKey, homeKey, fileKey},
		{"empty file falls back", empty, "", homeKey, homeKey},
		{"empty file alone", empty, "", "", ""},
		{"too short", "", "short", "", ""},
	} {
		t.Setenv("PRISM_SSO_KEY_FILE", tc.file)
		t.Setenv("PRISM_SSO_KEY", tc.env)
		write(homeFile, tc.home)
		loadSSO()
		if string(ssoKey) != tc.want {
			t.Errorf("%s: key %q, want %q", tc.name, ssoKey, tc.want)
		}
	}
}
