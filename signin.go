package main

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/store"
)

// Downloads of uploads. Lab serves the bytes of a file a website or API
// upload alone brought in only to someone signed in, so that it is no file
// host for whatever anyone sends it. Lab keeps no accounts: the console (dash)
// signs people in and vouches for them, by pseudonym, through a redirect back
// to whichever host prism was asked on (sha256.is, lab.atomdrift.org, …), so
// long as the console's LAB_ORIGINS lists it.
//
//	/{sha}.dl  -> /_/signin?sha=…               state cookie, then to the console
//	console    -> <origin>/_/auth?state&sub&exp&sig  checked against LAB_SSO_KEY
//	/_/auth    -> /{sha}                        session cookie; Download again
//
// Without a key nobody can sign in, so those files do not download at all.

const (
	// sessionCookieName holds a signed-in visitor's pseudonym:
	// sub.exp.mac, the MAC under csrfKey.
	sessionCookieName = "prism_id"
	sessionMaxAge     = 30 * 24 * time.Hour
	// signinCookieName holds the state of a sign-in under way and the file it
	// is for: state.sha. Lax, because the console sends the browser back
	// across sites.
	signinCookieName = "prism_signin"
	signinMaxAge     = 10 * time.Minute
	// assertionMaxAge bounds how far ahead a console assertion may expire:
	// it issues them a minute out.
	assertionMaxAge = 2 * time.Minute
	// originTimeout bounds the gate's question to hopper; past it the file
	// is withheld rather than the click left hanging.
	originTimeout = 5 * time.Second
)

var (
	// ssoKey is LAB_SSO_KEY, shared with the console. Empty: nobody can sign
	// in, and what needs it does not download.
	ssoKey []byte
	// consoleOrigin is where sign-in happens.
	consoleOrigin = "https://console.atomdrift.com"
	subPattern    = regexp.MustCompile(`^[0-9A-Za-z_-]{22}$`)
)

// Size caps for the file types anyone may download, uploaded or not.
const (
	smallCap  = 1 << 20
	textCap   = 4 << 20
	binaryCap = 100 << 20
)

// openTypes are the file types (filefacts' names, as scan reports them) of
// uploads anyone may download, each with its size cap: unlikely to be
// abused, and what researchers come for. No archive, document, media, Windows
// executable or bare data format is here; a type filefacts adds later is
// not either until someone puts it here. A file hopper unpacked anything from
// never qualifies (see downloadGate).
var openTypes = map[string]int64{
	// Native code and bytecode.
	"elf": binaryCap, "macho": binaryCap,
	"java_class": binaryCap, "python_bytecode": binaryCap, "rpyc": binaryCap,
	"beam": binaryCap, "wasm": binaryCap, "dex": binaryCap,
	// Machine code: small by nature, and shellcode is a guess about bytes.
	"shellcode": smallCap, "dos_com": smallCap, "fat_boot_sector": smallCap,
	// Scripts.
	"shell": textCap, "batch": textCap, "jcl": textCap, "vbs": textCap, "python": textCap,
	"javascript": textCap, "typescript": textCap, "ruby": textCap, "php": textCap, "perl": textCap,
	"lua": textCap, "powershell": textCap, "applescript": textCap, "jsp": textCap, "asp": textCap,
	"cfml": textCap, "mirc": textCap, "ircii": textCap,
	// Source.
	"go": textCap, "rust": textCap, "java": textCap, "csharp": textCap, "swift": textCap,
	"objective_c": textCap, "groovy": textCap, "scala": textCap, "kotlin": textCap, "zig": textCap,
	"elixir": textCap, "clojure": textCap, "c": textCap,
	// Build files.
	"pbxproj": textCap, "cmake": textCap, "makefile": textCap, "dockerfile": textCap,
	// Manifests and lockfiles, by name: never json, xml or yaml at large.
	"package.json": textCap, "package-lock.json": textCap, "yarn.lock": textCap,
	"pnpm-lock.yaml": textCap, "cargo.toml": textCap, "cargo.lock": textCap,
	"requirements.txt": textCap, "poetry.lock": textCap, "pipfile.lock": textCap,
	"pyproject.toml": textCap, "gemfile.lock": textCap, "composer.json": textCap,
	"composer.lock": textCap, "go.mod": textCap, "go.sum": textCap, "gyp": textCap,
	"github_actions": textCap, "systemd_service": textCap, "desktop_entry": textCap,
	"chrome_manifest": textCap, "vsix_manifest": textCap, "pkg_info": textCap,
	"src_info": textCap, "registry": textCap, "reg": textCap, "plist": textCap,
	"nib": textCap, "lnk": textCap, "yara": textCap,
	// Signatures and small serialized objects.
	"pgp_signature": smallCap, "certificate_signature": smallCap, "image4_trustcache": smallCap,
	"pickle": textCap, "nrbf": textCap,
}

// loadSSO reads the console's signing key from PRISM_SSO_KEY_FILE, else
// PRISM_SSO_KEY, else ~/.tok/lab-sso, where the console's deploy finds it too,
// and the console's origin from CONSOLE_ORIGIN.
func loadSSO() {
	consoleOrigin = strings.TrimRight(cmp.Or(strings.TrimSpace(os.Getenv("CONSOLE_ORIGIN")), consoleOrigin), "/")
	secret := strings.TrimSpace(os.Getenv("PRISM_SSO_KEY"))
	if path := strings.TrimSpace(os.Getenv("PRISM_SSO_KEY_FILE")); path != "" {
		key, err := hopper.ReadTokenFile(path)
		if err != nil {
			logger.Warn("no key in PRISM_SSO_KEY_FILE; trying PRISM_SSO_KEY and ~/.tok/lab-sso", "error", err)
		} else {
			secret = key
		}
	}
	if home, err := os.UserHomeDir(); err == nil && secret == "" {
		if key, err := hopper.ReadTokenFile(filepath.Join(home, ".tok", "lab-sso")); err == nil {
			secret = key
		}
	}
	if len(secret) < 32 {
		ssoKey = nil
		logger.Warn("download sign-in not configured: no key of 32 or more characters; downloads that need it are disabled",
			"looked_in", "$PRISM_SSO_KEY_FILE, $PRISM_SSO_KEY, ~/.tok/lab-sso")
		return
	}
	ssoKey = []byte(secret)
	logger.Info("download sign-in configured", "console", consoleOrigin)
}

func macB64(key []byte, parts ...string) string {
	mac := hmac.New(sha256.New, key)
	for i, p := range parts {
		if i > 0 {
			mac.Write([]byte{'.'})
		}
		mac.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// sessionMAC signs a session under csrfKey, NUL-separated and labelled so no
// CSRF token can ever pass for one.
func sessionMAC(sub, exp string) string {
	return macB64(csrfKey[:], "session\x00"+sub+"\x00"+exp)
}

// signedIn returns the pseudonym of the visitor's session, or "".
func signedIn(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	sub, rest, ok := strings.Cut(c.Value, ".")
	exp, mac, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || !subPattern.MatchString(sub) {
		return ""
	}
	if at, err := strconv.ParseInt(exp, 10, 64); err != nil || time.Now().Unix() >= at {
		return ""
	}
	if !hmac.Equal([]byte(mac), []byte(sessionMAC(sub, exp))) {
		return ""
	}
	return sub
}

func setCookie(w http.ResponseWriter, r *http.Request, name, value, path string, maxAge time.Duration) {
	//nolint:gosec // G124: HttpOnly and SameSite are set; Secure is conditional only so plaintext local dev works.
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		HttpOnly: true,
		Secure:   publicMode || requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(maxAge / time.Second),
	})
}

// ownOrigin is the origin this request reached prism on, as the console's
// LAB_ORIGINS spells it. The console sends a sign-in back only to an origin
// it lists, so a forged Host header buys nothing but a refusal.
func ownOrigin(r *http.Request) string {
	return strings.ToLower(requestBaseURL(r))
}

// handleSignin starts a sign-in for the file ?sha= names: a fresh state in a
// cookie, then the console.
func handleSignin(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.URL.Query().Get("sha"))
	if ssoKey == nil || !validSHA256(sha) {
		http.NotFound(w, r)
		return
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		http.Error(w, "sign-in unavailable", http.StatusInternalServerError)
		return
	}
	state := base64.RawURLEncoding.EncodeToString(buf[:])
	setCookie(w, r, signinCookieName, state+"."+sha, "/_/auth", signinMaxAge)
	origin := ownOrigin(r)
	logger.Info("sign-in started", "sha256", sha, "origin", origin, "client_ip", clientIP(r))
	http.Redirect(w, r, consoleOrigin+"/auth/lab?"+url.Values{"state": {state}, "origin": {origin}}.Encode(), http.StatusSeeOther)
}

// handleAuth finishes a sign-in: the console's assertion, checked against the
// state this browser was given, becomes a session.
func handleAuth(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sub, exp := q.Get("sub"), q.Get("exp")
	sha, err := checkAssertion(r, q.Get("state"), sub, exp, q.Get("sig"))
	log := logger.With("client_ip", clientIP(r))
	if err != nil {
		log.Warn("sign-in refused", "reason", err.Error())
		renderError(w, r, http.StatusBadRequest, errorData{
			Title:   "Sign-in failed",
			Message: "Go back to the file and press Download again.",
		})
		return
	}
	expires := strconv.FormatInt(time.Now().Add(sessionMaxAge).Unix(), 10)
	setCookie(w, r, sessionCookieName, sub+"."+expires+"."+sessionMAC(sub, expires), "/", sessionMaxAge)
	setCookie(w, r, signinCookieName, "", "/_/auth", -time.Second)
	log.Info("signed in", "sub", sub, "sha256", sha)
	http.Redirect(w, r, "/"+sha, http.StatusSeeOther)
}

// checkAssertion verifies the console's assertion and returns the file the
// sign-in was for.
func checkAssertion(r *http.Request, state, sub, exp, sig string) (string, error) {
	if ssoKey == nil {
		return "", errors.New("not configured")
	}
	c, err := r.Cookie(signinCookieName)
	if err != nil {
		return "", errors.New("no sign-in under way in this browser")
	}
	want, sha, ok := strings.Cut(c.Value, ".")
	if !ok || !validSHA256(sha) || state == "" || !hmac.Equal([]byte(state), []byte(want)) {
		return "", errors.New("state does not match this browser's")
	}
	if !subPattern.MatchString(sub) {
		return "", errors.New("malformed sub")
	}
	at, err := strconv.ParseInt(exp, 10, 64)
	if now := time.Now(); err != nil || now.Unix() >= at || time.Unix(at, 0).After(now.Add(assertionMaxAge)) {
		return "", errors.New("expired or out of range")
	}
	if !hmac.Equal([]byte(sig), []byte(macB64(ssoKey, "lab", ownOrigin(r), state, sub, exp))) {
		return "", errors.New("bad signature")
	}
	return sha, nil
}

// downloadGate reports whether sha's bytes are withheld from this visitor
// until they sign in, or from everyone when sign-in is not configured, logging
// each decision. Not knowing is withholding: a
// file hopper cannot say did not come in by an upload alone is treated as one.
func downloadGate(r *http.Request, sha string, log *slog.Logger) bool {
	sub := signedIn(r)
	var o store.Origin
	var err error
	if st := hopperStore.Load(); st == nil {
		err = errors.New("hopper database not connected")
	} else if digest, herr := hex.DecodeString(sha); herr != nil {
		err = herr
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), originTimeout)
		o, err = st.Origin(ctx, digest)
		cancel()
	}
	var decision string
	switch {
	case err != nil:
		log.Warn("download gate: origin unknown", "error", err)
		decision = "sign-in"
	case !o.Uploaded:
		decision = "open"
	case !o.Members && o.Size > 0 && o.Size <= openTypes[o.FileType]:
		decision = "open-type"
	default:
		decision = "sign-in"
	}
	if decision == "sign-in" && ssoKey == nil {
		// A session from before the key was removed counts for nothing.
		decision = "disabled"
	} else if decision == "sign-in" && sub != "" {
		decision = "signed"
	}
	log.Info("download gate",
		"decision", decision, "sub", sub,
		"uploaded", o.Uploaded, "file_type", o.FileType, "size_bytes", o.Size, "members", o.Members)
	return decision == "sign-in" || decision == "disabled"
}
