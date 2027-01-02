//nolint:revive // max-public-structs: prism is a single-binary web service; the structs are the page-data shape and exporting them is what html/template needs.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // embeds the IANA database so viewerLocation works on hosts carrying no zoneinfo
	"unicode"
	"unicode/utf8"

	"github.com/alecthomas/chroma/v2"
	chromahtml "github.com/alecthomas/chroma/v2/formatters/html"
	"github.com/alecthomas/chroma/v2/lexers"
	"github.com/alecthomas/chroma/v2/styles"
	"github.com/atomdrift-project/hopper"
	"github.com/atomdrift-project/hopper/mol"
	"github.com/atomdrift-project/hopper/pkgparse"
	"github.com/atomdrift-project/hopper/store"
	"github.com/atomdrift-project/obs"
	"github.com/atomdrift-project/obs/obspgx"
	"github.com/codeGROOVE-dev/fido"
	"github.com/codeGROOVE-dev/fido/pkg/store/localfs"
	"github.com/codeGROOVE-dev/fido/pkg/store/null"
	"github.com/codeGROOVE-dev/retry"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

// faviconSVG is served at the well-known /favicon.ico path. Browsers request
// that path unprompted; without a route it falls through to GET /{ecosystem}
// and runs a bogus feed query (ecosystem="favicon.ico"). Serving the SVG here
// gives the tab its icon and stops that stray database hit.
//
//go:embed static/favicon.svg
var faviconSVG []byte

// buildCommit is set via -ldflags at build time (see Makefile).
var buildCommit = "dev"

// shortBuildCommit returns the first 5 characters of buildCommit, or the
// full string if it is shorter (e.g. the "dev" placeholder). Used in the
// page footer so visitors can pin issues to a specific deploy.
func shortBuildCommit() string {
	if len(buildCommit) > 5 {
		return buildCommit[:5]
	}
	return buildCommit
}

var (
	uploadTemplate    *template.Template
	falloutTemplate   *template.Template
	resultTemplate    *template.Template
	errorTemplate     *template.Template
	formatsTemplate   *template.Template
	poweredByTemplate *template.Template
	helpQueryTemplate *template.Template
	hopperAPIAddr     string       // Address of hopper API server (e.g., "hopper-api:8081")
	hopperClient      *http.Client // HTTP client for hopper API server
	beamlineAPIAddr   string       // Public Beamline API base URL
	beamlineClient    *http.Client // HTTP client for Beamline analysis
	cache             *fido.TieredCache[string, storedResult]
	// verdictCache holds each page's current verdictKey for verdictTTL.
	verdictCache *fido.TieredCache[string, string]
	// claimsCache holds what the ledger says about each page's file
	// (claimsAbout) for verdictTTL: a new claim shows without a rescan.
	claimsCache *fido.TieredCache[string, []hopper.Sighting]
	feedCache   *fido.TieredCache[string, cachedFeedSnapshot]
	// feedStaleCache holds the last-known-good snapshot per feed key with a long
	// TTL (feedStaleTTL), separate from feedCache's 30-min working entries. It is
	// the graceful-degradation fallback: when a live feed query fails (hopper-db
	// timeout, circuit breaker open, replica blip) loadFeedSnapshot serves the
	// stale snapshot from here instead of returning a 500. Memory-only and
	// bounded by the same s3fifo tier as feedCache.
	feedStaleCache     *fido.TieredCache[string, cachedFeedSnapshot]
	feedDropdownCache  *fido.TieredCache[string, feedDropdowns]
	reportCache        *fido.TieredCache[string, cachedReport]
	parentArchiveCache *fido.TieredCache[string, cachedParents]
	releasesCache      *fido.TieredCache[string, *releaseIndex]
	ratesCache         *fido.TieredCache[string, []releaseRate]
	siblingsCache      *fido.TieredCache[string, cachedSiblings]
	driftTargetsCache  *fido.TieredCache[string, driftTargets]
	membersCache       *fido.TieredCache[string, cachedMembers]
	downloadCache      *fileDownloadCache
	logger             *slog.Logger
	publicMode         bool   // true when --public flag is set; changes branding and shows data-sharing notice
	hopperDBDSN        string // saved for background reconnect after startup failure; never contains user input
)

const (
	// Reads go to the logical replica (hopper-replica) to offload the master;
	// prism's own pool is read-only — all writes route through hopper's HTTP
	// API (hopperAPIAddr), which still targets the master, so a read-only
	// subscriber is safe here. application_name tags the connection for
	// server-side attribution in pg_stat_activity.
	defaultHopperDSN       = "postgres://hopper@hopper-replica:5432/hopper?sslmode=disable&application_name=prism"
	defaultHopperAPIAddr   = "hopper-api:8081"
	defaultBeamlineAPIAddr = "https://api.isotope13.ai"
	// feedCacheTTL is the absolute lifetime of any cached feed query
	// (frontpage default, criticality variants, ecosystem/source/formula
	// filtered, and free-text ?q= searches). Every feed query goes through
	// the cache — even untyped filter combinations and one-off searches — to
	// avoid thundering-herd hopper hits when many users request the same
	// view at once. The 30-minute envelope keeps the long tail of distinct
	// search terms cheap and gives the pre-cache loop a wide safety margin: at
	// a 5-minute refresh, a hot key survives several missed ticks before it can
	// expire. The views people actually read are kept fresher than this by
	// refreshFeedCacheLoop.
	feedCacheTTL = 30 * time.Minute
	// feedStaleTTL is how long a last-known-good snapshot stays servable as the
	// degraded-mode fallback (feedStaleCache). It is much longer than
	// feedCacheTTL on purpose: the working entry expires after 30 minutes, but
	// the fallback must outlive a multi-hour hopper outage so the index page can
	// keep serving slightly-stale rows the whole time instead of a 500.
	feedStaleTTL = 24 * time.Hour
	// feedArchiveTTL is the lifetime of a snapshot of a closed window — a
	// fallout week that has already ended. Its rows cannot change, so the only
	// reason to rebuild it is memory: long enough that browsing the archive
	// (or a crawler walking it) re-queries nothing, short enough that a week
	// nobody has looked at since breakfast does not hold its rows all day.
	feedArchiveTTL = 6 * time.Hour
	// feedDropdownTTL bounds how long the cached ecosystem/source filter
	// options are reused before a rebuild re-queries them. They are identical
	// for every feed filter and change slowly (a new ecosystem or source shows
	// up a handful of times a day), so one refresh an hour backs every
	// uncached rebuild in that window. The refresh (store.Facets) reads at
	// most feedFacetMinFiles index keys per facet, past a search for the
	// window's first id.
	feedDropdownTTL = time.Hour
	// feedRebuildTimeout bounds a single feed-snapshot rebuild. The rebuild
	// runs under this deadline on a context detached from the caller's
	// request (see loadFeedSnapshot): in a singleflight cache the loader is
	// shared by every coalesced waiter, so it must outlive any one client
	// disconnecting. A generous ceiling that still guarantees the loader
	// can't hang forever and wedge the feed (the 2026-06-18 outage).
	feedRebuildTimeout = 60 * time.Second
	// hopperQueryTimeout bounds a single hopper-db read (feed query or
	// sample lookup) independently of the caller's context. Some legitimate
	// queries are slow, so the ceiling is generous; its job is to guarantee
	// a degraded hopper-db can't pin a request goroutine indefinitely, and
	// to give the circuit breaker a timely failure to trip on.
	hopperQueryTimeout = 60 * time.Second
	// The live tier keeps the views the Atom feeds and the front page are cut
	// from — the Malware list and the fallout week in progress — current. Every
	// feedHeadInterval it re-reads their last feedHeadWindow and splices that
	// over the cached rows, so a new catch shows within a minute at the cost
	// of an hour's read; every feedLivePrecacheInterval it rebuilds them in
	// full, which is what picks up a relabel, or a verdict that landed more
	// than feedHeadWindow after its file arrived.
	feedHeadInterval         = time.Minute
	feedHeadWindow           = time.Hour
	feedLivePrecacheInterval = 5 * time.Minute
	// The rest of the feed pre-cache runs in two tiers. The hot tier rebuilds
	// the baseline views (feedBaselineViews: the front page and the criticality
	// views, each well under a second) and the top feedHotPrecacheCount pivots
	// by observed traffic every feedHotPrecacheInterval, so a relabel shows on
	// them within that. The static tier sweeps the high-volume ecosystems'
	// hostile views, some of which take tens of seconds, every
	// feedStaticPrecacheInterval. Both are well under feedCacheTTL, so a key is
	// rebuilt several times within its lifetime and never serves a fully cold
	// loader.
	feedHotPrecacheInterval    = 5 * time.Minute
	feedStaticPrecacheInterval = 15 * time.Minute
	feedHotPrecacheCount       = 10
	// auxCacheTTL is the TTL for ancillary per-SHA caches (report, parent
	// archives, etc.). They key off an immutable SHA-256, and a rescan
	// explicitly invalidates them (see requestRefresh), so the only thing this
	// bounds is drift for a sample nobody rescans — hence a long 24-hour
	// envelope. A hard refresh (Cache-Control: no-cache) bypasses it on demand.
	auxCacheTTL = 24 * time.Hour
	// refreshCooldown is the minimum age of the latest analysis before
	// the result page offers an enabled Rescan button.
	refreshCooldown = 30 * time.Minute
	// outdatedAfterMonths is the age past which a hostile or suspicious verdict
	// carries a warning that it may be wrong. Rules change daily, and mostly to
	// shed false positives.
	outdatedAfterMonths = 5
)

// csrfKey is the 32-byte key for HMAC-signing CSRF tokens. Tokens are
// stateless: HMAC(cookie || action || ts) verified on POST. loadCSRFKey
// (called from loadConfig) replaces this per-process random default with a
// stable key derived from PRISM_CSRF_KEY when set, so tokens stay valid when
// Cloud Run routes a visitor's POST to a different instance than the GET that
// minted the token, and across deploys. The random default keeps single-
// instance and test runs working with no configuration.
var csrfKey = randomCSRFKey()

func randomCSRFKey() [32]byte {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		panic("csrf: failed to generate key: " + err.Error())
	}
	return k
}

// loadCSRFKey resolves the CSRF HMAC key from PRISM_CSRF_KEY_FILE (preferred)
// or PRISM_CSRF_KEY. The file form lets service managers provide the key as a
// credential instead of exposing it in the process environment. The secret is
// run through SHA-256 so any encoding (hex, base64, raw) yields a full-width
// 256-bit key; a >=32-character minimum is a coarse entropy floor. Absent or
// too-short, it keeps the per-process random key and warns — fine for a single
// instance or local dev, but a multi-instance deployment will otherwise see
// intermittent "session expired" failures on upload/rescan/download.
func loadCSRFKey() [32]byte {
	secret := strings.TrimSpace(os.Getenv("PRISM_CSRF_KEY"))
	if path := strings.TrimSpace(os.Getenv("PRISM_CSRF_KEY_FILE")); path != "" {
		data, err := os.ReadFile(path) //nolint:gosec // service-operator configuration, not request input
		if err != nil {
			logger.Warn("failed to read PRISM_CSRF_KEY_FILE; falling back to PRISM_CSRF_KEY", "error", err)
		} else {
			secret = strings.TrimSpace(string(data))
		}
	}
	if len(secret) < 32 {
		if secret != "" {
			logger.Warn("configured CSRF key too short (need >=32 chars); using per-process CSRF key")
		} else {
			logger.Warn("CSRF key unset; using per-process CSRF key — tokens will not validate across instances or restarts")
		}
		return csrfKey
	}
	return sha256.Sum256([]byte(secret))
}

const (
	// csrfCookieName is the per-browser session marker used to bind a CSRF
	// token to the visitor who received it. Cookies set by ensureCSRFCookie
	// carry HttpOnly, SameSite=Strict, and Secure whenever the request is
	// HTTPS (directly, via X-Forwarded-Proto, or --public).
	csrfCookieName = "prism_csrf"
	// csrfMaxAge bounds a token's validity. Short enough that a leaked
	// token (e.g. via page-scrape) has a small window.
	csrfMaxAge = 15 * time.Minute
)

type ctxKey int

const (
	scriptNonceKey ctxKey = iota
	styleNonceKey
	csrfSessionKey
)

// ensureCSRFCookie reads (or freshly creates) the per-browser CSRF session
// cookie and stashes its value in the request context. The cookie value is
// HMAC-mixed into every token issued for this visitor, so a token stolen
// from one user cannot be used by another. SameSite=Strict means an
// attacker site cannot make the browser ship this cookie cross-origin.
func ensureCSRFCookie(w http.ResponseWriter, r *http.Request) *http.Request {
	// 22 == base64.RawURLEncoding.EncodedLen(16); reject truncated cookies.
	if c, err := r.Cookie(csrfCookieName); err == nil && len(c.Value) >= 22 {
		return r.WithContext(context.WithValue(r.Context(), csrfSessionKey, c.Value))
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// Without entropy we can't issue safe tokens; let the request
		// continue cookieless and any CSRF check will reject.
		return r
	}
	val := base64.RawURLEncoding.EncodeToString(buf[:])
	//nolint:gosec // G124: HttpOnly and SameSite are set; Secure is conditional only so plaintext local dev works.
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   publicMode || requestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(24 * time.Hour / time.Second),
	})
	return r.WithContext(context.WithValue(r.Context(), csrfSessionKey, val))
}

// requestIsHTTPS reports whether the request reached prism over TLS, either
// directly or through a TLS-terminating proxy (Cloud Run forwards over
// plaintext but sets X-Forwarded-Proto=https). It only ever ENABLES the Secure
// cookie flag, so a spoofed header can make the cookie more restrictive
// (fail-closed) but never strip Secure.
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func csrfSession(r *http.Request) string {
	if v, ok := r.Context().Value(csrfSessionKey).(string); ok {
		return v
	}
	return ""
}

// csrfMAC binds the session cookie, action name, and timestamp into a single
// HMAC. NUL separators keep the three fields unambiguous so e.g. action "ab"
// at ts "cd" cannot collide with action "a" at ts "bcd".
func csrfMAC(session, action, ts string) string {
	mac := hmac.New(sha256.New, csrfKey[:])
	mac.Write([]byte(session))
	mac.Write([]byte{0})
	mac.Write([]byte(action))
	mac.Write([]byte{0})
	mac.Write([]byte(ts))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// csrfToken generates a signed, timestamped CSRF token bound to the request's
// CSRF session cookie and a named action (e.g. "rescan", "upload"). A token
// is only valid for the same browser, same action, within csrfMaxAge.
func csrfToken(r *http.Request, action string) string {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return ts + "." + csrfMAC(csrfSession(r), action, ts)
}

// csrfValid checks token shape, signature, age, session-cookie binding, and
// action binding. The session is read from the cookie on the live request,
// so a token issued for one browser cannot be replayed from another.
func csrfValid(r *http.Request, action, token string) bool {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	if age := time.Since(time.Unix(ts, 0)); age < 0 || age > csrfMaxAge {
		return false
	}
	session := csrfSession(r)
	if session == "" {
		return false
	}
	expected := csrfMAC(session, action, parts[0])
	return hmac.Equal([]byte(parts[1]), []byte(expected))
}

// tokenLimiter implements a per-IP token bucket rate limiter.
type tokenLimiter struct {
	buckets map[string]*bucket
	mu      sync.Mutex
	burst   float64 // max tokens in a bucket
	rate    float64 // tokens per second
}

type bucket struct {
	lastSeen time.Time
	tokens   float64
}

const (
	bucketLifetime = 10 * time.Minute // evict idle entries
	// maxLimiterBuckets caps the per-limiter map size to bound memory under
	// adversarial input (e.g. attacker rotating client IPs). When the cap is
	// hit we evict the single least-recently-seen entry inline. Sized for
	// ~80 B/entry × 65k = ~5 MB resident per limiter — comfortably small,
	// large enough to track real traffic without collisions.
	maxLimiterBuckets = 65536
)

func newTokenLimiter(burst int, rate float64) *tokenLimiter {
	tl := &tokenLimiter{
		buckets: make(map[string]*bucket),
		burst:   float64(burst),
		rate:    rate,
	}
	go tl.reap()
	return tl
}

// allow checks whether the given IP may proceed.
func (tl *tokenLimiter) allow(ip string) bool {
	tl.mu.Lock()
	defer tl.mu.Unlock()

	now := time.Now()
	b, ok := tl.buckets[ip]
	if !ok {
		// Bound the map under adversarial IP-rotation by evicting the
		// single least-recently-seen entry when we hit the cap.
		if len(tl.buckets) >= maxLimiterBuckets {
			var oldestIP string
			var oldestSeen time.Time
			for k, v := range tl.buckets {
				if oldestIP == "" || v.lastSeen.Before(oldestSeen) {
					oldestIP = k
					oldestSeen = v.lastSeen
				}
			}
			if oldestIP != "" {
				delete(tl.buckets, oldestIP)
			}
		}
		tl.buckets[ip] = &bucket{tokens: tl.burst - 1, lastSeen: now}
		return true
	}

	// Refill tokens based on elapsed time.
	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * tl.rate
	if b.tokens > tl.burst {
		b.tokens = tl.burst
	}
	b.lastSeen = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// reap periodically removes stale entries to prevent memory growth.
func (tl *tokenLimiter) reap() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		tl.mu.Lock()
		now := time.Now()
		for ip, b := range tl.buckets {
			if now.Sub(b.lastSeen) > bucketLifetime {
				delete(tl.buckets, ip)
			}
		}
		tl.mu.Unlock()
	}
}

// Upload: 1 every 10 seconds per IP, burst of 5. A burst of 2 rejected anyone
// comparing a handful of samples back to back, which is ordinary use, not abuse
// — the real capacity backstop is the beamlineSlots semaphore.
var uploadRateLimiter = newTokenLimiter(5, 1.0/10.0)

// uploadGlobalLimiter caps the total upload rate across all clients so a
// botnet rotating IPs can't bypass the per-IP limiter and overwhelm the
// analyzer pipeline. 15/min sustained, burst of 20 absorbs a small crowd of
// legitimate users without queueing, and leaves enough headroom that one
// active uploader isn't throttled by the global budget alone. Bypassing both
// this and the per-IP limiter requires both a botnet *and* patience.
var uploadGlobalLimiter = newTokenBucket(15.0/60.0, 20)

// Download: 25 per hour, no burst above the hourly budget.
var downloadRateLimiter = newTokenLimiter(25, 25.0/3600.0)

// sseWaiters tracks concurrent SSE wait connections (total + per IP) so we
// can refuse new ones when caps are exceeded.
var sseWaiters = struct {
	perIP map[string]int
	total int
	mu    sync.Mutex
}{perIP: make(map[string]int)}

// waitAcquire reserves a wait slot for ip. Returns false if either the
// global or per-IP cap is exceeded; on true the caller must defer waitRelease.
func waitAcquire(ip string) bool {
	sseWaiters.mu.Lock()
	defer sseWaiters.mu.Unlock()
	if sseWaiters.total >= waitMaxClientsTotal {
		return false
	}
	if sseWaiters.perIP[ip] >= waitMaxClientsPerIP {
		return false
	}
	// Bound the perIP map under IP-rotation. Treat over-cap as a refusal
	// rather than evicting a counter mid-use.
	if _, ok := sseWaiters.perIP[ip]; !ok && len(sseWaiters.perIP) >= maxLimiterBuckets {
		return false
	}
	sseWaiters.total++
	sseWaiters.perIP[ip]++
	return true
}

func waitRelease(ip string) {
	sseWaiters.mu.Lock()
	defer sseWaiters.mu.Unlock()
	sseWaiters.total--
	if sseWaiters.perIP[ip] <= 1 {
		delete(sseWaiters.perIP, ip)
	} else {
		sseWaiters.perIP[ip]--
	}
}

// maxDownloadSize caps the on-disk sample size eligible for /file/<sha>.dl.
// Browsers that have to fight through Cloudflare on a multi-hundred-MB
// stream are not the target audience here; larger samples are CLI-only
// via litmus.
const maxDownloadSize int64 = 400 * 1024 * 1024

// clientIP extracts the client IP from the request.
//
// Cloudflare Tunnel (our production deployment) sets CF-Connecting-IP to the
// real client IP and strips any inbound value, so it is the authoritative
// source when present and cannot be spoofed by the client. In local/dev
// runs without Cloudflare, we fall back to RemoteAddr.
//
// X-Forwarded-For is intentionally NOT honored: the rightmost-XFF heuristic
// collapses all visitors to the proxy IP behind Cloudflare, and the leftmost
// entry is fully attacker-controlled when no proxy is in front.
func clientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// openNullCache constructs an in-memory-only TieredCache backed by fido's
// null store — used when --no-cache disables persistence. Fatal on error;
// failing to spin up a cache means prism cannot serve safely under load.
func openNullCache[V any](label string) *fido.TieredCache[string, V] {
	c, err := fido.NewTiered(null.New[string, V]())
	if err != nil {
		logger.Error("failed to initialize fido "+label, "error", err)
		os.Exit(1)
	}
	return c
}

// openLocalFSCache constructs a localfs-backed TieredCache. id is the
// on-disk subdirectory name under cacheDir; label is used only for log
// output. Fatal on error for the same reason as openNullCache.
func openLocalFSCache[V any](id, cacheDir, label string) *fido.TieredCache[string, V] {
	backing, err := localfs.New[string, V](id, cacheDir)
	if err != nil {
		logger.Error("failed to initialize fido "+label+" store", "error", err)
		os.Exit(1)
	}
	c, err := fido.NewTiered(backing)
	if err != nil {
		logger.Error("failed to initialize fido "+label, "error", err)
		os.Exit(1)
	}
	return c
}

// FindingDisplay represents a single finding for table display.
type FindingDisplay struct {
	ID      string
	Crit    string
	Desc    string
	Matches []FindingMatch
	// Context holds the rendered source/hex windows for this trait, from
	// cleave's current per-line `ctx`. When present the expansion shows it in
	// place of the Matches rows; Matches remains the fallback for legacy
	// reports and uploads that carry no rich context.
	Context []contextBlock
	ConfPct int
}

// FindingMatch is one row in an expandable trait card, rendered as
// "filename — location — evidence". For archive aggregations the filename
// and location are resolved from cleave's parallel `ev` / `loc` arrays;
// for per-file findings the evidence stands on its own (the file is
// implied by the surrounding view) and Filename/Location stay empty.
type FindingMatch struct {
	Evidence string
	Path     string // full inner-archive path, shown as the row's tooltip
	Filename string // basename of Path, the visible filename column
	Location string // offset within the file from cleave's `loc`, e.g. "1042"
	// Tokens is the chroma-highlighted form of Evidence, lexed by the
	// source filename. Empty when no lexer matched; the template falls
	// back to plain Evidence text.
	Tokens []EvidenceToken
	Count  int
	// hex records whether Evidence is a hex dump rather than source text.
	// Unexported: it is not rendered, it only survives long enough for
	// highlightMatches to pick the right lexer after the top-N cap.
	hex bool
}

// EvidenceToken is one chroma-classified slice of an evidence string. Class
// is a chroma standard-type CSS class (always a fixed identifier from the
// chroma library, never attacker-controlled); empty means render Text as a
// bare text node with no wrapping span.
type EvidenceToken struct {
	Class string
	Text  string
}

// CategoryGroup groups findings by top-level category.
type CategoryGroup struct {
	Name     string // "Objectives", "Micro-behaviors", etc.
	Findings []FindingDisplay
}

// FileFindingsDisplay represents all findings for a single file.
type FileFindingsDisplay struct {
	Path           string
	Basename       string
	Risk           string
	Classification string
	SHA256         string
	Formula        string
	FileType       string
	Categories     []CategoryGroup
	Probability    float64
	// TraitTotal is the number of distinct traits the sample produced;
	// TraitShown is how many survived the top-N cap. When TraitTotal >
	// TraitShown the Traits tab notes that the list was truncated.
	TraitTotal int
	TraitShown int
}

// ParentArchive is one archive that contains the currently-viewed file. It
// powers the "found in" backlinks shown on standalone child pages so users
// can navigate up to the archive context they came from.
type ParentArchive struct {
	SHA256      string
	SHA256Short string
	Filename    string
	// ChildSHA is the child this backlink was looked up for, so the row's
	// link can deep-link the archive view at that member (#file=<child>).
	ChildSHA string
	Path     string // path of this child within the parent (from sample_locations)
	// Rel is the edge type from sample_locations: "" for a contained member,
	// "fetched" for content the parent references and litmus retrieved (never
	// actually inside it), "unpacked" for a transform product, "registry" for
	// a provenance sidecar. Decides which backlinks panel the row renders in.
	Rel            string
	Classification string // "hostile" / "suspicious" / "benign" / ""
	AnalyzedAt     string // human-readable UTC date
	AnalyzedAgo    string // relative time
	// Parent identity, for members whose headline names their source (OS images):
	// feed distinguishes an image container, and ecosystem/version/package give the
	// clean "netbsd 10.1 (amd64)" without parsing the filename.
	Feed      string
	Ecosystem string
	Version   string
	Package   string
}

// containsChild reports whether this parent physically contains the child
// (an extracted or unpacked member) as opposed to merely referencing it (a
// fetched payload or registry lookup). Splits the backlinks into the
// "Found in N archives" and "Referenced by N samples" panels — the former is
// a containment claim and must never be made for fetched content. Value
// receiver on purpose: html/template calls it on {{range}} copies.
//
//nolint:gocritic // hugeParam — a pointer receiver breaks template rendering
func (p ParentArchive) containsChild() bool {
	return p.Rel == "" || p.Rel == "unpacked"
}

// cachedReport wraps store.FiledReport in a struct with a Found flag so the
// "no report exists for this SHA" case is itself cacheable — without this,
// every page render for a sample without a report would re-hit hopper.
type cachedReport struct {
	Report store.FiledReport
	Found  bool
}

// cachedParents wraps the []ParentArchive returned by lookupParentArchives.
// A separate type (rather than just []ParentArchive) keeps the fido cache's
// type-parameter ergonomics clean and lets the empty/not-found case be
// distinguished from a cache miss.
type cachedParents struct {
	Entries []ParentArchive
}

// cachedMembers holds the fully-rendered GET /file/{sha}/members response. The
// archive analysis is immutable once stored, so this is deterministic per sha:
// caching it lets a hit skip the member DB fetch, hopper.Reassemble, and both
// template executions, leaving only a cheap re-encode of the finished strings.
// The json tags are the client-facing field names. Dropped by
// invalidateSampleCaches on rescan.
type cachedMembers struct {
	ContentHTML string `json:"content_html"`
	TraitsHTML  string `json:"traits_html"`
	HasContent  bool   `json:"has_content"`
}

// resultData is the page-data shape consumed by result.html. Field order is
// readability-driven (grouped by what the template renders, not packed for
// minimum size); the savings from reordering are negligible against page-
// render cost, and a packed layout would obscure the per-tab grouping.
//
//nolint:govet // field alignment intentionally relaxed; see comment above
type resultData struct {
	Pending        bool
	PendingUpload  bool
	PendingStarted int64
	Ribbon         *releaseRibbon
	HasDrift       bool
	Drift          *driftView
	DriftTarget    *driftTarget
	Judges         []judge
	SHA256JSON     template.JS
	SHA256Short    string
	Filename       string
	SHA256         string
	Verdict        string
	Formula        template.HTML
	CSRFToken      string // signed CSRF token for operator actions (refresh)
	Chrome         chrome // the shared header
	// DownloadToken is a separate CSRF token bound to the "download" action.
	// Rendered into the download button's href as `?t=…` so /file/<sha>.dl is
	// gated to button-driven flows: the token only validates for the browser
	// session that fetched the page, within csrfMaxAge. Bots, link previews,
	// pasted URLs from another browser, and stale wayback captures all fail.
	DownloadToken string
	// AppealToken is a CSRF token bound to the "appeal" action, set only when
	// false-positive reports are configured. With it, a hostile page's actions
	// menu offers Appeal (appeal.go).
	AppealToken string
	FileType    string
	// DeferredMembers marks a compacted-archive page whose member Content and
	// galaxy are lazy-loaded by the browser from /file/{sha}/members. The
	// template renders loading placeholders for those regions; a non-archive or
	// a fully-inlined archive leaves it false and renders everything up front.
	DeferredMembers bool
	// MembersHTML/MembersTraits carry the already-built member evidence when the
	// payload was in cache at render time. The page then ships complete and the
	// browser makes no second request at all; DeferredMembers stays false.
	MembersHTML     template.HTML
	MembersTraits   template.HTML
	Duration        string
	FindingCount    string
	Nonce           string // script-src nonce
	StyleNonce      string // style-src nonce
	Size            string
	SizeBytes       int64 // raw size of the top-level (or first) file; gates the download button
	DownloadEnabled bool  // false when the shared hopper-api liveness probe is down
	// TakedownURL is the notice that withdrew this file's download; the page
	// links it in place of the Download button. Empty when none did.
	TakedownURL    string
	RiskLevel      string
	ReportCreated  string
	ReportProvider string
	ReportContent  string
	AnalyzedAgo    string
	AnalyzedAt     string
	// AnalyzedAtMillis is the unix-ms timestamp of the most recent
	// analysis, exposed to JS via a data-attribute on the rescan button
	// so the rescan-then-wait flow can ask the server "tell me when a
	// fresh analysis lands AFTER this point" instead of accepting the
	// already-stale result.
	AnalyzedAtMillis int64
	RiskLabel        string
	// LLMInterpretation is the one-sentence rationale from the optional LLM
	// interpretation pass (litmus `llm.interpretation`), shown in the hero when
	// present — typically only on suspicious/hostile samples. LLMConfidence is
	// the blended confidence as a percentage. Both empty/zero when no
	// interpretation ran (the common case). An ML/LLM disagreement is surfaced
	// through VerdictTip rather than a separate badge.
	LLMInterpretation string
	LLMConfidence     int
	// LLMGrade is the interpreter's own verdict, before the blend.
	LLMGrade string
	// OSSF is the menu's report item; nil when there is nothing to report.
	OSSF *ossfAction
	// ReviewDescription is what the person who ruled on the file said it is
	// (hopper mv -identity -description, rulingSays), while their ruling
	// stands: for a file ruled good, its identity. It is shown in the
	// hero in place of LLMInterpretation, which it usually corrects, and is
	// the page's summary and social-preview description.
	ReviewDescription string
	// Headline is the hero's identity line, sharing the feed rows' grammar
	// (marketplace title → package → filename, plus attributed version) so
	// the name the user clicked in the feed is the name on the page.
	// RegistryDesc is the marketplace listing description, empty when no
	// registry record exists.
	// MetaDesc is the social-preview description (og:description): the LLM
	// rationale, else the strongest trait's description, else empty.
	Headline     string
	RegistryDesc string
	MetaDesc     string
	FirstSeenAgo string
	FirstSeenAt  string
	// SourceURL is the full canonical download URL forager recorded when
	// the bytes first landed in hopper. Used as the link href; empty for
	// uploads and legacy rows without provenance.
	SourceURL string
	// SourceLabel is the short string shown inline in the meta-table:
	// the URL's hostname when SourceURL is set, otherwise the eTLD+1
	// from samples.domain as a fallback. Empty when neither is known
	// (the template hides the row).
	SourceLabel string
	// PURL is the full versioned Package URL shown in the hero, using the
	// human-readable UI spelling for npm scopes (e.g. "pkg:npm/@scope/pkg") —
	// hopper's version-less PURLBase with the version appended. Empty for
	// uploads and ecosystems without a PURL type; the template hides the meta
	// row when empty.
	PURL string
	// PURLIndexURL makes the hero's Package row a link to the package's
	// version index — normally the coordinate's rooted path (/npm/lodash),
	// see purlIndexURL. Empty when the sample has no purl_base, which leaves
	// the row plain text.
	PURLIndexURL string
	// ShowFilename surfaces the exact artifact filename in the hero's id lines
	// when Headline shows a package name instead of the filename.
	ShowFilename bool
	// ReleaseFiles lists every file filed under this sample's exact versioned
	// PURL (PURLBase+Version) when more than one exists, so the reader can
	// switch between artifacts (e.g. sdist and wheel) without leaving the page.
	ReleaseFiles       []releaseArtifact
	SingleArtifact     bool
	ReleaseFilesHidden int
	ReleaseFilesURL    string
	// DetectedBy lists the public references that cite this release. MoreSources
	// summarizes the remaining sources as a count (see detectedBy).
	DetectedBy     []Citation
	MoreSources    string
	FirstSeenTip   string
	DiscoveryBadge string
	Layout         string
	BuildCommit    string
	FileFindings   []FileFindingsDisplay
	// FileViews is the per-file context view shown in the File tab. When
	// non-empty the File tab renders and is the page's default tab; empty for
	// legacy reports without current-format context, which keep Traits default.
	FileViews []fileView
	// Tree is the containment/provenance hierarchy built from the members'
	// `pid` edges — the archive → member → fetched-dependency structure shown
	// in the Structure tab. Its single root has children only for an archive;
	// a lone file yields a one-node tree, and the tab stays hidden.
	Tree []*treeNode
	// FlaggedDeps are the dependencies whose own verdict is suspicious or
	// hostile, leading the hero's findings ahead of the top traits. Benign
	// dependencies are deliberately absent: the row explains an elevated
	// verdict, it does not inventory every reference.
	FlaggedDeps []flaggedDep
	// FlaggedDepsHidden is how many flagged dependencies the cap dropped, so a
	// sample with hundreds of them says so rather than presenting the first
	// few as the whole set.
	FlaggedDepsHidden int
	// TopTraits is the Content tab's headline: the few most significant traits
	// (highest crit×confidence, suspicious+), each linking to its evidence
	// section. Empty when nothing reaches the suspicious bar.
	TopTraits []topTrait
	// ContentLocStyle sets the --ctx-loc-ch CSS variable (the widest loc string
	// across every window) on the Content tab, so each window's line-number /
	// hex-offset column shares one width and the columns line up within and
	// between files. Empty when there are no file views.
	ContentLocStyle template.HTMLAttr
	// FilesOmitted / ResultsOmitted count the files and the results (windows +
	// composites) the Content tab dropped to stay legible; FilesShownLimit is
	// the per-page file cap. When FilesOmitted > 0 the tab shows a "results
	// limited" note tallying both.
	FilesOmitted    int
	ResultsOmitted  int
	FilesShownLimit int
	// Provenance is the grouped origin record shown in the Provenance tab:
	// what hopper's database knows about where this sample came from. Empty
	// for samples with no recorded provenance beyond their own identity.
	Provenance []ProvenanceGroup
	// Badges are the traits the header names outright; Summary is the line
	// under the title; ShortProv is the rail's Package and Provenance blocks; MaleculeSVG is the
	// compound drawing.
	Badges      []topTrait
	Summary     string
	ShortProv   []ProvenanceGroup
	MaleculeSVG template.HTML
	// ShapeURL lists the files whose malecule has this one's shape; empty
	// when the formula is none.
	ShapeURL string
	// Parents lists archives that contain this file (extracted or unpacked
	// members). Populated only on standalone child pages (non-archive views)
	// so the user can navigate up to the archive context the file came from.
	Parents []ParentArchive
	// Referrers lists samples that merely reference this file — its bytes
	// were fetched from a URL/package the sample declares, or looked up as
	// its registry record — and never contained it. Rendered as a separate
	// "Referenced by" panel so prism never claims containment it can't show.
	Referrers []ParentArchive
	// ArchiveCategories is the aggregated trait categories across every
	// file in an archive (deduped by trait ID). The archive Traits tab
	// shows this summary; expanding a trait reveals its per-file
	// filename — location — evidence rows.
	ArchiveCategories []CategoryGroup
	// ArchiveTraitTotal / ArchiveTraitShown mirror the per-file counts for
	// the aggregated archive Traits tab: total distinct traits vs. how many
	// survived the top-N cap.
	ArchiveTraitTotal int
	ArchiveTraitShown int
	HostileT          float64
	SuspiciousT       float64
	// Threshold/Class/Level populated from v=5 envelopes. Threshold > 0 is
	// the sentinel for "use the v=5 exact-band path"; v=4 inputs leave it 0
	// and the template falls back to the legacy two-edge gradient.
	Threshold float64
	Class     int
	Level     *int
	Cutoff    *uint16
	// LevelConfidence is the level-derived "how confident this is hostile"
	// percentage shown on the litmus badge (see levelConfidence).
	LevelConfidence int
	// VerdictTip is the hover text for the level percentage badge, e.g.
	// "Detected at S0 (FPR 12/100M)" (see verdictTip).
	VerdictTip    string
	VerdictReason string
	Probability   float64
	IsArchive     bool
	// HasTree gates the Structure tab: the containment tree has a root with at
	// least one child (an archive), not a lone file whose tree is one node.
	HasTree        bool
	LimitedInfo    bool
	RefreshAllowed bool // the latest analysis is at least refreshCooldown old
	// NotStored is set when hopper knows the file but has no copy of its bytes,
	// so there is nothing to download or rescan.
	NotStored bool
	// Restoring is set while an upload puts back the bytes of a NotStored file;
	// a rescan follows, which the page waits for.
	Restoring bool
	// Outdated is set when a scan called the file hostile or suspicious so long
	// ago that newer rules may well disagree (outdatedAfterMonths).
	Outdated bool
}

// storedResult is what we persist in fido/datastore.
type storedResult struct {
	Drift     *driftRecord
	Judgments *sampleJudgments
	// ReviewDescription is what the person who ruled on the file said it is,
	// while their ruling stands (store.Sample.Description from a ruling).
	ReviewDescription string
	CachedAt          time.Time
	AnalyzedAt        time.Time
	CreatedAt         time.Time
	FirstAnalyzedAt   time.Time
	UpdatedAt         time.Time
	ModTime           time.Time // oldest mtime of its bytes on our disk; see feedRow
	RawLitmus         string
	Label             string
	Classification    string
	Formula           string
	FileType          string
	Strings           string
	Traits            string
	Sections          string
	SourceURL         string
	SourceDomain      string
	Ecosystem         string
	Metrics           string
	Source            string
	Feed              string
	Package           string
	Version           string
	// RegistryTitle/RegistryDesc (with RegistryDownloads below, by the other
	// numerics) mirror hopper's provenance registry-record scalars
	// (marketplace listing title, capped short description, install count);
	// zero for samples without a registry sidecar and for results cached
	// before the fields existed.
	RegistryTitle string
	RegistryDesc  string
	// FeedURL is the report that prompted the fetch (a sighting's page);
	// OriginalURL is where the bytes were first published when they were
	// recovered from elsewhere. Both are web URLs (webURL), empty without
	// provenance and for results cached before the fields existed.
	FeedURL     string
	OriginalURL string
	// FeedFacts is what a malware corpus (URLhaus, MalwareBazaar, tria.ge)
	// said about the sample, read from its feed record; zero for other
	// samples and for results cached before the field existed.
	FeedFacts feedFacts
	// PURLBase is hopper's version-less canonical Package URL (e.g.
	// "pkg:npm/lodash"); empty for uploads and ecosystems without a defined
	// PURL type. The full versioned PURL shown in the hero is this plus
	// "@"+Version.
	PURLBase        string
	Filename        string
	LabelSource     string
	TraitsVersion   string
	CanonicalSHA256 string
	Symbols         string
	// VerdictKey fingerprints the verdict of hopper's lookup the result was
	// built with (verdictKey), so a page whose verdict has since changed is
	// rebuilt rather than served (currentVerdict).
	VerdictKey string
	// Reviewed is the review hopper's lookup says settled the verdict; nil
	// when none did.
	Reviewed *hopper.LookupReview
	// OwnLevel is atomscan's own level when threat-feed citations, or what the
	// file holds or points at, raised the verdict past it; nil when none did.
	OwnLevel *int
	// RaisedBy is what hopper's lookup says tightened the verdict past
	// atomscan's own reading: hostile references and members. The page names
	// the references so a dependency-raised verdict explains itself.
	RaisedBy []hopper.LookupRaiser
	// Registry is the provenance registry record whole, for the rail's
	// Package block; zero without one and for results cached before it.
	Registry          registryInfo
	SizeBytes         int64
	RegistryDownloads int64
}

type feedRow struct {
	Discovery  *hopper.Discovery
	AnalyzedAt time.Time
	// Published is when the registry says the release was published, zero
	// when it gave none; falloutOld compares it with AnalyzedAt, first seen.
	Published time.Time
	// ModTime is the oldest mtime of the file's bytes on our disk (hopper's
	// FeedRow.ModTime): a corpus imported long after the fact keeps its old
	// one, which falloutOld reads like Published. Zero when none was recorded.
	ModTime time.Time
	// SightedAt is the earliest accusing external sighting's timestamp
	// (earlier of PublishedAt and FirstSeen), zero when uncited or unknown.
	SightedAt time.Time
	Source    string
	// BadgeURL is the list the row sits in, narrowed to what its badge names
	// (badgeFilter); empty when the badge names no filter.
	BadgeURL       string
	Classification string
	TimeAgo        string
	AnalyzedDate   string
	SHA256Short    string
	// Formula is the file's malecule, and Shape its shape (mol.Shape), which
	// waves and the mol: filter match on; both empty when hopper has none.
	Formula   string
	Shape     string
	FileType  string
	SHA256    string
	Ecosystem string
	Filename  string
	// Feed is hopper's samples.feed: which collector channel the sample
	// arrived on ("bazaar", "triage", "osm", "npm", ...), empty for uploads
	// and legacy rows. The fallout log reads it to tell a supply-chain
	// discovery from a commodity-malware corpus (see malwareCorpusFeeds).
	Feed string
	// URLHost is the host hopper fetched the sample from, empty when it was
	// only ever uploaded. The fallout log wants one, and a PURL beside it
	// unless it is one of forager's registries (falloutTraceable).
	URLHost string
	// Sources are where hopper says its bytes came from ("npm", "openvsx",
	// "virusshare"), what ?source= matches; Feeds the feeds that reported it
	// ("aikido", "osv"), what ?feed= matches.
	Sources []string
	Feeds   []string
	// Accusers are the distinct ledger sources whose malicious or suspicious
	// claim names the file or its release (see accuses), sorted. A view that
	// reads no cited rows beside its own (FeedQuery.Also) has them for its
	// hostile rows alone.
	Accusers []string
	// Misses are the Fallout bars a Review row fails (falloutMisses); nil on
	// every other list.
	Misses []string
	// Package/Version are hopper's registry attribution (e.g. "lodash",
	// "4.17.21"); both empty for uploads and unattributed samples. The
	// template reads them through Headline and SubID.
	Package string
	Version string
	// PURLBase is hopper's version-less canonical Package URL. It is carried
	// through the feed snapshot so machine consumers can recover the full PURL
	// without issuing a detail-page query.
	PURLBase string
	// Label and Tag are a page's own choice of name and badge for the row: a
	// package page lists files, so it names each by filename and badges it
	// with its version. Empty, the row uses Headline and Ecosystem.
	Label string
	Tag   string
	// RegistryTitle is the marketplace display title from the provenance
	// sidecar's registry record (e.g. a Chrome extension's store listing
	// name) and Desc its short description; both empty when the collector
	// recorded none. Users is the pre-formatted install/download count
	// ("412,033", empty when unknown); Downloads, the raw figure behind it,
	// sits below with the other numerics.
	RegistryTitle string
	Desc          string
	Users         string
	// Blurb is the row's line when no LLM rationale exists (rowBlurb).
	Blurb string
	// Why is the one-sentence rationale for the row's verdict — the LLM
	// interpretation when that pass ran (litmus `llm.interpretation`), empty
	// otherwise. Conf is the verdict confidence as a 0–100 percentage: the
	// blended LLM confidence when a rationale exists, otherwise the ml-pass
	// confidence (zero for benign verdicts, which hides the chip). TopTraits
	// carries the row's headline trait chips; the ledger shows the top two
	// only when no LLM rationale exists (FallbackTraits), while the Hot
	// Particle shows them all as its evidence row.
	Why string
	// LLMGrade is the LLM interpretation pass's own raw verdict for the
	// sample ("benign"/"suspicious"/"hostile", empty when no pass ran; litmus
	// `llm.grade`). It is the LLM's opinion alone, before the blend that
	// produces Classification — the fallout log gates on it so a catch shows
	// only when the LLM itself agrees the sample looks hostile.
	LLMGrade string
	// ReleaseURL is the versioned package page (/pypi/pkg@ver) for a folded
	// multi-artifact release; empty for single-file rows.
	ReleaseURL string
	// FiresAt is atomscan's level — lower is stricter, -1 is benign — nil
	// when it gave none. Cutoff is the model's recommended hostile cutoff.
	FiresAt   *int
	Cutoff    *uint16
	TopTraits []feedTrait
	// Artifacts holds every file folded under this row's exact versioned PURL
	// (PURLBase+Version) when more than one exists; nil for single-file rows.
	Artifacts []releaseArtifact
	// foldedShapes carries any additional malecule shapes from sibling
	// artifacts folded into this release row, so wave detection matches a
	// campaign if any artifact of the release shared its shape.
	foldedShapes []string
	Conf         int
	// Corroborated marks a sample an external threat feed, scanner, blog, or
	// advisory has cited (hopper's sightings ledger, via samples.corroborated) —
	// the per-row periscope. Lists name the citing feeds by code (SightedBy);
	// the detail page names only open databases and blogs (DetectedBy).
	Corroborated  bool
	ClamAVHostile bool
	JudgeMarks    judgeMarks
	// Reported marks a release a malware report covers, published by OSV or
	// proposed to OSSF, what ?unreported=1 leaves out. A CVE does not count:
	// it is no report of malware.
	Reported bool
	// ShowVerdict labels the row with its verdict, for a list that mixes them.
	ShowVerdict bool
	// DualUse is hopper's dual-use review label.
	DualUse bool
	// ReviewedBad marks a file a review ruled bad (hopper's Served), which
	// settles its verdict as hostile whatever the scanners said; ReviewedGood
	// one a review ruled good. A pool's label is neither. Lists mark both.
	ReviewedBad  bool
	ReviewedGood bool
	// LabelBad marks a file hopper labels bad, by a review or a pool.
	LabelBad bool
	// Vetted marks a release OSV or GHSA has published a reviewed malware
	// report on, which puts it in the Fallout log whatever our scanners say.
	Vetted bool
	// Fresh marks a row analyzed within freshAge: its time reads in ink.
	Fresh       bool
	Downloads   int64
	HostileT    float64
	SuspiciousT float64
	Probability float64
	// Threshold/Class populated from v=5 envelopes; Threshold > 0 selects
	// the exact-band rendering path in templates.
	Threshold float64
	Class     int
}

// FirstSeenHere is the verified first filter used by the feed views, including
// both verified beats ("1st") and uncited catches ("Exclusive").
//
//nolint:gocritic // value receiver matches the template methods on feedRow
func (r feedRow) FirstSeenHere() bool {
	return r.DiscoveryBadge() != ""
}

// FirstSeenTip explains the currently supported discovery badge.
//
//nolint:gocritic // value receiver for html/template
func (r feedRow) FirstSeenTip() string {
	return discoveryTip(r.Discovery)
}

// Title is the most recognizable name for the sample: the marketplace display
// title when the collector recorded one, else the package name, else the
// filename — the same preference order as cleave's identity headline. Value
// receiver on purpose: html/template calls it on the non-addressable copies a
// {{range}} yields, which cannot reach a pointer receiver's method set.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r feedRow) Title() string {
	return firstNonEmpty(r.RegistryTitle, r.Package, r.Filename)
}

// Headline is the row's bold identity line: Title plus the version when one
// is attributed ("Volume Max 5.2.1", "nomad-pydantic 0.0.0"). Value receiver
// for the same html/template reason as Title.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r feedRow) Headline() string {
	return identityHeadline(r.RegistryTitle, r.Package, r.Filename, r.Version)
}

// identityHeadline is the shared identity grammar for feed rows and the
// detail hero: the most recognizable name (marketplace title → package name →
// filename) with the attributed version appended. A filename fallback stays
// bare — filenames usually embed their version already, and the version
// column belongs to the package attribution.
func identityHeadline(registryTitle, pkg, filename, version string) string {
	// A bare sample carries its own hash as its package name. A hash is an
	// identifier, not a name — it already sits in the ids block below — so it
	// yields to any real filename before it becomes the page's title.
	if isHashName(registryTitle) {
		registryTitle = ""
	}
	if isHashName(pkg) {
		pkg = ""
	}
	title := firstNonEmpty(registryTitle, pkg, filename)
	if version == "" || (registryTitle == "" && pkg == "") {
		return title
	}
	return title + " " + version
}

// isHashName reports whether a name is nothing but a hex digest — the md5,
// sha1 or sha256 a bare upload is filed under when no registry named it.
func isHashName(s string) bool {
	switch len(s) {
	case 32, 40, 64:
	default:
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// imageMemberHeadline builds a headline naming the OS image a file came from —
// e.g. "/bin/ls from netbsd 10.1 (amd64)" — for a sample found inside an osimage
// container. It reads the already-loaded found-in parents (no extra query): the
// in-archive path from the containment edge, and the OS/version/edition from the
// parent anchor's columns. Returns false when no osimage parent applies, leaving
// the ordinary filename headline in place.
func imageMemberHeadline(parents []ParentArchive) (string, bool) {
	for i := range parents {
		p := &parents[i]
		if p.Feed != "osimage" {
			continue
		}
		inPath := p.Path
		if i := strings.Index(inPath, "!!"); i >= 0 {
			inPath = inPath[i+2:] // the path within the image, past the "container!!" prefix
		} else {
			inPath = filepath.Base(inPath)
		}
		if inPath != "" && !strings.HasPrefix(inPath, "/") {
			inPath = "/" + inPath
		}
		osName := osDisplayName(firstNonEmpty(p.Ecosystem, p.Package))
		if osName == "" {
			return inPath, inPath != ""
		}
		hl := inPath + " from " + osName
		if p.Version != "" {
			hl += " " + p.Version
		}
		// Package is "os/edition"; surface just the edition (e.g. "amd64").
		if edition := strings.TrimPrefix(p.Package, p.Ecosystem+"/"); edition != "" && edition != p.Package {
			hl += " (" + edition + ")"
		}
		return hl, true
	}
	return "", false
}

// osDisplayNames maps an os-image ecosystem slug to its properly-cased product
// name. Only irregular capitalizations and multi-word names need an entry; a plain
// title-case fallback handles the rest (and any future slug). Keys are the lower-
// case slugs the osimage feed emits.
var osDisplayNames = map[string]string{
	"macos": "macOS", "netbsd": "NetBSD", "freebsd": "FreeBSD", "openbsd": "OpenBSD",
	"ghostbsd": "GhostBSD", "dragonflybsd": "DragonFly BSD", "opensuse": "openSUSE",
	"nixos": "NixOS", "freedos": "FreeDOS", "reactos": "ReactOS", "redox": "Redox", //nolint:misspell // FreeDOS is the OS's real name, not "freedoms"
	"raspios": "Raspberry Pi OS", "androidx86": "Android-x86", "kdeneon": "KDE neon",
	"mxlinux": "MX Linux", "almalinux": "AlmaLinux", "amazonlinux": "Amazon Linux",
	"oraclelinux": "Oracle Linux", "endeavouros": "EndeavourOS", "cachyos": "CachyOS",
	"omnios": "OmniOS", "openindiana": "OpenIndiana", "9front": "9front",
	"talos": "Talos Linux", "photon": "Photon OS", "qubes": "Qubes OS", "arch": "Arch Linux",
	"kali": "Kali Linux", "mint": "Linux Mint", "void": "Void Linux", "rocky": "Rocky Linux",
	"centos": "CentOS", "proxmox": "Proxmox VE", "parrot": "Parrot OS", "kubuntu": "Kubuntu",
	"lubuntu": "Lubuntu", "xubuntu": "Xubuntu", "opensuse-tumbleweed": "openSUSE Tumbleweed",
}

// osDisplayName returns the product name for an os-image ecosystem slug — an
// explicit entry when the casing is irregular ("macos" → "macOS"), otherwise the
// slug with its first letter upper-cased. Empty in, empty out.
func osDisplayName(slug string) string {
	if slug == "" {
		return ""
	}
	if d, ok := osDisplayNames[strings.ToLower(slug)]; ok {
		return d
	}
	return strings.ToUpper(slug[:1]) + slug[1:]
}

// Name is what a list calls the row: the page's Label, else the Headline.
// Empty when that is only a hash, which the row prints anyway.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Name() string {
	name := r.Label
	if name == "" {
		// The hash stands in for a missing filename, so a row with no name
		// at all comes out the same as one named only by its hash.
		name = identityHeadline(r.RegistryTitle, r.Package, cmp.Or(r.Filename, r.SHA256), r.Version)
	}
	if isHashName(name) {
		return ""
	}
	return name
}

// nameTailMax bounds the end of a row's name that stays in view when the name
// is cut short: enough for a version and an extension ("-1.2.3.tgz").
const nameTailMax = 14

// nameParts is a name split for a one-line list: Head gives way to an
// ellipsis when the column runs out, Tail never does.
type nameParts struct{ Head, Tail string }

// NameParts splits the row's name so a long one keeps the version and
// extension that tell its files apart ("left-pad-and-friends-ext…-1.2.3.tgz").
// The tail starts at the earliest separator among the last nameTailMax runes,
// or is the last ten runes when none is there; a name too short to need
// cutting is all head.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) NameParts() nameParts { return splitName(r.Name()) }

// splitName is NameParts for any name.
func splitName(name string) nameParts {
	runes := []rune(name)
	if len(runes) <= 2*nameTailMax {
		return nameParts{Head: name}
	}
	cut := len(runes) - 10
	for i := len(runes) - nameTailMax; i < len(runes)-1; i++ {
		if strings.ContainsRune(".-_/ @", runes[i]) {
			cut = i
			break
		}
	}
	return nameParts{Head: string(runes[:cut]), Tail: string(runes[cut:])}
}

// Lead is the row's name without its version, which Ver sets beside it in
// grey: "lodash" of "lodash 4.17.21". A page's Label, and a file that goes by
// its filename, are whole names.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Lead() nameParts {
	name := r.Name()
	if v := r.Ver(); v != "" {
		name = strings.TrimSuffix(name, " "+v)
	}
	return splitName(listName(name))
}

// listName is a name as a list sets it. A Go module drops its "github.com/",
// which most of them share: the owner and repository are what tell them
// apart, and the link's title keeps the whole name.
func listName(name string) string { return strings.TrimPrefix(name, "github.com/") }

// Ver is the version Name ends in, "" when it ends in none.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Ver() string {
	if r.Label != "" || r.Version == "" || !strings.HasSuffix(r.Name(), " "+r.Version) {
		return ""
	}
	return r.Version
}

// Reason is the row's one line of why: the LLM's rationale, else its blurb,
// begun with a capital unless its first word is spelled its own way ("iOS",
// "npm.pkg", a URL).
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Reason() string {
	s := cmp.Or(r.Why, r.Blurb)
	if s == "" {
		return ""
	}
	word, _, _ := strings.Cut(s, " ")
	if strings.ContainsAny(word, "./:") || strings.ToLower(word) != word {
		return s
	}
	first, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(first)) + s[size:]
}

// Badge is the row's tag: the page's Tag, else the marketplace its package
// URL names ("npm"), else what it runs on, else the file type, so a page
// fetched off the web still says it is html. An ecosystem holds many
// marketplaces, so the tag names the one and BadgeColor paints the other.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Badge() string {
	if r.FileType == "unknown" {
		return cmp.Or(r.Tag, pkgparse.Source(r.PURLBase), r.Ecosystem)
	}
	return cmp.Or(r.Tag, pkgparse.Source(r.PURLBase), r.Ecosystem, r.FileType)
}

// BadgeColor is the hue of the row's tag: its ecosystem's, so the
// marketplaces of one ecosystem read as one colour down a list.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) BadgeColor() string {
	if r.Tag != "" {
		return "slate"
	}
	return ecosystemColor(cmp.Or(r.Ecosystem, r.FileType))
}

// badgeURL is where a row's badge leads: a list narrowed to what the badge
// names, its marketplace, else its ecosystem. f is the list's own filter,
// whose other choices ride along, and link its address for one. A badge that
// names neither leads nowhere.
func badgeURL(r *feedRow, f listFilter, link func(listFilter) string) string {
	f.eco, f.source = strings.ToLower(r.Ecosystem), pkgparse.Source(r.PURLBase)
	switch {
	case f.source != "":
		f.eco = ""
	case f.eco == "":
		return ""
	}
	return link(f)
}

// firehoseURL is the firehose's address for a filter.
func firehoseURL(f listFilter) string { return listURL("/firehose", f, false, "", sensDefault) }

// Crit is the verdict a mixed list marks before the name: the classification,
// or "dual-use" when a review ruled it so, which no scanner says.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) Crit() string {
	if !r.ShowVerdict {
		return ""
	}
	if r.DualUse {
		return hopper.ReviewDualUse
	}
	return r.Classification
}

// SubID is the machine coordinate shown muted beside the headline, only when
// it says something the headline doesn't: the package id when a marketplace
// title displaced it (a Chrome extension's store name vs its extension id).
// Empty — and omitted — when the headline already is the package name, so the
// identity line never repeats itself. Value receiver for the same
// html/template reason as Title.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r feedRow) SubID() string {
	if r.Package == "" || r.Package == r.Title() {
		return ""
	}
	return r.Package
}

// FallbackTraits is the ledger row's rationale line when neither an LLM
// interpretation nor a Blurb says anything: the top two headline traits.
// Either line replaces the chips rather than stacking with them. Value
// receiver for the same html/template reason as Title.
//
//nolint:gocritic // see above — a pointer receiver breaks template rendering
func (r feedRow) FallbackTraits() []feedTrait {
	if r.Why == "" && r.Blurb == "" {
		return r.TopTraits[:min(2, len(r.TopTraits))]
	}
	return r.DependencyTraits()
}

// DependencyTraits are the row's chips that link somewhere — the flagged
// dependencies this sample pulled in, each pointing at that dependency's own
// record.
//
// These survive an LLM rationale where ordinary chips do not, because they are
// not a restatement of it. A prose rationale explains *why* the sample is
// elevated; the chip is the only way to navigate to the dependency that made it
// so. Suppressing them alongside the rest hid that link on precisely the rows
// most likely to have one: a verdict inherited from a hostile dependency is
// exactly what an interpretation pass tends to write about.
//
//nolint:gocritic // value receiver required by html/template, as above
func (r feedRow) DependencyTraits() []feedTrait {
	var deps []feedTrait
	for _, t := range r.TopTraits {
		if t.Href != "" {
			deps = append(deps, t)
		}
	}
	return deps[:min(2, len(deps))]
}

// VisibleArtifacts returns the folded release's inline file chips, capped at
// feedArtifactCap so releases with dozens of platform wheels stay one line.
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) VisibleArtifacts() []releaseArtifact {
	return r.Artifacts[:min(feedArtifactCap, len(r.Artifacts))]
}

// HiddenArtifacts is how many folded artifacts fell past feedArtifactCap.
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) HiddenArtifacts() int {
	return max(len(r.Artifacts)-feedArtifactCap, 0)
}

// SiblingSHAs returns a comma-separated list of every SHA-256 folded into this
// row (empty for single-file rows), so nav-stash.js keeps j/k working when the
// reader switches between artifacts of the same release.
//
//nolint:gocritic // value receiver required by html/template
func (r feedRow) SiblingSHAs() string {
	if len(r.Artifacts) < 2 {
		return ""
	}
	shas := make([]string, len(r.Artifacts))
	for i := range r.Artifacts {
		shas[i] = r.Artifacts[i].SHA256
	}
	return strings.Join(shas, ",")
}

type feedPageData struct {
	// Stats seeds the "files indexed" counter with the latest snapshot
	// published by statsPollLoop (nil until the first poll — the client's
	// /_/stats poll fills it in either way). A lock-free pointer read, so it
	// never adds a query to the feed's hot path.
	Stats *indexStats
	// Package is set on a package page and nil on every other list.
	Package     *packageView
	Nonce       string // script-src nonce
	StyleNonce  string // style-src nonce
	BuildCommit string
	Title       string // the tab's title
	Heading     string // the page's h1
	Lede        string // one line under it; may be empty
	// List names the fixed list the page is, "review"; empty on every other
	// list.
	List           string
	SelectedSource string
	SelectedFeed   string
	SelectedCrit   string
	SelectedQ      string
	// SelectedPURL is the canonical full PURL (pkg:type/name@version) behind an
	// active purl: filter, echoed back into the search box; empty when unset.
	SelectedPURL string
	SearchQuery  string
	SelectedEco  string
	// PrevURL/NextURL are empty when there is no adjacent page.
	PrevURL    string
	NextURL    string
	Sources    []string
	Feeds      []string
	Ecosystems []string
	Rows       []feedRow
	// Pills replace the filter selects on the pages that have one obvious
	// thing to filter by: platform on Review, version on a package.
	Pills []pill
	// diags records each query behind the page, for the trailing comments.
	diags  []queryDiag
	Chrome chrome
	// Page is the 1-indexed current page over the cached snapshot.
	Page      int
	HasHopper bool
	// FeedDegraded is set when hopper is connected but the feed query failed
	// (timeout, circuit breaker open, replica blip). The page still renders —
	// the list just shows a notice instead of a 500. HasHopper stays true so
	// the filter bar keeps working.
	FeedDegraded bool
	// FeedsOnly restricts the feed to samples cited by external sources through
	// Hopper's version-aware sightings flag, also shown by the per-row mark.
	// Toggled by the "Sighted elsewhere" checkbox (?feeds=1).
	FeedsOnly bool
}

// queryDiag is a single data-source diagnostic, emitted as an HTML comment at
// the end of the page (one per query). Duration/Age are pre-formatted strings.
type queryDiag struct {
	Name     string
	Source   string // "cache" or "postgres"
	Duration string
	Age      string
	Params   string
	Rows     int
	Bytes    int
}

type cachedFeedSnapshot struct {
	GeneratedAt time.Time
	Rows        []cachedFeedSample
	Ecosystems  []string
	Sources     []string
	Feeds       []string
	// Bytes is the JSON-serialized size of this snapshot (the same encoding
	// the localfs cache persists), captured once at build time so the
	// per-request diagnostics can report payload size without re-marshaling
	// on a cache hit.
	Bytes int
	// Truncated reports that a windowed read stopped at its page cap with
	// window left unread, so a view rendering a period can say how much of it
	// this snapshot actually covers instead of claiming the whole period.
	Truncated bool
}

// feedDropdowns holds the ecosystem and source filter options rendered on the
// feed. They are a global property of the corpus — identical for every filter
// combination — so a single cached copy (feedDropdownCache) backs every feed
// key instead of two DISTINCT scans on each snapshot rebuild.
type feedDropdowns struct {
	Ecosystems []string
	Sources    []string
	Feeds      []string
}

type cachedFeedSample struct {
	CreatedAt      time.Time
	Published      time.Time // see feedRow
	ModTime        time.Time // see feedRow
	SightedAt      time.Time // see feedRow
	SHA256         string
	Filename       string
	Classification string
	Formula        string
	Shape          string // see feedRow
	FileType       string
	Source         string
	// Feed is hopper's collector channel for the sample; see feedRow.Feed.
	Feed      string
	URLHost   string // see feedRow.URLHost
	Ecosystem string
	Sources   []string // see feedRow.Sources
	Feeds     []string // see feedRow.Feeds
	Accusers  []string // see feedRow
	// Package/Version are hopper's registry attribution; Headline and SubID
	// derive from them at render time (feedRowsFromSnapshot).
	Package  string
	Version  string
	PURLBase string
	// RegistryTitle/Desc/Downloads mirror the provenance registry record's
	// marketplace title, capped short description, and install count (see
	// feedRow; Downloads sits below with the other numerics).
	RegistryTitle string
	Desc          string
	Blurb         string // see feedRow
	// Why/Conf are the LLM rationale and verdict confidence percentage
	// (blended when a rationale exists, ml-pass otherwise); TopTraits the
	// display-ready headline trait chips; Corroborated is hopper's
	// samples.corroborated flag (sightings ledger). See feedRow.
	Why string
	// LLMGrade is the LLM pass's own raw verdict; see feedRow.
	LLMGrade      string
	FiresAt       *int    // see feedRow
	Cutoff        *uint16 // see feedRow
	TopTraits     []feedTrait
	Conf          int
	Corroborated  bool
	ClamAVHostile bool
	JudgeMarks    judgeMarks
	Reported      bool // see feedRow
	Vetted        bool // see feedRow
	DualUse       bool // see feedRow
	ReviewedBad   bool // see feedRow
	ReviewedGood  bool // see feedRow
	LabelBad      bool // see feedRow
	Downloads     int64
	Probability   float64
	SuspiciousT   float64
	HostileT      float64
	Threshold     float64 // v=5 only; zero for v=4 inputs
	Class         int     // v=5 only; mirrored from envelope for rendering
}

// cleaveReport is constructed from JSONL output (multiple lines).
type cleaveReport struct {
	Files     []cleaveFile `json:"files"`
	Truncated bool         `json:"truncated,omitempty"`
}

// cleaveFile represents a file entry in cleave compact output.
// Litmus injects "class" and "prob" into each files[] entry.
type cleaveFile struct {
	KV             map[string]json.RawMessage `json:"k,omitempty"`
	Parent         *int                       `json:"pid,omitempty"`
	Gradient       template.CSS               `json:"-"`
	Path           string                     `json:"path"`
	FileType       string                     `json:"type"`
	SHA256         string                     `json:"sha"`
	Classification string                     `json:"-"`
	Formula        string                     `json:"mol,omitempty"`
	// Rel is how this file relates to its pid: "fetched" (pulled over the
	// network from a reference in the parent), "registry", "unpacked", or empty
	// for an ordinary archive member. Via is the resolved source URL, set only
	// when Rel=="fetched". Role is "sidecar" for a metadata node (a registry or
	// provenance record about its parent), empty for ordinary content.
	Rel         string            `json:"rel,omitempty"`
	Via         string            `json:"via,omitempty"`
	Role        string            `json:"role,omitempty"`
	Identity    cleaveIdentity    `json:"ident"`
	Facts       cleaveFacts       `json:"fact,omitzero"`
	Imports     []string          `json:"is,omitempty"`
	Exports     []symbolInfo      `json:"exports,omitempty"`
	Strings     []json.RawMessage `json:"ss,omitempty"`
	Findings    []finding         `json:"find,omitempty"`
	Sections    []sectionInfo     `json:"sections,omitempty"`
	Refs        []cleaveRef       `json:"refs,omitempty"`
	Metrics     json.RawMessage   `json:"ms,omitempty"`
	Ctx         []contextWindow   `json:"ctx,omitempty"`
	Probability float64           `json:"-"`
	Threshold   float64           `json:"-"`
	Risk        int               `json:"-"` // memberRisk on compacted archive stubs
	Size        int64             `json:"size"`
	Class       int               `json:"-"`
	ID          int               `json:"id"`
	Depth       int               `json:"dp"`
	Container   bool              `json:"-"`
}

type cleaveIdentityValue struct {
	Value string `json:"value"`
}

type cleaveIdentity struct {
	Name         cleaveIdentityValue `json:"name"`
	Trust        string              `json:"trust"`
	Project      cleaveIdentityValue `json:"project"`
	Version      cleaveIdentityValue `json:"version"`
	Identifier   cleaveIdentityValue `json:"identifier"`
	UniqueIDs    map[string]string   `json:"unique_ids"`
	Organization cleaveIdentityValue `json:"organization"`
}

// cleaveRef is one reference a file declares — what it points at and, when
// cleave resolved it to another file in the same report, that file's id. An
// external dependency carries a PURL/URL in To; an internal reference carries a
// relative path. TargetFile is the file→file edge the galaxy draws.
type cleaveRef struct {
	TargetFile *int   `json:"file,omitempty"`
	To         string `json:"to"`
	Kind       string `json:"kind"`
}

type cleaveFacts struct {
	Metrics   json.RawMessage            `json:"met,omitempty"`
	KV        map[string]json.RawMessage `json:"val,omitempty"`
	Strings   []json.RawMessage          `json:"str,omitempty"`
	Imports   []json.RawMessage          `json:"imp,omitempty"`
	Exports   []json.RawMessage          `json:"exp,omitempty"`
	Functions []json.RawMessage          `json:"fn,omitempty"`
	Sections  []json.RawMessage          `json:"sec,omitempty"`
}

func (f *cleaveFacts) isEmpty() bool {
	return len(f.Metrics) == 0 && f.KV == nil && len(f.Strings) == 0 && len(f.Imports) == 0 && len(f.Exports) == 0 && len(f.Functions) == 0 && len(f.Sections) == 0
}

func (f *cleaveFacts) UnmarshalJSON(data []byte) error {
	var raw struct {
		Metrics     json.RawMessage            `json:"metrics,omitempty"` // v8
		OldMetrics  json.RawMessage            `json:"met,omitempty"`     // v7
		V4Metrics   json.RawMessage            `json:"m,omitempty"`       // v4
		KV          map[string]json.RawMessage `json:"val,omitempty"`
		OldKV       map[string]json.RawMessage `json:"v,omitempty"`
		Strings     []json.RawMessage          `json:"str,omitempty"`
		OldStrings  []json.RawMessage          `json:"s,omitempty"`
		Imports     []json.RawMessage          `json:"imp,omitempty"`
		OldImports  []json.RawMessage          `json:"i,omitempty"`
		Exports     []json.RawMessage          `json:"exp,omitempty"`
		OldExports  []json.RawMessage          `json:"x,omitempty"`
		Functions   []json.RawMessage          `json:"funcs,omitempty"` // v8
		OldFuncs    []json.RawMessage          `json:"fn,omitempty"`    // v7
		Sections    []json.RawMessage          `json:"sec,omitempty"`
		OldSections []json.RawMessage          `json:"sc,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	f.Metrics = raw.Metrics
	if len(f.Metrics) == 0 {
		f.Metrics = raw.OldMetrics
	}
	if len(f.Metrics) == 0 {
		f.Metrics = raw.V4Metrics
	}
	f.KV = raw.KV
	if len(f.KV) == 0 {
		f.KV = raw.OldKV
	}
	f.Strings = raw.Strings
	if len(f.Strings) == 0 {
		f.Strings = raw.OldStrings
	}
	f.Imports = raw.Imports
	if len(f.Imports) == 0 {
		f.Imports = raw.OldImports
	}
	f.Exports = raw.Exports
	if len(f.Exports) == 0 {
		f.Exports = raw.OldExports
	}
	f.Functions = raw.Functions
	if len(f.Functions) == 0 {
		f.Functions = raw.OldFuncs
	}
	f.Sections = raw.Sections
	if len(f.Sections) == 0 {
		f.Sections = raw.OldSections
	}
	return nil
}

func (r *cleaveReport) UnmarshalJSON(data []byte) error {
	var raw struct {
		Files     []cleaveFile `json:"files"`
		OldFiles  []cleaveFile `json:"fs"`
		Truncated bool         `json:"truncated"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	r.Files = raw.Files
	if len(r.Files) == 0 {
		r.Files = raw.OldFiles
	}
	r.Truncated = raw.Truncated
	return nil
}

func (f *cleaveFile) UnmarshalJSON(data []byte) error {
	var raw struct {
		KV          map[string]json.RawMessage `json:"k,omitempty"`
		Parent      *int                       `json:"pid"`
		Path        string                     `json:"path"`
		FileType    string                     `json:"type"`
		SHA256      string                     `json:"sha"`
		Formula     string                     `json:"mol,omitempty"`
		OldFormula  string                     `json:"f,omitempty"`
		Rel         string                     `json:"rel,omitempty"`
		Via         string                     `json:"via,omitempty"`
		Role        string                     `json:"role,omitempty"`
		Identity    cleaveIdentity             `json:"ident"`
		Facts       cleaveFacts                `json:"facts,omitzero"` // v8
		OldFacts    cleaveFacts                `json:"fact,omitzero"`  // v7
		V4Facts     cleaveFacts                `json:"ff,omitzero"`    // v4
		Exports     []symbolInfo               `json:"exports,omitempty"`
		Findings    []finding                  `json:"traits,omitempty"` // v8
		OldFindings []finding                  `json:"find,omitempty"`   // v7
		V4Findings  []finding                  `json:"ts,omitempty"`     // v4
		Ctx         []contextWindow            `json:"ctx,omitempty"`
		Strings     []json.RawMessage          `json:"ss,omitempty"`
		Imports     []string                   `json:"is,omitempty"`
		Sections    []sectionInfo              `json:"sections,omitempty"`
		Metrics     json.RawMessage            `json:"ms,omitempty"`
		Risk        int                        `json:"risk"`
		Size        int64                      `json:"size"`
		OldSize     int64                      `json:"sz"`
		ID          int                        `json:"id"`
		Depth       int                        `json:"depth"` // v8
		OldDepth    int                        `json:"dp"`    // v7
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	findings := raw.Findings
	if len(findings) == 0 {
		findings = raw.OldFindings
	}
	if len(findings) == 0 {
		findings = raw.V4Findings
	}
	facts := raw.Facts
	if facts.isEmpty() {
		facts = raw.OldFacts
	}
	if facts.isEmpty() {
		facts = raw.V4Facts
	}
	depth := raw.Depth
	if depth == 0 {
		depth = raw.OldDepth
	}
	*f = cleaveFile{
		Risk:     raw.Risk,
		KV:       raw.KV,
		Parent:   raw.Parent,
		Path:     raw.Path,
		FileType: raw.FileType,
		SHA256:   raw.SHA256,
		Formula:  raw.Formula,
		Rel:      raw.Rel,
		Via:      raw.Via,
		Role:     raw.Role,
		Identity: raw.Identity,
		Facts:    facts,
		Exports:  raw.Exports,
		Findings: findings,
		Ctx:      raw.Ctx,
		Strings:  raw.Strings,
		Imports:  raw.Imports,
		Sections: raw.Sections,
		Metrics:  raw.Metrics,
		Size:     raw.Size,
		ID:       raw.ID,
		Depth:    depth,
	}
	if f.Formula == "" {
		f.Formula = raw.OldFormula
	}
	if f.Size == 0 {
		f.Size = raw.OldSize
	}
	f.backfillNoteSpans()
	f.applyFacts()
	return nil
}

// backfillNoteSpans lifts legacy v7 window notes (ctx[].n) onto their findings'
// Spans when a finding carries no spans of its own. Before cleave v8, byte
// spans rode on each context window rather than on the finding list.
func (f *cleaveFile) backfillNoteSpans() {
	hasNotes := false
	for i := range f.Ctx {
		if len(f.Ctx[i].Notes) > 0 {
			hasNotes = true
			break
		}
	}
	if !hasNotes {
		return
	}
	byID := make(map[string]*finding, len(f.Findings))
	for i := range f.Findings {
		if len(f.Findings[i].Spans) == 0 {
			byID[f.Findings[i].ID] = &f.Findings[i]
		}
	}
	for i := range f.Ctx {
		for _, n := range f.Ctx[i].Notes {
			target, ok := byID[n.ID]
			if !ok {
				continue
			}
			span := [2]int64{n.Offset, n.Size}
			if !slices.Contains(target.Spans, span) {
				target.Spans = append(target.Spans, span)
			}
		}
		f.Ctx[i].Notes = nil
	}
}

func (f *cleaveFile) applyFacts() {
	if len(f.Metrics) == 0 && len(f.Facts.Metrics) > 0 {
		f.Metrics = f.Facts.Metrics
	}
	if len(f.KV) == 0 && len(f.Facts.KV) > 0 {
		f.KV = f.Facts.KV
	}
	if len(f.Strings) == 0 && len(f.Facts.Strings) > 0 {
		f.Strings = f.Facts.Strings
	}
	if len(f.Imports) == 0 && len(f.Facts.Imports) > 0 {
		f.Imports = compactImports(f.Facts.Imports)
	}
	if len(f.Exports) == 0 && len(f.Facts.Exports) > 0 {
		f.Exports = compactExports(f.Facts.Exports)
	}
	if len(f.Sections) == 0 && len(f.Facts.Sections) > 0 {
		f.Sections = compactSections(f.Facts.Sections)
	}
}

func compactImports(raw []json.RawMessage) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		var tuple []json.RawMessage
		if json.Unmarshal(item, &tuple) != nil || len(tuple) == 0 {
			continue
		}
		if len(tuple) == 1 {
			var name string
			_ = json.Unmarshal(tuple[0], &name) //nolint:errcheck // best-effort display field
			if name != "" {
				out = append(out, name)
			}
			continue
		}
		var lib, name string
		_ = json.Unmarshal(tuple[0], &lib)  //nolint:errcheck // best-effort display field
		_ = json.Unmarshal(tuple[1], &name) //nolint:errcheck // best-effort display field
		switch {
		case lib != "" && name != "":
			out = append(out, lib+"!"+name)
		case name != "":
			out = append(out, name)
		case lib != "":
			out = append(out, lib)
		}
	}
	return out
}

func compactExports(raw []json.RawMessage) []symbolInfo {
	out := make([]symbolInfo, 0, len(raw))
	for _, item := range raw {
		var tuple []json.RawMessage
		if json.Unmarshal(item, &tuple) != nil || len(tuple) == 0 {
			continue
		}
		var name, forward string
		_ = json.Unmarshal(tuple[0], &name) //nolint:errcheck // best-effort display field
		if len(tuple) > 1 {
			_ = json.Unmarshal(tuple[1], &forward) //nolint:errcheck // best-effort display field
		}
		if name != "" {
			out = append(out, symbolInfo{Symbol: name, Library: forward})
		}
	}
	return out
}

func compactSections(raw []json.RawMessage) []sectionInfo {
	out := make([]sectionInfo, 0, len(raw))
	for _, item := range raw {
		var tuple []json.RawMessage
		if json.Unmarshal(item, &tuple) != nil || len(tuple) < 3 {
			continue
		}
		var name, flags string
		var offset uint64
		var size int64
		var entropy float64
		_ = json.Unmarshal(tuple[0], &name)   //nolint:errcheck // best-effort display field
		_ = json.Unmarshal(tuple[1], &offset) //nolint:errcheck // best-effort display field
		_ = json.Unmarshal(tuple[2], &size)   //nolint:errcheck // best-effort display field
		if len(tuple) > 3 {
			_ = json.Unmarshal(tuple[3], &entropy) //nolint:errcheck // best-effort display field
		}
		if len(tuple) > 4 {
			_ = json.Unmarshal(tuple[4], &flags) //nolint:errcheck // best-effort display field
		}
		out = append(out, sectionInfo{Name: name, Offset: &offset, Size: size, Entropy: entropy, Flags: flags})
	}
	return out
}

type symbolInfo struct {
	Symbol  string `json:"symbol"`
	Name    string `json:"name,omitempty"`
	Source  string `json:"source,omitempty"`
	Address string `json:"address,omitempty"`
	Type    string `json:"type,omitempty"`
	Library string `json:"library,omitempty"`
}

type sectionInfo struct {
	Address any     `json:"address,omitempty"`
	Offset  *uint64 `json:"offset,omitempty"`
	Name    string  `json:"name"`
	Flags   string  `json:"flags,omitempty"`
	Size    int64   `json:"size"`
	Entropy float64 `json:"entropy,omitempty"`
}

// contextWindow is one entry in a file's `ctx` array. The format is
// self-describing per-chunk, so prism reads both the current and the legacy
// shape — a store holds a mix of the two for as long as it takes to rescan.
//
// v8 (current): `ln` is always the byte offset of the chunk's first stored byte
// — for both text and binary, never a line number. A textual chunk additionally
// carries `line`/`col`, the 1-based source line and column of that byte, and may
// span several physical lines; binary units carry neither.
//
// v7 (legacy): one entry per source line — `ln` is the 1-based line number and
// `addr` the byte offset of the line's first byte; binary units have neither and
// `ln` is a byte offset. No `line`/`col`.
//
// The presence of `line` unambiguously marks a v8 textual chunk; `addr` without
// `line` marks a v7 source line; neither marks a binary unit. The raw bytes are
// in `s` as byte text (v9, see byteTextDecode) or in `b` Z85-encoded (v7/v8);
// a window carries one or the other. Legacy (v6 and earlier): pre-rendered text
// in `t`, offset in `l`.
// contextNote is a legacy v7 per-window match annotation (`ctx[].n`), which
// recorded byte spans on the window before cleave v8 moved `spans` onto each
// finding.
type contextNote struct {
	ID     string `json:"i"`
	Offset int64  `json:"o"`
	Size   int64  `json:"z"`
}

type contextWindow struct {
	Line   *int64        `json:"-"` // v8: source line of the first byte
	Col    *int64        `json:"-"` // v8: source column of the first byte
	Addr   *int64        `json:"-"` // v7: byte offset of a source line (ln is the line number)
	Text   string        `json:"t"`
	Data   []byte        `json:"-"`
	Notes  []contextNote `json:"-"` // v7: window-attached match spans, moved onto Findings
	Offset int64         `json:"ln"`
}

func (w *contextWindow) UnmarshalJSON(data []byte) error {
	var raw struct {
		Line    *int64        `json:"line"`
		Col     *int64        `json:"col"`
		Addr    *int64        `json:"addr"`
		OldAddr *int64        `json:"a"`
		Text    string        `json:"t"`
		Bytes   string        `json:"b"`
		ByteStr string        `json:"s"`
		Notes   []contextNote `json:"n"`
		Offset  int64         `json:"ln"`
		OldOff  int64         `json:"l"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	w.Offset = raw.Offset
	if w.Offset == 0 {
		w.Offset = raw.OldOff
	}
	w.Line = raw.Line
	w.Col = raw.Col
	w.Addr = raw.Addr
	if w.Addr == nil {
		w.Addr = raw.OldAddr
	}
	w.Text = raw.Text
	w.Notes = raw.Notes
	switch {
	case raw.ByteStr != "":
		decoded, err := byteTextDecode(raw.ByteStr)
		if err != nil {
			return fmt.Errorf("ctx window byte text: %w", err)
		}
		w.Data = decoded
	case raw.Bytes != "":
		decoded, err := z85Decode(raw.Bytes)
		if err != nil {
			return fmt.Errorf("ctx window z85: %w", err)
		}
		w.Data = decoded
	}
	return nil
}

// byteBase returns the absolute byte offset of the chunk's first stored byte,
// resolving the v7/v8 difference: a v8 chunk (or a binary unit) keeps its offset
// in `ln`, while a v7 source line keeps the line number in `ln` and the byte
// offset in `addr`.
func (w *contextWindow) byteBase() int64 {
	if w.Line == nil && w.Addr != nil {
		return *w.Addr
	}
	return w.Offset
}

// isTextChunk reports a v8 byte-addressed textual chunk (carrying line/col),
// which the renderer splits into physical rows.
func (w *contextWindow) isTextChunk() bool { return w.Line != nil }

// isSourceLine reports a v7 single-line source entry (`ln` is a line number).
func (w *contextWindow) isSourceLine() bool { return w.Line == nil && w.Addr != nil }

type finding struct {
	ID string `json:"id"`
	// Desc is the human-readable trait description.
	Desc string `json:"desc,omitempty"`
	// Spans holds byte-span evidence: each entry is [offset, length] in
	// the file's byte space. Intersect against ctx windows to highlight matches.
	Spans [][2]int64 `json:"spans,omitempty"`
	// Uses names the traits a composite rule required, as indices into this
	// file's own Findings slice. Empty for an atomic trait, and for anything
	// scanned before cleave began recording the relation. Indices are checked
	// against the slice before use: a stale or truncated report must draw
	// nothing rather than panic.
	Uses []int `json:"uses,omitempty"`
	// Evidence holds inline matched snippets from pre-ctx reports (`e` / `ev`),
	// parallel to Locations when present.
	Evidence []string `json:"ev,omitempty"`
	// Locations is archive attribution: "archive:<member-path>" or
	// "<file-id>[:<offset>]" strings used by aggregateArchiveCategories to
	// route findings to the right extracted sub-file.
	Locations []string `json:"loc,omitempty"`
	// From lists the files this finding came from. A single entry means it was
	// inherited from that embedded member; multiple entries means a cross-file
	// composite. Empty when native to this file.
	From []compactSource `json:"from,omitempty"`
	Crit int             `json:"crit"`
	Conf float64         `json:"conf,omitempty"`
}

// compactSource is one member a cross-file composite drew from.
type compactSource struct {
	Line   *int64 `json:"line,omitempty"`
	Offset *int64 `json:"off,omitempty"`
	File   int    `json:"file"`
}

func (s *compactSource) UnmarshalJSON(data []byte) error {
	var raw struct {
		Line    *int64 `json:"line"`
		OldLine *int64 `json:"ln"`
		Offset  *int64 `json:"off"`
		OldOff  *int64 `json:"o"`
		File    int    `json:"file"`
		OldFile int    `json:"f"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.File = raw.File
	if s.File == 0 {
		s.File = raw.OldFile
	}
	s.Line = raw.Line
	if s.Line == nil {
		s.Line = raw.OldLine
	}
	s.Offset = raw.Offset
	if s.Offset == nil {
		s.Offset = raw.OldOff
	}
	return nil
}

func (f *finding) UnmarshalJSON(data []byte) error {
	var raw struct {
		Src       *int            `json:"src,omitempty"`
		Conf      *float64        `json:"conf,omitempty"`
		OldConf   *float64        `json:"c,omitempty"`
		OldDesc   string          `json:"d,omitempty"`
		Desc      string          `json:"desc,omitempty"`
		ID        string          `json:"id"`
		OldID     string          `json:"i"`
		Spans     [][2]int64      `json:"spans,omitempty"`
		Uses      []int           `json:"uses,omitempty"`
		Evidence  []string        `json:"ev,omitempty"`
		OldEv     []string        `json:"e,omitempty"`
		Locations []string        `json:"loc,omitempty"`
		OldLocs   []string        `json:"el,omitempty"`
		From      []compactSource `json:"from,omitempty"`
		Srcs      []compactSource `json:"srcs,omitempty"`
		Crit      int             `json:"crit"`
		OldCrit   int             `json:"l"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	f.From = raw.From
	if len(f.From) == 0 && len(raw.Srcs) > 0 {
		f.From = raw.Srcs
	}
	if len(f.From) == 0 && raw.Src != nil {
		f.From = []compactSource{{File: *raw.Src}}
	}
	f.Uses = raw.Uses
	f.ID = raw.ID
	if f.ID == "" {
		f.ID = raw.OldID
	}
	f.Desc = raw.Desc
	if f.Desc == "" {
		f.Desc = raw.OldDesc
	}
	f.Spans = raw.Spans
	f.Evidence = raw.Evidence
	if len(f.Evidence) == 0 {
		f.Evidence = raw.OldEv
	}
	f.Locations = raw.Locations
	if len(f.Locations) == 0 {
		f.Locations = raw.OldLocs
	}
	f.Crit = raw.Crit
	if f.Crit == 0 {
		f.Crit = raw.OldCrit
	}
	switch {
	case raw.Conf != nil:
		f.Conf = *raw.Conf
	case raw.OldConf != nil:
		f.Conf = *raw.OldConf
	case raw.OldID != "":
		// Legacy `ts` omitted `"c"` when confidence equaled the 0.5 default.
		f.Conf = 0.5
	}
	return nil
}

//nolint:maintidx,gocognit // main is inherently complex: flag parsing, config, template init, server setup
func main() {
	// Initialize concise structured text logger for stdout/file output,
	// defaulting to INFO (overridable via --log-level / LOG_LEVEL). Tee
	// through obs so records also reach OTLP/Loki with the same level filter.
	logLevel := new(slog.LevelVar)
	logLevel.Set(slog.LevelInfo)
	if envLvl := os.Getenv("LOG_LEVEL"); envLvl != "" {
		if lvl, ok := parseLogLevel(envLvl); ok {
			logLevel.Set(lvl)
		}
	}
	baseHandler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel})

	ctx, cancelApp := context.WithCancel(context.Background())
	obsShutdown, err := obs.Init(ctx, obs.Config{ServiceName: "prism", DisableSlog: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "obs init: %v\n", err) //nolint:forbidigo // pre-logger startup error
		os.Exit(1)
	}
	logger = slog.New(obs.TeeSlog(baseHandler, "prism"))
	slog.SetDefault(logger)
	initDependencyMetrics()

	// Parse command-line flags via the stdlib flag package. Single-dash and
	// double-dash forms are both accepted (flag package treats `--foo` as
	// `-foo`), with `-flag=value` and `-flag value` both supported.
	var noCache bool
	var downloadCacheGB int
	var dbDSN string
	var listenAddr string
	var port string
	cli := flag.NewFlagSet("prism", flag.ExitOnError)
	cli.BoolVar(&noCache, "no-cache", false, "disable persistent caching (in-memory only)")
	downloadCacheGBDefault := defaultDownloadCacheGB
	if envGB := strings.TrimSpace(os.Getenv("DOWNLOAD_CACHE_MAX_GB")); envGB != "" {
		if n, err := strconv.Atoi(envGB); err == nil && n >= 0 {
			downloadCacheGBDefault = n
		} else {
			logger.Warn("invalid DOWNLOAD_CACHE_MAX_GB; using default", "value", envGB, "default_gb", defaultDownloadCacheGB)
		}
	}
	cli.IntVar(&downloadCacheGB, "download-cache-gb", downloadCacheGBDefault, "max on-disk download cache size in GB (overrides DOWNLOAD_CACHE_MAX_GB; 0 disables)")
	cli.BoolVar(&publicMode, "public", false, "public-deployment mode: OpenHash branding and Secure cookies")
	cli.BoolVar(&uploadEnabled, "uploads", uploadEnabled, "enable browser uploads via POST /upload (also reads PRISM_UPLOADS env, set to 1/true to enable)")
	cli.StringVar(&dbDSN, "db", "", "hopper postgres DSN (overrides HOPPER_DSN / FALLOUT_DB env)")
	cli.StringVar(&hopperSchema, "schema", cmp.Or(os.Getenv("HOPPER_SCHEMA"), defaultHopperSchema), "schema holding hopper's verdict tables (overrides HOPPER_SCHEMA env)")
	cli.StringVar(&listenAddr, "listen", os.Getenv("LISTEN_ADDR"), "HTTP listen address (overrides LISTEN_ADDR env; empty means all interfaces)")
	cli.StringVar(&port, "port", "", "HTTP listen port (overrides PORT env)")
	cli.StringVar(&hopperAPIAddr, "hopper-api-addr", hopperAPIAddr, "hopper API host:port")
	cli.StringVar(&beamlineAPIAddr, "beamline-api-addr", beamlineAPIAddr, "Beamline API base URL (also reads BEAMLINE_API_ADDR)")
	var beamlineTokenFile string
	cli.StringVar(&beamlineTokenFile, "beamline-token-file", "", "file holding prism's Beamline API bearer token, an internal team's, for uploads and false-positive reports (else BEAMLINE_TOKEN, else ~/.tok/beamline)")
	cli.StringVar(&donateURL, "donate-url", os.Getenv("DONATE_URL"), "donation link on the About page (overrides DONATE_URL env; empty omits it)")
	cli.StringVar(&sponsorURL, "sponsor-url", os.Getenv("SPONSOR_URL"), "sponsor contact on the About page (overrides SPONSOR_URL env; empty omits it)")
	var rateLimit int
	var rateWindow time.Duration
	var botDelay time.Duration
	var botConcurrency int
	var anonRateLimit float64
	var logLevelFlag string
	cli.IntVar(&rateLimit, "rate-limit", 20, "max requests per client IP per --rate-window before 429/challenge (0 disables; served freely up to this rate, only the excess is shed)")
	cli.DurationVar(&rateWindow, "rate-window", 5*time.Minute, "window over which --rate-limit applies, as a sustained token-bucket rate with a burst of --rate-limit")
	cli.DurationVar(&botDelay, "bot-delay", defaultBotDelay, "delay applied to detected bots/scrapers before handling (0 disables bot slowdown)")
	cli.IntVar(&botConcurrency, "bot-concurrency", defaultBotConcurrency, "max concurrent handler executions for detected bots (0 disables concurrency cap)")
	cli.Float64Var(&anonRateLimit, "anon-rate-limit", defaultAnonRateLimit, "aggregate requests/sec across all unverified browser-like visitors before serving the challenge (0 disables global cap)")
	cli.StringVar(&logLevelFlag, "log-level", os.Getenv("LOG_LEVEL"), "log verbosity: debug, info, warn, error (overrides LOG_LEVEL env; default info)")
	if err := cli.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if logLevelFlag != "" {
		if lvl, ok := parseLogLevel(logLevelFlag); ok {
			logLevel.Set(lvl)
		} else {
			logger.Warn("unknown log level; keeping info", "log_level", logLevelFlag)
		}
	}
	// Env-var fallback so the rc.d script can flip these without shipping a new
	// binary. The CLI flag wins if both are set.
	set := map[string]bool{}
	cli.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["uploads"] {
		uploadEnabled = envBool("PRISM_UPLOADS", uploadEnabled)
	}

	if dbDSN == "" {
		dbDSN = os.Getenv("HOPPER_DSN")
	}
	if dbDSN == "" {
		dbDSN = os.Getenv("FALLOUT_DB")
	}
	if dbDSN == "" {
		dbDSN = defaultHopperDSN
	}

	if port == "" {
		port = os.Getenv("PORT")
	}
	if port == "" {
		port = "8080"
	}

	logger.Info("prism starting",
		"go_version", runtime.Version(),
		"os", runtime.GOOS,
		"arch", runtime.GOARCH,
		"pid", os.Getpid(),
		"public_mode", publicMode,
	)

	// Load configuration from environment
	loadConfig()
	beamlineToken = loadBeamlineToken(beamlineTokenFile)
	// Optional controls depend on live HTTP backends, but page renders must not
	// fan out into per-request probes. Check the servers once now, then refresh
	// their process-wide atomic status at most every 15 seconds.
	backendStatus = newBackendAvailabilityMonitor(hopperAPIAddr, nil)
	backendStatus.refresh(ctx)
	go backendStatus.run(ctx)

	// Initialize fido caches. See doc.go for the cache discipline.
	if noCache {
		logger.Info("cache disabled via --no-cache flag, using null stores")
		cache = openNullCache[storedResult]("result cache")
		feedCache = openNullCache[cachedFeedSnapshot]("feed cache")
		feedDropdownCache = openNullCache[feedDropdowns]("feed dropdowns")
		reportCache = openNullCache[cachedReport]("report cache")
		parentArchiveCache = openNullCache[cachedParents]("parent-archive cache")
		membersCache = openNullCache[cachedMembers]("members cache")
		statsCache = openNullCache[indexWatermark]("index stats cache")
	} else {
		cacheDir := os.Getenv("CACHE_DIR")
		if cacheDir == "" {
			userCache, err := os.UserCacheDir()
			if err != nil {
				logger.Error("failed to get user cache dir", "error", err)
				os.Exit(1)
			}
			cacheDir = filepath.Join(userCache, "prism")
		}
		logger.Info("initializing localfs caches", "dir", cacheDir)
		cache = openLocalFSCache[storedResult]("prism", cacheDir, "result cache")
		// feedCache is intentionally memory-only even when localfs is enabled.
		// Its key includes the free-text ?q= and formula filters, so a caller
		// can mint unlimited distinct keys; the localfs tier has no size cap
		// and no active eviction (only lazy per-read expiry), so persisting
		// those would let GET /?q=<random> fill the cache dir — tmpfs/RAM on
		// Cloud Run — and OOM the instance. The bounded, scan-resistant
		// in-memory tier caps growth instead; singleflight still protects
		// hopper, the precache loop keeps hot variants warm, and a feed
		// snapshot is cheap to rebuild after a restart. The per-SHA caches
		// below stay on disk: their keys are bounded by real data.
		feedCache = openNullCache[cachedFeedSnapshot]("feed cache")
		// feedDropdownCache holds the single global ecosystem/source options
		// set. It's memory-only for the same reason as feedCache, and it needs
		// no persistence: one key, cheap to rebuild after a restart.
		feedDropdownCache = openNullCache[feedDropdowns]("feed dropdowns")
		reportCache = openLocalFSCache[cachedReport]("prism-report", cacheDir, "report cache")
		parentArchiveCache = openLocalFSCache[cachedParents]("prism-parents", cacheDir, "parent-archive cache")
		// Keyed by real sha256s, so the localfs tier's growth is bounded by the
		// sample set — persisting these survives restarts and keeps warmed
		// archive pages instant.
		membersCache = openLocalFSCache[cachedMembers]("prism-members", cacheDir, "members cache")
		// One key: the masthead counter's watermark, so a restart resumes
		// counting from it instead of waiting on a full table count.
		statsCache = openLocalFSCache[indexWatermark]("prism-stats", cacheDir, "index stats cache")
		if downloadCacheGB > 0 {
			dlDir := filepath.Join(cacheDir, "downloads")
			dc, err := newFileDownloadCache(dlDir, int64(downloadCacheGB)*bytesPerGB, logger)
			if err != nil {
				logger.Warn("failed to initialize download cache; downloads will stream from hopper",
					"dir", dlDir, "error", err)
			} else {
				downloadCache = dc
				logger.Info("initialized download cache", "dir", dlDir, "max_gb", downloadCacheGB)
			}
		}
	}
	// verdictCache is always memory-only: a key is one lookup to rebuild, and
	// one kept across a restart could only be staler.
	verdictCache = openNullCache[string]("verdict cache")
	// claimsCache is as fresh as the verdict the claims went into, and is
	// memory-only with it.
	claimsCache = openNullCache[[]hopper.Sighting]("claims cache")
	// Share release history and behavioral estimates across adjacent pages.
	// Keep them in memory so new analyses surface within verdictTTL.
	releasesCache = openNullCache[*releaseIndex]("package releases")
	ratesCache = openNullCache[[]releaseRate]("release rates")
	siblingsCache = openNullCache[cachedSiblings]("purl-siblings cache")
	driftTargetsCache = openNullCache[driftTargets]("drift targets cache")
	// feedStaleCache is always memory-only (like feedCache) — even under
	// --no-cache, the in-memory tier is what backs the degraded-mode fallback,
	// and it holds only last-known-good feed snapshots that are cheap to rebuild.
	feedStaleCache = openNullCache[cachedFeedSnapshot]("feed stale cache")

	// Parse templates. isPublic is available in all templates so base.html
	// can switch branding and banners without per-handler plumbing.
	funcs := template.FuncMap{
		"isPublic":         func() bool { return publicMode },
		"buildCommit":      func() string { return buildCommit },
		"buildCommitShort": shortBuildCommit,
		"mul":              func(a, b float64) float64 { return a * b },
		// deref unwraps an optional int so templates can compare it: html/template's
		// eq/ne operate on basic kinds only and error on a raw *int, which aborts
		// rendering mid-page. A nil pointer reads as 0 (no caller relies on that case).
		"deref": func(p *int) int {
			if p == nil {
				return 0
			}
			return *p
		},
		"chromaCSS":    func() template.CSS { return chromaStylesheet },
		"roundedCount": roundedCount,
		"formulaTiers": formulaTiers,
		"tierName":     tierName,
	}
	var tmplErr error
	uploadTemplate, tmplErr = template.New("upload.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/upload.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	falloutTemplate, tmplErr = template.New("fallout.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/fallout.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	homeTemplate, tmplErr = template.New("home.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/home.html")
	if tmplErr != nil {
		logger.Error("failed to parse home template", "error", tmplErr)
		os.Exit(1)
	}
	apiTemplate, tmplErr = template.New("api.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/api.html")
	if tmplErr != nil {
		logger.Error("failed to parse api template", "error", tmplErr)
		os.Exit(1)
	}
	purlTemplate, tmplErr = template.New("purl.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/purl.html")
	if tmplErr != nil {
		logger.Error("failed to parse purl template", "error", tmplErr)
		os.Exit(1)
	}
	aboutTemplate, tmplErr = template.New("about.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/about.html")
	if tmplErr != nil {
		logger.Error("failed to parse about template", "error", tmplErr)
		os.Exit(1)
	}
	resultTemplate, tmplErr = template.New("result.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/result.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	errorTemplate, tmplErr = template.New("error.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/error.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	formatsTemplate, tmplErr = template.New("formats.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/formats.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	poweredByTemplate, tmplErr = template.New("powered-by.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/powered-by.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	noticeTemplate, tmplErr = template.New("notice.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/notice.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	ossfTemplate, tmplErr = template.New("ossf.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/ossf.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	helpQueryTemplate, tmplErr = template.New("help-query.html").Funcs(funcs).ParseFS(templatesFS, "templates/base.html", "templates/help-query.html")
	if tmplErr != nil {
		logger.Error("template loading failed", "error", tmplErr)
		os.Exit(1)
	}
	// Connect to hopper sample registry. Explicit --db, HOPPER_DSN, and
	// FALLOUT_DB override the local hopper default. If the first attempt
	// fails (hopper-db is still starting, network blip, etc.) we keep
	// serving cached results and reconnect in the background — operators
	// shouldn't have to restart prism to recover.
	if dbDSN != "" {
		hopperDBDSN = dbDSN
		st, pool, err := openHopperStore(context.Background(), dbDSN, hopperSchema)
		if err != nil {
			logger.Error("failed to connect to hopper",
				"error", err,
				"hopper_db_host", hopperDSNHost(dbDSN),
				"schema", hopperSchema,
			)
			go connectHopperWithRetry(ctx)
		} else {
			hopperReadPool.Store(pool)
			hopperStore.Store(st)
			logger.Info("hopper connected", "hopper_db_host", hopperDSNHost(dbDSN), "schema", hopperSchema)
			if err := obspgx.PoolStats("prism", pool); err != nil {
				logger.Warn("pool stats registration", "error", err)
			}
			go refreshFeedCacheLoop(ctx)
		}
	}

	// Publish the live exact index-size snapshot for the masthead counter. Runs for
	// the life of ctx independent of the hopper connection — it retries on its
	// exact/rate schedules and starts succeeding once hopper connects — so it needs
	// no hookup to the connect/reconnect callbacks. This background poll is the
	// counter's entire database cost; the endpoint only ever reads its result.
	go statsPollLoop(ctx)

	mux := newMux()

	// Shed per-client request floods (aggressive crawlers, runaway scrapers)
	// before they reach the handlers or hopper-db. Traffic is served freely up
	// to the configured rate; only the excess gets 429 + Retry-After, which
	// well-behaved clients honor. nil when disabled (--rate-limit 0) — limit()
	// is then a pass-through. Keyed on the real client IP via clientIP.
	rl := newRateLimiter(rateLimit, rateWindow)
	if rl != nil {
		rl.configureBotControl(botDelay, botConcurrency, defaultBotMaxWaiting, anonRateLimit)
		go rl.sweepIdle(ctx)
		logger.Info("rate limiting enabled",
			"limit", rateLimit,
			"window", rateWindow.String(),
			"bot_delay", botDelay.String(),
			"bot_concurrency", botConcurrency,
			"anon_rate_limit", anonRateLimit,
		)
	}

	server := &http.Server{
		Addr:              net.JoinHostPort(listenAddr, port),
		Handler:           withMiddleware(mux, rl),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      150 * time.Second, // 120s analysis + buffer
		IdleTimeout:       60 * time.Second,
	}

	// Graceful shutdown
	done := make(chan struct{})
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		sig := <-sigCh
		logger.Info("shutdown signal received", "signal", sig.String())
		cancelApp()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}

		if cache != nil {
			if err := cache.Close(); err != nil {
				logger.Error("failed to close fido cache", "error", err)
			}
		}
		if feedCache != nil {
			if err := feedCache.Close(); err != nil {
				logger.Error("failed to close fido feed cache", "error", err)
			}
		}
		if feedStaleCache != nil {
			if err := feedStaleCache.Close(); err != nil {
				logger.Error("failed to close fido feed stale cache", "error", err)
			}
		}
		if reportCache != nil {
			if err := reportCache.Close(); err != nil {
				logger.Error("failed to close fido report cache", "error", err)
			}
		}
		if parentArchiveCache != nil {
			if err := parentArchiveCache.Close(); err != nil {
				logger.Error("failed to close fido parent-archive cache", "error", err)
			}
		}
		if releasesCache != nil {
			if err := releasesCache.Close(); err != nil {
				logger.Error("closing releases cache", "error", err)
			}
		}
		if ratesCache != nil {
			if err := ratesCache.Close(); err != nil {
				logger.Error("closing rates cache", "error", err)
			}
		}
		if siblingsCache != nil {
			if err := siblingsCache.Close(); err != nil {
				logger.Error("failed to close fido purl-siblings cache", "error", err)
			}
		}
		if driftTargetsCache != nil {
			if err := driftTargetsCache.Close(); err != nil {
				logger.Error("failed to close drift targets cache", "error", err)
			}
		}
		if membersCache != nil {
			if err := membersCache.Close(); err != nil {
				logger.Error("failed to close fido members cache", "error", err)
			}
		}
		if statsCache != nil {
			if err := statsCache.Close(); err != nil {
				logger.Error("failed to close fido index stats cache", "error", err)
			}
		}
		if downloadCache != nil {
			downloadCache.Close()
		}

		// Flush OTel exporters last so the shutdown logs/spans go out.
		if err := obsShutdown(shutdownCtx); err != nil {
			logger.Warn("obs shutdown", "error", err)
		}

		close(done)
	}()

	logger.Info("server starting",
		"listen_addr", listenAddr,
		"port", port,
		"hopper_api_addr", hopperAPIAddr,
		"hopper_token", hopper.APIToken() != "",
	)
	// hopper authenticates every API route but its probes, so a missing
	// credential leaves /healthz green while uploads, downloads, escalations,
	// and result publishes all 401 — a failure that reads as "hopper is fine,
	// prism is broken" unless it is called out here.
	if hopper.APIToken() == "" {
		logger.Warn("no hopper API credential found; uploads, downloads, and escalations will be rejected",
			"looked_in", "$HOPPER_TOKEN, ~/.tok/hopper")
	}

	// SO_REUSEPORT(_LB) on the listening socket so the deploy rollout
	// can start the new prism alongside the old one — see
	// hacks/rollout-bastille.sh. The kernel routes new connections to
	// whichever process is up; we SIGTERM the predecessor only after
	// the new one is verified accepting.
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var inner error
			if err := c.Control(func(fd uintptr) {
				inner = setReusePort(fd)
			}); err != nil {
				return err
			}
			return inner
		},
	}
	ln, err := lc.Listen(ctx, "tcp", server.Addr)
	if err != nil {
		logger.Error("listen failed", "addr", server.Addr, "error", err)
		os.Exit(1)
	}
	logger.Info("listening", "addr", server.Addr)

	if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server error", "error", err)
		os.Exit(1)
	}

	<-done
	logger.Info("server stopped")
}

// withMiddleware wraps mux in what every request passes through. securityHeaders
// is outside the limiter so that the challenge page and a bare 429 carry them
// too. Cross-origin protection refuses a POST another site (a sibling
// subdomain included) makes a browser send, before any handler reads it; the
// CSRF tokens stand behind it.
func withMiddleware(mux http.Handler, rl *rateLimiter) http.Handler {
	sameOrigin := http.NewCrossOriginProtection().Handler(mux)
	return obs.Middleware(requestLogger(redirectLegacyHost(securityHeaders(rl.limit(sameOrigin)))))
}

func newMux() *http.ServeMux {
	// Force the MIME types we serve. Some hosts (FreeBSD jails, minimal
	// containers) ship a /etc/mime.types that maps .js to text/plain, which
	// causes the browser to refuse ES module loads with a "disallowed MIME
	// type" error. AddExtensionType wins over the system file because it's
	// applied to the runtime registry after mime.init().
	for ext, ctype := range map[string]string{
		".js":    "application/javascript",
		".mjs":   "application/javascript",
		".css":   "text/css; charset=utf-8",
		".json":  "application/json; charset=utf-8",
		".woff2": "font/woff2",
		".webp":  "image/webp",
		".svg":   "image/svg+xml",
	} {
		if err := mime.AddExtensionType(ext, ctype); err != nil {
			logger.Warn("mime registration failed", "ext", ext, "error", err)
		}
	}

	mux := http.NewServeMux()
	staticContent, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // impossible: embedded FS is always valid
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServer(http.FS(staticContent)))))
	mux.HandleFunc("GET /favicon.ico", handleFavicon)
	mux.HandleFunc("GET /robots.txt", handleRobots)
	mux.HandleFunc("GET /.well-known/security.txt", handleSecurityTxt)
	// "/" was the firehose's home, then the fallout log's, long enough that
	// links and bookmarks still carry their queries there. A query the front
	// page cannot answer is forwarded to the page that can, rather than
	// being dropped on the floor.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		target := url.URL{RawQuery: q.Encode()}
		switch {
		case feedQueryPresent(q):
			target.Path = "/firehose"
		case q.Has("week") || q.Has("ecosystem") || q.Has("verified"):
			target.Path = "/fallout"
		default:
			handleHome(w, r)
			return
		}
		// A fixed path plus a re-encoded query: nothing a caller supplies
		// reaches the path or the host.
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /firehose", handleFirehose)
	// The firehose was /index, then /stream. Bookmarks and external links
	// keep working.
	for _, old := range []string{"GET /index", "GET /stream"} {
		mux.HandleFunc(old, func(w http.ResponseWriter, r *http.Request) {
			// Rebuilt from a fixed path plus a re-encoded query, so nothing a
			// caller supplies can reach the path or the host.
			target := url.URL{Path: "/firehose", RawQuery: r.URL.Query().Encode()}
			http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
		})
	}
	mux.HandleFunc("GET /fallout", handleFallout)
	mux.HandleFunc("GET /malware", handleMalware)
	mux.HandleFunc("GET /review", handleReview)
	mux.HandleFunc("GET /api", handleAPI)
	mux.HandleFunc("GET /purl", handlePURLs)
	mux.HandleFunc("GET /about", handleAbout)
	mux.Handle("GET /contributing", http.RedirectHandler("/about", http.StatusMovedPermanently))
	mux.HandleFunc("GET "+malwareFeed.Path, handleMalwareAtom(malwareFeed))
	mux.HandleFunc("GET "+falloutFeed.Path, handleWeeklyAtom(falloutFeed, 2, falloutFeedRows))
	mux.HandleFunc("GET "+reviewFeed.Path, handleWeeklyAtom(reviewFeed, 2, reviewFeedRows))
	mux.HandleFunc("GET "+reviewPURLFeed.Path, handleWeeklyAtom(reviewPURLFeed, 2, reviewPURLFeedRows))
	mux.HandleFunc("GET "+malwareFeedV1.Path, handleMalwareAtom(malwareFeedV1))
	mux.HandleFunc("GET "+falloutFeedV1.Path, handleWeeklyAtom(falloutFeedV1, 1, falloutFeedRows))
	mux.HandleFunc("GET /feed.atom", handleLegacyAtom)
	mux.HandleFunc("POST /upload", handleUpload)
	mux.HandleFunc("GET /file/{sha256}", handleLegacyFile)
	mux.HandleFunc("GET /file/{sha256}/wait", handleFileWait)
	mux.HandleFunc("GET /file/{sha256}/events", handleFileEvents)
	mux.HandleFunc("GET /file/{sha256}/status", handleFileStatus)
	mux.HandleFunc("POST /file/{sha256}/refresh", handleRefresh)
	mux.HandleFunc("POST /file/{sha256}/appeal", handleAppeal)
	mux.HandleFunc("POST /file/{sha256}/rum", handleFileRUM)
	mux.HandleFunc("GET /file/{sha256}/rates", handleReleaseRates)
	mux.HandleFunc("GET /file/{sha256}/members", handleFileMembers)
	mux.HandleFunc("GET /file/{sha256}/view", handleFileView)
	if publicMode {
		mux.HandleFunc("GET /file/{sha256}/ossf", handleOSSFReport)
	}
	mux.HandleFunc("GET /formats", handleFormats)
	mux.HandleFunc("GET /powered-by", handlePoweredBy)
	mux.HandleFunc("GET /help/query", handleHelpQuery)
	mux.HandleFunc("GET /notices/{id}", handleNotice)
	mux.HandleFunc("GET /_/signin", handleSignin)
	mux.HandleFunc("GET /_/auth", handleAuth)
	mux.HandleFunc("GET /_/challenge", handleChallenge)
	mux.HandleFunc("POST /_/challenge", handleChallenge)
	mux.HandleFunc("GET /_/health", handleHealth)
	mux.HandleFunc("GET /_/stats", handleStats)
	mux.HandleFunc("GET /_/metrik", localOnly(obs.MetricsHandler().ServeHTTP))
	registerPprof(mux)
	mux.HandleFunc("GET /{ecosystem}", handleEcosystemRedirect)
	mux.HandleFunc("GET /{ecosystem}/", handleEcosystem)
	return mux
}

// registerPprof mounts the runtime profiler under /_/pprof, gated to
// loopback and private-network clients. The endpoints expose full
// goroutine dumps and a CPU profiler that can pin a core, so they must
// never be reachable from the public internet through the tunnel — only
// from the host or LAN (e.g. an SSH-forwarded curl during an incident).
// The canonical hang diagnosis is `curl .../_/pprof/goroutine?debug=2`.
func registerPprof(mux *http.ServeMux) {
	mux.HandleFunc("GET /_/pprof/", localOnly(pprof.Index))
	mux.HandleFunc("GET /_/pprof/cmdline", localOnly(pprof.Cmdline))
	mux.HandleFunc("GET /_/pprof/profile", localOnly(pprof.Profile))
	mux.HandleFunc("GET /_/pprof/symbol", localOnly(pprof.Symbol))
	mux.HandleFunc("GET /_/pprof/trace", localOnly(pprof.Trace))
	// Named runtime profiles (goroutine, heap, allocs, block, mutex, …). A
	// more specific pattern above wins for the fixed endpoints; this wildcard
	// serves the rest. pprof.Index hard-codes the /debug/pprof/ prefix, so it
	// can't serve named profiles when mounted elsewhere — dispatch by name.
	mux.HandleFunc("GET /_/pprof/{name}", localOnly(func(w http.ResponseWriter, r *http.Request) {
		pprof.Handler(r.PathValue("name")).ServeHTTP(w, r)
	}))
}

// localOnly wraps h so it serves only requests made directly from a loopback or
// private address, returning 404 (not 403) to anyone else so the endpoint's
// existence isn't advertised to the public internet.
//
// It reads the connection's own address, never clientIP: that believes
// Cf-Connecting-Ip, which anyone who reaches prism without going through
// Cloudflare can set to 127.0.0.1. The tunnel itself connects from loopback, so
// a request any proxy forwarded is refused whatever address it names.
func localOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, name := range [...]string{"Cf-Connecting-Ip", "Cf-Ray", "X-Forwarded-For", "Forwarded"} {
			if len(r.Header.Values(name)) > 0 {
				http.NotFound(w, r)
				return
			}
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() && !ip.IsPrivate() {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}
}

// loadConfig loads configuration from environment variables.
func loadConfig() {
	if hopperAPIAddr == "" {
		hopperAPIAddr = os.Getenv("HOPPER_API_ADDR")
	}
	if hopperAPIAddr == "" {
		hopperAPIAddr = defaultHopperAPIAddr
	}
	// 5-minute timeout covers the Beamline analysis request over a slow link.
	// Reads from /v1/files
	// and similar smaller fetches finish well inside this budget.
	hopperClient = &http.Client{
		Timeout:   5 * time.Minute,
		Transport: backendTransport(),
	}
	if beamlineAPIAddr == "" {
		beamlineAPIAddr = os.Getenv("BEAMLINE_API_ADDR")
	}
	if beamlineAPIAddr == "" {
		beamlineAPIAddr = defaultBeamlineAPIAddr
	}
	beamlineClient = &http.Client{
		Timeout:   uploadIngestTimeout + time.Minute,
		Transport: backendTransport(),
	}

	csrfKey = loadCSRFKey()
	loadSSO()

	logger.Debug("configuration loaded",
		"HOPPER_API_ADDR", hopperAPIAddr,
		"BEAMLINE_API_ADDR", beamlineAPIAddr,
		"PORT", os.Getenv("PORT"),
	)
}

// backendTransport builds an HTTP transport tuned for prism's backends. The
// hopper and Beamline clients talk to a single host each, so the default
// transport's MaxIdleConnsPerHost of 2 would force connection churn (a fresh
// TCP+TLS handshake and teardown) once more than two calls to a backend are in
// flight — exactly the case under a download burst or concurrent uploads.
// Cloning DefaultTransport preserves its proxy, dialer, and TLS defaults; we
// only widen the idle-connection pool so keep-alives are actually reused.
func backendTransport() *http.Transport {
	t := &http.Transport{}
	// DefaultTransport is always *http.Transport; clone it to keep its proxy,
	// dialer, and TLS settings when the assertion holds, else start from zero.
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		t = base.Clone()
	}
	t.MaxIdleConns = 100
	t.MaxIdleConnsPerHost = 64
	t.IdleConnTimeout = 90 * time.Second
	return t
}

// statusRecorder wraps http.ResponseWriter to capture the status code and bytes written.
type statusRecorder struct {
	http.ResponseWriter

	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	n, err := sr.ResponseWriter.Write(b)
	sr.bytes += n
	return n, err
}

// Flush forwards to the underlying ResponseWriter's Flusher if it has one.
// Needed by the SSE wait endpoint: wrapping an http.ResponseWriter hides
// the embedded interface implementations behind the wrapper's method set,
// so without this forward the cast `w.(http.Flusher)` in handleFileWait
// would fail and the stream would never push events.
func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// parseLogLevel parses a case-insensitive log level name (debug, info, warn, error).
func parseLogLevel(s string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

// requestLogger logs one concise line per incoming HTTP request.
// Health checks and static assets are logged at Debug to avoid noise.
func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		ctx, queries := withQueryLog(r.Context())
		r = r.WithContext(ctx)
		next.ServeHTTP(sr, r)
		duration := time.Since(start)
		n, stmts := queries.read()

		// Health checks and static assets at debug to reduce noise.
		level := slog.LevelInfo
		if strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/_/health" || r.URL.Path == "/_/metrik" || r.URL.Path == "/favicon.ico" {
			level = slog.LevelDebug
		}
		path := r.URL.RequestURI()
		if r.URL.Path == "/_/auth" {
			path = r.URL.Path // the query is a signed sign-in assertion
		}
		logger.Log(ctx, level, "http",
			"method", r.Method,
			"host", r.Host,
			"path", path,
			"status", sr.status,
			"ms", duration.Milliseconds(),
			"bytes", sr.bytes,
			"ip", clientIP(r),
			"db_queries", n,
		)
		if n > queryBudget {
			logger.Warn("page over its query budget", "path", r.URL.Path, "db_queries", n, "budget", queryBudget, "statements", stmts)
		}
	})
}

// securityHeaders wraps a handler with standard security response headers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// Pages carry this visitor's CSRF tokens and nonces, and a CDN may
		// cache by a path's extension (/npm/x.css is a page). Shared caching is
		// opted into, through cacheShared.
		h.Set("Cache-Control", "private")

		// Generate separate per-request nonces for <script> and <style>
		// so a leak in one channel doesn't authorize the other.
		scriptNonce, err := newCSPNonce()
		if err != nil {
			logger.Error("failed to generate script CSP nonce", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		styleNonce, err := newCSPNonce()
		if err != nil {
			logger.Error("failed to generate style CSP nonce", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'nonce-"+scriptNonce+"'; "+
				"script-src-elem 'self' 'nonce-"+scriptNonce+"'; "+
				"style-src 'self' 'nonce-"+styleNonce+"'; "+
				"font-src 'self'; "+
				"img-src 'self'; "+
				// The API page runs its example requests from the browser.
				"connect-src 'self' "+strings.TrimSuffix(sha256API, "/")+"; "+
				"worker-src 'self'; "+
				"frame-src 'none'; "+
				"frame-ancestors 'none'; "+
				"object-src 'none'; "+
				"base-uri 'self'; "+
				"form-action 'self'")

		// HSTS: safe for self-hosters behind any TLS termination.
		// Browsers ignore this header on plain HTTP, so no harm when running locally.
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")

		ctx := context.WithValue(r.Context(), scriptNonceKey, scriptNonce)
		ctx = context.WithValue(ctx, styleNonceKey, styleNonce)
		r = ensureCSRFCookie(w, r.WithContext(ctx))
		next.ServeHTTP(w, r)
	})
}

func newCSPNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(buf[:]), nil
}

func nonceFor(r *http.Request) string {
	if v, ok := r.Context().Value(scriptNonceKey).(string); ok {
		return v
	}
	return ""
}

func styleNonceFor(r *http.Request) string {
	if v, ok := r.Context().Value(styleNonceKey).(string); ok {
		return v
	}
	return ""
}

// cacheShared lets shared caches keep a response, which must hold nothing of
// the visitor's. It drops the CSRF cookie ensureCSRFCookie may just have set:
// a cache that kept it would give one session to everyone.
func cacheShared(w http.ResponseWriter, policy string) {
	w.Header().Del("Set-Cookie")
	w.Header().Set("Cache-Control", policy)
}

// cacheStatic adds immutable cache headers for embedded static assets.
// These are baked into the binary at build time and only change on redeploy.
func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cacheShared(w, "public, max-age=86400, immutable")
		next.ServeHTTP(w, r)
	})
}

type errorData struct {
	Nonce      string // script-src nonce
	StyleNonce string // style-src nonce
	Title      string
	// Message is the plain-text error body shown to the user. It is rendered
	// through html/template auto-escaping, so it is safe to populate from
	// any source. When a known-safe link or markup is required, use the
	// separate MessageHTML field instead — keeping the two channels distinct
	// makes accidental XSS via a future edit much harder.
	Message string
	// MessageHTML is rendered without escaping. Only assign string literals
	// or values constructed exclusively from string literals. Never pass
	// user-controlled bytes here.
	MessageHTML template.HTML
	Detail      string
	Evidence    []hashEvidence
	Chrome      chrome // the shared header
}

func renderError(w http.ResponseWriter, r *http.Request, status int, data errorData) {
	logger.Debug("rendering message page",
		"status", status,
		"title", data.Title,
		"path", r.URL.Path,
		"client_ip", clientIP(r),
	)
	data.Nonce = nonceFor(r)
	data.StyleNonce = styleNonceFor(r)
	data.Chrome = newChrome(r, "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := errorTemplate.Execute(w, data); err != nil {
		logger.Error("error template execution failed", "error", err)
	}
}

// feedPageSize is how many rows render on a single feed page. feedLimit is
// the total pulled in one cached hopper query (feedPages × feedPageSize), so
// paging is a pure in-memory slice of the cached snapshot — every page after
// the first serves from cache with no extra query.
const (
	feedPageSize = 100
	feedPages    = 5
	feedLimit    = feedPageSize * feedPages
)

// feedWindowLimit bounds a windowed read, which is a period the caller means
// to see all of rather than a page of rows. Past it, a view admits it is
// showing less than the period it names.
const feedWindowLimit = store.MaxFeedLimit

// An ecosystem or source is offered in a filter menu once feedFacetMinFiles
// new files arrived under it within feedFacetWindow: the names in active use.
// Corpora carry hundreds of folder names a handful of files each ("wma",
// "msvisio"), and a feed that stopped is no help to pick; the count keeps
// both out without an allowlist, and ?eco= / ?source= still take any name.
const (
	feedFacetMinFiles = 50
	feedFacetWindow   = 30 * 24 * time.Hour
)

// feedQueryArgs bundles the filter knobs that flow through the feed
// pipeline. Bundling avoids a long parameter pile and keeps the cache
// key + handler in step when a new dimension is added.
type feedQueryArgs struct {
	// since / until bound the query to a half-open created_at window,
	// [since, until). The fallout log's calendar weeks are the only caller:
	// its page is a period rather than a page of rows, so it reads the whole
	// window (see loadFeedRowsFromHopper) instead of letting feedLimit
	// decide how far back the page reaches. Zero means unbounded, which every
	// other view is.
	since time.Time
	until time.Time

	// ecosystem, source and feed are the facets a view keeps (hopper's eco:,
	// source: and feed:), spelled as listFilters spells them.
	ecosystem   string
	source      string
	feed        string
	criticality string
	// shape keeps files whose malecule has this shape (mol.Shape): ?mol=.
	shape string
	// search resolves a bare package name to its indexed PURL identities first.
	// If none exists, it falls back to a bounded filename-substring search.
	// A full SHA is redirected to the file page before entering this pipeline.
	search string
	// purlBase / purlVersion filter the feed to one package identity: an exact
	// match on the indexed purl_base column (version-less canonical PURL),
	// optionally pinned to one release. Both are pre-canonicalized by
	// normalizePURL so the same coordinate via ?purl=, the search box, or a
	// pasted URL resolves to one cache key and one indexed query.
	purlBase    string
	purlVersion string
	// claimName / claimSigner filter by identity claim through hopper's
	// asset_claims view: any claim — a registry's, or the analyzer's read of
	// the file's own version resource / signature — asserting this exact
	// name / signer. Claim hits are typically archive members (an exe inside
	// each installer that ships it), so these disable TopLevelOnly.
	claimName   string
	claimSigner string
	// label keeps only the files hopper gives this label; exceptLabels drops
	// the files given any of its comma-separated labels. Hopper can filter on
	// a label but not on its absence, so exceptLabels is applied to the rows a
	// read returns. It is a string, not a slice, so feedQueryArgs stays
	// comparable: it keys feedPopularity.
	label        string
	exceptLabels string
	// sighted widens label with the files a threat feed names and atomscan
	// calls suspicious or hostile, whatever their label short of good: a
	// fresh payload from a malware feed is known malware before anyone gets
	// round to labeling it (see admitCited).
	sighted bool
	// feedsOnly restricts the stream to samples cited by external sources,
	// independently of the sample's label or analysis verdict.
	feedsOnly bool
	// traceable has hopper keep a package, or a URL off the malwareSites:
	// a coarse cut of what falloutTraceable admits. Fallout reads every
	// hostile catch of a week, most of them corpus files it would drop anyway.
	traceable bool
	// accusers reads the cited suspicious files beside the classes criticality
	// names: their accusing sources (feedRow.Accusers) can make them the
	// fallout log's grade (falloutGraded).
	accusers bool
}

// feedCacheKey produces a deterministic cache key from the feed-query
// dimensions. Stable across reorderings (so swapping field order can't
// silently fragment the cache) and never empty. Version-prefixed so the
// next schema change can invalidate the whole on-disk set.
func feedCacheKey(a *feedQueryArgs) string {
	feeds := "0"
	if a.feedsOnly {
		feeds = "1"
	}
	sighted := "0"
	if a.sighted {
		sighted = "1"
	}
	traceable := "0"
	if a.traceable {
		traceable = "1"
	}
	accusers := "0"
	if a.accusers {
		accusers = "1"
	}
	return "feed-v27:eco=" + a.ecosystem + ":src=" + a.source + ":via=" + a.feed +
		":crit=" + a.criticality + ":mol=" + a.shape + ":feeds=" + feeds +
		":q=" + a.search + ":purl=" + a.purlBase + ":pv=" + a.purlVersion +
		":cn=" + a.claimName + ":cs=" + a.claimSigner +
		":label=" + a.label + ":xlabel=" + a.exceptLabels + ":sighted=" + sighted +
		":traceable=" + traceable + ":accusers=" + accusers +
		":from=" + timeKey(a.since) + ":to=" + timeKey(a.until)
}

// timeKey renders a window bound for a cache key: a fixed RFC3339 instant in
// UTC, and the empty string for an unset bound so an unwindowed key keeps the
// shape it always had.
func timeKey(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// feedCacheTTLFor is how long a snapshot of this query stays cached. A closed
// window — a period that ended before now — can never gain a row, so re-asking
// hopper for it on the working TTL is pure waste; it is held for
// feedArchiveTTL instead. Everything else, the period still in progress
// included, keeps the working TTL.
func feedCacheTTLFor(a *feedQueryArgs) time.Duration {
	if !a.until.IsZero() && a.until.Before(time.Now()) {
		return feedArchiveTTL
	}
	return feedCacheTTL
}

// feedRefreshing holds the keys loadFeedSnapshot is rebuilding in the
// background, so a burst of visitors to an expired view starts one rebuild,
// not one goroutine each waiting on the same flight.
var feedRefreshing sync.Map

// loadFeedSnapshot fetches a feed page, caching every query for feedCacheTTL.
// All concurrent requests for the same filter set share one hopper round-
// trip via fido's built-in singleflight. Pre-cached variants (default +
// criticality) stay hot via feedPrecacheLoop so high-traffic views never
// hit a cold loader on the request path. When the working entry has expired
// but a last-known-good copy remains, that copy is served at once and the
// rebuild runs in the background: only a view never built in feedStaleTTL
// waits on hopper. The returned queryDiag reports whether the data came from
// cache, how long the fetch took, the snapshot's age, and its row/byte counts.
func loadFeedSnapshot(ctx context.Context, a *feedQueryArgs, reqLogger *slog.Logger, bypass bool) (cachedFeedSnapshot, queryDiag, error) {
	feedPopular.record(a) // learn which views to keep hot
	start := time.Now()
	key := feedCacheKey(a)
	diag := queryDiag{Name: "index", Source: "postgres", Params: feedDiagParams(a)}
	// fetch reads the working cache, rebuilding on a miss. The rebuild is
	// detached from ctx: FetchTTL coalesces concurrent callers onto one
	// loader, and lctx is the *first* caller's context — if that client
	// disconnects, cancelling lctx would abort the rebuild for every waiter,
	// the feed can never repopulate under load, and the cache stays cold (the
	// 2026-06-18 outage). WithoutCancel keeps trace context and values but
	// drops cancellation; a fresh deadline still bounds a stuck rebuild.
	fetch := func(ctx context.Context) (snap cachedFeedSnapshot, cached bool, err error) {
		cached = true
		snap, err = feedCache.FetchTTL(ctx, key, feedCacheTTLFor(a), func(lctx context.Context) (cachedFeedSnapshot, error) {
			cached = false
			bctx, cancel := context.WithTimeout(context.WithoutCancel(lctx), feedRebuildTimeout)
			defer cancel()
			return buildFeedSnapshot(bctx, a)
		})
		return snap, cached, err
	}
	var snapshot cachedFeedSnapshot
	var err error
	switch {
	case feedCache == nil:
		snapshot, err = buildFeedSnapshot(ctx, a)
	case bypass:
		// A hard refresh drops the cached entry first so FetchTTL rebuilds it
		// live and repopulates the cache for the next visitor.
		if delErr := feedCache.Delete(ctx, key); delErr != nil {
			reqLogger.Debug("hard refresh: feed cache invalidation failed", "error", delErr)
		}
		snapshot, _, err = fetch(ctx)
	default:
		if snap, found, gerr := feedCache.Get(ctx, key); gerr == nil && found {
			diag.served("cache", start, &snap)
			return snap, diag, nil
		}
		if stale, found, gerr := staleFeed(ctx, key); gerr == nil && found {
			if _, busy := feedRefreshing.LoadOrStore(key, struct{}{}); !busy {
				go func() {
					defer feedRefreshing.Delete(key)
					if _, _, err := fetch(context.WithoutCancel(ctx)); err != nil {
						logger.Warn("feed background refresh failed", "key", key, "error", err)
					}
				}()
			}
			// Twice the working TTL old means rebuilds have been failing, not
			// merely that the entry lapsed between visits: say so in the UI.
			source := "cache"
			if time.Since(stale.GeneratedAt) > 2*feedCacheTTLFor(a) {
				source = "stale"
			}
			reqLogger.Debug("serving last feed snapshot while refreshing",
				"key", key, "age", time.Since(stale.GeneratedAt).Round(time.Second), "source", source)
			diag.served(source, start, &stale)
			return stale, diag, nil
		}
		var cached bool
		snapshot, cached, err = fetch(ctx)
		if cached {
			diag.Source = "cache"
		}
	}
	if err != nil {
		// Live query failed (hopper-db timeout, circuit breaker open, replica
		// blip). Fall back to the last-known-good snapshot so the feed degrades
		// to slightly-stale rows instead of a 500. diag.Source="stale" tells the
		// caller to flag the view as degraded in the UI.
		if stale, found, gerr := staleFeed(ctx, key); gerr == nil && found {
			diag.served("stale", start, &stale)
			reqLogger.Warn("serving stale feed snapshot after live query failure",
				"error", err, "age", diag.Age, "rows", diag.Rows)
			return stale, diag, nil
		}
		return cachedFeedSnapshot{}, diag, err
	}
	diag.served(diag.Source, start, &snapshot)
	return snapshot, diag, nil
}

// staleFeed reads the last-known-good snapshot for key, if the fallback
// cache is configured.
func staleFeed(ctx context.Context, key string) (cachedFeedSnapshot, bool, error) {
	if feedStaleCache == nil {
		return cachedFeedSnapshot{}, false, nil
	}
	return feedStaleCache.Get(ctx, key)
}

// served completes d for a served snapshot: where it came from, how long
// serving took, the snapshot's age, and its size.
func (d *queryDiag) served(source string, start time.Time, s *cachedFeedSnapshot) {
	d.Source = source
	d.Duration = time.Since(start).Round(time.Microsecond).String()
	d.Age = time.Since(s.GeneratedAt).Round(time.Second).String()
	d.Rows = len(s.Rows)
	d.Bytes = s.Bytes
}

// feedDiagParams renders the cache-key dimensions of a feed query into a
// compact comma-separated string for the diagnostics comment. Empty ecosystem
// and criticality read as "any"; the rarer filters appear only when set.
func feedDiagParams(a *feedQueryArgs) string {
	parts := []string{
		"ecosystem=" + firstNonEmpty(diagSafe(a.ecosystem), "any"),
		"crit=" + firstNonEmpty(diagSafe(a.criticality), "any"),
	}
	if a.source != "" {
		parts = append(parts, "source="+diagSafe(a.source))
	}
	if a.feed != "" {
		parts = append(parts, "feed="+diagSafe(a.feed))
	}
	if a.shape != "" {
		parts = append(parts, "mol="+diagSafe(a.shape))
	}
	if a.purlBase != "" {
		parts = append(parts, "purl="+diagSafe(a.purlBase))
		if a.purlVersion != "" {
			parts = append(parts, "purlver="+diagSafe(a.purlVersion))
		}
	}
	if a.claimName != "" {
		parts = append(parts, "name="+diagSafe(a.claimName))
	}
	if a.claimSigner != "" {
		parts = append(parts, "signer="+diagSafe(a.claimSigner))
	}
	if a.feedsOnly {
		parts = append(parts, "feeds=1")
	}
	if a.label != "" {
		parts = append(parts, "label="+diagSafe(a.label))
	}
	if a.exceptLabels != "" {
		parts = append(parts, "xlabel="+diagSafe(a.exceptLabels))
	}
	if a.sighted {
		parts = append(parts, "sighted=1")
	}
	if a.traceable {
		parts = append(parts, "traceable=1")
	}
	if a.accusers {
		parts = append(parts, "accusers=1")
	}
	if !a.since.IsZero() || !a.until.IsZero() {
		parts = append(parts, "window="+timeKey(a.since)+".."+timeKey(a.until))
	}
	return strings.Join(parts, ",")
}

// diagSafe reduces a request-derived value to plain ASCII alphanumerics
// (capped at 256 bytes) so it cannot break out of the HTML comment the
// diagnostics are written into. Anything else is dropped — the diagnostics
// don't need punctuation, and dropping it removes any injection surface.
func diagSafe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 256; i++ {
		if c := s[i]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// buildFeedSnapshot runs the live hopper queries and packages the result
// into a cache-friendly snapshot (stable raw fields, no rendered relative-
// time strings — those re-derive at request time from CreatedAt).
func buildFeedSnapshot(ctx context.Context, a *feedQueryArgs) (cachedFeedSnapshot, error) {
	fetch, err := loadFeedRowsFromHopper(ctx, a)
	if err != nil {
		return cachedFeedSnapshot{}, err
	}
	snap := cachedFeedSnapshot{
		GeneratedAt: time.Now(),
		Rows:        cachedFeedSamplesFromRows(fetch.rows),
		Ecosystems:  fetch.ecosystems,
		Sources:     fetch.sources,
		Feeds:       fetch.feeds,
		Truncated:   fetch.truncated,
	}
	if encoded, err := json.Marshal(snap); err == nil {
		snap.Bytes = len(encoded)
	}
	// Remember every fresh snapshot as last-known-good so loadFeedSnapshot can
	// fall back to it when a later live query fails. Written under a detached
	// context — recording the fallback must not be cancelled with the request
	// that happened to trigger the build.
	if feedStaleCache != nil {
		if err := feedStaleCache.SetTTL(context.WithoutCancel(ctx), feedCacheKey(a), snap, feedStaleTTL); err != nil {
			logger.Debug("feed stale-cache store failed", "key", feedCacheKey(a), "error", err)
		}
	}
	return snap, nil
}

// feedDropdownOptions returns the ecosystem and source filter options, cached
// globally across every feed key. The options don't depend on the query
// filters, so one cached copy backs every feed render; without this each
// uncached rebuild — one per distinct ?m=/?q= a crawler mints — would re-run
// two DISTINCT-over-the-corpus scans for an identical result. fido
// singleflights the loader, so a stampede of cold feed requests triggers a
// single refresh, and the loader runs on a detached context (as in
// loadFeedSnapshot) so one client disconnecting can't abort the shared rebuild.
func feedDropdownOptions(ctx context.Context) (feedDropdowns, error) {
	return feedDropdownCache.FetchTTL(ctx, "options", feedDropdownTTL, func(lctx context.Context) (feedDropdowns, error) {
		st := hopperStore.Load()
		if st == nil {
			return feedDropdowns{}, errors.New("hopper not connected")
		}
		qctx, cancel := context.WithTimeout(context.WithoutCancel(lctx), hopperQueryTimeout)
		defer cancel()
		names, err := st.Facets(qctx, time.Now().Add(-feedFacetWindow), feedFacetMinFiles)
		if err != nil {
			return feedDropdowns{}, err
		}
		return feedDropdowns{Ecosystems: names.Ecosystems, Sources: names.Sources, Feeds: names.Feeds}, nil
	})
}

// feedFetch is one hopper feed read: the rows it produced, the filter options
// rendered beside them, and whether a windowed read gave up at its page cap
// before reaching the window's far edge — the one thing a caller cannot infer
// from the rows, and the difference between "a quiet Monday" and "more than
// this page can hold".
type feedFetch struct {
	rows       []feedRow
	ecosystems []string
	sources    []string
	feeds      []string
	truncated  bool
}

// feedQueryFor is the read args ask for, before its package search is
// resolved and its window widens the page.
func feedQueryFor(args *feedQueryArgs) store.FeedQuery {
	query := store.FeedQuery{
		Search:      args.search,
		Name:        store.NameOf(args.purlBase),
		Version:     args.purlVersion,
		ClaimName:   args.claimName,
		ClaimSigner: args.claimSigner,
		Shape:       args.shape,
		// Claims and explicit package coordinates also find nested files.
		// An independently scanned release can itself be bundled elsewhere.
		TopLevel: args.claimName == "" && args.claimSigner == "" && args.purlBase == "",
		// Cited is hopper's samples.cited: at least one external threat feed,
		// scanner, blog, or advisory names this file's sha256 or release (the
		// sightings ledger).
		Cited: args.feedsOnly,
		Label: args.label,
		Limit: feedLimit,
		Since: args.since,
		Until: args.until,
	}
	if args.traceable {
		query.Traceable, query.UntracedHosts = true, malwareSites
	}
	// Each filter is a facet hopper files files under, so it reads only its
	// own files rather than walking the feed for them.
	if args.ecosystem != "" {
		query.Facets = append(query.Facets, "eco:"+args.ecosystem)
	}
	if args.source != "" {
		query.Facets = append(query.Facets, "source:"+args.source)
	}
	if args.feed != "" {
		query.Facets = append(query.Facets, "feed:"+args.feed)
	}
	if args.purlBase == "" {
		query.Name = ""
	}
	if classes, ok := criticalityClasses(args.criticality); ok {
		query.Classes = classNames(classes)
	}
	// A hostile row leads with its rationale or its trait, never with who
	// made it (rowBlurb), so a hostile-only view spares hopper the claims
	// probe on every row of its long, cold walk.
	query.Identity = !slices.Equal(query.Classes, []string{"hostile"})
	// A threat feed's citation admits files the query itself would not: to
	// Malware by the claim, to Fallout for the grade to judge. They come as a
	// second page of the same read.
	switch {
	case args.sighted:
		query.Also = &store.FeedAlso{Cited: true, Classes: classNames(sightedClasses)}
	case args.accusers:
		query.Also = &store.FeedAlso{Cited: true, Classes: classNames([]int{1})}
	default:
	}
	return query
}

func loadFeedRowsFromHopper(ctx context.Context, args *feedQueryArgs) (feedFetch, error) {
	st, pool := hopperStore.Load(), hopperReadPool.Load()
	if st == nil || pool == nil {
		return feedFetch{}, errors.New("hopper not connected")
	}
	// Gate the feed behind the shared hopper-db breaker so a degraded
	// hopper sheds these queries fast instead of every request queueing a
	// full rebuild (the 2026-06-18 outage). This is the same breaker that
	// guards the per-sample lookups in fetchFromHopper.
	if berr := dbBreaker.allow(); berr != nil {
		recordDep(ctx, "hopper-db", "feed", "rejected", time.Time{})
		return feedFetch{}, fmt.Errorf("hopper-db feed: %w", berr)
	}
	// Bound the DB-query phase independently of the caller: a slow hopper
	// round-trip must not pin a request goroutine (or precache tick), and a
	// timeout becomes a breaker failure that trips it for later callers.
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	ctx, queries := withQueryLog(ctx)
	feedStart := time.Now()
	// fail records a feed-query fault on both the breaker and the metric.
	fail := func(err error) {
		dbFailed(err)
		recordDep(ctx, "hopper-db", "feed", "error", feedStart)
	}
	// The ecosystem/source filter options don't depend on the query filters,
	// so they come from the global cache and are reused across every feed key
	// rather than re-scanned on each rebuild.
	dropdowns, err := feedDropdownOptions(ctx)
	if err != nil {
		fail(err)
		return feedFetch{}, err
	}

	query := feedQueryFor(args)
	purls, err := resolvePackageSearch(ctx, st, packageSearchPURLs(query.Search, dropdowns.Ecosystems, dropdowns.Sources))
	if err != nil {
		fail(err)
		return feedFetch{}, err
	}
	if len(purls) > 0 {
		query.Search, query.Names = "", purls
	}
	windowed := !query.Since.IsZero() || !query.Until.IsZero()
	if windowed {
		query.Limit = feedWindowLimit
	}
	rows, err := catalogFeed(ctx, st, &query)
	if err != nil {
		fail(err)
		return feedFetch{}, err
	}
	truncated := windowed && len(rows) >= feedWindowLimit
	// A dual-use ruling settles no class in hopper, which still files the tool
	// under the scanners' own. A view of flagged files is not where it belongs.
	if len(query.Classes) > 0 && !slices.Contains(query.Classes, "benign") {
		rows = slices.DeleteFunc(rows, func(r store.FeedRow) bool { return r.Label == hopper.ReviewDualUse })
	}
	cited := rows
	if query.Also == nil && args.purlBase == "" {
		// Keep citation summaries for hostile rows on views without a cited lane.
		cited = nil
		for i := range rows {
			if rows[i].Cited && servedClass(&rows[i]) == "hostile" {
				cited = append(cited, rows[i])
			}
		}
	}
	sightings, err := sightingSummaries(ctx, st, cited, args.purlBase != "")
	if err != nil {
		fail(err)
		return feedFetch{}, err
	}
	rows, admitted := admitCited(rows, &query, args, sightings)
	if !windowed && len(rows) > feedLimit {
		rows = rows[:feedLimit]
	}
	// All listings mark a verdict that rose since the release before. Read
	// what that takes once per snapshot.
	opinions, baselines, err := listedOpinions(ctx, pool, rows)
	if err != nil {
		fail(err)
		return feedFetch{}, err
	}
	dbBreaker.success()
	recordDep(ctx, "hopper-db", "feed", "ok", feedStart)
	if n, stmts := queries.read(); n > queryBudget {
		logger.Warn("feed over its query budget", "key", feedCacheKey(args), "db_queries", n,
			"budget", queryBudget, "rows", len(rows), "ms", time.Since(feedStart).Milliseconds(), "statements", stmts)
	} else {
		logger.Debug("feed read", "key", feedCacheKey(args), "db_queries", n, "rows", len(rows), "ms", time.Since(feedStart).Milliseconds())
	}

	out := feedFetch{
		rows:       make([]feedRow, 0, len(rows)),
		ecosystems: dropdowns.Ecosystems,
		sources:    dropdowns.Sources,
		feeds:      dropdowns.Feeds,
		truncated:  truncated,
	}
	now := time.Now()
	var except []string
	if args.exceptLabels != "" {
		except = strings.Split(args.exceptLabels, ",")
	}
	for i := range rows {
		if slices.Contains(except, rows[i].Label) {
			continue
		}
		// Build the row straight from what the store returned. Every field the
		// feed shows is derivable from it, so there is no need to consult (and
		// churn) the shared per-SHA result cache.
		row := feedRowFromStore(&rows[i], now)
		if ops := opinions[rows[i].ID]; ops != nil {
			row.JudgeMarks = riseMarks(row.SHA256, verdictCrit(row.Classification, row.DualUse), ops, baselines)
			row.ClamAVHostile = clamAVHostile(ops)
		}
		if s, ok := sightings[string(rows[i].SHA256)]; ok {
			row.Accusers, row.Vetted, row.Reported, row.SightedAt = s.accusers, s.vetted, s.reported, s.earliest
		}
		// Belt-and-suspenders check that the row's class falls into the
		// requested set even after hopper's SQL filter. The criticality
		// argument may be a named band ("hostile") or a comparison
		// expression (">=1") — both go through criticalityClasses so we
		// compare against the same set the SQL filter used.
		if args.criticality != "" && !admitted[string(rows[i].SHA256)] {
			classes, ok := criticalityClasses(args.criticality)
			if !ok {
				continue
			}
			rowClass, ok := classificationClass(row.Classification)
			if !ok || !slices.Contains(classes, rowClass) {
				continue
			}
		}
		out.rows = append(out.rows, row)
	}
	sortFeedRows(out.rows)
	return out, nil
}

// sortFeedRows orders feed rows newest first, breaking equal-timestamp ties
// deterministically by SHA-256 (and filename when digests are absent in tests)
// so refreshes, head splices, and full rebuilds never permute rows.
func sortFeedRows(rows []feedRow) {
	slices.SortStableFunc(rows, func(a, b feedRow) int {
		return cmp.Or(
			b.AnalyzedAt.Compare(a.AnalyzedAt),
			cmp.Compare(a.SHA256, b.SHA256),
			cmp.Compare(a.Filename, b.Filename),
		)
	})
}

// sortCachedFeedSamples orders cached snapshot rows by the same total order as
// sortFeedRows (CreatedAt descending, then SHA-256 ascending).
func sortCachedFeedSamples(rows []cachedFeedSample) {
	slices.SortStableFunc(rows, func(a, b cachedFeedSample) int {
		return cmp.Or(
			b.CreatedAt.Compare(a.CreatedAt),
			cmp.Compare(a.SHA256, b.SHA256),
			cmp.Compare(a.Filename, b.Filename),
		)
	})
}

// sightedClasses are the atomscan classes at which a threat feed's citation
// alone admits a file to Malware: someone else named it, and our own scan
// agrees it is not benign.
var sightedClasses = []int{1, 2}

// admitCited keeps the rows q itself selects, and of those only its second
// page brought (FeedQuery.Also) the ones a citation admits. admitted holds
// the latter, by raw sha256: their class is not one the view asks for.
//
// Fallout takes every one: its grade judges them. Malware takes those a
// malicious or suspicious claim names. Cited alone is not enough: an advisory
// that calls a release vulnerable cites it too, and a legitimate package with
// a CVE is not malware. A file hopper labels good stays out whatever names
// it, as does one no sensitivity admits: sightings far outnumber labelled
// files among the newest, and would push the labelled ones off the page
// (2026-12-15: 5 of 500 rows survived the filter).
func admitCited(
	rows []store.FeedRow, q *store.FeedQuery, args *feedQueryArgs, sightings map[string]rowSighting,
) (kept []store.FeedRow, admitted map[string]bool) {
	if q.Also == nil {
		return rows, nil
	}
	admitted = map[string]bool{}
	kept = slices.DeleteFunc(rows, func(r store.FeedRow) bool {
		if (q.Label == "" || r.Label == q.Label) && slices.Contains(q.Classes, servedClass(&r)) {
			return false
		}
		if args.sighted && (r.Label == hopper.ReviewGood || r.Label == hopper.ReviewDualUse ||
			len(sightings[string(r.SHA256)].accusers) == 0 ||
			!sensMax.admitsMalware(r.Label == hopper.ReviewBad, r.FiresAt, r.Cutoff)) {
			return true
		}
		admitted[string(r.SHA256)] = true
		return false
	})
	logger.Debug("feed: cited rows admitted", "admitted", len(admitted), "rows", len(kept))
	return kept, admitted
}

// rowSighting summarizes the sightings of one row: the distinct sources that
// accuse it, sorted, the earliest accusing timestamp among them, whether one
// is a reviewed malware report at OSV or GHSA, and whether a malware report at
// OSV or OSSF covers it (reportsRelease).
type rowSighting struct {
	earliest time.Time
	accusers []string
	vetted   bool
	reported bool
}

// sightingSummaries returns the ledger summary for each cited row, keyed by
// raw sha256. Package listings also apply version-specific advisory verdicts
// to the rows before the snapshot is cached.
func sightingSummaries(ctx context.Context, st *store.Store, rows []store.FeedRow, packageView bool) (map[string]rowSighting, error) {
	subjects := make([]string, 0, 2*len(rows))
	for i := range rows {
		if !packageView && !rows[i].Cited {
			continue
		}
		subjects = append(subjects, hex.EncodeToString(rows[i].SHA256))
		if strings.HasPrefix(rows[i].Name, "pkg:") {
			subjects = append(subjects, rows[i].Name)
		}
	}
	slices.Sort(subjects)
	ledger, err := st.Sightings(ctx, slices.Compact(subjects))
	if err != nil {
		return nil, err
	}
	// Release-wide advisories can cover an artifact even when only its
	// package name is cited. Use the same ledger and policy as LookupFile,
	// without issuing an extra lookup per version.
	if packageView {
		for i := range rows {
			applyReleaseSightings(&rows[i], ledger)
		}
	}
	return summarizeSightings(rows, ledger), nil
}

func applyReleaseSightings(r *store.FeedRow, ledger map[string][]store.Sighting) {
	if r.Reviewed != "" || r.Label == hopper.ReviewDualUse || r.Class == "hostile" {
		return
	}
	claims := hopper.SightingsOfStore(ledger[hex.EncodeToString(r.SHA256)])
	claims = append(claims, hopper.SightingsOfStore(ledger[r.Name])...)
	if len(claims) == 0 {
		return
	}
	rec := &hopper.LookupRecord{FiresAt: r.FiresAt, Cutoff: r.Cutoff}
	if !hopper.Corroborate(rec, claims, r.Version) {
		return
	}
	class := classFromLevelAt(rec.FiresAt, r.Cutoff)
	if weakSighting(rec) {
		class = 1
	} else if rec.FiresAt == nil || (r.FiresAt != nil && *rec.FiresAt == *r.FiresAt) {
		return
	}
	if class > classIndex(r.Class) {
		r.Class = classificationName(class)
		r.FiresAt = rec.FiresAt
	}
}

// sightingTime returns when an external sighting was first known: the earlier
// of the source's PublishedAt and hopper's FirstSeen, or whichever is set.
func sightingTime(g *store.Sighting) time.Time {
	switch {
	case g.PublishedAt.IsZero():
		return g.FirstSeen
	case g.FirstSeen.IsZero():
		return g.PublishedAt
	case g.PublishedAt.Before(g.FirstSeen):
		return g.PublishedAt
	default:
		return g.FirstSeen
	}
}

// summarizeSightings sums up the ledger's claims about each cited row, keyed
// by raw sha256. ledger is keyed by subject, as Store.Sightings returns it.
func summarizeSightings(rows []store.FeedRow, ledger map[string][]store.Sighting) map[string]rowSighting {
	out := make(map[string]rowSighting)
	for i := range rows {
		r := &rows[i]
		if !r.Cited {
			continue
		}
		var s rowSighting
		consider := func(subject, version string) {
			claims := ledger[subject]
			sightings := hopper.SightingsOfStore(claims)
			for j := range claims {
				s.reported = s.reported || reportsRelease(&claims[j], version)
				g := &sightings[j]
				if !accuses(sightings, g, version) {
					continue
				}
				s.accusers = append(s.accusers, g.Source)
				// A package claim with no scope does not say it means this
				// release, so it accuses but does not vet.
				scoped := g.Affected != "" || !strings.HasPrefix(subject, "pkg:")
				s.vetted = s.vetted || scoped && g.Claim == hopper.ClaimMalicious && reviewedReport(g)
				if t := sightingTime(&claims[j]); !t.IsZero() && (s.earliest.IsZero() || t.Before(s.earliest)) {
					s.earliest = t
				}
			}
		}
		consider(hex.EncodeToString(r.SHA256), "")
		if strings.HasPrefix(r.Name, "pkg:") {
			consider(r.Name, r.Version)
		}
		if len(s.accusers) > 0 || s.reported {
			slices.Sort(s.accusers)
			s.accusers = slices.Compact(s.accusers)
			out[string(r.SHA256)] = s
		}
	}
	return out
}

// reportsRelease reports whether g is a malware report covering the release at
// version: one OSV publishes, or a pull request proposing one to OSSF, whose
// reports OSV publishes. The ledger does not say when a pull request was
// turned down, so that release stays reported. Unlike accuses it takes a range
// as covering every release, as the detail page does (Sighting.Covers): a
// release that may be reported is not one to call unreported. OSV spells Go's
// versions without their "v".
func reportsRelease(g *store.Sighting, version string) bool {
	if g.Source != "osv" && g.Source != "ossf" || g.Claim == string(hopper.ClaimVulnerable) {
		return false
	}
	c := hopper.Sighting{Subject: g.Subject, Affected: g.Affected}
	return c.Covers(version) || c.Covers(strings.TrimPrefix(version, "v"))
}

// accuses reports whether g, one of claims, is a malicious or suspicious claim
// naming the release at version. A digest claim names its one file. A package
// claim counts when it covers every release or lists this version exactly, bare
// or, as GHSA spells it, "= 1.2.3"; OSV spells Go's versions without their "v".
// Any other range needs the registry's index to resolve, so it never counts.
func accuses(claims []hopper.Sighting, g *hopper.Sighting, version string) bool {
	if g.Claim != hopper.ClaimMalicious && g.Claim != hopper.ClaimSuspicious {
		return false
	}
	if !strings.HasPrefix(g.Subject, "pkg:") {
		return true
	}
	switch strings.ReplaceAll(g.Affected, " ", "") {
	case "", hopper.AllVersions:
		return true
	case ">0", ">=0":
		// GHSA has no "*", so this is how it says every release. From a feed
		// nobody reviews it may only be a default, and beside releases the
		// same advisory names it means those: GHSA gives both for a real
		// package with one compromised release. Hopper's verdicts agree.
		return reviewedReport(g) && !slices.ContainsFunc(claims, func(o hopper.Sighting) bool {
			return o.Source == g.Source && o.URL == g.URL && o.Subject == g.Subject &&
				o.Affected != "" && !strings.ContainsAny(o.Affected, "<>^~*")
		})
	default:
	}
	if version == "" {
		return false
	}
	for v := range strings.SplitSeq(g.Affected, ",") {
		v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "="))
		if v == version || v == strings.TrimPrefix(version, "v") {
			return true
		}
	}
	return false
}

// reviewedReport reports whether g is OSV's or GHSA's, and a person reviewed it
// before it was published.
func reviewedReport(g *hopper.Sighting) bool {
	return (g.Source == "osv" || g.Source == "ghsa") && g.Basis == hopper.BasisReviewed
}

func feedRowsFromSnapshot(snapshot cachedFeedSnapshot) []feedRow {
	rows := make([]feedRow, 0, len(snapshot.Rows))
	now := time.Now()
	for i := range snapshot.Rows {
		sample := &snapshot.Rows[i]
		row := feedRow{
			SHA256:         sample.SHA256,
			SHA256Short:    shortSHA(sample.SHA256),
			Filename:       sample.Filename,
			Classification: sample.Classification,
			Probability:    sample.Probability,
			SuspiciousT:    sample.SuspiciousT,
			HostileT:       sample.HostileT,
			Formula:        sample.Formula,
			Shape:          sample.Shape,
			FileType:       sample.FileType,
			Source:         sample.Source,
			Feed:           sample.Feed,
			Ecosystem:      sample.Ecosystem,
			Sources:        sample.Sources,
			Feeds:          sample.Feeds,
			Package:        sample.Package,
			Version:        sample.Version,
			PURLBase:       sample.PURLBase,
			RegistryTitle:  sample.RegistryTitle,
			Desc:           sample.Desc,
			Blurb:          sample.Blurb,
			Users:          formatCount(sample.Downloads),
			Downloads:      sample.Downloads,
			Why:            sample.Why,
			Conf:           sample.Conf,
			TopTraits:      sample.TopTraits,
			LLMGrade:       sample.LLMGrade,
			JudgeMarks:     sample.JudgeMarks,
			Corroborated:   sample.Corroborated,
			ClamAVHostile:  sample.ClamAVHostile,
			Reported:       sample.Reported,
			DualUse:        sample.DualUse,
			ReviewedBad:    sample.ReviewedBad,
			ReviewedGood:   sample.ReviewedGood,
			LabelBad:       sample.LabelBad,
			FiresAt:        sample.FiresAt,
			Cutoff:         sample.Cutoff,
			Accusers:       sample.Accusers,
			Vetted:         sample.Vetted,
			Published:      sample.Published,
			ModTime:        sample.ModTime,
			SightedAt:      sample.SightedAt,
			URLHost:        sample.URLHost,
			AnalyzedAt:     sample.CreatedAt,
			AnalyzedDate:   feedDate(sample.CreatedAt, now),
			TimeAgo:        timeAgo(now.Sub(sample.CreatedAt)),
			Fresh:          now.Sub(sample.CreatedAt) < freshAge,
		}
		row.BadgeURL = badgeURL(&row, listFilter{}, firehoseURL)
		rows = append(rows, row)
	}
	return rows
}

// feedStaticPrecacheEcosystems is the baseline set of ecosystem feeds the static
// tier keeps warm regardless of traffic — the high-volume language ecosystems,
// so their landing pages are never cold for a first visitor. Lower-traffic
// ecosystems rely on the hot tier (once visited) and the on-demand cache.
var feedStaticPrecacheEcosystems = []string{
	"javascript", "python", "ruby", "rust", "go", "java", "php",
}

// feedBaselineViews are the views the hot tier rebuilds whatever the traffic:
// the unfiltered view, the criticality views and the feeds-only views. Each
// reads in well under a second (bilbo, 2026-12-11). The live tier owns the
// Malware list; everything else is cached on demand.
var feedBaselineViews = []feedQueryArgs{
	{criticality: "hostile"},
	{},
	{criticality: "suspicious"},
	{criticality: ">=1"},
	{criticality: "benign"},
	{feedsOnly: true, criticality: "hostile"},
	{feedsOnly: true},
}

// feedEcosystemViews are the views the static tier sweeps: each static
// ecosystem's hostile view. Some are slow (ruby and rust took 14-42 s on
// bilbo, 2026-12-11), which is why they are not rebuilt with the baseline.
var feedEcosystemViews = func() []feedQueryArgs {
	v := make([]feedQueryArgs, 0, len(feedStaticPrecacheEcosystems))
	for _, eco := range feedStaticPrecacheEcosystems {
		v = append(v, feedQueryArgs{ecosystem: eco, criticality: "hostile"})
	}
	return v
}()

// refreshFeedCacheLoop runs the feed pre-cache: a live loop that keeps the
// Atom feeds and the front page current, a hot loop that keeps the
// most-visited views fresh, and a static loop that sweeps the baseline set.
// It is the single entry point launched at startup; each tier runs in its own
// goroutine so a slow sweep in one can't stall the others.
func refreshFeedCacheLoop(ctx context.Context) {
	if feedCache == nil {
		return
	}
	go feedLivePrecacheLoop(ctx)
	go feedHotPrecacheLoop(ctx)
	feedStaticPrecacheLoop(ctx)
}

// liveFeedArgs are the views the live tier keeps current at now: the Malware
// list, and every rolling seven-day fallout window some reader's zone is in.
// Civil time zones span UTC-12 to UTC+14, so at any instant two (or between
// 10:00 and 12:00 UTC, three) calendar dates are "today" somewhere on earth.
func liveFeedArgs(now time.Time) []feedQueryArgs {
	utc := now.UTC()
	first := falloutDayStart(utc.Add(-12 * time.Hour))
	last := falloutDayStart(utc.Add(14 * time.Hour))
	live := []feedQueryArgs{malwareArgs(false)}
	for day := first; !day.After(last); day = day.AddDate(0, 0, 1) {
		live = append(live, falloutWeekOf(day, utc).snapshotArgs())
	}
	return live
}

// feedLivePrecacheLoop keeps liveFeedArgs current: a head splice every
// feedHeadInterval, and a full rebuild every feedLivePrecacheInterval —
// counted in ticks, not by the snapshot's age, since an entry built on one
// tick is always a little younger than the interval at the next. A view with
// no snapshot to splice into, or whose head read was cut short, is rebuilt in
// full. Runs once immediately so the views are warm at startup.
func feedLivePrecacheLoop(ctx context.Context) {
	fullEvery := int(feedLivePrecacheInterval / feedHeadInterval)
	ticker := time.NewTicker(feedHeadInterval)
	defer ticker.Stop()
	for tick := 0; ; tick++ {
		now := time.Now().UTC()
		live := liveFeedArgs(now)
		for i := range live {
			a := &live[i]
			if tick%fullEvery != 0 {
				spliced, err := spliceFeedHead(ctx, a, now)
				if err != nil {
					logger.Warn("feed head refresh failed", "key", feedCacheKey(a), "error", err)
					continue
				}
				if spliced {
					continue
				}
			}
			if err := storeFeedSnapshot(ctx, a); err != nil {
				logger.Warn("feed live pre-cache refresh failed", "key", feedCacheKey(a), "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// spliceFeedHead re-reads the rows of a's view that arrived in the last
// feedHeadWindow and puts them in place of the cached snapshot's rows from
// the same span, leaving the older rows as the last full build read them. The
// two spans split on created_at exactly as hopper's since bound does, so no
// row is lost or doubled. It reports false, changing nothing, when there is
// no snapshot to splice into or the head read stopped short of its window.
func spliceFeedHead(ctx context.Context, a *feedQueryArgs, now time.Time) (bool, error) {
	key := feedCacheKey(a)
	snap, found, err := feedCache.Get(ctx, key)
	if err != nil || !found {
		return false, nil //nolint:nilerr // a miss or a cache fault: the caller rebuilds in full
	}
	head := *a
	if since := now.Add(-feedHeadWindow); since.After(head.since) {
		head.since = since
	}
	fetch, err := loadFeedRowsFromHopper(ctx, &head)
	if err != nil {
		return false, err
	}
	if fetch.truncated {
		return false, nil
	}
	rows := spliceFeedRows(cachedFeedSamplesFromRows(fetch.rows), snap.Rows, head.since, a.since.IsZero() && a.until.IsZero())
	snap.Rows, snap.GeneratedAt = rows, time.Now()
	if encoded, err := json.Marshal(snap); err == nil {
		snap.Bytes = len(encoded)
	}
	if err := feedCache.SetTTL(ctx, key, snap, feedCacheTTLFor(a)); err != nil {
		return false, err
	}
	if feedStaleCache != nil {
		if err := feedStaleCache.SetTTL(context.WithoutCancel(ctx), key, snap, feedStaleTTL); err != nil {
			logger.Debug("feed stale-cache store failed", "key", key, "error", err)
		}
	}
	logger.Debug("feed head spliced", "key", key, "head", len(fetch.rows), "rows", len(rows))
	return true, nil
}

// spliceFeedRows is head, every row created at or after since, followed by
// the rows of old created before it, ordered canonically (newest CreatedAt
// first, then SHA-256) so head splices match full rebuilds even when
// concurrent writers interleave sample IDs and timestamps. capped trims the
// result to feedLimit, the length a view read without a window holds.
func spliceFeedRows(head, old []cachedFeedSample, since time.Time, capped bool) []cachedFeedSample {
	inHead := make(map[string]bool, len(head))
	rows := make([]cachedFeedSample, 0, len(head)+len(old))
	for i := range head {
		if sha := head[i].SHA256; sha != "" {
			if inHead[sha] {
				continue
			}
			inHead[sha] = true
		}
		rows = append(rows, head[i])
	}
	for i := range old {
		if !old[i].CreatedAt.Before(since) {
			continue
		}
		if sha := old[i].SHA256; sha != "" && inHead[sha] {
			continue
		}
		rows = append(rows, old[i])
	}
	sortCachedFeedSamples(rows)
	if capped && len(rows) > feedLimit {
		rows = rows[:feedLimit]
	}
	return rows
}

// falloutPrecacheWeeks is how many weeks of the log are kept warm: the current
// one plus the ones a reader reaches by walking back. Beyond a few the odds of
// a visit stop justifying a 14-second query per sweep.
const falloutPrecacheWeeks = 4

// falloutArchiveWarmAge is how stale a finished week's snapshot may get before
// the sweep rebuilds it. Long, because the rows behind it are settled; the
// point of the refresh is to survive a cache eviction, not to see new data.
const falloutArchiveWarmAge = 12 * time.Hour

// feedStaticPrecacheLoop sweeps feedEcosystemViews every
// feedStaticPrecacheInterval, along with the fallout weeks behind the current
// one. Runs once immediately so they are warm at startup.
func feedStaticPrecacheLoop(ctx context.Context) {
	sweep := func() {
		for i := range feedEcosystemViews {
			v := &feedEcosystemViews[i]
			if err := refreshFeedCacheEntry(ctx, v, feedStaticPrecacheInterval); err != nil {
				logger.Warn("feed static pre-cache refresh failed", "key", feedCacheKey(v), "error", err)
			}
		}
		// The seven-day windows behind the current one, which the live tier
		// keeps. The window query is the whole cost of a fallout render (14s
		// cold on a busy archive window, against 6ms to build the view from
		// its rows), and "Older 7 days ›" is the one link the page offers — so
		// the reader who follows it should not be the one who pays for the
		// query. A finished window does not change, so it is warmed once and
		// then left alone.
		now := time.Now().UTC()
		week := falloutWeekOf(now, now)
		for range falloutPrecacheWeeks - 1 {
			week = falloutWeekOf(week.Start.AddDate(0, 0, -1), now)
			args := week.snapshotArgs()
			if err := refreshFeedCacheEntry(ctx, &args, falloutArchiveWarmAge); err != nil {
				logger.Warn("fallout week pre-cache refresh failed", "key", feedCacheKey(&args), "error", err)
			}
		}
	}
	sweep()
	ticker := time.NewTicker(feedStaticPrecacheInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// feedHotPrecacheLoop refreshes feedBaselineViews and the top
// feedHotPrecacheCount most-requested structured pivots every
// feedHotPrecacheInterval. A pivot that is also a baseline view was just
// rebuilt, and is skipped. Runs once immediately so the baseline is warm at
// startup; there is no traffic to rank yet.
func feedHotPrecacheLoop(ctx context.Context) {
	sweep := func() {
		views := append(slices.Clone(feedBaselineViews), feedPopular.top(feedHotPrecacheCount)...)
		for i := range views {
			v := &views[i]
			if err := refreshFeedCacheEntry(ctx, v, feedHotPrecacheInterval); err != nil {
				logger.Warn("feed hot pre-cache refresh failed", "key", feedCacheKey(v), "error", err)
			}
		}
	}
	sweep()
	ticker := time.NewTicker(feedHotPrecacheInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// refreshFeedCacheEntry no-ops when the cached entry is younger than half of
// interval, the tier's tick, so one loop doesn't rebuild a key another just
// warmed. Half, not all: an entry a tier built on its last tick is a hair
// either side of interval old at the next, and skipping it there would stretch
// every refresh to two ticks. Otherwise it runs the live hopper query and
// writes a fresh snapshot. On-demand requests for the same key may race this loader
// through their own fido.Fetch path; both produce consistent snapshots, so the
// rare duplicate hopper query is benign.
func refreshFeedCacheEntry(ctx context.Context, a *feedQueryArgs, interval time.Duration) error {
	if snapshot, found, err := feedCache.Get(ctx, feedCacheKey(a)); err == nil && found {
		if time.Since(snapshot.GeneratedAt) < interval/2 {
			return nil
		}
	}
	return storeFeedSnapshot(ctx, a)
}

// storeFeedSnapshot runs the live hopper query for a and caches the result.
func storeFeedSnapshot(ctx context.Context, a *feedQueryArgs) error {
	key := feedCacheKey(a)
	start := time.Now()
	snapshot, err := buildFeedSnapshot(ctx, a)
	if err != nil {
		return err
	}
	if err := feedCache.SetTTL(ctx, key, snapshot, feedCacheTTLFor(a)); err != nil {
		return err
	}
	logger.Debug("feed pre-cache refreshed", "key", key, "rows", len(snapshot.Rows),
		"duration", time.Since(start).Round(time.Millisecond))
	return nil
}

// feedPopularity tracks how often each structured feed pivot is requested, so
// the hot pre-cache tier can keep genuinely-popular ecosystem and severity views
// warm. Free-text searches and formula filters are excluded — their key space is
// unbounded and one-off, not worth pre-warming — as is the source dimension, so
// a javascript visit with any source filter still counts toward the plain view.
type feedPopularity struct {
	counts map[feedQueryArgs]uint64
	mu     sync.Mutex
}

// feedPopularityCap bounds the tracked key set so cycling through distinct
// pivots can't grow it without bound; past the cap only already-seen keys keep
// counting. The real structured key space (ecosystems × criticalities × feeds)
// is well under this.
const feedPopularityCap = 512

var feedPopular = &feedPopularity{counts: make(map[feedQueryArgs]uint64)}

// record bumps the visit count for the structured form of a, ignoring free-text
// and source dimensions. A no-op for search queries.
func (p *feedPopularity) record(a *feedQueryArgs) {
	if a.search != "" || a.shape != "" {
		return
	}
	key := feedQueryArgs{
		ecosystem: a.ecosystem, criticality: a.criticality, feedsOnly: a.feedsOnly,
		label: a.label, exceptLabels: a.exceptLabels, sighted: a.sighted,
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts[key] == 0 && len(p.counts) >= feedPopularityCap {
		return
	}
	p.counts[key]++
}

// top returns the n most-requested pivots, most-popular first (ties broken by
// cache key for a stable order).
func (p *feedPopularity) top(n int) []feedQueryArgs {
	p.mu.Lock()
	type entry struct {
		args  feedQueryArgs
		count uint64
	}
	entries := make([]entry, 0, len(p.counts))
	for a, c := range p.counts {
		entries = append(entries, entry{a, c})
	}
	p.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].count != entries[j].count {
			return entries[i].count > entries[j].count
		}
		return feedCacheKey(&entries[i].args) < feedCacheKey(&entries[j].args)
	})
	if len(entries) > n {
		entries = entries[:n]
	}
	out := make([]feedQueryArgs, len(entries))
	for i := range entries {
		out[i] = entries[i].args
	}
	return out
}

func cachedFeedSamplesFromRows(rows []feedRow) []cachedFeedSample {
	samples := make([]cachedFeedSample, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		samples = append(samples, cachedFeedSample{
			SHA256:         row.SHA256,
			Filename:       row.Filename,
			Classification: row.Classification,
			Probability:    row.Probability,
			SuspiciousT:    row.SuspiciousT,
			HostileT:       row.HostileT,
			Formula:        row.Formula,
			Shape:          row.Shape,
			FileType:       row.FileType,
			Source:         row.Source,
			Feed:           row.Feed,
			Ecosystem:      row.Ecosystem,
			Sources:        row.Sources,
			Feeds:          row.Feeds,
			Package:        row.Package,
			Version:        row.Version,
			PURLBase:       row.PURLBase,
			RegistryTitle:  row.RegistryTitle,
			Desc:           row.Desc,
			Blurb:          row.Blurb,
			Downloads:      row.Downloads,
			Published:      row.Published,
			ModTime:        row.ModTime,
			SightedAt:      row.SightedAt,
			Why:            row.Why,
			Conf:           row.Conf,
			TopTraits:      row.TopTraits,
			LLMGrade:       row.LLMGrade,
			JudgeMarks:     row.JudgeMarks,
			Corroborated:   row.Corroborated,
			ClamAVHostile:  row.ClamAVHostile,
			Reported:       row.Reported,
			DualUse:        row.DualUse,
			ReviewedBad:    row.ReviewedBad,
			ReviewedGood:   row.ReviewedGood,
			LabelBad:       row.LabelBad,
			FiresAt:        row.FiresAt,
			Cutoff:         row.Cutoff,
			Accusers:       row.Accusers,
			Vetted:         row.Vetted,
			URLHost:        row.URLHost,
			CreatedAt:      row.AnalyzedAt,
		})
	}
	return samples
}

// truncDesc caps a registry short description to one feed-row line, cutting
// on a rune boundary with an ellipsis. Applied before the snapshot is cached
// so oversized listings never inflate the stored rows.
func truncDesc(s string) string {
	const maxRunes = 140
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
}

// formatCount renders a positive count with thousands separators for the
// install-count chip ("412,033"); zero and negative values render as "" so
// the template omits the chip when the marketplace figure is unknown.
func formatCount(n int64) string {
	if n <= 0 {
		return ""
	}
	s := strconv.FormatInt(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// freshAge is how long a row's time reads in ink: the hour a reader has not
// yet seen.
const freshAge = time.Hour

// feedDate formats t for a list's time gutter: an age under a day ("7m",
// "3h"), a short date in the server's local timezone after.
func feedDate(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return t.Local().Format("2 Jan") //nolint:gosmopolitan // server-local rendering is intentional for the public feed
}

// errSampleNotEligible represents Hopper's conflict response to a requeue request.
var errSampleNotEligible = errors.New("sample not found, is an archive child, is marked skip, or is within the rescan cooldown")

// tokenBucket is a minimal global rate limiter. Tokens refill continuously
// at refillRate per second up to capacity; Allow consumes one token and
// returns false when none are available. Safe for concurrent use.
//
// Used to cap aggregate pressure from public rescan requests.
type tokenBucket struct {
	last       time.Time
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
}

func newTokenBucket(refillPerSec, capacity float64) *tokenBucket {
	return &tokenBucket{
		last:       time.Now(),
		tokens:     capacity,
		capacity:   capacity,
		refillRate: refillPerSec,
	}
}

// Allow consumes one token if available, returning true on success.
func (b *tokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * b.refillRate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// refreshLimiter caps the global refresh request rate at 1/sec sustained
// with a burst of 10 (so several operators can each click once without
// being blocked, but sustained pressure is throttled to the configured
// rate). See handleRefresh for use.
var refreshLimiter = newTokenBucket(1.0, 10)

// requestRefresh sends the sample through Beamline's refresh path. Beamline
// bypasses its edge/KV reads; Scan then accepts Hopper's verdict only when its
// traits version matches the worker, otherwise it fetches Hopper's immutable
// bytes and analyzes them. The response body is drained in the background so
// a long Scan stream remains alive after this short operator request returns.
// The bool reports that the verdict was already current, allowing the browser to
// reload instead of waiting for a strictly newer analyzed_at timestamp.
func requestRefresh(ctx context.Context, sha string) (bool, error) {
	target := beamlineAnalyzeURL()
	if target == "" {
		return false, errors.New("beamline API URL is invalid")
	}
	u, err := url.Parse(target)
	if err != nil {
		return false, fmt.Errorf("parse beamline refresh URL: %w", err)
	}
	q := u.Query()
	q.Set("sha256", sha)
	q.Set("refresh", "1")
	u.RawQuery = q.Encode()

	// Detach from the browser request before opening the stream. Once Beamline
	// accepts it, the analysis and its cache fills must survive this handler
	// returning its small JSON acknowledgement.
	streamCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), uploadIngestTimeout+time.Minute)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, u.String(), http.NoBody)
	if err != nil {
		cancel()
		return false, fmt.Errorf("build beamline refresh request: %w", err)
	}
	req.ContentLength = 0
	start := time.Now()
	resp, err := beamlineClient.Do(req) //nolint:bodyclose // the accepted streaming body is closed by its drain goroutine
	if err != nil {
		cancel()
		recordDep(ctx, "beamline-api", "refresh", "error", start)
		return false, fmt.Errorf("beamline refresh request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close() //nolint:errcheck // best-effort
		recordDep(ctx, "beamline-api", "refresh", "error", start)
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096)) //nolint:errcheck // diagnostics only
		cancel()
		return false, fmt.Errorf("beamline refresh status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	recordDep(ctx, "beamline-api", "refresh", "ok", start)
	// Scan's own index holds only verdicts of its current traits, so an answer
	// from it is as current as Hopper's: nothing newer is coming to wait for.
	var current bool
	switch resp.Header.Get("X-Beamline-Source") {
	case "scan:index", "scan:primary", "scan:replica":
		current = true
	}
	go func() {
		defer cancel()
		defer resp.Body.Close() //nolint:errcheck // best-effort
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxLitmusResponseBytes)); err != nil {
			logger.Warn("beamline refresh stream ended early", "sha256", sha, "error", err)
		}
	}()
	// Invalidate every prism-local cache keyed on this sha so the next
	// GET /file/<sha> rebuilds the whole page from Hopper's current state
	// instead of serving the stale rendered view. The aux caches now hold a
	// 24-hour TTL, so without this a refresh wouldn't surface for a day.
	// Failures are not fatal — the next refresh window picks up the new
	// state — but worth logging.
	invalidateSampleCaches(ctx, sha, "refresh")
	return current, nil
}

// isHardRefresh reports whether the request is a browser hard reload
// (Cmd-Shift-R / Ctrl-F5). Browsers send Cache-Control: no-cache on a hard
// reload (Chrome and friends also send Pragma: no-cache); we honor that as the
// user's explicit "skip the cache, rebuild, and repopulate" signal. A normal
// reload sends max-age=0, which we deliberately ignore so it still hits cache.
//
// Only a person at a browser gets that power. Uptime monitors and scrapers send
// no-cache on every request: UptimeRobot alone forced a ~2-minute rebuild of
// the current Fallout week every 5 minutes (stalling every visitor who joined
// that rebuild), and spoofed-Chrome scrapers wiped per-sample caches thousands
// of times a day. Their no-cache is ignored and they are served from cache.
func isHardRefresh(r *http.Request) bool {
	if !requestsNoCache(r) {
		return false
	}
	if !isBrowserNavigation(r) {
		logger.Debug("ignoring no-cache from non-browser client",
			"path", r.URL.Path,
			"sec_fetch_mode", r.Header.Get("Sec-Fetch-Mode"),
			"user_agent", r.UserAgent(),
		)
		return false
	}
	return true
}

// requestsNoCache reports whether the request asks to bypass caches.
func requestsNoCache(r *http.Request) bool {
	if strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-cache") {
		return true
	}
	return strings.EqualFold(r.Header.Get("Pragma"), "no-cache")
}

// isBrowserNavigation reports whether the request looks like a person
// navigating in a real browser. Every current browser (Chrome 76+, Firefox 90+,
// Safari 16.4+) sends Sec-Fetch-Mode: navigate on a top-level load, including a
// hard reload; HTTP libraries, monitors, and most scrapers send no Fetch
// Metadata at all. That positive signal matters more than the User-Agent check:
// most cache-busting scrapers present a stock Windows Chrome UA. The UA
// denylist then catches self-identified bots that drive a real browser engine.
func isBrowserNavigation(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		return false
	}
	return !looksLikeBot(r.UserAgent())
}

// Tab panels are fetched by the existing document. Treat their same-origin
// fetch metadata like navigation metadata and keep the anonymous rate limits.
func isFileViewFetch(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		r.Header.Get("Sec-Fetch-Mode") != "same-origin" || r.Header.Get("Sec-Fetch-Dest") != "empty" {
		return false
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/file/")
	if !ok {
		return false
	}
	sha, ok := strings.CutSuffix(p, "/view")
	return ok && validSHA256(sha)
}

// botUAMarkers are lower-case User-Agent substrings that identify crawlers,
// monitors, headless browsers, and HTTP libraries.
var botUAMarkers = []string{
	"bot", "crawl", "spider", "slurp", "scrapy", "uptime", "monitor",
	"headless", "lightpanda", "phantomjs", "lighthouse", "pingdom", "statuscake",
	"playwright", "puppeteer", "selenium", "meta-externalagent", "anthropic-ai",
	"curl/", "wget/", "python", "aiohttp", "httpx", "go-http-client", "okhttp",
	"java/", "node-fetch", "axios/", "undici", "libwww", "httpclient",
	"facebookexternalhit", "zgrab", "nuclei",
}

// hasBotUAMarker reports whether ua explicitly self-identifies as automation
// via one of botUAMarkers (false for an empty UA).
func hasBotUAMarker(ua string) bool {
	if ua == "" {
		return false
	}
	ua = strings.ToLower(ua)
	for _, m := range botUAMarkers {
		if strings.Contains(ua, m) {
			return true
		}
	}
	return false
}

// looksLikeBot reports whether ua is empty or self-identifies as automation.
func looksLikeBot(ua string) bool {
	return ua == "" || hasBotUAMarker(ua)
}

// hasBrowserAccept reports whether the Accept header matches a real browser
// document navigation. Every current browser (Chrome, Edge, Firefox, Safari)
// advertises both text/html and application/xhtml+xml on page loads; HTTP
// libraries and naive scrapers typically send */*, empty, text/html alone, or
// application/json.
func hasBrowserAccept(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") && strings.Contains(accept, "application/xhtml+xml")
}

// botReason classifies a GET/HEAD document request as automated traffic and
// returns a bounded reason label ("ua", "accept", "fetch_meta", "lang"), or ""
// when the request carries the consistent header set of a real browser
// navigation or a same-origin tab fetch.
func botReason(r *http.Request) string {
	if looksLikeBot(r.UserAgent()) {
		return "ua"
	}
	viewFetch := isFileViewFetch(r)
	browserAccept := hasBrowserAccept(r) || (viewFetch && acceptsHTML(r))
	if !browserAccept {
		return "accept"
	}
	if r.Header.Get("Sec-Fetch-Mode") != "navigate" && !viewFetch {
		return "fetch_meta"
	}
	if strings.TrimSpace(r.Header.Get("Accept-Language")) == "" {
		return "lang"
	}
	return ""
}

// invalidateSampleCaches drops every per-sha cache entry for sha: the rendered
// result, its external report, and its parent-archive list. Used by rescan and
// by a hard refresh, so a forced reload rebuilds the page top to bottom.
func invalidateSampleCaches(ctx context.Context, sha, reason string) {
	for _, c := range []struct {
		del  func(context.Context, string) error
		name string
	}{
		{name: "result", del: func(ctx context.Context, sha string) error {
			if cache == nil {
				return nil
			}
			return cache.Delete(ctx, sha)
		}},
		{name: "report", del: func(ctx context.Context, sha string) error {
			if reportCache == nil {
				return nil
			}
			return reportCache.Delete(ctx, sha)
		}},
		{name: "parents", del: func(ctx context.Context, sha string) error {
			if parentArchiveCache == nil {
				return nil
			}
			return parentArchiveCache.Delete(ctx, sha)
		}},
		{name: "members", del: func(ctx context.Context, sha string) error {
			if membersCache == nil {
				return nil
			}
			return membersCache.Delete(ctx, membersKey(sha))
		}},
	} {
		if err := c.del(ctx, sha); err != nil {
			logger.Debug("sample cache invalidation failed", "sha256", sha, "cache", c.name, "reason", reason, "error", err)
		}
	}
}

// criticalityClasses translates a UI/URL criticality token into the litmus
// class integers the feed query filters on. Accepts either named bands
// ("benign"/"suspicious"/"hostile") or comparison expressions over the
// raw class number (0=benign, 1=suspicious, 2=hostile), so a caller that
// wants "suspicious or hostile" writes ">=1" instead of inventing a new
// token. Unrecognized inputs return (nil, false).
//
// Supported grammar:
//
//	benign | suspicious | hostile      named single bands
//	N | =N                              exact class number
//	>=N | >N                            class >= / > N
//	<=N | <N                            class <= / < N
func criticalityClasses(criticality string) ([]int, bool) {
	switch criticality {
	case "benign":
		return []int{0}, true
	case "suspicious":
		return []int{1}, true
	case "hostile":
		return []int{2}, true
	}
	op, n, ok := parseCritExpr(criticality)
	if !ok {
		return nil, false
	}
	// Litmus emits only 0/1/2. We accept any N but clamp the resulting
	// set to that universe so e.g. `>=0` doesn't become "ignore filter".
	all := [...]int{0, 1, 2}
	var keep []int
	for _, c := range all {
		hit := false
		switch op {
		case "=":
			hit = c == n
		case ">=":
			hit = c >= n
		case ">":
			hit = c > n
		case "<=":
			hit = c <= n
		case "<":
			hit = c < n
		}
		if hit {
			keep = append(keep, c)
		}
	}
	if len(keep) == 0 {
		return nil, false
	}
	return keep, true
}

// classificationClass is the inverse of classificationName: map the
// display string back to the underlying litmus class integer.
func classificationClass(name string) (int, bool) {
	switch name {
	case "benign":
		return 0, true
	case "suspicious":
		return 1, true
	case "hostile":
		return 2, true
	default:
		return 0, false
	}
}

// classLabel is the inverse of classificationClass: the lowercase verdict name
// for a 0/1/2 severity class. Unknown classes render as "unknown".
func classLabel(class int) string {
	switch class {
	case 0:
		return "benign"
	case 1:
		return "suspicious"
	case 2:
		return "hostile"
	default:
		return "unknown"
	}
}

// verdictTip builds the hover text for the level percentage badge: the
// strictest sensitivity that catches the sample and the false-positive rate it
// fired at, e.g. "Detected at S0 (FPR 12/100M)". A level looser than every
// sensitivity reads "Detected past S9". The badge renders only for a non-benign
// level (non-nil, != -1), so an empty string is returned otherwise. When an LLM
// interpretation pass moved the verdict off the raw ML class, the tip also
// names the disagreement: "...; ML rated as hostile, LLM downgraded to suspicious".
//
// own is atomscan's level when other evidence raised the verdict past it
// (storedResult.OwnLevel), nil otherwise. The tip then gives both, since the
// lists grade a file on atomscan's: "Raised to S0 (FPR 1/100M) by other
// evidence; atomscan alone: S8 (FPR 2288/100M)".
func verdictTip(level, own *int, cutoff *uint16, rawClass *int, llm llmInterpretation) string {
	if level == nil || *level < 0 {
		return ""
	}
	at := func(l int) string { return fmt.Sprintf("%s (FPR %d/100M)", sensitivityLabel(l, cutoff), l) }
	tip := strings.Replace("Detected at "+at(*level), "at past", "past", 1)
	if own != nil {
		alone := "benign"
		if *own >= 0 {
			alone = at(*own)
		}
		tip = "Raised to " + at(*level) + " by other evidence; atomscan alone: " + alone
	}
	if llm.Grade != "" && rawClass != nil {
		if outClass, ok := classificationClass(llm.Outcome); ok && outClass != *rawClass {
			dir := "escalated"
			if outClass < *rawClass {
				dir = "downgraded"
			}
			tip += fmt.Sprintf("; ML rated as %s, LLM %s to %s", classLabel(*rawClass), dir, llm.Outcome)
		}
	}
	return tip
}

// parseBoolQuery treats common truthy strings ("1", "true", "yes", "on") as
// true and everything else (including empty) as false. Used for opt-in URL
// flags where we'd rather accept "/?feeds=1" and "/?feeds=true" alike than
// be strict about a single form.
func parseBoolQuery(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// parseCritExpr matches "[op]N" where op ∈ {=, >, >=, <, <=} (default =).
// Returns the operator, integer, and whether the input parsed.
func parseCritExpr(s string) (op string, n int, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, false
	}
	op = "="
	switch {
	case strings.HasPrefix(s, ">="):
		op, s = ">=", s[2:]
	case strings.HasPrefix(s, "<="):
		op, s = "<=", s[2:]
	case strings.HasPrefix(s, ">"):
		op, s = ">", s[1:]
	case strings.HasPrefix(s, "<"):
		op, s = "<", s[1:]
	case strings.HasPrefix(s, "="):
		s = s[1:]
	}
	s = strings.TrimSpace(s)
	v, err := strconv.Atoi(s)
	if err != nil {
		return "", 0, false
	}
	return op, v, true
}

func normalizeCriticality(criticality string) string {
	criticality = strings.ToLower(strings.TrimSpace(criticality))
	if _, ok := criticalityClasses(criticality); ok {
		return criticality
	}
	return ""
}

// feedTrait is one of a row's headline traits, ready for the chip the feed
// renders: the display text (last directory + leaf of the cleave trait path,
// "exfil.dns-tunnel" — or, for a dependency verdict, the phrase naming what
// the verdict is inherited from), the full detail for the tooltip, and the
// criticality class for the colored dot. Href, when set, links the chip to
// the dependency's own record.
type feedTrait struct {
	ID   string
	Full string
	Crit string
	Href string
}

// headlineTrait is one of a file's strongest traits as hopper serves them: atomscan's
// verdict summary "top" (store.Finding), with the dependency identity scan pins
// on a dependency verdict's trait when it carries one.
type headlineTrait struct {
	ID   string          `json:"id"`
	Dep  json.RawMessage `json:"dep,omitempty"`
	Crit int             `json:"crit"`
}

// parseTopTraits decodes a file's strongest traits (JSON []headlineTrait)
// into display-ready chips, deduped by chip ID — named traits from the same
// rule file share a truncated label, and one chip per label is enough, while
// dependency chips naming different packages all survive. The column is
// crit-sorted, so the survivor is the highest-criticality entry. Empty or
// malformed input yields nil — the row simply renders without a traits line.
func parseTopTraits(raw string) []feedTrait {
	if raw == "" {
		return nil
	}
	var top []headlineTrait
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		return nil
	}
	chips := make([]feedTrait, 0, len(top))
	for _, t := range top {
		if t.ID == "" {
			continue
		}
		chip := feedTrait{ID: traitChipID(t.ID), Full: t.ID, Crit: critIntToString(t.Crit)}
		if dep, ok := parseDepIdentity(t.Dep); ok {
			chip = dependencyChip(t.ID, dep, chip)
		}
		if slices.ContainsFunc(chips, func(c feedTrait) bool { return c.ID == chip.ID }) {
			continue
		}
		chips = append(chips, chip)
	}
	return chips
}

// depIdentity is the machine-readable identity scan pins on its synthetic
// fetch/dependency-verdict trait and hopper forwards opaquely: the reference
// locator (PURL or URL) the dependency was declared at, the fetched payload's
// sha256, and its sniffed file type.
type depIdentity struct {
	Locator string `json:"locator"`
	SHA     string `json:"sha"`
	Type    string `json:"type"`
}

// parseDepIdentity decodes a top trait's dep field. ok is false when it is
// absent (every ordinary trait, and dependency verdicts scanned before scan
// emitted the field) or malformed — the caller keeps the generic id chip.
func parseDepIdentity(raw json.RawMessage) (depIdentity, bool) {
	var dep depIdentity
	if len(raw) == 0 || json.Unmarshal(raw, &dep) != nil || dep.Locator == "" {
		return depIdentity{}, false
	}
	return dep, true
}

// dependencyChip specializes a fetch/dependency-verdict chip with the
// dependency's identity: the text names the inherited verdict and where it
// comes from ("depends on hostile npm: zaboodle v1.49", "references hostile
// pe: x.y.z/x.exe"), the tooltip carries the full locator, and the chip links
// to the dependency's own record.
func dependencyChip(traitID string, dep depIdentity, base feedTrait) feedTrait {
	if eco, name, version, ok := purlCoords(dep.Locator); ok {
		base.ID = "depends on " + base.Crit + " " + eco + ": " + name
		if version != "" {
			base.ID += " v" + version
		}
	} else {
		kind := dep.Type
		if kind == "" || kind == "unknown" {
			kind = "dependency"
		}
		base.ID = "references " + base.Crit + " " + kind + ": " + urlCoords(dep.Locator)
	}
	// Locators are attacker-authored manifest strings; the cap keeps a
	// pathological one from blowing up the chip row or the atom summary.
	// The tooltip and the linked record carry the whole thing.
	base.ID = truncateRunes(base.ID, 80)
	base.Full = traitID + " — " + dep.Locator
	if validSHA256(dep.SHA) {
		base.Href = "/" + dep.SHA
	}
	return base
}

// purlCoords splits a PURL locator into the display coordinates for a
// dependency chip: the ecosystem (purl type), the package name (namespace
// kept — "@types/node", "debian/curl" — since it is part of the identity),
// and the version, percent-decoded for display. ok is false for a locator
// that isn't a PURL (a raw URL reference).
func purlCoords(locator string) (eco, name, version string, ok bool) {
	rest, found := strings.CutPrefix(locator, "pkg:")
	if !found {
		return "", "", "", false
	}
	eco, path, found := strings.Cut(rest, "/")
	if !found || eco == "" {
		return "", "", "", false
	}
	path, _, _ = strings.Cut(path, "?") // qualifiers never display
	path = strings.Trim(path, "/")
	// The version separator is an @ after the last /; an npm scope's leading
	// @ sits before one, so it can't be mistaken for a version.
	if i := strings.LastIndexByte(path, '@'); i > strings.LastIndexByte(path, '/') && i > 0 {
		version = path[i+1:]
		path = path[:i]
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	if decoded, err := url.PathUnescape(version); err == nil {
		version = decoded
	}
	if path == "" {
		return "", "", "", false
	}
	return eco, path, version, true
}

// urlCoords compacts a URL locator for chip display: host plus the final path
// segment ("x.y.z/x.exe"), or just the host when the path names nothing. A
// locator that doesn't parse as a URL displays raw.
func urlCoords(locator string) string {
	u, err := url.Parse(locator)
	if err != nil || u.Host == "" {
		return locator
	}
	if file := u.Path[strings.LastIndexByte(u.Path, '/')+1:]; file != "" {
		return u.Host + "/" + file
	}
	return u.Host
}

// truncateRunes caps s at n runes, marking the cut with an ellipsis.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n-1]) + "…"
}

// traitChipID compacts a cleave trait path for a feed chip: the last two
// path segments ("objectives/exfil/dns-tunnel" → "exfil.dns-tunnel") —
// recognizable without the taxonomy root. A "::name" suffix (a named trait
// inside a multi-trait rule file) is dropped; the full ID stays in the chip's
// tooltip. (Distinct from traitDisplayID, which keeps every segment for the
// Traits tab.)
func traitChipID(id string) string {
	id, _, _ = strings.Cut(id, "::")
	parts := strings.Split(id, "/")
	if len(parts) < 2 {
		return id
	}
	return parts[len(parts)-2] + "/" + parts[len(parts)-1]
}

// sourceDisplay returns the href and label pair for the result page's
// "Source" meta row. If sourceURL parses cleanly, label is its host
// (compact, recognizable — "registry.npmjs.org" beats a 200-char URL)
// and href is the full URL. If the URL is missing or unparseable, the
// domain fallback is used as a plain-text label with an empty href.
// When neither is set, both returns are empty and the template hides
// the row entirely.
func sourceDisplay(sourceURL, domain string) (href, label string) {
	if sourceURL != "" {
		if u, err := url.Parse(sourceURL); err == nil && u.Host != "" {
			return sourceURL, u.Host
		}
		// Unparseable URL: fall through to domain. We don't render the
		// raw string as a link because it might be malformed and
		// confuse the browser.
	}
	if domain != "" {
		return "", domain
	}
	return "", ""
}

// ProvenanceRow is one label→value fact in the Provenance tab. Href, when
// set, renders the value as a link (External adds target/rel for off-site
// URLs); Mono selects the monospace face for hashes and versions. A row with
// an empty Value is dropped before its group is rendered. Note is a warning
// about the value, shown under it.
type ProvenanceRow struct {
	Label    string
	Value    string
	Title    string
	Href     string
	Note     string
	Mono     bool
	External bool
}

// ProvenanceGroup is a titled cluster of provenance rows. A group with no
// surviving rows is omitted so the tab never shows a bare heading.
type ProvenanceGroup struct {
	Date  string
	Title string
	Rows  []ProvenanceRow
}

// purlDisplayString converts an internal canonical PURL to the form shown in
// the UI. Hopper stores npm scope sigils escaped as %40 so they cannot be
// confused with the version separator; people should see the familiar
//
//	@scope	spelling instead. Keep this transformation limited to the npm path,
//
// so an encoded @ in a qualifier or another ecosystem is not rewritten.
func purlDisplayString(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return purl
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || !strings.EqualFold(typ, "npm") || len(path) < 3 || !strings.EqualFold(path[:3], "%40") {
		return purl
	}
	return "pkg:" + typ + "/@" + path[3:]
}

// purlDisplay renders the full versioned Package URL for the result page:
// hopper's version-less PURLBase pinned to Version when a version is
// known, converted to the UI spelling by purlDisplayString. Empty when the
// sample has no PURLBase (uploads, ecosystems without a defined PURL type), so
// callers can hide the row.
func purlDisplay(res *storedResult) string {
	if res.PURLBase == "" {
		return ""
	}
	return purlDisplayString(purlWithVersion(res.PURLBase, res.Version))
}

// purlIndexURL is the version-index link behind the hero's Package row: the
// version-less canonical base as a rooted path (pkg:npm/lodash →
// /npm/lodash), the package hierarchy servePURL serves. A base carrying an
// identity qualifier (Open VSX's repository_url survives VersionlessPURL)
// keeps the ?purl= filter form instead — its "?" would otherwise start the
// path URL's query string and drop the qualifier on the round-trip. A type
// no ecosystem answers to keeps its scheme (/pkg:alpm/arch/curl), as only an
// ecosystem's name opens a package path. Empty in, empty out.
func purlIndexURL(base string) string {
	rest, ok := strings.CutPrefix(base, "pkg:")
	if !ok {
		return ""
	}
	// Manifest coordinates can contain escaped path segments. Keep them in
	// the query if a browser could normalize the link out of the package.
	decoded, err := url.PathUnescape(rest)
	if err != nil || strings.ContainsAny(rest, "?#") || strings.ContainsAny(decoded, "\\\r\n\t") ||
		strings.Contains("/"+decoded+"/", "/../") || strings.Contains("/"+decoded+"/", "/./") {
		return "/?purl=" + url.QueryEscape(base)
	}
	path := purlDisplayString(base)
	if typ, _, _ := strings.Cut(rest, "/"); knownEcosystem(typ) {
		path = strings.TrimPrefix(path, "pkg:")
	}
	return "/" + path
}

// Citation is a source that cited this sample. Note can carry the article
// title or advisory ID. Source is the ledger's public name or feed address.
type Citation struct {
	Source string
	URL    string
	Note   string
}

// Title gives the reference a readable label even when the source only supplied a URL.
func (c Citation) Title() string {
	if note := strings.TrimSpace(c.Note); note != "" && webURL(note) == "" {
		return note
	}
	if site := cmp.Or(c.URL, webURL(c.Source), webURL(c.Note)); site != "" {
		return strings.TrimPrefix(hostOfURL(site), "www.")
	}
	return c.Source
}

// citationDisplayName maps a sightings-ledger source to the name we show
// publicly, or "" for sources we only count. Open databases (osv,
// opensourcemalware) and blogs (cyclotron:<blog>, shown as the bare blog
// name) are named; commercial vendors and scanners (socket, aikido, clamav,
// ...) are not name-dropped.
func citationDisplayName(source string) string {
	if blog, ok := strings.CutPrefix(source, "cyclotron:"); ok {
		return blog
	}
	switch source {
	case "osv", "osm", "opensourcemalware":
		return source
	}
	return ""
}

// claimsAbout reads what hopper's sightings ledger holds about a file: the
// claims naming its bytes, then those naming its package, whichever release
// they are about. The detail page reads them through claimsCache; a report to
// OSSF asks again, since what others have said decides whether it is made.
// Without a database there are none.
func claimsAbout(ctx context.Context, sha, purlBase string) ([]hopper.Sighting, error) {
	st := hopperStore.Load()
	if st == nil {
		return nil, nil
	}
	subjects := []string{sha}
	if purlBase != "" {
		subjects = append(subjects, purlBase)
	}
	m, err := hopper.SightingsFromStore(ctx, st, subjects)
	if err != nil {
		return nil, fmt.Errorf("read sightings: %w", err)
	}
	var claims []hopper.Sighting
	for _, subject := range subjects {
		claims = append(claims, m[subject]...)
	}
	return claims, nil
}

// rememberClaims keeps the claims that came with f for the page about it, as
// claimsAbout would read them.
func rememberClaims(ctx context.Context, sha string, f *store.File) {
	if claimsCache == nil {
		return
	}
	if err := claimsCache.SetTTL(ctx, sha, hopper.SightingsOfStore(f.Sightings), verdictTTL); err != nil {
		logger.Debug("claims cache update failed", "sha256", sha, "error", err)
	}
}

// detectedBy returns one reference per distinct nameable source that cited
// this release, plus a count covering the sources we leave unnamed.
//
// version is why this takes a second argument. The ledger keys package claims on
// the version-less purl_base, so SightingsFor answers about the PACKAGE: ask it
// about is 0.1.2 and it returns MAL-2025-6020, which names is 3.3.1 and 5.0.0
// and says nothing about 0.1.2. Rendering that told a reader an ordinary
// release of a package compromised years later was flagged by OSV, on a page
// whose own verdict was benign and whose label was clean.
//
// hopper narrows the same way everywhere a claim decides something — Assess
// scores a scoped claim as Scoped and never counts it, and the corroborated
// triggers match on samples.version — and this was the one consumer reading the
// ledger raw. Sighting.Covers is that rule, exported so this is the same
// judgement rather than a fourth copy of it.
//
// Claim is filtered here too: a CVE is a defect in legitimate software, and
// including a CVE here would imply a malware citation.
func detectedBy(claims []hopper.Sighting, version string) (named []Citation, more string) {
	seen := make(map[string]bool)
	unnamed := 0
	for i := range claims {
		s := &claims[i]
		if s.Claim == hopper.ClaimVulnerable || !s.Covers(version) {
			continue
		}
		if seen[s.Source] {
			continue
		}
		seen[s.Source] = true
		name := citationDisplayName(s.Source)
		if name == "" {
			unnamed++
			continue
		}
		named = append(named, Citation{Source: name, URL: webURL(s.URL), Note: s.Note})
	}
	sort.Slice(named, func(i, j int) bool { return named[i].Source < named[j].Source })
	switch {
	case unnamed == 0:
	case len(named) > 0 && unnamed == 1:
		more = "1 other source"
	case len(named) > 0:
		more = fmt.Sprintf("%d other sources", unnamed)
	case unnamed == 1:
		more = "1 source"
	default:
		more = fmt.Sprintf("%d sources", unnamed)
	}
	return named, more
}

// provenanceGroups assembles the Provenance tab's record from the stored
// sample. Every fact originates in hopper's database (res), so this never
// depends on the litmus envelope parse: uploads, which carry no provenance,
// degrade to just the identity rows. Empty rows and empty groups are dropped
// so absent fields simply don't appear.
func provenanceGroups(sha256Hex, filename string, res *storedResult) []ProvenanceGroup {
	ts := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(provenanceTime)
	}
	// Only surface the canonical hash when it actually differs — for a
	// standalone file it equals the sample's own SHA256 and adds noise.
	canonical := ""
	if res.CanonicalSHA256 != "" && res.CanonicalSHA256 != sha256Hex {
		canonical = res.CanonicalSHA256
	}

	versions, allVersions := "", allVersionsURL(res.PURLBase)
	if allVersions != "" {
		versions = "See all"
	}
	purlNote := ""
	if !publicationKnown(hostOfURL(res.SourceURL), res.Registry != registryInfo{} || res.OriginalURL != "") {
		purlNote = "Theoretical PURL: we have no record that this file was published."
	}

	labeler := ""
	switch res.Label {
	case hopper.ReviewBad, hopper.ReviewGood, hopper.ReviewDualUse:
		labeler = res.LabelSource
	}
	sourceURL := browsableURL(res.SourceURL, sha256Hex)
	groups := []ProvenanceGroup{
		{Title: "Identity", Rows: []ProvenanceRow{
			{Label: "SHA-256", Value: sha256Hex, Mono: true},
			{Label: "Canonical SHA-256", Value: canonical, Mono: true},
			{Label: "Filename", Value: filename},
			{Label: "Package", Value: res.Package},
			{Label: "Version", Value: res.Version, Mono: true},
		}},
		{Title: "Package", Rows: append([]ProvenanceRow{
			{Label: "PURL", Value: purlDisplay(res), Href: registryURL(res.PURLBase, res.Version), Note: purlNote, Mono: true, External: true},
			{Label: "Versions", Value: versions, Href: allVersions},
			{Label: "Ecosystem", Value: res.Ecosystem, Href: ecosystemURL(res.Ecosystem)},
		}, res.Registry.rows()...)},
		{Title: "Provenance", Rows: []ProvenanceRow{
			{Label: "Collected by", Value: res.Source},
			// The feed that prompted hopper to fetch it, as ?feed= spells it,
			// linked to its report.
			{Label: "Via", Value: cmp.Or(pkgparse.SightingFeed(res.Feed), res.Feed), Href: browsableURL(res.FeedURL, sha256Hex), External: true},
			{Label: "Domain", Value: res.SourceDomain},
			{Label: "URL", Value: sourceURL, Href: sourceURL, Mono: true, External: true},
			{Label: "Original", Value: webAddress(res.OriginalURL), Href: res.OriginalURL, External: true},
			{Label: "First seen", Value: ts(res.CreatedAt)},
			func() ProvenanceRow {
				if res.Classification != "hostile" && res.Label != hopper.ReviewBad {
					return ProvenanceRow{}
				}
				detected := res.FirstAnalyzedAt
				if detected.IsZero() {
					detected = res.AnalyzedAt
				}
				row, _ := initialDetectionRow(detected, res)
				return row
			}(),
			{Label: "First analyzed", Value: ts(res.FirstAnalyzedAt)},
			{Label: "Last analyzed", Value: ts(res.AnalyzedAt)},
			{Label: "Last updated", Value: ts(res.UpdatedAt)},
			{Label: "Label", Value: res.Label},
			{Label: "Labelled by", Value: labeler},
			{Label: "Traits", Value: res.TraitsVersion, Mono: true},
		}},
		{Title: res.FeedFacts.Title, Rows: res.FeedFacts.Rows},
	}

	out := groups[:0]
	for _, g := range groups {
		rows := g.Rows[:0]
		for _, r := range g.Rows {
			if r.Value != "" {
				rows = append(rows, r)
			}
		}
		if len(rows) > 0 {
			g.Rows = rows
			out = append(out, g)
		}
	}
	return out
}

func addCleaveIdentity(groups []ProvenanceGroup, ident cleaveIdentity) []ProvenanceGroup {
	rows := []ProvenanceRow{
		{Label: "Command", Value: ident.Name.Value},
		{Label: "Identifier", Value: ident.Identifier.Value, Mono: true},
		{Label: "Organization", Value: ident.Organization.Value},
		{Label: "Project", Value: ident.Project.Value},
		{Label: "Version", Value: ident.Version.Value, Mono: true},
		{Label: "Trust", Value: ident.Trust},
	}
	if ident.UniqueIDs != nil {
		if cdhash := ident.UniqueIDs["cdhash"]; cdhash != "" {
			rows = append(rows, ProvenanceRow{Label: "CDHash", Value: cdhash, Mono: true})
		}
	}
	rows = compactProvenanceRows(rows)
	if len(rows) == 0 {
		return groups
	}
	for i := range groups {
		if groups[i].Title == "Identity" {
			groups[i].Rows = append(groups[i].Rows, rows...)
			return groups
		}
	}
	return append([]ProvenanceGroup{{Title: "Identity", Rows: rows}}, groups...)
}

func compactProvenanceRows(rows []ProvenanceRow) []ProvenanceRow {
	out := rows[:0]
	for _, row := range rows {
		if row.Value != "" {
			out = append(out, row)
		}
	}
	return out
}

func shortSHA(sha string) string {
	if len(sha) <= 12 {
		return sha
	}
	return sha[:12]
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" && value != "." {
			return value
		}
	}
	return "unknown"
}

// ecosystemURL is the firehose filtered to ecosystem; "" for none.
func ecosystemURL(ecosystem string) string {
	if ecosystem == "" {
		return ""
	}
	return "/firehose?" + url.Values{"eco": {strings.ToLower(ecosystem)}}.Encode()
}

// ecosystemColor assigns each ecosystem a badge hue, leaning on the brand
// color where it does not collide. Hopper normalizes registry names to
// runtime names (npm → javascript, pypi → python, etc.), so this switch
// keys on the canonical runtime. High-volume runtimes each get a distinct
// family so they stay legible in a dense feed; lower-volume runtimes
// reuse the same families.
func ecosystemColor(eco string) string {
	switch strings.ToLower(eco) {
	// Languages — high volume, each gets its own family.
	case "javascript":
		return "yellow"
	case "python":
		return "blue"
	case "ruby":
		return "red"
	case "rust":
		return "brown"
	case "go":
		return "cyan"
	case "java":
		return "orange"
	case "php":
		return "indigo"
	case "dart":
		return "cyan"
	case "wordpress":
		return "indigo"
	// Languages — lower volume, share families.
	case "dotnet":
		return "indigo"
	case "powershell":
		return "blue"
	case "erlang", "perl":
		return "rose"
	case "haskell":
		return "indigo"
	case "r", "lua":
		return "green"
	// OS targets.
	case "linux":
		return "yellow"
	case "bsd":
		return "red"
	case "macos":
		return "slate"
	case "windows":
		return "blue"
	case "android":
		return "green"
	// Application hosts. vscode has purple to itself.
	case "vscode":
		return "purple"
	case "chrome":
		return "green"
	case "edge":
		return "cyan"
	case "firefox":
		return "orange"
	// Agent skills, containers, source hosts.
	case "agent", "openclaw":
		return "rose"
	case "container":
		return "cyan"
	case "github":
		return "slate"
	default:
		return "slate"
	}
}

// composeSearchQuery rebuilds the canonical search-box string from the
// individual URL filters so the box reflects the page's current state on
// load (and after non-JS form submissions). Mirror of parseQuery() in
// upload.js — keep the key order and prefixes in sync.
func composeSearchQuery(crit, purl string, f listFilter, q string) string {
	var parts []string
	if crit != "" {
		parts = append(parts, "crit:"+crit)
	}
	// A PURL needs no key: its pkg: scheme already says what it is.
	if purl != "" {
		if !strings.HasPrefix(purl, "pkg:") {
			purl = "purl:" + purl
		}
		parts = append(parts, purl)
	}
	if f.eco != "" {
		parts = append(parts, "eco:"+f.eco)
	}
	if f.source != "" {
		parts = append(parts, "source:"+f.source)
	}
	if f.feed != "" {
		parts = append(parts, "feed:"+f.feed)
	}
	if f.shape != "" {
		parts = append(parts, "mol:"+f.shape)
	}
	if q != "" {
		parts = append(parts, q)
	}
	return strings.Join(parts, " ")
}

// shapeFromQuery reads the mol: filter, ?mol= or its older spellings ?m= and
// ?formula=, as the shape it matches: any formula of one shape finds the same
// files. A value that is no formula is kept as typed, so it matches nothing
// rather than dropping the filter and showing everything.
func shapeFromQuery(q url.Values) string {
	raw := sanitizeFilter(cmp.Or(q.Get("mol"), q.Get("m"), q.Get("formula")))
	return cmp.Or(mol.Shape(raw), raw)
}

// searchShape is the mol: filter: the URL's shape, else that of a search box
// holding one mol: token, as a no-JS form submits it. Like the claim sniff,
// a consumed token is then no filename search, so search comes back empty.
func searchShape(shape, search string) (filter, rest string) {
	if shape == "" {
		if s, ok := molTokenFromSearchQuery(search); ok {
			return s, ""
		}
	}
	return shape, search
}

// molTokenFromSearchQuery reads a search box that is one mol: token, as a
// no-JS form submits it: "mol:O₂(SXe)H". Mirror of parseQuery in upload.js.
func molTokenFromSearchQuery(q string) (string, bool) {
	key, value, ok := strings.Cut(strings.TrimSpace(q), ":")
	if !ok || strings.ContainsAny(value, " \t") {
		return "", false
	}
	switch strings.ToLower(key) {
	case "mol", "m", "malecule", "molecule", "formula":
		return shapeFromQuery(url.Values{"mol": {value}}), value != ""
	}
	return "", false
}

// shaFromSearchQuery extracts a SHA-256 from a search box value that is
// purely a SHA reference — either `sha256:<64-hex>` or a bare 64-hex
// string. Returns lowercase hex.
func shaFromSearchQuery(q string) (string, bool) {
	q = strings.TrimSpace(q)
	if strings.HasPrefix(strings.ToLower(q), "sha256:") {
		q = q[len("sha256:"):]
	}
	q = strings.ToLower(strings.TrimSpace(q))
	if validSHA256(q) {
		return q, true
	}
	return "", false
}

// purlFromSearchQuery extracts a package coordinate from a search-box value that
// is purely a PURL — either the explicit `purl:<coord>` token or a bare
// `pkg:<type>/...` string. It is the no-JS / pasted-link mirror of upload.js's
// tokenizer: with JS the coordinate already arrives as the discrete ?purl=
// param. Bare detection is anchored on the pkg: scheme so a filename never gets
// mistaken for a PURL, and a value carrying whitespace is more than one token
// (not a bare PURL), so it is left to the free-text path. The returned string is
// not yet canonical — normalizePURL does that.
// claimTokenFromSearchQuery sniffs a leading `name:<n>` or `signer:<s>` token
// from the free-text box — the no-JS twin of upload.js's tokenizer, mirroring
// purlFromSearchQuery. Unlike a PURL, names and signers legitimately contain
// spaces ("Igor Pavlov"), so the token consumes the rest of the query.
func claimTokenFromSearchQuery(q string) (key, value string, ok bool) {
	q = strings.TrimSpace(q)
	for _, k := range []string{"name", "signer"} {
		if len(q) > len(k)+1 && strings.EqualFold(q[:len(k)+1], k+":") {
			if rest := strings.TrimSpace(q[len(k)+1:]); rest != "" {
				return k, rest, true
			}
		}
	}
	return "", "", false
}

// packageVersionSearch reads a bare `name@version` coordinate out of the
// search box. It is what a reader actually types or pastes — "lodash@4.17.21",
// or a scoped "@scope/pkg@1.2.3" — and it carries no ecosystem, so it cannot
// become a PURL. Matching the name and pinning the version is the closest the
// feed can get, and it is the difference between that query finding the sample
// and finding nothing at all.
//
// The version must start with a digit or a v-and-digit, which is what keeps an
// email address ("someone@example.com") from being read as a coordinate. A
// scoped package's leading "@" is not a separator, so the split is on the last
// "@" at a non-zero index.
// feedQueryPresent reports whether a query names a filter only the stream can
// answer. The fallout log reads week / ecosystem / verified; anything else in
// this list belongs to the feed.
func feedQueryPresent(q url.Values) bool {
	for _, k := range [...]string{"q", "purl", "criticality", "domain", "name", "signer", "mol", "m", "formula", "feeds", "page"} {
		if q.Has(k) {
			return true
		}
	}
	return false
}

func packageVersionSearch(q string) (name, version string, ok bool) {
	q = strings.TrimSpace(q)
	if q == "" || strings.ContainsAny(q, " \t\r\n:") {
		return "", "", false
	}
	at := strings.LastIndex(q, "@")
	if at <= 0 || at == len(q)-1 {
		return "", "", false
	}
	name, version = q[:at], q[at+1:]
	rest := version
	if rest[0] == 'v' || rest[0] == 'V' {
		rest = rest[1:]
	}
	if rest == "" || rest[0] < '0' || rest[0] > '9' {
		return "", "", false
	}
	return name, version, true
}

func purlFromSearchQuery(q string) (string, bool) {
	q = strings.TrimSpace(q)
	if q == "" || strings.ContainsAny(q, " \t\r\n") {
		return "", false
	}
	// Explicit token: `purl:<coord>`, with or without the pkg: scheme (which
	// normalizePURL prepends). Case-insensitive key, matching upload.js.
	if len(q) >= 5 && strings.EqualFold(q[:5], "purl:") {
		if rest := strings.TrimSpace(q[5:]); rest != "" {
			return rest, true
		}
		return "", false
	}
	// Bare PURL: the pkg: scheme is the unambiguous marker.
	if len(q) >= 4 && strings.EqualFold(q[:4], "pkg:") {
		return q, true
	}
	return "", false
}

// normalizePURL canonicalizes a user-entered package coordinate into the exact
// values the hopper feed filter matches: the version-less canonical PURL (the
// indexed samples.purl_base) and, when the coordinate carries one, the release
// version (samples.version). A missing `pkg:` scheme is prepended so both
// "npm/lodash@1.2.3" (from the purl: token) and "pkg:npm/lodash@1.2.3" (a bare
// paste) fold to one identity, and pkgparse.CanonicalizePURL applies the same
// type/case folding forager used when it wrote purl_base — so old and new
// spellings compare equal. canonical is the full round-trip form for the search
// box; a coordinate that isn't a real PURL yields all-empty (no filter), so a
// dead filter can't fragment the cache.
func normalizePURL(raw string) (canonical, base, version string) {
	s := sanitizeFilter(raw)
	if s == "" {
		return "", "", ""
	}
	if len(s) < 4 || !strings.EqualFold(s[:4], "pkg:") {
		s = "pkg:" + s
	}
	canonical = pkgparse.CanonicalizePURL(s)
	base = pkgparse.VersionlessPURL(canonical)
	// A well-formed PURL is pkg:<type>/<...>/<name>; reject anything that
	// canonicalization couldn't shape into that (it returns degenerate input
	// unchanged) rather than filtering on a value that can never match.
	rest, ok := strings.CutPrefix(base, "pkg:")
	if !ok {
		return "", "", ""
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" {
		return "", "", ""
	}
	if name, _, _ := strings.Cut(path, "?"); name == "" {
		return "", "", ""
	}
	// The version is the @-tail before any qualifiers (mirrors VersionlessPURL's
	// split); npm-scoped '@' in names is percent-encoded in canonical form, so a
	// literal '@' here is always the version separator.
	body, _, _ := strings.Cut(canonical, "?")
	if i := strings.LastIndexByte(body, '@'); i > 0 {
		version = body[i+1:]
	}
	return canonical, base, version
}

// maxFilterLen bounds the free-text feed filters (search, formula).
// It is longer than any real filename, registrable domain, or chemical
// formula, yet short enough that a hostile value can't drive a giant LIKE
// scan, bloat the logs, or balloon a snapshot. The cache key is hashed, so
// this is an abuse bound, not a correctness one.
const maxFilterLen = 256

// sanitizeFilter makes a raw query-string filter value safe to put in a SQL
// bind parameter and a cache key, regardless of which input channel (filter
// dropdown, search box, or hand-typed URL) it arrived through. Ranging over
// the string folds invalid UTF-8 to U+FFFD, so the result is always valid
// UTF-8 — Postgres rejects text parameters that aren't. Control bytes,
// including the NUL that Postgres also rejects, fold to spaces; the value is
// then trimmed and rune-capped. Returns "" for empty or whitespace-only input.
func sanitizeFilter(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	s = strings.TrimSpace(b.String())
	if r := []rune(s); len(r) > maxFilterLen {
		s = strings.TrimSpace(string(r[:maxFilterLen]))
	}
	return s
}

// normalizeSearch canonicalizes the free-text ?q= filter so "Requests",
// "requests ", and "  requests" all collapse to one cache key and one query:
// sanitize, lowercase (the hopper Search predicate is case-insensitive), and
// collapse internal whitespace runs to a single space.
//
// Terms shorter than three characters are dropped to "". The hopper Search
// predicate's filename disjunct is `filename ILIKE '%term%'`, served by
// pg_trgm's GIN index whose operator class only indexes trigrams — a one- or
// two-character substring can't use it and forces a full scan of the feed
// working set, while every distinct short term is also its own cache-miss key.
// A 1–2 char term is too coarse to filter usefully, so it falls back to the
// unfiltered feed. (The exact package-name and sha256 disjuncts are indexed
// equalities that could serve a short term, but no real package name or hash is
// that short.) A pasted SHA is handled earlier by shaFromSearchQuery, so no
// exact lookup is lost.
func normalizeSearch(s string) string {
	q := strings.ToLower(strings.Join(strings.Fields(sanitizeFilter(s)), " "))
	if utf8.RuneCountInString(q) < 3 {
		return ""
	}
	return q
}

func desubscriptFormula(formula string) string {
	replacer := strings.NewReplacer(
		"₀", "0", "₁", "1", "₂", "2", "₃", "3", "₄", "4",
		"₅", "5", "₆", "6", "₇", "7", "₈", "8", "₉", "9",
	)
	return replacer.Replace(formula)
}

func handleFirehose(w http.ResponseWriter, r *http.Request) {
	if f, ok := listFilters(w, r, "/firehose"); ok {
		renderFeed(w, r, feedScope{filter: f})
	}
}

// listFilter is the facets a list page keeps, spelled as hopper files them:
// what the file runs on (?eco=), where its bytes came from (?source=), and a
// feed that reported it (?feed=). Empty for any.
type listFilter struct {
	eco, source, feed string
	// shape is ?mol=: a malecule shape (mol.Shape), or a value no shape
	// spells, kept so it matches nothing (shapeFromQuery).
	shape string
	// sort is ?sort=popular on the Fallout and Malware logs; empty for the
	// default newest-first order.
	sort string
	// first is ?first=1: only what was seen here first (FirstSeenHere). The
	// logs read it; the firehose, which pages through the database, does not.
	first bool
	// unreported is ?unreported=1: only releases no malware report at OSV or
	// OSSF covers (feedRow.Reported). The logs read it, as they do first.
	unreported bool
}

// listFilters reads the filters every list page takes, canonical: an alias
// reads as what hopper files it under (npm as javascript, open-vsx.org as
// openvsx, bazaar as malwarebazaar). A query that spells them otherwise, the
// older ?ecosystem= and ?domain= included, is sent to the page at path with
// them spelled canonically, so one view has one address and one cache entry;
// ok is false then, and the response is written.
func listFilters(w http.ResponseWriter, r *http.Request, path string) (f listFilter, ok bool) {
	q := r.URL.Query()
	order := ""
	if strings.EqualFold(strings.TrimSpace(q.Get("sort")), "popular") {
		order = "popular"
	}
	f = listFilter{
		eco:        canonicalEcosystem(cmp.Or(q.Get("eco"), q.Get("ecosystem"))),
		source:     pkgparse.FeedSource(cmp.Or(q.Get("source"), q.Get("domain"))),
		feed:       pkgparse.SightingFeed(q.Get("feed")),
		shape:      shapeFromQuery(q),
		sort:       order,
		first:      q.Get("first") == "1",
		unreported: q.Get("unreported") == "1",
	}
	if !q.Has("ecosystem") && !q.Has("domain") && !q.Has("m") && !q.Has("formula") &&
		q.Get("eco") == f.eco && q.Get("source") == f.source && q.Get("feed") == f.feed && q.Get("mol") == f.shape {
		return f, true
	}
	for _, k := range [...]string{"eco", "ecosystem", "source", "domain", "feed", "mol", "m", "formula"} {
		q.Del(k)
	}
	for k, v := range map[string]string{"eco": f.eco, "source": f.source, "feed": f.feed, "mol": f.shape} {
		if v != "" {
			q.Set(k, v)
		}
	}
	// A fixed path and a re-encoded query: nothing a caller sends reaches the
	// path or the host.
	http.Redirect(w, r, (&url.URL{Path: path, RawQuery: q.Encode()}).String(), http.StatusMovedPermanently)
	return listFilter{}, false
}

// canonicalEcosystem spells an ecosystem as hopper files it: "npm", "pypi"
// and "openvsx" read as "javascript", "python" and "vscode". A word no
// ecosystem answers to is kept, lowercased, so a filter on it shows nothing
// rather than everything; "" for one no ecosystem could be spelled as.
func canonicalEcosystem(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !validEcosystem(s) {
		return ""
	}
	return cmp.Or(pkgparse.NormalizeEcosystem(s), pkgparse.PURLEcosystem(s), s)
}

// knownEcosystem reports whether hopper files anything under the ecosystem s
// or one of its aliases.
func knownEcosystem(s string) bool {
	return pkgparse.NormalizeEcosystem(s) != "" || pkgparse.PURLEcosystem(s) != ""
}

// notFound answers a path that names nothing, without asking hopper.
func notFound(w http.ResponseWriter, r *http.Request) {
	renderError(w, r, http.StatusNotFound, errorData{Title: "Not found", Message: "No such page."})
}

// firehoseFor sends a path that names an ecosystem (/npm/, /npm) to the
// firehose filtered to it, keeping the query; an ecosystem is a filter, not a
// page. A word hopper files nothing under is not found.
func firehoseFor(w http.ResponseWriter, r *http.Request, eco string) {
	if !knownEcosystem(eco) {
		notFound(w, r)
		return
	}
	q := r.URL.Query()
	q.Del("ecosystem")
	q.Set("eco", canonicalEcosystem(eco))
	http.Redirect(w, r, (&url.URL{Path: "/firehose", RawQuery: q.Encode()}).String(), http.StatusMovedPermanently)
}

// The fixed lists, each its own page at /{list}.
const (
	malwareList = "malware" // hostile and labeled bad, or named by a threat feed
	reviewList  = "review"  // traceable, but short of Fallout (review.go)
)

// malwareArgs is Malware's query across every platform: the hostile files
// hopper labels bad plus the suspicious or hostile files a threat feed names
// (sighted).
func malwareArgs(feedsOnly bool) feedQueryArgs {
	return feedQueryArgs{criticality: "hostile", feedsOnly: feedsOnly, label: "bad", sighted: true}
}

func handleEcosystem(w http.ResponseWriter, r *http.Request) {
	// Ecosystems are stored lowercase (forager NormalizeEcosystem), so fold
	// case here: /NPM/ and /npm/ then share one cache key and one query
	// instead of fragmenting into a hit and a guaranteed miss.
	eco := strings.ToLower(strings.Trim(r.PathValue("ecosystem"), "/"))
	// A Package URL as written: /pkg:npm/lodash@4.17.21.
	if strings.HasPrefix(eco, "pkg:") {
		servePURL(w, r, strings.Trim(r.URL.Path, "/"))
		return
	}
	if !validEcosystem(eco) {
		notFound(w, r)
		return
	}
	// Only an ecosystem's name opens a path: anything else (/wp-admin/…,
	// /.env) is not found without asking hopper.
	if !knownEcosystem(eco) {
		notFound(w, r)
		return
	}
	// A path that continues past the ecosystem is a package coordinate:
	// /npm/lodash@4.17.21 reads as pkg:npm/lodash@4.17.21 and is the record's
	// URL, /npm/lodash every release of it.
	if coordinate := strings.Trim(r.URL.Path, "/"); strings.Contains(coordinate, "/") {
		servePURL(w, r, coordinate)
		return
	}
	firehoseFor(w, r, eco)
}

// servePURL resolves a package coordinate from the URL path, written either
// way: /npm/lodash@4.17.21 or /pkg:npm/lodash@4.17.21. An unpinned package opens
// its latest version unless the full index was requested. A pinned version
// with one file lands on that file's page. Anything else (several
// files, none, hopper down) renders the package's file list in place. The
// redirect target is a DB-sourced hex sha behind a literal "/", so no
// user-controlled byte reaches the Location header.
func servePURL(w http.ResponseWriter, r *http.Request, coordinate string) {
	canonical, base, version := normalizePURL(coordinate)
	if base == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	var sha string
	if version != "" {
		sha = soleSampleByPURL(r.Context(), base, version)
	} else if r.URL.Query().Get("versions") != "all" {
		if releases := packageReleases(r.Context(), base, ""); len(releases) > 0 {
			sha = releases[len(releases)-1].SHA256
		}
	}
	if sha != "" {
		//nolint:gosec // G710: sha is a DB-sourced 64-hex digest behind a literal "/", so the target stays same-origin.
		http.Redirect(w, r, releaseURL(sha, r.URL.Query().Get("tab") == "drift"), http.StatusFound)
		return
	}
	renderFeed(w, r, feedScope{purl: canonical})
}

// soleSampleByPURL returns the sha256 of the one judged file
// filed under the canonical purl base (and version, when set), or "" when the
// coordinate matches zero or several — ambiguity the purl-filtered feed
// resolves better than a guess. The query is an indexed exact match on the
// name, gated by the shared hopper-db breaker like every other per-request
// lookup.
func soleSampleByPURL(ctx context.Context, base, version string) string {
	st := hopperStore.Load()
	if st == nil {
		return ""
	}
	if err := dbBreaker.allow(); err != nil {
		recordDep(ctx, "hopper-db", "purl", "rejected", time.Time{})
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	start := time.Now()
	samples, err := st.Feed(ctx, &store.FeedQuery{Name: store.NameOf(base), Version: version, Limit: 2})
	if err != nil {
		dbFailed(err)
		recordDep(ctx, "hopper-db", "purl", "error", start)
		logger.Warn("purl lookup failed", "purl", base, "version", version, "error", err)
		return ""
	}
	dbBreaker.success()
	recordDep(ctx, "hopper-db", "purl", "ok", start)
	if len(samples) == 1 {
		return hex.EncodeToString(samples[0].SHA256)
	}
	return ""
}

func handleEcosystemRedirect(w http.ResponseWriter, r *http.Request) {
	eco := strings.ToLower(strings.Trim(r.PathValue("ecosystem"), "/"))
	// One path segment is either an ecosystem or a file's digest, and no
	// ecosystem is 64 hex characters. They share this pattern because the mux
	// refuses two identical ones.
	if validSHA256(eco) {
		handleSHA(w, r, eco)
		return
	}
	// The raw result and the bytes: /{sha256}.json, /{sha256}.dl.
	if bare, ext, ok := strings.Cut(eco, "."); ok && (ext == "json" || ext == "dl") && validSHA256(bare) {
		r.SetPathValue("sha256", eco)
		handleFile(w, r)
		return
	}
	if !validEcosystem(eco) {
		notFound(w, r)
		return
	}
	firehoseFor(w, r, eco)
}

// validEcosystem accepts a conservative subset of characters real package
// ecosystems use (alnum, dash, dot, underscore). Anything else — slash,
// backslash, control bytes, whitespace — is rejected, which defeats
// open-redirect tricks like "\evil.com" that some browsers normalize into
// "//evil.com" when emitted as the Location of a relative redirect.
func validEcosystem(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' ||
			c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// paginateFeed slices the already-filtered, cached rows down to the page
// requested via ?page=N (1-indexed) and fills in the navigation links. Every
// page is served from the same cached snapshot, so only the slice bounds
// change between pages — no extra hopper query.
func paginateFeed(data *feedPageData, r *http.Request) {
	total := len(data.Rows)
	totalPages := max((total+feedPageSize-1)/feedPageSize, 1)
	page := 1
	if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > page {
		page = p
	}
	if page > totalPages {
		page = totalPages
	}
	data.Page = page

	start := (page - 1) * feedPageSize
	end := min(start+feedPageSize, total)
	data.Rows = data.Rows[start:end]

	if totalPages <= 1 {
		return
	}
	pageURL := func(n int) string {
		q := r.URL.Query()
		if n <= 1 {
			q.Del("page")
		} else {
			q.Set("page", strconv.Itoa(n))
		}
		if enc := q.Encode(); enc != "" {
			return r.URL.Path + "?" + enc
		}
		return r.URL.Path
	}
	if page > 1 {
		data.PrevURL = pageURL(page - 1)
	}
	if page < totalPages {
		data.NextURL = pageURL(page + 1)
	}
}

// feedScope is what a route pins before the query string has its say.
type feedScope struct {
	purl   string     // /npm/lodash
	filter listFilter // ?eco=, ?source=, ?feed=, canonical (listFilters)
}

// renderFeed renders every page that is a list of samples: the index and its
// searches, an ecosystem, Malware, and a package.
func renderFeed(w http.ResponseWriter, r *http.Request, scope feedScope) {
	disableDiscoveryCaching(w)
	query := r.URL.Query()
	// Server-side fallback for ?q=sha256:<hex> / ?q=<64-hex> deep links —
	// JS already short-circuits these before sending, but a pasted URL or
	// a no-JS client still gets the redirect. Run it on the raw value;
	// shaFromSearchQuery trims and lowercases internally.
	if sha, ok := shaFromSearchQuery(query.Get("q")); ok {
		//nolint:gosec // G710: shaFromSearchQuery returns only validSHA256 hex, behind a literal "/".
		http.Redirect(w, r, "/"+sha, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Link", fontPreloadLink)
	// The feed's default view is unfiltered ("Any" — every analyzed verdict).
	// With no explicit ?criticality= key crit is "", which loadFeedRowsFromHopper
	// treats as "require litmus, no class filter". The dropdown's Any option
	// submits criticality=any, which normalizes to "" too, so the default and the
	// explicit Any view render identically. The search box mirrors only explicit
	// choices (critToken), so the default view keeps an empty box and round-trips
	// back to itself.
	crit, critToken := "", ""
	if query.Has("criticality") {
		crit = normalizeCriticality(query.Get("criticality"))
		critToken = firstNonEmpty(crit, "any")
	}
	ecosystem := scope.filter.eco
	// PURL filter: a package path (/npm/lodash) passes the coordinate in
	// directly and wins. Otherwise JS sends it as ?purl=; a no-JS client or
	// pasted link carries it in the free-text box, so fall back to sniffing
	// ?q= for a bare pkg: / purl: token. A coordinate consumed from ?q= must
	// not also run as a filename search, so its raw value is dropped before
	// normalizeSearch.
	rawPURL, searchRaw := cmp.Or(scope.purl, query.Get("purl")), query.Get("q")
	if rawPURL == "" {
		if p, ok := purlFromSearchQuery(searchRaw); ok {
			rawPURL, searchRaw = p, ""
		}
	}
	purlCanonical, purlBase, purlVersion := normalizePURL(rawPURL)
	// A PURL alone in the box is a lookup, not a filter: send it to its address.
	if scope.purl == "" && purlBase != "" && searchRaw == "" {
		lone := true
		for key := range query {
			lone = lone && (key == "q" || key == "purl")
		}
		if target := "/" + purlDisplayString(purlCanonical); lone && !strings.ContainsAny(target, "?# ") {
			//nolint:gosec // G710: normalizePURL always yields "pkg:…", so "/pkg:…" stays a same-origin path.
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}
	// Identity-claim filter: JS sends ?name= / ?signer=; a no-JS client types
	// `name:` / `signer:` into the box. Like the purl sniff above, a consumed
	// token must not also run as a filename search.
	claimName := sanitizeFilter(query.Get("name"))
	claimSigner := sanitizeFilter(query.Get("signer"))
	if claimName == "" && claimSigner == "" {
		if key, value, ok := claimTokenFromSearchQuery(searchRaw); ok {
			if key == "name" {
				claimName = value
			} else {
				claimSigner = value
			}
			searchRaw = ""
		}
	}
	shape, searchRaw := searchShape(scope.filter.shape, searchRaw)
	data := feedPageData{
		Chrome:         newChrome(r, ""),
		FeedsOnly:      parseBoolQuery(query.Get("feeds")),
		Nonce:          nonceFor(r),
		StyleNonce:     styleNonceFor(r),
		BuildCommit:    buildCommit,
		SelectedEco:    ecosystem,
		SelectedSource: scope.filter.source,
		SelectedFeed:   scope.filter.feed,
		SelectedCrit:   crit,
		SelectedQ:      normalizeSearch(searchRaw),
		SelectedPURL:   purlCanonical,
		Title:          "Firehose",
		Heading:        "Firehose",
		Lede:           "Every new file.",
		HasHopper:      hopperStore.Load() != nil,
	}
	data.Chrome.Refresh = query.Get("refresh") == "1"
	if scope.purl == "" {
		data.Chrome.Nav = "firehose"
	}
	switch {
	case purlBase != "":
		// A package page titles itself by the coordinate.
		data.Title = purlDisplayString(purlCanonical)
		data.Heading, data.Lede = data.Title, ""
	case ecosystem != "":
		data.Title, data.Heading, data.Lede = ecosystem+" · Firehose", ecosystem, ""
	}
	data.SearchQuery = composeSearchQuery(
		critToken, purlDisplayString(data.SelectedPURL), listFilter{eco: data.SelectedEco, source: data.SelectedSource, feed: data.SelectedFeed, shape: shape},
		data.SelectedQ,
	)
	data.Chrome.Query = data.SearchQuery
	// A bare name@version is a package coordinate without an ecosystem. The
	// box keeps showing what was typed; the query behind it matches the name
	// and pins the version, since "lodash@4.17.21" as one literal string
	// matches no filename, no sha256 and no package.
	searchTerm := data.SelectedQ
	if purlBase == "" && purlVersion == "" {
		if name, version, ok := packageVersionSearch(searchTerm); ok {
			searchTerm, purlVersion = name, version
		}
	}

	args := feedQueryArgs{
		ecosystem:   data.SelectedEco,
		source:      data.SelectedSource,
		feed:        data.SelectedFeed,
		criticality: data.SelectedCrit,
		shape:       shape,
		search:      searchTerm,
		purlBase:    purlBase,
		purlVersion: purlVersion,
		claimName:   claimName,
		claimSigner: claimSigner,
		feedsOnly:   data.FeedsOnly,
	}
	bypass := isHardRefresh(r)
	switch {
	case purlBase != "":
		data.loadPackage(r.Context(), &args, bypass)
	case !data.HasHopper:
	default:
		data.Rows = data.load(r.Context(), &args, bypass)
		// The index mixes verdicts, so each row says which it got.
		for i := range data.Rows {
			data.Rows[i].ShowVerdict = true
		}
	}
	paginateFeed(&data, r)
	// Seed the live counter with the latest exact published snapshot — a
	// lock-free pointer read, no query on the feed path. When cold (before the
	// first poll), the template omits the initial value and the client's
	// /_/stats poll populates it.
	if s, ok := displayedIndexStats(); ok {
		data.Stats = &s
	}
	if err := uploadTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed",
			"template", "feed",
			"error", err,
		)
		return
	}
	writeQueryDiags(w, data.diags)
}

// writeQueryDiags appends one HTML comment per executed query to the response.
// html/template strips comments from template source, so these are written
// after Execute rather than from the template itself.
func writeQueryDiags(w io.Writer, diags []queryDiag) {
	for _, d := range diags {
		// Params is the only request-derived field and is reduced to ASCII
		// alphanumerics by diagSafe, so it cannot break out of the
		// surrounding HTML comment; gosec's taint analysis can't see the
		// custom sanitizer.
		if _, err := fmt.Fprintf(w, "\n<!-- %s source:%s duration:%s age:%s params:%s rows=%d bytes=%d -->",
			d.Name, d.Source, d.Duration, d.Age, d.Params, d.Rows, d.Bytes); err != nil {
			return
		}
	}
}

func handleFormats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		Nonce, StyleNonce string
		Chrome            chrome
	}{Nonce: nonceFor(r), StyleNonce: styleNonceFor(r), Chrome: newChrome(r, "")}
	if err := formatsTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed",
			"template", "formats",
			"error", err,
		)
	}
}

func handlePoweredBy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		Nonce, StyleNonce string
		Chrome            chrome
	}{Nonce: nonceFor(r), StyleNonce: styleNonceFor(r), Chrome: newChrome(r, "")}
	if err := poweredByTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed",
			"template", "powered-by",
			"error", err,
		)
	}
}

func handleHelpQuery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		Nonce, StyleNonce string
		Chrome            chrome
	}{Nonce: nonceFor(r), StyleNonce: styleNonceFor(r), Chrome: newChrome(r, "")}
	if err := helpQueryTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed",
			"template", "help-query",
			"error", err,
		)
	}
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte("OK\n")); err != nil {
		logger.Debug("health check write failed", "error", err)
	}
}

// validSHA256 reports whether s is exactly 64 lowercase hex characters.
func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// handleLegacyFile keeps old /file/{sha256} links working: the page now lives
// at /{sha256}. The .json and .dl forms are still served here as they were.
func handleLegacyFile(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		handleFile(w, r)
		return
	}
	target := "/" + sha
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	//nolint:gosec // G710: sha passed validSHA256 (64 hex) behind a literal "/", so the target stays same-origin.
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

func handleFile(w http.ResponseWriter, r *http.Request) {
	serveFile(w, r, false)
}

// handleFileView reuses the normal file lookup and comparison rules, but
// sends only the part that changes during a same-file tab switch.
func handleFileView(w http.ResponseWriter, r *http.Request) {
	serveFile(w, r, true)
}

func serveFile(w http.ResponseWriter, r *http.Request, viewOnly bool) {
	requestStart := time.Now()
	// Normalize once at the boundary so suffix matching, validation, and
	// every downstream lookup work on the same lowercase form.
	sha := strings.ToLower(r.PathValue("sha256"))
	ip := clientIP(r)

	// GET /file/{sha256} also matches /file/<hash>.json because the wildcard
	// captures the full path segment including any extension.
	if bare, ok := strings.CutSuffix(sha, ".json"); ok && !viewOnly {
		serveFileJSON(w, r, bare, ip)
		return
	}
	if bare, ok := strings.CutSuffix(sha, ".dl"); ok && !viewOnly {
		serveFileDownload(w, r, bare, ip)
		return
	}

	if !validSHA256(sha) {
		logger.Warn("invalid SHA256 in file request",
			"input", sha,
			"client_ip", ip,
			"user_agent", r.UserAgent(),
		)
		renderError(w, r, http.StatusBadRequest, errorData{
			Title:   "Invalid hash",
			Message: "Not a SHA-256 hash.",
		})
		return
	}

	reqLogger := logger.With("sha256", sha, "client_ip", ip)
	reqLogger.Debug("file request received")

	// A hard refresh (Cmd-Shift-R) drops every per-sha cache up front so the
	// lookups below rebuild the page from the current hopper state.
	if !viewOnly && isHardRefresh(r) {
		reqLogger.Debug("hard refresh: bypassing sample caches")
		invalidateSampleCaches(r.Context(), sha, "hard-refresh")
	}

	ctx := r.Context()
	uploadFilename := ""
	if v, ok := uploadsInFlight.Load(sha); ok {
		if st, isState := v.(uploadState); isState {
			uploadFilename = st.Filename
		}
	}
	lookupStart := time.Now()
	lctx, lookupSpan := obs.Span(ctx, "prism.detail.lookup")
	cacheHit, res, err := lookupResult(lctx, sha, reqLogger)
	lookupSpan.End()
	lookupDur := time.Since(lookupStart)
	if err != nil {
		if !viewOnly && errors.Is(err, store.ErrNotFound) && serveHashReference(w, r, sha) {
			return
		}
		renderFileLookupError(w, r, sha, err, reqLogger)
		return
	}
	if uploadFilename != "" {
		res.Filename = uploadFilename
	}

	reqLogger.Debug("rendering result",
		"filename", res.Filename,
		"cache_hit", cacheHit,
		"duration_ms", time.Since(requestStart).Milliseconds(),
	)
	prepStart := time.Now()
	data := prepareFileResult(r, sha, &res, viewOnly)
	if data.Ribbon == nil && data.HasDrift {
		if r.URL.Query().Get("tab") == "drift" {
			view := loadDrift(ctx, &res)
			if view.hasEvidence() {
				data.Drift = view
			} else {
				data.HasDrift = false
			}
		} else if !hasAnalyzedBaseline(ctx, res.Drift.Baseline) {
			data.HasDrift = false
		}
	}
	if viewOnly {
		if !data.HasDrift || (data.Drift != nil) != (r.URL.Query().Get("tab") == "drift") {
			http.Error(w, "View unavailable", http.StatusNotFound)
			return
		}
		prepareDeferredMembers(r, &res, &data)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := resultTemplate.ExecuteTemplate(w, "fileView", &data); err != nil {
			reqLogger.Error("file view render failed", "error", err)
		}
		return
	}
	if claims, err := claimsCache.FetchTTL(ctx, sha, verdictTTL, func(lctx context.Context) ([]hopper.Sighting, error) {
		return claimsAbout(lctx, sha, res.PURLBase)
	}); err != nil {
		reqLogger.Warn("sightings lookup failed", "error", err)
	} else {
		data.DetectedBy, data.MoreSources = detectedBy(claims, res.Version)
		if publicMode {
			data.OSSF = ossfActionFor(ctx, sha, &res, &data, claims)
		}
	}
	showFileDiscovery(ctx, w, sha, &res, &data)
	prepDur := time.Since(prepStart)
	data.Nonce = nonceFor(r)
	data.StyleNonce = styleNonceFor(r)
	data.BuildCommit = buildCommit
	data.CSRFToken = csrfToken(r, "refresh")
	data.Chrome = newChrome(r, "")
	data.DownloadToken = csrfToken(r, "download")
	if beamlineToken != "" {
		data.AppealToken = csrfToken(r, "appeal")
	}
	data.DownloadEnabled = hopperAPIAvailable()
	if notStored(ctx, sha) {
		data.NotStored = true
		data.RefreshAllowed = false
		_, data.Restoring = restoring.Load(sha)
	}
	data.TakedownURL = takedownURL(takedowns.notice(sha, res.PURLBase, res.Version))
	prepareDeferredMembers(r, &res, &data)
	reportDur, parentsDur := enrichFileFromHopper(ctx, sha, &res, &data, reqLogger)
	// For a file extracted from an OS image, name the source image in the headline
	// — "/bin/ls from netbsd 10.1 (amd64)" — so a thousand "ls" binaries don't all
	// read the same. Sourced from the already-fetched found-in parent, so no query.
	if hl, ok := imageMemberHeadline(data.Parents); ok {
		data.Headline = hl
	}

	switch r.URL.Query().Get("layout") {
	case "helix4", "helix5", "organic2", "organic4", "organic5", "flat":
		data.Layout = r.URL.Query().Get("layout")
	default:
		data.Layout = "organic2"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Build", buildCommit)
	w.Header().Set("X-Layout", data.Layout)
	w.Header().Set("Link", fontPreloadLink)
	// template_ms below includes the streamed write to the client, so a slow
	// client (not a slow server) inflates it — read it alongside the client
	// RUM beacon (handleFileRUM), which times the browser side directly.
	tmplStart := time.Now()
	if err := resultTemplate.Execute(w, data); err != nil {
		reqLogger.Error("template execution failed",
			"template", "result",
			"error", err,
		)
	}
	tmplDur := time.Since(tmplStart)

	// Phase breakdown of the detail render: Debug normally (the single http
	// request line covers normal traffic), escalated to Warn past the slow
	// threshold so slow pages stay visible.
	totalDur := time.Since(requestStart)
	level := slog.LevelDebug
	if totalDur >= slowDetailThreshold {
		level = slog.LevelWarn
	}
	reqLogger.Log(ctx, level, "detail render timing",
		"cache_hit", cacheHit,
		"is_archive", data.IsArchive,
		"lookup_ms", lookupDur.Milliseconds(),
		"prepare_ms", prepDur.Milliseconds(),
		"report_ms", reportDur.Milliseconds(),
		"parents_ms", parentsDur.Milliseconds(),
		"template_ms", tmplDur.Milliseconds(),
		"total_ms", totalDur.Milliseconds(),
	)
}

// notStored reports whether hopper, which knows the file, has no copy of its
// bytes: none of its own, and no archive on disk to extract it from. It is not
// cached, so an upload that restores the bytes shows at once. A lookup that
// fails says false: the page then offers what it offers for any other file.
func notStored(ctx context.Context, sha string) bool {
	st := hopperStore.Load()
	digest, err := hex.DecodeString(sha)
	if st == nil || err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, storedLookupTimeout)
	defer cancel()
	held, err := st.Held(ctx, [][]byte{digest})
	if err != nil {
		logger.Warn("stored-bytes lookup failed", "sha256", sha, "error", err)
		return false
	}
	return len(held) == 0
}

// storedLookupTimeout bounds notStored, two index probes, so a slow hopper-db
// costs the page an explanation and not its render.
const storedLookupTimeout = time.Second

func renderFileLookupError(w http.ResponseWriter, r *http.Request, sha string, err error, reqLogger *slog.Logger) {
	if pend, ok := errors.AsType[*pendingAnalysisError](err); ok {
		reqLogger.Debug("rendering pending state", "filename", pend.Filename)
		renderPending(w, r, sha, pend.Filename, pend.StartedAt)
		return
	}
	// Ingestion ran and gave up. Say so plainly: a 404 here would tell the
	// user to re-upload, which cannot help until the backends recover.
	if failed, ok := errors.AsType[*uploadFailedError](err); ok {
		reqLogger.Warn("rendering upload-failure state", "filename", failed.Filename)
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Analysis unavailable",
			Message: "Received but not analyzed. The fault is ours; uploading again won't help until it is fixed.",
		})
		return
	}
	// Client disconnected mid-lookup: nothing left to write, and not a
	// server fault. Record 499 so logs and metrics show the abort without
	// falsely inflating 5xx or writing an error page into a broken pipe.
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		reqLogger.Debug("client disconnected during result lookup")
		w.WriteHeader(statusClientClosedRequest)
		return
	}
	if errors.Is(err, errBreakerOpen) {
		reqLogger.Warn("result lookup rejected by circuit breaker", "error", err)
		w.Header().Set("Retry-After", "10")
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Temporarily unavailable",
			Message: "The analysis backend is busy. Try again shortly.",
		})
		return
	}
	reqLogger.Warn("failed to retrieve or regenerate result",
		"error", err,
		"hopper_api_addr", hopperAPIAddr,
		"hopper_db_host", hopperDSNHost(hopperDBDSN),
		"hopper_db_connected", hopperStore.Load() != nil,
	)
	if strings.Contains(err.Error(), "not found") {
		renderError(w, r, http.StatusNotFound, errorData{
			Title:   "Result not found",
			Message: "No such result, or it expired. Upload the file again.",
		})
	} else {
		renderError(w, r, http.StatusInternalServerError, errorData{
			Title:   "Result unavailable",
			Message: "Could not load this result. Try again.",
		})
	}
}

func enrichFileFromHopper(
	ctx context.Context, sha string, res *storedResult, data *resultData, reqLogger *slog.Logger,
) (reportDur, parentsDur time.Duration) {
	if hopperStore.Load() == nil {
		return 0, 0
	}
	reportStart := time.Now()
	if cached, ok := latestReport(ctx, sha, reqLogger); ok {
		data.ReportContent = cached.Content
		data.ReportProvider = cached.Provider
		if !cached.CreatedAt.IsZero() {
			data.ReportCreated = cached.CreatedAt.Format("2 Jan 2006 15:04 UTC")
		}
	}
	reportDur = time.Since(reportStart)

	// Parent archives: only meaningful on a standalone child view, not
	// when the user is already looking at the archive itself. Contained
	// members and mere references render as separate panels.
	if !data.IsArchive {
		parentsStart := time.Now()
		backlinks := lookupParentArchives(ctx, sha, reqLogger)
		for i := range backlinks {
			if backlinks[i].containsChild() {
				data.Parents = append(data.Parents, backlinks[i])
			} else {
				data.Referrers = append(data.Referrers, backlinks[i])
			}
		}
		parentsDur = time.Since(parentsStart)
	}
	if res.PURLBase != "" && res.Version != "" {
		if data.Ribbon == nil {
			data.DriftTarget = lookupDriftTarget(ctx, sha, res.PURLBase, reqLogger)
		}
		if data.SingleArtifact {
			return reportDur, parentsDur
		}
		siblings := lookupReleaseSiblings(ctx, res.PURLBase, res.Version, reqLogger)
		data.ReleaseFiles, data.ReleaseFilesHidden, data.ReleaseFilesURL = selectReleaseFiles(
			siblings, sha, res.Filename, data.RiskLevel, res.PURLBase, res.Version,
		)
	}
	return reportDur, parentsDur
}

func prepareDeferredMembers(r *http.Request, res *storedResult, data *resultData) {
	// A compacted-archive envelope carries member stubs but no member bodies;
	// the browser hydrates the Content + galaxy from /file/{sha}/members after
	// first paint.
	data.DeferredMembers = data.Drift == nil && membersDeferred(res.RawLitmus)
	if !data.DeferredMembers {
		return
	}
	ctx, sha := r.Context(), data.SHA256
	// Warming means this is usually already built by the time anyone asks.
	// When it is, inline it: a second round trip the browser cannot even
	// start until the HTML has parsed costs more than the bytes do.
	//
	// Not for bots or non-browser fetches: most never fetch the members,
	// and a crawler walking the catalog misses this cache on every page, so
	// each warm was a whole render thrown away (2026-12-01: Lightpanda;
	// 2026-12-17: residential-proxy scrapers spoofing Chrome UAs without
	// running JS). Requiring a full browser navigation (Fetch Metadata +
	// browser Accept + non-bot UA) and bounding warmMembers concurrency
	// keeps wasted background renders from saturating CPU and DB slots.
	if cached, ok, cerr := membersCache.Get(ctx, membersKey(sha)); cerr == nil && ok && cached.HasContent {
		data.MembersHTML = template.HTML(cached.ContentHTML)  //nolint:gosec // rendered by our own templates
		data.MembersTraits = template.HTML(cached.TraitsHTML) //nolint:gosec // rendered by our own templates
		data.DeferredMembers = false
	} else if isBrowserNavigation(r) && hasBrowserAccept(r) {
		warmMembers(ctx, sha, res)
	}
}

// clientTiming is the render-timing beacon molecule.js posts after the detail
// page's first paint. Values are milliseconds since navigation start except
// MoleculeBuildMs (the Three.js scene-graph construction); Atoms is the
// molecule's node count, the dominant driver of browser render cost. Every
// field is clamped on ingest so a malformed or hostile beacon cannot skew the
// histogram.
type clientTiming struct {
	TTFBMs          float64 `json:"ttfb_ms"`
	DOMContentMs    float64 `json:"dom_content_ms"`
	MoleculeBuildMs float64 `json:"molecule_build_ms"`
	FirstRenderMs   float64 `json:"first_render_ms"`
	Atoms           int     `json:"atoms"`
}

// handleFileRUM ingests the browser render-timing beacon for a detail page,
// recording the client-render histogram plus a structured log correlated by
// sha. It performs no privileged action and mutates no state — it only clamps
// and records bounded telemetry — so it needs no CSRF token; the browser posts
// it fire-and-forget via navigator.sendBeacon and ignores the 204.
func handleFileRUM(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// A timing beacon is a few hundred bytes; cap the body hard.
	var t clientTiming
	if err := json.NewDecoder(io.LimitReader(r.Body, 512)).Decode(&t); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	size := moleculeSizeBucket(t.Atoms)
	ttfb := clampMillis(t.TTFBMs)
	domContent := clampMillis(t.DOMContentMs)
	build := clampMillis(t.MoleculeBuildMs)
	firstRender := clampMillis(t.FirstRenderMs)
	// The histogram is in seconds; the log carries the raw milliseconds.
	recordClientRender(ctx, "ttfb", size, ttfb/1000)
	recordClientRender(ctx, "dom_content", size, domContent/1000)
	recordClientRender(ctx, "molecule_build", size, build/1000)
	recordClientRender(ctx, "first_render", size, firstRender/1000)
	logger.Debug("client render timing",
		"sha256", sha,
		"atoms", t.Atoms,
		"size", size,
		"ttfb_ms", int64(ttfb),
		"dom_content_ms", int64(domContent),
		"molecule_build_ms", int64(build),
		"first_render_ms", int64(firstRender),
	)
	w.WriteHeader(http.StatusNoContent)
}

// clampMillis bounds a client-reported millisecond value to [0, 10min]. JSON
// numbers cannot carry NaN/Inf, so a plain range clamp keeps a bogus beacon
// from injecting absurd samples.
func clampMillis(ms float64) float64 {
	switch {
	case ms < 0:
		return 0
	case ms > 600000:
		return 600000
	default:
		return ms
	}
}

// moleculeSizeBucket maps a molecule's atom count to a bounded label so
// client-render latency stays correlatable with molecule complexity without an
// unbounded-cardinality metric label.
func moleculeSizeBucket(atoms int) string {
	switch {
	case atoms <= 0:
		return "unknown"
	case atoms < 50:
		return "small"
	case atoms < 250:
		return "medium"
	case atoms < 1000:
		return "large"
	default:
		return "huge"
	}
}

// handleFavicon serves the embedded SVG icon at /favicon.ico. It is
// content-typed as SVG (browsers honor the type, not the .ico extension) and
// cached hard since the asset ships with the binary.
func handleFavicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	cacheShared(w, "public, max-age=86400, immutable")
	if _, err := w.Write(faviconSVG); err != nil {
		logger.Debug("favicon write failed", "error", err)
	}
}

// robotsTxt keeps crawlers to one address per page. Every query is another
// view of a list that changes by the minute, and each one a crawler walks is
// a fresh hopper query; the fallout archive's weeks are the exception, being
// fixed. The machine endpoints and the operator's paths are no pages at all.
const robotsTxt = `User-agent: *
Allow: /fallout?week=
Disallow: /*?
Disallow: /_/
Disallow: /file/
`

func handleRobots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	cacheShared(w, "public, max-age=86400")
	if _, err := io.WriteString(w, robotsTxt); err != nil {
		logger.Debug("robots.txt write failed", "error", err)
	}
}

// securityTxtURL is the organization's RFC 9116 security.txt, the one copy
// kept for all of its sites.
const securityTxtURL = "https://isotope13.io/.well-known/security.txt"

func handleSecurityTxt(w http.ResponseWriter, r *http.Request) {
	cacheShared(w, "public, max-age=86400")
	http.Redirect(w, r, securityTxtURL, http.StatusFound)
}

// membersDeferred reports whether res is a compacted-archive envelope whose
// member bodies are lazy-loaded by the browser. The raw (cleave) section keeps
// hopper's "truncated" marker until the members are spliced back in, so this is
// the signal that the page should render member-content placeholders and the
// client should fetch /file/{sha}/members.
func membersDeferred(rawLitmus string) bool {
	if rawLitmus == "" {
		return false
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawLitmus), &env); err != nil {
		return false
	}
	return hopperWasCompacted(env["raw"])
}

// handleFileMembers serves the lazily-loaded archive-member payload for the
// detail page: the reassembled Content-tab HTML, the archive Traits HTML, and
// the galaxy molecule JSON, for the same top-maxFilesShown members the page
// caps to. Only JS-running clients reach it (a crawler renders the parent-only
// page and never fetches), so the member DB work happens for real viewers only.
func handleFileMembers(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// The response is deterministic per sha, so build it once and serve the
	// finished bytes thereafter. FetchTTL singleflights concurrent first-viewers
	// onto one build, so a burst on a freshly-crawled archive costs one member
	// fetch, not one per tab. renderMembersResponse holds the DB + reassembly +
	// render cost; on a hit none of that runs.
	cached, err := membersCache.FetchTTL(r.Context(), membersKey(sha), auxCacheTTL, func(lctx context.Context) (cachedMembers, error) {
		return renderMembersResponse(lctx, sha)
	})
	if err != nil {
		// Best-effort enhancement: the page keeps its parent-only view either
		// way, but distinguish a genuine 404 from a transient hopper fault so
		// the client (and dashboards) can tell "no such sample" from "retry".
		logger.Debug("members enrich failed", "sha256", sha, "error", err)
		if errors.Is(err, store.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	// Derived entirely from an immutable analysis and carrying no session-bound
	// token, so unlike the page HTML this is safe for shared caches. A rescan
	// changes it, which is what bounds max-age rather than "immutable".
	body, err := json.Marshal(cached)
	if err != nil {
		logger.Debug("members json encode failed", "sha256", sha, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("ETag", etag)
	cacheShared(w, "public, max-age=300, stale-while-revalidate=86400")
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if _, err := w.Write(body); err != nil {
		logger.Debug("members json write failed", "sha256", sha, "error", err)
	}
}

// renderMembersResponse builds the GET /file/{sha}/members payload: it hydrates
// the archive members, renders the Content and Traits partials, and marshals the
// JSON the client injects. It is the uncached body behind membersCache; a
// returned error is propagated (not cached) so a transient hopper fault or a
// 404 is retried on the next request rather than pinned.
func renderMembersResponse(ctx context.Context, sha string) (cachedMembers, error) {
	start := time.Now()
	res, err := enrichedResult(ctx, sha)
	if err != nil {
		return cachedMembers{}, err
	}
	return renderMembers(ctx, sha, &res, start, time.Since(start).Milliseconds())
}

// renderMembersFromResult is renderMembersResponse for a caller that already
// holds the parent's storedResult — the detail handler, warming its own page.
// It skips the parent re-read; everything downstream is identical.
func renderMembersFromResult(ctx context.Context, sha string, parent *storedResult) (cachedMembers, error) {
	start := time.Now()
	res := *parent // local copy: RawLitmus is replaced with the enriched envelope
	if membersDeferred(res.RawLitmus) {
		enriched, err := enrichMembers(ctx, sha, res.RawLitmus)
		if err != nil {
			logger.Debug("member enrichment failed; serving parent-only", "sha", sha, "error", err)
		} else if enriched != "" {
			res.RawLitmus = enriched
		}
	}
	return renderMembers(ctx, sha, &res, start, time.Since(start).Milliseconds())
}

// renderMembers turns an enriched result into the cached payload: the shared
// tail of both paths above.
func renderMembers(ctx context.Context, sha string, res *storedResult, start time.Time, enrichMS int64) (cachedMembers, error) {
	prepareStart := time.Now()
	data := prepareResultData(res.Filename, sha, res)
	prepareMS := time.Since(prepareStart).Milliseconds()
	renderStart := time.Now()

	var content, traits bytes.Buffer
	if err := resultTemplate.ExecuteTemplate(&content, "contentBody", data); err != nil {
		// A template failure is a server bug, not a transient fault — surface it
		// at Error so it isn't buried at the handler's Debug level.
		logger.Error("members render failed", "template", "contentBody", "sha256", sha, "error", err)
		return cachedMembers{}, fmt.Errorf("members render contentBody %s: %w", sha, err)
	}
	if err := resultTemplate.ExecuteTemplate(&traits, "findingsbody", data); err != nil {
		logger.Error("members render failed", "template", "findingsbody", "sha256", sha, "error", err)
		return cachedMembers{}, fmt.Errorf("members render findingsbody %s: %w", sha, err)
	}

	// The client sits on "Loading the archive's members…" for exactly this long,
	// so the phases are logged separately: a slow DB and a slow render call for
	// different fixes, and the total alone can't tell them apart.
	level := slog.LevelDebug
	if time.Since(start) >= slowDetailThreshold {
		level = slog.LevelWarn
	}
	logger.Log(ctx, level, "members render timing",
		"sha256", sha,
		"enrich_ms", enrichMS,
		"prepare_ms", prepareMS,
		"template_ms", time.Since(renderStart).Milliseconds(),
		"cleave_bytes", len(res.RawLitmus),
		"files", len(data.FileViews),
		"total_ms", time.Since(start).Milliseconds(),
	)
	return cachedMembers{
		ContentHTML: content.String(),
		TraitsHTML:  traits.String(),
		HasContent:  len(data.FileViews) > 0,
	}, nil
}

// membersKey is a sample's members-cache key. The entry is rendered HTML, so it
// belongs to the build that rendered it: a deploy that changes the templates
// must not serve the old markup for a day.
func membersKey(sha string) string {
	return sha + ":" + buildCommit
}

// maxParentArchives caps how many "found in" backlinks a child page renders.
// A single popular file (e.g. a stock package.json) can appear in hundreds
// of archives; showing all of them would dominate the page.
const maxParentArchives = 10

// filedReportType is the kind of filed report the detail page shows: a
// reverse-engineering one.
const filedReportType = "re"

// latestReport returns the most recent reverse-engineering report for
// sha (or zero-valued + false when none exists). Cached via reportCache
// with auxCacheTTL and fido's built-in singleflight, so concurrent page
// renders for the same SHA share one hopper round-trip. The not-found
// case is itself cached (via cachedReport.Found=false) so SHAs without
// reports don't fan out one query per request.
func latestReport(ctx context.Context, sha string, log *slog.Logger) (store.FiledReport, bool) {
	st := hopperStore.Load()
	digest, derr := hex.DecodeString(sha)
	if reportCache == nil || st == nil || derr != nil {
		return store.FiledReport{}, false
	}
	cached, err := reportCache.FetchTTL(ctx, sha, auxCacheTTL, func(lctx context.Context) (cachedReport, error) {
		rep, ferr := st.LatestReport(lctx, digest, filedReportType)
		if ferr != nil {
			if errors.Is(ferr, store.ErrNotFound) {
				return cachedReport{Found: false}, nil
			}
			return cachedReport{}, ferr
		}
		return cachedReport{Report: *rep, Found: true}, nil
	})
	if err != nil {
		log.Debug("failed to load reverse-engineering report", "error", err)
		return store.FiledReport{}, false
	}
	if !cached.Found {
		return store.FiledReport{}, false
	}
	return cached.Report, true
}

// lookupParentArchives finds archives that contain childSHA, sorted by
// most recent analysis. Returns nil on error (best-effort metadata).
//
// Implementation: the archives whose member lists name childSHA
// (store.Parents), with each one's display fields. The whole computation
// is wrapped in parentArchiveCache.FetchTTL so concurrent page renders
// for the same child share one full hopper sweep (singleflighted), and
// a request-bound timeout caps the worst case so a slow hopper-db
// doesn't block page render: when the deadline fires we return whatever
// we've collected so far.
func lookupParentArchives(ctx context.Context, childSHA string, log *slog.Logger) []ParentArchive {
	if parentArchiveCache == nil || hopperStore.Load() == nil {
		return nil
	}
	cached, err := parentArchiveCache.FetchTTL(ctx, childSHA, auxCacheTTL, func(lctx context.Context) (cachedParents, error) {
		entries := lookupParentArchivesFromHopper(lctx, childSHA, log)
		return cachedParents{Entries: entries}, nil
	})
	if err != nil {
		log.Debug("parent archive cache fetch failed", "error", err)
		return nil
	}
	return cached.Entries
}

// lookupParentArchivesFromHopper is the uncached loader body invoked by
// lookupParentArchives. Direct callers should not exist; route through
// the cached wrapper so concurrent fetches dedupe.
func lookupParentArchivesFromHopper(ctx context.Context, childSHA string, log *slog.Logger) []ParentArchive {
	ctx, cancel := context.WithTimeout(ctx, parentLookupTimeout)
	defer cancel()
	st := hopperStore.Load()
	digest, err := hex.DecodeString(childSHA)
	if st == nil || err != nil {
		return nil
	}
	parents, err := st.Parents(ctx, digest, maxParentArchives)
	if err != nil {
		log.Debug("parent archive lookup failed", "error", err)
		return nil
	}
	out := make([]ParentArchive, 0, len(parents))
	for i := range parents {
		out = append(out, parentArchiveFromStore(&parents[i], childSHA))
	}
	return out
}

// parentLookupTimeout bounds the single store.Parents lookup so a slow
// hopper-db degrades the backlinks, not the page.
const parentLookupTimeout = 2 * time.Second

// memberEnrichTimeout bounds the archive-member hydration behind GET
// /file/{sha}/members. The parent-only page has already painted, so member
// splicing is a best-effort enhancement: a distressed hopper-db must shed it
// fast rather than let unbounded member queries pile on (observed stretching a
// ~6-row primary-key fetch to 37s when the DB was contended).
const memberEnrichTimeout = 5 * time.Second

// membersWarmTimeout bounds the background build kicked off by warmMembers.
// Generous next to memberEnrichTimeout because nothing is waiting on it: the
// only cost of a slow warm is that the browser's own fetch does the work
// instead, which is exactly today's behaviour.
const membersWarmTimeout = 30 * time.Second

// fontPreloadLink starts the two Latin webfaces before the HTML is parsed —
// browsers honour rel=preload in the header, and Cloudflare promotes it to a
// 103 Early Hint, so the fonts are in flight while the origin is still
// rendering. Only the Latin subsets: the -ext files carry accents most pages
// never reference, and preloading an unused font is worse than not preloading.
const fontPreloadLink = `</static/fonts/inter-latin.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin, ` +
	`</static/fonts/oxanium-latin.woff2>; rel=preload; as=font; type="font/woff2"; crossorigin`

// statusClientClosedRequest is the non-standard HTTP status (499, nginx /
// Cloudflare convention) recorded when the client disconnects before prism
// finishes answering. It keeps aborted requests out of 5xx alerts without
// misreporting them as 200.
const statusClientClosedRequest = 499

// maxWarmMembersInFlight caps concurrent background warmMembers renders so a
// burst of cold archive pages cannot pin CPU or starve primary DB lookups.
// Excess warms are dropped; a real browser simply fetches /file/{sha}/members.
const maxWarmMembersInFlight = 4

var warmMembersSlots = make(chan struct{}, maxWarmMembersInFlight)

// warmMembers builds the archive-member payload in the background while the
// page HTML is still being written, so the browser's fetch a few milliseconds
// later is a cache hit rather than the thing it waits on. FetchTTL
// singleflights, so a real request arriving mid-warm joins this build instead
// of starting a second one, and a warm that loses the race costs nothing.
//
// The request context is detached (values kept, cancellation dropped): this
// outlives the response it was started from by design. When the hopper-db
// breaker is not closed or all warmMembersSlots are busy, the warm is skipped
// rather than queueing unbounded background work.
func warmMembers(ctx context.Context, sha string, res *storedResult) {
	if membersCache == nil || dbBreaker.currentState() != breakerClosed {
		return
	}
	select {
	case warmMembersSlots <- struct{}{}:
	default:
		return
	}
	// The goroutine outlives the request that started it, so it works from its
	// own copy rather than the handler's.
	parent := *res
	go func() {
		defer func() { <-warmMembersSlots }()
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), membersWarmTimeout)
		defer cancel()
		_, err := membersCache.FetchTTL(wctx, membersKey(sha), auxCacheTTL, func(lctx context.Context) (cachedMembers, error) {
			// The page render already holds this sample's envelope, so the warm
			// path splices members into that copy rather than re-reading a
			// multi-megabyte row hopper just handed us.
			return renderMembersFromResult(lctx, sha, &parent)
		})
		if err != nil {
			logger.Debug("members warm failed", "sha256", sha, "error", err)
		}
	}()
}

// hopperCacheTTL is how long a cached result is served without consulting
// hopper. Older entries are still served immediately; the refresh happens
// in a background goroutine so the request path never waits on the database.
const hopperCacheTTL = time.Hour

// slowDetailThreshold is the total uncached hopper-fetch time past which
// fetchFromHopper and handleFile log their phase breakdowns at WARN instead of
// Debug/Info, so pathological detail-page loads surface in logs regardless of
// trace sampling.
const slowDetailThreshold = time.Second

// refreshInFlight deduplicates concurrent background refreshes per sha so a
// stale entry under load triggers one hopper query, not one per request.
var refreshInFlight sync.Map // key: sha string, value: struct{}{}

// lookupResult retrieves a stored result, treating hopper as the source of
// truth and the fido cache as an in-memory/disk tier in front of it.
//
// On cache miss, fetches from hopper synchronously (shared via fido's
// singleflight so concurrent requests coalesce). On cache hit older than
// hopperCacheTTL, serves the cached value immediately and fires an async
// refresh — the serving path never blocks on hopper for stale data.
func lookupResult(ctx context.Context, sha string, reqLogger *slog.Logger) (bool, storedResult, error) {
	cacheHit := true
	res, err := cache.Fetch(ctx, sha, func(lctx context.Context) (storedResult, error) {
		cacheHit = false
		dbHost := hopperDSNHost(hopperDBDSN)
		reqLogger.Debug("cache miss, loading from hopper",
			"hopper_db_host", dbHost,
		)
		if hopperStore.Load() == nil {
			return storedResult{}, fmt.Errorf("hopper db not connected (host=%s); background reconnect in progress", dbHost)
		}
		return fetchFromHopper(lctx, sha)
	})
	if err != nil {
		// A just-uploaded sample may not be in hopper yet (upload + analysis
		// run in the background) and may not have reached prism's cache either.
		// Show the "analyzing" page rather than a 404 until ingestion lands a
		// result, and an explicit failure page once it has given up.
		if v, ok := uploadsInFlight.Load(sha); ok {
			if st, isState := v.(uploadState); isState {
				switch {
				case st.FailedAt.IsZero():
					return false, storedResult{}, &pendingAnalysisError{SHA: sha, Filename: st.Filename, StartedAt: st.StartedAt}
				case time.Since(st.FailedAt) <= uploadFailureTTL:
					return false, storedResult{}, &uploadFailedError{SHA: sha, Filename: st.Filename}
				default:
					uploadsInFlight.Delete(sha)
				}
			}
		}
		return false, storedResult{}, err
	}
	if cacheHit {
		currentVerdict(ctx, sha, &res, reqLogger)
	} else if err := verdictCache.SetTTL(ctx, sha, res.VerdictKey, verdictTTL); err != nil {
		reqLogger.Debug("verdict cache update failed", "error", err)
	}
	// Beamline's terminal response means the artifact was accepted, but the
	// normal Hopper-backed result may land a moment later. Keep the upload in
	// its pending state until that authoritative lookup succeeds.
	uploadsInFlight.Delete(sha)
	// Refresh a stale cache hit in the background so the request path never
	// blocks on hopper. The cached value is a parent-only envelope now (members
	// load lazily via /file/{sha}/members), so there's no compaction re-enrich
	// to do here — only TTL freshness. The refreshInFlight guard keeps a sha to
	// one concurrent background refresh.
	if cacheHit && time.Since(res.CachedAt) > hopperCacheTTL && hopperStore.Load() != nil {
		if _, loaded := refreshInFlight.LoadOrStore(sha, struct{}{}); !loaded {
			go refreshFromHopper(context.WithoutCancel(ctx), sha, reqLogger)
		}
	}
	return cacheHit, res, nil
}

// pendingAnalysisError signals that a sample exists in hopper but has not
// been analyzed yet (cleave_result is NULL). Handlers should render the
// "Analyzing…" page and not cache the partial result.
type pendingAnalysisError struct {
	StartedAt time.Time
	SHA       string
	Filename  string
}

func (e *pendingAnalysisError) Error() string { return "analysis pending for " + e.SHA }

// loadParentSample reads what the detail page renders for a sample from
// hopper's store (catalogResult) under the shared circuit breaker and query
// timeout, mapping not-found and not-yet-analyzed to the errors the HTTP
// handlers expect (a "not found" message for a 404, *pendingAnalysisError
// while a worker is still running). It is the common preamble for the cached
// parent-only path (fetchFromHopper) and the member-complete path
// (enrichedResult); callers layer their own span, logging, and member
// splicing on top.
func loadParentSample(ctx context.Context, sha string) (storedResult, error) {
	st := hopperStore.Load()
	if st == nil {
		return storedResult{}, fmt.Errorf("hopper db not connected (host=%s)", hopperDSNHost(hopperDBDSN))
	}
	if err := dbBreaker.allow(); err != nil {
		recordDep(ctx, "hopper-db", "lookup", "rejected", time.Time{})
		return storedResult{}, fmt.Errorf("hopper-db lookup: %w", err)
	}
	// Bound the read so a slow hopper-db can't pin the caller; a timeout trips
	// the breaker.
	ctx, cancel := context.WithTimeout(ctx, hopperQueryTimeout)
	defer cancel()
	start := time.Now()
	res, err := catalogResult(ctx, st, sha)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// The DB answered; "not found" is a healthy response, not a fault.
		dbBreaker.success()
		recordDep(ctx, "hopper-db", "lookup", "ok", start)
		return storedResult{}, fmt.Errorf("sample not found in hopper: %w", err)
	case errors.Is(err, errNotAnalyzed):
		dbBreaker.success()
		recordDep(ctx, "hopper-db", "lookup", "ok", start)
		return storedResult{}, &pendingAnalysisError{SHA: sha, Filename: res.Filename}
	case err != nil:
		dbFailed(err)
		recordDep(ctx, "hopper-db", "lookup", "error", start)
		return storedResult{}, fmt.Errorf("hopper lookup (host=%s): %w", hopperDSNHost(hopperDBDSN), err)
	default:
	}
	dbBreaker.success()
	recordDep(ctx, "hopper-db", "lookup", "ok", start)
	return res, nil
}

// fetchFromHopper reads the parent-only storedResult the detail page renders
// on first paint. Archive member reports are spliced in lazily (GET
// /file/{sha}/members), so this hot path — reached by every visitor, crawlers
// included, via lookupResult's cache — reads the members as stubs only.
func fetchFromHopper(ctx context.Context, sha string) (storedResult, error) {
	start := time.Now()
	sctx, span := obs.Span(ctx, "prism.detail.sample_lookup")
	res, err := loadParentSample(sctx, sha)
	span.End()
	if err != nil {
		return storedResult{}, err
	}
	dur := time.Since(start)
	level := slog.LevelDebug
	if dur >= slowDetailThreshold {
		level = slog.LevelWarn
	}
	logger.Log(ctx, level, "hopper detail fetch",
		"sha256", sha,
		"deferred_members", membersDeferred(res.RawLitmus),
		"envelope_bytes", len(res.RawLitmus),
		"sample_ms", dur.Milliseconds(),
	)
	return res, nil
}

// enrichMembers splices the reports of the archive members prism will
// display into the parent envelope — the top maxFilesShown by risk (from the
// stubs) plus any composite-linked members — and returns the enriched
// envelope ("" when nothing needed splicing). One primary-key read of the
// wanted members' reports, called off the render hot path so only real
// JS-running clients pay for it.
func enrichMembers(ctx context.Context, sha, envelope string) (string, error) {
	st := hopperStore.Load()
	if st == nil {
		return "", errors.New("hopper not connected")
	}
	var top struct {
		Raw json.RawMessage `json:"raw"`
	}
	if err := json.Unmarshal([]byte(envelope), &top); err != nil {
		return "", err
	}
	// Risk-ranked members first, then the members a cross-file composite drew
	// from so its trail links resolve. Both lists are deduped and the total is
	// capped: the page renders at most maxFilesShown files and
	// maxEvidenceBlocks regions, so anything past maxMemberFetch is fetched,
	// parsed and thrown away.
	wanted := make([]string, 0, maxMemberFetch)
	seen := make(map[string]bool, maxMemberFetch)
	add := func(shas []string) {
		for _, s := range shas {
			if len(wanted) >= maxMemberFetch {
				return
			}
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			wanted = append(wanted, s)
		}
	}
	risky := envelopeChildSHAs(top.Raw, sha)
	if len(risky) > maxFilesShown {
		risky = risky[:maxFilesShown]
	}
	add(risky)
	add(compositeLinkedSHAs(top.Raw, sha))
	if len(wanted) == 0 {
		return "", nil
	}
	// Gate on the same breaker as the parent lookup and bound the read tightly:
	// the page is already usable parent-only, so a slow/contended hopper-db must
	// fail this fast instead of hanging the /members request (see
	// memberEnrichTimeout). Member timeouts feed the breaker so sustained
	// distress sheds this load entirely.
	if err := dbBreaker.allow(); err != nil {
		recordDep(ctx, "hopper-db", "members", "rejected", time.Time{})
		return "", fmt.Errorf("hopper-db members: %w", err)
	}
	mctx, cancel := context.WithTimeout(ctx, memberEnrichTimeout)
	defer cancel()
	membersStart := time.Now()
	sctx, memSpan := obs.Span(mctx, "prism.detail.members")
	enriched, err := spliceMembers(sctx, st, envelope, wanted)
	memSpan.End()
	if err != nil {
		dbFailed(err)
		recordDep(ctx, "hopper-db", "members", "error", membersStart)
		return "", err
	}
	dbBreaker.success()
	recordDep(ctx, "hopper-db", "members", "ok", membersStart)
	logger.Debug("member enrich timing",
		"sha256", sha,
		"wanted", len(wanted),
		"fetch_ms", time.Since(membersStart).Milliseconds(),
		"enriched_bytes", len(enriched),
	)
	return enriched, nil
}

// enrichedResult loads a sample and returns its storedResult with the archive
// members spliced in — the member-complete view the lazy /members endpoint and
// the JSON export need (the cached fetchFromHopper result is parent-only).
func enrichedResult(ctx context.Context, sha string) (storedResult, error) {
	res, err := loadParentSample(ctx, sha)
	if err != nil {
		return storedResult{}, err
	}
	if membersDeferred(res.RawLitmus) {
		if enriched, eerr := enrichMembers(ctx, sha, res.RawLitmus); eerr != nil {
			logger.Debug("member enrichment failed; serving parent-only", "sha", sha, "error", eerr)
		} else if enriched != "" {
			res.RawLitmus = enriched
		}
	}
	return res, nil
}

// compositeLinkedSHAs returns the content SHAs of members that a notable+
// finding on the container draws from, ranked by the strongest such finding
// (then SHA for determinism). These are the files the archive's verdict hangs
// on, regardless of their own standalone score.
func compositeLinkedSHAs(cleaveResult []byte, parentSHA string) []string {
	if len(cleaveResult) == 0 {
		return nil
	}
	var env struct {
		Files []json.RawMessage `json:"files"`
		FS    []json.RawMessage `json:"fs"`
	}
	if json.Unmarshal(cleaveResult, &env) != nil {
		return nil
	}
	entries := env.Files
	if len(entries) == 0 {
		entries = env.FS
	}
	idToSHA := make(map[int]string, len(entries))
	var containerFindings []json.RawMessage
	for _, raw := range entries {
		var f struct {
			SHA      string            `json:"sha"`
			Traits   []json.RawMessage `json:"traits"`
			Find     []json.RawMessage `json:"find"`
			TS       []json.RawMessage `json:"ts"`
			ID       int               `json:"id"`
			Depth    int               `json:"depth"`
			OldDepth int               `json:"dp"`
		}
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		if f.SHA != "" {
			idToSHA[f.ID] = f.SHA
		}
		depth := f.Depth
		if depth == 0 {
			depth = f.OldDepth
		}
		if depth == 0 {
			containerFindings = f.Traits
			if len(containerFindings) == 0 {
				containerFindings = f.Find
			}
			if len(containerFindings) == 0 {
				containerFindings = f.TS
			}
		}
	}

	maxCrit := make(map[string]int)
	for _, raw := range containerFindings {
		crit, ids := containerFindingMemberIDs(raw)
		if crit < minFileCrit {
			continue // notable+ only
		}
		for _, id := range ids {
			memberSHA, ok := idToSHA[id]
			if !ok || memberSHA == parentSHA {
				continue
			}
			if crit > maxCrit[memberSHA] {
				maxCrit[memberSHA] = crit
			}
		}
	}
	if len(maxCrit) == 0 {
		return nil
	}
	out := make([]string, 0, len(maxCrit))
	for memberSHA := range maxCrit {
		out = append(out, memberSHA)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if maxCrit[out[i]] != maxCrit[out[j]] {
			return maxCrit[out[i]] > maxCrit[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

// containerFindingMemberIDs extracts the criticality and referenced member file
// IDs from a raw container finding across v6–v8 wire shapes.
func containerFindingMemberIDs(raw json.RawMessage) (crit int, ids []int) {
	type leg struct {
		File    int `json:"file"`
		OldFile int `json:"f"`
	}
	var fd struct {
		Src     *int     `json:"src"`
		From    []leg    `json:"from"`
		Srcs    []leg    `json:"srcs"`
		Locs    []string `json:"loc"`
		OldLocs []string `json:"el"`
		Crit    int      `json:"crit"`
		OldCrit int      `json:"l"`
	}
	if json.Unmarshal(raw, &fd) != nil {
		return 0, nil
	}
	crit = cmp.Or(fd.Crit, fd.OldCrit)
	legs := fd.From
	if len(legs) == 0 {
		legs = fd.Srcs
	}
	for _, lg := range legs {
		ids = append(ids, cmp.Or(lg.File, lg.OldFile))
	}
	if len(ids) == 0 && fd.Src != nil {
		ids = append(ids, *fd.Src)
	}
	if len(ids) == 0 {
		locs := fd.Locs
		if len(locs) == 0 {
			locs = fd.OldLocs
		}
		for _, loc := range locs {
			if id, ok := parseLocationID(loc); ok {
				ids = append(ids, id)
			}
		}
	}
	return crit, ids
}

// envelopeChildSHAs returns the member SHAs of a compacted archive envelope: the
// files[] entries other than the container, which compaction keeps as
// lightweight stubs. Returns nil for an envelope that carries no member stubs
// (an older stored archive) — callers then have only sample_locations.
func envelopeChildSHAs(cleaveResult []byte, parentSHA string) []string {
	if len(cleaveResult) == 0 {
		return nil
	}
	var env struct {
		Files []json.RawMessage `json:"files"`
		FS    []json.RawMessage `json:"fs"`
	}
	if json.Unmarshal(cleaveResult, &env) != nil {
		return nil
	}
	entries := env.Files
	if len(entries) == 0 {
		entries = env.FS
	}
	// Rank by the per-file risk the stub carries so a capped fetch pulls the
	// most significant members first — the same criticality order the Content
	// tab and galaxy display, so the fetched set and the displayed set agree.
	// Compaction retains a stub per member up to maxArchiveMembers (100k), so
	// this sees the whole member set, not a truncated prefix.
	type member struct {
		sha  string
		risk int
	}
	members := make([]member, 0, len(entries))
	for _, raw := range entries {
		var f struct {
			SHA  string `json:"sha"`
			Risk int    `json:"risk"`
		}
		if json.Unmarshal(raw, &f) != nil || f.SHA == "" || f.SHA == parentSHA {
			continue
		}
		members = append(members, member{sha: f.SHA, risk: f.Risk})
	}
	sort.SliceStable(members, func(i, j int) bool { return members[i].risk > members[j].risk })
	out := make([]string, len(members))
	for i, m := range members {
		out[i] = m.sha
	}
	return out
}

// hopperWasCompacted reports whether the cleave result was stripped of child
// entries by hopper's compactCleaveResultForStorage, which always sets the
// "truncated" marker when it does so. Callers should query hopper for samples
// whose parent matches and splice them back in.
//
// It keys off "truncated" alone, not omitted_files: a result prism has already
// reassembled keeps omitted_files for the members beyond its fetch cap but
// clears "truncated", so it is correctly seen as enriched — without it, the
// read path would re-enrich a partially-merged archive on every cache hit.
func hopperWasCompacted(cleaveResult []byte) bool {
	if len(cleaveResult) == 0 {
		return false
	}
	var env struct {
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(cleaveResult, &env); err != nil {
		return false
	}
	return env.Truncated
}

// refreshFromHopper reloads a sample from hopper and writes it into the cache.
// Invoked in a goroutine when the cached entry has exceeded hopperCacheTTL so
// the serving path never blocks on the database. The caller should pass a
// context detached from the request via context.WithoutCancel so the refresh
// survives the request completing.
func refreshFromHopper(ctx context.Context, sha string, reqLogger *slog.Logger) {
	defer refreshInFlight.Delete(sha)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := fetchFromHopper(ctx, sha)
	if err != nil {
		reqLogger.Debug("background refresh from hopper failed", "error", err)
		return
	}
	if err := cache.SetAsync(ctx, sha, res); err != nil {
		reqLogger.Debug("background cache update failed", "error", err)
		return
	}
	// The refresh's lookup is the newest word on the verdict; an older key left
	// behind would read as a move and rebuild the page again (currentVerdict).
	if err := verdictCache.SetTTL(ctx, sha, res.VerdictKey, verdictTTL); err != nil {
		reqLogger.Debug("verdict cache update failed", "error", err)
	}
	reqLogger.Debug("background refresh from hopper completed")
}

// Download-from-hopper retry tuning. hopper's retryable answers (a 503 while
// warming up, extraction slots momentarily full, or a transient I/O blip) carry
// a Retry-After and usually clear within a beat, but a cold or busy hopper can
// take longer, so we wait patiently rather than failing the user's click.
const (
	// downloadAttemptTimeout bounds the wait for hopper to *start* responding to
	// one attempt. It does not cap the stream itself: once a 200 arrives the body
	// flows under the client's longer timeout, so a large file isn't truncated.
	downloadAttemptTimeout = 60 * time.Second
	// downloadMaxRetryWait clamps a Retry-After hint so a misbehaving or
	// pathological value can't strand the waiting user for minutes.
	downloadMaxRetryWait = 60 * time.Second
)

// downloadBackoff is the default wait before each download retry: 15s, then
// 30s — three attempts in all. A 503's Retry-After overrides the matching entry
// when hopper sends one (clamped to downloadMaxRetryWait).
var downloadBackoff = []time.Duration{15 * time.Second, 30 * time.Second}

// parseRetryAfter reads a delta-seconds Retry-After header (RFC 9110 §10.2.3).
// hopper emits integer seconds; a missing, negative, or HTTP-date value falls
// back to def.
func parseRetryAfter(v string, def time.Duration) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

// sleepCtx waits for d or until ctx is cancelled, reporting whether the full
// wait elapsed. A false return (client went away mid-backoff) tells the caller
// to abandon the retry rather than issue a request nobody is waiting for.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// drainClose reads and discards a small tail of body then closes it, so an
// idle keep-alive connection can be reused instead of dropped after a non-2xx
// response we don't otherwise read.
func drainClose(body io.ReadCloser, log *slog.Logger) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096)) //nolint:errcheck // diagnostics-free drain for connection reuse
	if err := body.Close(); err != nil {
		log.Debug("hopper download body close failed", "error", err)
	}
}

// retryAfterSeconds renders a backoff duration as the integer delta-seconds a
// Retry-After header carries, never less than 1.
func retryAfterSeconds(d time.Duration) int {
	if s := int(d / time.Second); s >= 1 {
		return s
	}
	return 1
}

// hopperUserAgent names prism to hopper, which refuses a client that does not
// name itself.
const hopperUserAgent = "prism (atomdrift)"

// authorizeHopper readies a request for hopper's API: prism's name and the
// fleet credential ([hopper.Authorize]).
func authorizeHopper(req *http.Request) {
	req.Header.Set("User-Agent", hopperUserAgent)
	hopper.Authorize(req)
}

// doHopperFileFetch performs GET /v1/files/{sha} with a patient, Retry-After
// aware retry loop. On success it returns the live response and a cancel func
// the caller MUST defer — it keeps the streaming context alive, so cancelling
// early would truncate the body. On failure it returns a *downloadFetchError
// describing the HTTP error to surface to the client.
func doHopperFileFetch(ctx context.Context, sha string, dlStart time.Time, reqLogger *slog.Logger) (*http.Response, context.CancelFunc, *downloadFetchError) {
	for attempt := 1; ; attempt++ {
		// Bound the wait for hopper to *start* responding without capping the
		// stream: the AfterFunc cancels this attempt only if no response has
		// arrived in time. On a kept response we stop the timer and let the body
		// flow under the client's longer timeout, so a multi-GB file isn't
		// truncated at downloadAttemptTimeout.
		attemptCtx, cancel := context.WithCancel(ctx)
		timer := time.AfterFunc(downloadAttemptTimeout, cancel)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, hopperFileURL(sha), http.NoBody)
		if err != nil {
			timer.Stop()
			cancel()
			return nil, nil, &downloadFetchError{status: http.StatusInternalServerError, msg: "failed to prepare download"}
		}
		authorizeHopper(req)
		resp, err := hopperClient.Do(req)
		if err != nil {
			timer.Stop()
			cancel()
			// A fired attempt timer (or a parent cancel) surfaces here as a context
			// error; either way the attempt failed, so trip the breaker and retry.
			apiBreaker.failure()
			recordDep(ctx, "hopper-api", "download", "error", dlStart)
			if attempt <= len(downloadBackoff) && sleepCtx(ctx, downloadBackoff[attempt-1]) {
				reqLogger.Warn("hopper download attempt failed; retrying",
					"attempt", attempt, "error", err, "backoff", downloadBackoff[attempt-1])
				continue
			}
			status, msg := http.StatusBadGateway, "download unavailable"
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				status, msg = http.StatusGatewayTimeout, "download timed out; try again"
			}
			reqLogger.Warn("hopper download request failed", "error", err, "hopper_api_addr", hopperAPIAddr)
			return nil, nil, &downloadFetchError{status: status, msg: msg}
		}
		// 503 is hopper backpressure (warming up, extraction slots momentarily
		// full, or a transient I/O blip), not a fault — it carries a Retry-After
		// and must not trip the breaker. Honor the hint (clamped), retry within
		// budget, and on the last attempt hand the Retry-After back so the client
		// backs off by the amount hopper asked for.
		if resp.StatusCode == http.StatusServiceUnavailable {
			timer.Stop()
			idx := min(attempt-1, len(downloadBackoff)-1)
			wait := min(parseRetryAfter(resp.Header.Get("Retry-After"), downloadBackoff[idx]), downloadMaxRetryWait)
			drainClose(resp.Body, reqLogger)
			cancel()
			recordDep(ctx, "hopper-api", "download", "rejected", dlStart)
			if attempt <= len(downloadBackoff) && sleepCtx(ctx, wait) {
				reqLogger.Warn("hopper download unavailable; retrying", "attempt", attempt, "retry_after", wait)
				continue
			}
			return nil, nil, &downloadFetchError{
				status:     http.StatusServiceUnavailable,
				msg:        "download temporarily unavailable; try again shortly",
				retryAfter: strconv.Itoa(retryAfterSeconds(wait)),
			}
		}
		// A response we'll act on (200 or a terminal status). Stop the response
		// timer; if the caller streams the body it's bounded by the client timeout.
		timer.Stop()
		return resp, cancel, nil
	}
}

func writeDownloadFetchError(w http.ResponseWriter, ferr *downloadFetchError) {
	if ferr.retryAfter != "" {
		w.Header().Set("Retry-After", ferr.retryAfter)
	}
	http.Error(w, ferr.msg, ferr.status)
}

// fetchHopperFile performs GET /v1/files/{sha} with a patient, Retry-After
// aware retry loop. On failure it writes the appropriate status to w and
// returns (nil, nil); the caller simply returns.
func fetchHopperFile(w http.ResponseWriter, r *http.Request, sha string, dlStart time.Time, reqLogger *slog.Logger) (*http.Response, context.CancelFunc) {
	resp, cancel, ferr := doHopperFileFetch(r.Context(), sha, dlStart, reqLogger)
	if ferr != nil {
		writeDownloadFetchError(w, ferr)
		return nil, nil
	}
	return resp, cancel
}

func hopperDownloadStatusError(status int, reqLogger *slog.Logger) *downloadFetchError {
	switch status {
	case http.StatusNotFound:
		return &downloadFetchError{status: http.StatusNotFound, msg: "not found"}
	case http.StatusGone:
		// hopper has the DB row but the bytes were deleted from disk — permanent.
		return &downloadFetchError{status: http.StatusGone, msg: "this file is no longer available"}
	case http.StatusBadRequest:
		return &downloadFetchError{status: http.StatusBadRequest, msg: "invalid sha256"}
	case http.StatusRequestEntityTooLarge:
		return &downloadFetchError{
			status: http.StatusRequestEntityTooLarge,
			msg:    "file is too large to download from the browser; use Atomdrift Scan at https://atomdrift.org/scan/",
		}
	case http.StatusUnsupportedMediaType:
		return &downloadFetchError{status: http.StatusUnsupportedMediaType, msg: "this archive type can't be served for download"}
	case http.StatusUnprocessableEntity:
		// Encrypted, corrupt, or otherwise unextractable archive member — permanent.
		return &downloadFetchError{status: http.StatusUnprocessableEntity, msg: "this file could not be extracted for download"}
	default:
		reqLogger.Warn("hopper download returned unexpected status", "status", status)
		return &downloadFetchError{status: http.StatusBadGateway, msg: "download unavailable"}
	}
}

// fetchHopperToWriter downloads sha from hopper into dst, enforcing the
// circuit breaker, retry loop, status mapping, and maxDownloadSize cap.
func fetchHopperToWriter(ctx context.Context, sha string, dst io.Writer, reqLogger *slog.Logger) error {
	if err := apiBreaker.allow(); err != nil {
		recordDep(ctx, "hopper-api", "download", "rejected", time.Time{})
		reqLogger.Warn("hopper download skipped", "error", err)
		return &downloadFetchError{
			status:     http.StatusServiceUnavailable,
			msg:        "download temporarily unavailable",
			retryAfter: "10",
		}
	}
	dlStart := time.Now()
	resp, streamCancel, ferr := doHopperFileFetch(ctx, sha, dlStart, reqLogger)
	if ferr != nil {
		return ferr
	}
	defer streamCancel()
	defer func() {
		if err := resp.Body.Close(); err != nil {
			reqLogger.Debug("hopper download body close failed", "error", err)
		}
	}()

	if resp.StatusCode >= http.StatusInternalServerError {
		apiBreaker.failure()
		recordDep(ctx, "hopper-api", "download", "error", dlStart)
	} else {
		apiBreaker.success()
		recordDep(ctx, "hopper-api", "download", "ok", dlStart)
	}

	if resp.StatusCode != http.StatusOK {
		return hopperDownloadStatusError(resp.StatusCode, reqLogger)
	}

	contentLength := resp.Header.Get("Content-Length")
	size, err := strconv.ParseInt(contentLength, 10, 64)
	if err != nil || size < 0 {
		reqLogger.Warn("hopper download missing Content-Length", "value", contentLength)
		return &downloadFetchError{status: http.StatusBadGateway, msg: "download unavailable"}
	}
	if size > maxDownloadSize {
		reqLogger.Info("download rejected: file too large", "size_bytes", size, "max_bytes", maxDownloadSize)
		return &downloadFetchError{
			status: http.StatusRequestEntityTooLarge,
			msg:    "file exceeds the 400 MB browser download limit; use Atomdrift Scan at https://atomdrift.org/scan/",
		}
	}

	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxDownloadSize+1))
	if err != nil {
		return err
	}
	if n > maxDownloadSize {
		reqLogger.Warn("hopper download exceeded maxDownloadSize", "bytes", n, "max_bytes", maxDownloadSize)
		return &downloadFetchError{
			status: http.StatusRequestEntityTooLarge,
			msg:    "file exceeds the 400 MB browser download limit; use Atomdrift Scan at https://atomdrift.org/scan/",
		}
	}
	if n != size {
		reqLogger.Warn("hopper download truncated", "got_bytes", n, "expected_bytes", size)
		return &downloadFetchError{status: http.StatusBadGateway, msg: "download unavailable"}
	}
	return nil
}

func serveCachedDownload(w http.ResponseWriter, r *http.Request, f *os.File, info os.FileInfo, filename string, reqLogger *slog.Logger) {
	if info.Size() > maxDownloadSize {
		reqLogger.Info("download rejected: file too large", "size_bytes", info.Size(), "max_bytes", maxDownloadSize)
		http.Error(w, "file exceeds the 400 MB browser download limit; use Atomdrift Scan at https://atomdrift.org/scan/", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": filename,
	}))
	// Passing zero modtime keeps mtime purely an internal LRU clock while
	// preserving Content-Length, Range/resume, HEAD, and sendfile(2).
	http.ServeContent(w, r, "", time.Time{}, f)
}

func serveFileDownload(w http.ResponseWriter, r *http.Request, sha, ip string) {
	if !validSHA256(sha) {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}

	reqLogger := logger.With("sha256", sha, "client_ip", ip)

	// Gate downloads to button-driven flows. The token in ?t=<…> is
	// session-bound and short-lived (csrfMaxAge), so a copy-pasted URL,
	// a search-engine fetch, or a wayback capture all fail. Mirrors the
	// rescan/upload CSRF protection but on a GET, where the token rides
	// in the query string rather than a form body.
	if !csrfValid(r, "download", r.URL.Query().Get("t")) {
		reqLogger.Debug("download rejected: missing or invalid token")
		http.Error(w, "download is button-only; reload the file page and try again", http.StatusForbidden)
		return
	}

	if !hopperAPIAvailable() && !downloadCache.has(sha) {
		reqLogger.Info("download rejected: hopper-api unavailable")
		w.Header().Set("Retry-After", "15")
		http.Error(w, "download temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	if !downloadRateLimiter.allow(ip) {
		reqLogger.Warn("download rate limited")
		w.Header().Set("Retry-After", "360")
		http.Error(w, "rate limit reached: 25 downloads per hour", http.StatusTooManyRequests)
		return
	}

	_, res, err := lookupResult(r.Context(), sha, reqLogger)
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
			w.WriteHeader(statusClientClosedRequest)
		case errors.Is(err, errBreakerOpen):
			w.Header().Set("Retry-After", "10")
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		case strings.Contains(err.Error(), "not found"):
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	if id := takedowns.notice(sha, res.PURLBase, res.Version); id != "" {
		downloadCache.remove(sha)
		reqLogger.Info("download refused: takedown", "notice", id)
		http.Error(w, "withdrawn after a takedown notice: "+takedownURL(id), http.StatusUnavailableForLegalReasons)
		return
	}

	if downloadGate(r, sha, reqLogger) {
		if ssoKey == nil {
			renderError(w, r, http.StatusForbidden, errorData{
				Title:   "Download disabled",
				Message: "This file needs sign-in to download, and sign-in is not available.",
			})
			return
		}
		http.Redirect(w, r, "/_/signin?sha="+sha, http.StatusSeeOther)
		return
	}

	filename := res.Filename
	if res.Package != "" {
		filename = versionedFilename(filename, res.Version)
	}
	filename = sanitizeDownloadFilename(filename, sha)

	if downloadCache != nil {
		f, info, err := downloadCache.fetch(r.Context(), sha, func(fctx context.Context, dst io.Writer) error {
			return fetchHopperToWriter(fctx, sha, dst, reqLogger)
		})
		if err == nil && f != nil {
			defer func() {
				if closeErr := f.Close(); closeErr != nil {
					reqLogger.Debug("close cached download file failed", "error", closeErr)
				}
			}()
			serveCachedDownload(w, r, f, info, filename, reqLogger)
			return
		}
		if err != nil {
			if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
				w.WriteHeader(statusClientClosedRequest)
				return
			}
			if ferr, ok := errors.AsType[*downloadFetchError](err); ok {
				writeDownloadFetchError(w, ferr)
				return
			}
			// Disk error or hash mismatch on cache write: log and fall back to
			// direct streaming if hopper is reachable, so local disk issues
			// never break downloads.
			reqLogger.Warn("download cache failed; falling back to direct stream", "error", err)
		}
	}

	if !hopperAPIAvailable() {
		reqLogger.Info("download rejected: hopper-api unavailable")
		w.Header().Set("Retry-After", "15")
		http.Error(w, "download temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	if err := apiBreaker.allow(); err != nil {
		recordDep(r.Context(), "hopper-api", "download", "rejected", time.Time{})
		reqLogger.Warn("hopper download skipped", "error", err)
		w.Header().Set("Retry-After", "10")
		http.Error(w, "download temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	dlStart := time.Now()
	resp, streamCancel := fetchHopperFile(w, r, sha, dlStart, reqLogger)
	if resp == nil {
		return // fetchHopperFile already wrote the error response.
	}
	defer streamCancel()
	defer func() {
		if err := resp.Body.Close(); err != nil {
			reqLogger.Debug("hopper download body close failed", "error", err)
		}
	}()

	if resp.StatusCode >= http.StatusInternalServerError {
		apiBreaker.failure()
		recordDep(r.Context(), "hopper-api", "download", "error", dlStart)
	} else {
		apiBreaker.success()
		recordDep(r.Context(), "hopper-api", "download", "ok", dlStart)
	}

	if resp.StatusCode != http.StatusOK {
		writeDownloadFetchError(w, hopperDownloadStatusError(resp.StatusCode, reqLogger))
		return
	}

	// Defense in depth: the UI hides the button above maxDownloadSize, but
	// a determined client could still hit /file/<sha>.dl directly. Require
	// hopper to advertise a Content-Length we can trust and reject above
	// the cap before streaming a single byte.
	contentLength := resp.Header.Get("Content-Length")
	size, err := strconv.ParseInt(contentLength, 10, 64)
	if err != nil || size < 0 {
		reqLogger.Warn("hopper download missing Content-Length", "value", contentLength)
		http.Error(w, "download unavailable", http.StatusBadGateway)
		return
	}
	if size > maxDownloadSize {
		reqLogger.Info("download rejected: file too large", "size_bytes", size, "max_bytes", maxDownloadSize)
		http.Error(w, "file exceeds the 400 MB browser download limit; use Atomdrift Scan at https://atomdrift.org/scan/", http.StatusRequestEntityTooLarge)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": filename,
	}))
	w.Header().Set("Content-Length", contentLength)
	if lastModified := resp.Header.Get("Last-Modified"); lastModified != "" {
		w.Header().Set("Last-Modified", lastModified)
	}

	// Cap the streamed body to maxDownloadSize even if hopper lied about
	// Content-Length, so a misbehaving backend can't blow past the limit.
	if _, err := io.Copy(w, io.LimitReader(resp.Body, maxDownloadSize)); err != nil {
		reqLogger.Debug("download write failed", "error", err)
	}
}

// writeJSONError writes a JSON-encoded error envelope so the client never
// has to guess whether a response body is plain text or JSON.
func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": code}) //nolint:errcheck,errchkjson // payload is a map[string]string (JSON-safe); response already failed
}

// handleRefresh accepts any user's request to refresh a sample's analysis,
// gated at prism by a valid CSRF token and a global rate limit, then forwarded
// through Beamline's refresh path. The page-level cooldown still controls when
// the button is offered; Scan's traits-version comparison controls whether any
// analysis work is actually needed.
func handleRefresh(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	ip := clientIP(r)
	reqLogger := logger.With("sha256", sha, "client_ip", ip, "action", "refresh")

	if !validSHA256(sha) {
		writeJSONError(w, http.StatusBadRequest, "invalid_sha", "invalid SHA256")
		return
	}
	// The legitimate body is `csrf_token=<~70 bytes>` — 4 KiB is generous
	// and bounds resource use against a malicious huge-form POST.
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_form", "malformed request")
		return
	}
	if !csrfValid(r, "refresh", r.FormValue("csrf_token")) {
		writeJSONError(w, http.StatusForbidden, "bad_csrf", "CSRF token missing or expired; reload the page and try again")
		return
	}
	if !refreshLimiter.Allow() {
		reqLogger.Warn("refresh rate-limited")
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "too many refresh requests; wait a moment")
		return
	}
	current, err := requestRefresh(r.Context(), sha)
	if err != nil {
		reqLogger.Error("refresh: beamline request failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "refresh_failed", "failed to queue refresh")
		return
	}
	status := "queued"
	if current {
		status = "current"
	}
	reqLogger.Info("refresh accepted", "status", status)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": status}) //nolint:errcheck,errchkjson // map[string]string is JSON-safe
}

// hopperDSNHost extracts the host:port from a postgres DSN for logging.
// Credentials and database name are dropped so log lines stay safe to
// share. Returns "unknown" if the DSN can't be parsed — never returns the
// raw DSN, which could leak a password.
func hopperDSNHost(dsn string) string {
	if dsn == "" {
		return "unknown"
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return "unknown"
	}
	return u.Host
}

// connectHopperWithRetry runs in a background goroutine after a startup-
// time hopper.Open failure. It retries with exponential backoff capped at
// 2 minutes per attempt (per project xreliable standards) and keeps trying
// until the parent context is canceled. On success it publishes the handle
// via atomic.Pointer and kicks off the feed cache loop.
func connectHopperWithRetry(ctx context.Context) {
	host := hopperDSNHost(hopperDBDSN)
	logger.Info("scheduling background hopper reconnect", "hopper_db_host", host)
	attempt := 0
	retryErr := retry.Do(
		func() error {
			attempt++
			st, pool, err := openHopperStore(ctx, hopperDBDSN, hopperSchema)
			if err != nil {
				logger.Warn("hopper reconnect attempt failed",
					"hopper_db_host", host,
					"attempt", attempt,
					"error", err,
				)
				return err
			}
			if !hopperStore.CompareAndSwap(nil, st) {
				// Another goroutine beat us to it (shouldn't happen — only
				// startup and this loop write — but be defensive so we don't
				// leak the second pool).
				pool.Close()
				return nil
			}
			if err := obspgx.PoolStats("prism", pool); err != nil {
				logger.Warn("pool stats registration", "error", err)
			}
			hopperReadPool.Store(pool)
			logger.Info("hopper reconnected",
				"hopper_db_host", host,
				"attempt", attempt,
			)
			go refreshFeedCacheLoop(ctx)
			return nil
		},
		retry.Context(ctx),
		retry.Attempts(0), // retry forever until ctx cancels
		retry.Delay(1*time.Second),
		retry.MaxDelay(2*time.Minute),
		retry.DelayType(retry.CombineDelay(retry.BackOffDelay, retry.RandomDelay)),
		retry.LastErrorOnly(true),
	)
	if retryErr != nil && !errors.Is(retryErr, context.Canceled) {
		logger.Warn("hopper reconnect loop exited", "hopper_db_host", host, "error", retryErr)
	}
}

func hopperFileURL(sha string) string {
	base := strings.TrimSpace(hopperAPIAddr)
	if base == "" {
		base = defaultHopperAPIAddr
	}
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	u, err := url.Parse(base)
	if err != nil {
		return "http://" + defaultHopperAPIAddr + "/v1/files/" + sha
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/files/" + sha
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func serveFileJSON(w http.ResponseWriter, r *http.Request, sha, ip string) {
	if !validSHA256(sha) {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}

	reqLogger := logger.With("sha256", sha, "client_ip", ip)

	// The JSON export is the full envelope, so it hydrates archive members
	// (the interactive page defers them, but an API caller wants everything).
	res, err := enrichedResult(r.Context(), sha)
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
			w.WriteHeader(statusClientClosedRequest)
		case errors.Is(err, errBreakerOpen):
			w.Header().Set("Retry-After", "10")
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		case strings.Contains(err.Error(), "not found"):
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	if res.RawLitmus == "" {
		http.Error(w, "raw report not available for this result", http.StatusNotFound)
		return
	}

	// Pass the raw litmus response through with minimal intervention: only
	// normalise the server-side temp path to the original uploaded filename.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(res.RawLitmus), &raw); err != nil {
		http.Error(w, "failed to parse stored report", http.StatusInternalServerError)
		return
	}
	filenameJSON, err := json.Marshal(res.Filename)
	if err != nil {
		http.Error(w, "failed to encode filename", http.StatusInternalServerError)
		return
	}
	raw["path"] = filenameJSON

	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		http.Error(w, "failed to encode result", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if _, err := w.Write(b); err != nil {
		reqLogger.Debug("json write failed", "error", err)
	}
}

// renderPending serves the "Analyzing…" wait page for a SHA whose sample
// row exists in hopper but has no cleave_result yet. The page opens an
// SSE connection to /file/<sha>/wait that flips to a result-page reload
// the moment a worker writes the cleave result.
func renderPending(w http.ResponseWriter, r *http.Request, sha, filename string, startedAt time.Time) {
	if filename == "" {
		filename = sha[:12] + "…"
	}
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	_, pendingUpload := uploadEventStreams.Load(sha)
	shaJSON, err := json.Marshal(sha)
	if err != nil {
		shaJSON = []byte(`""`)
	}
	data := resultData{
		Pending:        true,
		PendingUpload:  pendingUpload,
		PendingStarted: startedAt.UnixMilli(),
		SHA256JSON:     template.JS(shaJSON), //nolint:gosec // sha is validated 64-hex
		Filename:       filename,
		Headline:       filename,
		SHA256:         sha,
		SHA256Short:    sha[:12] + "...",
		Nonce:          nonceFor(r),
		StyleNonce:     styleNonceFor(r),
		BuildCommit:    buildCommit,
		Chrome:         newChrome(r, ""),
		SourceLabel:    "browser upload",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Pending pages must never be cached: a CDN that pins this could
	// serve "Analyzing…" forever even after the real result lands.
	w.Header().Set("Cache-Control", "no-store")
	if err := resultTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed", "template", "result-pending", "error", err)
	}
}

const (
	// waitPollInterval controls how often the SSE wait loop checks hopper
	// for a populated cleave_result. 500 ms is fast enough that the
	// worker→browser delay is imperceptible (typical analyses take seconds)
	// while keeping hopper QPS bounded under many concurrent waiters.
	waitPollInterval = 500 * time.Millisecond
	// waitMaxClientsTotal caps simultaneous SSE waiters across all clients;
	// past this point we 503 new connections so a coordinated browser swarm
	// can't pin hopper. Real concurrent waiters in normal use are dozens.
	waitMaxClientsTotal = 256
	// waitMaxClientsPerIP caps simultaneous waiters from one source. A
	// single user only needs as many as they have open pending tabs.
	waitMaxClientsPerIP = 4
	// waitMaxDuration bounds a single SSE connection. The browser auto-
	// reconnects on close, so we recycle the underlying DB poll loop
	// every five minutes — bounding goroutine lifetime if a tab is left
	// open indefinitely.
	waitMaxDuration = 5 * time.Minute
	// waitHeartbeatInterval keeps proxies that buffer streamed responses
	// (nginx, Cloudflare) from killing the connection during long waits.
	// SSE comments are syntactic no-ops on the client side.
	waitHeartbeatInterval = 15 * time.Second
)

// sanitizeDownloadFilename produces a Content-Disposition-safe filename from
// a sample's stored filename. Strips path components, control bytes (Cc), and
// Unicode format chars (Cf) — the latter covers directional overrides like
// RLO that can disguise a binary's extension in the browser download UI.
// Falls back to sha when nothing usable remains.
func sanitizeDownloadFilename(stored, sha string) string {
	name := filepath.Base(strings.TrimSpace(stored))
	if name == "." || name == "/" || name == "" {
		return sha
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return sha
	}
	return out
}

// readyPayload returns the JSON body for the SSE "ready" event. sha has
// already been validated as 64-hex by handleFileWait, but using json.Marshal
// keeps escaping correct if the input shape ever changes.
func readyPayload(sha string) string {
	b, err := json.Marshal(map[string]string{"sha256": sha})
	if err != nil {
		return `{"sha256":""}`
	}
	return string(b)
}

// handleFileEvents streams the Beamline progress transcript for a browser
// upload. It is intentionally separate from /wait: Beamline describes the
// analysis phases, while Hopper decides when the authoritative result exists.
func handleFileEvents(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}
	value, ok := uploadEventStreams.Load(sha)
	if !ok {
		http.Error(w, "upload progress not found", http.StatusNotFound)
		return
	}
	stream, ok := value.(*uploadEventStream)
	if !ok {
		http.Error(w, "upload progress unavailable", http.StatusInternalServerError)
		return
	}
	subscription := stream.subscribe()
	defer subscription.unsubscribe()
	ip := clientIP(r)
	if !waitAcquire(ip) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "too many concurrent upload streams", http.StatusTooManyRequests)
		return
	}
	defer waitRelease(ip)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	emit := func(event string, frame []byte) bool {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, frame); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, event := range subscription.history {
		if !emit(event.kind, event.data) {
			return
		}
	}
	events := subscription.events
	if subscription.closed {
		events = nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), uploadProgressTTL)
	defer cancel()
	readyTicker := time.NewTicker(waitPollInterval)
	defer readyTicker.Stop()
	heartbeat := time.NewTicker(waitHeartbeatInterval)
	defer heartbeat.Stop()
	checkReady := func() bool {
		switch uploadViewState(ctx, sha) {
		case "ready":
			emit("ready", []byte(readyPayload(sha)))
			return true
		case "failed":
			emit("failed", []byte(`{"message":"Beamline could not complete this analysis."}`))
			return true
		default:
			return false
		}
	}
	if checkReady() {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case event, open := <-events:
			if !open {
				events = nil
				continue
			}
			if !emit(event.kind, event.data) {
				return
			}
		case <-readyTicker.C:
			if checkReady() {
				return
			}
		case <-heartbeat.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// handleFileWait is the SSE notification channel for the pending page.
// It tight-polls hopper for cleave_result every waitPollInterval and
// emits a `ready` event the instant the column is populated. After
// emitting (or after waitMaxDuration) it closes the stream; the browser
// reloads on `ready` and EventSource auto-reconnects on natural close.
//
// The handler returns immediately for SHAs that are either already
// analyzed (worker finished between handleFile and SSE open) or absent
// from hopper entirely (404-like state) so the browser doesn't sit
// staring at "Analyzing…" forever.
func handleFileWait(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}
	st := hopperStore.Load()
	if st == nil {
		http.Error(w, "hopper not connected", http.StatusServiceUnavailable)
		return
	}

	ip := clientIP(r)
	if !waitAcquire(ip) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "too many concurrent waiters", http.StatusTooManyRequests)
		return
	}
	defer waitRelease(ip)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // nginx: disable response buffering
	w.WriteHeader(http.StatusOK)

	ctx, cancel := context.WithTimeout(r.Context(), waitMaxDuration)
	defer cancel()

	emit := func(event, data string) {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return
		}
		flusher.Flush()
	}
	heartbeat := func() bool {
		if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	pollTicker := time.NewTicker(waitPollInterval)
	defer pollTicker.Stop()
	heartbeatTicker := time.NewTicker(waitHeartbeatInterval)
	defer heartbeatTicker.Stop()

	// Optional ?after=<unix-ms> turns this into a "wait for a re-analysis"
	// stream: ready only fires when AnalyzedAt is strictly later than the
	// caller's snapshot. Used by the rescan flow so the browser doesn't
	// pick up the already-stale analysis the rescan was meant to replace.
	after := parseAfterMillis(r.URL.Query().Get("after"))

	check := func() (state, payload string) {
		if after.IsZero() {
			switch uploadViewState(ctx, sha) {
			case "ready":
				return "ready", readyPayload(sha)
			case "missing":
				return "missing", `{"reason":"not found"}`
			}
			return "pending", ""
		}
		// Fresh-analysis mode: pull the full row so we can compare the
		// timestamp. This is a heavier query than SampleAnalyzed but
		// only fires once per poll, well within hopper's budget.
		at, err := analyzedAt(ctx, st, sha)
		if err != nil {
			return "missing", `{"reason":"not found"}`
		}
		if at.After(after) {
			return "ready", readyPayload(sha)
		}
		return "pending", ""
	}

	// Initial probe before the first tick — covers the worker-finishes-
	// before-SSE-open race so the browser doesn't wait an extra 50 ms
	// for a result that already exists.
	state, payload := check()
	if state == "missing" || state == "ready" {
		emit(state, payload)
		return
	}

	// Somebody is waiting on a sample no worker has reached. This is the one
	// place in prism that knows that, so spend it: escalate once, on the first
	// probe of this connection, and let the loop below just watch. Detached from
	// the request context because the browser drops this stream the instant the
	// result lands — which is exactly when the escalation is finishing its work.
	//
	// Not done in ?after= mode: that is the post-rescan stream, where the sample
	// is already sitting in the tier escalation would promote it to. And not
	// done in handleFileStatus, the no-SSE fallback — it re-polls every two
	// seconds, and a trigger that fires on a timer is not the attention signal
	// this is meant to capture.
	if after.IsZero() {
		if _, browserUpload := uploadsInFlight.Load(sha); !browserUpload {
			go escalate(context.WithoutCancel(ctx), sha, logger.With("sha256", sha, "client_ip", ip))
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeatTicker.C:
			if !heartbeat() {
				return
			}
		case <-pollTicker.C:
			state, payload := check()
			if state == "missing" || state == "ready" {
				emit(state, payload)
				return
			}
		}
	}
}

// uploadViewState reports whether sha is viewable yet on the normal (non-
// rescan) Hopper-backed path: "ready" once Hopper has the result, "pending"
// while Beamline/Hopper ingestion is still in flight, "failed" once a browser
// upload's ingestion gave up, and "missing" otherwise.
func uploadViewState(ctx context.Context, sha string) string {
	_, _, err := lookupResult(ctx, sha, logger)
	if err == nil {
		return "ready"
	}
	if _, ok := errors.AsType[*pendingAnalysisError](err); ok {
		return "pending"
	}
	if _, ok := errors.AsType[*uploadFailedError](err); ok {
		return "failed"
	}
	return "missing"
}

// parseAfterMillis parses an ?after=<unix-ms> query value into a UTC
// time. Returns the zero time on missing / invalid input so callers can
// fall back to the "no threshold" branch.
func parseAfterMillis(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// handleFileStatus is the no-SSE fallback for the pending page: a single
// JSON poll the page falls back to if EventSource gives up (no SSE
// support, hostile proxy, etc.). Same backing query as handleFileWait.
func handleFileStatus(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha256"))
	if !validSHA256(sha) {
		http.Error(w, "invalid sha256", http.StatusBadRequest)
		return
	}
	st := hopperStore.Load()
	if st == nil {
		http.Error(w, `{"error":"hopper not connected"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	// `?after=<unix-ms>` makes ready dependent on a strictly newer
	// analysis, matching handleFileWait. Same use case: post-rescan
	// polling that needs to ignore the pre-rescan result.
	after := parseAfterMillis(r.URL.Query().Get("after"))
	exists := false
	ready := false
	failed := false
	var analyzedAtMillis int64
	if !after.IsZero() {
		at, err := analyzedAt(ctx, st, sha)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			http.Error(w, `{"error":"lookup failed"}`, http.StatusInternalServerError)
			return
		default:
			exists = true
			if !at.IsZero() {
				analyzedAtMillis = at.UnixMilli()
				ready = at.After(after)
			}
		}
	} else {
		switch uploadViewState(ctx, sha) {
		case "ready":
			exists, ready = true, true
		case "pending":
			exists = true
		case "failed":
			exists = true
			failed = true
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{"exists": exists, "ready": ready, "failed": failed}
	if analyzedAtMillis > 0 {
		resp["analyzed_at"] = analyzedAtMillis
	}
	_ = json.NewEncoder(w).Encode(resp) //nolint:errcheck,errchkjson // map[string]any with primitive values is JSON-safe
}

// handleUpload accepts the browser multipart form, buffers the bounded file,
// and hands it to Beamline in the background. Prism's /file/<sha> page then
// follows the normal Hopper-backed result path while Beamline's analysis is
// delivered into Hopper.
//
// uploadEnabled gates browser uploads. Controlled via the --uploads CLI
// flag or PRISM_UPLOADS env var (1/true/yes/on to enable); both default
// to off so a fresh deploy is closed-by-default. When false the handler
// short-circuits to a 503 and the UI greys out the button.
var uploadEnabled = false

// envBool reads a 1/true/yes/on or 0/false/no/off environment variable,
// returning cur when it is unset or unrecognized.
func envBool(name string, cur bool) bool {
	switch strings.ToLower(os.Getenv(name)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return cur
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	requestStart := time.Now()
	h := sha256.Sum256(fmt.Appendf(nil, "%d-%p", time.Now().UnixNano(), r))
	requestID := hex.EncodeToString(h[:])

	ip := clientIP(r)
	reqLogger := logger.With(
		"request_id", requestID,
		"remote_addr", r.RemoteAddr,
		"client_ip", ip,
		"user_agent", r.UserAgent(),
	)

	if !uploadEnabled {
		reqLogger.Info("upload rejected: feature temporarily disabled")
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Uploads disabled",
			Message: "Paused while we rework them.",
		})
		return
	}
	if !uploadBackendsAvailable() {
		reqLogger.Info("upload rejected: analysis backends unavailable")
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Uploads unavailable",
			Message: "They return when the analysis services reconnect.",
		})
		return
	}

	// Global cap first: catches IP-rotating abuse that would otherwise
	// slip past the per-IP limiter. Per-IP cap second: protects against
	// a single noisy client hammering a fresh budget.
	if !uploadGlobalLimiter.Allow() {
		reqLogger.Warn("upload rate limited (global)")
		renderError(w, r, http.StatusTooManyRequests, errorData{
			Title:   "Rate limit reached",
			Message: "The upload queue is busy. Try again in a moment.",
		})
		return
	}
	if !uploadRateLimiter.allow(ip) {
		reqLogger.Warn("upload rate limited")
		renderError(w, r, http.StatusTooManyRequests, errorData{
			Title:   "Rate limit reached",
			Message: "Too many uploads. Wait 30 seconds.",
		})
		return
	}
	reqLogger.Info("upload request received")

	// Leave bounded room for multipart headers and the CSRF field above the
	// actual file ceiling.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize+(1<<20))

	reader, err := r.MultipartReader()
	if err != nil {
		reqLogger.Warn("multipart reader init failed", "error", err)
		renderError(w, r, http.StatusBadRequest, errorData{
			Title:   "Upload failed",
			Message: "Could not read the file. Try again.",
		})
		return
	}

	csrfChecked := false
	// Bound the number of multipart parts we'll process. Legitimate uploads
	// have two (csrf_token + file). Adversarial requests with thousands of
	// empty parts would otherwise consume CPU on header parsing under the
	// body-byte cap. 8 is generous headroom for browsers that might serialize
	// extras (e.g. a future "_charset_" field).
	const maxParts = 8
	parts := 0
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		parts++
		if parts > maxParts {
			reqLogger.Warn("upload rejected: too many multipart parts", "parts", parts)
			if part != nil {
				_ = part.Close() //nolint:errcheck // best-effort
			}
			renderError(w, r, http.StatusBadRequest, errorData{
				Title:   "Upload failed",
				Message: "Malformed upload. Try again.",
			})
			return
		}
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				reqLogger.Warn("upload rejected: file too large", "max_bytes", maxUploadSize)
				renderError(w, r, http.StatusRequestEntityTooLarge, errorData{
					Title: "File too large",
					MessageHTML: `Limit: 100 MiB. For larger files, use ` +
						`<a href="https://atomdrift.org/scan/">Atomdrift Scan</a>.`,
				})
				return
			}
			reqLogger.Warn("multipart next-part failed", "error", err)
			renderError(w, r, http.StatusBadRequest, errorData{
				Title:   "Upload failed",
				Message: "Could not read the file. Try again.",
			})
			return
		}

		switch part.FormName() {
		case "csrf_token":
			buf, rerr := io.ReadAll(io.LimitReader(part, 1024))
			_ = part.Close() //nolint:errcheck // best-effort
			if rerr != nil || !csrfValid(r, "upload", string(buf)) {
				reqLogger.Warn("invalid or missing CSRF token", "read_err", rerr)
				renderError(w, r, http.StatusForbidden, errorData{
					Title:   "Session expired",
					Message: "Reload the page and try again.",
				})
				return
			}
			csrfChecked = true

		case "file":
			if !csrfChecked {
				// Browsers serialize hidden inputs in DOM order, so csrf_token
				// (declared first in the upload template) always reaches the
				// server before the file field. Anything else is either a
				// hand-crafted client or tampering.
				_ = part.Close() //nolint:errcheck // best-effort
				reqLogger.Warn("file part arrived before csrf_token")
				renderError(w, r, http.StatusForbidden, errorData{
					Title:   "Session expired",
					Message: "Reload the page and try again.",
				})
				return
			}
			serveUploadedFile(r.Context(), w, r, part, maxUploadSize, requestStart, reqLogger)
			return

		default:
			_ = part.Close() //nolint:errcheck // ignore unknown parts
		}
	}

	// Ran out of parts without seeing "file".
	reqLogger.Warn("upload missing file part")
	renderError(w, r, http.StatusBadRequest, errorData{
		Title:   "No file received",
		Message: "Choose a file and try again.",
	})
}

// serveUploadedFile buffers the multipart file part, sends it to Beamline in
// the background, and redirects to the result page. It closes part before
// returning.
func serveUploadedFile(ctx context.Context, w http.ResponseWriter, r *http.Request, part *multipart.Part, maxUploadSize int64, requestStart time.Time, reqLogger *slog.Logger) {
	filename := filepath.Base(part.FileName())
	if len(filename) > maxUploadFilename {
		_ = part.Close() //nolint:errcheck // best-effort
		reqLogger.Warn("upload rejected: filename too long", "bytes", len(filename))
		renderError(w, r, http.StatusBadRequest, errorData{
			Title:   "Upload failed",
			Message: "The filename is too long.",
		})
		return
	}
	reqLogger = reqLogger.With("filename", filename)

	// Spool while hashing so sixteen 100 MiB uploads consume bounded disk rather
	// than 1.6 GiB of heap. The extra byte is how we distinguish an exact-limit
	// file from one that must be rejected; LimitReader itself never reports
	// overflow.
	tmp, err := os.CreateTemp("", "prism-upload-*")
	if err != nil {
		_ = part.Close() //nolint:errcheck // best-effort
		reqLogger.Error("upload spool creation failed", "error", err)
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Upload unavailable",
			Message: "Could not prepare the upload. Try again.",
		})
		return
	}
	spoolPath := tmp.Name()
	keepSpool := false
	defer func() {
		_ = tmp.Close() //nolint:errcheck // best-effort
		if !keepSpool {
			_ = os.Remove(spoolPath) //nolint:errcheck // best-effort cleanup after rejected upload
		}
	}()
	digest := sha256.New()
	size, rerr := io.Copy(io.MultiWriter(tmp, digest), io.LimitReader(part, maxUploadSize+1))
	_ = part.Close() //nolint:errcheck // best-effort
	if rerr != nil || size > maxUploadSize {
		if size > maxUploadSize {
			reqLogger.Warn("upload rejected: file too large", "max_bytes", maxUploadSize)
			renderError(w, r, http.StatusRequestEntityTooLarge, errorData{
				Title: "File too large",
				MessageHTML: `Limit: 100 MiB. For larger files, use ` +
					`<a href="https://atomdrift.org/scan/">Atomdrift Scan</a>.`,
			})
			return
		}
		if _, ok := errors.AsType[*http.MaxBytesError](rerr); ok {
			reqLogger.Warn("upload rejected: file too large", "max_bytes", maxUploadSize)
			renderError(w, r, http.StatusRequestEntityTooLarge, errorData{
				Title: "File too large",
				MessageHTML: `Limit: 100 MiB. For larger files, use ` +
					`<a href="https://atomdrift.org/scan/">Atomdrift Scan</a>.`,
			})
			return
		}
		reqLogger.Warn("upload read failed", "error", rerr)
		renderError(w, r, http.StatusBadRequest, errorData{
			Title:   "Upload failed",
			Message: "Could not read the file. Try again.",
		})
		return
	}
	if err := tmp.Close(); err != nil {
		reqLogger.Error("upload spool close failed", "error", err)
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Upload unavailable",
			Message: "Could not prepare the upload. Try again.",
		})
		return
	}

	sha := hex.EncodeToString(digest.Sum(nil))
	reqLogger = reqLogger.With("sha256", sha)
	known := knownSample(ctx, sha, reqLogger)
	if known && !notStored(ctx, sha) {
		reqLogger.Info("upload already stored in hopper; redirecting to sample")
		http.Redirect(w, r, "/"+sha, http.StatusSeeOther)
		return
	}
	reqLogger.Info("upload received; ingesting via Beamline",
		"size", size,
		"total_duration_ms", time.Since(requestStart).Milliseconds(),
	)

	// A 100 MiB upload remains resident while Beamline analyzes it, so rate
	// limiting alone is not enough: cap concurrent buffers explicitly.
	select {
	case beamlineSlots <- struct{}{}:
	default:
		reqLogger.Info("upload rejected: Beamline slots full")
		w.Header().Set("Retry-After", "30")
		renderError(w, r, http.StatusServiceUnavailable, errorData{
			Title:   "Analysis queue full",
			Message: "All browser analysis slots are busy. Try again in about 30 seconds.",
		})
		return
	}

	accepted := make(chan error, 1)
	if known {
		if _, busy := restoring.LoadOrStore(sha, struct{}{}); busy {
			<-beamlineSlots
			http.Redirect(w, r, "/"+sha, http.StatusSeeOther)
			return
		}
		keepSpool = true
		go restoreUpload(context.WithoutCancel(ctx), spoolPath, size, sha, filename, accepted)
		awaitUpload(w, r, sha, accepted)
		return
	}

	startedAt := time.Now()
	state := uploadState{Filename: filename, StartedAt: startedAt}
	for {
		actual, loaded := uploadsInFlight.LoadOrStore(sha, state)
		if !loaded {
			break
		}
		previous, valid := actual.(uploadState)
		if valid && previous.FailedAt.IsZero() {
			<-beamlineSlots
			http.Redirect(w, r, "/"+sha, http.StatusSeeOther)
			return
		}
		if uploadsInFlight.CompareAndSwap(sha, actual, state) {
			break
		}
	}
	time.AfterFunc(uploadProgressTTL, func() { uploadsInFlight.CompareAndDelete(sha, state) })
	stream := keepUploadEventStream(sha)
	keepSpool = true
	go ingestUpload(context.WithoutCancel(ctx), spoolPath, size, sha, filename, stream, accepted)
	awaitUpload(w, r, sha, accepted)
}

// awaitUpload redirects to the result page once Beamline has accepted the
// complete request body and returned a streaming response. Before this
// boundary a Prism restart leaves the browser on its POST, where retry is
// safe; after it, Beamline owns the analysis and will publish the result to
// Hopper.
func awaitUpload(w http.ResponseWriter, r *http.Request, sha string, accepted <-chan error) {
	select {
	case err := <-accepted:
		if err != nil {
			renderError(w, r, http.StatusBadGateway, errorData{
				Title:   "Upload failed",
				Message: "The analysis server could not accept the upload. Try again.",
			})
			return
		}
		http.Redirect(w, r, "/"+sha, http.StatusSeeOther)
	case <-r.Context().Done():
		return
	}
}

// knownSample reports whether the uploaded bytes already have a Hopper record,
// analyzed or not. A read failure is deliberately non-fatal: if Hopper is
// temporarily unavailable, the upload should still follow the normal Beamline
// path rather than being rejected or silently lost.
func knownSample(ctx context.Context, sha string, reqLogger *slog.Logger) bool {
	_, err := loadParentSample(ctx, sha)
	if err == nil {
		return true
	}
	if _, pending := errors.AsType[*pendingAnalysisError](err); pending {
		return true
	}
	if !strings.Contains(err.Error(), "sample not found in hopper") {
		reqLogger.Debug("could not check for existing Hopper sample; continuing upload", "error", err)
	}
	return false
}

// Upload ingestion tuning.
const (
	// maxUploadSize is shared with the browser-side guard in static/upload.js.
	maxUploadSize = 100 << 20
	// maxUploadFilename bounds a name that is logged, cached, shown and sent on
	// as a header. No filesystem allows a longer one: the most generous is 255
	// UTF-16 units. A multipart header could carry megabytes.
	maxUploadFilename = 1024
	// uploadIngestTimeout bounds the background Beamline analysis. Beamline may
	// hold an analysis stream for up to 30 minutes on the heaviest artifact.
	uploadIngestTimeout = 35 * time.Minute
	// maxLitmusResponseBytes bounds the Beamline analysis stream we'll read,
	// matching hopper's own result-body ceiling so a runaway report can't
	// exhaust memory.
	maxLitmusResponseBytes = 256 << 20
	// Uploads are disk-spooled, so sixteen concurrent analyses do not imply a
	// sixteen-file heap commitment. Excess requests fail quickly with Retry-After.
	maxConcurrentBeamline = 16
)

var beamlineSlots = make(chan struct{}, maxConcurrentBeamline)

// uploadsInFlight tracks shas whose upload is being ingested in the background
// (sha -> uploadState). lookupResult renders a pending "analyzing" page for
// these instead of a 404 during the window before hopper has the sample row or
// Beamline's verdict is cached, and an explicit failure page once ingestion has
// given up.
var uploadsInFlight sync.Map

// uploadState is what uploadsInFlight holds for one sha. FailedAt is zero while
// ingestion is in flight and set when both paths gave up — the entry outlives
// the ingestion in that case so /file/<sha> can explain what happened instead of
// 404ing a hash the user handed us seconds ago.
type uploadState struct {
	FailedAt  time.Time
	StartedAt time.Time
	Filename  string
}

// uploadFailureTTL bounds how long a failed ingestion stays visible on the
// detail page. Long enough to cover the redirect plus a few manual reloads,
// short enough that a later successful re-upload of the same sha isn't
// shadowed by the stale failure.
const uploadFailureTTL = 15 * time.Minute

// markUploadFailed records a terminal ingestion failure for long enough that
// the redirected detail page can explain it. CompareAndDelete prevents an old
// timer from deleting a later re-upload of the same bytes.
func markUploadFailed(sha, filename string, now time.Time) {
	startedAt := now
	if current, ok := uploadsInFlight.Load(sha); ok {
		if state, valid := current.(uploadState); valid && !state.StartedAt.IsZero() {
			startedAt = state.StartedAt
		}
	}
	failed := uploadState{Filename: filename, StartedAt: startedAt, FailedAt: now}
	uploadsInFlight.Store(sha, failed)
	time.AfterFunc(uploadFailureTTL, func() { uploadsInFlight.CompareAndDelete(sha, failed) })
}

// uploadFailedError signals that a sample's background ingestion gave up
// without a result to show. Handlers render a "couldn't analyze" page rather
// than a 404, which would wrongly invite the user to retry an upload that just
// failed deterministically.
type uploadFailedError struct {
	SHA      string
	Filename string
}

func (e *uploadFailedError) Error() string { return "upload ingestion failed for " + e.SHA }

// ingestUpload sends the uploaded bytes to Beamline's public analysis API and
// caches the full result it answers with for Prism's result page, so the page
// never waits on hopper. Beamline is the sole upload destination.
func ingestUpload(ctx context.Context, spoolPath string, size int64, sha, filename string, stream *uploadEventStream, accepted chan<- error) {
	ctx, cancel := context.WithTimeout(ctx, uploadIngestTimeout)
	defer cancel()
	defer stream.close()
	defer func() { <-beamlineSlots }()
	defer func() {
		if err := os.Remove(spoolPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warn("upload spool cleanup failed", "path", spoolPath, "error", err)
		}
	}()
	log := logger.With("sha256", sha, "filename", filename)
	start := time.Now()
	acceptedSent := false
	result, err := analyzeFileWithBeamline(ctx, spoolPath, size, filename, stream.publish, func() {
		acceptedSent = true
		accepted <- nil
	})
	if err != nil {
		if !acceptedSent {
			accepted <- err
		}
		stream.publish([]byte(`{"status":"error","message":"Beamline could not complete this analysis."}`))
		log.Error("beamline upload failed", "error", err, "duration_ms", time.Since(start).Milliseconds())
		markUploadFailed(sha, filename, time.Now())
		return
	}
	log = log.With("worker", result.Server, "source", result.Source, "result_bytes", len(result.Body))
	if result.Server != "" || result.Source != "" {
		info, marshalErr := json.Marshal(map[string]string{
			"server":  result.Server,
			"source":  result.Source,
			"request": result.RequestHost,
		})
		if marshalErr == nil {
			stream.publishServer(info)
		}
	}
	res, err := storedResultFromFull(result.Body, filename, sha)
	if err != nil {
		stream.publish([]byte(`{"status":"error","message":"Prism could not read the completed analysis."}`))
		log.Error("beamline full result unreadable", "error", err)
		markUploadFailed(sha, filename, time.Now())
		return
	}
	// Cached before the upload stream closes, so the browser's ready event
	// lands only once the result page can render.
	if err := cache.Set(ctx, sha, res); err != nil {
		stream.publish([]byte(`{"status":"error","message":"Prism could not save the completed analysis."}`))
		log.Error("beamline full result cache write failed", "error", err)
		markUploadFailed(sha, filename, time.Now())
		return
	}
	log.Info("upload analyzed",
		"classification", res.Classification,
		"ruleset", res.TraitsVersion,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	uploadsInFlight.Delete(sha)
}

// restoring holds the SHAs of known files whose lost bytes an upload is
// putting back (sha -> struct{}{}), so their pages say so and a second upload
// does not start the same work.
var restoring sync.Map

// restorePoll is how often restoreUpload looks for the bytes in hopper.
var restorePoll = 2 * time.Second

// restoreTimeout bounds the wait for hopper to store bytes scan has offered it.
const restoreTimeout = 5 * time.Minute

// restoreUpload sends Beamline the bytes of a file hopper knows but has no copy
// of, then asks for a rescan. Scan offers hopper whatever it is sent, and
// hopper stores what it lacks. The upload's own analysis is dropped: its file
// name is whatever the uploader chose, so the page goes on showing hopper's
// verdict until the rescan, which reads hopper's copy, renews it.
func restoreUpload(ctx context.Context, spoolPath string, size int64, sha, filename string, accepted chan<- error) {
	defer restoring.Delete(sha)
	ctx, cancel := context.WithTimeout(ctx, uploadIngestTimeout)
	defer cancel()
	log := logger.With("sha256", sha, "filename", filename)
	log.Info("upload of a known file hopper has no copy of; restoring it")
	acceptedSent := false
	_, err := analyzeFileWithBeamline(ctx, spoolPath, size, filename, nil, func() {
		acceptedSent = true
		accepted <- nil
	})
	<-beamlineSlots
	if err := os.Remove(spoolPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warn("upload spool cleanup failed", "path", spoolPath, "error", err)
	}
	if err != nil {
		if !acceptedSent {
			accepted <- err
		}
		log.Error("restoring upload failed", "error", err)
		return
	}

	deadline := time.Now().Add(restoreTimeout)
	for notStored(ctx, sha) {
		if time.Now().After(deadline) {
			log.Error("hopper did not store the restored file", "waited", restoreTimeout)
			return
		}
		select {
		case <-ctx.Done():
			log.Error("restoring upload cut short", "error", context.Cause(ctx))
			return
		case <-time.After(restorePoll):
		}
	}
	if _, err := requestRefresh(ctx, sha); err != nil {
		log.Error("rescan of the restored file failed", "error", err)
		return
	}
	log.Info("restored file stored; rescan requested")
}

// beamlineResult is how an upload's Beamline stream ended: scan's full
// result body, header first, and who produced it.
type beamlineResult struct {
	Server      string
	Source      string
	RequestHost string
	Body        []byte
}

func beamlineAnalyzeURL() string {
	base := strings.TrimSpace(beamlineAPIAddr)
	if base == "" {
		base = defaultBeamlineAPIAddr
	}
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/analyze"
	query := u.Query()
	query.Set("full", "1")
	u.RawQuery = query.Encode()
	u.Fragment = ""
	return u.String()
}

// analyzeWithBeamline posts raw bytes to Beamline and returns the full result
// its stream ends with.
func analyzeWithBeamline(ctx context.Context, buf []byte, filename string, onFrame func([]byte), onAccepted func()) (*beamlineResult, error) {
	return analyzeBeamline(ctx, int64(len(buf)), filename, func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf)), nil
	}, onFrame, onAccepted)
}

func analyzeFileWithBeamline(ctx context.Context, path string, size int64, filename string, onFrame func([]byte), onAccepted func()) (*beamlineResult, error) {
	return analyzeBeamline(ctx, size, filename, func() (io.ReadCloser, error) {
		return os.Open(path)
	}, onFrame, onAccepted)
}

type beamlineBodyFactory func() (io.ReadCloser, error)

// analyzeBeamline posts an artifact to /v1/analyze?full=1 and reads the NDJSON
// stream: progress frames, each handed to onFrame, until a line carrying
// `"v":8`. That line is the header of scan's full result, and it and every
// line after it are the result (scan's docs/SERVER_API.md). A line carrying
// `decision` or `status` instead is Beamline or scan saying no analysis was
// produced, and a stream that ends before either was cut short.
func analyzeBeamline(ctx context.Context, size int64, filename string, body beamlineBodyFactory, onFrame func([]byte), onAccepted func()) (*beamlineResult, error) {
	target := beamlineAnalyzeURL()
	if target == "" {
		return nil, errors.New("beamline API URL is invalid")
	}
	resp, err := openBeamlineStream(ctx, target, size, filename, body, onFrame)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort
	server, source, requestHost := beamlineResponseIdentity(resp)
	if onAccepted != nil {
		onAccepted()
	}

	// A bufio.Reader rather than a Scanner: a report line can run to tens of
	// megabytes, and the result is taken whole once its header arrives.
	reader := bufio.NewReader(io.LimitReader(resp.Body, maxLitmusResponseBytes))
	for {
		line, readErr := reader.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var frame struct {
				Decision string          `json:"decision"`
				Status   string          `json:"status"`
				V        json.RawMessage `json:"v"`
			}
			if err := json.Unmarshal(line, &frame); err != nil {
				return nil, fmt.Errorf("decode beamline frame %.200q: %w", line, err)
			}
			if string(frame.V) == strconv.Itoa(fullResultVersion) {
				rest, err := io.ReadAll(reader)
				if err != nil {
					return nil, fmt.Errorf("read beamline full result: %w", err)
				}
				return &beamlineResult{
					Server: server, Source: source, RequestHost: requestHost,
					Body: append(append(line, '\n'), rest...),
				}, nil
			}
			if frame.Decision != "" || frame.Status != "" {
				return nil, fmt.Errorf("beamline answered without a full result: %.500s", line)
			}
			if onFrame != nil {
				onFrame(line)
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil, errors.New("beamline stream ended without a full result")
		}
		if readErr != nil {
			return nil, fmt.Errorf("read beamline response: %w", readErr)
		}
	}
}

func beamlineResponseIdentity(resp *http.Response) (server, source, requestHost string) {
	if resp == nil {
		return "", "", ""
	}
	server = firstNonEmpty(
		resp.Header.Get("X-Beamline-Worker"),
		resp.Header.Get("X-Beamline-Server"),
		resp.Header.Get("X-Server"),
		resp.Header.Get("Server"),
	)
	source = resp.Header.Get("X-Beamline-Source")
	if resp.Request != nil && resp.Request.URL != nil {
		requestHost = resp.Request.URL.Host
	}
	if server == "" {
		server = requestHost
	}
	return server, source, requestHost
}

const beamlineUploadAttempts = 3

var beamlineUploadBackoff = [...]time.Duration{250 * time.Millisecond, time.Second}

func openBeamlineStream(ctx context.Context, target string, size int64, filename string, body beamlineBodyFactory, onFrame func([]byte)) (*http.Response, error) {
	var lastErr error
	for attempt := 1; attempt <= beamlineUploadAttempts; attempt++ {
		requestBody, err := body()
		if err != nil {
			return nil, fmt.Errorf("open beamline upload: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, requestBody)
		if err != nil {
			_ = requestBody.Close() //nolint:errcheck // best-effort
			return nil, fmt.Errorf("build beamline request: %w", err)
		}
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Filename", filename)
		// Name the uploads as the website's: beamline forwards Atomdrift-Origin
		// to the scan worker, which sends it on to hopper, and hopper records the
		// sample as upload:website. Beamline believes the name only from one of
		// its own callers, which the token makes prism; without it the upload
		// is filed as upload:api.
		req.Header.Set("Atomdrift-Origin", "website")
		if beamlineToken != "" {
			req.Header.Set("Authorization", "Bearer "+beamlineToken)
		}
		req.Header.Set("User-Agent", hopperUserAgent)
		start := time.Now()
		resp, doErr := beamlineClient.Do(req)
		if doErr == nil && resp.StatusCode == http.StatusOK {
			recordDep(ctx, "beamline-api", "upload", "ok", start)
			return resp, nil
		}
		recordDep(ctx, "beamline-api", "upload", "error", start)
		retryable := doErr != nil
		if doErr != nil {
			lastErr = fmt.Errorf("beamline request: %w", doErr)
		} else {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096)) //nolint:errcheck // diagnostics only
			_ = resp.Body.Close()                                     //nolint:errcheck // best-effort
			lastErr = fmt.Errorf("beamline status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
			retryable = resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooEarly || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError
		}
		if !retryable || attempt == beamlineUploadAttempts {
			return nil, lastErr
		}
		if onFrame != nil {
			retryFrame, marshalErr := json.Marshal(map[string]any{"phase": "retrying", "message": "Beamline asked Prism to try the handoff again.", "attempt": attempt + 1})
			if marshalErr != nil {
				logger.Warn("failed to encode Beamline retry progress", "error", marshalErr)
			} else {
				onFrame(retryFrame)
			}
		}
		timer := time.NewTimer(beamlineUploadBackoff[attempt-1])
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, context.Cause(ctx)
		case <-timer.C:
		}
	}
	return nil, lastErr
}

// hopperRescanURL builds the absolute URL of hopper's POST /v1/work/rescan/{sha256}
// endpoint from the admin-configured hopper-api host. Mirrors hopperFileURL.
func hopperRescanURL(sha string) string {
	base := strings.TrimSpace(hopperAPIAddr)
	if base == "" {
		base = defaultHopperAPIAddr
	}
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	u, err := url.Parse(base)
	if err != nil {
		return "http://" + defaultHopperAPIAddr + "/v1/work/rescan/" + sha
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/work/rescan/" + sha
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// postRescanToHopper POSTs to hopper's /v1/work/rescan/{sha256} so the sample is
// re-queued on the master. The same per-dependency breaker that guards other
// hopper-api calls applies. hopper's 409 (sample not eligible, or within its
// re-queue cooldown) maps to errSampleNotEligible so the caller can tell a
// routine refusal from a failure; any other non-200 is a generic error. A
// single attempt is enough — the breaker sheds load when hopper-api is down and
// the next escalation will try again.
func postRescanToHopper(ctx context.Context, sha string) error {
	if err := apiBreaker.allow(); err != nil {
		recordDep(ctx, "hopper-api", "rescan", "rejected", time.Time{})
		return fmt.Errorf("hopper-api rescan: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hopperRescanURL(sha), http.NoBody)
	if err != nil {
		// Local build error: hopper was never contacted; don't move the breaker.
		return fmt.Errorf("build request: %w", err)
	}
	authorizeHopper(req)
	start := time.Now()
	resp, err := hopperClient.Do(req)
	if err != nil {
		apiBreaker.failure()
		recordDep(ctx, "hopper-api", "rescan", "error", start)
		return fmt.Errorf("hopper request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort
	if resp.StatusCode >= http.StatusInternalServerError {
		apiBreaker.failure()
		recordDep(ctx, "hopper-api", "rescan", "error", start)
	} else {
		apiBreaker.success()
		recordDep(ctx, "hopper-api", "rescan", "ok", start)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusConflict:
		return errSampleNotEligible
	default:
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 1024)) //nolint:errcheck // diagnostics only
		return fmt.Errorf("hopper /v1/work/rescan status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
}

// prepareResultData converts raw cleave output to template data.
//
//nolint:gocognit,maintidx // inherently complex data assembly
func prepareResultData(filename, sha256Hex string, res *storedResult) resultData {
	drift := res.Drift
	if drift != nil && drift.Baseline == sha256Hex {
		drift = nil
	}
	data := resultData{
		HasDrift:     drift != nil,
		Judges:       res.Judgments.board(drift, res.Reviewed),
		Filename:     html.EscapeString(filename),
		SHA256:       sha256Hex,
		SHA256Short:  sha256Hex[:12] + "...",
		FileType:     "UNKNOWN",
		RiskLevel:    "",
		RiskLabel:    "",
		Size:         "0 B",
		FindingCount: "0",
		Duration:     "0ms",
	}

	if sha256Hex != "" && len(sha256Hex) >= 12 {
		data.SHA256Short = sha256Hex[:12] + "..."
	}

	analyzedAt := cmp.Or(res.AnalyzedAt, res.CachedAt)
	if !analyzedAt.IsZero() {
		age := time.Since(analyzedAt)
		data.AnalyzedAt = analyzedAt.Format("2 Jan 2006 15:04 UTC")
		data.AnalyzedAgo = timeAgo(age)
		data.AnalyzedAtMillis = analyzedAt.UnixMilli()
		data.RefreshAllowed = age >= refreshCooldown
	}
	data.SourceURL, data.SourceLabel = sourceDisplay(browsableURL(res.SourceURL, sha256Hex), res.SourceDomain)
	data.PURL = purlDisplay(res)
	data.PURLIndexURL = purlIndexURL(res.PURLBase)
	// The raw filename feeds the headline (data.Filename is pre-escaped and
	// the template escapes again on output).
	data.Headline = identityHeadline(res.RegistryTitle, res.Package, filename, res.Version)
	data.ShowFilename = filename != "" && filename != data.Headline && !isHashName(filename)
	data.RegistryDesc = truncDesc(res.RegistryDesc)
	data.ReviewDescription = res.ReviewDescription
	if !res.CreatedAt.IsZero() {
		data.FirstSeenAt = res.CreatedAt.Format("2 Jan 2006 15:04 UTC")
		data.FirstSeenAgo = timeAgo(time.Since(res.CreatedAt))
	}
	// Provenance draws only on the stored sample fields above, so it is
	// built here — before the litmus parse — and survives the parse-failure
	// early return below. filename is passed raw; the template escapes it.
	data.Provenance = provenanceGroups(sha256Hex, filename, res)

	// Parse raw litmus response envelope: {"ml": {...}, "llm": {...}, "raw": {...}}.
	var fullResp litmusFullResponse
	if err := json.Unmarshal([]byte(res.RawLitmus), &fullResp); err != nil {
		logger.Debug("failed to parse raw litmus response", "sha256", sha256Hex, "error", err)
		data.Formula = template.HTML("?")
		return data
	}
	var mlResp litmusMlResponse
	if err := json.Unmarshal(fullResp.ML, &mlResp); err != nil {
		logger.Debug("failed to parse ml section", "sha256", sha256Hex, "error", err)
	}

	// Surface the optional LLM interpretation in the hero when one ran (only a
	// subset of samples get it). The `llm` section is a top-level envelope
	// sibling of `ml`, not nested inside it. Gate on a non-empty rationale so a
	// pass that failed (carries only `error`) doesn't render an empty line.
	var llm llmInterpretation
	if len(fullResp.LLM) > 0 {
		if err := json.Unmarshal(fullResp.LLM, &llm); err != nil {
			logger.Debug("failed to parse llm section", "sha256", sha256Hex, "error", err)
		} else if llm.Interpretation != "" {
			data.LLMInterpretation = llm.Interpretation
			data.LLMConfidence = int(llm.Conf*100 + 0.5)
			data.LLMGrade = llm.Grade
			data.MetaDesc = llm.Interpretation
		}
	}
	data.MetaDesc = cmp.Or(data.ReviewDescription, data.MetaDesc)

	// Use thresholds from litmus response, with sensible defaults.
	data.SuspiciousT = mlResp.suspiciousT()
	data.HostileT = mlResp.hostileT()
	if data.SuspiciousT == 0 {
		data.SuspiciousT = 0.65
	}
	if data.HostileT == 0 {
		data.HostileT = 0.887
	}
	// v=5 exact-rendering path: Threshold > 0 makes templates branch to
	// bandGradient2; Level surfaces the FPR severity that selected the
	// threshold (nil when manual thresholds were used).
	//
	// v=6/v7 have no envelope-level threshold or class on the wire; the level
	// marker carries both the verdict (-1 = benign) and the FPR level when known.
	// Templates fall back to the legacy two-edge gradient when Threshold is
	// zero, so we only populate Threshold/Class for v=5.
	rootDefaultFPR := CriticalLevel
	if d, ok := mlResp.DefaultFPRs[0]; ok {
		rootDefaultFPR = d
		if d >= 0 && d <= maxFalsePositiveBudget {
			c := uint16(d)
			data.Cutoff = &c
		}
	}
	switch mlResp.V {
	case "5":
		data.Threshold = mlResp.Threshold
		data.Class = mlResp.Classification
		data.Level = mlResp.Level
	case "6", "7":
		data.Level = mlResp.L
		data.LevelConfidence = mlResp.Confidence
	}

	report := &cleaveReport{}
	if len(fullResp.Raw) > 0 {
		if err := json.Unmarshal(fullResp.Raw, report); err != nil {
			logger.Debug("failed to parse cleave data", "sha256", sha256Hex, "error", err)
		}
	}

	// Normalize paths: replace the temp file path with the real uploaded filename
	// for any top-level file (depth=0, no archive separator). Cleave reports the
	// path it analyzed on the server, which may be a tmp path.
	for i := range report.Files {
		if report.Files[i].Depth == 0 && !strings.Contains(report.Files[i].Path, "!!") {
			report.Files[i].Path = filename
		}
	}

	// Flag archive/compressed containers so the content view never windows a
	// trait against their packed bytes (it belongs to a member inside).
	markContainers(report.Files)

	// Merge ML classifications from ml.files into cleave report files (matched by id).
	// Threshold is per-file in v=5 envelopes; zero for v=4 inputs. v6/v7 entries
	// carry a level marker instead of class/threshold, so the class is derived from it.
	mlByID := make(map[int]struct {
		L          *int
		Class      int
		DefaultFPR int
		Prob       float64
		Threshold  float64
	}, len(mlResp.Files))
	for _, f := range mlResp.Files {
		class := f.Class
		memberDefault := rootDefaultFPR
		if d, ok := mlResp.DefaultFPRs[f.ID]; ok {
			memberDefault = d
		}
		if mlResp.V == "6" || mlResp.V == "7" {
			if _, ok := mlResp.DefaultFPRs[f.ID]; ok {
				class = classAtLevel(f.L, memberDefault, suspiciousCeilingFor(memberDefault, maxFalsePositiveBudget))
			} else if _, ok := mlResp.DefaultFPRs[0]; ok {
				class = classAtLevel(f.L, memberDefault, suspiciousCeilingFor(memberDefault, maxFalsePositiveBudget))
			} else {
				class = classFromLevel(f.L)
			}
			if display, ok := mlResp.DisplayClasses[f.ID]; ok {
				class = display
			}
		}
		mlByID[f.ID] = struct {
			L          *int
			Class      int
			DefaultFPR int
			Prob       float64
			Threshold  float64
		}{f.L, class, memberDefault, f.Prob, f.Threshold}
	}
	for i := range report.Files {
		ml, ok := mlByID[report.Files[i].ID]
		if !ok {
			continue
		}
		report.Files[i].Classification = classificationName(ml.Class)
		report.Files[i].Probability = ml.Prob
		report.Files[i].Threshold = ml.Threshold
		report.Files[i].Class = ml.Class
		// Envelope-level threshold/class/band edges with this file's own
		// probability and level, matching the prior per-file template logic.
		report.Files[i].Gradient = stampGradientFor(mlResp.V, ml.L, ml.DefaultFPR, ml.Prob, data.Threshold, data.SuspiciousT, data.HostileT, data.Class)
	}

	if len(report.Files) == 0 {
		logger.Debug("empty cleave report", "sha256", sha256Hex)
		data.Formula = template.HTML("?")
		return data
	}
	for i := range report.Files {
		if report.Files[i].Depth == 0 {
			data.Provenance = addCleaveIdentity(data.Provenance, report.Files[i].Identity)
			break
		}
	}

	// Extract target info from top-level file (depth=0) or first file
	for i := range report.Files {
		file := &report.Files[i]
		if file.Depth == 0 {
			data.FileType = strings.ToUpper(file.FileType)
			data.Size = formatBytes(file.Size)
			data.SizeBytes = file.Size
			break
		}
	}
	// Fallback to first file if no depth=0 found
	if data.FileType == "" && len(report.Files) > 0 {
		data.FileType = strings.ToUpper(report.Files[0].FileType)
		data.Size = formatBytes(report.Files[0].Size)
		data.SizeBytes = report.Files[0].Size
	}

	// Prefer hopper's authoritative size over anything derived from the
	// cleave report: compacted and pre-v7 root entries carry no entry-level
	// size, so the report alone yields 0 bytes for those samples.
	if res.SizeBytes > 0 {
		data.SizeBytes = res.SizeBytes
		data.Size = formatBytes(res.SizeBytes)
	}

	totalFindings := 0
	for i := range report.Files {
		totalFindings += len(report.Files[i].Findings)
	}

	data.FindingCount = strconv.Itoa(totalFindings)

	// Set verdict and risk level from litmus classification. Upload responses
	// can arrive through a different JSON path, so normalize the spelling at
	// this display boundary before selecting CSS classes.
	classification := strings.ToLower(strings.TrimSpace(res.Classification))
	switch classification {
	case "hostile":
		data.Verdict = "HOSTILE"
		data.RiskLevel = "hostile"
		data.RiskLabel = "Hostile"
	case "suspicious":
		data.Verdict = "SUSPICIOUS"
		data.RiskLevel = "suspicious"
		data.RiskLabel = "Suspicious"
	case "benign":
		data.Verdict = "BENIGN"
		data.RiskLevel = "benign"
		data.RiskLabel = "Benign"
	default:
		data.Verdict = "UNKNOWN"
		data.RiskLevel = "unknown"
		data.RiskLabel = "Unknown"
	}

	// Set top-level probability from the depth-0 file.
	for i := range report.Files {
		if report.Files[i].Depth == 0 {
			data.Probability = report.Files[i].Probability
			break
		}
	}

	// LevelConfidence is the level-derived hostile-confidence percentage shown on
	// the litmus badge for v4/v5 envelopes (v6/v7 carry it directly).
	if mlResp.V != "6" && mlResp.V != "7" {
		data.LevelConfidence = levelConfidenceFor(data.Level, rootDefaultFPR)
	}

	// VerdictTip is the hover text for the level percentage badge. The badge only
	// renders for a non-benign level (Level set and != -1), so build the tip for
	// that case. When the LLM interpretation moved the verdict off the raw ML
	// class, the tip names the disagreement too.
	data.VerdictTip = verdictTip(data.Level, res.OwnLevel, data.Cutoff, mlResp.RawClass, llm)
	applyLabel(&data, res, classification)
	// A review's verdict is a person's, and does not age with the rules.
	data.Outdated = res.Reviewed == nil && (data.RiskLevel == "hostile" || data.RiskLevel == "suspicious") &&
		!analyzedAt.IsZero() && analyzedAt.Before(time.Now().AddDate(0, -outdatedAfterMonths, 0))
	if res.Reviewed == nil && res.OwnLevel != nil {
		own := classFromLevelAt(res.OwnLevel, data.Cutoff)
		if own < classIndex(data.RiskLevel) {
			source := "threat intelligence"
			if len(res.RaisedBy) != 0 {
				switch res.RaisedBy[0].Kind {
				case "member":
					source = "a contained file"
				case "dependency":
					source = "a dependency"
				default:
					source = "a file reference"
				}
			}
			data.VerdictReason = "Scanner rated " + classificationName(own) + " · Raised by " + source
		}
	}

	// Flag when we have limited analysis info (unknown file type AND no findings)
	if (data.FileType == "UNKNOWN" || data.FileType == "") && totalFindings == 0 {
		data.LimitedInfo = true
		logger.Debug("limited analysis info for file",
			"filename", filename,
			"sha256", sha256Hex,
			"file_type", data.FileType,
			"finding_count", totalFindings,
		)
	}

	// Sort archive files by trait criticality first, then ML probability as a
	// tiebreak, so every tab leads with the most dangerous member files — not the
	// ones that merely scored high on the ML model while carrying only
	// baseline/component traits. (Criticality and probability are distinct
	// signals; sorting on probability alone buried notable/suspicious members
	// below low-criticality spam and could even truncate them away.) Depth-0 (the
	// archive container itself) stays first regardless. maxCritInFile re-scans the
	// file's findings; the archive's file count is bounded, so this stays cheap.
	sort.SliceStable(report.Files, func(i, j int) bool {
		if report.Files[i].Depth == 0 {
			return true
		}
		if report.Files[j].Depth == 0 {
			return false
		}
		ci, cj := maxCritInFile(&report.Files[i]), maxCritInFile(&report.Files[j])
		if ci != cj {
			return ci > cj
		}
		return report.Files[i].Probability > report.Files[j].Probability
	})

	// For large archives, truncate to the top 100 files — now genuinely the most
	// critical, since the sort above leads with criticality. The depth-0
	// container is always first (guaranteed by the sort above).
	const maxArchiveFiles = 100
	if len(report.Files) > maxArchiveFiles {
		report.Files = report.Files[:maxArchiveFiles]
	}

	// Build structured data for the Traits tab.
	data.FileFindings = buildStructuredFindings(report.Files)
	data.ArchiveCategories, data.ArchiveTraitTotal, data.ArchiveTraitShown = aggregateArchiveCategories(report.Files)

	// The File tab renders cleave's per-file context view and, when present,
	// becomes the default tab. While an archive's member stubs are still
	// deferred to /file/{sha}/members, wait to synthesize legacy inline
	// fallback regions so the hydrated /members append does not duplicate them.
	var omitted contentOmitted
	if hasAnyRichContext(report.Files) {
		data.FileViews, data.TopTraits, omitted = buildFileViews(report.Files)
	}
	if len(data.FileViews) == 0 && !report.Truncated {
		data.FileViews, data.TopTraits, omitted = buildInlineFileViews(report.Files)
	}
	if omitted.Files > 0 {
		data.FilesOmitted = omitted.Files
		data.ResultsOmitted = omitted.Results
		data.FilesShownLimit = maxFilesShown
	}
	// Social-preview fallback: with no LLM rationale, the strongest trait's
	// description is the next-best one-line answer to "why is this here". A
	// notable trait answers nothing.
	if data.MetaDesc == "" && len(data.TopTraits) > 0 && data.TopTraits[0].Crit != "notable" {
		data.MetaDesc = data.TopTraits[0].Desc
	}
	if srcCh, hexCh := contentLocCh(data.FileViews); srcCh > 0 || hexCh > 0 {
		//nolint:gosec // G203: both widths are ints computed from rendered context, never user input
		data.ContentLocStyle = template.HTMLAttr(fmt.Sprintf(`style="--ctx-loc-src-ch:%d;--ctx-loc-hex-ch:%d"`, srcCh, hexCh))
	}

	// IsArchive reflects the underlying file set, not the findings count: an
	// archive whose children are all clean still has multiple files and
	// should render the aggregated archive Traits tab.
	data.IsArchive = len(report.Files) > 1

	// Containment/provenance hierarchy from the members' pid edges — the
	// archive → member → fetched-dependency structure. The Structure tab renders
	// only when the root has children; buildFileTree folds large and fetched
	// subtrees shut so a 10k-member dependency never floods the initial render.
	// Older payloads predate pid and would yield a flat forest the tab hides
	// anyway, so the build (and its sort) is skipped entirely for them.
	if reportHasPid(report.Files) {
		data.Tree = buildFileTree(report.Files)
		data.HasTree = len(data.Tree) > 0 && len(data.Tree[0].Children) > 0
	}

	// Flagged dependencies lead the hero's findings: what the sample references
	// whose own verdict is suspicious or hostile.
	data.FlaggedDeps, data.FlaggedDepsHidden = flaggedDeps(res.RaisedBy)

	// Use formula from cleave with file type prefix.
	// For archives, find the top-level entry (Depth == 0).
	var formula string
	for i := range report.Files {
		file := &report.Files[i]
		if file.Depth == 0 {
			formula = file.Formula
			break
		}
	}
	// Fallback to first file if no depth=0 found.
	if formula == "" && len(report.Files) > 0 {
		formula = report.Files[0].Formula
	}
	// Fallback to the top-level formula returned directly by litmus, which is
	// computed before finalize() and may not be present in per-file JSON.
	if formula == "" && res.Formula != "" {
		formula = res.Formula
	}
	if formula == "" {
		formula = "∅"
	}
	data.Formula = template.HTML(html.EscapeString(formula)) //nolint:gosec // html.EscapeString sanitizes the input before conversion
	// Every verdict, not the firehose's hostile default: a file's look-alikes
	// are worth seeing whatever they were judged.
	if shape := mol.Shape(formula); shape != "" {
		data.ShapeURL = "/firehose?" + url.Values{"criticality": {"any"}, "mol": {shape}}.Encode()
	}
	data.Badges = resultBadges(data.TopTraits, report.Files)
	size := data.Size
	if size != "" && data.FileType != "" {
		size += ", " + data.FileType
	}
	data.ShortProv = shortProvenance(data.Provenance, size)
	// The drawing is the top-level file's own behaviours: an archive's members
	// each have their own, and stacking them would draw a graph no single file
	// has. Rendered at rail size here; the feed renders the same graph small.
	for i := range report.Files {
		if report.Files[i].Depth == 0 || i == len(report.Files)-1 {
			g := buildMaleculeGraph(&report.Files[i])
			data.MaleculeSVG = template.HTML(maleculeSVG(g, 196, 168)) //nolint:gosec // every dynamic value is escaped or from a fixed palette
			break
		}
	}
	// Keep the hero quiet when there is no written interpretation. The trait
	// chips below are the concise explanation; a generated count sentence here
	// duplicated them and could disagree with the notable-trait threshold.
	data.Summary = cmp.Or(data.ReviewDescription, data.LLMInterpretation)

	// The 3D molecule and the galaxy were retired in favour of the server-drawn
	// malecule above; nothing renders them any more. Building them cost a full
	// pass over every finding and string in the archive, marshalled ~90 KB per
	// page, and on a compacted archive ran a second time behind the members
	// fetch — all of it discarded. BuildGalaxy/BuildMalecule and their tests are
	// now unreferenced by the server and can go.

	return data
}

// buildStructuredFindings converts cleave findings into structured display data grouped by category.
// Findings are aggregated by directory path, keeping only the highest criticality/confidence per directory.

// maxCritInFile returns the highest criticality ordinal from a file's traits.
func maxCritInFile(f *cleaveFile) int {
	best := 0
	for i := range f.Findings {
		if f.Findings[i].Crit > best {
			best = f.Findings[i].Crit
		}
	}
	return best
}

// canonicalCategoryOrder is the preferred display order for top-level
// trait categories across the result page (both archive aggregation and
// per-file views). Categories not listed here render after all known
// ones, sorted alphabetically by key for determinism.
var canonicalCategoryOrder = []string{"well-known", "objectives", "micro-behaviors", "metadata", "third_party"}

// maxSampleTraits caps how many trait cards a single sample's Traits tab
// renders. The survivors are the highest criticality*confidence traits;
// callers surface the dropped count as a "N of M traits shown" note.
const maxSampleTraits = 20

// minTraitConfidence is the floor below which a finding is hidden entirely:
// low-confidence matches are too noisy to surface even as baseline traits.
// Every cleave finding carries a confidence score (its `c` field), so the
// comparison is a straight threshold.
const minTraitConfidence = 0.65

// confPct converts a 0..1 confidence score into a whole-number percentage,
// rounded to nearest (conf is never negative, so the +0.5 truncation rounds
// correctly without pulling in math.Round).
func confPct(conf float64) int {
	return int(conf*100 + 0.5)
}

// scoredTrait pairs a display-ready trait with the numeric criticality and
// confidence used to rank it against the top-N cap.
type scoredTrait struct {
	topLevel string
	// highlightFallback names the lexer for this trait's matches that carry no
	// per-match filename. Highlighting is deferred all the way to
	// selectTopTraits, so it has to survive scoring; see highlightMatches.
	highlightFallback string
	display           FindingDisplay
	crit              int
	conf              float64
}

// selectTopTraits keeps the highest criticality*confidence traits up to
// maxSampleTraits and groups the survivors into canonically-ordered
// categories. It returns the grouped categories, the total number of traits
// before the cap, and how many survived. Within each category traits stay
// ordered by criticality (desc) then ID, matching the rest of the report.
func selectTopTraits(scored []scoredTrait, displayNames map[string]string) (groups []CategoryGroup, total, shown int) {
	total = len(scored)
	// A total order keeps the top-N cut and display order deterministic
	// across runs: the source bucket is a map (randomized iteration), so
	// without the topLevel/ID tie-breakers an equal-score tie at the cap
	// boundary could keep different traits on different runs and bust the
	// page cache.
	sort.Slice(scored, func(i, j int) bool {
		si := float64(scored[i].crit) * scored[i].conf
		sj := float64(scored[j].crit) * scored[j].conf
		if si != sj {
			return si > sj
		}
		if scored[i].crit != scored[j].crit {
			return scored[i].crit > scored[j].crit
		}
		if scored[i].display.ID != scored[j].display.ID {
			return scored[i].display.ID < scored[j].display.ID
		}
		return scored[i].topLevel < scored[j].topLevel
	})
	if len(scored) > maxSampleTraits {
		scored = scored[:maxSampleTraits]
	}
	shown = len(scored)

	// Syntax-highlight here and nowhere else: this is the last cut, so these
	// are exactly the matches that reach the template. Doing it at build time
	// meant a sample with hundreds of traits highlighted every trait's rows
	// and then discarded all but maxSampleTraits of them -- the same
	// compute-then-throw-away shape as the per-trait match cap, one layer up.
	// Matches is a slice, so mutating in place here is visible through the
	// copies byCat makes below.
	for i := range scored {
		highlightMatches(scored[i].display.Matches, scored[i].highlightFallback)
	}

	byCat := make(map[string][]scoredTrait)
	for i := range scored {
		byCat[scored[i].topLevel] = append(byCat[scored[i].topLevel], scored[i])
	}
	categoryMap := make(map[string][]FindingDisplay, len(byCat))
	for cat, items := range byCat {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].crit != items[j].crit {
				return items[i].crit > items[j].crit
			}
			return items[i].display.ID < items[j].display.ID
		})
		fds := make([]FindingDisplay, len(items))
		for i := range items {
			fds[i] = items[i].display
		}
		categoryMap[cat] = fds
	}
	return orderCategories(categoryMap, displayNames), total, shown
}

// orderCategories assembles categoryMap's entries into a []CategoryGroup
// in the canonical order defined by canonicalCategoryOrder, with empty
// findings dropped and unknown categories appended alphabetically.
func orderCategories(categoryMap map[string][]FindingDisplay, displayNames map[string]string) []CategoryGroup {
	known := make(map[string]struct{}, len(canonicalCategoryOrder))
	for _, k := range canonicalCategoryOrder {
		known[k] = struct{}{}
	}
	var out []CategoryGroup
	for _, cat := range canonicalCategoryOrder {
		findings := categoryMap[cat]
		if len(findings) == 0 {
			continue
		}
		name, ok := displayNames[cat]
		if !ok {
			name = cat
		}
		out = append(out, CategoryGroup{Name: name, Findings: findings})
	}
	var unknown []string
	for cat, findings := range categoryMap {
		if _, k := known[cat]; k {
			continue
		}
		if len(findings) == 0 {
			continue
		}
		unknown = append(unknown, cat)
	}
	sort.Strings(unknown)
	for _, cat := range unknown {
		name, ok := displayNames[cat]
		if !ok {
			name = cat
		}
		out = append(out, CategoryGroup{Name: name, Findings: categoryMap[cat]})
	}
	return out
}

// resolveMatchFile maps cleave's compact `loc` location string to the
// inner file it refers to. Returns nil when the location is empty, isn't
// a file reference (semantic labels like "import", plain byte offsets), or
// doesn't resolve to any known inner file (nested archives we didn't extract).
// Callers use the result to set Path/SHA256 on a FindingMatch; when nil
// the match falls back to either the current file (when not the
// archive container) or a path-less evidence row.
//
// Two location shapes are accepted for backward compatibility:
//   - v7/current: "<file-id>[:<offset>]" — a digit-led token; the member path
//     is resolved once via the file's id instead of being embedded per entry.
//   - v5 (legacy/cached): "archive:<member-path>[:<offset>]".
func resolveMatchFile(location string, pathToFile map[string]*cleaveFile, idToFile map[int]*cleaveFile) *cleaveFile {
	if location == "" {
		return nil
	}
	if id, ok := parseLocationID(location); ok {
		return idToFile[id]
	}
	const prefix = "archive:"
	member := strings.TrimPrefix(location, prefix)
	if member == location {
		return nil
	}
	if f, ok := pathToFile[member]; ok {
		return f
	}
	// Archives-in-archives: cleave uses "outer.tgz!inner.go" with a
	// single `!`; our flat file list stores those as "outer.tgz!!inner.go".
	return pathToFile[strings.ReplaceAll(member, "!", "!!")]
}

// parseLocationID parses the v7 `loc` form "<file-id>[:<offset>]" and returns the
// file id. Reports false for the legacy "archive:…" / "offset:…" strings and
// anything whose leading token isn't a plain non-negative integer — the
// "archive:" prefix keeps a member literally named with digits from being
// misread as an id.
func parseLocationID(location string) (int, bool) {
	tok := location
	if i := strings.IndexByte(tok, ':'); i >= 0 {
		tok = tok[:i]
	}
	if tok == "" {
		return 0, false
	}
	id, err := strconv.Atoi(tok)
	if err != nil || id < 0 {
		return 0, false
	}
	return id, true
}

// chromaStylesheet is the chroma syntax-highlighting CSS. Built once at
// startup so every result page can inline it without re-running the
// formatter.
var chromaStylesheet = func() template.CSS {
	s := styles.Get("github")
	if s == nil {
		s = styles.Fallback
	}
	var sb strings.Builder
	formatter := chromahtml.New(chromahtml.WithClasses(true))
	if err := formatter.WriteCSS(&sb, s); err != nil {
		return ""
	}
	return template.CSS(sb.String()) //nolint:gosec // chroma CSS is library output, no user input
}()

// highlightEvidence renders an evidence fragment as chroma tokens, picking
// the lexer from the source filename. Returns nil when the inputs are empty
// or no lexer matches; the template then falls back to plain text.
// lexerCache memoizes chroma's filename-to-lexer lookup, which is far more
// expensive than it looks: lexers.Match globs the whole registry — hundreds of
// lexers, several filename patterns each — through path/filepath.Match. Called
// once per rendered line, as it was, it accounted for 90% of a five-second
// archive render. The answer depends only on the filename, and a page renders
// at most a handful of distinct ones. The names are an archive's author's to
// choose, so the cache is bounded.
var lexerCache = fido.New[string, cachedLexer](fido.Size(4096))

// cachedLexer wraps the result so a filename chroma has no lexer for caches as
// a hit holding nil, rather than repeating the registry scan every time.
type cachedLexer struct{ lexer chroma.Lexer }

// matchLexer returns the coalesced lexer for a filename, or nil when chroma has
// none. Coalescing happens once here too: it wraps the lexer, so doing it per
// call allocated a new wrapper for every line.
func matchLexer(filename string) chroma.Lexer {
	if cached, ok := lexerCache.Get(filename); ok {
		return cached.lexer
	}
	var lexer chroma.Lexer
	if matched := lexers.Match(filename); matched != nil {
		lexer = chroma.Coalesce(matched)
	}
	// The name may share a whole report's backing array; don't keep that alive.
	lexerCache.Set(strings.Clone(filename), cachedLexer{lexer: lexer})
	return lexer
}

// maxHighlightBytes caps the snippet size handed to chroma. chroma's
// RegexLexer runs on regexp2, which allocates a fresh match-text buffer per
// match (regexp2.newMatchText), so tokenising a large fragment allocates in
// proportion to its size times its match count -- superlinear in practice. On
// 2026-09-17 this path accounted for 89% of 6.43 TB of cumulative allocation
// and was what drove prism's heap_sys to 53 GB against a 3 GB live set, i.e.
// the OOM kills. A fragment past this size is not readable in a table cell
// anyway, and the template falls back to plain Evidence text when Tokens is
// empty, so an oversized snippet degrades to unhighlighted rather than absent.
const maxHighlightBytes = 8 << 10

// highlightMemo remembers chroma's tokens for a (lexer, text) pair. One render
// tokenises the same line once per view that shows it — the Content tab, each
// Traits-tab card, the evidence table — and archives share files: on the
// solana-vigil fixture 734 calls covered 167 distinct texts (8x the bytes), on
// paysafe-kyc 612 covered 50 (30x), and on 2026-12-01 tokenising was 58% of
// prism's CPU while a crawler walked the catalog. Tokens are only read once
// built, so callers share the cached slice. Texts past maxHighlightMemoBytes
// are tokenised every time, which bounds the memo to about 16384 x 2 KiB of
// text plus its tokens.
var highlightMemo = fido.New[highlightKey, []EvidenceToken](fido.Size(16384))

type highlightKey struct{ lexer, text string }

const maxHighlightMemoBytes = 2 << 10

func highlightEvidence(evidence, filename string) []EvidenceToken {
	if evidence == "" || filename == "" {
		return nil
	}
	if len(evidence) > maxHighlightBytes {
		return nil
	}
	lexer := matchLexer(filename)
	if lexer == nil {
		return nil
	}
	memo := len(evidence) <= maxHighlightMemoBytes
	key := highlightKey{lexer: lexer.Config().Name, text: evidence}
	if memo {
		if toks, ok := highlightMemo.Get(key); ok {
			return toks
		}
	}
	iter, err := lexer.Tokenise(nil, evidence)
	if err != nil {
		return nil
	}
	var out []EvidenceToken
	for tok := iter(); tok != chroma.EOF; tok = iter() {
		// Evidence is a fragment, not a whole document, so a lexer's state
		// machine often loses context (e.g. JSON snippets that start mid-object
		// mark every ':' ',' '}' as chroma.Error). Those aren't real errors, so
		// render them as plain text rather than the style's red error span.
		class := chroma.StandardTypes[tok.Type]
		if tok.Type == chroma.Error {
			class = ""
		}
		out = append(out, EvidenceToken{Class: class, Text: tok.Value})
	}
	if memo {
		// The key's text may share a larger string's backing array; the
		// memo must not keep that alive.
		key.text = strings.Clone(evidence)
		highlightMemo.Set(key, out)
	}
	return out
}

// locationOffset extracts the within-file position from a `loc` entry: the
// "<offset>" of the v7 "<file-id>:<offset>" form or of the legacy
// "offset:<n>" form. Returns "" for entries that carry no position (bare
// file ids and "archive:…" member paths).
func locationOffset(location string) string {
	if after, ok := strings.CutPrefix(location, "offset:"); ok {
		return after
	}
	if _, ok := parseLocationID(location); !ok {
		return ""
	}
	if _, after, ok := strings.Cut(location, ":"); ok {
		return after
	}
	return ""
}

// evidenceRow is one resolved match for a finding before file attribution:
// the snippet text, its within-file offset, whether it is a hex dump (so the
// caller skips source highlighting), and locRef — the raw legacy `loc` string
// (e.g. "1:0x3718c0" or "archive:pkg/x.go") used to back-attribute a rolled-up
// match to an inner archive member. ctx-sourced rows leave locRef empty
// because they already belong to the file that carries them.
type evidenceRow struct {
	text   string
	offset string
	locRef string
	hex    bool
}

// contextIndex maps each full trait ID to the evidence rows derived from the
// file's findings by intersecting their Spans with ctx windows. The snippet is
// rendered the same way the Content tab shows it — the source line for text
// files, a compact hex+ascii dump for binary — so a trait's "evidence" column
// matches its context block. Returns nil when no ctx window carries decoded
// bytes (legacy files), so callers fall back to the inline-evidence path.
func contextIndex(file *cleaveFile) map[string][]evidenceRow {
	if !hasRichContext(file) {
		return nil
	}
	isHex := isBinaryType(file.FileType)
	idx := make(map[string][]evidenceRow)
	for i := range file.Findings {
		f := &file.Findings[i]
		if len(f.From) > 0 {
			// Inherited rollup: its spans are member-relative, so they don't
			// index against this file's own ctx. Attributed to its member by
			// aggregateArchiveCategories instead.
			continue
		}
		for _, sp := range f.Spans {
			text, ok := evidenceFromCtx(file.Ctx, sp[0], isHex)
			if !ok {
				continue // span lands in no decoded window
			}
			idx[f.ID] = append(idx[f.ID], evidenceRow{
				text:   text,
				offset: formatOffset(sp[0], isHex),
				hex:    isHex,
			})
		}
	}
	return idx
}

// evidenceFromCtx returns the matched snippet for a span: the source line for
// text files, a hex+ascii dump for binary — the same content the Content tab's
// context block renders. It reports false when no decoded window covers off.
func evidenceFromCtx(windows []contextWindow, off int64, isHex bool) (string, bool) {
	for i := range windows {
		win := &windows[i]
		if win.Data == nil {
			continue
		}
		base := win.byteBase()
		if off < base || off >= base+int64(len(win.Data)) {
			continue
		}
		if isHex {
			return hexDump(win.Data), true
		}
		return string(win.Data), true
	}
	return "", false
}

// hexDump renders bytes as the Content tab's hex view does in one line: the
// space-separated hex pairs, then the printable-ascii gutter (dots for
// non-printables).
func hexDump(b []byte) string {
	var hexCol, ascii strings.Builder
	for i, c := range b {
		if i > 0 {
			hexCol.WriteByte(' ')
		}
		fmt.Fprintf(&hexCol, "%02x", c)
		ascii.WriteString(printableByte(c))
	}
	return hexCol.String() + "  " + ascii.String()
}

// evidenceRows returns the match rows for a finding from the ctx index. Falls
// back to span offsets (paired with any legacy `loc` for back-attribution) when
// the ctx index has no entry — older envelopes whose findings carry spans/loc
// but no decoded ctx windows.
func evidenceRows(f finding, idx map[string][]evidenceRow) []evidenceRow {
	if rows := idx[f.ID]; len(rows) > 0 {
		return rows
	}
	if len(f.Spans) == 0 && len(f.Evidence) > 0 {
		rows := make([]evidenceRow, len(f.Evidence))
		for i, ev := range f.Evidence {
			rows[i] = evidenceRow{text: ev}
			if i < len(f.Locations) {
				rows[i].locRef = f.Locations[i]
			}
		}
		return rows
	}
	rows := make([]evidenceRow, len(f.Spans))
	for i, sp := range f.Spans {
		rows[i] = evidenceRow{text: fmt.Sprintf("0x%x", sp[0])}
		if i < len(f.Locations) {
			rows[i].locRef = f.Locations[i]
		}
	}
	return rows
}

// formatOffset renders a byte offset for display: hex (matching the hex-dump
// convention) for binary context, decimal otherwise.
func formatOffset(off int64, isHex bool) string {
	if isHex {
		return fmt.Sprintf("0x%x", off)
	}
	return strconv.FormatInt(off, 10)
}

// highlightMatches syntax-highlights exactly the matches that survived the
// top-N cap, and nothing else.
//
// WHY THIS IS SEPARATE FROM BUILDING THE MATCH. Both aggregation paths build
// every deduped evidence row, sort by count, then truncate to 24 (archive) or
// 8 (per-file). Highlighting at build time meant an archive with thousands of
// evidence rows tokenised all of them and then discarded all but a couple of
// dozen -- the dominant source of prism's allocation churn. Sorting has to
// happen before truncation, so which rows survive is not knowable earlier;
// deferring is what makes the existing cap actually bound the work.
//
// fallback names the lexer for matches with no per-match attribution (the
// per-file path, where every row belongs to the file being rendered). An empty
// name yields no highlighting, matching the previous behaviour for rows whose
// path was suppressed.
func highlightMatches(matches []FindingMatch, fallback string) {
	for i := range matches {
		name := matches[i].Filename
		if name == "" {
			name = fallback
		}
		matches[i].Tokens = matchTokens(matches[i].Evidence, name, matches[i].hex)
	}
}

// matchTokens highlights ev as source unless it is a hex dump, which is not
// lexable as code.
func matchTokens(ev, filename string, isHex bool) []EvidenceToken {
	if isHex {
		return nil
	}
	return highlightEvidence(ev, filename)
}

// archiveAgg accumulates one category bucket while aggregating an archive's
// findings: dedup'd match rows in insertion order, plus the strongest crit/conf
// and description seen for the bucket.
type archiveAgg struct {
	matches  map[string]*FindingMatch
	dirPath  string
	topLevel string
	desc     string
	order    []string
	crit     int
	conf     float64
}

// addMatch inserts a match (or bumps its count) under key mk, preserving first-
// seen order. build constructs the FindingMatch only on first insert.
func (a *archiveAgg) addMatch(mk string, build func() *FindingMatch) {
	if m, ok := a.matches[mk]; ok {
		m.Count++
		return
	}
	a.matches[mk] = build()
	a.order = append(a.order, mk)
}

// addRollupMatches attributes a v8 rollup finding to each embedded member it was
// inherited from (From): one match per member, carrying filename + location only
// (member bytes are omitted from the envelope, so there is no snippet). Container
// self-references are skipped.
func (a *archiveAgg) addRollupMatches(from []compactSource, idToFile map[int]*cleaveFile, containerSHAs map[string]bool) {
	for _, src := range from {
		member := idToFile[src.File]
		if member == nil || containerSHAs[member.SHA256] {
			continue
		}
		path := displayPath(member.Path)
		loc := sourceLoc(src)
		a.addMatch("\x00"+path+"\x00"+loc, func() *FindingMatch {
			return &FindingMatch{Path: path, Filename: extractBasename(path), Location: loc, Count: 1}
		})
	}
}

// addEvidenceMatches resolves a finding's evidence rows into (filename, location,
// evidence) matches. A row's legacy loc back-attributes a container rollup to the
// inner file that produced it; otherwise a finding on an inner file (depth>0) is
// attributed to that file. The archive container is never kept as a source — it's
// a rollup, not a real file — though its evidence text is retained.
func (a *archiveAgg) addEvidenceMatches(f finding, ctxIdx map[string][]evidenceRow, file *cleaveFile, pathToFile map[string]*cleaveFile, idToFile map[int]*cleaveFile, containerSHAs map[string]bool) {
	for _, row := range evidenceRows(f, ctxIdx) {
		ev := row.text
		path, sha, loc := "", "", row.offset
		if row.locRef != "" {
			loc = locationOffset(row.locRef)
			if target := resolveMatchFile(row.locRef, pathToFile, idToFile); target != nil {
				path = displayPath(target.Path)
				sha = target.SHA256
			}
		}
		if sha == "" && file.Depth > 0 {
			path = displayPath(file.Path)
			sha = file.SHA256
		}
		if containerSHAs[sha] {
			path, loc = "", ""
		}
		base := extractBasename(path)
		a.addMatch(ev+"\x00"+path+"\x00"+loc, func() *FindingMatch {
			// Tokens is deliberately left nil here; highlightMatches fills it
			// in after the top-N cap, so the ~99% of matches that never render
			// are never tokenised. See highlightMatches.
			return &FindingMatch{
				Evidence: ev, Path: path, Filename: base, Location: loc,
				hex: row.hex, Count: 1,
			}
		})
	}
}

// aggregateArchiveCategories merges every file's findings into one category
// list, deduped by trait-ID directory prefix. Used by the archive Traits tab.
// Unlike per-file aggregation, this version attributes every aggregated trait
// back to the files that contributed, so the UI can expand a trait into
// "filename — location — evidence" rows.
func aggregateArchiveCategories(files []cleaveFile) (groups []CategoryGroup, total, shown int) {
	categoryNames := map[string]string{
		"objectives":      "Objectives",
		"micro-behaviors": "Micro-behaviors",
		"metadata":        "Metadata",
		"well-known":      "Well-known",
		"third_party":     "Third-party",
	}

	bucket := make(map[string]*archiveAgg)
	// Track which SHAs are archive containers (depth 0). When a trait fires
	// inside the archive as well as on the container itself, the container
	// entry is just a rollup of inner-file findings — link to the actual
	// file the trait was inherited from, not the wrapping archive.
	containerSHAs := make(map[string]bool)
	// Maps used to back-attribute container-level findings to the inner file
	// that actually produced the match. Cleave's compact `el` carries one
	// reference per evidence item: v6 reports use a numeric "<fs-id>" we look
	// up in idToFile; legacy v5 reports use an "archive:<member-path>" string
	// we resolve against the same `displayPath` form used elsewhere.
	pathToFile := make(map[string]*cleaveFile)
	idToFile := make(map[int]*cleaveFile)
	for i := range files {
		if files[i].Depth == 0 {
			containerSHAs[files[i].SHA256] = true
			continue
		}
		pathToFile[displayPath(files[i].Path)] = &files[i]
		idToFile[files[i].ID] = &files[i]
	}

	for i := range files {
		file := &files[i]
		ctxIdx := contextIndex(file)
		for fi := range file.Findings {
			f := &file.Findings[fi]
			if f.Crit < 1 || f.Conf < minTraitConfidence {
				continue
			}
			parts := strings.Split(f.ID, "/")
			if len(parts) < 2 {
				continue
			}
			topLevel := parts[0]
			var dirPath string
			if len(parts) > 2 {
				dirPath = strings.Join(parts[1:len(parts)-1], "/")
			} else {
				dirPath = parts[1]
			}
			key := topLevel + "/" + dirPath

			agg, ok := bucket[key]
			if !ok {
				agg = &archiveAgg{
					dirPath:  dirPath,
					topLevel: topLevel,
					crit:     f.Crit,
					conf:     f.Conf,
					desc:     f.Desc,
					matches:  make(map[string]*FindingMatch),
				}
				bucket[key] = agg
			} else if f.Crit > agg.crit || (f.Crit == agg.crit && f.Conf > agg.conf) {
				agg.crit = f.Crit
				agg.conf = f.Conf
				agg.desc = f.Desc
			}
			// A v8 rollup is attributed to the members it was inherited from;
			// otherwise resolve the finding's own evidence rows.
			if len(f.From) > 0 {
				agg.addRollupMatches(f.From, idToFile, containerSHAs)
				continue
			}
			agg.addEvidenceMatches(*f, ctxIdx, file, pathToFile, idToFile, containerSHAs)
		}
	}
	if len(bucket) == 0 {
		return nil, 0, 0
	}

	scored := make([]scoredTrait, 0, len(bucket))
	for _, agg := range bucket {
		matches := make([]FindingMatch, 0, len(agg.matches))
		for _, k := range agg.order {
			matches = append(matches, *agg.matches[k])
		}
		sort.SliceStable(matches, func(i, j int) bool {
			if matches[i].Count != matches[j].Count {
				return matches[i].Count > matches[j].Count
			}
			// Matches with file attribution sort ahead of bare evidence
			// so fully-described rows are visually grouped at the top.
			if (matches[i].Path != "") != (matches[j].Path != "") {
				return matches[i].Path != ""
			}
			if matches[i].Evidence != matches[j].Evidence {
				return matches[i].Evidence < matches[j].Evidence
			}
			if matches[i].Path != matches[j].Path {
				return matches[i].Path < matches[j].Path
			}
			return matches[i].Location < matches[j].Location
		})
		const maxMatches = 24
		if len(matches) > maxMatches {
			matches = matches[:maxMatches]
		}
		scored = append(scored, scoredTrait{
			topLevel: agg.topLevel,
			// Each match carries its own Filename here, so no fallback lexer.
			highlightFallback: "",
			crit:              agg.crit,
			conf:              agg.conf,
			display: FindingDisplay{
				ID:      agg.dirPath,
				Crit:    critIntToString(agg.crit),
				Desc:    agg.desc,
				ConfPct: confPct(agg.conf),
				Matches: matches,
			},
		})
	}

	return selectTopTraits(scored, categoryNames)
}

func buildStructuredFindings(files []cleaveFile) []FileFindingsDisplay {
	var result []FileFindingsDisplay

	// Category display names
	categoryNames := map[string]string{
		"objectives":      "Objectives",
		"micro-behaviors": "Micro-behaviors",
		"metadata":        "Metadata",
		"well-known":      "Well-known",
		"third_party":     "Third-party",
	}

	for i := range files {
		file := &files[i]
		if len(file.Findings) == 0 {
			continue
		}
		ctxIdx := contextIndex(file)
		base := extractBasename(file.Path)

		// Aggregate findings by directory path (everything except last component)
		// Key: "topLevel/dirPath", Value: best finding for that directory
		type aggregatedFinding struct {
			matches  map[string]*FindingMatch
			dirPath  string
			topLevel string
			desc     string
			order    []string
			fullIDs  []string
			crit     int
			conf     float64
		}
		aggregated := make(map[string]*aggregatedFinding)

		// addMatch records one evidence row under a trait, deduping identical
		// (text, offset) pairs and bumping the repeat count instead. Per-file
		// findings don't carry path attribution — we're already in this file's
		// context — but its name still picks the syntax-highlighting lexer.
		addMatch := func(agg *aggregatedFinding, row evidenceRow) {
			if row.text == "" {
				return
			}
			mk := row.text + "\x00" + row.offset
			if m, ok := agg.matches[mk]; ok {
				m.Count++
				return
			}
			// Tokens filled in by highlightMatches after the cap below.
			agg.matches[mk] = &FindingMatch{
				Evidence: row.text,
				Location: row.offset,
				hex:      row.hex,
				Count:    1,
			}
			agg.order = append(agg.order, mk)
		}

		for fi := range file.Findings {
			f := &file.Findings[fi]
			// Include everything down to component (1) above the confidence
			// floor; the top-N cap below decides which traits actually render.
			if f.Crit < 1 || f.Conf < minTraitConfidence {
				continue
			}

			// Split into parts: topLevel / rest
			parts := strings.Split(f.ID, "/")
			if len(parts) < 2 {
				continue
			}

			topLevel := parts[0]

			// Directory path is everything except the last component, excluding top-level
			var dirPath string
			if len(parts) > 2 {
				dirPath = strings.Join(parts[1:len(parts)-1], "/")
			} else {
				dirPath = parts[1]
			}

			key := topLevel + "/" + dirPath

			agg, ok := aggregated[key]
			if !ok {
				agg = &aggregatedFinding{
					dirPath:  dirPath,
					topLevel: topLevel,
					crit:     f.Crit,
					conf:     f.Conf,
					desc:     f.Desc,
					matches:  make(map[string]*FindingMatch),
				}
				aggregated[key] = agg
			} else if f.Crit > agg.crit || (f.Crit == agg.crit && f.Conf > agg.conf) {
				agg.crit = f.Crit
				agg.conf = f.Conf
				agg.desc = f.Desc
			}
			agg.fullIDs = append(agg.fullIDs, f.ID)
			for _, row := range evidenceRows(*f, ctxIdx) {
				addMatch(agg, row)
			}
		}

		// Score each aggregated trait so the top-N cap can keep the highest
		// criticality*confidence ones across every category.
		scored := make([]scoredTrait, 0, len(aggregated))
		for _, agg := range aggregated {
			matches := make([]FindingMatch, 0, len(agg.matches))
			for _, k := range agg.order {
				matches = append(matches, *agg.matches[k])
			}
			sort.SliceStable(matches, func(i, j int) bool {
				if matches[i].Count != matches[j].Count {
					return matches[i].Count > matches[j].Count
				}
				if matches[i].Evidence != matches[j].Evidence {
					return matches[i].Evidence < matches[j].Evidence
				}
				return matches[i].Location < matches[j].Location
			})
			if len(matches) > 8 {
				matches = matches[:8]
			}

			scored = append(scored, scoredTrait{
				topLevel:          agg.topLevel,
				highlightFallback: base,
				crit:              agg.crit,
				conf:              agg.conf,
				display: FindingDisplay{
					ID:      agg.dirPath, // Show directory path without top-level
					Crit:    critIntToString(agg.crit),
					Desc:    agg.desc,
					ConfPct: confPct(agg.conf),
					Matches: matches,
					Context: contextForTraits(file, agg.fullIDs),
				},
			})
		}

		categories, traitTotal, traitShown := selectTopTraits(scored, categoryNames)

		if len(categories) > 0 {
			// Extract basename
			path := file.Path
			basename := path
			if strings.Contains(path, "!!") {
				parts := strings.Split(path, "!!")
				basename = parts[len(parts)-1]
			}
			if idx := strings.LastIndex(basename, "/"); idx >= 0 {
				basename = basename[idx+1:]
			}

			result = append(result, FileFindingsDisplay{
				Path:           file.Path,
				Basename:       basename,
				Risk:           critIntToString(maxCritInFile(file)),
				Classification: file.Classification,
				Probability:    file.Probability,
				SHA256:         file.SHA256,
				Formula:        file.Formula,
				FileType:       strings.ToUpper(file.FileType),
				Categories:     categories,
				TraitTotal:     traitTotal,
				TraitShown:     traitShown,
			})
		}
	}

	return result
}

// timeAgo returns a human-readable relative time string (e.g. "5 minutes ago").
func timeAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		m := int(d.Minutes())
		if m == 1 {
			return "1 minute ago"
		}
		return fmt.Sprintf("%d minutes ago", m)
	case d < 24*time.Hour:
		h := int(d.Hours())
		if h == 1 {
			return "1 hour ago"
		}
		return fmt.Sprintf("%d hours ago", h)
	default:
		days := int(d.Hours() / 24)
		if days == 1 {
			return "1 day ago"
		}
		return fmt.Sprintf("%d days ago", days)
	}
}

// extractBasename extracts the filename from a path, handling archive paths.
func extractBasename(path string) string {
	if strings.Contains(path, "!!") {
		parts := strings.Split(path, "!!")
		path = parts[len(parts)-1]
	}
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

// displayPath strips archive-container prefixes ("foo.tar!!bar.tgz!!path/x")
// so users see the inner file path they'd see if the archive were unpacked.
// Falls back to the input unchanged when no separator is present.
func displayPath(p string) string {
	if i := strings.LastIndex(p, "!!"); i >= 0 {
		return p[i+2:]
	}
	return p
}

// formatBytes formats bytes into human-readable format.
func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// litmusFullResponse matches the top-level {"ml": {...}, "raw": {...}} envelope.
type litmusFullResponse struct {
	ML  json.RawMessage `json:"ml"`
	LLM json.RawMessage `json:"llm"`
	Raw json.RawMessage `json:"raw"`
}

// llmInterpretation is the optional `llm` object a litmus envelope carries when
// the LLM interpretation pass ran. The pass is gated (on ML probability), so it
// is present only for a subset of samples — typically suspicious/hostile.
// Interpretation is the human-readable rationale shown in the hero; Grade and
// Outcome carry the LLM's raw verdict and the final blended verdict; the rest
// mirror scan's interpret::Interpretation. All fields are absent (zero) when no
// pass ran.
type llmInterpretation struct {
	Grade          string  `json:"grade"`   // LLM's raw verdict; "" when the call failed
	Outcome        string  `json:"outcome"` // final blended verdict
	Interpretation string  `json:"interpretation"`
	Model          string  `json:"model"`
	Error          string  `json:"error"` // failure reason; "" on success
	Conf           float64 `json:"conf"`  // blended confidence [0,1]
}

// litmusMlResponse matches the ml section of the litmus response. Accepts
// v=4 (Thresholds pair), v=5 (single Threshold + Level), and v=6/v7 (L plus
// optional Conf; `class` and `threshold` removed; benign signaled by L == -1).
// Parsing goes through a custom UnmarshalJSON that tries the v7 shape first and falls
// back to v6/v5 fields when `lvl` is absent.
//
// Field semantics after parse:
//   - L (v=6/v7): nullable i32. -1 = benign; otherwise the per-100M-benigns level
//     that selected the firing hostile threshold; nil = hostile via manual
//     --threshold-hostile (no level applies).
//   - Classification (back-compat): integer 0/1/2 derived consumer-side via
//     envelopeClass(L) for v=6/v7 inputs; carried from JSON for v=4/v=5.
//   - Confidence (v=6/v7): derived from L by levelConfidence; the stored
//     ml.conf is ignored so every envelope reads on one scale.
//   - Threshold (back-compat): only populated by v=4/v=5 envelopes. Zero
//     for v=6/v7 — templates fall back to the legacy two-edge gradient.
//
//nolint:govet // field order mirrors litmus's emitted JSON for readability
type litmusMlResponse struct {
	V          string `json:"-"`
	Version    string `json:"-"`
	AnalyzedAt string `json:"-"`
	Files      []struct {
		L         *int    `json:"lvl"`  // v=6/v7 only; per-member verdict-and-level marker
		Conf      *int    `json:"conf"` // v=6/v7 only; per-member display/export confidence
		ID        int     `json:"id"`
		Class     int     `json:"class"` // v=4/v=5 only
		Prob      float64 `json:"prob"`
		Threshold float64 `json:"threshold"` // v=5 only
	} `json:"-"`
	Thresholds     [2]float64  `json:"-"` // v=4 only
	Threshold      float64     `json:"-"` // v=5 only
	L              *int        `json:"-"` // v=6/v7: -1 benign / hostile@level / nil hostile@manual
	Confidence     int         `json:"-"` // v=6/v7: derived from L by levelConfidence
	Level          *int        `json:"-"` // v=5 only; kept for back-compat parsing
	Classification int         `json:"-"`
	DisplayClasses map[int]int `json:"-"`
	DefaultFPRs    map[int]int `json:"-"`
	Probability    float64     `json:"-"`
	// RawClass is the model's *pre-interpretation* verdict — the most severe
	// class across the per-route detection modules (`ml.mods[].cls`), before any
	// LLM blend overwrote the top-level level. nil when the envelope carries no
	// `mods` (v<7, or cached rows). Used to surface an ML/LLM disagreement.
	RawClass *int `json:"-"`
}

// UnmarshalJSON parses a litmus ml-section envelope. It accepts v=7 (the
// current wire format: `lvl`/`conf`, no `class`/`threshold`) and falls back to
// v=6 (`l`/`conf`) and then
// v=4/v=5 (`class`, `threshold`, `level`) for cached results produced before
// the v7 rename. The fallback path is the reason the type holds both `L` and
// `Level` / `Threshold` / `Classification` simultaneously.
func (r *litmusMlResponse) UnmarshalJSON(data []byte) error {
	// v7 wire shape. `lvl` is nullable i32: -1 (benign), grid level (hostile at
	// that FPR level), or null (hostile via manual threshold). `conf` is the
	// optional level-derived display/export confidence.
	var current struct {
		Conf           *int        `json:"conf"`
		L              *int        `json:"lvl"`
		OldL           *int        `json:"l"`
		DisplayClasses map[int]int `json:"display_classes"`
		DefaultFPRs    map[int]int `json:"default_fprs"`
		V              string      `json:"v"`
		Version        string      `json:"version"`
		AnalyzedAt     string      `json:"analyzed_at"`
		Files          []struct {
			Conf *int    `json:"conf"`
			L    *int    `json:"lvl"`
			OldL *int    `json:"l"`
			ID   int     `json:"id"`
			Prob float64 `json:"prob"`
		} `json:"files"`
		OldFiles []struct {
			Conf *int    `json:"conf"`
			L    *int    `json:"l"`
			ID   int     `json:"id"`
			Prob float64 `json:"prob"`
		} `json:"fs"`
		// Mods is the per-route detection output (v7). Each `cls` is that route's
		// raw class; the sample's raw ML verdict is the most severe across them.
		Mods []struct {
			Cls int `json:"cls"`
		} `json:"mods"`
		Prob float64 `json:"prob"` // raw model score used for the top-level decision
	}
	if err := json.Unmarshal(data, &current); err != nil {
		return err
	}
	if len(current.Mods) > 0 {
		raw := current.Mods[0].Cls
		for _, m := range current.Mods[1:] {
			if m.Cls > raw {
				raw = m.Cls
			}
		}
		r.RawClass = &raw
	}
	if current.L == nil {
		current.L = current.OldL
	}
	if len(current.Files) == 0 {
		for _, f := range current.OldFiles {
			current.Files = append(current.Files, struct {
				Conf *int    `json:"conf"`
				L    *int    `json:"lvl"`
				OldL *int    `json:"l"`
				ID   int     `json:"id"`
				Prob float64 `json:"prob"`
			}{Conf: f.Conf, L: f.L, ID: f.ID, Prob: f.Prob})
		}
	}
	for i := range current.Files {
		if current.Files[i].L == nil {
			current.Files[i].L = current.Files[i].OldL
		}
	}
	// v5/v4 back-compat shape. Read independently so cached envelopes that
	// still carry `class`/`threshold`/`level` continue to parse.
	var legacy struct {
		Level *int `json:"level"`
		Files []struct {
			ID        int     `json:"id"`
			Class     int     `json:"class"`
			Prob      float64 `json:"prob"`
			Threshold float64 `json:"threshold"`
		} `json:"fs"`
		Thresholds     [2]float64 `json:"thresholds"`
		Threshold      float64    `json:"threshold"`
		Classification int        `json:"class"`
	}
	_ = json.Unmarshal(data, &legacy) //nolint:errcheck // best-effort; ignore type mismatches

	r.V = current.V
	r.Version = current.Version
	r.AnalyzedAt = current.AnalyzedAt
	r.Probability = current.Prob
	r.DisplayClasses = current.DisplayClasses
	r.DefaultFPRs = current.DefaultFPRs
	r.L = current.L
	r.Level = legacy.Level
	r.Thresholds = legacy.Thresholds
	r.Threshold = legacy.Threshold
	rootDefaultFPR := CriticalLevel
	if d, ok := r.DefaultFPRs[0]; ok {
		rootDefaultFPR = d
	}
	if isCurrentWire(current.V, current.L) {
		r.Confidence = levelConfidenceFor(current.L, rootDefaultFPR)
	} else {
		r.Confidence = levelConfidenceFor(legacy.Level, rootDefaultFPR)
	}

	// Derive Classification from v6/v7 `L` when available; fall back to the
	// legacy `class` JSON field for older envelopes.
	switch {
	case isCurrentWire(current.V, current.L):
		if d, ok := r.DefaultFPRs[0]; ok {
			r.Classification = classAtLevel(current.L, d, suspiciousCeilingFor(d, maxFalsePositiveBudget))
		} else {
			r.Classification = envelopeClass(current.L)
		}
		if c, ok := r.DisplayClasses[0]; ok {
			r.Classification = c
		}
	default:
		r.Classification = legacy.Classification
	}

	// Merge per-file entries. v6/v7 files[] entries carry id+prob+level; per-member
	// `lvl` is fully resolved by litmus — a benign member inside a hostile
	// archive emits `lvl: -1`, a hostile member without its own level
	// inherits the envelope's level (or `null` for manual). Derive Class
	// per-member from each member's level, falling back to the envelope-level
	// classification if a member omitted it entirely (defensive — current
	// litmus always emits it). v5/v4 fs[] entries carry id+class+prob
	// (+threshold for v5); keep those values when this is a legacy envelope.
	isCurrent := isCurrentWire(current.V, current.L)
	r.Files = r.Files[:0]
	if isCurrent {
		for _, f := range current.Files {
			memberClass := r.Classification
			var conf *int
			if f.L != nil {
				memberDefault := rootDefaultFPR
				calibrated := false
				if d, ok := r.DefaultFPRs[f.ID]; ok {
					memberDefault, calibrated = d, true
				} else if _, ok := r.DefaultFPRs[0]; ok {
					calibrated = true
				}
				if calibrated {
					memberClass = classAtLevel(f.L, memberDefault, suspiciousCeilingFor(memberDefault, maxFalsePositiveBudget))
				} else {
					memberClass = envelopeClass(f.L)
				}
				conf = new(levelConfidenceFor(f.L, memberDefault))
			}
			if c, ok := r.DisplayClasses[f.ID]; ok {
				memberClass = c
			}
			r.Files = append(r.Files, struct {
				L         *int    `json:"lvl"`
				Conf      *int    `json:"conf"`
				ID        int     `json:"id"`
				Class     int     `json:"class"`
				Prob      float64 `json:"prob"`
				Threshold float64 `json:"threshold"`
			}{ID: f.ID, Class: memberClass, Prob: f.Prob, L: f.L, Conf: conf})
		}
		return nil
	}
	for _, lf := range legacy.Files {
		r.Files = append(r.Files, struct {
			L         *int    `json:"lvl"`
			Conf      *int    `json:"conf"`
			ID        int     `json:"id"`
			Class     int     `json:"class"`
			Prob      float64 `json:"prob"`
			Threshold float64 `json:"threshold"`
		}{ID: lf.ID, Class: lf.Class, Prob: lf.Prob, Threshold: lf.Threshold})
	}
	return nil
}

// classificationNames maps integer classification to display string.
var classificationNames = [3]string{"benign", "suspicious", "hostile"}

func classificationName(c int) string {
	if c >= 0 && c < len(classificationNames) {
		return classificationNames[c]
	}
	return "unknown"
}

// verdictClass returns prism's integer verdict class (0=benign, 1=suspicious,
// 2=hostile) for the envelope, bridging the wire-format versions.
func (r *litmusMlResponse) verdictClass() int {
	if r.V == "6" || r.V == "7" {
		if c, ok := r.DisplayClasses[0]; ok {
			return c
		}
		if d, ok := r.DefaultFPRs[0]; ok {
			return classAtLevel(r.L, d, suspiciousCeilingFor(d, maxFalsePositiveBudget))
		}
		return classFromLevel(r.L)
	}
	return r.Classification
}

// suspiciousT returns the suspicious-band cutoff for rendering. For v=5
// envelopes, only the deciding threshold is published; the other band edge is
// estimated so the existing two-stop gradient still renders sensibly. Switch
// templates to a class+threshold-aware band function if exact rendering matters.
func (r *litmusMlResponse) suspiciousT() float64 {
	if r.V == "5" {
		s, _ := r.v5BandEdges()
		return s
	}
	return r.Thresholds[0]
}

// hostileT returns the hostile-band cutoff for rendering. See suspiciousT.
func (r *litmusMlResponse) hostileT() float64 {
	if r.V == "5" {
		_, h := r.v5BandEdges()
		return h
	}
	return r.Thresholds[1]
}

// v5BandEdges derives (suspiciousT, hostileT) from a v=5 envelope's single
// Threshold + Classification. Heuristics; precise rendering requires switching
// the template to a class+threshold band function.
func (r *litmusMlResponse) v5BandEdges() (suspiciousT, hostileT float64) {
	t := r.Threshold
	switch r.Classification {
	case 2: // hostile: Threshold is the hostile cutoff
		return t * 0.7, t
	case 1: // suspicious: Threshold is the suspicious cutoff
		return t, t + (1-t)*0.5
	default: // benign: Threshold is the suspicious cutoff (line not crossed)
		return t, t + (1-t)*0.5
	}
}

// bandRGB is one stop of the two-color band gradient.
type bandRGB struct{ r, g, b float64 }

func mixRGB(a, b bandRGB, t float64) bandRGB {
	return bandRGB{a.r + t*(b.r-a.r), a.g + t*(b.g-a.g), a.b + t*(b.b-a.b)}
}

func cssRGB(c bandRGB) string {
	return fmt.Sprintf("rgb(%d,%d,%d)", int(c.r), int(c.g), int(c.b))
}

// renderBandGradient builds the linear-gradient CSS for one indicator using
// the band's two color stops at the given within-band progress.
func renderBandGradient(_ float64, t float64, class int) template.CSS {
	if t < 0 {
		t = 0
	}
	if t > 1 {
		t = 1
	}
	var left, right bandRGB
	switch class {
	case 2: // hostile: orange-red → saturated red
		left = mixRGB(bandRGB{255, 135, 40}, bandRGB{255, 50, 65}, t)
		right = mixRGB(bandRGB{255, 95, 35}, bandRGB{255, 35, 35}, t)
	case 1: // suspicious: greenish-yellow → orange
		left = mixRGB(bandRGB{170, 190, 45}, bandRGB{255, 180, 40}, t)
		right = mixRGB(bandRGB{235, 220, 65}, bandRGB{255, 125, 20}, t)
	default: // benign: teal-green → yellow-green
		left = mixRGB(bandRGB{25, 170, 120}, bandRGB{120, 190, 40}, t)
		right = mixRGB(bandRGB{70, 215, 135}, bandRGB{195, 210, 60}, t)
	}
	return template.CSS(fmt.Sprintf( //nolint:gosec // rgb derived from in-package floats, no user content
		"linear-gradient(90deg, %s, %s)", cssRGB(left), cssRGB(right),
	))
}

func isCurrentWire(version string, level *int) bool {
	return version == "6" || version == "7" || level != nil
}

// stampGradientFor picks the verdict-stamp gradient for one file at defaultFPR.
func stampGradientFor(version string, level *int, defaultFPR int, prob, threshold, suspT, hostT float64, class int) template.CSS {
	if version == "6" || version == "7" {
		return levelGradientFor(level, defaultFPR)
	}
	if threshold > 0 {
		return renderBandGradient(prob, bandProgressV5(prob, threshold, class), class)
	}
	return renderBandGradient(prob, bandProgressV4(prob, suspT, hostT), classifyByThresholds(prob, suspT, hostT))
}

// classifyByThresholds maps (prob, suspT, hostT) to the v=4 integer class.
func classifyByThresholds(p, suspT, hostT float64) int {
	switch {
	case p >= hostT:
		return 2
	case p >= suspT:
		return 1
	default:
		return 0
	}
}

// bandProgressV4 returns within-band progress [0,1] using both band edges.
func bandProgressV4(p, suspT, hostT float64) float64 {
	switch {
	case p >= hostT:
		if hostT >= 1 {
			return 1
		}
		return (p - hostT) / (1.0 - hostT)
	case p >= suspT:
		if hostT <= suspT {
			return 0
		}
		return (p - suspT) / (hostT - suspT)
	default:
		if suspT <= 0 {
			return 0
		}
		return p / suspT
	}
}

// bandProgressV5 returns within-band progress [0,1] using the single deciding
// threshold from a v=5 envelope. For non-benign bands progress is measured
// over (threshold, 1.0); for benign over (0, threshold).
func bandProgressV5(p, threshold float64, class int) float64 {
	switch class {
	case 2, 1: // hostile or suspicious: prob >= threshold
		if threshold >= 1 {
			return 1
		}
		return (p - threshold) / (1.0 - threshold)
	default: // benign: prob < threshold
		if threshold <= 0 {
			return 0
		}
		return p / threshold
	}
}

// v4 cleave types are defined above: cleaveReport, cleaveFile, finding.

// v4: cleave output deserializes directly into cleaveReport via json tags.
// parseAPIResponse and uploadToGCS removed.

// Hosts on the retired isotope13.ai domain and the isotope13.io host each one
// is served from now. Exact hosts only: a rewritten suffix would turn any
// Host header ending in ".isotope13.ai" into a redirect target.
var legacyHosts = map[string]string{
	"isotope13.ai":     "isotope13.io",
	"www.isotope13.ai": "www.isotope13.io",
	"lab.isotope13.ai": "lab.isotope13.io",
}

// redirectLegacyHost sends requests for a retired isotope13.ai host to the
// identical path and query on isotope13.io. 308 preserves the method and body,
// so a POST isn't silently downgraded to GET.
func redirectLegacyHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		canonical, ok := legacyHosts[host]
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		// The target host is a constant from the table above and the path is
		// re-escaped from the parsed URL, so the redirect can only ever point
		// back at our own domain.
		target := url.URL{Scheme: "https", Host: canonical, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}
