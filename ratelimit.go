package main

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultBotDelay is the slowdown applied to detected bots/scrapers before
	// serving their request. Patient crawlers and researchers still receive 200
	// responses, while high-rate scraping is naturally paced and abandoned
	// connections drop out before touching hopper-db or CPU rendering.
	defaultBotDelay = 2 * time.Second
	// defaultBotConcurrency caps how many detected-bot handlers may execute
	// concurrently after their delay, leaving CPU cores and hopper-db pool
	// connections available for interactive browser visitors.
	defaultBotConcurrency = 4
	// defaultBotMaxWaiting caps how many bot requests may sit in the slowdown
	// tarpit/queue at once. Excess requests beyond this cap are shed with 429
	// so a massive distributed flood cannot pile up unbounded goroutines.
	defaultBotMaxWaiting = 64
	// defaultAnonRateLimit is the aggregate sustained requests/sec admitted
	// across all unverified (no pass or sign-in cookie) browser-like visitors.
	// Well above normal human traffic; engages only during a distributed
	// residential-proxy flood that spoofs full browser headers, presenting the
	// solvable challenge to real humans while shedding the botnet.
	defaultAnonRateLimit = 25.0
	// maxRateLimitBuckets caps the per-IP bucket map so a distributed flood
	// across hundreds of thousands of IPs cannot grow memory without bound.
	maxRateLimitBuckets = 100_000
	// botQueueRetryAfterSec is the Retry-After sent when the bot wait queue is
	// full.
	botQueueRetryAfterSec = 5
	// floodLogInterval throttles warning logs during active distributed shedding.
	floodLogInterval = time.Minute
)

// rateLimiter is a per-client token-bucket limiter with optional bot slowdown
// and distributed-flood protection. Each client — keyed by the real client IP
// (see clientIP, which honors Cloudflare's CF-Connecting-IP) — draws from a
// bucket that starts full at burst tokens and refills at rate tokens/second.
//
// Detected bots (missing browser Accept/Fetch-Metadata/Accept-Language headers
// or bot User-Agents) are slowed down via a context-aware delay and bounded
// concurrency gate rather than hard-blocked, so legitimate automation still
// works without starving interactive users. An aggregate bucket for unverified
// browser-like visitors caps distributed residential-proxy floods that spoof
// full browser headers, offering the solvable challenge to real people.
//
// State is in-memory only: a restart resets every bucket, which is correct for
// overload protection. A background sweep evicts idle buckets and a hard cap
// bounds map size under distinct-IP floods.
type rateLimiter struct {
	buckets      map[string]*clientBucket
	botSlots     chan struct{}
	anonBucket   *clientBucket
	lastFloodLog time.Time

	rate           float64       // per-IP tokens replenished per second
	burst          float64       // per-IP bucket capacity
	ttl            time.Duration // idle per-IP buckets older than this are evicted
	botDelay       time.Duration // tarpit wait for detected bots before handling
	botMaxWaiting  int64         // max bots waiting in delay + concurrency queue
	anonRate       float64       // global tokens/sec for unverified browser-like traffic
	anonBurst      float64       // global burst for unverified browser-like traffic
	floodShedCount int64         // shed requests since last throttled flood warning
	botWaiting     atomic.Int64  // bots currently sleeping or awaiting a bot slot
	mu             sync.Mutex
}

type clientBucket struct {
	last   time.Time
	tokens float64
}

// newRateLimiter builds a per-IP limiter that admits up to limit requests per
// window as a sustained rate, with an initial burst of limit. A non-positive
// limit or window returns nil, which the middleware treats as "limiting
// disabled". Call configureBotControl to enable bot slowdown and aggregate
// flood protection on top of the per-IP limiter.
func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	if limit <= 0 || window <= 0 {
		return nil
	}
	return &rateLimiter{
		rate:    float64(limit) / window.Seconds(),
		burst:   float64(limit),
		ttl:     window,
		buckets: make(map[string]*clientBucket),
	}
}

// configureBotControl wires the bot tarpit (delay, concurrency cap, wait-queue
// cap) and the aggregate unverified-browser rate limit onto rl. Any parameter
// <= 0 disables that specific control.
func (rl *rateLimiter) configureBotControl(botDelay time.Duration, botConcurrency, botMaxWaiting int, anonRPS float64) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.botDelay = max(botDelay, 0)
	if botConcurrency > 0 {
		rl.botSlots = make(chan struct{}, botConcurrency)
	} else {
		rl.botSlots = nil
	}
	if botMaxWaiting > 0 {
		rl.botMaxWaiting = int64(botMaxWaiting)
	} else {
		rl.botMaxWaiting = defaultBotMaxWaiting
	}
	if anonRPS > 0 {
		rl.anonRate = anonRPS
		rl.anonBurst = anonRPS * 2
		rl.anonBucket = nil
	} else {
		rl.anonRate = 0
		rl.anonBurst = 0
		rl.anonBucket = nil
	}
}

// allow reports whether a request from key may proceed at time now. When it may
// not, it returns how long until the next token frees up, for the Retry-After
// header. now is passed in (not read from the clock here) so the policy is
// deterministically testable.
func (rl *rateLimiter) allow(key string, now time.Time) (ok bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b := rl.buckets[key]
	if b == nil {
		if len(rl.buckets) >= maxRateLimitBuckets {
			// Sweep expired buckets before giving up on tracking a new IP.
			for k, existing := range rl.buckets {
				if now.Sub(existing.last) > rl.ttl {
					delete(rl.buckets, k)
				}
			}
			if len(rl.buckets) >= maxRateLimitBuckets {
				// Map is genuinely saturated by distinct active IPs; let the
				// aggregate bot/anon controls handle the flood without growing
				// memory further.
				return true, 0
			}
		}
		// First request from this client: a full bucket, minus this request.
		rl.buckets[key] = &clientBucket{tokens: rl.burst - 1, last: now}
		return true, 0
	}
	// Lazily replenish based on time elapsed since the client's last request,
	// capped at burst. No background refill goroutine is needed.
	b.tokens = min(rl.burst, b.tokens+now.Sub(b.last).Seconds()*rl.rate)
	b.last = now
	if b.tokens < 1 {
		// Time to accrue the fraction of a token still owed.
		return false, time.Duration((1 - b.tokens) / rl.rate * float64(time.Second))
	}
	b.tokens--
	return true, 0
}

// allowAnon draws one token from the aggregate unverified-browser bucket.
// Returns (true, 0) when aggregate limiting is disabled.
func (rl *rateLimiter) allowAnon(now time.Time) (ok bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.anonRate <= 0 {
		return true, 0
	}
	if rl.anonBucket == nil {
		rl.anonBucket = &clientBucket{tokens: rl.anonBurst - 1, last: now}
		return true, 0
	}
	rl.anonBucket.tokens = min(rl.anonBurst, rl.anonBucket.tokens+now.Sub(rl.anonBucket.last).Seconds()*rl.anonRate)
	rl.anonBucket.last = now
	if rl.anonBucket.tokens < 1 {
		return false, time.Duration((1 - rl.anonBucket.tokens) / rl.anonRate * float64(time.Second))
	}
	rl.anonBucket.tokens--
	return true, 0
}

// noteFloodShed logs a rate-limited warning summarizing active distributed
// shedding so operators see bot waves without amplifying log volume.
func (rl *rateLimiter) noteFloodShed(reason string) {
	rl.mu.Lock()
	rl.floodShedCount++
	now := time.Now()
	if !rl.lastFloodLog.IsZero() && now.Sub(rl.lastFloodLog) < floodLogInterval {
		rl.mu.Unlock()
		return
	}
	shed := rl.floodShedCount
	rl.floodShedCount = 0
	rl.lastFloodLog = now
	activeIPs := len(rl.buckets)
	rl.mu.Unlock()

	logger.Warn("distributed traffic shedding active",
		"reason", reason,
		"shed_count", shed,
		"active_ips", activeIPs,
		"bot_waiting", rl.botWaiting.Load(),
	)
}

// botControlActive reports whether either the bot slowdown delay or the bot
// concurrency cap is enabled.
func (rl *rateLimiter) botControlActive() bool {
	return rl.botDelay > 0 || rl.botSlots != nil
}

// paceBot slows down a detected bot request (context-aware sleep + bounded
// concurrency slot) without killing patient scrapers. Returns a release func
// (which may be nil when concurrency capping is off) and true to proceed, or
// (nil, false) when the response has already been written (499 on disconnect
// or 429 on wait-queue overflow).
func (rl *rateLimiter) paceBot(w http.ResponseWriter, r *http.Request, reason string) (release func(), proceed bool) {
	ctx := r.Context()
	if rl.botMaxWaiting > 0 && rl.botWaiting.Add(1) > rl.botMaxWaiting {
		rl.botWaiting.Add(-1)
		recordBotThrottled(ctx, reason, "shed")
		recordRateLimitShed(ctx, "bot_queue")
		rl.noteFloodShed("bot_queue")
		retry := time.Duration(botQueueRetryAfterSec) * time.Second
		if wantsChallenge(r) {
			serveChallenge(w, r, retry, false)
			return nil, false
		}
		w.Header().Set("Retry-After", strconv.Itoa(botQueueRetryAfterSec))
		http.Error(w, "too many automated requests; see Retry-After", http.StatusTooManyRequests)
		return nil, false
	}

	waiting := true
	doneWaiting := func() {
		if waiting {
			waiting = false
			rl.botWaiting.Add(-1)
		}
	}
	defer doneWaiting()

	if rl.botDelay > 0 {
		timer := time.NewTimer(rl.botDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			recordBotThrottled(ctx, reason, "canceled")
			w.WriteHeader(statusClientClosedRequest)
			return nil, false
		}
	}

	if rl.botSlots != nil {
		select {
		case rl.botSlots <- struct{}{}:
			doneWaiting()
			recordBotThrottled(ctx, reason, "delayed")
			return func() { <-rl.botSlots }, true
		case <-ctx.Done():
			recordBotThrottled(ctx, reason, "canceled")
			w.WriteHeader(statusClientClosedRequest)
			return nil, false
		}
	}

	doneWaiting()
	recordBotThrottled(ctx, reason, "delayed")
	return nil, true
}

// limit is the rate-limiting and bot-pacing middleware. Requests over the
// configured per-IP rate get a 429 with Retry-After (or the solvable challenge
// for HTML navigations). Detected bots on GET/HEAD document paths are slowed
// down and concurrency-capped rather than blocked outright. Static assets,
// page chrome, solved-challenge visitors, and signed-in users bypass limiting.
// A nil receiver is a pass-through.
func (rl *rateLimiter) limit(next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verified visitors (solved challenge or signed-in) and exempt paths
		// (static assets, page chrome, health, and the challenge endpoint) are
		// never limited or slowed.
		if rateLimitExempt(r.URL.Path) || hasValidPass(r) || signedIn(r) != "" {
			next.ServeHTTP(w, r)
			return
		}
		now := time.Now()
		ip := clientIP(r)
		ok, retryAfter := rl.allow(ip, now)
		if !ok {
			recordRateLimitShed(r.Context(), "per_ip")
			shedRequest(w, r, ip, retryAfter)
			return
		}
		// Bot slowdown and distributed flood protection apply to HTML pages
		// and downloads only — never to /, Atom feeds, JSON API endpoints,
		// robots.txt (already rateLimitExempt), or sign-in / POST routes.
		if !botControlExempt(r) {
			if reason := botReason(r); reason != "" {
				if rl.botControlActive() {
					release, proceed := rl.paceBot(w, r, reason)
					if !proceed {
						return
					}
					if release != nil {
						defer release()
					}
				}
			} else if okAnon, retryAnon := rl.allowAnon(now); !okAnon {
				recordRateLimitShed(r.Context(), "anon_global")
				rl.noteFloodShed("anon_global")
				shedRequest(w, r, ip, retryAnon)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// botControlExempt reports whether r should bypass bot slowdown and aggregate
// flood controls (per-IP rate limiting still applies unless rateLimitExempt
// matched). Bot protection targets HTML pages and file downloads only:
//
//   - / (homepage): pre-cached and commonly probed by uptime monitors, which
//     would treat a 2s tarpit as downtime.
//   - *.atom: Atom feeds fetched by RSS/Atom readers with tight timeouts.
//   - *.json, /api/*, and content-negotiated /{sha256} without Accept: text/html:
//     machine-readable JSON API endpoints meant for scripts and CLI tools.
//   - /_/signin, /_/auth, and non-GET/HEAD requests: interactive flows and
//     JS POST actions that legitimately send non-navigate Fetch Metadata.
func botControlExempt(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	p := r.URL.Path
	if p == "/" || p == "/_/signin" || p == "/_/auth" {
		return true
	}
	if strings.HasSuffix(p, ".atom") || strings.HasSuffix(p, ".json") || strings.HasPrefix(p, "/api/") {
		return true
	}
	// Content-negotiated GET /{sha256}: non-HTML callers receive the JSON
	// lookup API (see handleSHA), while HTML callers receive the detail page.
	if len(p) == 65 && p[0] == '/' && validSHA256(strings.ToLower(p[1:])) && !acceptsHTML(r) {
		return true
	}
	return false
}

func shedRequest(w http.ResponseWriter, r *http.Request, ip string, retryAfter time.Duration) {
	// Over the rate. Browser navigations get the solvable challenge page
	// (which logs "challenge shown" itself); scripts and download bots get a
	// bare 429 + Retry-After they can honor — logged at Debug, since the
	// access log already records the 429 and a flood must not self-amplify.
	if wantsChallenge(r) {
		serveChallenge(w, r, retryAfter, false)
		return
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
	http.Error(w, "rate limit exceeded; see Retry-After", http.StatusTooManyRequests)
	logger.Debug("rate limited", "client_ip", ip, "path", r.URL.RequestURI())
}

// rateLimitExempt reports whether a path bypasses rate limiting. The budget is
// for document requests (HTML pages, feeds, downloads, mutations) — static
// assets and the cheap chrome a rendered page then fetches must not consume
// it, or three real page views burn the default burst of 10. Exempt:
//
//   - /static/ and /favicon.ico: the page's scripts, fonts, images, and icon.
//     favicon sits outside /static/ so it does not fall through to the
//     /{ecosystem} feed route (see handleFavicon).
//   - /_/stats: masthead counter poll, every 5m on the feed.
//   - /file/{sha}/members|rum|wait|events|status: JS hydrations of a page already
//     counted. Crawlers do not run JS, so these are not a scraper vector.
//   - /_/health, /_/metrik, /_/challenge: probes and the challenge form.
//   - /robots.txt, /.well-known/security.txt: a throttled crawler most needs
//     to read the rules.
func rateLimitExempt(path string) bool {
	switch path {
	case "/favicon.ico", "/robots.txt", "/.well-known/security.txt", "/_/health", "/_/metrik", "/_/challenge", "/_/stats":
		return true
	}
	if strings.HasPrefix(path, "/static/") {
		return true
	}
	if strings.HasPrefix(path, "/file/") {
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			switch path[i:] {
			case "/members", "/rum", "/wait", "/events", "/status":
				return true
			}
		}
	}
	return false
}

// sweepIdle evicts buckets untouched for a full ttl, bounding memory under a
// flood of distinct source IPs. A bucket idle that long has fully replenished,
// so dropping it is indistinguishable from keeping it: the next request from
// that client simply starts fresh. It runs until ctx is cancelled; ctx is passed
// from main per the project convention that libraries never create their own.
func (rl *rateLimiter) sweepIdle(ctx context.Context) {
	if rl == nil {
		return
	}
	ticker := time.NewTicker(rl.ttl)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			rl.mu.Lock()
			for key, b := range rl.buckets {
				if now.Sub(b.last) > rl.ttl {
					delete(rl.buckets, key)
				}
			}
			rl.mu.Unlock()
		}
	}
}
