package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultDownloadCacheGB is the default on-disk download cache budget (1 TB).
	// Override via --download-cache-gb / DOWNLOAD_CACHE_MAX_GB (0 disables).
	defaultDownloadCacheGB = 1000

	// downloadCacheLowWaterRatio is the fraction of maxBytes that an eviction
	// sweep trims down to, avoiding constant thrashing once the cache is full.
	downloadCacheLowWaterRatio = 90 // percent

	// downloadCacheTouchInterval throttles LRU mtime updates on hot files so
	// repeated downloads of the same sample do not spam utimes syscalls.
	downloadCacheTouchInterval = time.Hour

	// downloadCacheTmpMaxAge is how old an orphaned temp file in .tmp must be
	// before the background sweeper removes it.
	downloadCacheTmpMaxAge = time.Hour

	// downloadCacheFetchTimeout bounds a single background hopper-to-disk
	// transfer so a stalled upstream cannot wedge a singleflight key forever.
	downloadCacheFetchTimeout = 5 * time.Minute

	bytesPerGB = 1000 * 1000 * 1000
)

// downloadFetchError carries an upstream HTTP failure across singleflight
// waiters so every caller sees the exact status code and Retry-After hint.
type downloadFetchError struct {
	msg        string
	retryAfter string
	status     int
}

func (e *downloadFetchError) Error() string {
	return fmt.Sprintf("download fetch status %d: %s", e.status, e.msg)
}

type downloadFlight struct {
	done chan struct{}
	err  error
}

// fileDownloadCache is a content-addressed, LRU-evicted on-disk cache for raw
// sample downloads keyed by lowercase SHA-256 hex.
//
// Files are stored under a 2-level hex prefix (<dir>/<aa>/<bb>/<sha256>) so
// directory lookups stay O(1) even with millions of cached samples. Writes
// stream to <dir>/.tmp, verify the SHA-256 digest, and atomically rename into
// place. Concurrent misses for the same SHA coalesce onto a single upstream
// fetch. Eviction runs asynchronously in a single background goroutine using
// file mtime as the LRU clock, so there is no external index to corrupt.
type fileDownloadCache struct {
	log     *slog.Logger
	flights map[string]*downloadFlight
	evictCh chan struct{}
	cancel  context.CancelFunc
	bgCtx   context.Context //nolint:containedctx // lifecycle context for background sweeper and detached singleflight fetches
	dir     string
	tmpDir  string

	wg            sync.WaitGroup
	totalBytes    atomic.Int64
	maxBytes      int64
	lowWater      int64
	touchInterval time.Duration
	tmpMaxAge     time.Duration
	flightMu      sync.Mutex
}

// newFileDownloadCache initializes a download cache rooted at dir with the
// given byte budget. It creates the root and .tmp directories immediately and
// starts a background goroutine to reconcile existing disk usage and handle
// LRU eviction sweeps.
func newFileDownloadCache(dir string, maxBytes int64, log *slog.Logger) (*fileDownloadCache, error) {
	if maxBytes <= 0 {
		return nil, errors.New("download cache maxBytes must be positive")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	tmpDir := filepath.Join(dir, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil { //nolint:gosec // dir is operator-configured cache root
		return nil, fmt.Errorf("create download cache dir: %w", err)
	}
	bgCtx, cancel := context.WithCancel(context.Background())
	dc := &fileDownloadCache{
		dir:           dir,
		tmpDir:        tmpDir,
		maxBytes:      maxBytes,
		lowWater:      maxBytes * downloadCacheLowWaterRatio / 100,
		touchInterval: downloadCacheTouchInterval,
		tmpMaxAge:     downloadCacheTmpMaxAge,
		log:           log,
		flights:       make(map[string]*downloadFlight),
		evictCh:       make(chan struct{}, 1),
		bgCtx:         bgCtx,
		cancel:        cancel,
	}
	dc.wg.Add(1)
	go dc.evictLoop()
	return dc, nil
}

// Close stops the background sweeper and cancels any in-flight cache fills.
func (dc *fileDownloadCache) Close() {
	if dc == nil {
		return
	}
	dc.cancel()
	dc.wg.Wait()
}

// blobPath returns the 2-level sharded path for a validated lowercase SHA-256.
func (dc *fileDownloadCache) blobPath(sha string) string {
	return filepath.Join(dc.dir, sha[:2], sha[2:4], sha)
}

// has reports whether sha is currently present on disk.
func (dc *fileDownloadCache) has(sha string) bool {
	if dc == nil || !validSHA256(sha) {
		return false
	}
	_, err := os.Stat(dc.blobPath(sha))
	return err == nil
}

// open opens a cached sample for reading and refreshes its LRU timestamp
// (throttled to touchInterval). Returns (nil, nil, nil) on cache miss.
func (dc *fileDownloadCache) open(sha string) (*os.File, os.FileInfo, error) {
	if dc == nil || !validSHA256(sha) {
		return nil, nil, nil
	}
	p := dc.blobPath(sha)
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		if closeErr := f.Close(); closeErr != nil {
			dc.log.Debug("download cache close after stat error", "error", closeErr)
		}
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		if closeErr := f.Close(); closeErr != nil {
			dc.log.Debug("download cache close non-regular file", "error", closeErr)
		}
		return nil, nil, nil
	}
	if now := time.Now(); now.Sub(info.ModTime()) >= dc.touchInterval {
		// Best-effort LRU touch; a failure only makes eviction slightly less accurate.
		if err := os.Chtimes(p, now, now); err != nil {
			dc.log.Debug("download cache lru touch failed", "error", err)
		}
	}
	return f, info, nil
}

// remove deletes a cached sample from disk (e.g. after a takedown notice).
func (dc *fileDownloadCache) remove(sha string) {
	if dc == nil || !validSHA256(sha) {
		return
	}
	p := dc.blobPath(sha)
	info, err := os.Stat(p)
	if err != nil {
		return
	}
	if err := os.Remove(p); err == nil {
		dc.addBytes(-info.Size())
	}
}

// fetch ensures sha is present on disk, coalescing concurrent misses onto a
// single loader invocation, and opens the committed file for reading.
//
// The loader writes the raw sample bytes to dst. fetch verifies that the
// written bytes match sha before atomically committing the file into the cache.
// Callers waiting on an in-flight download return early if ctx is cancelled,
// without aborting the shared transfer for other waiters.
func (dc *fileDownloadCache) fetch(
	ctx context.Context,
	sha string,
	loader func(ctx context.Context, dst io.Writer) error,
) (*os.File, os.FileInfo, error) {
	if f, info, err := dc.open(sha); err != nil || f != nil {
		return f, info, err
	}

	dc.flightMu.Lock()
	if fl, ok := dc.flights[sha]; ok {
		dc.flightMu.Unlock()
		select {
		case <-fl.done:
			if fl.err != nil {
				return nil, nil, fl.err
			}
			return dc.open(sha)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	fl := &downloadFlight{done: make(chan struct{})}
	dc.flights[sha] = fl
	dc.flightMu.Unlock()

	go func() { //nolint:contextcheck // detached from caller ctx so cancelling one waiter does not abort the shared transfer
		fetchCtx, cancel := context.WithTimeout(dc.bgCtx, downloadCacheFetchTimeout)
		defer cancel()
		fl.err = dc.populate(fetchCtx, sha, loader)
		dc.flightMu.Lock()
		delete(dc.flights, sha)
		dc.flightMu.Unlock()
		close(fl.done)
	}()

	select {
	case <-fl.done:
		if fl.err != nil {
			return nil, nil, fl.err
		}
		return dc.open(sha)
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// populate streams loader's output into a temporary file, verifies its SHA-256
// digest, and atomically renames it into the cache.
func (dc *fileDownloadCache) populate(
	ctx context.Context,
	sha string,
	loader func(ctx context.Context, dst io.Writer) error,
) error {
	// Re-check after winning the flight slot in case a just-finished flight
	// committed the file before we acquired flightMu.
	if dc.has(sha) {
		return nil
	}

	tmp, err := os.CreateTemp(dc.tmpDir, sha+".*.tmp")
	if err != nil {
		return fmt.Errorf("create download cache temp file: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			if closeErr := tmp.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
				dc.log.Debug("download cache temp close failed", "error", closeErr)
			}
			if removeErr := os.Remove(tmpPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				dc.log.Debug("download cache temp remove failed", "error", removeErr)
			}
		}
	}()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmp, hasher)}
	if err := loader(ctx, cw); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close download cache temp file: %w", err)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != sha {
		dc.log.Warn("download cache sha256 mismatch; discarding",
			"expected_sha256", sha, "actual_sha256", gotSHA, "bytes", cw.n)
		return fmt.Errorf("download sha256 mismatch: got %s, want %s", gotSHA, sha)
	}

	dst := dc.blobPath(sha)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("create download cache shard dir: %w", err)
	}
	alreadyExisted := dc.has(sha)
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("commit download cache file: %w", err)
	}
	committed = true

	if !alreadyExisted {
		if dc.addBytes(cw.n) > dc.maxBytes {
			dc.triggerEvict()
		}
	}
	return nil
}

func (dc *fileDownloadCache) addBytes(delta int64) int64 {
	n := dc.totalBytes.Add(delta)
	if n < 0 {
		dc.totalBytes.Store(0)
		return 0
	}
	return n
}

func (dc *fileDownloadCache) triggerEvict() {
	select {
	case dc.evictCh <- struct{}{}:
	default:
	}
}

func (dc *fileDownloadCache) evictLoop() {
	defer dc.wg.Done()
	// Reconcile existing disk usage and clean stale .tmp files on startup.
	dc.sweep()
	for {
		select {
		case <-dc.bgCtx.Done():
			return
		case <-dc.evictCh:
			dc.sweep()
		}
	}
}

type cachedBlobEntry struct {
	path    string
	size    int64
	modTime int64
}

// sweep removes orphaned temporary files, recomputes total disk usage across
// the shard tree, and evicts oldest-mtime blobs down to lowWater when over
// maxBytes.
func (dc *fileDownloadCache) sweep() {
	dc.cleanStaleTemp()

	var entries []cachedBlobEntry
	var total int64

	l1Dirs, err := os.ReadDir(dc.dir)
	if err != nil {
		dc.log.Warn("download cache sweep: read root failed", "error", err)
		return
	}
	for _, d1 := range l1Dirs {
		if dc.bgCtx.Err() != nil {
			return
		}
		if !d1.IsDir() || len(d1.Name()) != 2 {
			continue
		}
		p1 := filepath.Join(dc.dir, d1.Name())
		l2Dirs, err := os.ReadDir(p1)
		if err != nil {
			continue
		}
		for _, d2 := range l2Dirs {
			if dc.bgCtx.Err() != nil {
				return
			}
			if !d2.IsDir() || len(d2.Name()) != 2 {
				continue
			}
			p2 := filepath.Join(p1, d2.Name())
			files, err := os.ReadDir(p2)
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() {
					continue
				}
				info, err := f.Info()
				if err != nil {
					continue
				}
				sz := info.Size()
				total += sz
				entries = append(entries, cachedBlobEntry{
					path:    filepath.Join(p2, f.Name()),
					size:    sz,
					modTime: info.ModTime().UnixNano(),
				})
			}
		}
	}

	if total <= dc.maxBytes {
		dc.totalBytes.Store(total)
		return
	}

	slices.SortFunc(entries, func(a, b cachedBlobEntry) int {
		if a.modTime < b.modTime {
			return -1
		}
		if a.modTime > b.modTime {
			return 1
		}
		return 0
	})

	var evicted int
	var freed int64
	for _, e := range entries {
		if total <= dc.lowWater || dc.bgCtx.Err() != nil {
			break
		}
		if err := os.Remove(e.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
		total -= e.size
		freed += e.size
		evicted++
	}

	dc.totalBytes.Store(max(total, 0))
	if evicted > 0 {
		dc.log.Info("download cache evicted oldest blobs",
			"evicted", evicted,
			"freed_bytes", freed,
			"remaining_bytes", max(total, 0),
			"max_bytes", dc.maxBytes,
		)
	}
}

func (dc *fileDownloadCache) cleanStaleTemp() {
	entries, err := os.ReadDir(dc.tmpDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-dc.tmpMaxAge)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(filepath.Join(dc.tmpDir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				dc.log.Debug("download cache stale temp remove failed", "error", err)
			}
		}
	}
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
