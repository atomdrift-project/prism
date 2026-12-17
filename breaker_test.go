package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDBFailedIgnoresQueryFaults(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		trips bool
	}{
		{"undefined table", &pgconn.PgError{Code: "42P01"}, false},
		{"permission denied", &pgconn.PgError{Code: "42501"}, false},
		{"invalid input", &pgconn.PgError{Code: "22P02"}, false},
		{"unique violation", &pgconn.PgError{Code: "23505"}, false},
		{"wrapped undefined table", fmt.Errorf("store: lookup: %w", &pgconn.PgError{Code: "42P01"}), false},
		{"statement timeout", &pgconn.PgError{Code: "57014"}, true},
		{"too many connections", &pgconn.PgError{Code: "53300"}, true},
		{"admin shutdown", &pgconn.PgError{Code: "57P01"}, true},
		{"malformed code", &pgconn.PgError{Code: "4"}, true},
		{"deadline", context.DeadlineExceeded, true},
		{"client canceled", context.Canceled, false},
		{"wrapped client canceled", fmt.Errorf("store: reports: %w", context.Canceled), false},
		{"plain error", errors.New("connection refused"), true},
	}
	saved := dbBreaker
	t.Cleanup(func() { dbBreaker = saved })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbBreaker = &breaker{name: "test", threshold: 1, cooldown: time.Minute}
			dbFailed(tt.err)
			if got := dbBreaker.currentState() == breakerOpen; got != tt.trips {
				t.Errorf("dbFailed(%v) opened breaker = %v, want %v", tt.err, got, tt.trips)
			}
		})
	}
}

// A half-open probe that hits a query fault must close the breaker: leaving it
// half-open would fail every later call with "recovery probe in flight".
func TestDBFailedQueryFaultClosesHalfOpen(t *testing.T) {
	saved := dbBreaker
	t.Cleanup(func() { dbBreaker = saved })
	dbBreaker = &breaker{name: "test", threshold: 1, cooldown: time.Nanosecond}
	dbBreaker.failure()
	time.Sleep(time.Millisecond)
	if err := dbBreaker.allow(); err != nil {
		t.Fatalf("allow after cooldown = %v, want probe admitted", err)
	}
	dbFailed(&pgconn.PgError{Code: "42P01"})
	if s := dbBreaker.currentState(); s != breakerClosed {
		t.Errorf("state after query-fault probe = %v, want closed", s)
	}
}

// A half-open probe whose caller disconnected (context.Canceled) must release
// the probe slot without counting a failure so the next caller probes
// immediately rather than wedging on "recovery probe in flight".
func TestDBFailedCanceledReleasesHalfOpenProbe(t *testing.T) {
	saved := dbBreaker
	t.Cleanup(func() { dbBreaker = saved })
	dbBreaker = &breaker{name: "test", threshold: 1, cooldown: time.Nanosecond}
	dbBreaker.failure()
	time.Sleep(time.Millisecond)
	if err := dbBreaker.allow(); err != nil {
		t.Fatalf("allow after cooldown = %v, want probe admitted", err)
	}
	dbFailed(fmt.Errorf("store: sample: %w", context.Canceled))
	if s := dbBreaker.currentState(); s != breakerOpen {
		t.Fatalf("state after canceled probe = %v, want open (released)", s)
	}
	if err := dbBreaker.allow(); err != nil {
		t.Fatalf("next caller after canceled probe = %v, want immediate probe", err)
	}
	dbBreaker.success()
	if s := dbBreaker.currentState(); s != breakerClosed {
		t.Errorf("state after recovery = %v, want closed", s)
	}
}

// allowBestEffort passes when closed, fast-fails when open (without claiming
// the half-open probe slot even past cooldown), and fast-fails when half-open.
func TestBreakerAllowBestEffort(t *testing.T) {
	b := &breaker{name: "test", threshold: 1, cooldown: time.Nanosecond}
	if err := b.allowBestEffort(); err != nil {
		t.Fatalf("closed allowBestEffort = %v, want nil", err)
	}
	b.failure()
	time.Sleep(time.Millisecond)
	if err := b.allowBestEffort(); !errors.Is(err, errBreakerOpen) {
		t.Fatalf("open allowBestEffort = %v, want errBreakerOpen", err)
	}
	if s := b.currentState(); s != breakerOpen {
		t.Fatalf("allowBestEffort changed state to %v, want open", s)
	}
	// Primary caller can still claim the probe immediately.
	if err := b.allow(); err != nil {
		t.Fatalf("primary allow after best-effort reject = %v, want nil", err)
	}
	if err := b.allowBestEffort(); !errors.Is(err, errBreakerOpen) {
		t.Fatalf("half-open allowBestEffort = %v, want errBreakerOpen", err)
	}
}
