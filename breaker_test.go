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
