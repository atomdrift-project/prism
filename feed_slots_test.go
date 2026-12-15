package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// With every feed slot held, a feed query waits for one rather than taking a
// pool connection, and gives up when its context ends. The slots it did not
// get leave connections for lookups.
func TestCatalogFeedWaitsForSlot(t *testing.T) {
	for range feedConnSlots {
		feedSlots <- struct{}{}
	}
	defer func() {
		for range feedConnSlots {
			<-feedSlots
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := catalogFeed(ctx, nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("catalogFeed with no free slot = %v, want a deadline error", err)
	}
	if len(feedSlots) != feedConnSlots {
		t.Fatalf("slots held = %d, want %d: a feed that never ran released one", len(feedSlots), feedConnSlots)
	}
}

func TestFeedSlotsLeaveLookupConns(t *testing.T) {
	if feedConnSlots >= hopperPoolConns {
		t.Fatalf("feedConnSlots %d leaves no pool connection for lookups (pool %d)", feedConnSlots, hopperPoolConns)
	}
}
