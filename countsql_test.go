package main

import "testing"

func TestHashStatsReadsReplicatedSnapshot(t *testing.T) {
	writer := newTestStore(t)
	old := hashStatsLatest.Swap(nil)
	t.Cleanup(func() { hashStatsLatest.Store(old) })
	if err := writer.KVSet(t.Context(), "known_hash_count", `{"total":1234,"as_of":1760000000000}`); err != nil {
		t.Fatal(err)
	}
	refreshHashStats(t.Context())
	count, ok := displayedIndexStats()
	if !ok || count.Total != 1234 || count.GeneratedAt.UnixMilli() != 1760000000000 {
		t.Fatalf("SQL hash count = %+v, %v", count, ok)
	}
}
