package main

import (
	"fmt"
	"testing"
	"time"
)

// The sweep of FINDINGS L1. `allow` prunes a key's own timestamps on use and deletes the
// key when its window empties, so a key is only ever cleaned when that key is touched
// again - a spray of one-shot client addresses (IPv6 churn, rotating NAT) grows the map
// with every distinct key ever seen. `sweep`, called by the session reaper on the relay
// clock, is what bounds the map by the keys seen within one window instead. These tests
// pin what the sweep adds and, at the boundary, what it must not change: `allow` keeps a
// hit while `now.Sub(t) < window`, so a hit exactly one window old is stale for both.

func TestSweepDropsKeysWhoseWindowHasPassed(t *testing.T) {
	l := newRateLimiter(10, time.Minute)
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 50; i++ {
		l.allow(fmt.Sprintf("2001:db8::%d", i), base)
	}
	if got := len(l.hits); got != 50 {
		t.Fatalf("map holds %d keys after the spray, want 50", got)
	}

	// One second inside the window: every key can still change an allow decision.
	if dropped := l.sweep(base.Add(59 * time.Second)); dropped != 0 {
		t.Errorf("sweep dropped %d keys at window-1s, want 0", dropped)
	}
	if got := len(l.hits); got != 50 {
		t.Errorf("map holds %d keys at window-1s, want 50", got)
	}

	// Exactly one window later: `allow` would prune these timestamps on the next touch,
	// so the sweep drops them. The boundary is pinned here, not left to drift.
	if dropped := l.sweep(base.Add(time.Minute)); dropped != 50 {
		t.Errorf("sweep dropped %d keys at window, want 50", dropped)
	}
	if got := len(l.hits); got != 0 {
		t.Errorf("map holds %d keys after a full-window sweep, want 0", got)
	}
}

func TestSweepKeepsFreshKeysAndTheirBudget(t *testing.T) {
	l := newRateLimiter(2, time.Minute)
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sweepAt := base.Add(90 * time.Second)

	// "stale" was last touched 60 s before the sweep: its window has fully passed.
	// "fresh" was touched 30 s before the sweep: still inside its window.
	l.allow("stale", base)
	l.allow("fresh", base.Add(60*time.Second))

	if dropped := l.sweep(sweepAt); dropped != 1 {
		t.Fatalf("sweep dropped %d keys, want 1 (only the fully expired one)", dropped)
	}
	if _, ok := l.hits["stale"]; ok {
		t.Errorf("sweep kept the expired key")
	}

	// The fresh key kept its budget: one attempt was made, limit is 2, so the next two
	// attempts inside the window are allowed and the third is refused.
	if !l.allow("fresh", sweepAt) {
		t.Errorf("the fresh key lost its window across the sweep")
	}
	if l.allow("fresh", sweepAt) {
		t.Errorf("the fresh key got a third attempt within limit 2")
	}
	// The swept key starts clean: its old attempts are gone with it.
	if !l.allow("stale", sweepAt) {
		t.Errorf("the swept key did not start from a clean window")
	}
}

func TestSweepConcurrentWithAllow(t *testing.T) {
	// The reaper sweeps while requests are being allowed; the race detector is the point
	// of this test, the counts are its receipt. The limit is high enough that no attempt
	// is refused, so every allow leaves exactly one timestamp behind.
	l := newRateLimiter(1<<20, time.Minute)
	base := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			l.allow(fmt.Sprintf("client-%d", i%26), base.Add(time.Duration(i%70)*time.Second))
		}
	}()
	for i := 0; i < 50; i++ {
		l.sweep(base.Add(time.Duration(i) * time.Second))
	}
	<-done

	// Every hit is at most base+69 s; a sweep at base+200 s finds them all at least 131 s
	// old, past the window: whatever survived the concurrent sweeps, the map must empty.
	before := len(l.hits)
	if dropped := l.sweep(base.Add(200 * time.Second)); dropped != before || len(l.hits) != 0 {
		t.Errorf("final sweep dropped %d of %d keys, map holds %d", dropped, before, len(l.hits))
	}
}
