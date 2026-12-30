package main

import (
	"sync"
	"time"
)

// rateLimiter is a per-key sliding window (section 5.6). Timestamps are kept per
// key and pruned on use, so a key never holds more than `maxEntries` records.
type rateLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxEntries int
	hits       map[string][]time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		limit:      limit,
		window:     window,
		maxEntries: rateWindowEntries,
		hits:       make(map[string][]time.Time),
	}
}

// allow records an attempt at `now` and reports whether it is within the limit.
// A rejected attempt is still recorded, so a flooding client cannot lower another
// client's window by consuming the shared prune budget.
func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	prev := l.hits[key]
	kept := prev[:0]
	for _, t := range prev {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	allowed := len(kept) < l.limit
	if len(kept) < l.maxEntries {
		kept = append(kept, now)
	}
	if len(kept) == 0 {
		delete(l.hits, key)
	} else {
		l.hits[key] = kept
	}
	return allowed
}

// retryAfter reports whole seconds until the oldest recorded attempt leaves the
// window, for the Retry-After header on 429 responses.
func (l *rateLimiter) retryAfter(key string, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.hits[key]
	if len(prev) == 0 {
		return 1
	}
	oldest := prev[0]
	for _, t := range prev {
		if t.Before(oldest) {
			oldest = t
		}
	}
	d := l.window - now.Sub(oldest)
	if d < time.Second {
		return 1
	}
	return int(d.Seconds())
}

// sweep drops every key whose newest recorded attempt is at or beyond `now` minus the
// window, and reports how many keys went. A key in that state can no longer change an
// `allow` decision - `allow` prunes the same timestamps the moment the key is touched
// again - but until it is touched again it would sit in the map forever, so a spray of
// one-shot client addresses (IPv6 churn, rotating NAT) would grow the map with every
// distinct key ever seen. The session reaper calls this on the relay clock, which
// bounds the map by the keys seen within one window rather than by the relay's uptime.
// The newest timestamp is found by scan, not by reading the ends: the slice is kept in
// insertion order, and `now` comes from a wall clock that is not promised monotonic
// (retryAfter scans the same way for the same reason).
func (l *rateLimiter) sweep(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	dropped := 0
	for key, ts := range l.hits {
		newest := ts[0]
		for _, t := range ts[1:] {
			if t.After(newest) {
				newest = t
			}
		}
		if now.Sub(newest) >= l.window {
			delete(l.hits, key)
			dropped++
		}
	}
	return dropped
}
