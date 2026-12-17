package server

import (
	"sync"
	"time"
)

// limiter is a keyed token bucket: burst tokens, refilled one per interval.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	burst    float64
	now      func() time.Time
	buckets  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

const maxBuckets = 10000

func (l *limiter) refilled(b *bucket, now time.Time) float64 {
	return min(l.burst, b.tokens+float64(now.Sub(b.last))/float64(l.interval))
}

func newLimiter(interval time.Duration, burst int, now func() time.Time) *limiter {
	return &limiter{interval: interval, burst: float64(burst), now: now, buckets: map[string]*bucket{}}
}

// allow takes a token for key, reporting whether one was available.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = l.refilled(b, now)
	b.last = now
	if len(l.buckets) > maxBuckets {
		// Bound memory: drop buckets that have refilled (they'd start full
		// anyway); if that isn't enough, start over. Forgetting buckets only
		// ever grants extra tokens, never fewer.
		for k, v := range l.buckets {
			if k != key && l.refilled(v, now) >= l.burst {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) > maxBuckets {
			l.buckets = map[string]*bucket{key: b}
		}
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
