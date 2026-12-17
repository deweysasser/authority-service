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
	b.tokens = min(l.burst, b.tokens+float64(now.Sub(b.last))/float64(l.interval))
	b.last = now
	if len(l.buckets) > 10000 { // bound memory: drop full buckets
		for k, v := range l.buckets {
			if v.tokens >= l.burst && k != key {
				delete(l.buckets, k)
			}
		}
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
