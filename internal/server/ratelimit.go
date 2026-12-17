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

// maxBuckets bounds memory (one more for the overflow bucket).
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
		if len(l.buckets) >= maxBuckets {
			l.prune(now)
		}
		if len(l.buckets) >= maxBuckets {
			// Full of drained buckets: new keys share one overflow bucket.
			// Nobody's drained bucket is forgotten, and newcomers are
			// limited together rather than locked out. Filling the table
			// takes maxBuckets distinct addresses (IPv6 /64s) draining
			// buckets within a refill window; an attacker with that much
			// address space can flood the server anyway, so the tradeoff
			// favours never resetting a drained bucket and bounded memory
			// over fairness to newcomers during such a flood.
			key = overflowKey
			b = l.buckets[key]
		}
		if b == nil {
			b = &bucket{tokens: l.burst, last: now}
			l.buckets[key] = b
		}
	}
	b.tokens = l.refilled(b, now)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// overflowKey is the shared bucket of keys that arrive while the limiter
// is full. It can't collide with a real key (addresses and ids).
const overflowKey = "\x00overflow"

// prune drops buckets that have refilled: they would start full anyway, so
// forgetting them grants nothing.
func (l *limiter) prune(now time.Time) {
	for k, v := range l.buckets {
		if k != overflowKey && l.refilled(v, now) >= l.burst {
			delete(l.buckets, k)
		}
	}
}

// Limiter is a keyed token bucket for other packages (the UI's sign-in
// endpoints).
type Limiter struct{ l *limiter }

// NewLimiter allows burst events per key, refilling one per interval.
func NewLimiter(interval time.Duration, burst int) *Limiter {
	return &Limiter{newLimiter(interval, burst, time.Now)}
}

// Allow takes a token for key.
func (l *Limiter) Allow(key string) bool { return l.l.allow(key) }
