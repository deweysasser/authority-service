package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(time.Second, 2, func() time.Time { return now })
	assert.True(t, l.allow("a"))
	assert.True(t, l.allow("a"))
	assert.False(t, l.allow("a"))
	now = now.Add(time.Second)
	assert.True(t, l.allow("a"))
	for i := range maxBuckets + 10 {
		now = now.Add(time.Microsecond)
		l.allow(fmt.Sprint(i))
	}
	assert.LessOrEqual(t, len(l.buckets), maxBuckets+1, "memory bounded")
	last := fmt.Sprint(maxBuckets - 2)
	assert.True(t, l.allow(last), "second token of a tracked key")
	assert.False(t, l.allow(last), "tracked drained buckets keep their state")
	// The 10 keys past the cap shared the overflow bucket (burst 2): drained.
	assert.False(t, l.allow("newcomer"), "overflow keys are limited together")
	now = now.Add(time.Minute)
	assert.True(t, l.allow("newcomer"), "refilled buckets make room again")
}

func TestClientIPUsesProxyAppendedEntry(t *testing.T) {
	s := &Server{cfg: Config{TrustProxy: true}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Add("X-Forwarded-For", "6.6.6.6, 1.2.3.4")
	assert.Equal(t, "1.2.3.4", s.ClientIP(r), "the client-supplied left entry is ignored")
	s.cfg.TrustProxy = false
	assert.Equal(t, "10.0.0.1", s.ClientIP(r))
	r.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:443"
	assert.Equal(t, "2001:db8:1:2::/64", s.ClientIP(r), "IPv6 grouped by /64")
}
