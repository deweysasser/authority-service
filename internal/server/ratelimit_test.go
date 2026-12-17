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
		l.allow(fmt.Sprint(i))
	}
	assert.LessOrEqual(t, len(l.buckets), maxBuckets, "memory bounded")
	assert.False(t, l.allow("new"), "fails closed while every bucket is drained")
	assert.False(t, l.allow("a"), "existing drained buckets are not forgotten")
	now = now.Add(time.Minute)
	assert.True(t, l.allow("new"), "refilled buckets make room")
}

func TestClientIPUsesProxyAppendedEntry(t *testing.T) {
	s := &Server{cfg: Config{TrustProxy: true}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Add("X-Forwarded-For", "6.6.6.6, 1.2.3.4")
	assert.Equal(t, "1.2.3.4", s.ClientIP(r), "the client-supplied left entry is ignored")
	s.cfg.TrustProxy = false
	assert.Equal(t, "10.0.0.1", s.ClientIP(r))
}
