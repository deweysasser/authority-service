package netguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublic(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "224.0.0.1",
		"255.255.255.255", "::"} {
		assert.False(t, Public(netip.MustParseAddr(a)), a)
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111"} {
		assert.True(t, Public(netip.MustParseAddr(a)), a)
	}
}

func TestGuard(t *testing.T) {
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	ctx := context.Background()

	strict := Config{AllowHTTP: true}
	err := strict.Post(ctx, strict.Client(), ts.URL+"/ok", []byte("{}"), nil)
	assert.ErrorIs(t, err, ErrBlocked, "loopback refused")

	_, err = Config{}.CheckURL(ts.URL)
	assert.ErrorIs(t, err, ErrBlocked, "http refused")
	_, err = Config{}.CheckURL("https://user:pw@example.com/")
	assert.ErrorIs(t, err, ErrBlocked, "credentials refused")

	// A hostname resolving to loopback is refused at connect time.
	port := ts.Listener.Addr().(interface{ String() string }).String()
	_, p, _ := cut(port)
	err = strict.Post(ctx, strict.Client(), "http://localhost:"+p+"/ok", []byte("{}"), nil)
	assert.ErrorIs(t, err, ErrBlocked)
	assert.Equal(t, 0, hits)

	open := Config{AllowHTTP: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	require.NoError(t, open.Post(ctx, open.Client(), ts.URL+"/ok", []byte("{}"), nil))
	err = open.Post(ctx, open.Client(), ts.URL+"/redirect", []byte("{}"), nil)
	assert.ErrorContains(t, err, "HTTP 302", "redirects are not followed")
	assert.Equal(t, 2, hits)
}

func cut(hostport string) (string, string, bool) {
	for i := len(hostport) - 1; i >= 0; i-- {
		if hostport[i] == ':' {
			return hostport[:i], hostport[i+1:], true
		}
	}
	return hostport, "", false
}
