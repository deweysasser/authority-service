// Package netguard is the HTTP client for callbacks and webhooks (spec
// §5.4): https only, no redirects, no proxies, and connections to
// non-public addresses refused at connect time (after DNS, so rebinding
// doesn't help).
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// ErrBlocked means the destination is not allowed.
var ErrBlocked = errors.New("destination not allowed")

// Config tunes the guard.
type Config struct {
	// Allow lists prefixes that may be reached even though they are not
	// public (--egress-allow-cidr, for internal receivers).
	Allow []netip.Prefix
	// AllowHTTP permits plain http (tests only).
	AllowHTTP bool
	Timeout   time.Duration
	// TLS overrides the TLS configuration (tests: trust a test CA).
	TLS *tls.Config
}

// blocked are the non-public ranges (beyond what netip's predicates cover).
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can reach IPv4 private space
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4 embeds IPv4
	netip.MustParsePrefix("fc00::/7"),
}

// Public reports whether addr is a public unicast address.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return false
	}
	if addr.Is4() && addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	for _, p := range blocked {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// neverAllowed are cloud metadata and link-local addresses no Allow entry
// opens: they hand out instance credentials.
var neverAllowed = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local, IMDS (AWS, GCP, Azure, ...)
	netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IMDS over IPv6
	netip.MustParsePrefix("fd20:ce::254/128"),   // GCP metadata over IPv6
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
}

func (c Config) allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range neverAllowed {
		if p.Contains(addr) {
			return false
		}
	}
	for _, p := range c.Allow {
		if p.Contains(addr) {
			return true
		}
	}
	return Public(addr)
}

// Client returns the guarded client.
func (c Config) Client() *http.Client {
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	d := &net.Dialer{Timeout: c.Timeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBlocked, err)
		}
		if !c.allowed(ap.Addr()) {
			return fmt.Errorf("%w: %s is not a public address", ErrBlocked, ap.Addr())
		}
		return nil
	}}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          20,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   c.Timeout,
		ResponseHeaderTimeout: c.Timeout,
		TLSClientConfig:       c.TLS,
	}
	return &http.Client{Transport: tr, Timeout: c.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// CheckURL validates a destination URL's form (scheme, no credentials).
// Addresses are checked at connect time.
func (c Config) CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	if u.Scheme != "https" && !(c.AllowHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("%w: https only", ErrBlocked)
	}
	if u.User != nil || u.Host == "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: URL must have a host and no credentials or fragment", ErrBlocked)
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !c.allowed(ip) {
		return nil, fmt.Errorf("%w: %s is not a public address", ErrBlocked, ip)
	}
	return u, nil
}

// Post sends body to raw with headers; any non-2xx (including a redirect)
// is an error.
func (c Config) Post(ctx context.Context, hc *http.Client, raw string, body []byte, headers map[string]string) error {
	u, err := c.CheckURL(raw)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytesReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "approval-service")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req) // #nosec G704 -- guarded: scheme, address and redirects checked
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = drain(resp)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
