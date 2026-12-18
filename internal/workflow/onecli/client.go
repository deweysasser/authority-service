package onecli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/workflow"
)

const (
	maxBody     = 4 << 20 // response bodies read at most
	maxErrBody  = 256     // response bytes kept in an error
	pageLimit   = 100
	maxPages    = 10000
	tokenPrefix = "oc_key_"
)

// client is a minimal OneCLI management API client. The token is read
// from its file on every request (so it can be rotated) and never logged
// or returned in an error.
type client struct {
	base      *url.URL
	tokenFile string
	http      *http.Client
}

func newClient(rawURL, tokenFile, caFile string, allowHTTP bool, timeout time.Duration) (*client, error) {
	if rawURL == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("url: %q is not an absolute URL", rawURL)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	default:
		return nil, fmt.Errorf("url: %q must be https (allow_http is for tests)", rawURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("url: must not carry credentials, a query or a fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if tokenFile == "" {
		return nil, errors.New("token_file is required")
	}
	c := &client{base: u, tokenFile: tokenFile}
	if _, err := c.token(); err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s: no certificates", caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	c.http = &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// Never follow a redirect: it could carry the bearer token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

func (c *client) token() (string, error) {
	st, err := os.Stat(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token_file %s is mode %04o: must not be group or world accessible", c.tokenFile, st.Mode().Perm())
	}
	b, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", fmt.Errorf("token_file %s: no token (expected one %s… key)", c.tokenFile, tokenPrefix)
	}
	return tok, nil
}

// apiError is a non-2xx response.
type apiError struct {
	Method, Path string
	Status       int
	Body         string // truncated, cleaned
}

func (e *apiError) Error() string {
	s := fmt.Sprintf("onecli %s %s: HTTP %d", e.Method, e.Path, e.Status)
	if e.Body != "" {
		s += ": " + e.Body
	}
	return s
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// do sends one request; out (if non-nil) receives a 2xx JSON body.
// path holds unescaped segments; each is escaped on its own.
func (c *client) do(ctx context.Context, method string, path []string, query url.Values, out any) (int, error) {
	tok, err := c.token()
	if err != nil {
		return 0, err
	}
	for _, seg := range path {
		// Ids are validated at their sources; refuse anything that could
		// change the path anyway.
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\%?#") {
			return 0, workflow.Permanentf("onecli: bad path segment %q", seg)
		}
	}
	u := c.base.JoinPath(path...)
	u.RawQuery = query.Encode()
	p := "/" + strings.Join(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error carries the URL (no credentials in it), never headers.
		return 0, fmt.Errorf("onecli %s %s: %w", method, p, errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("onecli %s %s: reading response: %w", method, p, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Never echo the token even if a server reflects it: redact before
		// truncating, so a cut can't leave part of it behind.
		b := strings.ReplaceAll(string(body), tok, "[redacted]")
		b = strings.TrimSpace(clean(b))
		if len(b) > maxErrBody {
			b = b[:maxErrBody] + "…"
		}
		return resp.StatusCode, &apiError{Method: method, Path: p, Status: resp.StatusCode, Body: b}
	}
	if out != nil {
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("onecli %s %s: bad response: %v", method, p, err)
		}
	}
	return resp.StatusCode, nil
}

func accessPath(session, service string) []string {
	return []string{"v2", "agent-sessions", session, "services", service}
}

// attach gives session access to service (PUT, idempotent). A refusal
// that retrying can't fix (ended or unknown session, bad request) is
// permanent.
func (c *client) attach(ctx context.Context, session, service string) error {
	status, err := c.do(ctx, http.MethodPut, accessPath(session, service), nil, nil)
	if err == nil {
		return nil
	}
	switch status {
	case http.StatusConflict:
		return workflow.Permanentf("OneCLI session %s has ended: %v", session, err)
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
		return workflow.Permanent(err)
	}
	return err
}

// detach removes session's access to service (DELETE). Already gone,
// including the whole session, is success.
func (c *client) detach(ctx context.Context, session, service string) error {
	status, err := c.do(ctx, http.MethodDelete, accessPath(session, service), nil, nil)
	if err != nil && status != http.StatusNotFound {
		return err
	}
	return nil
}

type sessionJSON struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Services []struct {
		ID string `json:"id"`
	} `json:"services"`
}

// sessionServices lists the service ids attached to a session; a session
// that doesn't exist has none.
func (c *client) sessionServices(ctx context.Context, session string) ([]string, error) {
	var s sessionJSON
	status, err := c.do(ctx, http.MethodGet, []string{"v2", "agent-sessions", session}, nil, &s)
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, svc := range s.Services {
		if svc.ID != "" {
			out = append(out, svc.ID)
		}
	}
	return out, nil
}

// sessionsWithService lists every session holding service, following
// nextCursor until it is null. A partial list is an error, never a
// result.
func (c *client) sessionsWithService(ctx context.Context, service string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	cursor := ""
	for range maxPages {
		q := url.Values{"limit": {fmt.Sprint(pageLimit)}, "service": {service}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page struct {
			Data       []sessionJSON `json:"data"`
			NextCursor *string       `json:"nextCursor"`
		}
		if _, err := c.do(ctx, http.MethodGet, []string{"v2", "agent-sessions"}, q, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Data {
			if s.ID != "" {
				out = append(out, s.ID)
			}
		}
		if page.NextCursor == nil || *page.NextCursor == "" {
			return out, nil
		}
		if seen[*page.NextCursor] {
			return nil, fmt.Errorf("onecli: listing sessions: cursor %q repeated", *page.NextCursor)
		}
		seen[*page.NextCursor] = true
		cursor = *page.NextCursor
	}
	return nil, fmt.Errorf("onecli: listing sessions: more than %d pages", maxPages)
}
