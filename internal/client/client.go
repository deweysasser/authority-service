// Package client is a small HTTP client for the approval API, used by the
// CLI and by tests.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
)

// Error is an API problem response.
type Error struct {
	Status int    `json:"status"`
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s (%d): %s", e.Type, e.Status, e.Detail)
	}
	return fmt.Sprintf("%s (%d)", e.Type, e.Status)
}

// Client talks to one server with one token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// New returns a client. Long-polls need a generous HTTP timeout.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token,
		HTTP: &http.Client{Timeout: server.MaxWait + 30*time.Second}}
}

// Doc is a request document.
type Doc = server.RequestDoc

func (c *Client) do(ctx context.Context, method, path string, hdr http.Header, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req) // #nosec G704 -- the base URL is the operator-configured server
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		e := &Error{Status: resp.StatusCode}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(e); err != nil || e.Type == "" {
			e.Type = http.StatusText(resp.StatusCode)
		}
		return e
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// CreateRequest posts a new request.
func (c *Client) CreateRequest(ctx context.Context, nr store.NewRequest, idemKey string) (Doc, error) {
	var d Doc
	hdr := http.Header{}
	if idemKey != "" {
		hdr.Set("Idempotency-Key", idemKey)
	}
	err := c.do(ctx, "POST", "/requests", hdr, nr, &d)
	return d, err
}

// Get returns a request. With wait > 0 it long-polls until the revision
// exceeds after or the request reaches a terminal state.
func (c *Client) Get(ctx context.Context, id string, wait time.Duration, after int) (Doc, error) {
	q := url.Values{}
	if wait > 0 {
		q.Set("wait", wait.String())
		q.Set("after_revision", strconv.Itoa(after))
	}
	var d Doc
	path := "/request/" + url.PathEscape(id)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	err := c.do(ctx, "GET", path, nil, nil, &d)
	return d, err
}

// Vote casts or changes the caller's vote.
func (c *Client) Vote(ctx context.Context, id string, body server.VoteBody) (Doc, error) {
	var d Doc
	err := c.do(ctx, "POST", "/request/"+url.PathEscape(id)+"/vote", nil, body, &d)
	return d, err
}

// Withdraw withdraws a pending request.
func (c *Client) Withdraw(ctx context.Context, id, note string) (Doc, error) {
	var d Doc
	err := c.do(ctx, "POST", "/request/"+url.PathEscape(id)+"/withdraw", nil, map[string]any{"note": note}, &d)
	return d, err
}

// Close closes a resolved request.
func (c *Client) Close(ctx context.Context, id string, actedOn *int, note string) (Doc, error) {
	var d Doc
	body := map[string]any{"note": note}
	if actedOn != nil {
		body["acted_on"] = *actedOn
	}
	err := c.do(ctx, "POST", "/request/"+url.PathEscape(id)+"/close", nil, body, &d)
	return d, err
}

// Me returns the caller's identity.
type Me struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	State string `json:"state"`
}

// Me returns who the token belongs to.
func (c *Client) Me(ctx context.Context) (Me, error) {
	var m Me
	err := c.do(ctx, "GET", "/me", nil, nil, &m)
	return m, err
}

// Inbox returns pending requests waiting on the caller's vote.
func (c *Client) Inbox(ctx context.Context, wait time.Duration) ([]Doc, error) {
	var out struct {
		Requests []Doc `json:"requests"`
	}
	path := "/me/inbox"
	if wait > 0 {
		path += "?wait=" + url.QueryEscape(wait.String())
	}
	err := c.do(ctx, "GET", path, nil, nil, &out)
	return out.Requests, err
}

// Do calls any endpoint: body is JSON-encoded if non-nil, the response is
// decoded into out if non-nil.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	return c.do(ctx, method, path, nil, body, out)
}

// All pages through a cursor-paginated list endpoint to the end, calling
// page for each response body.
func (c *Client) All(ctx context.Context, path string, page func(json.RawMessage) error) error {
	cursor := ""
	for {
		p := path
		if cursor != "" {
			sep := "?"
			if strings.Contains(p, "?") {
				sep = "&"
			}
			p += sep + "cursor=" + url.QueryEscape(cursor)
		}
		var raw json.RawMessage
		if err := c.do(ctx, "GET", p, nil, nil, &raw); err != nil {
			return err
		}
		if err := page(raw); err != nil {
			return err
		}
		var next struct {
			Next string `json:"next_cursor"`
		}
		_ = json.Unmarshal(raw, &next)
		if next.Next == "" {
			return nil
		}
		if next.Next == cursor {
			// A server repeating its cursor would loop forever; stopping
			// quietly would hand back a partial list as if complete.
			return fmt.Errorf("GET %s: the server repeated cursor %q", path, cursor)
		}
		cursor = next.Next
	}
}
