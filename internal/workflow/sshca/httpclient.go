package sshca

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
	maxRespBody = 1 << 20
	maxErrBody  = 256
)

// checkBaseURL requires an absolute https URL without credentials.
func checkBaseURL(field, raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%s: %q is not an absolute URL", field, raw)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%s: %q must be https", field, raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s: must not carry credentials, a query or a fragment", field)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// newHTTPClient is a client with a timeout, that never follows redirects
// (they could carry a token elsewhere), trusting caFile's roots if given.
func newHTTPClient(field, caFile string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s %s: no PEM certificates", field, caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// readSecretFile reads a one-line secret from a file that must not be
// group or world accessible. Errors never include the contents.
func readSecretFile(field, path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%s is required", field)
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s %s is mode %04o: must not be group or world accessible", field, path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, fmt.Errorf("%s %s is empty", field, path)
	}
	return b, nil
}

// httpError is a non-2xx response from an external CA.
type httpError struct {
	Who    string
	Status int
	Body   string // truncated, cleaned
}

func (e *httpError) Error() string {
	s := fmt.Sprintf("%s: HTTP %d", e.Who, e.Status)
	if e.Body != "" {
		s += ": " + e.Body
	}
	return s
}

// postJSON posts in as JSON and decodes a 2xx response into out. Statuses
// in permanent make the error permanent. secret, if non-empty, is
// redacted from any error body.
func postJSON(ctx context.Context, hc *http.Client, who, u string, hdr http.Header, in, out any, secret string, permanent ...int) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("%s: %w", who, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBody))
	if err != nil {
		return fmt.Errorf("%s: reading response: %w", who, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b := strings.TrimSpace(clean(string(rb)))
		if secret != "" {
			b = strings.ReplaceAll(b, secret, "[redacted]")
		}
		if len(b) > maxErrBody {
			b = b[:maxErrBody] + "…"
		}
		herr := &httpError{Who: who, Status: resp.StatusCode, Body: b}
		for _, p := range permanent {
			if p == resp.StatusCode {
				return workflow.Permanent(herr)
			}
		}
		return herr
	}
	if err := json.Unmarshal(rb, out); err != nil {
		return fmt.Errorf("%s: bad response: %v", who, err)
	}
	return nil
}
