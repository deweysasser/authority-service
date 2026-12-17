package program

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// AuthorizedKeysCmd is run by sshd on a host as AuthorizedKeysCommand:
//
//	AuthorizedKeysCommand /usr/local/bin/approval authorized-keys --executor https://exec-a:7441 --host db-2 --token-file /etc/approval/akc.token %u
//	AuthorizedKeysCommandUser approval-akc
//
// It prints the account's currently approved keys. On any error it prints
// nothing (sshd then falls back to AuthorizedKeysFile) and exits non-zero.
type AuthorizedKeysCmd struct {
	Executor  string        `required:"" help:"Executor key server URL (command.listen)"`
	Host      string        `required:"" help:"This host's name in the instance's hosts"`
	TokenFile string        `required:"" type:"path" help:"Bearer token file (same as the executor's command.token_file)"`
	CAFile    string        `type:"path" help:"CA bundle for the executor's TLS certificate"`
	Timeout   time.Duration `default:"5s" help:"Give up after this long; sshd is waiting"`
	Account   string        `arg:"" help:"Account logging in (%u)"`
}

// Run implements authorized-keys.
func (c *AuthorizedKeysCmd) Run(ctx context.Context) error {
	tok, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return err
	}
	hc, err := httpClient(c.CAFile, c.Timeout)
	if err != nil {
		return err
	}
	u := strings.TrimRight(c.Executor, "/") + "/authorized-keys?" +
		url.Values{"host": {c.Host}, "account": {c.Account}}.Encode()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("executor: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	// Print only well-formed key lines: a confused or compromised
	// executor can't inject other sshd configuration.
	var out strings.Builder
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil || len(strings.TrimSpace(string(rest))) > 0 {
			return fmt.Errorf("executor sent a malformed key line")
		}
		out.WriteString(line + "\n")
	}
	_, err = io.WriteString(stdout, out.String())
	return err
}

// httpClient builds a client that trusts caFile (if set) and follows no
// redirects.
func httpClient(caFile string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- operator-supplied path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
