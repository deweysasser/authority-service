package program

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/auth"
)

// credentials are CLI tokens from `approval login`, per server, in
// $XDG_CONFIG_HOME/approval/credentials.json (mode 0600).
type credentials struct {
	Servers map[string]credential `json:"servers"`
}

type credential struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func credentialsPath() (string, error) {
	// XDG_CONFIG_HOME wins on every platform (os.UserConfigDir honours it
	// only on Unix-likes other than macOS).
	dir := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(dir) {
		var err error
		if dir, err = os.UserConfigDir(); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "approval", "credentials.json"), nil
}

func loadCredentials() credentials {
	c := credentials{Servers: map[string]credential{}}
	p, err := credentialsPath()
	if err != nil {
		return c
	}
	b, err := os.ReadFile(p) // #nosec G304 -- our own config file
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	if c.Servers == nil {
		c.Servers = map[string]credential{}
	}
	return c
}

func saveCredential(server string, cr credential) (string, error) {
	p, err := credentialsPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	c := loadCredentials()
	c.Servers[normServer(server)] = cr
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

func normServer(s string) string { return strings.TrimRight(s, "/") }

// savedToken returns the stored, unexpired token for server.
func savedToken(server string) string {
	cr, ok := loadCredentials().Servers[normServer(server)]
	if !ok || (!cr.ExpiresAt.IsZero() && time.Now().After(cr.ExpiresAt)) {
		return ""
	}
	return cr.Token
}

// LoginCmd signs the CLI in through the browser (spec §11.1).
type LoginCmd struct {
	ServerURL string        `name:"server" env:"APPROVAL_SERVER" default:"http://127.0.0.1:8080" help:"Server base URL"`
	NoBrowser bool          `help:"Don't open a browser or listen locally; paste the code shown instead"`
	Timeout   time.Duration `default:"5m" help:"How long to wait for the browser"`

	open func(string) error // test hook
}

// Run performs the login.
func (c *LoginCmd) Run(ctx context.Context) error {
	verifier := auth.RandomString(48)
	q := url.Values{"challenge": {auth.S256(verifier)}}
	var code string
	if c.NoBrowser {
		fmt.Fprintf(stderr, "Open this URL in a browser, sign in, and paste the code:\n\n  %s/auth/cli?%s\n\nCode: ",
			normServer(c.ServerURL), q.Encode())
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return err
		}
		code = strings.TrimSpace(line)
	} else {
		var err error
		if code, err = c.viaLoopback(ctx, q); err != nil {
			return err
		}
	}
	tok, exp, err := redeem(ctx, c.ServerURL, code, verifier)
	if err != nil {
		return err
	}
	p, err := saveCredential(c.ServerURL, credential{Token: tok, ExpiresAt: exp})
	if err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Signed in; token saved to %s (expires %s).\n", p, exp.Local().Format("2006-01-02"))
	return nil
}

func (c *LoginCmd) viaLoopback(ctx context.Context, q url.Values) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	q.Set("port", fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	got := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if r.URL.Path != "/callback" || code == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>approval</title><p>%s</p>", html.EscapeString("Signed in. You can close this tab."))
		select {
		case got <- code:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	u := normServer(c.ServerURL) + "/auth/cli?" + q.Encode()
	open := c.open
	if open == nil {
		open = openBrowser
	}
	if err := open(u); err != nil {
		fmt.Fprintf(stderr, "Open this URL in a browser:\n\n  %s\n\n", u)
	} else {
		fmt.Fprintf(stderr, "Waiting for the browser (or open %s)...\n", u)
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	select {
	case code := <-got:
		return code, nil
	case <-ctx.Done():
		return "", errors.New("timed out waiting for the browser; try --no-browser")
	}
}

func redeem(ctx context.Context, server, code, verifier string) (string, time.Time, error) {
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, normServer(server)+"/auth/cli/token", bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- the server the user named
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
		Detail    string `json:"detail"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.Token == "" {
		if out.Detail == "" {
			out.Detail = resp.Status
		}
		return "", time.Time{}, fmt.Errorf("login failed: %s", out.Detail)
	}
	return out.Token, time.Now().Add(time.Duration(out.ExpiresIn) * time.Second), nil
}

func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u) // #nosec G204 -- our own URL
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u) // #nosec G204
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return errors.New("no display")
		}
		cmd = exec.Command("xdg-open", u) // #nosec G204
	}
	return cmd.Start()
}

// OpenCmd opens a request's approval page.
type OpenCmd struct {
	ServerURL string `name:"server" env:"APPROVAL_SERVER" default:"http://127.0.0.1:8080" help:"Server base URL"`
	ID        string `arg:"" help:"Request id"`
	Print     bool   `help:"Only print the URL"`
}

// Run opens or prints the URL.
func (c *OpenCmd) Run() error {
	u := normServer(c.ServerURL) + "/r/" + url.PathEscape(c.ID)
	if c.Print || openBrowser(u) != nil {
		fmt.Fprintln(stdout, u)
	}
	return nil
}
