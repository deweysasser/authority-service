package program

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth/oidctest"
)

func TestLoginThroughBrowser(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	idp := oidctest.New(oidctest.User{Subject: "d", PreferredUsername: "dana", Groups: []string{"approvers"}})
	defer idp.Close()

	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	sc := &ServerCmd{Data: t.TempDir(), Listen: "127.0.0.1:0", ready: func(a string) { addrc <- a },
		OIDCIssuer: idp.URL, OIDCClientID: idp.ClientID, OIDCAutoApprove: []string{"groups=approvers"}, SessionTTL: time.Hour}
	done := make(chan error, 1)
	go func() { done <- sc.Run(ctx) }()
	defer func() { cancel(); <-done }()
	var base string
	select {
	case a := <-addrc:
		base = "http://" + a
	case err := <-done:
		t.Fatalf("server failed: %v", err)
	}

	// The "browser": signs in, confirms, and is sent to the CLI's loopback.
	browserErr := make(chan error, 1)
	browse := func(u string) error {
		go func() {
			jar, _ := cookiejar.New(nil)
			b := &http.Client{Jar: jar, Timeout: 10 * time.Second}
			resp, err := b.Get(u)
			if err != nil {
				browserErr <- err
				return
			}
			page, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(string(page))
			pu, _ := url.Parse(u)
			if csrf == nil {
				browserErr <- assert.AnError
				return
			}
			resp, err = b.PostForm(base+"/auth/cli", url.Values{"csrf": {csrf[1]},
				"challenge": {pu.Query().Get("challenge")}, "port": {pu.Query().Get("port")}})
			if err == nil {
				resp.Body.Close()
			}
			browserErr <- err
		}()
		return nil
	}
	lc := &LoginCmd{ServerURL: base, Timeout: 10 * time.Second, open: browse}
	require.NoError(t, lc.Run(context.Background()))
	require.NoError(t, <-browserErr)

	p, err := credentialsPath()
	require.NoError(t, err)
	fi, err := os.Stat(p)
	require.NoError(t, err)
	if runtime.GOOS != "windows" { // no Unix modes there
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
	assert.Equal(t, filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "approval", "credentials.json"), p)

	out := must(t, "inbox", "--server", base)
	assert.NotContains(t, out, "401")
}
