package program

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deweysasser/approval-service/internal/auth"
	"github.com/deweysasser/approval-service/internal/obs"
	"github.com/deweysasser/approval-service/internal/server"
	"github.com/deweysasser/approval-service/internal/store"
	"github.com/deweysasser/approval-service/internal/ui"
)

// readSecret reads a secret file, trimming the trailing newline.
func readSecret(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// dbFile is the database's name inside --data.
const dbFile = "approval.db"

// openStore opens the database in dataDir, creating the directory private.
func openStore(ctx context.Context, dataDir string) (*store.Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	return store.Open(ctx, store.Config{Path: filepath.Join(dataDir, dbFile)})
}

// ServerCmd runs the server.
type ServerCmd struct {
	Data            string        `default:"./data" env:"APPROVAL_DATA" help:"Data directory (holds the SQLite database)"`
	Listen          string        `default:"127.0.0.1:8080" env:"APPROVAL_LISTEN" help:"Address to listen on"`
	MetricsListen   string        `env:"APPROVAL_METRICS_LISTEN" help:"Separate address for /metrics (e.g. 127.0.0.1:9090); empty disables"`
	PublicURL       string        `env:"APPROVAL_PUBLIC_URL" help:"Base URL used in request links (default http://<listen>)"`
	VoteMaxAuthAge  time.Duration `default:"12h" env:"APPROVAL_VOTE_MAX_AUTH_AGE" help:"Oldest sign-in a human may vote under (0 disables)"`
	PendingActorTTL time.Duration `default:"336h" help:"Prune actors left pending this long"`
	AutoCloseAfter  time.Duration `default:"720h" help:"Close resolved requests this long after their last revision"`
	TrustProxy      bool          `env:"APPROVAL_TRUST_PROXY" help:"Behind exactly one reverse proxy: use the address it appends to X-Forwarded-For"`

	OIDCIssuer           string        `name:"oidc-issuer" env:"APPROVAL_OIDC_ISSUER" help:"OpenID Connect issuer URL for web sign-in"`
	OIDCClientID         string        `name:"oidc-client-id" env:"APPROVAL_OIDC_CLIENT_ID" help:"OIDC client id"`
	OIDCClientSecretFile string        `name:"oidc-client-secret-file" env:"APPROVAL_OIDC_CLIENT_SECRET_FILE" help:"File holding the OIDC client secret"`
	OIDCAutoApprove      []string      `name:"oidc-auto-approve" env:"APPROVAL_OIDC_AUTO_APPROVE" help:"claim=value rules that make new humans active at first sign-in (e.g. groups=approvers)"`
	OIDCACRValues        string        `name:"oidc-acr-values" env:"APPROVAL_OIDC_ACR_VALUES" help:"acr_values to request on step-up sign-ins"`
	BootstrapAdmin       string        `env:"APPROVAL_BOOTSTRAP_ADMIN" help:"Verified email or subject that becomes admin at first sign-in while no admin exists"`
	SessionTTL           time.Duration `default:"12h" env:"APPROVAL_SESSION_TTL" help:"Browser session lifetime"`

	ready func(addr string) // test hook: called with the bound address
}

// Run starts the server and blocks until SIGINT/SIGTERM or ctx ends.
func (c *ServerCmd) Run(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, c.Data)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	public := c.PublicURL
	if public == "" {
		public = "http://" + ln.Addr().String()
	}
	metrics := obs.New(st)
	srv := server.New(server.Config{Store: st, PublicURL: public, Logger: log.Logger, Metrics: metrics,
		MaxAuthAge: c.VoteMaxAuthAge, PendingActorTTL: c.PendingActorTTL, AutoCloseAfter: c.AutoCloseAfter,
		TrustProxy: c.TrustProxy, Version: Version})
	uiCfg := ui.Config{SessionTTL: c.SessionTTL, AutoApprove: c.OIDCAutoApprove, BootstrapAdmin: c.BootstrapAdmin}
	if c.OIDCIssuer != "" {
		secret, err := readSecret(c.OIDCClientSecretFile)
		if err != nil {
			return fmt.Errorf("oidc client secret: %w", err)
		}
		uiCfg.OIDC, err = auth.NewOIDC(ctx, auth.OIDCConfig{Issuer: c.OIDCIssuer, ClientID: c.OIDCClientID,
			ClientSecret: secret, RedirectURL: strings.TrimRight(public, "/") + "/auth/callback", ACRValues: c.OIDCACRValues})
		if err != nil {
			return err
		}
	} else {
		log.Warn().Msg("no --oidc-issuer: web sign-in is disabled")
	}
	srv.Mount(ui.New(srv, uiCfg).Mount)
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	servers := []*http.Server{hs}
	errc := make(chan error, 2)
	if c.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Handler())
		ms := &http.Server{Addr: c.MetricsListen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, ms)
		go func() { errc <- ms.ListenAndServe() }()
	}

	go srv.RunTimers(ctx)
	go func() { errc <- hs.Serve(ln) }()
	log.Info().Str("listen", ln.Addr().String()).Str("public_url", public).Str("version", Version).Msg("server started")
	if c.ready != nil {
		c.ready(ln.Addr().String())
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), server.MaxWait+5*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	log.Info().Msg("server stopped")
	return nil
}
