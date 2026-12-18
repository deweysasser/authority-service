package program

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/netguard"
	"github.com/deweysasser/authority-service/internal/notify"
	"github.com/deweysasser/authority-service/internal/obs"
	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/server"
	"github.com/deweysasser/authority-service/internal/store"
	"github.com/deweysasser/authority-service/internal/ui"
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
	Data              string        `default:"./data" env:"APPROVAL_DATA" help:"Data directory (holds the SQLite database)"`
	Listen            string        `default:"127.0.0.1:8080" env:"APPROVAL_LISTEN" help:"Address to listen on"`
	MetricsListen     string        `env:"APPROVAL_METRICS_LISTEN" help:"Separate address for /metrics (e.g. 127.0.0.1:9090); empty disables"`
	PublicURL         string        `env:"APPROVAL_PUBLIC_URL" help:"Base URL used in request links (default http://<listen>)"`
	VoteMaxAuthAge    time.Duration `default:"12h" env:"APPROVAL_VOTE_MAX_AUTH_AGE" help:"Oldest sign-in a human may vote under (0 disables)"`
	PendingActorTTL   time.Duration `default:"336h" env:"APPROVAL_PENDING_ACTOR_TTL" help:"Prune actors left pending this long"`
	AutoCloseAfter    time.Duration `default:"720h" env:"APPROVAL_AUTO_CLOSE_AFTER" help:"Close resolved requests this long after their last revision"`
	ResolvedRetention time.Duration `default:"8760h" env:"APPROVAL_RESOLVED_RETENTION" help:"Delete finished requests' bodies (justification, question, context, notes, evidence) after this long; results and audit stay"`
	GrantRetryLimit   time.Duration `default:"15m" env:"APPROVAL_GRANT_RETRY_LIMIT" help:"Grant and update tasks give up after this long (the grant fails)"`
	RevokeAlertAfter  time.Duration `default:"5m" env:"APPROVAL_REVOKE_ALERT_AFTER" help:"A revoke still not done after this long is revoke_failed (alerts); it keeps retrying"`
	RequireTLS        bool          `env:"APPROVAL_REQUIRE_TLS" help:"Refuse to start unless the public URL is https"`
	TrustProxy        bool          `env:"APPROVAL_TRUST_PROXY" help:"Behind exactly one reverse proxy: use the address it appends to X-Forwarded-For"`

	OIDCIssuer           string        `name:"oidc-issuer" env:"APPROVAL_OIDC_ISSUER" help:"OpenID Connect issuer URL for web sign-in"`
	OIDCClientID         string        `name:"oidc-client-id" env:"APPROVAL_OIDC_CLIENT_ID" help:"OIDC client id"`
	OIDCClientSecretFile string        `name:"oidc-client-secret-file" env:"APPROVAL_OIDC_CLIENT_SECRET_FILE" help:"File holding the OIDC client secret"`
	OIDCAutoApprove      []string      `name:"oidc-auto-approve" env:"APPROVAL_OIDC_AUTO_APPROVE" help:"claim=value rules that make new humans active at first sign-in (e.g. groups=approvers)"`
	OIDCACRValues        string        `name:"oidc-acr-values" env:"APPROVAL_OIDC_ACR_VALUES" help:"acr_values to request on step-up sign-ins"`
	BootstrapAdmin       string        `env:"APPROVAL_BOOTSTRAP_ADMIN" help:"Verified email or subject that becomes admin at first sign-in while no admin exists"`
	SessionTTL           time.Duration `default:"12h" env:"APPROVAL_SESSION_TTL" help:"Browser session lifetime"`

	SecretKeyFile         string   `env:"APPROVAL_SECRET_KEY_FILE" help:"32-byte key (raw, hex or base64) sealing callback and webhook secrets and artifacts"`
	SMTPURL               string   `name:"smtp-url" env:"APPROVAL_SMTP_URL" help:"SMTP server for email: smtps://user:pass@host:465 or smtp://host:587 (STARTTLS)"`
	SMTPFrom              string   `name:"smtp-from" env:"APPROVAL_SMTP_FROM" help:"From address of notification email"`
	SignalRPC             string   `name:"signal-rpc" env:"APPROVAL_SIGNAL_RPC" help:"signal-cli JSON-RPC HTTP endpoint (e.g. http://signal-cli:8080/api/v1/rpc)"`
	SignalAccount         string   `name:"signal-account" env:"APPROVAL_SIGNAL_ACCOUNT" help:"signal-cli account number to send from"`
	EgressAllowCIDR       []string `name:"egress-allow-cidr" env:"APPROVAL_EGRESS_ALLOW_CIDR" help:"Non-public ranges callbacks and webhooks may reach (internal receivers)"`
	AllowPrivateCallbacks bool     `env:"APPROVAL_ALLOW_PRIVATE_CALLBACKS" help:"Let callbacks and webhooks reach private ranges (10/8, 172.16/12, 192.168/16, fc00::/7); loopback, link-local and cloud metadata (IPv4 and IPv6) stay blocked"`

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
	defer func() { _ = ln.Close() }() // every early return; harmless after Serve
	public := c.PublicURL
	if public == "" {
		public = "http://" + ln.Addr().String()
	}
	if c.RequireTLS && !strings.HasPrefix(public, "https://") {
		return fmt.Errorf("--require-tls: the public URL %q is not https", public)
	}
	st.SetGrantPolicy(store.GrantPolicy{RetryLimit: c.GrantRetryLimit, RevokeAlert: c.RevokeAlertAfter})
	if c.SecretKeyFile != "" {
		k, err := seal.Load(c.SecretKeyFile)
		if err != nil {
			return fmt.Errorf("secret key: %w", err)
		}
		st.SetSealer(k)
	} else {
		log.Warn().Msg("no --secret-key-file: callbacks, webhooks and unsubscribe links are disabled")
	}
	guard := netguard.Config{}
	for _, cidr := range c.EgressAllowCIDR {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("--egress-allow-cidr: %w", err)
		}
		guard.Allow = append(guard.Allow, p)
	}
	if c.AllowPrivateCallbacks {
		for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
			guard.Allow = append(guard.Allow, netip.MustParsePrefix(cidr))
		}
	}
	var oidcRef atomic.Pointer[auth.OIDC]
	st.AddStats(oidcUp(&oidcRef))
	metrics := obs.New(st)
	srv := server.New(server.Config{Store: st, PublicURL: public, Logger: log.Logger, Metrics: metrics,
		MaxAuthAge: c.VoteMaxAuthAge, PendingActorTTL: c.PendingActorTTL, AutoCloseAfter: c.AutoCloseAfter,
		ResolvedRetention: c.ResolvedRetention, TrustProxy: c.TrustProxy, Version: Version, Guard: guard})
	ncfg := notify.Config{Store: st, PublicURL: public, Guard: guard, Metrics: metrics, Logger: log.Logger,
		Doc: func(ctx context.Context, id string) (any, error) {
			r, err := st.Request(ctx, id)
			if err != nil {
				return nil, err
			}
			return srv.Doc(ctx, r), nil
		}}
	if c.SMTPURL != "" {
		if c.SMTPFrom == "" {
			return errors.New("--smtp-from is required with --smtp-url")
		}
		ncfg.Email = &notify.Email{URL: c.SMTPURL, From: c.SMTPFrom, Unsubscribe: srv.UnsubscribeURL}
	}
	if c.SignalRPC != "" {
		ncfg.Signal = &notify.Signal{RPC: c.SignalRPC, Account: c.SignalAccount}
	}
	dispatcher := notify.New(ncfg)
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
		oidcRef.Store(uiCfg.OIDC)
	} else {
		log.Warn().Msg("no --oidc-issuer: web sign-in is disabled")
	}
	srv.Mount(ui.New(srv, uiCfg).Mount)
	// No WriteTimeout: long polls hold responses open (each bounds itself).
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}

	servers := []*http.Server{hs}
	errc := make(chan error, 2)
	if c.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Handler())
		ms := &http.Server{Addr: c.MetricsListen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, ms)
		go func() { errc <- ms.ListenAndServe() }()
	}

	// The loops finish their transaction before the store closes.
	var loops sync.WaitGroup
	defer loops.Wait() // runs after cancelLoops (defers are LIFO)
	// The loops outlive the signal: they stop after HTTP has drained.
	loopCtx, cancelLoops := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelLoops()
	loops.Add(2)
	go func() { defer loops.Done(); srv.RunTimers(loopCtx) }()
	go func() { defer loops.Done(); dispatcher.Run(loopCtx) }()
	go func() { errc <- hs.Serve(ln) }()
	log.Info().Str("listen", ln.Addr().String()).Str("public_url", public).Str("version", Version).Msg("server started")
	if c.ready != nil {
		c.ready(ln.Addr().String())
	}

	var errs []error
	select {
	case err := <-errc: // a listener failed: still shut the rest down
		errs = append(errs, err)
	case <-ctx.Done():
	}
	stop() // a second Ctrl-C now ends the process
	shutdown, cancel := context.WithTimeout(context.Background(), server.MaxWait+5*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	log.Info().Msg("server stopped")
	return errors.Join(errs...)
}

// oidcUp reports approval_oidc_discovery_up: 1 while the IdP's discovery
// document is reachable (checked at most every few minutes). It is a
// metric, not part of /readyz: an IdP outage must not take the executor
// endpoints (and with them revokes) out of rotation.
func oidcUp(o *atomic.Pointer[auth.OIDC]) func(context.Context, store.Querier, *store.Stats) error {
	return func(ctx context.Context, _ store.Querier, st *store.Stats) error {
		p := o.Load()
		if p == nil {
			return nil
		}
		up := 0.0
		if p.Healthy(ctx) == nil {
			up = 1
		}
		st.Extra["approval_oidc_discovery_up"] = up
		return nil
	}
}
