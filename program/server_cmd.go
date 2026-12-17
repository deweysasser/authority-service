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
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/deweysasser/approval-service/internal/obs"
	"github.com/deweysasser/approval-service/internal/server"
	"github.com/deweysasser/approval-service/internal/store"
)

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
	TrustProxy      bool          `env:"APPROVAL_TRUST_PROXY" help:"Use X-Forwarded-For for per-address rate limits"`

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
