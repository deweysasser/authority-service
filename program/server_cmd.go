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
	Data      string `default:"./data" env:"APPROVAL_DATA" help:"Data directory (holds the SQLite database)"`
	Listen    string `default:"127.0.0.1:8080" env:"APPROVAL_LISTEN" help:"Address to listen on"`
	PublicURL string `env:"APPROVAL_PUBLIC_URL" help:"Base URL used in request links (default http://<listen>)"`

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
	srv := server.New(server.Config{Store: st, PublicURL: public, Logger: log.Logger})
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	go srv.RunTimers(ctx)
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	log.Info().Str("listen", ln.Addr().String()).Str("public_url", public).Msg("server started")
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
	if err := hs.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	log.Info().Msg("server stopped")
	return nil
}
