package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig configures the relying party (spec §5.1).
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string // {public-url}/auth/callback
	ACRValues    string // optional acr_values for step-up
}

// OIDC is the relying party for one issuer.
type OIDC struct {
	cfg      OIDCConfig
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config

	healthMu  sync.Mutex
	checkedAt time.Time
	healthErr error
}

// discoveryCheckEvery bounds how often Healthy fetches discovery.
const discoveryCheckEvery = 5 * time.Minute

// Healthy reports whether the issuer's discovery document is reachable
// (for /readyz). It fetches at most every few minutes and caches the answer.
func (o *OIDC) Healthy(ctx context.Context) error {
	o.healthMu.Lock()
	defer o.healthMu.Unlock()
	if !o.checkedAt.IsZero() && time.Since(o.checkedAt) < discoveryCheckEvery {
		return o.healthErr
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	o.checkedAt, o.healthErr = time.Now(), err
	if err != nil {
		o.healthErr = fmt.Errorf("oidc discovery: %w", err)
	}
	return o.healthErr
}

// Identity is a validated sign-in.
type Identity struct {
	Issuer, Subject   string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	AuthTime          time.Time
	ACR               string
	Claims            json.RawMessage
	RawIDToken        string
}

// clockSkew tolerates IdP clock drift when checking auth_time.
const clockSkew = 2 * time.Minute

// NewOIDC discovers the issuer.
func NewOIDC(ctx context.Context, cfg OIDCConfig) (*OIDC, error) {
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	return &OIDC{
		cfg:      cfg,
		provider: p,
		verifier: p.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile"}},
	}, nil
}

// AuthURL is the authorization request: code flow with PKCE (S256), state
// and nonce. maxAge > 0 (or forceFresh) asks the IdP to re-authenticate:
// that is step-up.
func (o *OIDC) AuthURL(state, nonce, verifier string, maxAge time.Duration, forceFresh bool) string {
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)}
	switch {
	case forceFresh:
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	case maxAge > 0:
		opts = append(opts, oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(maxAge.Seconds()))))
	}
	if (forceFresh || maxAge > 0) && o.cfg.ACRValues != "" {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", o.cfg.ACRValues))
	}
	return o.oauth.AuthCodeURL(state, opts...)
}

// Exchange redeems the code and validates the ID token: signature,
// issuer, audience, expiry and nonce.
func (o *OIDC) Exchange(ctx context.Context, code, verifier, nonce string) (Identity, error) {
	tok, err := o.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("token exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return Identity{}, errors.New("no id_token in token response")
	}
	return o.Verify(ctx, raw, nonce)
}

// Verify validates a raw ID token and its nonce (also used to check vote
// evidence, spec §9.6).
func (o *OIDC) Verify(ctx context.Context, raw, nonce string) (Identity, error) {
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("id token: %w", err)
	}
	if nonce == "" || !Equal(idt.Nonce, nonce) {
		return Identity{}, errors.New("id token: nonce mismatch")
	}
	var c struct {
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		AuthTime          int64  `json:"auth_time"`
		ACR               string `json:"acr"`
	}
	if err := idt.Claims(&c); err != nil {
		return Identity{}, err
	}
	var all json.RawMessage
	if err := idt.Claims(&all); err != nil {
		return Identity{}, err
	}
	// Without auth_time the sign-in time is unknown (not iat: a token can
	// be minted from an old IdP session), so step-up checks fail closed.
	id := Identity{Issuer: idt.Issuer, Subject: idt.Subject, Email: c.Email, Name: c.Name,
		PreferredUsername: c.PreferredUsername, ACR: c.ACR, Claims: all, RawIDToken: raw}
	switch v := c.EmailVerified.(type) {
	case bool:
		id.EmailVerified = v
	case string:
		id.EmailVerified = v == "true"
	}
	if c.AuthTime > 0 {
		id.AuthTime = time.Unix(c.AuthTime, 0)
	}
	return id, nil
}

// FreshEnough reports whether the sign-in happened within maxAge of now
// (allowing clock skew): the check after a step-up round trip, since an
// IdP may ignore max_age.
func (id Identity) FreshEnough(now time.Time, maxAge time.Duration) bool {
	if id.AuthTime.IsZero() {
		return false
	}
	return now.Sub(id.AuthTime) <= maxAge+clockSkew
}
