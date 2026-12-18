// Package oidctest is a minimal OIDC provider for tests: discovery, JWKS,
// an authorize endpoint that signs in a configurable user without a form,
// and a token endpoint that checks PKCE and returns a signed ID token.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// User is who the IdP signs in.
type User struct {
	Subject           string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	Groups            []string
}

// IdP is a test identity provider.
type IdP struct {
	*httptest.Server
	ClientID string

	mu       sync.Mutex
	key      *rsa.PrivateKey
	user     User
	now      func() time.Time
	authTime time.Time
	codes    map[string]grant
	// LastAuthorize holds the query of the last authorize request.
	LastAuthorize url.Values
	// IgnoreMaxAge makes the IdP keep the old auth_time even when max_age
	// asks for a fresh sign-in (a misbehaving IdP).
	IgnoreMaxAge bool
}

type grant struct {
	nonce, challenge, redirect string
	user                       User
	authTime                   time.Time
}

// New starts an IdP signing in user.
func New(user User) *IdP {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		panic(err)
	}
	idp := &IdP{ClientID: "approval-test", key: key, user: user, now: time.Now, codes: map[string]grant{}}
	idp.authTime = idp.now().Add(-time.Hour)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.discovery)
	mux.HandleFunc("/jwks", idp.jwks)
	mux.HandleFunc("/authorize", idp.authorize)
	mux.HandleFunc("/token", idp.token)
	idp.Server = httptest.NewServer(mux)
	return idp
}

// SetUser changes who signs in next.
func (i *IdP) SetUser(u User) { i.mu.Lock(); i.user = u; i.mu.Unlock() }

// SetAuthTime sets the time of the user's existing IdP session.
func (i *IdP) SetAuthTime(t time.Time) { i.mu.Lock(); i.authTime = t; i.mu.Unlock() }

// SetClock sets the IdP's clock.
func (i *IdP) SetClock(now func() time.Time) { i.mu.Lock(); i.now = now; i.mu.Unlock() }

func (i *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": i.URL, "authorization_endpoint": i.URL + "/authorize", "token_endpoint": i.URL + "/token",
		"jwks_uri": i.URL + "/jwks", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (i *IdP) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &i.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

func (i *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	i.LastAuthorize = q
	now := i.now()
	if !i.IgnoreMaxAge && (q.Get("max_age") != "" || q.Get("prompt") == "login") {
		max, _ := time.ParseDuration(q.Get("max_age") + "s")
		if q.Get("prompt") == "login" || now.Sub(i.authTime) > max {
			i.authTime = now
		}
	}
	code := randString()
	i.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
		redirect: q.Get("redirect_uri"), user: i.user, authTime: i.authTime}
	i.mu.Unlock()
	if q.Get("client_id") != i.ClientID || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, _ := url.Parse(q.Get("redirect_uri"))
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	i.mu.Lock()
	g, ok := i.codes[r.PostForm.Get("code")]
	delete(i.codes, r.PostForm.Get("code"))
	now := i.now()
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	claims := map[string]any{
		"iss": i.URL, "sub": g.user.Subject, "aud": i.ClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"nonce": g.nonce, "auth_time": g.authTime.Unix(), "email": g.user.Email, "email_verified": g.user.EmailVerified,
		"name": g.user.Name, "preferred_username": g.user.PreferredUsername,
	}
	if len(g.user.Groups) > 0 {
		claims["groups"] = g.user.Groups
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer",
		"expires_in": 3600, "id_token": i.Sign(claims)})
}

// Sign returns a compact JWS of claims with the IdP's key (for forging
// tests, sign with a different IdP).
func (i *IdP) Sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: i.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(claims)
	obj, err := signer.Sign(b)
	if err != nil {
		panic(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return s
}

func randString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
