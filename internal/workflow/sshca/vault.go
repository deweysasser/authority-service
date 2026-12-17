package sshca

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// VaultConfig configures the "vault" backend: Vault's SSH secrets engine.
//
// The role should have allow_user_certificates, allow_user_key_ids (so
// the key id stays approval:<request>:<requester>), allowed_users covering
// the configured principals, allowed_extensions covering the permit-*
// flags in use, and no default_extensions: Vault applies the role's
// defaults when a request carries no extensions, and a certificate with
// extensions that weren't approved is refused.
type VaultConfig struct {
	URL       string `yaml:"url"`        // https://vault:8200
	TokenFile string `yaml:"token_file"` // Vault token; read on each request; not group/world readable
	Mount     string `yaml:"mount"`      // SSH secrets engine mount, e.g. ssh-client-signer
	Role      string `yaml:"role"`
	Namespace string `yaml:"namespace"` // optional X-Vault-Namespace (Vault Enterprise)
	CAFile    string `yaml:"ca_file"`   // optional PEM roots to trust instead of the system's
}

var (
	vaultMountRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	vaultRoleRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

type vaultBackend struct {
	cfg  VaultConfig
	url  string
	http *http.Client
}

func newVault(cfg *VaultConfig, timeout time.Duration) (*vaultBackend, error) {
	if cfg == nil {
		return nil, errors.New("backend vault needs a vault section")
	}
	u, err := checkBaseURL("vault.url", cfg.URL)
	if err != nil {
		return nil, err
	}
	if !vaultMountRE.MatchString(cfg.Mount) || strings.Contains(cfg.Mount, "..") {
		return nil, fmt.Errorf("vault.mount: bad mount %q", cfg.Mount)
	}
	if !vaultRoleRE.MatchString(cfg.Role) || cfg.Role == "." || cfg.Role == ".." {
		return nil, fmt.Errorf("vault.role: bad role %q", cfg.Role)
	}
	if strings.ContainsAny(cfg.Namespace, "\r\n\x00") {
		return nil, errors.New("vault.namespace: bad characters")
	}
	if _, err := readSecretFile("vault.token_file", cfg.TokenFile); err != nil {
		return nil, err
	}
	hc, err := newHTTPClient("vault.ca_file", cfg.CAFile, timeout)
	if err != nil {
		return nil, err
	}
	return &vaultBackend{cfg: *cfg, url: u.String() + "/v1/" + cfg.Mount + "/sign/" + cfg.Role, http: hc}, nil
}

func (b *vaultBackend) sign(ctx context.Context, req signRequest) (*ssh.Certificate, error) {
	tok, err := readSecretFile("vault.token_file", b.cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	// Vault computes valid_before as its now + ttl; floor so that rounding
	// never lengthens the certificate.
	ttl := int64(req.ValidBefore.Sub(req.Now) / time.Second)
	if ttl < 1 {
		return nil, errors.New("vault: valid_until is less than a second away")
	}
	body := map[string]any{
		"public_key":       string(ssh.MarshalAuthorizedKey(req.Key)),
		"valid_principals": strings.Join(req.Principals, ","),
		"cert_type":        "user",
		"key_id":           req.KeyID,
		"ttl":              fmt.Sprintf("%ds", ttl),
		"extensions":       nonNil(req.Extensions),
		"critical_options": nonNil(req.CriticalOptions),
	}
	hdr := http.Header{"X-Vault-Token": {string(tok)}}
	if b.cfg.Namespace != "" {
		hdr.Set("X-Vault-Namespace", b.cfg.Namespace)
	}
	var resp struct {
		Data struct {
			SerialNumber string `json:"serial_number"`
			SignedKey    string `json:"signed_key"`
		} `json:"data"`
	}
	// 400: Vault refused the request (principal or extension not allowed
	// by the role, ttl over max_ttl): retrying won't help.
	if err := postJSON(ctx, b.http, "vault sign", b.url, hdr, body, &resp, string(tok), http.StatusBadRequest); err != nil {
		return nil, err
	}
	return parseCertLine(resp.Data.SignedKey)
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// parseCertLine parses an authorized_keys-format certificate.
func parseCertLine(s string) (*ssh.Certificate, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(s)))
	if err != nil {
		return nil, fmt.Errorf("CA returned no parseable certificate: %v", err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("CA returned a key, not a certificate")
	}
	return cert, nil
}
