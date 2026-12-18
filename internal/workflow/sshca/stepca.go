package sshca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/crypto/ssh"
)

// StepCAConfig configures the "step-ca" backend: a smallstep step-ca
// with a JWK provisioner.
//
// Assumptions about step-ca (checked against its API as of 0.2x, not a
// live server): POST {url}/1.0/ssh/sign takes
// {publicKey: base64(wire key), ott, certType, keyID, principals,
// validAfter, validBefore, templateData} and returns {crt: base64(wire
// certificate)}; the one-time token is a JWT signed by the provisioner key
// with kid = the key's kid (by default its RFC 7638 SHA-256 thumbprint),
// iss = provisioner name, aud = {url}/1.0/ssh/sign (url must use one of
// step-ca's dnsNames), and the requested certificate in
// step.ssh{certType, keyID, principals, validAfter, validBefore}.
//
// step-ca's default SSH user template adds every permit-* extension, which
// checkCert refuses. Give the provisioner a template that emits only what
// was asked for; the request carries it as templateData
// {extensions, criticalOptions}, e.g.
//
//	{"type": {{ toJson .Type }}, "keyId": {{ toJson .KeyID }},
//	 "principals": {{ toJson .Principals }},
//	 "extensions": {{ toJson .Insecure.User.extensions }},
//	 "criticalOptions": {{ toJson .Insecure.User.criticalOptions }}}
type StepCAConfig struct {
	URL                     string `yaml:"url"`                       // https://ca.internal
	RootFile                string `yaml:"root_file"`                 // optional PEM roots (else system roots)
	Provisioner             string `yaml:"provisioner"`               // JWK provisioner name
	ProvisionerKeyFile      string `yaml:"provisioner_key_file"`      // private JWK (JSON), or its JWE; mode 0600
	ProvisionerPasswordFile string `yaml:"provisioner_password_file"` // decrypts a JWE key (PBES2); optional
}

// OTTLifetime is how long a one-time token is valid.
const OTTLifetime = 5 * time.Minute

type stepCABackend struct {
	url  string // base, no trailing slash
	aud  string
	prov string
	key  jose.JSONWebKey
	alg  jose.SignatureAlgorithm
	http *http.Client
	now  func() time.Time
}

func newStepCA(cfg *StepCAConfig, timeout time.Duration, now func() time.Time) (*stepCABackend, error) {
	if cfg == nil {
		return nil, errors.New("backend step-ca needs a step_ca section")
	}
	u, err := checkBaseURL("step_ca.url", cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Provisioner == "" || strings.ContainsAny(cfg.Provisioner, "\r\n\x00") {
		return nil, errors.New("step_ca.provisioner is required")
	}
	key, alg, err := loadProvisionerKey(cfg.ProvisionerKeyFile, cfg.ProvisionerPasswordFile)
	if err != nil {
		return nil, err
	}
	hc, err := newHTTPClient("step_ca.root_file", cfg.RootFile, timeout)
	if err != nil {
		return nil, err
	}
	base := u.String()
	return &stepCABackend{url: base, aud: base + "/1.0/ssh/sign", prov: cfg.Provisioner, key: key, alg: alg, http: hc, now: now}, nil
}

// loadProvisionerKey reads a private JWK, decrypting it first if it is a
// JWE (step's "encryptedKey", PBES2 with a password).
func loadProvisionerKey(path, passwordFile string) (jose.JSONWebKey, jose.SignatureAlgorithm, error) {
	var jwk jose.JSONWebKey
	raw, err := readSecretFile("step_ca.provisioner_key_file", path)
	if err != nil {
		return jwk, "", err
	}
	if !isJWK(raw) {
		if passwordFile == "" {
			return jwk, "", errors.New("step_ca.provisioner_key_file is encrypted: set provisioner_password_file")
		}
		pw, err := readSecretFile("step_ca.provisioner_password_file", passwordFile)
		if err != nil {
			return jwk, "", err
		}
		parse := jose.ParseEncryptedCompact
		if raw[0] == '{' {
			parse = jose.ParseEncryptedJSON
		}
		enc, err := parse(string(raw),
			[]jose.KeyAlgorithm{jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW},
			[]jose.ContentEncryption{jose.A128GCM, jose.A192GCM, jose.A256GCM, jose.A128CBC_HS256, jose.A192CBC_HS384, jose.A256CBC_HS512})
		if err != nil {
			return jwk, "", errors.New("step_ca.provisioner_key_file: neither a JWK nor a supported JWE")
		}
		raw, err = enc.Decrypt(pw)
		if err != nil {
			return jwk, "", errors.New("step_ca.provisioner_key_file: can't decrypt with provisioner_password_file")
		}
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		// Don't wrap: the error could echo key material.
		return jwk, "", errors.New("step_ca.provisioner_key_file: not a valid JWK")
	}
	if jwk.IsPublic() || !jwk.Valid() {
		return jwk, "", errors.New("step_ca.provisioner_key_file: not a private signing key")
	}
	alg, err := jwkAlgorithm(jwk)
	if err != nil {
		return jwk, "", err
	}
	if jwk.KeyID == "" {
		tp, err := jwk.Thumbprint(crypto.SHA256)
		if err != nil {
			return jwk, "", fmt.Errorf("step_ca.provisioner_key_file: thumbprint: %v", err)
		}
		jwk.KeyID = base64.RawURLEncoding.EncodeToString(tp)
	}
	return jwk, alg, nil
}

func isJWK(b []byte) bool {
	var probe struct {
		Kty string `json:"kty"`
	}
	return json.Unmarshal(b, &probe) == nil && probe.Kty != ""
}

// jwkAlgorithm is the key's declared signature algorithm, or the one its
// type implies.
func jwkAlgorithm(k jose.JSONWebKey) (jose.SignatureAlgorithm, error) {
	var want jose.SignatureAlgorithm
	switch key := k.Key.(type) {
	case *ecdsa.PrivateKey:
		switch key.Curve {
		case elliptic.P256():
			want = jose.ES256
		case elliptic.P384():
			want = jose.ES384
		case elliptic.P521():
			want = jose.ES512
		default:
			return "", errors.New("step_ca.provisioner_key_file: unsupported curve")
		}
	case ed25519.PrivateKey:
		want = jose.EdDSA
	case *rsa.PrivateKey:
		want = jose.RS256
		switch jose.SignatureAlgorithm(k.Algorithm) {
		case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
			want = jose.SignatureAlgorithm(k.Algorithm)
		}
	default:
		return "", fmt.Errorf("step_ca.provisioner_key_file: unsupported key type %T", k.Key)
	}
	if k.Algorithm != "" && jose.SignatureAlgorithm(k.Algorithm) != want {
		return "", fmt.Errorf("step_ca.provisioner_key_file: alg %q doesn't fit the key", k.Algorithm)
	}
	return want, nil
}

// stepSSHOptions is step's SignSSHOptions as carried in the token and the
// request.
type stepSSHOptions struct {
	CertType    string   `json:"certType"`
	KeyID       string   `json:"keyID"`
	Principals  []string `json:"principals"`
	ValidAfter  string   `json:"validAfter,omitempty"`
	ValidBefore string   `json:"validBefore,omitempty"`
}

type stepClaims struct {
	jwt.Claims
	Step struct {
		SSH stepSSHOptions `json:"ssh"`
	} `json:"step"`
}

func (b *stepCABackend) token(opts stepSSHOptions) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: b.alg, Key: b.key},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", fmt.Errorf("step-ca token: %v", err)
	}
	jti := make([]byte, 32)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := b.now()
	c := stepClaims{Claims: jwt.Claims{
		Issuer:    b.prov,
		Subject:   opts.KeyID,
		Audience:  jwt.Audience{b.aud},
		NotBefore: jwt.NewNumericDate(now),
		IssuedAt:  jwt.NewNumericDate(now),
		Expiry:    jwt.NewNumericDate(now.Add(OTTLifetime)),
		ID:        hex.EncodeToString(jti),
	}}
	c.Step.SSH = opts
	return jwt.Signed(signer).Claims(c).Serialize()
}

func (b *stepCABackend) sign(ctx context.Context, req signRequest) (*ssh.Certificate, error) {
	opts := stepSSHOptions{
		CertType:    "user",
		KeyID:       req.KeyID,
		Principals:  req.Principals,
		ValidAfter:  req.ValidAfter.UTC().Format(time.RFC3339),
		ValidBefore: req.ValidBefore.UTC().Format(time.RFC3339),
	}
	ott, err := b.token(opts)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"publicKey":   req.Key.Marshal(), // []byte: base64 in JSON
		"ott":         ott,
		"certType":    opts.CertType,
		"keyID":       opts.KeyID,
		"principals":  opts.Principals,
		"validAfter":  opts.ValidAfter,
		"validBefore": opts.ValidBefore,
		"templateData": map[string]any{
			"extensions":      nonNil(req.Extensions),
			"criticalOptions": nonNil(req.CriticalOptions),
		},
	}
	var resp struct {
		Crt string `json:"crt"`
	}
	// 400/403: step-ca refused the request or the token's authorization
	// (a policy or duration limit); retrying the same request won't help.
	if err := postJSON(ctx, b.http, "step-ca sign", b.url+"/1.0/ssh/sign", nil, body, &resp, ott,
		http.StatusBadRequest, http.StatusForbidden); err != nil {
		return nil, err
	}
	wire, err := base64.StdEncoding.DecodeString(resp.Crt)
	if err != nil {
		return nil, errors.New("step-ca returned a certificate that isn't base64")
	}
	pk, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return nil, fmt.Errorf("step-ca returned no parseable certificate: %v", err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("step-ca returned a key, not a certificate")
	}
	return cert, nil
}
