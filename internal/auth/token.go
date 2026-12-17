// Package auth holds credentials and principals (spec §5.1).
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Kind is the kind of principal a bearer token authenticates.
type Kind string

// Principal kinds and their token prefixes.
const (
	KindClient   Kind = "client"
	KindHuman    Kind = "human"
	KindAgent    Kind = "agent"
	KindExecutor Kind = "executor"
)

var prefixes = map[Kind]string{
	KindClient:   "apc_",
	KindHuman:    "aph_",
	KindAgent:    "apa_",
	KindExecutor: "apx_",
}

const (
	tokenBodyLen = 43 // base62 length of a 256-bit value
	tokenBytes   = 32
)

// ErrBadToken is returned for anything that is not a well-formed token.
var ErrBadToken = errors.New("malformed token")

// NewToken returns a fresh token for kind. Show it once; store only
// HashToken of it.
func NewToken(kind Kind) (string, error) {
	p, ok := prefixes[kind]
	if !ok {
		return "", fmt.Errorf("unknown token kind %q", kind)
	}
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("reading randomness: %w", err)
	}
	body := new(big.Int).SetBytes(b).Text(62)
	return p + strings.Repeat("0", tokenBodyLen-len(body)) + body, nil
}

// HashToken returns the hex sha256 of a token, the form stored in the DB.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ParseToken validates a token's shape and returns its kind and storage
// hash. Malformed input fails before anything is hashed.
func ParseToken(token string) (Kind, string, error) {
	for kind, p := range prefixes {
		body, ok := strings.CutPrefix(token, p)
		if !ok {
			continue
		}
		if !isBase62(body, tokenBodyLen) {
			return "", "", ErrBadToken
		}
		return kind, HashToken(token), nil
	}
	return "", "", ErrBadToken
}

func isBase62(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// Equal compares two secrets in constant time (for equal lengths).
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// RandomString returns n random bytes as unpadded base64url, for session
// ids, CSRF tokens, OIDC state and nonces, and PKCE verifiers.
func RandomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// S256 is the PKCE code challenge of a verifier (RFC 7636).
func S256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
