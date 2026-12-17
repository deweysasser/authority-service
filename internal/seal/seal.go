// Package seal encrypts secrets at rest (callback and webhook secrets,
// workflow artifacts) with a key from --secret-key-file: AES-256-GCM with
// a random nonce, bound to a purpose string so a value sealed for one use
// can't be opened as another.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoKey means no --secret-key-file was configured.
var ErrNoKey = errors.New("no secret key configured (--secret-key-file)")

// Sealer seals and opens values. A nil *Sealer has no key.
type Sealer struct {
	aead cipher.AEAD
	mac  []byte
}

// New returns a sealer for a 32-byte key.
func New(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secret key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("approval-service/mac-key"))
	return &Sealer{aead: aead, mac: m.Sum(nil)}, nil
}

// Load reads a key file: 32 raw bytes, or 64 hex or 43/44 base64
// characters (with optional trailing newline).
func Load(path string) (*Sealer, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	if len(b) == 32 {
		return New(b)
	}
	s := strings.TrimSpace(string(b))
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return New(k)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil && len(k) == 32 {
			return New(k)
		}
	}
	return nil, errors.New("secret key file must hold 32 bytes (raw, hex or base64)")
}

// Seal encrypts plaintext for purpose.
func (s *Sealer) Seal(purpose string, plaintext []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrNoKey
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte(purpose)), nil
}

// Open decrypts a sealed value for purpose.
func (s *Sealer) Open(purpose string, sealed []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrNoKey
	}
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed value too short")
	}
	return s.aead.Open(nil, sealed[:n], sealed[n:], []byte(purpose))
}

// MAC returns a keyed MAC of msg for purpose (unsubscribe links).
func (s *Sealer) MAC(purpose, msg string) string {
	if s == nil {
		return ""
	}
	m := hmac.New(sha256.New, s.mac)
	m.Write([]byte(purpose + "\x00" + msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// CheckMAC verifies a MAC from MAC.
func (s *Sealer) CheckMAC(purpose, msg, mac string) bool {
	if s == nil || mac == "" {
		return false
	}
	return hmac.Equal([]byte(s.MAC(purpose, msg)), []byte(mac))
}
