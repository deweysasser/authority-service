package sshca

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

// Backend names.
const (
	BackendFile   = "file"
	BackendVault  = "vault"
	BackendStepCA = "step-ca"
)

// ValiditySlack is how far past the requested valid_before an external
// CA's certificate may end (clock differences between executor and CA,
// TTL rounding). Anything longer is refused.
const ValiditySlack = 60 * time.Second

// signRequest is what a backend is asked to sign.
type signRequest struct {
	Now             time.Time // the instance's clock
	Key             ssh.PublicKey
	KeyID           string
	Principals      []string
	ValidAfter      time.Time
	ValidBefore     time.Time
	CriticalOptions map[string]string
	Extensions      map[string]string
}

// backend signs user certificates. External CAs assign the serial; the
// file backend uses the instance's counter. A backend returns the
// certificate as issued; the caller checks it before handing it out.
type backend interface {
	sign(ctx context.Context, req signRequest) (*ssh.Certificate, error)
}

// fileBackend signs with an OpenSSH private key on disk.
type fileBackend struct {
	ca     *CA
	signer ssh.Signer
}

func (b *fileBackend) sign(_ context.Context, req signRequest) (*ssh.Certificate, error) {
	serial, err := b.ca.nextSerial()
	if err != nil {
		return nil, err
	}
	cert := &ssh.Certificate{
		Key:             req.Key,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           req.KeyID,
		ValidPrincipals: req.Principals,
		ValidAfter:      uint64(req.ValidAfter.Unix()),
		ValidBefore:     uint64(req.ValidBefore.Unix()),
		Permissions:     ssh.Permissions{CriticalOptions: req.CriticalOptions, Extensions: req.Extensions},
	}
	if err := cert.SignCert(rand.Reader, b.signer); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return cert, nil
}

// checkCert refuses a certificate that grants more than req asked for, or
// that isn't what it claims to be. caPub, if known, must have signed it.
func checkCert(cert *ssh.Certificate, req signRequest, caPub ssh.PublicKey, now time.Time) error {
	if cert == nil {
		return errors.New("no certificate")
	}
	if cert.CertType != ssh.UserCert {
		return fmt.Errorf("certificate type %d is not a user certificate", cert.CertType)
	}
	if !bytes.Equal(cert.Key.Marshal(), req.Key.Marshal()) {
		return errors.New("certificate is for a different public key")
	}
	if cert.Serial == 0 {
		return errors.New("certificate has serial 0 (can't be revoked by serial)")
	}
	if len(cert.ValidPrincipals) == 0 {
		return errors.New("certificate has no principals (valid for every principal)")
	}
	for _, p := range cert.ValidPrincipals {
		if !slices.Contains(req.Principals, p) {
			return fmt.Errorf("certificate principal %q was not requested", p)
		}
	}
	if cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore > uint64(req.ValidBefore.Add(ValiditySlack).Unix()) {
		return fmt.Errorf("certificate valid_before %d is later than the requested %d", cert.ValidBefore, req.ValidBefore.Unix())
	}
	if cert.ValidBefore <= uint64(now.Unix()) || cert.ValidAfter >= cert.ValidBefore {
		return errors.New("certificate validity window is empty or already over")
	}
	for k := range cert.Extensions {
		if _, ok := req.Extensions[k]; !ok {
			return fmt.Errorf("certificate extension %q was not requested", k)
		}
	}
	for k, v := range req.CriticalOptions {
		if got, ok := cert.CriticalOptions[k]; !ok || got != v {
			return fmt.Errorf("certificate critical option %q is missing or changed", k)
		}
	}
	if caPub != nil && !bytes.Equal(cert.SignatureKey.Marshal(), caPub.Marshal()) {
		return errors.New("certificate is signed by a different CA key")
	}
	// Verify the signature itself; validity times were checked above.
	checker := &ssh.CertChecker{
		Clock: func() time.Time { return time.Unix(int64(cert.ValidAfter), 0) },
	}
	for k := range cert.CriticalOptions {
		checker.SupportedCriticalOptions = append(checker.SupportedCriticalOptions, k)
	}
	if err := checker.CheckCert(cert.ValidPrincipals[0], cert); err != nil {
		return fmt.Errorf("certificate: %v", err)
	}
	return nil
}
