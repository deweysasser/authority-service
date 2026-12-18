package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/deweysasser/authority-service/internal/workflow"
)

// EvidenceConfig makes an instance act only on approvals it can verify
// itself (spec §9.6): each needs an ID token from this IdP whose nonce is
// bound to the vote. A compromised server can't forge them.
type EvidenceConfig struct {
	Issuer   string `yaml:"issuer"`
	ClientID string `yaml:"client_id"`
	// Approvals is how many distinct verified humans must cover the
	// grant (default 1). Set it to the panel's quorum.
	Approvals int `yaml:"approvals"`
	// MaxAuthAge bounds auth_time to the token's iat (default 10m): the
	// approver signed in for this vote, not hours before.
	MaxAuthAge time.Duration `yaml:"max_auth_age"`
	// RequireClaims must all hold for an approver: "groups=sre",
	// "email_verified=true".
	RequireClaims []string `yaml:"require_claims"`
}

// evidenceSlack allows for the time between the IdP issuing the token and
// the server recording the vote.
const evidenceSlack = 2 * time.Minute

type idTokenVerifier interface {
	Verify(ctx context.Context, raw string) (*oidc.IDToken, error)
}

// evidenceVerifiers builds one verifier per issuer on first use, so an
// executor starts even when the IdP is briefly unreachable.
type evidenceVerifiers struct {
	mu sync.Mutex
	m  map[string]idTokenVerifier
}

func (ev *evidenceVerifiers) get(ctx context.Context, c *EvidenceConfig) (idTokenVerifier, error) {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	key := c.Issuer + "\x00" + c.ClientID
	if v, ok := ev.m[key]; ok {
		return v, nil
	}
	p, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("evidence: issuer %s: %w", c.Issuer, err)
	}
	// Tasks may run long after the vote (retries); validity is bounded by
	// iat plus the bound duration instead of the token's exp.
	v := p.VerifierContext(context.WithoutCancel(ctx), &oidc.Config{ClientID: c.ClientID, SkipExpiryCheck: true})
	if ev.m == nil {
		ev.m = map[string]idTokenVerifier{}
	}
	ev.m[key] = v
	return v, nil
}

// verifyEvidence checks that enough distinct humans approved what the task
// asks for: each token is signed by the IdP, its nonce binds it to the
// request, requester, scope declaration, the vote and its duration, the
// vote's scope covers the task's, and its duration covers valid_until.
func verifyEvidence(ctx context.Context, v idTokenVerifier, c *EvidenceConfig, t workflow.Task) error {
	if t.Schema == nil || len(t.Evidence) == 0 {
		return workflow.Permanentf("evidence: this instance acts only on verified approvals, and the task has none")
	}
	need := c.Approvals
	if need <= 0 {
		need = 1
	}
	maxAge := c.MaxAuthAge
	if maxAge <= 0 {
		maxAge = 10 * time.Minute
	}
	if t.Requester.Name == "" || t.Requester.Subject == "" {
		return workflow.Permanentf("evidence: the requester has no IdP identity to check approvers against")
	}
	// The key the type installs must be the one the approvers saw.
	want := workflow.String(t.Scope, "public_key")
	if want == "" {
		for _, f := range t.Schema.Fields {
			if f.Name == "public_key" {
				_ = json.Unmarshal(f.Requested, &want)
			}
		}
	}
	if t.PublicKey != want {
		return workflow.Permanentf("evidence: the task's public key is not the approved one")
	}
	subs := map[string]bool{}
	seats := map[int]bool{}
	var reasons []string
	for _, e := range t.Evidence {
		if seats[e.Seat] {
			reasons = append(reasons, fmt.Sprintf("seat %d: counted already", e.Seat))
			continue
		}
		sub, err := checkOne(ctx, v, c, t, e, maxAge)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("seat %d: %v", e.Seat, err))
		case subs[sub]:
			reasons = append(reasons, fmt.Sprintf("seat %d: the same approver as another seat", e.Seat))
		default:
			subs[sub], seats[e.Seat] = true, true
		}
	}
	if len(subs) < need {
		return workflow.Permanentf("evidence: %d verified approval(s), %d needed (%s)", len(subs), need,
			strings.Join(reasons, "; "))
	}
	return nil
}

// checkOne verifies one approval and returns the approver's subject.
func checkOne(ctx context.Context, v idTokenVerifier, c *EvidenceConfig, t workflow.Task, e workflow.Evidence,
	maxAge time.Duration) (string, error) {
	idt, err := v.Verify(ctx, e.Token)
	if err != nil {
		return "", err
	}
	b := workflow.Binding{Instance: t.Instance, RequestID: t.RequestID, Requester: t.Requester.Name,
		ReqIssuer: t.Requester.Issuer, ReqSubject: t.Requester.Subject, Schema: *t.Schema, Seat: e.Seat,
		VoteRev: e.VoteRev, Scope: e.Scope, DurationMS: e.DurationMS}
	if idt.Nonce != b.Nonce() {
		return "", fmt.Errorf("nonce doesn't match the vote")
	}
	var cl struct {
		AuthTime int64 `json:"auth_time"`
	}
	var all map[string]any
	if err := idt.Claims(&cl); err != nil {
		return "", err
	}
	_ = idt.Claims(&all)
	if cl.AuthTime == 0 {
		return "", fmt.Errorf("no auth_time")
	}
	if idt.IssuedAt.Sub(time.Unix(cl.AuthTime, 0)) > maxAge+skew {
		return "", fmt.Errorf("sign-in was not fresh")
	}
	if e.DurationMS <= 0 {
		return "", fmt.Errorf("the vote has no duration")
	}
	if t.ValidUntil == nil || idt.IssuedAt.Add(time.Duration(e.DurationMS)*time.Millisecond+evidenceSlack).Before(*t.ValidUntil) {
		return "", fmt.Errorf("the vote doesn't last until valid_until")
	}
	if !t.Schema.Covers(e.Scope, t.Scope) {
		return "", fmt.Errorf("the vote doesn't cover the scope")
	}
	if idt.Subject == t.Requester.Subject && idt.Issuer == t.Requester.Issuer {
		return "", fmt.Errorf("the requester can't approve their own request")
	}
	for _, rule := range c.RequireClaims {
		if !claimHolds(all, rule) {
			return "", fmt.Errorf("claim %s doesn't hold", rule)
		}
	}
	return idt.Subject, nil
}

func claimHolds(m map[string]any, rule string) bool {
	k, want, ok := strings.Cut(rule, "=")
	if !ok {
		return false
	}
	switch c := m[k].(type) {
	case string:
		return c == want
	case bool:
		return strconv.FormatBool(c) == want
	case json.Number:
		return c.String() == want
	case float64:
		return strconv.FormatFloat(c, 'f', -1, 64) == want
	case []any:
		for _, e := range c {
			if s, ok := e.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

var sharedVerifiers evidenceVerifiers

// VerifyEvidence checks a task's evidence against c (see verifyEvidence).
func VerifyEvidence(ctx context.Context, c *EvidenceConfig, t workflow.Task) error {
	v, err := sharedVerifiers.get(ctx, c)
	if err != nil {
		return err
	}
	return verifyEvidence(ctx, v, c, t)
}
