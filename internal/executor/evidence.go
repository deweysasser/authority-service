package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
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
// request, requester, scope declaration, the vote and its limits, the
// vote's scope covers the task's, and its limits cover valid_until.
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
	if t.ValidUntil == nil {
		return workflow.Permanentf("evidence: the task has no valid_until")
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
	// One approval per seat, its newest: an older one must neither count nor
	// move the clock.
	newest := map[int]approval{}
	var reasons []string
	for _, e := range t.Evidence {
		a, err := checkOne(ctx, v, c, t, e, maxAge)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("seat %d: %v", e.Seat, err))
			continue
		}
		if old, dup := newest[a.seat]; dup {
			reasons = append(reasons, fmt.Sprintf("seat %d: counted already", a.seat))
			if old.rev >= a.rev {
				continue
			}
		}
		newest[a.seat] = a
	}
	ok, short := lasting(slices.SortedFunc(maps.Values(newest), func(a, b approval) int { return a.seat - b.seat }), *t.ValidUntil)
	reasons = append(reasons, short...)
	subs := map[string]bool{}
	for _, a := range ok {
		if subs[a.sub] {
			reasons = append(reasons, fmt.Sprintf("seat %d: the same approver as another seat", a.seat))
		}
		subs[a.sub] = true
	}
	if len(subs) < need {
		return workflow.Permanentf("evidence: %d verified approval(s), %d needed (%s)", len(subs), need,
			strings.Join(reasons, "; "))
	}
	return nil
}

// approval is one verified vote.
type approval struct {
	seat     int
	rev      int
	sub      string
	signed   time.Time     // the token's iat: when the approver voted
	duration time.Duration // 0: none given
}

// lasting keeps the approvals whose duration reaches until, and says why it
// dropped the others. Durations count from when enough people approved. The
// server says when that was, and the executor can't check it, but it can't
// be later than the last of the approvals that count: without that one the
// quorum wasn't met. (If an agent, whose vote carries no evidence, completed
// the quorum long after the humans, this refuses: a human has to vote again.)
// Dropping one can move
// that bound earlier, so repeat until nothing changes.
func lasting(as []approval, until time.Time) (kept []approval, reasons []string) {
	for {
		var start time.Time
		for _, a := range as {
			if a.signed.After(start) {
				start = a.signed
			}
		}
		kept = nil
		for _, a := range as {
			if a.duration > 0 && start.Add(a.duration+evidenceSlack).Before(until) {
				reasons = append(reasons, fmt.Sprintf("seat %d: no verified approval is late enough for this vote's %s to reach valid_until", a.seat, a.duration))
				continue
			}
			kept = append(kept, a)
		}
		if len(kept) == len(as) {
			return kept, reasons
		}
		as = kept
	}
}

// checkOne verifies one approval, except whether its duration lasts (see
// lasting).
func checkOne(ctx context.Context, v idTokenVerifier, c *EvidenceConfig, t workflow.Task, e workflow.Evidence,
	maxAge time.Duration) (approval, error) {
	idt, err := v.Verify(ctx, e.Token)
	if err != nil {
		return approval{}, err
	}
	b := workflow.Binding{Instance: t.Instance, RequestID: t.RequestID, Requester: t.Requester.Name,
		ReqIssuer: t.Requester.Issuer, ReqSubject: t.Requester.Subject, Schema: *t.Schema, Seat: e.Seat,
		VoteRev: e.VoteRev, Scope: e.Scope, DurationMS: e.DurationMS,
		UntilMS: e.UntilMS}
	if idt.Nonce != b.Nonce() {
		return approval{}, fmt.Errorf("nonce doesn't match the vote")
	}
	var cl struct {
		AuthTime int64 `json:"auth_time"`
	}
	var all map[string]any
	if err := idt.Claims(&cl); err != nil {
		return approval{}, err
	}
	_ = idt.Claims(&all)
	if cl.AuthTime == 0 {
		return approval{}, fmt.Errorf("no auth_time")
	}
	if idt.IssuedAt.Sub(time.Unix(cl.AuthTime, 0)) > maxAge+skew {
		return approval{}, fmt.Errorf("sign-in was not fresh")
	}
	if e.DurationMS <= 0 && e.UntilMS <= 0 {
		return approval{}, fmt.Errorf("the vote has no time limit")
	}
	if e.UntilMS > 0 && time.UnixMilli(e.UntilMS).Before(*t.ValidUntil) {
		return approval{}, fmt.Errorf("the vote ends before valid_until")
	}
	if !t.Schema.Covers(e.Scope, t.Scope) {
		return approval{}, fmt.Errorf("the vote doesn't cover the scope")
	}
	if idt.Subject == t.Requester.Subject && idt.Issuer == t.Requester.Issuer {
		return approval{}, fmt.Errorf("the requester can't approve their own request")
	}
	for _, rule := range c.RequireClaims {
		if !claimHolds(all, rule) {
			return approval{}, fmt.Errorf("claim %s doesn't hold", rule)
		}
	}
	return approval{seat: e.Seat, rev: e.VoteRev, sub: idt.Subject, signed: idt.IssuedAt,
		duration: time.Duration(max(e.DurationMS, 0)) * time.Millisecond}, nil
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
