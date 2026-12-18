package workflow

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"github.com/deweysasser/authority-service/internal/scope"
)

// EvidenceOIDC is the instance policy for verified approvals (spec §9.6).
const EvidenceOIDC = "oidc"

// Evidence is one human approval with the IdP-signed ID token of the
// step-up sign-in made for it. The token's nonce binds it to the vote.
type Evidence struct {
	Seat       int          `json:"seat"`
	VoteRev    int          `json:"vote_rev"`
	Scope      scope.Values `json:"scope"`
	DurationMS int64        `json:"duration_ms"` // 0: none given
	UntilMS    int64        `json:"until_ms"`    // Unix ms; 0: none given
	Token      string       `json:"token"`
}

// Binding is what a verified approval's nonce commits to: the workflow
// instance, the request, who it is for (name and IdP identity), its scope
// declaration, the seat's vote and what it granted: the scope, how long from
// when enough people approved, and the time it may not go past.
type Binding struct {
	Instance   string       `json:"instance"`
	RequestID  string       `json:"request_id"`
	Requester  string       `json:"requester"`
	ReqIssuer  string       `json:"requester_iss"`
	ReqSubject string       `json:"requester_sub"`
	Schema     scope.Schema `json:"schema"`
	Seat       int          `json:"seat"`
	VoteRev    int          `json:"vote_rev"`
	Scope      scope.Values `json:"scope"`
	DurationMS int64        `json:"duration_ms"`
	UntilMS    int64        `json:"until_ms"`
}

// Nonce is the OIDC nonce for a binding. The server and the executor
// compute it the same way; a forged or altered vote doesn't match.
func (b Binding) Nonce() string {
	enc, _ := json.Marshal(struct {
		V string `json:"v"`
		Binding
		Choice string `json:"choice"`
	}{"approval-evidence-3", b, "approve"})
	sum := sha256.Sum256(enc)
	return "ae3." + base64.RawURLEncoding.EncodeToString(sum[:])
}
