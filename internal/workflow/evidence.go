package workflow

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"github.com/deweysasser/approval-service/internal/scope"
)

// EvidenceOIDC is the instance policy for verified approvals (spec §9.6).
const EvidenceOIDC = "oidc"

// Evidence is one human approval with the IdP-signed ID token of the
// step-up sign-in made for it. The token's nonce binds it to the vote.
type Evidence struct {
	Seat       int          `json:"seat"`
	VoteRev    int          `json:"vote_rev"`
	Scope      scope.Values `json:"scope"`
	DurationMS int64        `json:"duration_ms"`
	Token      string       `json:"token"`
}

// Binding is what a verified approval's nonce commits to: the request, who
// it is for, its scope declaration, the seat's vote and what it granted.
type Binding struct {
	RequestID  string       `json:"request_id"`
	Requester  string       `json:"requester"`
	Schema     scope.Schema `json:"schema"`
	Seat       int          `json:"seat"`
	VoteRev    int          `json:"vote_rev"`
	Scope      scope.Values `json:"scope"`
	DurationMS int64        `json:"duration_ms"`
}

// Nonce is the OIDC nonce for a binding. The server and the executor
// compute it the same way; a forged or altered vote doesn't match.
func (b Binding) Nonce() string {
	enc, _ := json.Marshal(struct {
		V string `json:"v"`
		Binding
		Choice string `json:"choice"`
	}{"approval-evidence-1", b, "approve"})
	sum := sha256.Sum256(enc)
	return "ae1." + base64.RawURLEncoding.EncodeToString(sum[:])
}
