package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/store"
)

// addHuman creates an active human who accepts the broker client, and
// returns its token.
func (e *env) addHuman(name string) string {
	e.t.Helper()
	ctx := context.Background()
	st := e.srv.Store()
	_, err := st.CreateHuman(ctx, store.AdminCLI, name, "")
	require.NoError(e.t, err)
	require.NoError(e.t, st.AcceptClient(ctx, store.AdminCLI, name, "broker"))
	tok, err := st.IssueToken(ctx, store.AdminCLI, name)
	require.NoError(e.t, err)
	return tok
}

func TestTwoOfThreeWithVeto(t *testing.T) {
	e := setup(t)
	require.NoError(t, e.srv.Store().AcceptClient(context.Background(), store.AdminCLI, "bob", "broker"))
	carl := e.addHuman("carl")
	body := map[string]any{}
	for k, v := range accessBody {
		body[k] = v
	}
	body["to"] = []string{"alice", "bob", "carl"}
	body["quorum"] = 2
	code, doc := e.do("POST", "/requests", e.client, body)
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	id := doc["id"].(string)

	_, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve"})
	assert.Equal(t, "pending", doc["state"])
	_, doc = e.do("POST", "/request/"+id+"/vote", e.bob, map[string]any{"choice": "approve",
		"scope": map[string]any{"hosts": []string{"db-2"}}, "duration": "1h"})
	assert.Equal(t, "approved", doc["state"])
	assert.Equal(t, []any{"db-2"}, doc["result"].(map[string]any)["scope"].(map[string]any)["hosts"])

	// Open ballot: carl sees both votes before voting.
	_, doc = e.do("GET", "/request/"+id, carl, nil)
	seats := doc["seats"].([]any)
	assert.Equal(t, "approve", seats[0].(map[string]any)["vote"].(map[string]any)["choice"])

	_, doc = e.do("POST", "/request/"+id+"/vote", carl, map[string]any{"choice": "reject", "note": "freeze"})
	assert.Equal(t, "rejected", doc["state"])
	assert.Equal(t, "veto", doc["result"].(map[string]any)["reason"])
	assert.EqualValues(t, 2, doc["revision"])
}

func TestDelegationAPI(t *testing.T) {
	e := setup(t)
	dana := e.addHuman("dana")
	id := e.create()
	code, doc := e.do("POST", "/request/"+id+"/delegate", e.alice, map[string]any{"to": "dana", "note": "yours"})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	seat := doc["seats"].([]any)[0].(map[string]any)
	assert.Equal(t, "dana", seat["assignee"].(map[string]any)["name"])
	assert.Len(t, seat["chain"], 2)

	_, inbox := e.do("GET", "/me/inbox", dana, nil)
	assert.Len(t, inbox["requests"], 1)
	_, inbox = e.do("GET", "/me/inbox", e.alice, nil)
	assert.Empty(t, inbox["requests"], "delegated out")

	code, doc = e.do("POST", "/request/"+id+"/delegate", dana, map[string]any{"to": "alice"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "delegation-cycle", doc["type"])
}

func TestAgentRegistrationAPI(t *testing.T) {
	e := setup(t)
	code, doc := e.do("POST", "/agents", "", map[string]any{"name": "ci-bot", "operator": "alice"})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	tok := doc["token"].(string)
	assert.Equal(t, "pending", doc["state"])

	code, doc = e.do("GET", "/me", tok, nil)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "pending", doc["state"])
	code, doc = e.do("GET", "/me/inbox", tok, nil)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "pending-approval", doc["type"])

	// Admin endpoints don't exist for non-admins.
	code, _ = e.do("GET", "/admin/actors?state=pending", e.alice, nil)
	assert.Equal(t, http.StatusNotFound, code)
	require.NoError(t, e.srv.Store().GrantRole(context.Background(), store.AdminCLI, e.aliceID, store.RoleAdmin))
	code, doc = e.do("GET", "/admin/actors?state=pending", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	actors := doc["actors"].([]any)
	require.Len(t, actors, 1)
	agentID := actors[0].(map[string]any)["id"].(string)
	code, _ = e.do("POST", "/admin/actor/"+agentID+"/approve", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	code, _ = e.do("GET", "/me/inbox", tok, nil)
	assert.Equal(t, http.StatusOK, code)

	code, doc = e.do("GET", "/admin/audit?action=actor.", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	assert.NotEmpty(t, doc["entries"])

	// Registration is rate-limited per address.
	for i := range 10 {
		code, _ = e.do("POST", "/agents", "", map[string]any{"name": "bot-" + string(rune('a'+i)), "operator": "alice"})
	}
	assert.Equal(t, http.StatusTooManyRequests, code)
}

func TestStandingAPI(t *testing.T) {
	e := setup(t)
	require.NoError(t, e.srv.Store().AcceptClient(context.Background(), store.AdminCLI, "bob", "broker"))
	code, doc := e.do("POST", "/standing", e.alice, map[string]any{
		"client": "broker", "key": "prod-sudo", "panel": []string{"alice", "bob"}, "quorum": 1,
		"title": "Prod sudo", "scope": accessBody["scope"], "duration": map[string]any{"requested": "4h"},
		"requesters": map[string]any{"humans": []string{"*"}}})
	require.Equal(t, http.StatusCreated, code, "%v", doc)

	code, doc = e.do("POST", "/requests", e.client, map[string]any{"standing": "prod-sudo",
		"justification": "deploy", "scope": map[string]any{"role": "read"}})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	assert.Equal(t, "Prod sudo", doc["title"])

	// bob files for himself: only alice's seat remains.
	code, doc = e.do("POST", "/standing/prod-sudo/requests", e.bob, map[string]any{"justification": "me"})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	assert.Len(t, doc["seats"], 1)
	assert.Equal(t, "bob", doc["requested_by"].(map[string]any)["name"])

	_, doc = e.do("GET", "/standing", e.bob, nil)
	assert.Len(t, doc["standing"], 1)
	_, doc = e.do("GET", "/standing", e.other, nil)
	assert.Empty(t, doc["standing"])

	code, doc = e.do("POST", "/delegations", e.bob, map[string]any{"standing": "prod-sudo", "to": "alice"})
	assert.Equal(t, http.StatusCreated, code, "%v", doc)
}

func TestMetrics(t *testing.T) {
	e := setup(t)
	id := e.create()
	e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve", "duration": "1h"})
	rec := &strings.Builder{}
	resp := httpGet(t, e.srv.Metrics().Handler())
	_, _ = io.Copy(rec, resp)
	out := rec.String()
	assert.Contains(t, out, `approval_requests_created_total{kind="oneoff"} 1`)
	assert.Contains(t, out, `approval_votes_total{choice="approve",voter_kind="human",narrowed="duration"} 1`)
	assert.Contains(t, out, `approval_results_total{status="approved",reason="quorum"} 1`)
	assert.Contains(t, out, `approval_requests_pending{priority="normal"} 0`)
	assert.Contains(t, out, `approval_actors{kind="human",state="active"} 2`)
}

// TestAuditNeedsViewAll: auditors read the audit log without being admins,
// as on the web page; nobody else can tell it exists.
func TestAuditNeedsViewAll(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	require.NoError(t, e.srv.Store().GrantRole(ctx, store.AdminCLI, e.aliceID, store.RoleViewAll))
	code, _ := e.do("GET", "/admin/audit", e.alice, nil)
	assert.Equal(t, http.StatusOK, code)
	code, _ = e.do("GET", "/admin/actors", e.alice, nil)
	assert.Equal(t, http.StatusNotFound, code, "view_all alone administers nothing")
	code, _ = e.do("GET", "/admin/audit", e.bob, nil)
	assert.Equal(t, http.StatusNotFound, code)
}
