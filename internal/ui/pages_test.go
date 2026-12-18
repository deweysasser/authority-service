package ui

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth/oidctest"
	"github.com/deweysasser/authority-service/internal/executor"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/store"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// TestFullFlowNoCLI is phase 5's exit criterion: everything through the
// web UI.
func TestFullFlowNoCLI(t *testing.T) {
	e := newEnv(t, 0, func(c *Config) { c.BootstrapAdmin = "dana@example.com"; c.AutoApprove = nil })
	ctx := context.Background()

	// The bootstrap admin signs in.
	dana := e.browser()
	page := e.signIn(dana)
	assert.Contains(t, page, `href="/actors"`, "admin sees administration")

	// Erin signs in and waits; Dana approves her.
	e.idp.SetUser(oidctest.User{Subject: "erin", PreferredUsername: "erin", Email: "erin@example.com", EmailVerified: true})
	erin := e.browser()
	code, body, _ := e.get(erin, "/inbox")
	require.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "Waiting for approval")
	erinA, err := e.st.ActorByName(ctx, "erin")
	require.NoError(t, err)
	_, page, _ = e.get(dana, "/actors?state=pending")
	assert.Contains(t, page, "erin")
	code, _, _ = e.post(dana, "/actors/"+erinA.ID+"/state", url.Values{"csrf": {csrfOf(t, page)}, "verb": {"approve"}})
	require.Equal(t, http.StatusOK, code)
	code, _, _ = e.get(erin, "/inbox")
	require.Equal(t, http.StatusOK, code, "erin is in")

	// Erin can't reach administration.
	for _, p := range []string{"/actors", "/audit", "/dashboard"} {
		code, _, _ = e.get(erin, p)
		assert.Equal(t, http.StatusNotFound, code, p)
	}

	// Dana creates a client; the token is shown once.
	_, page, _ = e.get(dana, "/clients")
	code, page, _ = e.post(dana, "/clients/new", url.Values{"csrf": {csrfOf(t, page)}, "name": {"deploy-broker"}})
	require.Equal(t, http.StatusOK, code)
	require.Regexp(t, `apc_[A-Za-z0-9_-]+`, page)

	// Erin accepts the client so she can sit on the panel.
	_, page, _ = e.get(erin, "/clients")
	code, _, _ = e.post(erin, "/clients/accept", url.Values{"csrf": {csrfOf(t, page)}, "name": {"deploy-broker"}})
	require.Equal(t, http.StatusOK, code)
	_, page, _ = e.get(erin, "/clients")
	assert.Contains(t, page, "owned by dana")

	// Dana creates a standing request anyone may file.
	policy := `{"client": "deploy-broker", "key": "prod-sudo", "title": "sudo on prod", "question": "Allow?",
	  "panel": ["dana", "erin"], "quorum": 1, "veto": false,
	  "scope": {"fields": [{"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]}]},
	  "duration": {"requested": "4h", "required": true}, "requesters": {"humans": ["*"]}}`
	_, page, _ = e.get(dana, "/standing-requests/new")
	code, page, u := e.post(dana, "/standing-requests/new", url.Values{"csrf": {csrfOf(t, page)}, "policy": {policy}})
	require.Equal(t, http.StatusOK, code, page)
	assert.Equal(t, "/standing-requests/prod-sudo", u.Path)
	code, page, _ = e.post(dana, "/standing-requests/new", url.Values{"csrf": {csrfOf(t, page)}, "policy": {"{nope"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, page, "{nope", "the policy comes back for fixing")

	// Erin files a case for db-2 for one hour.
	code, page, _ = e.get(erin, "/s/prod-sudo/new")
	require.Equal(t, http.StatusOK, code)
	code, page, u = e.post(erin, "/s/prod-sudo/new", url.Values{"csrf": {csrfOf(t, page)}, "f.hosts": {"db-2"},
		"duration": {"1h"}, "justification": {"INC-7 replication lag"}})
	require.Equal(t, http.StatusOK, code, page)
	require.True(t, strings.HasPrefix(u.Path, "/r/"))
	reqID := strings.TrimPrefix(u.Path, "/r/")
	assert.NotContains(t, page, `class="approve"`, "erin can't approve her own request")

	// Dana approves it on the page.
	_, page, _ = e.get(dana, "/r/"+reqID)
	code, _, _ = e.post(dana, "/r/"+reqID+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "f.hosts": {"db-2"}, "duration": {"requested"}})
	require.Equal(t, http.StatusOK, code)
	got, err := e.st.Request(ctx, reqID)
	require.NoError(t, err)
	require.NotNil(t, got.Result)
	assert.Equal(t, "approved", got.Result.Status)
	assert.JSONEq(t, `["db-2"]`, string(got.Result.Scope["hosts"]))

	// Dana delegates the standing request to erin, then revokes it.
	_, page, _ = e.get(dana, "/my/delegations")
	code, page, _ = e.post(dana, "/my/delegations/new", url.Values{"csrf": {csrfOf(t, page)}, "standing": {"prod-sudo"},
		"to": {"erin"}, "note": {"vacation"}})
	require.Equal(t, http.StatusOK, code, page)
	assert.Contains(t, page, "vacation")
	id := regexp.MustCompile(`/my/delegations/([^/]+)/revoke`).FindStringSubmatch(page)
	require.NotNil(t, id, "a revoke button")

	// Notifications: add a Signal channel; it waits for its code.
	_, page, _ = e.get(dana, "/notifications")
	code, page, _ = e.post(dana, "/notifications/add", url.Values{"csrf": {csrfOf(t, page)}, "kind": {"signal"},
		"address": {"+15551234567"}, "min_priority": {"normal"}, "summary": {"on"}})
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, "Code from Signal")
	code, page, _ = e.post(dana, "/notifications/add", url.Values{"csrf": {csrfOf(t, page)}, "kind": {"signal"},
		"address": {"555"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, page, "E.164")

	// The email from the IdP is verified at once.
	code, page, _ = e.post(erin, "/notifications/add", url.Values{"csrf": {csrfOf(t, mustGet(t, e, erin, "/notifications"))},
		"kind": {"email"}, "address": {"erin@example.com"}})
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, "Added and verified.")

	// Admin pages render.
	for _, p := range []string{"/audit", "/audit?action=request.", "/dashboard", "/standing-requests", "/standing-requests/prod-sudo",
		"/inbox?tab=history", "/inbox?tab=open", "/inbox?tab=delegated"} {
		code, body, _ := e.get(dana, p)
		assert.Equal(t, http.StatusOK, code, "%s: %s", p, body)
	}
}

func mustGet(t *testing.T, e *uienv, c *http.Client, p string) string {
	code, body, _ := e.get(c, p)
	require.Equal(t, http.StatusOK, code, body)
	return body
}

func TestStandingNotVisibleToStrangers(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	dana := e.browser()
	e.signIn(dana)
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	a, _ := e.st.ActorByName(ctx, "alice")
	_, err := e.st.CreateStanding(ctx, store.Principal{Kind: "human", ID: a.ID, Name: "alice"}, store.StandingInput{
		Client: "broker", Key: "secret-thing", Panel: []string{"dana"}, Title: "t"})
	require.NoError(t, err)
	e.idp.SetUser(oidctest.User{Subject: "zed", PreferredUsername: "zed", Groups: []string{"approvers"}})
	zed := e.browser()
	e.signIn(zed)
	code, _, _ := e.get(zed, "/standing-requests/secret-thing")
	assert.Equal(t, http.StatusNotFound, code)
	code, _, _ = e.get(zed, "/s/secret-thing/new")
	assert.Equal(t, http.StatusNotFound, code)
	code, _, _ = e.get(dana, "/standing-requests/secret-thing")
	assert.Equal(t, http.StatusOK, code, "panel members see it")
}

// TestGrantPanel: a workflow-backed request shows its workflow before the
// vote, the grant after it, and "I'm done" to the requester.
func TestGrantPanel(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	dana := e.browser()
	e.signIn(dana) // dana: an approver
	e.idp.SetUser(oidctest.User{Subject: "erin", PreferredUsername: "erin", Groups: []string{"approvers"}})
	erin := e.browser()
	e.signIn(erin) // erin: the requester

	alice, _ := e.st.ActorByName(ctx, "alice")
	require.NoError(t, e.st.GrantRole(ctx, store.AdminCLI, alice.ID, store.RoleAdmin))
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	_, err := e.st.PutInstance(ctx, store.AdminCLI, "prod-ssh", store.InstanceInput{Type: "ssh-ca", Group: "prod"})
	require.NoError(t, err)
	x, _, err := e.st.RegisterExecutor(ctx, "zone-a", "")
	require.NoError(t, err)
	_, err = e.st.SetExecutor(ctx, store.AdminCLI, x.ID, "approve", []string{"prod"})
	require.NoError(t, err)
	_, err = e.st.CreateStanding(ctx, store.Principal{Kind: "human", ID: alice.ID, Name: "alice"}, store.StandingInput{
		Client: "broker", Key: "prod-ssh", Panel: []string{"dana"}, Title: "Prod SSH", Workflow: "prod-ssh",
		Requesters: &store.Requesters{Humans: []string{"*"}},
		Duration:   &scope.DurationPolicy{Requested: scope.Duration(time.Hour), Required: true},
		Scope: scope.Schema{Fields: []scope.Field{
			{Name: "account", Type: scope.TypeLevel, Values: []string{"app"}, Requested: raw("app")},
			{Name: "public_key", Type: scope.TypeText, Requested: raw("")},
		}}})
	require.NoError(t, err)

	code, page, u := e.post(erin, "/s/prod-ssh/new", url.Values{"csrf": {csrfOf(t, mustGet(t, e, erin, "/s/prod-ssh/new"))},
		"public_key": {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"},
		"duration":   {"requested"}, "justification": {"OPS-9"}})
	require.Equal(t, http.StatusOK, code, page)
	id := strings.TrimPrefix(u.Path, "/r/")

	page = mustGet(t, e, dana, "/r/"+id)
	assert.Contains(t, page, "can't be ended early", "approvers see it before voting")
	code, _, _ = e.post(dana, "/r/"+id+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"}, "choice": {"approve"},
		"duration": {"requested"}})
	require.Equal(t, http.StatusOK, code)

	task, err := e.st.ClaimTask(ctx, x.ID, "", nil)
	require.NoError(t, err)
	require.NotNil(t, task)
	require.NoError(t, e.st.FailTask(ctx, x.ID, task.LeaseID, workflow.Failure{Reason: "CA key unreadable"}))
	page = mustGet(t, e, erin, "/r/"+id)
	assert.Contains(t, page, "CA key unreadable")
	assert.Contains(t, page, "/retry-grant")
	code, _, _ = e.post(erin, "/r/"+id+"/retry-grant", url.Values{"csrf": {csrfOf(t, page)}})
	require.Equal(t, http.StatusOK, code)

	task, err = e.st.ClaimTask(ctx, x.ID, "", nil)
	require.NoError(t, err)
	require.Equal(t, workflow.KindRevoke, task.Kind, "the failed attempt is cleaned up first")
	require.NoError(t, e.st.CompleteTask(ctx, x.ID, task.LeaseID, workflow.Outcome{}))
	task, err = e.st.ClaimTask(ctx, x.ID, "", nil)
	require.NoError(t, err)
	require.NoError(t, e.st.CompleteTask(ctx, x.ID, task.LeaseID, workflow.Outcome{Details: "serial 1"}))
	page = mustGet(t, e, erin, "/r/"+id)
	assert.Contains(t, page, "serial 1")
	assert.Contains(t, page, "I'm done")
	assert.NotContains(t, mustGet(t, e, dana, "/r/"+id), "I'm done", "only for the requester")

	code, page, _ = e.post(erin, "/r/"+id+"/done", url.Values{"csrf": {csrfOf(t, page)}})
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, "revoking")

	// Executors page: admins only.
	code, _, _ = e.get(erin, "/executors")
	assert.Equal(t, http.StatusNotFound, code)
	require.NoError(t, e.st.GrantRole(ctx, store.AdminCLI, mustActor(t, e, "dana"), store.RoleAdmin))
	page = mustGet(t, e, dana, "/executors")
	assert.Contains(t, page, "zone-a")
	assert.Contains(t, page, "prod-ssh")
	code, page, _ = e.post(dana, "/executors/"+x.ID, url.Values{"csrf": {csrfOf(t, page)}, "verb": {"groups"},
		"groups": {"prod, staging"}})
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, page, "prod, staging")
}

func mustActor(t *testing.T, e *uienv, name string) string {
	a, err := e.st.ActorByName(context.Background(), name)
	require.NoError(t, err)
	return a.ID
}

// TestVerifiedApproval: on an evidence instance an approval goes through a
// fresh IdP sign-in whose nonce is bound to the vote; the executor verifies
// the token it gets with the task (spec §9.6).
func TestVerifiedApproval(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	dana := e.browser()
	e.signIn(dana)
	e.idp.SetUser(oidctest.User{Subject: "erin", PreferredUsername: "erin", Groups: []string{"approvers"}})
	erin := e.browser()
	e.signIn(erin)
	e.idp.SetUser(oidctest.User{Subject: "dana-sub", PreferredUsername: "dana", Groups: []string{"approvers"}})

	alice, _ := e.st.ActorByName(ctx, "alice")
	require.NoError(t, e.st.GrantRole(ctx, store.AdminCLI, alice.ID, store.RoleAdmin))
	require.NoError(t, e.st.AcceptClient(ctx, store.AdminCLI, "dana", "broker"))
	_, err := e.st.PutInstance(ctx, store.AdminCLI, "root-ssh", store.InstanceInput{Type: "ssh-ca", Group: "prod",
		Limits: store.InstanceLimits{Evidence: "oidc"}})
	require.NoError(t, err)
	x, _, err := e.st.RegisterExecutor(ctx, "zone-a", "")
	require.NoError(t, err)
	_, err = e.st.SetExecutor(ctx, store.AdminCLI, x.ID, "approve", []string{"prod"})
	require.NoError(t, err)
	_, err = e.st.CreateStanding(ctx, store.Principal{Kind: "human", ID: alice.ID, Name: "alice"}, store.StandingInput{
		Client: "broker", Key: "root-ssh", Panel: []string{"dana"}, Title: "Root SSH", Workflow: "root-ssh",
		Requesters: &store.Requesters{Humans: []string{"*"}},
		Duration:   &scope.DurationPolicy{Requested: scope.Duration(time.Hour), Required: true},
		Scope: scope.Schema{Fields: []scope.Field{
			{Name: "account", Type: scope.TypeLevel, Values: []string{"app", "root"}, Requested: raw("root")},
			{Name: "public_key", Type: scope.TypeText, Requested: raw("")},
		}}})
	require.NoError(t, err)
	code, page, u := e.post(erin, "/s/root-ssh/new", url.Values{"csrf": {csrfOf(t, mustGet(t, e, erin, "/s/root-ssh/new"))},
		"public_key": {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"},
		"duration":   {"requested"}, "justification": {"OPS-10"}})
	require.Equal(t, http.StatusOK, code, page)
	id := strings.TrimPrefix(u.Path, "/r/")

	page = mustGet(t, e, dana, "/r/"+id)
	code, page, u = e.post(dana, "/r/"+id+"/vote", url.Values{"csrf": {csrfOf(t, page)}, "rev": {"0"},
		"choice": {"approve"}, "duration": {"requested"}, "f.account": {"app"}})
	require.Equal(t, http.StatusOK, code, page)
	assert.Equal(t, "/r/"+id, u.Path)
	assert.Equal(t, "login", e.idp.LastAuthorize.Get("prompt"), "a fresh sign-in for the vote")
	assert.True(t, strings.HasPrefix(e.idp.LastAuthorize.Get("nonce"), "ae3."), "nonce bound to the vote")
	req, err := e.st.Request(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, req.Result)
	assert.Equal(t, "approved", req.Result.Status)

	task, err := e.st.ClaimTask(ctx, x.ID, "", nil)
	require.NoError(t, err)
	require.NotNil(t, task)
	require.Len(t, task.Evidence, 1)
	ev := &executor.EvidenceConfig{Issuer: e.idp.URL, ClientID: e.idp.ClientID}
	require.NoError(t, executor.VerifyEvidence(ctx, ev, *task))
	forged := *task
	forged.Scope = maps.Clone(task.Scope)
	forged.Scope["account"] = raw("root")
	assert.Error(t, executor.VerifyEvidence(ctx, ev, forged), "the approver narrowed to app")
}
