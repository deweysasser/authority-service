package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func sshSchema() scope.Schema {
	return scope.Schema{Fields: []scope.Field{
		{Name: "hosts", Type: scope.TypeSet, Items: []scope.Item{{Key: "db-1"}, {Key: "db-2"}}, Requested: raw([]string{"db-1", "db-2"})},
		{Name: "account", Type: scope.TypeLevel, Values: []string{"app", "deploy", "root"}, Requested: raw("deploy")},
		{Name: PublicKeyField, Type: scope.TypeText, Requested: raw("")},
	}}
}

type wfFixture struct {
	*fixture
	exec ExecutorInfo
}

// workflowFixture: instance prod-ssh (group prod), an approved executor in
// that group, and standing request prod-ssh (1 of alice, bob) that carl may
// file.
func workflowFixture(t *testing.T) *wfFixture {
	t.Helper()
	f := setup(t)
	withSealer(t, f)
	ctx := context.Background()
	require.NoError(t, f.s.GrantRole(ctx, AdminCLI, f.alice.ID, RoleAdmin))
	_, err := f.s.PutInstance(ctx, AdminCLI, "prod-ssh", InstanceInput{Type: "ssh-authorized-keys", Group: "prod",
		Limits: InstanceLimits{MaxDuration: scope.Duration(8 * time.Hour)}})
	require.NoError(t, err)
	e, _, err := f.s.RegisterExecutor(ctx, "zone-a", "")
	require.NoError(t, err)
	e, err = f.s.SetExecutor(ctx, AdminCLI, e.ID, "approve", []string{"prod"})
	require.NoError(t, err)
	_, err = f.s.CreateStanding(ctx, human(f.alice), StandingInput{Client: "broker", Key: "prod-ssh",
		Panel: []string{"alice", "bob"}, Quorum: 1, Title: "Prod SSH", Scope: sshSchema(), Workflow: "prod-ssh",
		Duration:   &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour), Required: true},
		Requesters: &Requesters{Humans: []string{"*"}}})
	require.NoError(t, err)
	return &wfFixture{fixture: f, exec: e}
}

func (f *wfFixture) file(t *testing.T) Request {
	t.Helper()
	r, _, err := f.s.FileCase(context.Background(), human(f.carl), "prod-ssh", NewRequest{Justification: "OPS-1",
		PublicKey: testKey, Scope: ValuesScope(scope.Values{"hosts": raw([]string{"db-2"})}),
		Duration: &scope.DurationPolicy{Requested: scope.Duration(time.Hour)}}, "")
	require.NoError(t, err)
	return r
}

func (f *wfFixture) approve(t *testing.T, id string) {
	t.Helper()
	_, err := f.s.Vote(context.Background(), VoteInput{RequestID: id, ActorID: f.alice.ID, Approve: true})
	require.NoError(t, err)
}

func (f *wfFixture) claim(t *testing.T) *workflow.Task {
	t.Helper()
	task, err := f.s.ClaimTask(context.Background(), f.exec.ID, "test", nil)
	require.NoError(t, err)
	return task
}

func (f *wfFixture) grant(t *testing.T, id string) Grant {
	t.Helper()
	g, err := f.s.GrantFor(context.Background(), id)
	require.NoError(t, err)
	return g
}

func TestWorkflowStandingValidation(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	_, _, err := f.s.CreateClient(ctx, AdminCLI, "bob", "bobs")
	require.NoError(t, err)
	base := StandingInput{Client: "broker", Key: "x", Panel: []string{"alice"}, Title: "x", Workflow: "prod-ssh",
		Scope: sshSchema(), Duration: &scope.DurationPolicy{Requested: scope.Duration(time.Hour), Required: true}}

	// Only admins bind workflows: the panel decides what executors do.
	_, err = f.s.CreateStanding(ctx, human(f.bob), StandingInput{Client: "bobs", Key: "y", Panel: []string{"bob"},
		Title: "y", Workflow: "prod-ssh", Scope: sshSchema(), Duration: base.Duration})
	assert.ErrorIs(t, err, ErrForbidden)
	in := base
	in.Workflow = ""
	_, err = f.s.CreateStanding(ctx, human(f.bob), StandingInput{Client: "bobs", Key: "z", Panel: []string{"bob"}, Title: "z"})
	require.NoError(t, err)
	_, err = f.s.UpdateStanding(ctx, human(f.bob), "z", StandingInput{Panel: []string{"bob"}, Title: "z", Workflow: "prod-ssh",
		Scope: sshSchema(), Duration: base.Duration})
	assert.ErrorIs(t, err, ErrForbidden, "nor bolt one on later")

	in = base
	in.Workflow = "nope"
	_, err = f.s.CreateStanding(ctx, human(f.alice), in)
	assert.ErrorIs(t, err, ErrInvalid)

	in = base
	in.Scope = accessSchema()
	_, err = f.s.CreateStanding(ctx, human(f.alice), in)
	assert.ErrorContains(t, err, "public_key")

	in = base
	in.Duration = &scope.DurationPolicy{Requested: scope.Duration(9 * time.Hour), Required: true}
	_, err = f.s.CreateStanding(ctx, human(f.alice), in)
	assert.ErrorContains(t, err, "limit")

	in = base
	in.Duration = nil
	_, err = f.s.CreateStanding(ctx, human(f.alice), in)
	assert.ErrorContains(t, err, "required duration")
}

func TestGrantLifecycle(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	assert.Nil(t, f.claim(t), "nothing until approved")
	_, err := f.s.GrantFor(ctx, r.ID)
	assert.ErrorIs(t, err, ErrNotFound)

	f.approve(t, r.ID)
	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateProvisioning, g.State)

	task := f.claim(t)
	require.NotNil(t, task)
	assert.Equal(t, workflow.KindGrant, task.Kind)
	assert.Equal(t, "prod-ssh", task.Instance)
	assert.Equal(t, "ssh-authorized-keys", task.Type)
	assert.Equal(t, testKey, task.PublicKey)
	assert.Equal(t, "carl", task.Requester.Name)
	assert.JSONEq(t, `["db-2"]`, string(task.Scope["hosts"]))
	require.NotNil(t, task.ValidUntil)
	assert.Equal(t, f.clk.Now().Add(time.Hour), *task.ValidUntil)
	assert.Nil(t, f.claim(t), "one lease at a time")

	// Heartbeats extend; outcomes land.
	f.clk.Add(time.Minute)
	_, err = f.s.Heartbeat(ctx, f.exec.ID, task.LeaseID)
	require.NoError(t, err)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{
		Installed: json.RawMessage(`{"hosts":["db-2"],"account":"deploy"}`), Artifact: "cert-bytes", Details: "on db-2"}))
	g = f.grant(t, r.ID)
	assert.Equal(t, workflow.StateActive, g.State)
	assert.True(t, g.Artifact)
	assert.Equal(t, "on db-2", g.Details)

	// Fencing: the lease is gone.
	assert.ErrorIs(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}), ErrLeaseGone)
	_, err = f.s.Heartbeat(ctx, f.exec.ID, task.LeaseID)
	assert.ErrorIs(t, err, ErrLeaseGone)

	// Only the requester reads the artifact.
	art, err := f.s.Artifact(ctx, human(f.carl), r.ID)
	require.NoError(t, err)
	assert.Equal(t, "cert-bytes", art)
	_, err = f.s.Artifact(ctx, human(f.alice), r.ID)
	assert.ErrorIs(t, err, ErrNotFound)

	// Reconcile sees it.
	active, err := f.s.ActiveGrants(ctx, f.exec.ID, "prod-ssh", "", 100)
	require.NoError(t, err)
	require.Len(t, active, 1)
	assert.Equal(t, g.ID, active[0].GrantID)

	// A narrowing vote change updates the grant.
	d := 30 * time.Minute
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Duration: &d, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Equal(t, workflow.StateUpdating, f.grant(t, r.ID).State)
	task = f.claim(t)
	require.NotNil(t, task)
	assert.Equal(t, workflow.KindUpdate, task.Kind)
	assert.JSONEq(t, `{"hosts":["db-2"],"account":"deploy"}`, string(task.Installed))
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: task.Installed}))
	assert.Equal(t, workflow.StateActive, f.grant(t, r.ID).State)

	// The requester relinquishes: the result lapses, revoke follows.
	got, err := f.s.Relinquish(ctx, human(f.carl), r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, got.State)
	assert.Equal(t, ReasonRelinquished, got.Result.Reason)
	assert.Equal(t, workflow.StateRevoking, f.grant(t, r.ID).State)
	task = f.claim(t)
	require.NotNil(t, task)
	assert.Equal(t, workflow.KindRevoke, task.Kind)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}))
	g = f.grant(t, r.ID)
	assert.Equal(t, workflow.StateRevoked, g.State)
	assert.False(t, g.Artifact, "artifact deleted at revoke")
	_, err = f.s.Artifact(ctx, human(f.carl), r.ID)
	assert.ErrorIs(t, err, ErrNotFound)
	active, err = f.s.ActiveGrants(ctx, f.exec.ID, "prod-ssh", "", 100)
	require.NoError(t, err)
	assert.Empty(t, active)

	audit, err := f.s.Audit(ctx, "grant.")
	require.NoError(t, err)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
	}
	assert.Equal(t, []string{"grant.provision", "grant.update", "grant.revoke"}, actions)
}

func TestRevokeWaitsForRunningGrant(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NotNil(t, task)

	// End now while the grant is running.
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, EndNow: true, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Nil(t, f.claim(t), "the revoke waits for the running grant")
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{"x":1}`)}))
	assert.Equal(t, workflow.StateRevoking, f.grant(t, r.ID).State, "a superseded grant doesn't go active")

	rev := f.claim(t)
	require.NotNil(t, rev)
	assert.Equal(t, workflow.KindRevoke, rev.Kind)
	assert.JSONEq(t, `{"x":1}`, string(rev.Installed), "revoke knows what was installed")
}

func TestRevokeWithoutAttemptIsImmediate(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Equal(t, workflow.StateRevoked, f.grant(t, r.ID).State)
	assert.Nil(t, f.claim(t))
}

func TestLeaseExpiryAndExecutorGroups(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	other, _, err := f.s.RegisterExecutor(ctx, "zone-b", "")
	require.NoError(t, err)
	_, err = f.s.ClaimTask(ctx, other.ID, "", nil)
	assert.ErrorIs(t, err, ErrForbidden, "pending executors claim nothing")
	_, err = f.s.SetExecutor(ctx, AdminCLI, other.ID, "approve", []string{"staging"})
	require.NoError(t, err)

	r := f.file(t)
	f.approve(t, r.ID)
	task, err := f.s.ClaimTask(ctx, other.ID, "", nil)
	require.NoError(t, err)
	assert.Nil(t, task, "wrong group")
	_, err = f.s.ActiveGrants(ctx, other.ID, "prod-ssh", "", 10)
	assert.ErrorIs(t, err, ErrNotFound)

	task, err = f.s.ClaimTask(ctx, f.exec.ID, "", []string{"other-instance"})
	require.NoError(t, err)
	assert.Nil(t, task, "instance filter")

	first := f.claim(t)
	require.NotNil(t, first)
	f.clk.Add(LeaseTTL + time.Second)
	second := f.claim(t)
	require.NotNil(t, second, "an expired lease is claimable again")
	assert.NotEqual(t, first.LeaseID, second.LeaseID)
	assert.ErrorIs(t, f.s.CompleteTask(ctx, f.exec.ID, first.LeaseID, workflow.Outcome{}), ErrLeaseGone, "fenced")
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, second.LeaseID, workflow.Outcome{}))

	// Suspending releases leases and stops claims.
	_, err = f.s.SetExecutor(ctx, AdminCLI, f.exec.ID, "suspend", nil)
	require.NoError(t, err)
	_, err = f.s.ClaimTask(ctx, f.exec.ID, "", nil)
	assert.ErrorIs(t, err, ErrForbidden)
}

func TestGrantFailureAndRetry(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	verifiedSignal(t, f.fixture, f.carl.ID, "+15550000003")
	verifiedSignal(t, f.fixture, f.alice.ID, "+15550000001")
	drain(t, f.fixture)
	r := f.file(t)
	f.approve(t, r.ID)
	drain(t, f.fixture)

	task := f.claim(t)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "db-2 unreachable", Retryable: true}))
	assert.Equal(t, workflow.StateProvisioning, f.grant(t, r.ID).State)
	assert.Nil(t, f.claim(t), "backing off")
	f.clk.Add(11 * time.Second)
	task = f.claim(t)
	require.NotNil(t, task)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "db-2 unreachable", Retryable: true}))

	// Past the retry limit it fails, and people hear about it.
	f.clk.Add(DefaultGrantRetryLimit)
	task = f.claim(t)
	require.NotNil(t, task)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "db-2 unreachable", Retryable: true}))
	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateFailed, g.State)
	assert.Equal(t, "db-2 unreachable", g.LastError)
	evs := events(drain(t, f.fixture))
	assert.Contains(t, evs, "channel:grant_failed")
	assert.Len(t, evs, 2, "requester and approver (who is also the owner)")

	// Only the requester or an admin retries.
	assert.ErrorIs(t, f.s.RetryGrant(ctx, human(f.bob), false, r.ID), ErrNotFound)
	require.NoError(t, f.s.RetryGrant(ctx, human(f.carl), false, r.ID))
	assert.Equal(t, workflow.StateProvisioning, f.grant(t, r.ID).State)
	task = f.claim(t)
	require.NotNil(t, task)
	require.Equal(t, workflow.KindRevoke, task.Kind, "the failed attempt's cleanup first")
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}))
	task = f.claim(t)
	require.NotNil(t, task)
	require.Equal(t, workflow.KindGrant, task.Kind)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}))
	assert.Contains(t, events(drain(t, f.fixture)), "channel:grant_active")

	// A permanent failure fails at once.
	r2 := f.file(t)
	f.approve(t, r2.ID)
	task = f.claim(t)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "over local limit"}))
	assert.Equal(t, workflow.StateFailed, f.grant(t, r2.ID).State)
}

func TestRevokeNeverGivesUp(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	require.NoError(t, f.s.GrantRole(ctx, AdminCLI, f.bob.ID, RoleAdmin))
	verifiedSignal(t, f.fixture, f.bob.ID, "+15550000002")
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{}`)}))
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	drain(t, f.fixture)

	for i := 0; i < 8; i++ {
		task = f.claim(t)
		require.NotNil(t, task, "attempt %d", i)
		require.Equal(t, workflow.KindRevoke, task.Kind)
		require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "host down", Retryable: true}))
		f.clk.Add(5 * time.Minute)
	}
	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateRevokeFailed, g.State)
	items := drain(t, f.fixture)
	var urgent int
	for _, it := range items {
		if it.Event == NRevokeFailed {
			urgent++
			assert.True(t, it.Urgent)
		}
	}
	assert.Equal(t, 1, urgent, "admin bob hears once")
	_, failed, err := f.s.GrantStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, failed)

	// It still succeeds eventually.
	task = f.claim(t)
	require.NotNil(t, task)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}))
	assert.Equal(t, workflow.StateRevoked, f.grant(t, r.ID).State)
	got, err := f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqClosed, got.State, "a workflow request closes when its grant is revoked")
}

func TestRevokeAlarmWithoutExecutor(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{}))
	f.clk.Add(2 * time.Hour) // lapses
	_, err := f.s.RunTimers(ctx)
	require.NoError(t, err)
	assert.Equal(t, workflow.StateRevoking, f.grant(t, r.ID).State)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	assert.Equal(t, workflow.StateRevoking, f.grant(t, r.ID).State)
	f.clk.Add(DefaultRevokeAlertAfter + time.Second)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	assert.Equal(t, workflow.StateRevokeFailed, f.grant(t, r.ID).State, "no executor came")
}

// TestEvidenceRequired: on an evidence instance a human approval needs an
// ID token whose nonce is bound to exactly that vote; rejects don't.
func TestEvidenceRequired(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	_, err := f.s.PutInstance(ctx, AdminCLI, "prod-ssh", InstanceInput{Type: "ssh-authorized-keys", Group: "prod",
		Limits: InstanceLimits{MaxDuration: scope.Duration(8 * time.Hour), Evidence: "bogus"}})
	assert.ErrorIs(t, err, ErrInvalid)
	_, err = f.s.PutInstance(ctx, AdminCLI, "prod-ssh", InstanceInput{Type: "ssh-authorized-keys", Group: "prod",
		Limits: InstanceLimits{MaxDuration: scope.Duration(8 * time.Hour), Evidence: workflow.EvidenceOIDC}})
	require.NoError(t, err)
	r := f.file(t)

	in := VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true}
	_, err = f.s.Vote(ctx, in)
	var need *EvidenceNeeded
	require.ErrorAs(t, err, &need)
	assert.ErrorIs(t, err, ErrEvidence)
	assert.Nil(t, f.claim(t), "nothing recorded")

	jwt := func(nonce string) string {
		p, _ := json.Marshal(map[string]string{"nonce": nonce})
		return "e30." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	}
	// A token made for a different vote (here: a narrower one) is refused.
	narrow := in
	narrow.Scope = scope.Values{"account": raw("app")}
	_, err = f.s.Vote(ctx, narrow)
	require.ErrorAs(t, err, &need)
	in.Evidence = jwt(need.Nonce)
	_, err = f.s.Vote(ctx, in)
	assert.ErrorIs(t, err, ErrEvidence)
	assert.NotErrorAs(t, err, &need)

	narrow.Evidence = jwt(need.Nonce)
	_, err = f.s.Vote(ctx, narrow)
	require.NoError(t, err)
	task := f.claim(t)
	require.NotNil(t, task)
	require.Len(t, task.Evidence, 1)
	assert.Equal(t, narrow.Evidence, task.Evidence[0].Token)
	assert.Equal(t, time.Hour.Milliseconds(), task.Evidence[0].DurationMS)
	require.NotNil(t, task.Schema)

	// Rejects need none.
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.bob.ID})
	require.NoError(t, err)
}

// TestReapprovalDuringRevokeReprovisions: a result flipping back to
// approved while the revoke runs provisions again instead of closing an
// approved request with nothing granted.
func TestReapprovalDuringRevokeReprovisions(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{"x":1}`)}))
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	rev := f.claim(t)
	require.Equal(t, workflow.KindRevoke, rev.Kind)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, ExpectedRev: 2})
	require.NoError(t, err)
	assert.Equal(t, workflow.StateRevoking, f.grant(t, r.ID).State)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, rev.LeaseID, workflow.Outcome{}))

	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateProvisioning, g.State)
	req, err := f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqApproved, req.State, "not closed")
	next := f.claim(t)
	require.NotNil(t, next)
	assert.Equal(t, workflow.KindGrant, next.Kind)
}

// TestFailedUpdateFailsClosed: an update that gives up takes back what
// the wider grant installed; the grant stays failed with its reason.
func TestFailedUpdateFailsClosed(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{"wide":1}`)}))
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, ExpectedRev: 1,
		Scope: scope.Values{"account": raw("app")}})
	require.NoError(t, err)
	up := f.claim(t)
	require.Equal(t, workflow.KindUpdate, up.Kind)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, up.LeaseID, workflow.Failure{Reason: "host gone"}))
	assert.Equal(t, workflow.StateFailed, f.grant(t, r.ID).State)

	clean := f.claim(t)
	require.NotNil(t, clean)
	assert.Equal(t, workflow.KindRevoke, clean.Kind)
	assert.JSONEq(t, `{"wide":1}`, string(clean.Installed))
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, clean.LeaseID, workflow.Outcome{}))
	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateFailed, g.State)
	assert.Equal(t, "host gone", g.LastError)
	require.NoError(t, f.s.RetryGrant(ctx, human(f.carl), false, r.ID), "Retry is still offered")
}

// TestStuckGrantFails: with no executor claiming it, a grant fails after
// the retry limit instead of provisioning forever; a new approval
// revision retries it.
func TestStuckGrantFails(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	f.clk.Add(DefaultGrantRetryLimit - time.Minute)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	assert.Equal(t, workflow.StateProvisioning, f.grant(t, r.ID).State, "not yet")
	f.clk.Add(2 * time.Minute)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	g := f.grant(t, r.ID)
	assert.Equal(t, workflow.StateFailed, g.State)
	assert.Contains(t, g.LastError, "retry limit")
	assert.Nil(t, f.claim(t), "nothing was ever attempted: no cleanup revoke")
	f.clk.Add(30 * time.Minute)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	assert.Equal(t, workflow.StateFailed, f.grant(t, r.ID).State, "and no false revoke alarm")

	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, ExpectedRev: 1,
		Scope: scope.Values{"account": raw("app")}})
	require.NoError(t, err)
	assert.Equal(t, workflow.StateProvisioning, f.grant(t, r.ID).State, "a new revision retries")
}

// TestCleanupRevokeRunsBeforeRetry: re-provisioning a failed grant keeps
// the cleanup revoke, which runs first; a live lease isn't swept as stuck.
func TestCleanupRevokeRunsBeforeRetry(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "half done"}))
	require.Equal(t, workflow.StateFailed, f.grant(t, r.ID).State)

	require.NoError(t, f.s.RetryGrant(ctx, human(f.carl), false, r.ID))
	first := f.claim(t)
	require.NotNil(t, first)
	assert.Equal(t, workflow.KindRevoke, first.Kind, "the cleanup isn't superseded and runs first")

	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, first.LeaseID, workflow.Outcome{}))

	// A grant task created long ago but leased now (its executor is alive)
	// isn't swept as stuck.
	f.clk.Add(DefaultGrantRetryLimit + time.Minute)
	next := f.claim(t)
	require.NotNil(t, next)
	assert.Equal(t, workflow.KindGrant, next.Kind)
	require.NoError(t, f.s.RunGrantTimers(ctx))
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, next.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{"x":1}`)}),
		"its lease survived the stuck sweep")
	assert.Equal(t, workflow.StateActive, f.grant(t, r.ID).State)
}

// TestFailedGrantThenRejectedIsRevoked: a failed grant whose result is then
// rejected ends revoked and the request closes, whether nothing was ever
// attempted or its cleanup went through revoke_failed first.
func TestFailedGrantThenRejectedIsRevoked(t *testing.T) {
	reject := func(t *testing.T, f *wfFixture, id string) {
		_, err := f.s.Vote(context.Background(), VoteInput{RequestID: id, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
		require.NoError(t, err)
	}
	t.Run("never attempted", func(t *testing.T) {
		f := workflowFixture(t)
		ctx := context.Background()
		r := f.file(t)
		f.approve(t, r.ID)
		f.clk.Add(DefaultGrantRetryLimit + time.Minute)
		require.NoError(t, f.s.RunGrantTimers(ctx))
		require.Equal(t, workflow.StateFailed, f.grant(t, r.ID).State)
		reject(t, f, r.ID)
		g := f.grant(t, r.ID)
		assert.Equal(t, workflow.StateRevoked, g.State)
		assert.Contains(t, g.LastError, "retry limit", "the failure stays on record")
		req, err := f.s.Request(ctx, r.ID)
		require.NoError(t, err)
		assert.Equal(t, ReqClosed, req.State)
	})
	t.Run("cleanup alarmed, then done", func(t *testing.T) {
		f := workflowFixture(t)
		ctx := context.Background()
		r := f.file(t)
		f.approve(t, r.ID)
		task := f.claim(t)
		require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "half done"}))
		require.Equal(t, workflow.StateFailed, f.grant(t, r.ID).State)

		// The cleanup revoke hangs past the alert window: revoke_failed.
		f.clk.Add(DefaultRevokeAlertAfter + time.Minute)
		require.NoError(t, f.s.RunGrantTimers(ctx))
		require.Equal(t, workflow.StateRevokeFailed, f.grant(t, r.ID).State, "a stuck cleanup alarms")

		reject(t, f, r.ID)
		cleanup := f.claim(t)
		require.NotNil(t, cleanup)
		require.Equal(t, workflow.KindRevoke, cleanup.Kind)
		require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, cleanup.LeaseID, workflow.Outcome{}))
		assert.Equal(t, workflow.StateRevoked, f.grant(t, r.ID).State, "rejected: revoked, not failed")
	})
	t.Run("cleanup alarmed, still approved: back to failed", func(t *testing.T) {
		f := workflowFixture(t)
		ctx := context.Background()
		r := f.file(t)
		f.approve(t, r.ID)
		task := f.claim(t)
		require.NoError(t, f.s.FailTask(ctx, f.exec.ID, task.LeaseID, workflow.Failure{Reason: "half done"}))
		f.clk.Add(DefaultRevokeAlertAfter + time.Minute)
		require.NoError(t, f.s.RunGrantTimers(ctx))
		require.Equal(t, workflow.StateRevokeFailed, f.grant(t, r.ID).State)
		cleanup := f.claim(t)
		require.NotNil(t, cleanup)
		require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, cleanup.LeaseID, workflow.Outcome{}))
		g := f.grant(t, r.ID)
		assert.Equal(t, workflow.StateFailed, g.State, "Retry is offered again")
		assert.Equal(t, "half done", g.LastError)
	})
}

// TestPurgeSparesLiveGrants: a closed request whose grant is still live
// (or whose result is still in force) keeps its votes' evidence and its
// body, however old; once revoked and expired, it is purged.
func TestPurgeSparesLiveGrants(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	r := f.file(t)
	f.approve(t, r.ID)
	task := f.claim(t)
	require.NoError(t, f.s.CompleteTask(ctx, f.exec.ID, task.LeaseID, workflow.Outcome{Installed: json.RawMessage(`{}`)}))
	_, err := f.s.CloseRequest(ctx, f.client.ID, r.ID, nil, "")
	if err != nil {
		// Requests filed as cases close through their owner; force it.
		_, err = f.s.w.ExecContext(ctx, `UPDATE requests SET state = 'closed', closed_at = ? WHERE id = ?`, toMS(f.clk.Now()), r.ID)
	}
	require.NoError(t, err)
	f.clk.Add(30 * time.Minute)
	n, err := f.s.PurgeResolved(ctx, time.Minute)
	require.NoError(t, err)
	assert.Zero(t, n, "the grant is active and the result in force")

	f.clk.Add(2 * time.Hour) // result lapsed, but the grant isn't revoked yet
	_, err = f.s.w.ExecContext(ctx, `UPDATE requests SET result_valid_until = ? WHERE id = ?`, toMS(f.clk.Now().Add(-time.Minute)), r.ID)
	require.NoError(t, err)
	n, err = f.s.PurgeResolved(ctx, time.Minute)
	require.NoError(t, err)
	assert.Zero(t, n, "the grant is still not revoked")

	_, err = f.s.w.ExecContext(ctx, `UPDATE grants SET state = 'revoked' WHERE request_id = ?`, r.ID)
	require.NoError(t, err)
	n, err = f.s.PurgeResolved(ctx, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
}

// TestNestedEventsInCauseOrder: a rejection that closes the request through
// its grant reaches listeners as result, then closed (and the grant's
// change), not the other way round.
func TestNestedEventsInCauseOrder(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	var got []EventKind
	f.s.AddListener(func(evs []Event) {
		for _, e := range evs {
			got = append(got, e.Kind)
		}
	})
	r := f.file(t)
	f.approve(t, r.ID)
	got = nil
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	ri, ci := slices.Index(got, EvResult), slices.Index(got, EvClosed)
	require.GreaterOrEqual(t, ri, 0, "%v", got)
	require.GreaterOrEqual(t, ci, 0, "%v", got)
	assert.Less(t, ri, ci, "result before close: %v", got)
}
