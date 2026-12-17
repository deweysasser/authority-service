package store

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/scope"
)

func human(a Actor) Principal {
	return Principal{Kind: auth.KindHuman, ID: a.ID, Name: a.Name, State: a.State}
}
func agentP(a Actor) Principal {
	return Principal{Kind: auth.KindAgent, ID: a.ID, Name: a.Name, State: a.State}
}

// standingFixture adds a 2-of-3 standing request "prod-sudo" on the
// fixture's client, with alice, bob and carl on the panel.
func standingFixture(t *testing.T, f *fixture, mutate ...func(*StandingInput)) StandingRequest {
	t.Helper()
	in := StandingInput{Client: "broker", Key: "prod-sudo", Panel: []string{"alice", "bob", "carl"}, Quorum: 2,
		Title: "Prod sudo", Question: "Grant sudo?", Scope: accessSchema(),
		Duration: &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour), Required: true}}
	for _, m := range mutate {
		m(&in)
	}
	st, err := f.s.CreateStanding(context.Background(), human(f.alice), in)
	require.NoError(t, err)
	return st
}

func seatAssignees(r Request) []string {
	var out []string
	for _, s := range r.Seats {
		out = append(out, s.Assignee.Name)
	}
	return out
}

func TestStandingCase(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	st := standingFixture(t, f)
	assert.Len(t, st.Panel, 3)

	r, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo", Justification: "OPS-1",
		Scope:    ValuesScope(scope.Values{"hosts": raw([]string{"db-1"})}),
		Duration: &scope.DurationPolicy{Requested: scope.Duration(time.Hour)}}, "")
	require.NoError(t, err)
	assert.Equal(t, "Prod sudo", r.Title)
	assert.Equal(t, "prod-sudo", r.Standing.Name)
	assert.Equal(t, 2, r.Quorum)
	assert.JSONEq(t, `["db-1"]`, string(r.Scope.Fields[0].Requested), "case narrows the standing maximum")
	assert.Equal(t, scope.Duration(time.Hour), r.Duration.Requested)

	_, _, err = f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo",
		Duration: &scope.DurationPolicy{Requested: scope.Duration(5 * time.Hour)}}, "")
	assert.ErrorIs(t, err, ErrInvalid, "longer than the standing maximum")
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "nope"}, "")
	assert.ErrorIs(t, err, ErrNotFound)

	// Another client can't file cases of it.
	other, _, err := f.s.CreateClient(ctx, AdminCLI, "bob", "other")
	require.NoError(t, err)
	_, _, err = f.s.CreateRequest(ctx, other.ID, NewRequest{Standing: "prod-sudo"}, "")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestStandingPanelMustAccept(t *testing.T) {
	f := setup(t)
	_, err := f.s.CreateHuman(context.Background(), AdminCLI, "dana", "")
	require.NoError(t, err)
	_, err = f.s.CreateStanding(context.Background(), human(f.alice), StandingInput{Client: "broker", Key: "x",
		Panel: []string{"dana"}, Title: "x"})
	assert.ErrorIs(t, err, ErrNotAccepted)
	_, err = f.s.CreateStanding(context.Background(), human(f.bob), StandingInput{Client: "broker", Key: "x",
		Panel: []string{"bob"}, Title: "x"})
	assert.ErrorIs(t, err, ErrInvalid, "bob doesn't own broker")
}

func TestStandingDelegationRoutesCases(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	standingFixture(t, f)
	bot, err := f.s.CreateAgent(ctx, AdminCLI, "db-bot", "bob")
	require.NoError(t, err)

	r1, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)
	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "routine")
	require.NoError(t, err)

	r1, err = f.s.Request(ctx, r1.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "db-bot", "carl"}, seatAssignees(r1), "pending case re-routed")
	assert.Equal(t, []string{"bob", "db-bot"}, []string{r1.Seats[1].Chain[0].Name, r1.Seats[1].Chain[1].Name})

	r2, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "db-bot", "carl"}, seatAssignees(r2), "new case routed")

	// The agent votes the seat; bob can still override it.
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r2.ID, ActorID: bot.ID, Approve: true})
	require.NoError(t, err)
	r2, err = f.s.Vote(ctx, VoteInput{RequestID: r2.ID, ActorID: f.bob.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Equal(t, "bob", r2.Seats[1].Vote.By.Name)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r2.ID, ActorID: bot.ID, Approve: true, ExpectedRev: 2})
	assert.ErrorIs(t, err, ErrForbidden, "an agent never changes a human's vote")

	// Revoking routes back.
	ds, err := f.s.Delegations(ctx, f.bob.ID)
	require.NoError(t, err)
	require.Len(t, ds, 1)
	require.NoError(t, f.s.RevokeDelegation(ctx, human(f.bob), ds[0].ID))
	r1, err = f.s.Request(ctx, r1.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "bob", "carl"}, seatAssignees(r1))
}

func TestRequestDelegationRules(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.s.CreateHuman(ctx, AdminCLI, "dana", "")
	require.NoError(t, err)
	nr := accessRequest("alice", "bob")
	nr.Quorum = 2
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)

	_, err = f.s.Delegate(ctx, human(f.alice), r.ID, "bob", "")
	assert.ErrorIs(t, err, ErrAlreadySeated, "one actor, one seat")

	r, err = f.s.Delegate(ctx, human(f.alice), r.ID, "dana", "you know this system")
	require.NoError(t, err)
	assert.Equal(t, []string{"dana", "bob"}, seatAssignees(r))

	// dana may re-delegate; a cycle back to alice is refused.
	_, err = f.s.Delegate(ctx, human(f.alice), r.ID, "dana", "")
	require.NoError(t, err, "re-pointing to the same delegate is fine")
	dana, err := f.s.ActorByName(ctx, "dana")
	require.NoError(t, err)
	_, err = f.s.Delegate(ctx, human(dana), r.ID, "alice", "")
	assert.ErrorIs(t, err, ErrDelegationCycle)

	// carl isn't on the request at all.
	_, err = f.s.Delegate(ctx, human(f.carl), r.ID, "dana", "")
	assert.ErrorIs(t, err, ErrNotFound)

	// Alice can still vote her seat through dana.
	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	require.NoError(t, err)
	assert.Equal(t, "alice", r.Seats[0].Vote.By.Name)
}

func TestEscalateAndSuspend(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	standingFixture(t, f)
	bot, err := f.s.CreateAgent(ctx, AdminCLI, "db-bot", "bob")
	require.NoError(t, err)
	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "")
	require.NoError(t, err)
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)

	r, err = f.s.Escalate(ctx, agentP(bot), r.ID, "unusual host")
	require.NoError(t, err)
	assert.Equal(t, "bob", r.Seats[1].Assignee.Name)
	_, err = f.s.Escalate(ctx, human(f.alice), r.ID, "")
	assert.ErrorIs(t, err, ErrForbidden, "owners can't escalate their own seat")

	// Suspension re-routes; resume routes back.
	r2, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)
	assert.Equal(t, "db-bot", r2.Seats[1].Assignee.Name)
	_, err = f.s.SetActorState(ctx, AdminCLI, bot.ID, "suspend")
	require.NoError(t, err)
	r2, _ = f.s.Request(ctx, r2.ID)
	assert.Equal(t, "bob", r2.Seats[1].Assignee.Name)
	_, err = f.s.SetActorState(ctx, AdminCLI, bot.ID, "resume")
	require.NoError(t, err)
	r2, _ = f.s.Request(ctx, r2.ID)
	assert.Equal(t, "db-bot", r2.Seats[1].Assignee.Name)
	_, err = f.s.SetActorState(ctx, AdminCLI, bot.ID, "approve")
	assert.ErrorIs(t, err, ErrConflict)
}

func TestRequesterSelfExclusion(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	standingFixture(t, f, func(in *StandingInput) {
		in.Requesters = &Requesters{Humans: []string{"*"}}
	})
	r, _, err := f.s.FileCase(ctx, human(f.carl), "prod-sudo", NewRequest{Justification: "need it"}, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "bob"}, seatAssignees(r), "carl's own seat dropped")
	assert.Equal(t, "carl", r.RequestedBy.Name)
	assert.True(t, r.CanSee(f.carl.ID))
	assert.False(t, r.MaySeat(f.carl.ID))

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.carl.ID, Approve: true})
	assert.ErrorIs(t, err, ErrNotFound)

	// carl's delegate can't sit on carl's request either.
	_, err = f.s.DelegateStanding(ctx, human(f.alice), "prod-sudo", "carl", "")
	require.NoError(t, err)
	r, _, err = f.s.FileCase(ctx, human(f.carl), "prod-sudo", NewRequest{}, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"alice", "bob"}, seatAssignees(r))

	// 3-of-3 can't survive self-exclusion.
	_, err = f.s.UpdateStanding(ctx, human(f.alice), "prod-sudo", StandingInput{Panel: []string{"alice", "bob", "carl"},
		Quorum: 3, Title: "Prod sudo", Scope: accessSchema(), Requesters: &Requesters{Humans: []string{"*"}}})
	require.NoError(t, err)
	_, _, err = f.s.FileCase(ctx, human(f.carl), "prod-sudo", NewRequest{}, "")
	assert.ErrorIs(t, err, ErrNotEnoughApprovers)

	// Not a listed requester → not found.
	_, err = f.s.UpdateStanding(ctx, human(f.alice), "prod-sudo", StandingInput{Panel: []string{"alice", "bob", "carl"},
		Quorum: 1, Title: "Prod sudo", Scope: accessSchema(), Requesters: &Requesters{Humans: []string{"bob"}}})
	require.NoError(t, err)
	_, _, err = f.s.FileCase(ctx, human(f.carl), "prod-sudo", NewRequest{}, "")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestStepUp(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	nr := accessRequest("alice")
	fa := scope.Duration(10 * time.Minute)
	nr.FreshAuth = &fa
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	old := f.clk.Now().Add(-time.Hour)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, AuthTime: &old,
		MaxAuthAge: 12 * time.Hour})
	assert.ErrorIs(t, err, ErrStepUp)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	assert.ErrorIs(t, err, ErrStepUp, "no sign-in time")
	fresh := f.clk.Now().Add(-time.Minute)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, AuthTime: &fresh})
	require.NoError(t, err)
}

func TestEvents(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var mu sync.Mutex
	var got []EventKind
	f.s.AddListener(func(evs []Event) {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range evs {
			got = append(got, e.Kind)
		}
	})
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	require.NoError(t, err)
	_, err = f.s.CloseRequest(ctx, f.client.ID, r.ID, nil, "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.Error(t, err)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []EventKind{EvAssigned, EvCreated, EvVote, EvResult, EvClosed}, got,
		"failed changes emit nothing")
}

func TestAgentRegistration(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, tok, err := f.s.RegisterAgent(ctx, "ci-bot", "runs deploys", "bob")
	require.NoError(t, err)
	p, err := f.s.Authenticate(ctx, tok)
	require.NoError(t, err)
	assert.False(t, p.Active())
	_, err = f.s.SetActorState(ctx, AdminCLI, a.ID, "approve")
	require.NoError(t, err)
	p, err = f.s.Authenticate(ctx, tok)
	require.NoError(t, err)
	assert.True(t, p.Active())
	_, _, err = f.s.RegisterAgent(ctx, "x", "", "nobody")
	assert.ErrorIs(t, err, ErrInvalid)

	require.NoError(t, f.s.GrantRole(ctx, AdminCLI, f.alice.ID, RoleViewAll))
	assert.True(t, f.s.HasRole(ctx, f.alice.ID, RoleViewAll))
	assert.False(t, f.s.HasRole(ctx, f.alice.ID, RoleActorAdmin))
	assert.Error(t, f.s.GrantRole(ctx, AdminCLI, a.ID, RoleAdmin), "agents hold no roles")
}

func TestFreshAuthNeverRoutesToAgents(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	fa := scope.Duration(10 * time.Minute)
	standingFixture(t, f, func(in *StandingInput) { in.FreshAuth = &fa })
	_, err := f.s.CreateAgent(ctx, AdminCLI, "db-bot", "bob")
	require.NoError(t, err)
	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "")
	require.NoError(t, err)
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)
	assert.Equal(t, "bob", r.Seats[1].Assignee.Name, "the seat stays with the human")
}

// TestRevokedDelegateLosesSeatOnResolvedRequest: an approved request stays
// open to revision, and an unvoted seat there can still veto; revoking the
// delegation takes that seat back from the delegate too.
func TestRevokedDelegateLosesSeatOnResolvedRequest(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	standingFixture(t, f)
	_, err := f.s.CreateAgent(ctx, AdminCLI, "db-bot", "bob")
	require.NoError(t, err)
	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "routine")
	require.NoError(t, err)
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, NewRequest{Standing: "prod-sudo"}, "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	require.NoError(t, err)
	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.carl.ID, Approve: true})
	require.NoError(t, err)
	require.Equal(t, ReqApproved, r.State)
	require.Equal(t, "db-bot", seatAssignees(r)[1])

	ds, err := f.s.Delegations(ctx, f.bob.ID)
	require.NoError(t, err)
	verifiedSignal(t, f, f.bob.ID, "+15550000002") // bob would hear of an assignment
	drain(t, f)
	require.NoError(t, f.s.RevokeDelegation(ctx, human(f.bob), ds[0].ID))
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, "bob", seatAssignees(r)[1], "the seat went back to its owner")
	assert.Equal(t, ReqApproved, r.State)
	assert.NotContains(t, events(drain(t, f)), "channel:assigned", "no please-vote notice on a decided request")

	// Rejected requests too; closed ones are left alone.
	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "again")
	require.NoError(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, "db-bot", seatAssignees(r)[1])
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	require.NoError(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, ReqRejected, r.State)
	ds, err = f.s.Delegations(ctx, f.bob.ID)
	require.NoError(t, err)
	require.NoError(t, f.s.RevokeDelegation(ctx, human(f.bob), ds[0].ID))
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, "bob", seatAssignees(r)[1], "rejected: the seat goes back too")

	_, err = f.s.DelegateStanding(ctx, human(f.bob), "prod-sudo", "db-bot", "third")
	require.NoError(t, err)
	_, err = f.s.CloseRequest(ctx, f.client.ID, r.ID, nil, "")
	require.NoError(t, err)
	ds, err = f.s.Delegations(ctx, f.bob.ID)
	require.NoError(t, err)
	require.NoError(t, f.s.RevokeDelegation(ctx, human(f.bob), ds[0].ID))
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, "db-bot", seatAssignees(r)[1], "closed requests aren't re-routed")
}
