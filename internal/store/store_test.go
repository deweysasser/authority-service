package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/scope"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fixture struct {
	s                *Store
	clk              *clock
	alice, bob, carl Actor
	client           Client
	clientToken      string
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	clk := &clock{t: time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)}
	s, err := Open(ctx, Config{Path: filepath.Join(t.TempDir(), "a.db"), Now: clk.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	f := &fixture{s: s, clk: clk}
	f.alice, err = s.CreateHuman(ctx, AdminCLI, "alice", "alice@example.com")
	require.NoError(t, err)
	f.bob, err = s.CreateHuman(ctx, AdminCLI, "bob", "")
	require.NoError(t, err)
	f.carl, err = s.CreateHuman(ctx, AdminCLI, "carl", "")
	require.NoError(t, err)
	f.client, f.clientToken, err = s.CreateClient(ctx, AdminCLI, "alice", "broker")
	require.NoError(t, err)
	require.NoError(t, s.AcceptClient(ctx, AdminCLI, "bob", "broker"))
	require.NoError(t, s.AcceptClient(ctx, AdminCLI, "carl", "broker"))
	return f
}

func accessSchema() scope.Schema {
	return scope.Schema{Fields: []scope.Field{
		{Name: "hosts", Type: scope.TypeSet, Items: []scope.Item{{Key: "db-1"}, {Key: "db-2"}, {Key: "db-3"}},
			Requested: raw([]string{"db-1", "db-2", "db-3"})},
		{Name: "role", Type: scope.TypeLevel, Values: []string{"read", "read-write", "admin"}, Requested: raw("admin")},
	}}
}

func accessRequest(to ...string) NewRequest {
	return NewRequest{
		To:            to,
		Title:         "Elevated access to prod databases",
		Justification: "OPS-4411",
		Question:      "Grant temporary access?",
		Scope:         SchemaScope(accessSchema()),
		Duration:      &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour), Required: true},
	}
}

// withSchema edits a one-off request's schema.
func withSchema(n *NewRequest, f func(*scope.Schema)) {
	var s scope.Schema
	_ = json.Unmarshal(n.Scope, &s)
	f(&s)
	n.Scope = SchemaScope(s)
}

func hours(n int) *time.Duration { d := time.Duration(n) * time.Hour; return &d }

func TestCreateApproveNarrowed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, replayed, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	assert.False(t, replayed)
	assert.Equal(t, ReqPending, r.State)
	assert.Regexp(t, `^[2-9A-Z]{3}-[2-9A-Z]{3}$`, r.Code)
	require.Len(t, r.Seats, 1)
	assert.Equal(t, "alice", r.Seats[0].Owner.Name)
	assert.Nil(t, r.Result)

	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true,
		Scope: scope.Values{"hosts": raw([]string{"db-2"}), "role": raw("read-write")}, Duration: hours(1),
		Note: "checking replication"})
	require.NoError(t, err)
	assert.Equal(t, ReqApproved, r.State)
	assert.Equal(t, 1, r.Revision)
	require.NotNil(t, r.Result)
	assert.JSONEq(t, `["db-2"]`, string(r.Result.Scope["hosts"]))
	assert.JSONEq(t, `"read-write"`, string(r.Result.Scope["role"]))
	assert.Equal(t, f.clk.Now().Add(time.Hour), *r.Result.ValidUntil)
	assert.Equal(t, "checking replication", r.Seats[0].Vote.Note)

	ents, err := f.s.Audit(ctx, "request.")
	require.NoError(t, err)
	var actions []string
	for _, e := range ents {
		actions = append(actions, e.Action)
		assert.NotContains(t, e.Detail, "note")
	}
	assert.Equal(t, []string{"request.create", "request.vote", "request.result"}, actions)
}

func TestRejectsWidenedScopeAndLongDuration(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	nr := accessRequest("alice")
	withSchema(&nr, func(s *scope.Schema) { s.Fields[1].Requested = raw("read") })
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true,
		Scope: scope.Values{"role": raw("admin")}})
	assert.ErrorIs(t, err, scope.ErrWidened)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Duration: hours(5)})
	assert.ErrorIs(t, err, scope.ErrDurationTooLong)

	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Nil(t, r.Seats[0].Vote, "nothing stored")
	assert.Equal(t, ReqPending, r.State)
}

func TestClientAcceptanceRequired(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.s.CreateHuman(ctx, AdminCLI, "dana", "")
	require.NoError(t, err)
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, accessRequest("dana"), "")
	assert.ErrorIs(t, err, ErrNotAccepted)
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, accessRequest("nobody"), "")
	assert.ErrorIs(t, err, ErrNotAccepted, "unknown and unaccepted look the same")
}

func TestValidation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cases := map[string]func(*NewRequest){
		"no target":          func(n *NewRequest) { n.To = nil },
		"duplicate target":   func(n *NewRequest) { n.To = Names{"bob", "bob"} },
		"panel needs quorum": func(n *NewRequest) { n.To = Names{"bob", "carl"} },
		"quorum too big":     func(n *NewRequest) { n.Quorum = 2 },
		"empty title":        func(n *NewRequest) { n.Title = " " },
		"bad priority":       func(n *NewRequest) { n.Priority = "urgent" },
		"past expiry":        func(n *NewRequest) { t := f.clk.Now(); n.ExpiresAt = &t },
		"context not object": func(n *NewRequest) { n.Context = raw([]int{1}) },
		"bad scope":          func(n *NewRequest) { withSchema(n, func(s *scope.Schema) { s.Fields[0].Type = "map" }) },
		"min human > quorum": func(n *NewRequest) { n.MinHumanApprovals = 2 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			nr := accessRequest("bob")
			mutate(&nr)
			_, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
			assert.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestIdempotency(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, replayed, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "k1")
	require.NoError(t, err)
	assert.False(t, replayed)
	b, replayed, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "k1")
	require.NoError(t, err)
	assert.True(t, replayed)
	assert.Equal(t, a.ID, b.ID)
}

func TestVoteConflictAndVisibility(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.bob.ID, Approve: true})
	assert.ErrorIs(t, err, ErrNotFound, "no seat: same as missing")

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false})
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	assert.ErrorIs(t, err, ErrVoteConflict, "second vote with expected 0")

	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Equal(t, ReqApproved, r.State, "changed mind: rejected → approved")
	assert.Equal(t, 2, r.Revision)
	assert.Len(t, r.History, 2)
}

func TestQuorumVetoAndMinHuman(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	nr := accessRequest("alice", "bob", "carl")
	nr.Quorum = 2
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)

	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Duration: hours(4)})
	require.NoError(t, err)
	assert.Equal(t, ReqPending, r.State)
	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.bob.ID, Approve: true,
		Scope: scope.Values{"hosts": raw([]string{"db-1", "db-2"})}, Duration: hours(2)})
	require.NoError(t, err)
	assert.Equal(t, ReqApproved, r.State)
	assert.JSONEq(t, `["db-1","db-2"]`, string(r.Result.Scope["hosts"]))
	assert.Equal(t, f.clk.Now().Add(2*time.Hour), *r.Result.ValidUntil)

	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.carl.ID, Approve: false, Note: "not during the freeze"})
	require.NoError(t, err)
	assert.Equal(t, ReqRejected, r.State, "late veto")
	assert.Equal(t, "veto", r.Result.Reason)
	assert.Equal(t, 2, r.Revision)
}

func TestLapseAndEndNow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Duration: hours(1)})
	require.NoError(t, err)

	changed, err := f.s.RunTimers(ctx)
	require.NoError(t, err)
	assert.Empty(t, changed)

	f.clk.Add(time.Hour)
	changed, err = f.s.RunTimers(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{r.ID}, changed)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, r.State)
	assert.True(t, r.Terminal())

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, ExpectedRev: 1})
	assert.ErrorIs(t, err, ErrClosed)

	// End now.
	r2, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r2.ID, ActorID: f.alice.ID, Approve: true})
	require.NoError(t, err)
	r2, err = f.s.Vote(ctx, VoteInput{RequestID: r2.ID, ActorID: f.alice.ID, Approve: true, EndNow: true, ExpectedRev: 1})
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, r2.State)
}

func TestClosedApprovalStillLapses(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Duration: hours(1)})
	require.NoError(t, err)
	one := 1
	r, err = f.s.CloseRequest(ctx, f.client.ID, r.ID, &one, "granted")
	require.NoError(t, err)
	assert.Equal(t, ReqClosed, r.State)
	assert.False(t, r.Terminal(), "a closed time-limited approval still has a lapse ahead")

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false, ExpectedRev: 1})
	assert.ErrorIs(t, err, ErrClosed)

	f.clk.Add(time.Hour)
	_, err = f.s.RunTimers(ctx)
	require.NoError(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, r.State)
	assert.Equal(t, "lapsed", r.Result.Status)
}

func TestWithdrawExpireAndRevisableFalse(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	r, err = f.s.Withdraw(ctx, f.client.ID, r.ID, "pipeline cancelled")
	require.NoError(t, err)
	assert.Equal(t, ReqWithdrawn, r.State)
	_, err = f.s.Withdraw(ctx, f.client.ID, r.ID, "")
	assert.ErrorIs(t, err, ErrClosed)

	nr := accessRequest("alice")
	exp := f.clk.Now().Add(time.Minute)
	nr.ExpiresAt = &exp
	r, _, err = f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	f.clk.Add(time.Minute)
	_, err = f.s.RunTimers(ctx)
	require.NoError(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqExpired, r.State)

	nr = accessRequest("alice")
	no := false
	nr.Revisable = &no
	r, _, err = f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	r, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: false})
	require.NoError(t, err)
	assert.Equal(t, ReqClosed, r.State)
	assert.Equal(t, "rejected", r.Result.Status)
}

func TestAuthenticate(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	p, err := f.s.Authenticate(ctx, f.clientToken)
	require.NoError(t, err)
	assert.Equal(t, f.client.ID, p.ID)

	tok, err := f.s.IssueToken(ctx, AdminCLI, "bob")
	require.NoError(t, err)
	p, err = f.s.Authenticate(ctx, tok)
	require.NoError(t, err)
	assert.Equal(t, f.bob.ID, p.ID)
	assert.Equal(t, "bob", p.Name)

	_, err = f.s.Authenticate(ctx, "aph_garbage")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestInbox(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	nr := accessRequest("alice", "bob")
	nr.Quorum = 2
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	in, err := f.s.Inbox(ctx, f.bob.ID)
	require.NoError(t, err)
	require.Len(t, in, 1)
	assert.Equal(t, r.ID, in[0].ID)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.bob.ID, Approve: true})
	require.NoError(t, err)
	in, err = f.s.Inbox(ctx, f.bob.ID)
	require.NoError(t, err)
	assert.Empty(t, in, "voted seats leave the inbox")
}

func TestAuditFailureRollsBackVote(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.w.ExecContext(ctx, `CREATE TRIGGER no_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'audit down'); END`)
	require.NoError(t, err)

	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
	require.Error(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Nil(t, r.Seats[0].Vote, "the vote must not survive without its audit entry")
	assert.Equal(t, ReqPending, r.State)
}

// TestIndexes: migration 0006's indexes exist.
func TestIndexes(t *testing.T) {
	f := setup(t)
	for _, name := range []string{"votes_actor", "audit_target"} {
		var n int
		require.NoError(t, f.s.r.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&n))
		assert.Equal(t, 1, n, name)
	}
}
