package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

func (f *fixture) ask(t *testing.T, edit func(*NewRequest), to ...string) Request {
	t.Helper()
	nr := accessRequest(to...)
	if edit != nil {
		edit(&nr)
	}
	r, _, err := f.s.CreateRequest(context.Background(), f.client.ID, nr, "")
	require.NoError(t, err)
	return r
}

func (f *fixture) vote(t *testing.T, r Request, a Actor, in VoteInput) Request {
	t.Helper()
	in.RequestID, in.ActorID = r.ID, a.ID
	cur, err := f.s.Request(context.Background(), r.ID)
	require.NoError(t, err)
	if v := seatFor(&cur, a.ID).Vote; v != nil {
		in.ExpectedRev = v.VoteRev
	}
	got, err := f.s.Vote(context.Background(), in)
	require.NoError(t, err)
	return got
}

// TestDurationClock: durations start when enough people have approved, and
// only once.
func TestDurationClock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r := f.ask(t, func(n *NewRequest) { n.Quorum = 2 }, "alice", "bob", "carl")

	r = f.vote(t, r, f.alice, VoteInput{Approve: true, Duration: hours(1)})
	assert.Nil(t, r.ApprovedAt)
	assert.Nil(t, r.Seats[0].Vote.ValidUntil, "not known yet")
	f.clk.Add(5 * time.Hour) // longer than alice's hour
	_, err := f.s.RunTimers(ctx)
	require.NoError(t, err)

	r = f.vote(t, r, f.bob, VoteInput{Approve: true, Duration: hours(2)})
	start := f.clk.Now()
	require.Equal(t, ReqApproved, r.State)
	assert.Equal(t, start, *r.ApprovedAt)
	assert.Equal(t, start.Add(time.Hour), *r.Result.ValidUntil, "the shortest duration, from the second approval")

	// A later vote, even after the approval was taken back, shares the clock.
	f.clk.Add(10 * time.Minute)
	r = f.vote(t, r, f.bob, VoteInput{Approve: false})
	require.Equal(t, ReqRejected, r.State)
	f.clk.Add(10 * time.Minute)
	r = f.vote(t, r, f.bob, VoteInput{Approve: true})
	require.Equal(t, ReqApproved, r.State)
	assert.Equal(t, start, *r.ApprovedAt)
	assert.Equal(t, start.Add(time.Hour), *r.Result.ValidUntil)

	d := 15 * time.Minute
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.bob.ID, Approve: true, Duration: &d, ExpectedRev: 3})
	assert.ErrorIs(t, err, ErrInvalid, "15 minutes from the start are over already")

	soon := f.clk.Now().Add(5 * time.Minute)
	r = f.vote(t, r, f.bob, VoteInput{Approve: true, Until: &soon})
	assert.Equal(t, soon, *r.Result.ValidUntil)
	f.clk.Add(5 * time.Minute)
	_, err = f.s.RunTimers(ctx)
	require.NoError(t, err)
	r, err = f.s.Request(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, r.State)
}

// TestUntilPassesWhilePending: the approver is asked again, the request
// stays pending.
func TestUntilPassesWhilePending(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	verifiedSignal(t, f, f.alice.ID, "+15550000001")
	r := f.ask(t, func(n *NewRequest) { n.Quorum = 2 }, "alice", "bob")
	until := f.clk.Now().Add(30 * time.Minute)
	r = f.vote(t, r, f.alice, VoteInput{Approve: true, Until: &until})
	assert.Equal(t, Tally{Approve: 1, NotVoted: 1}, r.Tally)
	in, err := f.s.Inbox(ctx, f.alice.ID)
	require.NoError(t, err)
	assert.Empty(t, in)
	drain(t, f)

	f.clk.Add(30 * time.Minute)
	_, err = f.s.RunTimers(ctx)
	require.NoError(t, err)
	in, err = f.s.Inbox(ctx, f.alice.ID)
	require.NoError(t, err)
	require.Len(t, in, 1, "asked again")
	assert.Equal(t, ReqPending, in[0].State)
	assert.True(t, in[0].Seats[0].Vote.Expired)
	assert.Equal(t, Tally{NotVoted: 2}, in[0].Tally)

	n, err := f.s.RunReminders(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, []string{"channel:reminder"}, events(drain(t, f)))
	n, err = f.s.RunReminders(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "once a day")

	r = f.vote(t, r, f.bob, VoteInput{Approve: true})
	assert.Equal(t, ReqPending, r.State, "bob's approval alone isn't enough, and isn't a rejection")
	r = f.vote(t, r, f.alice, VoteInput{Approve: true, Duration: hours(1)})
	assert.Equal(t, ReqApproved, r.State)
	assert.Equal(t, f.clk.Now().Add(time.Hour), *r.Result.ValidUntil)
}

// TestEndingAPendingApproval: ending it yourself takes it back without a
// reminder straight away.
func TestEndingAPendingApproval(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r := f.ask(t, func(n *NewRequest) { n.Quorum = 2 }, "alice", "bob")
	f.vote(t, r, f.alice, VoteInput{Approve: true})
	r = f.vote(t, r, f.alice, VoteInput{Approve: true, EndNow: true})
	assert.Equal(t, ReqPending, r.State)
	assert.Equal(t, 2, r.Tally.NotVoted)
	n, err := f.s.RunReminders(ctx)
	require.NoError(t, err)
	assert.Zero(t, n)
	f.clk.Add(RemindAfter)
	n, err = f.s.RunReminders(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "then like any seat still to vote")
}

func TestRequestedUntil(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	until := f.clk.Now().Add(6 * time.Hour)
	withUntil := func(n *NewRequest) { n.Duration.Until = &until }
	r := f.ask(t, withUntil, "alice")
	assert.Equal(t, until, *r.ExpiresAt, "nobody can approve after it")
	later := until.Add(time.Minute)
	_, err := f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Until: &later})
	assert.ErrorIs(t, err, scope.ErrDurationTooLong)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Until: &until})
	assert.ErrorIs(t, err, ErrInvalid, "a reject takes none")

	f.clk.Add(3 * time.Hour)
	r = f.vote(t, r, f.alice, VoteInput{Approve: true})
	assert.Equal(t, until, *r.Result.ValidUntil, "up to 4h, but not past until")

	for name, at := range map[string]time.Time{"past": f.clk.Now(), "far": f.clk.Now().Add(scope.MaxDuration + time.Hour)} {
		nr := accessRequest("alice")
		nr.Duration = &scope.DurationPolicy{Until: &at}
		_, _, err = f.s.CreateRequest(ctx, f.client.ID, nr, "")
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}

func TestDefaultExpiry(t *testing.T) {
	f := setup(t)
	two := func(n *NewRequest) { n.Quorum = 2 }
	assert.Nil(t, f.ask(t, nil, "alice").ExpiresAt, "one approver: no default")
	assert.Nil(t, f.ask(t, func(n *NewRequest) { n.Quorum = 1 }, "alice", "bob").ExpiresAt)
	assert.Equal(t, f.clk.Now().Add(24*time.Hour), *f.ask(t, two, "alice", "bob").ExpiresAt)
	week := f.clk.Now().Add(7 * 24 * time.Hour)
	r := f.ask(t, func(n *NewRequest) { two(n); n.ExpiresAt = &week }, "alice", "bob")
	assert.Equal(t, week, *r.ExpiresAt, "the asker decides")
}

// TestNoFirstApprovalAfterExpiry: a rejected request can't be turned into an
// approval once the asker has stopped waiting.
func TestNoFirstApprovalAfterExpiry(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	two := func(n *NewRequest) { n.Quorum = 2 }
	never := f.ask(t, two, "alice", "bob")
	f.vote(t, never, f.alice, VoteInput{Approve: true, Duration: hours(1)})
	f.vote(t, never, f.bob, VoteInput{})
	once := f.ask(t, two, "alice", "bob")
	f.vote(t, once, f.alice, VoteInput{Approve: true, Until: ptr(f.clk.Now().Add(72 * time.Hour))})
	f.clk.Add(23 * time.Hour)
	f.vote(t, once, f.bob, VoteInput{Approve: true})
	f.vote(t, once, f.bob, VoteInput{})

	f.clk.Add(time.Hour)
	_, err := f.s.Vote(ctx, VoteInput{RequestID: never.ID, ActorID: f.bob.ID, Approve: true, ExpectedRev: 1})
	assert.ErrorIs(t, err, ErrClosed)
	assert.Equal(t, ReqApproved, f.vote(t, once, f.bob, VoteInput{Approve: true}).State, "its clock started in time")
}

func ptr[T any](v T) *T { return &v }

func TestStandingUntil(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	until := f.clk.Now().Add(30 * time.Minute)
	_, err := f.s.CreateStanding(ctx, human(f.alice), StandingInput{Client: "broker", Key: "x", Panel: []string{"alice"},
		Quorum: 1, Title: "x", Duration: &scope.DurationPolicy{Until: &until}})
	assert.ErrorIs(t, err, ErrInvalid)

	// A case may add one; the standing maximum still applies.
	r, _, err := f.s.FileCase(ctx, human(f.carl), "prod-ssh", NewRequest{PublicKey: testKey,
		Duration: &scope.DurationPolicy{Until: &until}}, "")
	require.NoError(t, err)
	assert.Equal(t, 4*time.Hour, time.Duration(r.Duration.Requested))
	assert.True(t, r.Duration.Required)
	f.approve(t, r.ID)
	assert.Equal(t, until, *f.claim(t).ValidUntil)
}

// TestEvidenceBindsUntil: the time limit a verified approval signs includes
// its until, and the executor is told both.
func TestEvidenceBindsUntil(t *testing.T) {
	f := workflowFixture(t)
	ctx := context.Background()
	_, err := f.s.PutInstance(ctx, AdminCLI, "prod-ssh", InstanceInput{Type: "ssh-authorized-keys", Group: "prod",
		Limits: InstanceLimits{MaxDuration: scope.Duration(8 * time.Hour), Evidence: workflow.EvidenceOIDC}})
	require.NoError(t, err)
	r := f.file(t)
	a, b := f.clk.Now().Add(20*time.Minute), f.clk.Now().Add(40*time.Minute)
	in := VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true, Until: &a}
	var need *EvidenceNeeded
	_, err = f.s.Vote(ctx, in)
	require.ErrorAs(t, err, &need)
	p, _ := json.Marshal(map[string]string{"nonce": need.Nonce})
	in.Evidence = "e30." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	f.clk.Add(time.Minute) // the sign-in takes a while

	in.Until = &b
	_, err = f.s.Vote(ctx, in)
	assert.ErrorIs(t, err, ErrEvidence)
	in.Until = &a
	_, err = f.s.Vote(ctx, in)
	require.NoError(t, err)
	task := f.claim(t)
	require.Len(t, task.Evidence, 1)
	assert.Equal(t, time.Hour.Milliseconds(), task.Evidence[0].DurationMS)
	assert.Equal(t, a.UnixMilli(), task.Evidence[0].UntilMS)
}

// TestMigrateApprovalClock upgrades votes recorded with a single end time.
func TestMigrateApprovalClock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	now := time.Now().UTC().Truncate(time.Millisecond) // the migration uses the real time
	db, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	for _, n := range []string{"0001_init", "0002_delegation", "0003_oidc", "0004_notify", "0005_workflow", "0006_indexes"} {
		b, err := migrationFS.ReadFile("migrations/" + n + ".sql")
		require.NoError(t, err)
		_, err = db.Exec(string(b))
		require.NoError(t, err, n)
	}
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		require.NoError(t, err)
	}
	exec(`PRAGMA user_version = 6`)
	exec(`INSERT INTO actors (id, kind, name, state, created_at) VALUES ('a','human','alice','active',1), ('b','human','bob','active',1)`)
	exec(`INSERT INTO clients (id, owner_id, name, created_at) VALUES ('c','a','broker',1)`)
	for _, r := range []struct {
		id, state string
		until     any
	}{{"pend", "pending", nil}, {"gone", "pending", nil}, {"appr", "approved", ms(time.Hour)}} {
		exec(`INSERT INTO requests (id, client_id, code, title, justification, question, scope, duration, quorum, veto,
			min_human_approvals, priority, revisable, state, revision, result_valid_until, created_at)
			VALUES (?,'c',?,'t','','','{}','{"requested":"4h"}',2,1,0,'normal',1,?,?,?,?)`,
			r.id, r.id, r.state, map[bool]int{true: 1}[r.state == "approved"], r.until, ms(-2*time.Hour))
		exec(`INSERT INTO seats (request_id, seat_no, owner_id, assignee_id, chain) VALUES (?,1,'a','a','["a"]'), (?,2,'b','b','["b"]')`, r.id, r.id)
		exec(`INSERT INTO votes (request_id, seat_no, vote_rev, approve, scope, valid_until, actor_id, chain, at)
			VALUES (?,1,1,1,'{}',?,'a','["a"]',?)`, r.id, ms(time.Hour), ms(-time.Hour))
	}
	exec(`INSERT INTO votes (request_id, seat_no, vote_rev, approve, scope, valid_until, actor_id, chain, at)
		VALUES ('appr',2,1,1,'{}',?,'b','["b"]',?)`, ms(3*time.Hour), ms(-30*time.Minute))
	exec(`INSERT INTO result_revisions (request_id, revision, status, scope, valid_until, reason, tally, at)
		VALUES ('appr',1,'approved','{}',?,'quorum','{}',?)`, ms(time.Hour), ms(-30*time.Minute))
	exec(`UPDATE votes SET valid_until = ? WHERE request_id = 'gone'`, ms(-time.Minute))
	require.NoError(t, db.Close())

	clk := &clock{t: now}
	s, err := Open(ctx, Config{Path: path, Now: clk.Now})
	require.NoError(t, err)
	defer func() { _ = s.Close() }()

	r, err := s.Request(ctx, "appr")
	require.NoError(t, err)
	assert.Equal(t, now.Add(-30*time.Minute), *r.ApprovedAt)
	assert.Equal(t, now.Add(time.Hour), *r.Seats[0].Vote.ValidUntil, "a counted approval keeps its end")
	assert.Nil(t, r.Seats[0].Vote.Duration)

	r, err = s.Request(ctx, "pend")
	require.NoError(t, err)
	assert.Nil(t, r.ApprovedAt)
	require.NotNil(t, r.ExpiresAt)
	assert.WithinDuration(t, now.Add(24*time.Hour), *r.ExpiresAt, time.Minute)
	assert.Equal(t, 2*time.Hour, time.Duration(*r.Seats[0].Vote.Duration), "a waiting one becomes a duration")
	r, err = s.Request(ctx, "gone")
	require.NoError(t, err)
	assert.True(t, r.Seats[0].Vote.Expired, "one that ran out before the upgrade isn't revived")
	clk.Add(3 * time.Hour)
	r, err = s.Vote(ctx, VoteInput{RequestID: "pend", ActorID: "b", Approve: true})
	require.NoError(t, err)
	assert.Equal(t, ReqApproved, r.State)
	assert.Equal(t, clk.Now().Add(2*time.Hour), *r.Result.ValidUntil)

	_, err = s.RunTimers(ctx)
	require.NoError(t, err)
	r, err = s.Request(ctx, "appr")
	require.NoError(t, err)
	assert.Equal(t, ReqLapsed, r.State)
}

func TestNarrowedLabel(t *testing.T) {
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	asked := &scope.DurationPolicy{Requested: scope.Duration(4 * time.Hour), Until: ptr(now.Add(6 * time.Hour))}
	for name, c := range map[string]struct {
		p     *scope.DurationPolicy
		limit scope.Limit
		want  string
	}{
		"open-ended":    {nil, scope.Limit{}, "none"},
		"limit added":   {nil, scope.Limit{Duration: hours(1)}, "duration"},
		"until added":   {&scope.DurationPolicy{Requested: scope.Duration(time.Hour)}, scope.Limit{Duration: hours(1), Until: &now}, "duration"},
		"as requested":  {asked, scope.Limit{Duration: hours(4), Until: asked.Until}, "none"},
		"shorter":       {asked, scope.Limit{Duration: hours(3), Until: asked.Until}, "duration"},
		"earlier until": {asked, scope.Limit{Duration: hours(4), Until: ptr(now.Add(time.Hour))}, "duration"},
	} {
		assert.Equal(t, c.want, narrowedLabel(&Request{Duration: c.p}, VoteInput{Approve: true}, nil, c.limit), name)
	}
}

func TestExpiryNeverPastUntil(t *testing.T) {
	f := setup(t)
	until := f.clk.Now().Add(2 * time.Hour)
	for name, c := range map[string]struct{ given, want time.Time }{
		"later is cut":    {until.Add(time.Hour), until},
		"earlier is kept": {until.Add(-time.Hour), until.Add(-time.Hour)},
	} {
		r := f.ask(t, func(n *NewRequest) { n.ExpiresAt, n.Duration = &c.given, &scope.DurationPolicy{Until: &until} }, "alice")
		assert.Equal(t, c.want, *r.ExpiresAt, name)
		n := noticeFor(&r, NAssigned)
		assert.Empty(t, n.Duration)
		assert.Equal(t, until, *n.Until)
	}
}

// TestRevoteReminders: daily per ended approval, and again for the next one.
func TestRevoteReminders(t *testing.T) {
	f := setup(t)
	verifiedSignal(t, f, f.alice.ID, "+15550000001")
	remind := func() int { // how many alice gets
		t.Helper()
		_, err := f.s.RunReminders(context.Background())
		require.NoError(t, err)
		return len(drain(t, f))
	}
	week := f.clk.Now().Add(7 * 24 * time.Hour)
	r := f.ask(t, func(n *NewRequest) { n.Quorum, n.ExpiresAt = 2, &week }, "alice", "bob")
	drain(t, f)
	f.vote(t, r, f.alice, VoteInput{Approve: true, Until: ptr(f.clk.Now().Add(time.Hour))})
	f.clk.Add(time.Hour)
	assert.Equal(t, 1, remind())
	assert.Zero(t, remind())
	f.clk.Add(RemindEvery)
	assert.Equal(t, 1, remind())
	f.vote(t, r, f.alice, VoteInput{Approve: true, Until: ptr(f.clk.Now().Add(time.Minute))})
	assert.Zero(t, remind())
	f.clk.Add(time.Minute)
	assert.Equal(t, 1, remind())
}

// TestResolvedWithoutExpiredSeat: a seat whose approval ended before the
// request resolved is told it was decided without them.
func TestResolvedWithoutExpiredSeat(t *testing.T) {
	f := setup(t)
	verifiedSignal(t, f, f.alice.ID, "+15550000001")
	verifiedSignal(t, f, f.bob.ID, "+15550000002")
	r := f.ask(t, func(n *NewRequest) { n.Quorum = 2 }, "alice", "bob", "carl")
	f.vote(t, r, f.alice, VoteInput{Approve: true, Until: ptr(f.clk.Now().Add(time.Minute))})
	f.clk.Add(time.Hour)
	f.vote(t, r, f.bob, VoteInput{Approve: true})
	drain(t, f)
	require.Equal(t, ReqApproved, f.vote(t, r, f.carl, VoteInput{Approve: true}).State)
	items := drain(t, f)
	require.Equal(t, []string{"channel:resolved_without_you"}, events(items))
	assert.Equal(t, f.alice.ID, items[0].ActorID)
}
