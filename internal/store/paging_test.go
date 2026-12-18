package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// walk pages through a request list by id cursor and returns every id.
func walk(t *testing.T, limit int, page func(before string) ([]Request, error)) []string {
	t.Helper()
	var ids []string
	before := ""
	for range 100 {
		rs, err := page(before)
		require.NoError(t, err)
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
		if len(rs) < limit {
			return ids
		}
		before = rs[len(rs)-1].ID
	}
	t.Fatal("no end")
	return nil
}

func assertAll(t *testing.T, want, got []string, what string) {
	t.Helper()
	assert.ElementsMatch(t, want, got, what)
	seen := map[string]bool{}
	for _, id := range got {
		assert.False(t, seen[id], "%s: %s twice", what, id)
		seen[id] = true
	}
}

// TestListsPaginate: every cursor-paged list returns each row exactly once
// across pages, including when the total is a multiple of the page size.
func TestListsPaginate(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var mine, delegated []string
	for range 6 {
		r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
		require.NoError(t, err)
		_, err = f.s.Vote(ctx, VoteInput{RequestID: r.ID, ActorID: f.alice.ID, Approve: true})
		require.NoError(t, err)
		mine = append(mine, r.ID)
	}
	for range 7 {
		r, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("bob"), "")
		require.NoError(t, err)
		_, err = f.s.Delegate(ctx, human(f.bob), r.ID, "carl", "")
		require.NoError(t, err)
		delegated = append(delegated, r.ID)
	}
	all := append(append([]string{}, mine...), delegated...)

	for _, limit := range []int{1, 3, 6, 13, 50} {
		assertAll(t, all, walk(t, limit, func(b string) ([]Request, error) {
			return f.s.ListRequests(ctx, f.client.ID, "", b, limit)
		}), "ListRequests")
		assertAll(t, mine, walk(t, limit, func(b string) ([]Request, error) {
			return f.s.VoteHistory(ctx, f.alice.ID, b, limit)
		}), "VoteHistory")
		assertAll(t, mine, walk(t, limit, func(b string) ([]Request, error) {
			return f.s.OpenForActor(ctx, f.alice.ID, b, limit)
		}), "OpenForActor")
		assertAll(t, delegated, walk(t, limit, func(b string) ([]Request, error) {
			return f.s.DelegatedOut(ctx, f.bob.ID, b, limit)
		}), "DelegatedOut")
	}

	// Actors page by name.
	var names []string
	after := ""
	for {
		as, err := f.s.ListActors(ctx, "", after, 2)
		require.NoError(t, err)
		for _, a := range as {
			names = append(names, a.Name)
		}
		if len(as) < 2 {
			break
		}
		after = as[len(as)-1].Name
	}
	assert.Equal(t, []string{"alice", "bob", "carl"}, names)

	// Audit pages by id.
	full, _, err := f.s.AuditPage(ctx, "", "", 0, 500)
	require.NoError(t, err)
	require.Greater(t, len(full), 10)
	var got []int64
	var before int64
	for {
		es, next, err := f.s.AuditPage(ctx, "", "", before, 4)
		require.NoError(t, err)
		for _, e := range es {
			got = append(got, e.ID)
		}
		if len(es) < 4 {
			break
		}
		before = next
	}
	require.Len(t, got, len(full))
	for i := range full {
		assert.Equal(t, full[i].ID, got[i])
	}
}

// TestPurgeResolved: bodies of requests finished before the retention go;
// results and open requests stay.
func TestPurgeResolved(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	old, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: old.ID, ActorID: f.alice.ID, Note: "NOTE-X"})
	require.NoError(t, err)
	_, err = f.s.CloseRequest(ctx, f.client.ID, old.ID, nil, "")
	require.NoError(t, err)
	open, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	// Resolved but still open to revision: kept however old.
	approved, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: approved.ID, ActorID: f.alice.ID, Approve: true, Note: "KEEP-ME"})
	require.NoError(t, err)
	rejected, _, err := f.s.CreateRequest(ctx, f.client.ID, accessRequest("alice"), "")
	require.NoError(t, err)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: rejected.ID, ActorID: f.alice.ID})
	require.NoError(t, err)

	n, err := f.s.PurgeResolved(ctx, 24*time.Hour)
	require.NoError(t, err)
	assert.Zero(t, n, "not old enough")
	f.clk.Add(25 * time.Hour)
	n, err = f.s.PurgeResolved(ctx, 24*time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	r, err := f.s.Request(ctx, old.ID)
	require.NoError(t, err)
	assert.Empty(t, r.Justification)
	assert.Empty(t, r.Question)
	require.NotNil(t, r.Result)
	assert.Equal(t, "rejected", r.Result.Status, "the result stays")
	assert.Empty(t, r.Seats[0].Vote.Note)
	r, err = f.s.Request(ctx, open.ID)
	require.NoError(t, err)
	assert.Equal(t, "OPS-4411", r.Justification, "open requests keep theirs")
	for _, id := range []string{approved.ID, rejected.ID} {
		r, err = f.s.Request(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, "OPS-4411", r.Justification, "%s requests keep theirs", r.State)
	}
	n, err = f.s.PurgeResolved(ctx, 24*time.Hour)
	require.NoError(t, err)
	assert.Zero(t, n, "nothing left to purge")
}
