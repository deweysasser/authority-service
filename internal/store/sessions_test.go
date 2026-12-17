package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
)

func TestSignInHuman(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	si := SignIn{Issuer: "https://idp", Subject: "s-1", Email: "Dana.X@example.com", PreferredUsername: "Dana.X",
		Name: "Dana", AuthTime: f.clk.Now()}
	a, err := f.s.SignInHuman(ctx, si)
	require.NoError(t, err)
	assert.Equal(t, "dana.x", a.Name)
	assert.Equal(t, StatePending, a.State, "new humans wait for approval")

	again, err := f.s.SignInHuman(ctx, si)
	require.NoError(t, err)
	assert.Equal(t, a.ID, again.ID, "same (iss, sub) is the same human")

	si2 := si
	si2.Subject = "s-2"
	si2.AutoApprove = true
	b, err := f.s.SignInHuman(ctx, si2)
	require.NoError(t, err)
	assert.Equal(t, "dana.x-2", b.Name, "names are made unique")
	assert.Equal(t, StateActive, b.State)

	si3 := SignIn{Issuer: "https://idp", Subject: "s-3", PreferredUsername: "alice", AuthTime: f.clk.Now()}
	c, err := f.s.SignInHuman(ctx, si3)
	require.NoError(t, err)
	assert.Equal(t, "alice-2", c.Name, "an existing CLI-created name is not taken over")
}

func TestBootstrapAdminOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, err := f.s.SignInHuman(ctx, SignIn{Issuer: "i", Subject: "root", Email: "r@x", Bootstrap: true})
	require.NoError(t, err)
	assert.Equal(t, StateActive, a.State)
	assert.True(t, f.s.HasRole(ctx, a.ID, RoleAdmin))

	// Once an admin exists, the bootstrap identity gets nothing new.
	b, err := f.s.SignInHuman(ctx, SignIn{Issuer: "i", Subject: "other", Email: "o@x", Bootstrap: true})
	require.NoError(t, err)
	assert.False(t, f.s.HasRole(ctx, b.ID, RoleAdmin))
}

func TestSessions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	at := f.clk.Now().Add(-time.Minute)
	tok, sess, err := f.s.CreateSession(ctx, f.alice.ID, at, time.Hour)
	require.NoError(t, err)
	got, err := f.s.SessionByToken(ctx, tok)
	require.NoError(t, err)
	assert.Equal(t, f.alice.ID, got.HumanID)
	assert.Equal(t, sess.CSRF, got.CSRF)
	assert.Equal(t, at.UnixMilli(), got.AuthTime.UnixMilli())
	assert.Equal(t, at.UnixMilli(), got.Principal().AuthTime.UnixMilli())

	_, err = f.s.SessionByToken(ctx, tok+"x")
	assert.ErrorIs(t, err, ErrNotFound)

	_, err = f.s.SetActorState(ctx, AdminCLI, f.alice.ID, "suspend")
	require.NoError(t, err)
	_, err = f.s.SessionByToken(ctx, tok)
	assert.ErrorIs(t, err, ErrNotFound, "suspension ends sessions")
	_, err = f.s.SetActorState(ctx, AdminCLI, f.alice.ID, "resume")
	require.NoError(t, err)

	f.clk.Add(2 * time.Hour)
	_, err = f.s.SessionByToken(ctx, tok)
	assert.ErrorIs(t, err, ErrNotFound, "expired")

	tok2, _, err := f.s.CreateSession(ctx, f.bob.ID, f.clk.Now(), time.Hour)
	require.NoError(t, err)
	require.NoError(t, f.s.DeleteSession(ctx, tok2))
	_, err = f.s.SessionByToken(ctx, tok2)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestFlows(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	require.NoError(t, f.s.SaveFlow(ctx, "st", Flow{Nonce: "n", Verifier: "v", ReturnTo: "/r/1"}))
	fl, err := f.s.TakeFlow(ctx, "st")
	require.NoError(t, err)
	assert.Equal(t, "/r/1", fl.ReturnTo)
	_, err = f.s.TakeFlow(ctx, "st")
	assert.ErrorIs(t, err, ErrNotFound, "single use")

	require.NoError(t, f.s.SaveFlow(ctx, "old", Flow{Nonce: "n", Verifier: "v"}))
	f.clk.Add(FlowTTL + time.Second)
	_, err = f.s.TakeFlow(ctx, "old")
	assert.ErrorIs(t, err, ErrNotFound, "expired")
}

func TestCLILogin(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	verifier := auth.RandomString(32)
	at := f.clk.Now().Add(-5 * time.Minute)
	code, err := f.s.CreateCLILogin(ctx, f.alice.ID, auth.S256(verifier), at)
	require.NoError(t, err)

	_, err = f.s.ExchangeCLILogin(ctx, code, "wrong")
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = f.s.ExchangeCLILogin(ctx, code, verifier)
	assert.ErrorIs(t, err, ErrNotFound, "a failed attempt burns the code")

	code, err = f.s.CreateCLILogin(ctx, f.alice.ID, auth.S256(verifier), at)
	require.NoError(t, err)
	tok, err := f.s.ExchangeCLILogin(ctx, code, verifier)
	require.NoError(t, err)
	p, err := f.s.Authenticate(ctx, tok)
	require.NoError(t, err)
	assert.Equal(t, f.alice.ID, p.ID)
	require.NotNil(t, p.AuthTime)
	assert.Equal(t, at.UnixMilli(), p.AuthTime.UnixMilli(), "the token carries the sign-in's auth_time")

	f.clk.Add(CLITokenTTL + time.Minute)
	_, err = f.s.Authenticate(ctx, tok)
	assert.Error(t, err, "CLI tokens expire")

	code, err = f.s.CreateCLILogin(ctx, f.alice.ID, auth.S256(verifier), f.clk.Now())
	require.NoError(t, err)
	f.clk.Add(CLICodeTTL + time.Second)
	_, err = f.s.ExchangeCLILogin(ctx, code, verifier)
	assert.ErrorIs(t, err, ErrNotFound, "codes expire")
	require.NoError(t, f.s.PurgeAuth(ctx))
}
