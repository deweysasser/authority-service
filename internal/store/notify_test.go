package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/seal"
)

func withSealer(t *testing.T, f *fixture) {
	k, err := seal.New([]byte(strings.Repeat("k", 32)))
	require.NoError(t, err)
	f.s.SetSealer(k)
}

// verifiedSignal gives an actor a verified Signal channel.
func verifiedSignal(t *testing.T, f *fixture, actorID, number string) Channel {
	t.Helper()
	ctx := context.Background()
	c, _, err := f.s.CreateChannel(ctx, actorID, ChannelInput{Kind: ChanSignal, Address: number})
	require.NoError(t, err)
	items, err := f.s.ClaimOutbox(ctx, 100)
	require.NoError(t, err)
	var code string
	for _, it := range items {
		if it.Target == "verify" && it.Channel != nil && it.Channel.ID == c.ID {
			var n Notice
			require.NoError(t, json.Unmarshal(it.Body, &n))
			code = n.Code
		}
		require.NoError(t, f.s.CompleteOutbox(ctx, it.ID))
	}
	require.Len(t, code, 6)
	require.NoError(t, f.s.VerifyChannel(ctx, actorID, c.ID, code))
	return c
}

func drain(t *testing.T, f *fixture) []OutboxItem {
	t.Helper()
	ctx := context.Background()
	items, err := f.s.ClaimOutbox(ctx, 1000)
	require.NoError(t, err)
	for _, it := range items {
		require.NoError(t, f.s.CompleteOutbox(ctx, it.ID))
	}
	return items
}

func events(items []OutboxItem) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Target+":"+it.Event)
	}
	return out
}

func TestChannelVerification(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _, err := f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234567"})
	require.NoError(t, err)
	assert.False(t, c.Verified)
	_, _, err = f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234567"})
	assert.ErrorIs(t, err, ErrConflict)
	_, _, err = f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "555-1234"})
	assert.ErrorIs(t, err, ErrInvalid)
	_, _, err = f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanWebhook, Address: "https://hooks.example/x"})
	assert.ErrorIs(t, err, ErrInvalid, "webhooks need a secret key")

	for i := 0; i < MaxVerifyTries; i++ {
		assert.ErrorIs(t, f.s.VerifyChannel(ctx, f.bob.ID, c.ID, "000000x"), ErrInvalid)
	}
	items := drain(t, f)
	require.Len(t, items, 1)
	var n Notice
	require.NoError(t, json.Unmarshal(items[0].Body, &n))
	assert.ErrorIs(t, f.s.VerifyChannel(ctx, f.bob.ID, c.ID, n.Code), ErrInvalid, "too many tries locks the code")
	assert.ErrorIs(t, f.s.VerifyChannel(ctx, f.alice.ID, c.ID, n.Code), ErrNotFound, "not alice's channel")

	assert.ErrorIs(t, f.s.ResendVerification(ctx, f.bob.ID, c.ID), ErrInvalid, "tries are never reset")

	c, _, err = f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234568"})
	require.NoError(t, err)
	drain(t, f)
	assert.ErrorIs(t, f.s.ResendVerification(ctx, f.bob.ID, c.ID), ErrInvalid, "cooldown")
	f.clk.Add(VerifyResendAfter)
	require.NoError(t, f.s.ResendVerification(ctx, f.bob.ID, c.ID))
	require.NoError(t, json.Unmarshal(drain(t, f)[0].Body, &n))
	require.NoError(t, f.s.VerifyChannel(ctx, f.bob.ID, c.ID, n.Code))
	cs, err := f.s.Channels(ctx, f.bob.ID)
	require.NoError(t, err)
	assert.True(t, cs[1].Verified)
}

func TestEmailAutoVerified(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, err := f.s.SignInHuman(ctx, SignIn{Issuer: "i", Subject: "s", Email: "dana@example.com", EmailVerified: true,
		PreferredUsername: "dana", AutoApprove: true})
	require.NoError(t, err)
	c, _, err := f.s.CreateChannel(ctx, a.ID, ChannelInput{Kind: ChanEmail, Address: "dana@example.com"})
	require.NoError(t, err)
	assert.True(t, c.Verified, "the IdP-verified email needs no link")
	c2, _, err := f.s.CreateChannel(ctx, a.ID, ChannelInput{Kind: ChanEmail, Address: "other@example.com"})
	require.NoError(t, err)
	assert.False(t, c2.Verified)
}

func TestNotificationPlan(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	verifiedSignal(t, f, f.bob.ID, "+15550000001")
	verifiedSignal(t, f, f.carl.ID, "+15550000002")

	nr := accessRequest("bob", "carl")
	nr.Quorum = 1
	noVeto := false
	nr.Veto = &noVeto
	req, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	items := drain(t, f)
	assert.ElementsMatch(t, []string{"channel:assigned", "channel:assigned"}, events(items))
	var n Notice
	require.NoError(t, json.Unmarshal(items[0].Body, &n))
	assert.Equal(t, req.Code, n.Code)
	assert.Equal(t, "1 of 2", n.Needed)
	assert.Equal(t, "4h0m0s", n.Duration)
	assert.NotContains(t, string(items[0].Body), "db-1", "scope details are never sent")

	_, err = f.s.Vote(ctx, VoteInput{RequestID: req.ID, ActorID: f.bob.ID, Approve: true})
	require.NoError(t, err)
	items = drain(t, f)
	assert.Equal(t, []string{"channel:resolved_without_you"}, events(items))
	assert.Equal(t, f.carl.ID, items[0].ActorID)

	// Reminders: none yet for a resolved request; lapsing fires once.
	f.clk.Add(4*time.Hour - 10*time.Minute)
	k, err := f.s.RunReminders(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, k)
	items = drain(t, f)
	assert.Equal(t, []string{"channel:lapsing"}, events(items))
	assert.Equal(t, f.bob.ID, items[0].ActorID)
	k, _ = f.s.RunReminders(ctx)
	assert.Equal(t, 0, k, "once")
}

func TestReminders(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	verifiedSignal(t, f, f.bob.ID, "+15550000001")
	nr := accessRequest("bob")
	exp := f.clk.Now().Add(26 * time.Hour)
	nr.ExpiresAt = &exp
	_, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	drain(t, f)

	k, _ := f.s.RunReminders(ctx)
	assert.Equal(t, 0, k, "not yet")
	f.clk.Add(time.Hour)
	k, _ = f.s.RunReminders(ctx)
	assert.Equal(t, 1, k)
	k, _ = f.s.RunReminders(ctx)
	assert.Equal(t, 0, k)
	f.clk.Add(24 * time.Hour)
	k, _ = f.s.RunReminders(ctx)
	assert.Equal(t, 1, k, "daily")
	f.clk.Add(50 * time.Minute) // 10 minutes before expiry
	k, _ = f.s.RunReminders(ctx)
	assert.Equal(t, 1, k, "before expiry")
	items := drain(t, f)
	assert.Equal(t, []string{"channel:reminder", "channel:reminder", "channel:reminder"}, events(items))
}

func TestMinPriorityAndSuspended(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c := verifiedSignal(t, f, f.bob.ID, "+15550000001")
	_, err := f.s.UpdateChannel(ctx, f.bob.ID, c.ID, ChannelInput{MinPriority: "high", Quiet: &Quiet{Start: "22:00", End: "07:00", TZ: "America/New_York"}})
	require.NoError(t, err)
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, accessRequest("bob"), "")
	require.NoError(t, err)
	assert.Empty(t, drain(t, f), "normal priority below min_priority")
	nr := accessRequest("bob")
	nr.Priority = "high"
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	assert.Len(t, drain(t, f), 1)
	cs, _ := f.s.Channels(ctx, f.bob.ID)
	assert.Equal(t, &Quiet{Start: "22:00", End: "07:00", TZ: "America/New_York"}, cs[0].Quiet)
}

func TestCallbacks(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	nr := accessRequest("bob")
	nr.Callback = "https://broker.example/hooks/approval"
	_, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	assert.ErrorIs(t, err, ErrCallbackNotAllowed, "no allowlist yet")

	alice := Principal{Kind: auth.KindHuman, ID: f.alice.ID}
	bob := Principal{Kind: auth.KindHuman, ID: f.bob.ID}
	_, err = f.s.SetCallbacks(ctx, bob, "broker", []string{"https://broker.example/hooks/"}, false)
	assert.ErrorIs(t, err, ErrNotFound, "only the owner")
	_, err = f.s.SetCallbacks(ctx, alice, "broker", []string{"https://broker.example/hooks/"}, false)
	assert.ErrorIs(t, err, seal.ErrNoKey)
	withSealer(t, f)
	_, err = f.s.SetCallbacks(ctx, alice, "broker", []string{"http://broker.example/"}, false)
	assert.ErrorIs(t, err, ErrInvalid, "https only")
	cfg, err := f.s.SetCallbacks(ctx, alice, "broker", []string{"https://broker.example/hooks/"}, false)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(cfg.Secret, "cbsec_"))
	cfg2, err := f.s.SetCallbacks(ctx, alice, "broker", []string{"https://broker.example/hooks/"}, false)
	require.NoError(t, err)
	assert.Empty(t, cfg2.Secret, "shown once")

	nr.Callback = "https://broker.example/hooksevil"
	_, _, err = f.s.CreateRequest(ctx, f.client.ID, nr, "")
	assert.ErrorIs(t, err, ErrCallbackNotAllowed, "segment boundary")
	nr.Callback = "https://broker.example/hooks/approval"
	req, _, err := f.s.CreateRequest(ctx, f.client.ID, nr, "")
	require.NoError(t, err)
	drain(t, f)
	_, err = f.s.Vote(ctx, VoteInput{RequestID: req.ID, ActorID: f.bob.ID, Approve: true})
	require.NoError(t, err)
	items := drain(t, f)
	assert.Equal(t, []string{"callback:resolved"}, events(items))
	tgt, err := f.s.CallbackFor(ctx, req.ID)
	require.NoError(t, err)
	assert.Equal(t, cfg.Secret, tgt.Secret)

	// Narrowing the allowlist stops delivery of queued callbacks.
	_, err = f.s.SetCallbacks(ctx, alice, "broker", []string{"https://elsewhere.example/"}, false)
	require.NoError(t, err)
	_, err = f.s.CallbackFor(ctx, req.ID)
	assert.ErrorIs(t, err, ErrCallbackNotAllowed)
}

func TestCallbackMatches(t *testing.T) {
	allow := []string{"https://a.example/hooks/", "https://b.example:8443/x"}
	for u, want := range map[string]bool{
		"https://a.example/hooks/1":          true,
		"https://A.EXAMPLE/hooks/1":          true,
		"https://a.example/hooksx":           false,
		"https://a.example/other":            false,
		"http://a.example/hooks/1":           false,
		"https://a.example:444/hooks/1":      false,
		"https://b.example:8443/x":           true,
		"https://b.example:8443/x/y":         true,
		"https://b.example/x":                false,
		"https://u:p@a.example/hooks/1":      false,
		"https://a.example/hooks/../etc":     false, // dot-segments, raw or encoded, never match
		"https://a.example/hooks/%2e%2e/etc": false,
		"https://a.example/hooks/./1":        false,
	} {
		assert.Equal(t, want, CallbackMatches(allow, u), u)
	}
}

func TestChannelAddressIsImmutable(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, _, err := f.s.CreateChannel(ctx, f.alice.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234567"})
	require.NoError(t, err)
	_, err = f.s.UpdateChannel(ctx, f.alice.ID, c.ID, ChannelInput{Address: "+15559999999"})
	assert.ErrorIs(t, err, ErrInvalid)
	_, err = f.s.UpdateChannel(ctx, f.alice.ID, c.ID, ChannelInput{Kind: ChanWebhook})
	assert.ErrorIs(t, err, ErrInvalid)
	_, err = f.s.UpdateChannel(ctx, f.alice.ID, c.ID, ChannelInput{Kind: c.Kind, Address: c.Address, MinPriority: "high"})
	require.NoError(t, err, "echoing the current values is fine")
}

// TestUnreadableSecretFailsOnlyItsRow: a webhook whose secret can't be
// opened (the key was rotated) fails its own row; the rest still go.
func TestUnreadableSecretFailsOnlyItsRow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	withSealer(t, f)
	_, _, err := f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanWebhook, Address: "https://hooks.example/x"})
	require.NoError(t, err)
	_, _, err = f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234567"})
	require.NoError(t, err)
	other, err := seal.New([]byte(strings.Repeat("z", 32)))
	require.NoError(t, err)
	f.s.SetSealer(other)

	items, err := f.s.ClaimOutbox(ctx, 10)
	require.NoError(t, err, "one bad secret doesn't fail the batch")
	require.Len(t, items, 1, "the signal row still goes")
	require.NotNil(t, items[0].Channel)
	assert.Equal(t, ChanSignal, items[0].Channel.Kind)
	f.clk.Add(time.Hour)
	again, err := f.s.ClaimOutbox(ctx, 10)
	require.NoError(t, err)
	for _, it := range again {
		assert.NotEqual(t, ChanWebhook, it.Channel.Kind, "the failed row isn't claimed again")
	}
	var failed int
	require.NoError(t, f.s.r.QueryRowContext(ctx, `SELECT count(*) FROM outbox WHERE failed_at IS NOT NULL
		AND last_error = 'channel secret unreadable'`).Scan(&failed))
	assert.Equal(t, 1, failed)
}

// TestOutboxOverdue: overdue counts from when a row became due, so a row
// waiting out its backoff isn't stuck.
func TestOutboxOverdue(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, _, err := f.s.CreateChannel(ctx, f.bob.ID, ChannelInput{Kind: ChanSignal, Address: "+15551234567"})
	require.NoError(t, err)
	f.clk.Add(10 * time.Minute)
	st, err := f.s.OutboxStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, st.Pending)
	assert.Equal(t, 10*time.Minute, st.Overdue)

	items, err := f.s.ClaimOutbox(ctx, 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.NoError(t, f.s.RetryOutbox(ctx, items[0].ID, "signal down", f.clk.Now().Add(time.Hour)))
	f.clk.Add(30 * time.Minute)
	st, err = f.s.OutboxStats(ctx)
	require.NoError(t, err)
	assert.Zero(t, st.Overdue, "in backoff, an hour old, not overdue")
	f.clk.Add(45 * time.Minute)
	st, err = f.s.OutboxStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 15*time.Minute, st.Overdue, "due 15 minutes ago")
}
