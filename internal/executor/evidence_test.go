package executor

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth/oidctest"
	"github.com/deweysasser/authority-service/internal/scope"
	"github.com/deweysasser/authority-service/internal/workflow"
)

func TestVerifyEvidence(t *testing.T) {
	ctx := context.Background()
	idp := oidctest.New(oidctest.User{Subject: "x"})
	defer idp.Close()
	other := oidctest.New(oidctest.User{Subject: "x"})
	defer other.Close()
	cfg := &EvidenceConfig{Issuer: idp.URL, ClientID: idp.ClientID, Approvals: 2}
	var vs evidenceVerifiers
	v, err := vs.get(ctx, cfg)
	require.NoError(t, err)

	schema := scope.Schema{Fields: []scope.Field{
		{Name: "account", Type: scope.TypeLevel, Values: []string{"app", "root"}, Requested: json.RawMessage(`"root"`)},
		{Name: "public_key", Type: scope.TypeText, Requested: json.RawMessage(`"ssh-ed25519 AAAA"`)},
	}}
	granted := scope.Values{"account": json.RawMessage(`"root"`), "public_key": json.RawMessage(`"ssh-ed25519 AAAA"`)}
	now := time.Now().Truncate(time.Second)
	until := now.Add(time.Hour)
	task := workflow.Task{Instance: "root-ssh", RequestID: "r1", Kind: workflow.KindGrant, PublicKey: "ssh-ed25519 AAAA",
		Requester: workflow.Requester{Name: "erin", Subject: "erin-sub", Issuer: idp.URL},
		Schema:    &schema, Scope: granted, ValidUntil: &until}

	vote := func(signer *oidctest.IdP, sub string, seat int, sc scope.Values, mut func(map[string]any)) workflow.Evidence {
		e := workflow.Evidence{Seat: seat, VoteRev: 1, Scope: sc, DurationMS: time.Hour.Milliseconds()}
		b := workflow.Binding{Instance: "root-ssh", RequestID: "r1", Requester: "erin", ReqIssuer: idp.URL,
			ReqSubject: "erin-sub", Schema: schema, Seat: seat, VoteRev: 1, Scope: sc, DurationMS: e.DurationMS}
		c := map[string]any{"iss": idp.URL, "aud": idp.ClientID, "sub": sub, "iat": now.Unix(),
			"exp":       now.Add(-time.Minute).Unix(), // expired: the executor checks iat + duration instead
			"auth_time": now.Add(-time.Minute).Unix(), "nonce": b.Nonce(), "groups": []string{"sre"}}
		if mut != nil {
			mut(c)
		}
		e.Token = signer.Sign(c)
		return e
	}
	check := func(ev ...workflow.Evidence) error {
		tt := task
		tt.Evidence = ev
		return verifyEvidence(ctx, v, cfg, tt)
	}

	require.NoError(t, check(vote(idp, "dana", 1, granted, nil), vote(idp, "fay", 2, granted, nil)))
	narrower := maps.Clone(granted)
	narrower["account"] = json.RawMessage(`"app"`)

	for name, ev := range map[string]workflow.Evidence{
		"forged by another IdP": vote(other, "fay", 2, granted, nil),
		"same human twice":      vote(idp, "dana", 2, granted, nil),
		"same seat twice":       vote(idp, "fay", 1, granted, nil),
		"requester approving":   vote(idp, "erin-sub", 2, granted, nil),
		"narrower vote":         vote(idp, "fay", 2, narrower, nil),
		"stale sign-in":         vote(idp, "fay", 2, granted, func(c map[string]any) { c["auth_time"] = now.Add(-time.Hour).Unix() }),
		"no auth_time":          vote(idp, "fay", 2, granted, func(c map[string]any) { delete(c, "auth_time") }),
		"other nonce":           vote(idp, "fay", 2, granted, func(c map[string]any) { c["nonce"] = "ae1.x" }),
		"other audience":        vote(idp, "fay", 2, granted, func(c map[string]any) { c["aud"] = "someone-else" }),
	} {
		err := check(vote(idp, "dana", 1, granted, nil), ev)
		assert.True(t, workflow.IsPermanent(err), "%s: %v", name, err)
	}

	// The server can't widen what was approved or change who it is for.
	two := []workflow.Evidence{vote(idp, "dana", 1, granted, nil), vote(idp, "fay", 2, granted, nil)}
	tt := task
	tt.Evidence = two
	tt.Requester.Name = "mallory"
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "requester is bound")
	tt = task
	tt.Evidence = two
	later := until.Add(time.Hour)
	tt.ValidUntil = &later
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "valid_until is bounded")
	tt = task
	tt.Evidence = two
	tt.Scope = maps.Clone(granted)
	tt.Scope["public_key"] = json.RawMessage(`"ssh-ed25519 BBBB"`)
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "the key is bound")
	tt = task
	tt.Evidence = nil
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "no evidence")
	tt = task
	tt.Evidence = two
	tt.PublicKey = "ssh-ed25519 BBBB"
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "the installed key is the approved one")
	tt = task
	tt.Evidence = two
	tt.Instance = "other-instance"
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "instance is bound")
	tt = task
	tt.Evidence = two
	tt.Requester.Subject = "someone-else"
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "requester identity is bound")
	tt.Requester.Subject = ""
	assert.Error(t, verifyEvidence(ctx, v, cfg, tt), "no requester identity")

	// Limits. at signs an approval given at iat for a duration (0: none)
	// and an until (nil: none).
	rev := 1
	at := func(sub string, seat int, iat time.Time, d time.Duration, end *time.Time) workflow.Evidence {
		e := workflow.Evidence{Seat: seat, VoteRev: rev, Scope: granted, DurationMS: d.Milliseconds()}
		if end != nil {
			e.UntilMS = end.UnixMilli()
		}
		b := workflow.Binding{Instance: "root-ssh", RequestID: "r1", Requester: "erin", ReqIssuer: idp.URL,
			ReqSubject: "erin-sub", Schema: schema, Seat: seat, VoteRev: rev, Scope: granted, DurationMS: e.DurationMS, UntilMS: e.UntilMS}
		e.Token = idp.Sign(map[string]any{"iss": idp.URL, "aud": idp.ClientID, "sub": sub, "iat": iat.Unix(),
			"exp": iat.Add(time.Minute).Unix(), "auth_time": iat.Unix(), "nonce": b.Nonce(), "groups": []string{"sre"}})
		return e
	}
	early, soon := now.Add(-5*time.Hour), now.Add(30*time.Minute)
	assert.NoError(t, check(at("dana", 1, early, time.Hour, nil), at("fay", 2, now, time.Hour, nil)),
		"an early approval's duration counts from the last one")
	assert.NoError(t, check(at("dana", 1, early, 0, &until), at("fay", 2, now, time.Hour, &until)), "until alone is a limit")
	assert.Error(t, check(at("dana", 1, early, time.Hour, nil), at("fay", 2, early, time.Hour, nil)),
		"nobody approved late enough to start the clock now")
	assert.Error(t, check(at("dana", 1, now, time.Hour, &soon), at("fay", 2, now, time.Hour, nil)), "past dana's until")
	assert.Error(t, check(at("dana", 1, now, 0, nil), at("fay", 2, now, time.Hour, nil)), "no time limit at all")
	assert.Error(t, check(at("dana", 1, early, time.Hour, nil), at("fay", 2, early, time.Hour, nil),
		at("gus", 3, now, time.Minute, nil)), "an approval that doesn't count can't move the clock")
	old := at("dana", 1, early, 24*time.Hour, nil)
	rev = 2
	later1 := at("dana", 1, early.Add(time.Minute), time.Hour, nil)
	rev = 1
	assert.Error(t, check(old, later1, at("fay", 2, early, 24*time.Hour, nil)), "a superseded vote doesn't count")
	moved := at("fay", 2, now, time.Hour, &soon)
	moved.UntilMS = until.UnixMilli()
	assert.Error(t, check(at("dana", 1, now, time.Hour, nil), moved), "until is signed")

	// The task may be narrower than the votes.
	tt = task
	tt.Evidence = two
	tt.Scope = narrower
	assert.NoError(t, verifyEvidence(ctx, v, cfg, tt))

	cfg.RequireClaims = []string{"groups=dba"}
	assert.Error(t, check(two...))
	cfg.RequireClaims = []string{"groups=sre"}
	assert.NoError(t, check(two...))
}

func TestLastingSlack(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	as := []approval{{seat: 1, signed: t0.Add(-time.Hour), duration: time.Hour}, {seat: 2, signed: t0, duration: time.Hour}}
	end := t0.Add(time.Hour + evidenceSlack)
	kept, _ := lasting(as, end)
	assert.Len(t, kept, 2)
	kept, reasons := lasting(as, end.Add(time.Millisecond))
	assert.Empty(t, kept)
	assert.Len(t, reasons, 2)
}
