package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/auth"
	"github.com/deweysasser/authority-service/internal/auth/oidctest"
)

func TestVerify(t *testing.T) {
	ctx := context.Background()
	idp := oidctest.New(oidctest.User{Subject: "s"})
	defer idp.Close()
	evil := oidctest.New(oidctest.User{Subject: "s"})
	defer evil.Close()
	o, err := auth.NewOIDC(ctx, auth.OIDCConfig{Issuer: idp.URL, ClientID: idp.ClientID, RedirectURL: "http://x/cb"})
	require.NoError(t, err)
	now := time.Now()
	claims := func() map[string]any {
		return map[string]any{"iss": idp.URL, "sub": "s", "aud": idp.ClientID, "iat": now.Unix(),
			"exp": now.Add(time.Hour).Unix(), "nonce": "n1", "auth_time": now.Add(-time.Hour).Unix(),
			"email_verified": "true"}
	}

	id, err := o.Verify(ctx, idp.Sign(claims()), "n1")
	require.NoError(t, err)
	assert.Equal(t, now.Add(-time.Hour).Unix(), id.AuthTime.Unix())
	assert.True(t, id.EmailVerified, "string email_verified accepted")
	assert.False(t, id.FreshEnough(now, 10*time.Minute))
	assert.True(t, id.FreshEnough(now, 2*time.Hour))

	_, err = o.Verify(ctx, idp.Sign(claims()), "other")
	assert.ErrorContains(t, err, "nonce")
	_, err = o.Verify(ctx, idp.Sign(claims()), "")
	assert.Error(t, err, "a nonce is always required")
	_, err = o.Verify(ctx, evil.Sign(claims()), "n1")
	assert.Error(t, err, "signed by another key")
	c := claims()
	c["aud"] = "someone-else"
	_, err = o.Verify(ctx, idp.Sign(c), "n1")
	assert.Error(t, err, "wrong audience")
	c = claims()
	c["exp"] = now.Add(-time.Minute).Unix()
	_, err = o.Verify(ctx, idp.Sign(c), "n1")
	assert.Error(t, err, "expired")

	c = claims()
	delete(c, "auth_time")
	id, err = o.Verify(ctx, idp.Sign(c), "n1")
	require.NoError(t, err)
	assert.True(t, id.AuthTime.IsZero(), "no auth_time: unknown, not iat")
	assert.False(t, id.FreshEnough(now, 24*time.Hour), "unknown sign-in time fails step-up")

	u := o.AuthURL("st", "n", "v", 10*time.Minute, false)
	assert.Contains(t, u, "max_age=600")
	assert.Contains(t, u, "code_challenge_method=S256")
	assert.Contains(t, o.AuthURL("st", "n", "v", 0, true), "prompt=login")
}
