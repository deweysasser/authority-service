package auth

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenRoundTrip(t *testing.T) {
	for kind, prefix := range prefixes {
		tok, err := NewToken(kind)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(tok, prefix))
		assert.Len(t, tok, len(prefix)+tokenBodyLen)

		k, h, err := ParseToken(tok)
		require.NoError(t, err)
		assert.Equal(t, kind, k)
		assert.Equal(t, HashToken(tok), h)
		assert.Len(t, h, 64)
	}
}

func TestTokensDiffer(t *testing.T) {
	a, _ := NewToken(KindClient)
	b, _ := NewToken(KindClient)
	assert.NotEqual(t, a, b)
}

func TestParseTokenRejects(t *testing.T) {
	good, _ := NewToken(KindHuman)
	for _, bad := range []string{
		"", "aph_", "apz_" + good[4:], good + "x", good[:len(good)-1],
		good[:10] + "-" + good[11:], "Bearer " + good, strings.ToUpper(good[:4]) + good[4:],
	} {
		_, _, err := ParseToken(bad)
		assert.ErrorIs(t, err, ErrBadToken, "%q", bad)
	}
}

func TestNewTokenUnknownKind(t *testing.T) {
	_, err := NewToken("robot")
	assert.Error(t, err)
}

func TestEqual(t *testing.T) {
	assert.True(t, Equal("abc", "abc"))
	assert.False(t, Equal("abc", "abd"))
	assert.False(t, Equal("abc", "ab"))
}
