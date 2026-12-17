package seal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeal(t *testing.T) {
	s, err := New([]byte(strings.Repeat("k", 32)))
	require.NoError(t, err)
	c, err := s.Seal("callback", []byte("hush"))
	require.NoError(t, err)
	p, err := s.Open("callback", c)
	require.NoError(t, err)
	assert.Equal(t, "hush", string(p))
	_, err = s.Open("artifact", c)
	assert.Error(t, err, "bound to its purpose")
	c[len(c)-1] ^= 1
	_, err = s.Open("callback", c)
	assert.Error(t, err, "tamper-evident")

	var none *Sealer
	_, err = none.Seal("x", nil)
	assert.ErrorIs(t, err, ErrNoKey)

	m := s.MAC("unsub", "ch1")
	assert.True(t, s.CheckMAC("unsub", "ch1", m))
	assert.False(t, s.CheckMAC("unsub", "ch2", m))
	assert.False(t, s.CheckMAC("other", "ch1", m))
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"raw": strings.Repeat("k", 32),
		"hex": strings.Repeat("ab", 32) + "\n",
		"b64": "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=\n",
	} {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		_, err := Load(p)
		assert.NoError(t, err, name)
	}
	p := filepath.Join(dir, "short")
	require.NoError(t, os.WriteFile(p, []byte("short"), 0o600))
	_, err := Load(p)
	assert.Error(t, err)
}
