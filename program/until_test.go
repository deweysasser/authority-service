package program

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseUntil(t *testing.T) {
	zone := time.FixedZone("X", 2*3600)
	now := time.Date(2026, 12, 31, 17, 30, 0, 0, zone)
	for in, want := range map[string]time.Time{
		"18:00":                time.Date(2026, 12, 31, 18, 0, 0, 0, zone),
		"09:15":                time.Date(2027, 1, 1, 9, 15, 0, 0, zone), // tomorrow
		"17:30":                time.Date(2027, 1, 1, 17, 30, 0, 0, zone),
		"2027-01-02 08:00":     time.Date(2027, 1, 2, 8, 0, 0, 0, zone),
		"2027-01-02T08:00":     time.Date(2027, 1, 2, 8, 0, 0, 0, zone),
		"2027-01-02T08:00:00Z": time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC),
	} {
		got, err := parseUntil(in, now)
		require.NoError(t, err, in)
		assert.True(t, want.Equal(*got), "%s: %s", in, got)
	}
	got, err := parseUntil("", now)
	require.NoError(t, err)
	assert.Nil(t, got)
	for _, in := range []string{"6pm", "25:00", "tomorrow", "2h"} {
		_, err := parseUntil(in, now)
		assert.Error(t, err, in)
	}
}
