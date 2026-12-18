package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pager(t *testing.T, pages map[string]string, status map[string]int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "x", r.URL.Query().Get("instance"), "the original query is kept")
		c := r.URL.Query().Get("cursor")
		if s := status[c]; s != 0 {
			w.WriteHeader(s)
			return
		}
		body, ok := pages[c]
		if !ok {
			t.Errorf("unexpected cursor %q", c)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

func collect(c *Client) ([]string, error) {
	var items []string
	err := c.All(context.Background(), "/things?instance=x", func(raw json.RawMessage) error {
		var p struct {
			Items []string `json:"items"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		items = append(items, p.Items...)
		return nil
	})
	return items, err
}

func TestAllFollowsCursorToEnd(t *testing.T) {
	ts := pager(t, map[string]string{
		"":      `{"items":["a","b"],"next_cursor":"c 1&x"}`,
		"c 1&x": `{"items":["c","d"],"next_cursor":"c2"}`,
		"c2":    `{"items":["e"]}`,
	}, nil)
	defer ts.Close()
	items, err := collect(New(ts.URL, "tok"))
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d", "e"}, items, "cursor escaped, every page read")
}

func TestAllRefusesRepeatedCursor(t *testing.T) {
	ts := pager(t, map[string]string{
		"":   `{"items":["a"],"next_cursor":"c1"}`,
		"c1": `{"items":["b"],"next_cursor":"c1"}`,
	}, nil)
	defer ts.Close()
	_, err := collect(New(ts.URL, "tok"))
	assert.ErrorContains(t, err, "repeated cursor", "a partial list is an error, not a result")
}

func TestAllFailsOnLaterPage(t *testing.T) {
	ts := pager(t, map[string]string{"": `{"items":["a"],"next_cursor":"c1"}`}, map[string]int{"c1": http.StatusBadGateway})
	defer ts.Close()
	_, err := collect(New(ts.URL, "tok"))
	assert.Error(t, err)
}
