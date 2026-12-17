package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/approval-service/internal/seal"
)

func TestChannelsAPI(t *testing.T) {
	e := setup(t)
	code, doc := e.do("POST", "/me/channels", e.alice, map[string]any{"kind": "signal", "address": "+15551112222",
		"quiet": map[string]any{"start": "22:00", "end": "07:00", "tz": "Europe/Berlin"}})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	ch := doc["channel"].(map[string]any)
	id := ch["id"].(string)
	assert.Equal(t, false, ch["verified"])

	code, doc = e.do("POST", "/me/channels/"+id+"/verify", e.alice, map[string]any{"code": "000000"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "invalid", doc["type"])
	code, _ = e.do("POST", "/me/channels/"+id+"/verify", e.bob, map[string]any{"code": "000000"})
	assert.Equal(t, http.StatusNotFound, code, "not bob's channel")

	code, doc = e.do("GET", "/me/channels", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, doc["channels"], 1)
	code, doc = e.do("GET", "/me/channels", e.bob, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Empty(t, doc["channels"])

	code, doc = e.do("PATCH", "/me/channels/"+id, e.alice, map[string]any{"min_priority": "high"})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "high", doc["min_priority"])

	code, doc = e.do("POST", "/me/channels", e.alice, map[string]any{"kind": "webhook", "address": "http://127.0.0.1/x"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "destination-not-allowed", doc["type"])
	code, doc = e.do("POST", "/me/channels", e.alice, map[string]any{"kind": "webhook", "address": "https://10.0.0.1/x"})
	assert.Equal(t, "destination-not-allowed", doc["type"], "%v", code)
	code, doc = e.do("POST", "/me/channels", e.alice, map[string]any{"kind": "webhook", "address": "https://hooks.example/x"})
	assert.Equal(t, "invalid", doc["type"], "no secret key: %v", code)

	code, _ = e.do("DELETE", "/me/channels/"+id, e.bob, nil)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = e.do("DELETE", "/me/channels/"+id, e.alice, nil)
	assert.Equal(t, http.StatusNoContent, code)

	code, _ = e.do("PUT", "/me/settings", e.alice, map[string]any{"result_fyi": "off"})
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = e.do("PUT", "/me/settings", e.alice, map[string]any{"result_fyi": "sometimes"})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
}

func TestCallbacksAPIAndUnsubscribe(t *testing.T) {
	e := setup(t)
	code, doc := e.do("PUT", "/clients/broker/callbacks", e.alice, map[string]any{"allow": []string{"https://broker.example/hooks/"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "no-secret-key", doc["type"])

	k, _ := seal.New([]byte(strings.Repeat("k", 32)))
	e.srv.st.SetSealer(k)
	code, doc = e.do("PUT", "/clients/broker/callbacks", e.bob, map[string]any{"allow": []string{"https://broker.example/hooks/"}})
	assert.Equal(t, http.StatusNotFound, code, "not bob's client")
	code, doc = e.do("PUT", "/clients/broker/callbacks", e.alice, map[string]any{"allow": []string{"https://broker.example/hooks/"}})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.True(t, strings.HasPrefix(doc["secret"].(string), "cbsec_"))
	code, doc = e.do("GET", "/clients/broker/callbacks", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Nil(t, doc["secret"], "never shown again")

	body := map[string]any{}
	for k, v := range accessBody {
		body[k] = v
	}
	body["callback"] = "https://evil.example/x"
	code, doc = e.do("POST", "/requests", e.client, body)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "callback-not-allowed", doc["type"])
	body["callback"] = "https://broker.example/hooks/approval"
	code, _ = e.do("POST", "/requests", e.client, body)
	assert.Equal(t, http.StatusCreated, code)

	code, doc = e.do("POST", "/me/channels", e.alice, map[string]any{"kind": "signal", "address": "+15551112222"})
	require.Equal(t, http.StatusCreated, code)
	id := doc["channel"].(map[string]any)["id"].(string)
	u, _ := url.Parse(e.srv.UnsubscribeURL(id))
	resp, err := http.Post(e.ts.URL+u.Path+"?t=bad", "", nil)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, err = http.Post(e.ts.URL+u.RequestURI(), "application/x-www-form-urlencoded", strings.NewReader("List-Unsubscribe=One-Click"))
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	_, doc = e.do("GET", "/me/channels", e.alice, nil)
	assert.Equal(t, false, doc["channels"].([]any)[0].(map[string]any)["enabled"])
}
