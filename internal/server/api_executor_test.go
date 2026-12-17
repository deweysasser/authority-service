package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/deweysasser/authority-service/internal/seal"
	"github.com/deweysasser/authority-service/internal/store"
)

const sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func TestExecutorAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	st := e.srv.Store()
	k, err := seal.New(make([]byte, 32))
	require.NoError(t, err)
	st.SetSealer(k)
	require.NoError(t, st.GrantRole(ctx, store.AdminCLI, e.aliceID, store.RoleAdmin))
	require.NoError(t, st.AcceptClient(ctx, store.AdminCLI, "bob", "broker"))

	// Admin defines the instance; bob can't.
	inst := map[string]any{"type": "ssh-ca", "executor_group": "prod", "limits": map[string]any{"max_duration": "8h"}}
	code, _ := e.do("PUT", "/admin/workflows/prod-ssh", e.bob, inst)
	assert.Equal(t, http.StatusNotFound, code)
	code, doc := e.do("PUT", "/admin/workflows/prod-ssh", e.alice, inst)
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "no", doc["capabilities"].(map[string]any)["early_end"], "ssh-ca without a KRL can't end early")

	// An executor registers, waits, and is approved into the group.
	code, doc = e.do("POST", "/executors", "", map[string]any{"name": "zone-a"})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	xtok, xid := doc["token"].(string), doc["id"].(string)
	code, _ = e.do("POST", "/executor/"+xid+"/tasks", xtok, nil)
	assert.Equal(t, http.StatusForbidden, code, "pending")
	code, doc = e.do("POST", "/admin/executor/"+xid+"/approve", e.alice, map[string]any{"groups": []string{"prod"}})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	code, _ = e.do("POST", "/executor/"+xid+"/tasks", xtok, nil)
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = e.do("POST", "/executor/someone-else/tasks", xtok, nil)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = e.do("GET", "/me/inbox", xtok, nil)
	assert.Equal(t, http.StatusForbidden, code, "executor tokens reach the executor API only")

	// A workflow-backed standing request; bob files a case for himself.
	code, doc = e.do("POST", "/standing", e.alice, map[string]any{
		"client": "broker", "key": "prod-ssh", "title": "Prod SSH", "panel": []string{"alice", "bob"}, "quorum": 1,
		"workflow": "prod-ssh", "requesters": map[string]any{"humans": []string{"*"}},
		"duration": map[string]any{"requested": "4h", "required": true},
		"scope": map[string]any{"fields": []any{
			map[string]any{"name": "account", "type": "level", "values": []string{"app", "root"}, "requested": "root"},
			map[string]any{"name": "public_key", "type": "text", "requested": ""},
		}},
	})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	code, doc = e.do("POST", "/standing/prod-ssh/requests", e.bob, map[string]any{
		"justification": "OPS-1", "public_key": sshKey, "scope": map[string]any{"account": "app"},
		"duration": map[string]any{"requested": "1h"}})
	require.Equal(t, http.StatusCreated, code, "%v", doc)
	id := doc["id"].(string)
	assert.Nil(t, doc["grant"])

	// The executor long-polls; alice's approval wakes it.
	got := make(chan map[string]any, 1)
	go func() {
		_, task := e.do("POST", "/executor/"+xid+"/tasks?wait=10s", xtok, map[string]any{"version": "test"})
		got <- task
	}()
	time.Sleep(100 * time.Millisecond)
	code, doc = e.do("POST", "/request/"+id+"/vote", e.alice, map[string]any{"choice": "approve"})
	require.Equal(t, http.StatusOK, code, "%v", doc)
	var task map[string]any
	select {
	case task = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll didn't wake")
	}
	require.Equal(t, "grant", task["kind"], "%v", task)
	assert.Equal(t, sshKey, task["public_key"])
	assert.Equal(t, "bob", task["requester"].(map[string]any)["name"])
	lease := task["lease_id"].(string)

	code, _ = e.do("POST", "/lease/"+lease+"/heartbeat", xtok, nil)
	assert.Equal(t, http.StatusOK, code)
	code, doc = e.do("PUT", "/lease/"+lease+"/result", xtok, map[string]any{
		"installed": map[string]any{"serial": 7}, "artifact": "ssh-ed25519-cert-v01@openssh.com AAAA...", "details": "serial 7"})
	require.Equal(t, http.StatusNoContent, code, "%v", doc)
	code, _ = e.do("PUT", "/lease/"+lease+"/result", xtok, map[string]any{})
	assert.Equal(t, http.StatusGone, code, "fenced")

	// The document carries the grant; the artifact is the requester's.
	code, doc = e.do("GET", "/request/"+id, e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	g := doc["grant"].(map[string]any)
	assert.Equal(t, "active", g["state"])
	assert.Equal(t, "prod-ssh", g["instance"])
	code, _ = e.do("GET", "/request/"+id+"/artifact", e.alice, nil)
	assert.Equal(t, http.StatusNotFound, code)
	code, doc = e.do("GET", "/request/"+id+"/artifact", e.bob, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, doc["artifact"], "cert-v01")

	// Reconcile listing.
	code, doc = e.do("GET", "/executor/"+xid+"/grants?instance=prod-ssh", xtok, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, doc["grants"], 1)
	assert.Nil(t, doc["next_cursor"])

	// bob is done.
	code, _ = e.do("POST", "/request/"+id+"/relinquish", e.alice, nil)
	assert.Equal(t, http.StatusNotFound, code, "only the requester")
	code, doc = e.do("POST", "/request/"+id+"/relinquish", e.bob, nil)
	require.Equal(t, http.StatusOK, code, "%v", doc)
	assert.Equal(t, "lapsed", doc["state"])
	assert.Equal(t, "revoking", doc["grant"].(map[string]any)["state"])
	code, task = e.do("POST", "/executor/"+xid+"/tasks", xtok, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "revoke", task["kind"])
	assert.Equal(t, float64(7), task["installed"].(map[string]any)["serial"])
	code, _ = e.do("POST", "/lease/"+task["lease_id"].(string)+"/failure", xtok, map[string]any{"reason": "krl push failed", "retryable": true})
	assert.Equal(t, http.StatusNoContent, code)

	code, doc = e.do("GET", "/admin/executors", e.alice, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "test", doc["executors"].([]any)[0].(map[string]any)["version"])
	code, doc = e.do("GET", "/workflows", e.bob, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, doc["workflows"], 1)
}
