# OneCLI management API (checked against onecli/onecli @553f235, 2026-12-14)

Model: vault → services (secrets) → **agent sessions**. A session has its own
`oc_agent_…` token, one expiry for the whole session, and a list of service ids.
The grant is an `AgentSessionAccess(sessionId, secretId)` row: no expiry, no
label, no level.

Auth: `Authorization: Bearer oc_key_…` (a managing key, minted in the
dashboard: `POST /v2/keys {"name","expiresInDays","permissions":["manage"]}`).
API on `:10256`, or `/v2` behind the dashboard origin.

| Method | Path | Notes |
|---|---|---|
| GET | /v2/agent-sessions?limit=&cursor=&vault=&q=&status=live\|ended&service= | `{"data":[…],"nextCursor":…}`; page to null |
| GET | /v2/agent-sessions/{id} | inline `services: [{id,kind,name,…}]`, `status: live\|paused\|expired\|ended` |
| PUT | /v2/agent-sessions/{id}/services/{serviceId} | 204, idempotent; 409 on ended session |
| DELETE | /v2/agent-sessions/{id}/services/{serviceId} | 204, idempotent |
| POST | /v2/agent-sessions | `{vaultId, services, expiresIn, name, provider…}` → 201 with token (shown once) |

Errors: `{"error":{"code","message","details","requestId"}}`.

Consequences for the `onecli` workflow type:
- Requester identity = an existing agent **session id** (identity mapping in
  executor config: approval agent name → OneCLI session id). An agent already
  running can only be granted through its session.
- Scope `secrets` = set of OneCLI service ids from the instance allowlist.
- Grant = PUT each service; revoke = DELETE each; update = diff.
- No per-grant native expiry: relies on the executor deadline and server
  lapse (layers 2 and 3). No tags: reconcile treats every allow-listed
  service on a mapped session without an active grant as an orphan.
- Access levels and host scoping are vault-wide, so they are not scope fields.
