# HTTP API reference

The approval service exposes one JSON API on the main listener (`--listen`),
next to the HTML UI. Askers (`apc_` client tokens) file requests and read
results; humans (`aph_`) and agents (`apa_`) vote, delegate and manage
notification channels; executors (`apx_`) lease workflow tasks and report
outcomes; admins manage actors, executors and workflow instances. Every API
call authenticates with a bearer token. Browser sessions authenticate only
the HTML UI, never the JSON API. This document describes what the code does;
the [README](../README.md) explains the concepts.

## Contents

- [Conventions](#conventions)
  - [Authentication and token kinds](#authentication-and-token-kinds)
  - [Request bodies](#request-bodies)
  - [Errors](#errors)
  - [Rate limits](#rate-limits)
  - [Long polling](#long-polling)
  - [Pagination](#pagination)
  - [Idempotency](#idempotency)
  - [Durations and timestamps](#durations-and-timestamps)
- [Route summary](#route-summary)
- [The request document](#the-request-document)
- [Scope](#scope)
  - [Schema](#schema)
  - [Field types](#field-types)
  - [Values and narrowing](#values-and-narrowing)
  - [Intersection](#intersection)
  - [Duration policy](#duration-policy)
- [Asker endpoints](#asker-endpoints)
- [Voter endpoints](#voter-endpoints)
- [Standing requests](#standing-requests)
- [Delegations](#delegations)
- [Identity, channels and settings](#identity-channels-and-settings)
- [Callbacks allowlist](#callbacks-allowlist)
- [Workflow requester endpoints](#workflow-requester-endpoints)
- [Executor API](#executor-api)
- [Admin endpoints](#admin-endpoints)
- [Registration and CLI login](#registration-and-cli-login)
- [Callback and webhook payloads](#callback-and-webhook-payloads)
- [Health, readiness and metrics](#health-readiness-and-metrics)
- [HTML UI routes](#html-ui-routes)

## Conventions

### Authentication and token kinds

Send `Authorization: Bearer <token>`. A token is a prefix plus 43 base62
characters (256 bits). The server stores only its SHA-256.

| Prefix | Kind | Issued by | May |
|---|---|---|---|
| `apc_` | client | `approval admin create-client`, or the UI's Clients page | File requests (`POST /requests`), read, withdraw and close its own requests, list its standing requests and workflows |
| `aph_` | human | `approval login` (30 days, carries the OIDC sign-in's `auth_time`), or `approval admin issue-token` (`auth_time` = issue time) | Vote, delegate, escalate, file cases, manage channels, standing requests, callbacks; admin routes per role |
| `apa_` | agent | `POST /agents` (pending until approved), or `approval admin issue-token` | Vote, escalate, file cases, manage channels. Cannot delegate, own standing requests or hold roles |
| `apx_` | executor | `POST /executors` (pending until approved) | Executor API only |

Authentication outcomes, in order:

| Condition | Status | `type` |
|---|---|---|
| No `Authorization: Bearer` header | 401, `WWW-Authenticate: Bearer realm="approval"` | `unauthorized` |
| Unknown, malformed, revoked or expired token; client revoked; actor or executor suspended or rejected | 401, `WWW-Authenticate: Bearer realm="approval", error="invalid_token"` | `unauthorized` |
| Token kind not allowed on the route | 403 | `forbidden` (detail `not available to <kind> tokens`) |
| Actor or executor still `pending` | 403 | `pending-approval` |

A pending agent or executor may call only `GET /me`.

Roles (`admin`, `actor_admin`, `view_all`) belong to humans. `admin`
implies the other two. Admin routes answer `404 not-found`, not 403, to a
human without the role.

Visibility: a request the caller can't see is `404 not-found`, the same as
one that doesn't exist. A client sees its own requests. A human or agent sees
a request if it is the requester (`requested_by`), a seat's assignee, in a
seat's delegation chain, or the author of a seat's current vote. A human with
`view_all` sees every request.

### Request bodies

- JSON, at most 64 KiB. Unknown fields are refused. A malformed or oversized
  body, or an unknown field, is `400 bad-request` with the decoder's message
  in `detail`.
- Routes marked "body optional" accept an empty body (`Content-Length: 0`).
- Strings are limited per field; the limits appear in each table.

Every response carries `X-Content-Type-Options: nosniff` and, unless the
handler set one, `Cache-Control: no-store`.

### Errors

Errors are RFC 9457 problem documents, `Content-Type:
application/problem+json`. `type` is a bare slug, not a URI.

```json
{"type": "scope-widened", "title": "Unprocessable Entity", "status": 422,
 "detail": "scope widened: role: \"admin\" is above the requested \"write\""}
```

| Status | `type` | Meaning |
|---|---|---|
| 400 | `bad-request` | Malformed JSON, unknown field, body too large, bad `wait` or `after_revision` |
| 401 | `unauthorized` | See [Authentication](#authentication-and-token-kinds) |
| 401 | `step-up-required` | The human's sign-in is older than the request allows. `Location` is the request's `/r/{id}` page |
| 401 | `verified-vote-required` | The request's workflow needs a verified approval; humans must approve on the `/r/{id}` page. `Location` set |
| 403 | `forbidden` | Visible, but the caller may not do this (also wrong token kind) |
| 403 | `pending-approval` | Account not yet approved |
| 404 | `not-found` | Absent or not visible. `detail` is always empty |
| 409 | `vote-conflict` | `expected_vote_rev` does not match the seat's current vote |
| 409 | `closed` | The request (or grant) no longer accepts this change |
| 409 | `conflict` | Duplicate name or key, illegal state transition, too many pending registrations |
| 410 | `lease-gone` | Executor lease expired, taken over, or not this executor's |
| 422 | `invalid` | A field failed validation |
| 422 | `scope-widened` | A granted or requested value is outside what was requested (also a non-positive vote duration, or an `until` already past) |
| 422 | `duration-too-long` | A vote's duration exceeds the requested duration or 720h, or its `until` is later than the requested one or over 720h away |
| 422 | `client-not-accepted` | A named human doesn't exist, isn't active, or hasn't accepted the client (indistinguishable) |
| 422 | `callback-not-allowed` | `callback` is not under the client's allowlist, or the client has no callback secret |
| 422 | `already-seated` | The delegate can't take the seat: it holds, voted or escalated a seat of the request, is the case's requester, or is an agent and the request needs `fresh_auth` |
| 422 | `delegation-cycle` | The delegation would form a cycle or exceed 4 hops |
| 422 | `not-enough-approvers` | Removing the requester from the panel leaves fewer seats than the quorum or `min_human_approvals` |
| 422 | `no-secret-key` | The server runs without `--secret-key-file` |
| 422 | `destination-not-allowed` | A webhook URL is not https, has credentials or a fragment, or is a literal non-public IP outside the allowed ranges |
| 429 | `rate-limited` | See [Rate limits](#rate-limits) |
| 500 | `internal` | Logged server-side; no detail |
| 503 | `not-ready` | `/readyz` only |

Unknown paths and wrong methods get Go's `net/http` plain-text 404 and 405.

### Rate limits

Token buckets; `burst` tokens, refilled one per `interval`. No
`Retry-After` header is sent.

| Limit | Key | Burst | Refill |
|---|---|---|---|
| `POST /requests`, `POST /standing/{key}/requests` | caller id (client, or filing human/agent) | 120 | 1/s |
| `POST /request/{id}/vote` by agents | agent id | 60 | 1/s |
| `POST /agents`, `POST /executors` | client IP (IPv6 by /64) | 5 | 1/min |
| `POST /auth/cli/token` | client IP | 20 | 1/6s |

With `--trust-proxy`, the client IP is the rightmost `X-Forwarded-For`
entry. Other limits are counts, not rates: at most 100 pending agents, 20
pending executors, 10 channels per actor, 10 channel creations per actor per
24h, 20 callback prefixes per client.

### Long polling

Three routes hold the response open until something happens:

| Route | Returns when | Otherwise after `wait` |
|---|---|---|
| `GET /request/{id}?wait=D&after_revision=N` | `revision > N`, or the request is terminal | 200, current document |
| `GET /me/inbox?wait=D` | The inbox is non-empty | 200, `{"requests": []}` |
| `POST /executor/{id}/tasks?wait=D` | A task is leased | 204 |

- `wait` is a Go duration (`30s`, `1m`). Missing or `0` means no wait.
  Negative or unparsable is `400 bad-request`. Values above 60s are capped
  at 60s.
- The server wakes waiters on commits that touch the request, the actor's
  assignments, or the task queue. The task claim also re-checks every 5s
  (backoff and lease expiry are time-based).
- A client disconnect ends the wait without a response.
- Re-poll in a loop. There is no server-side cursor; pass the last
  `revision` you saw as `after_revision`.

"Terminal" means state `lapsed`, `withdrawn` or `expired`; or `closed`
unless the current result is an approval with a `valid_until` (such a
closed request still lapses later, and that is a new revision).

### Pagination

Paged lists take `cursor` and `limit` and return `next_cursor` when the
page is full. Pass `next_cursor` back as `cursor`. A page shorter than
`limit` has no `next_cursor`; a full last page returns a `next_cursor`
whose next page is empty.

| Route | Order | Cursor value | `limit` default / max |
|---|---|---|---|
| `GET /requests` | request id, newest first | last request id | 50 / 100 (out of range → 50) |
| `GET /me/history` | request id, newest first | last request id | 50 / 100 |
| `GET /admin/actors` | name | last actor name | 100 / 500 |
| `GET /admin/audit` | audit id, newest first | last audit id (decimal string) | 100 / 500 |
| `GET /executor/{id}/grants` | grant id | last grant id | 500 / 500 |

Unpaginated (the whole list in one response): `GET /me/inbox`,
`GET /standing`, `GET /delegations`, `GET /me/channels`, `GET /workflows`,
`GET /admin/executors`. Their sizes are bounded only by data (channels: 10
per actor).

### Idempotency

`POST /requests` and `POST /standing/{key}/requests` take an optional
`Idempotency-Key` header. Keys are scoped to the client (and, for cases filed
by a human or agent, to that requester). A repeat with a known key returns
the original request with `200 OK` instead of `201 Created`. The body of the
repeat is not compared with the original, but it is validated first: a repeat
whose `expires_at` has passed, whose callback is no longer allowed or whose
standing request was archived fails instead of replaying. Concurrent first
uses create one request; the others get the `200` replay.

### Durations and timestamps

- Durations are Go duration strings: `"90s"`, `"30m"`, `"4h"`. Responses
  format them the same way (`"4h0m0s"`).
- Timestamps are RFC 3339. Stored times are UTC with millisecond precision;
  `server_time` and a lease's `expires_at` may carry the server's zone offset
  and more digits. Parse the offset.
- A list with no items may be `null` (`roles` in `GET /me`, `actors`,
  `entries`).
- Ids are UUIDv7 strings. Request codes are 7 characters, `XXX-XXX`, from
  `23456789ABCDEFGHJKMNPQRSTUVWXYZ`.
- Every request document carries `server_time`; compare `valid_until`
  against it, not against your clock.

## Route summary

C = client, H = human, A = agent, X = executor, — = no token.

| Method | Path | Callers | Section |
|---|---|---|---|
| POST | `/requests` | C | [Create a request](#post-requests) |
| GET | `/requests` | C | [List requests](#get-requests) |
| GET | `/request/{id}` | C H A | [Get / wait](#get-requestid) |
| POST | `/request/{id}/withdraw` | C | [Withdraw](#post-requestidwithdraw) |
| POST | `/request/{id}/close` | C | [Close](#post-requestidclose) |
| POST | `/request/{id}/vote` | H A | [Vote](#post-requestidvote) |
| POST | `/request/{id}/delegate` | H | [Delegate a request](#post-requestiddelegate) |
| POST | `/request/{id}/escalate` | H A | [Escalate](#post-requestidescalate) |
| GET | `/request/{id}/artifact` | H A | [Artifact](#get-requestidartifact) |
| POST | `/request/{id}/relinquish` | H A | [Relinquish](#post-requestidrelinquish) |
| POST | `/request/{id}/retry-grant` | H A | [Retry grant](#post-requestidretry-grant) |
| GET | `/me` | C H A X (pending allowed) | [Me](#get-me) |
| GET | `/me/inbox` | H A | [Inbox](#get-meinbox) |
| GET | `/me/history` | H A | [History](#get-mehistory) |
| GET | `/standing` | C H A | [List standing](#get-standing) |
| POST | `/standing` | H | [Create standing](#post-standing) |
| GET | `/standing/{key}` | C H A | [Get standing](#get-standingkey) |
| PUT | `/standing/{key}` | H | [Update standing](#put-standingkey) |
| POST | `/standing/{key}/archive` | H | [Archive standing](#post-standingkeyarchive) |
| POST | `/standing/{key}/requests` | H A | [File a case](#post-standingkeyrequests) |
| GET | `/delegations` | H A | [List delegations](#get-delegations) |
| POST | `/delegations` | H | [Delegate a standing request](#post-delegations) |
| POST | `/delegations/{id}/revoke` | H | [Revoke delegation](#post-delegationsidrevoke) |
| GET | `/me/channels` | H A | [Channels](#channels) |
| POST | `/me/channels` | H A | [Channels](#channels) |
| PATCH | `/me/channels/{id}` | H A | [Channels](#channels) |
| DELETE | `/me/channels/{id}` | H A | [Channels](#channels) |
| POST | `/me/channels/{id}/verify` | H A | [Channels](#channels) |
| POST | `/me/channels/{id}/resend` | H A | [Channels](#channels) |
| POST | `/me/channels/{id}/test` | H A | [Channels](#channels) |
| PUT | `/me/settings` | H | [Settings](#put-mesettings) |
| POST | `/unsubscribe/{id}?t=MAC` | — | [Unsubscribe](#post-unsubscribeid) |
| GET | `/clients/{name}/callbacks` | H (client owner) | [Callbacks allowlist](#callbacks-allowlist) |
| PUT | `/clients/{name}/callbacks` | H (client owner) | [Callbacks allowlist](#callbacks-allowlist) |
| GET | `/workflows` | C H A | [Workflows](#get-workflows) |
| POST | `/agents` | — | [Register an agent](#post-agents) |
| POST | `/executors` | — | [Register an executor](#post-executors) |
| POST | `/auth/cli/token` | — | [CLI login](#post-authclitoken) |
| POST | `/executor/{id}/tasks` | X | [Claim a task](#post-executoridtasks) |
| GET | `/executor/{id}/grants` | X | [List grants](#get-executoridgrants) |
| POST | `/lease/{id}/heartbeat` | X | [Heartbeat](#post-leaseidheartbeat) |
| PUT | `/lease/{id}/result` | X | [Result](#put-leaseidresult) |
| POST | `/lease/{id}/failure` | X | [Failure](#post-leaseidfailure) |
| GET | `/admin/actors` | H `actor_admin` | [Admin](#admin-endpoints) |
| POST | `/admin/actor/{id}/{verb}` | H `actor_admin` | [Admin](#admin-endpoints) |
| GET | `/admin/audit` | H `view_all` | [Admin](#admin-endpoints) |
| GET | `/admin/stats` | H `view_all` | [Admin](#admin-endpoints) |
| GET | `/admin/version` | H `view_all` | [Admin](#admin-endpoints) |
| PUT | `/admin/workflows/{name}` | H `admin` | [Admin](#admin-endpoints) |
| GET | `/admin/executors` | H `admin` | [Admin](#admin-endpoints) |
| POST | `/admin/executor/{id}/{verb}` | H `admin` | [Admin](#admin-endpoints) |
| GET | `/healthz`, `/readyz` | — | [Health](#health-readiness-and-metrics) |
| GET | `/metrics` (metrics listener) | — | [Health](#health-readiness-and-metrics) |

## The request document

Every request route returns this document (`RequestDoc`). It is the same for
every viewer, and it is the `request` of a callback.

| Field | Type | Notes |
|---|---|---|
| `id` | string | UUIDv7 |
| `code` | string | Short code, e.g. `K7Q-2MX` |
| `state` | string | `pending`, `approved`, `rejected`, `closed`, `lapsed`, `withdrawn`, `expired` |
| `revision` | int | Current result revision; 0 until the first result |
| `client` | ref | `{id, name, kind: "client"}`: the asking client (for cases, the standing request's client) |
| `standing` | ref, omitted | `{id, name: <key>, kind: "standing"}` for cases |
| `requested_by` | ref or `null` | The human or agent who filed a case; `null` for client requests |
| `fresh_auth` | duration, omitted | Sign-in age a human voter must have |
| `renews` | string, omitted | Id of the request this one renews |
| `title`, `justification`, `question` | string | Asker's text; justification is Markdown. Justification, question, context and vote notes are deleted `--resolved-retention` (default 1 year) after the request finishes |
| `scope` | schema | `{"fields": [...]}`; `requested` values are as sent for a one-off request, normalized for a case; `{"fields": null}` when there is no scope |
| `duration` | object, omitted | `{"requested": "4h0m0s", "until": "<time>", "required": true}`, each omitted when unset |
| `quorum` | int | |
| `veto` | bool | |
| `min_human_approvals` | int | |
| `priority` | string | `low`, `normal`, `high` |
| `revisable` | bool | `false`: the request closes with its first result |
| `context` | object, omitted | Asker's JSON object |
| `seats` | array | See below |
| `tally` | object | `{approve, reject, not_voted}` over current votes. While pending, an `expired` approval counts as not voted |
| `result` | object or `null` | The latest entry of `history` |
| `history` | array | Every result revision, oldest first |
| `created_at` | time | |
| `expires_at` | time, omitted | Pending past this → `expired` |
| `approved_at` | time, omitted | When the approval requirements were first met. Every approval's duration counts from it; it never moves |
| `resolved_at` | time, omitted | First result |
| `closed_at` | time, omitted | Closed, withdrawn or expired |
| `acted_on` | int, omitted | Revision the asker said it acted on at close |
| `close_note` | string, omitted | Close or withdraw note |
| `url` | string | `<public-url>/r/{id}` |
| `server_time` | time | Server clock at response time |
| `grant` | object or `null` | Workflow-backed requests only; see [Grant](#grant-object) |

Seat:

| Field | Type | Notes |
|---|---|---|
| `seat` | int | 1-based |
| `owner` | ref | Human the seat belongs to |
| `assignee` | ref | Actor the seat currently routes to |
| `chain` | ref[] | Owner first, then each delegate, ending at the assignee |
| `vote` | object or `null` | Current vote |

Vote (`seats[].vote`):

| Field | Type | Notes |
|---|---|---|
| `choice` | string | `approve` or `reject` |
| `scope` | values, omitted | Approvals: the complete granted scope |
| `duration` | duration, omitted | Approvals: for up to this long, from `approved_at` |
| `until` | time, omitted | Approvals: not past this |
| `valid_until` | time, omitted | When the approval ends. Absent if it is open-ended, or has a duration that hasn't started (no `approved_at`) |
| `expired` | bool, omitted | `true` once the approval has ended and no longer counts. On a pending request the seat can, and is asked to, vote again |
| `note` | string, omitted | |
| `by` | ref | Actor who cast it (`kind` `human` or `agent`) |
| `at` | time | |
| `vote_rev` | int | Starts at 1 per seat; pass it as `expected_vote_rev` to change the vote |

Result revision (`result`, `history[]`):

| Field | Type | Notes |
|---|---|---|
| `revision` | int | |
| `status` | string | `approved`, `rejected`, `lapsed` |
| `scope` | values, omitted | Approved: intersection of live approvals |
| `valid_until` | time, omitted | Approved: earliest end among live approvals; absent means open-ended |
| `reason` | string | `quorum`, `veto`, `no-quorum`, `quorum-lost`, `lapsed`, `relinquished` |
| `tally` | object | Tally when this revision was recorded |
| `at` | time | |

Act on `result.scope` and `result.valid_until`, not on what you asked for.

How results are computed: live approvals are approve votes that haven't
ended; a duration only runs once `approved_at` is set. With `veto`, any reject gives `rejected`
(`veto`). Live approvals ≥ `quorum` and live human approvals ≥
`min_human_approvals` gives `approved` (`quorum`). An approved request that
falls short becomes `lapsed` if an approval ran out or was ended, else
`rejected` (`quorum-lost`). A pending request that can no longer reach the
quorum with its open seats (unvoted, or with an ended approval) is `rejected` (`no-quorum`). A resolved request
never returns to `pending`. `lapsed` is final.

### Grant object

| Field | Type | Notes |
|---|---|---|
| `id` | string | Grant id |
| `instance`, `type` | string | Workflow instance and its type |
| `capabilities` | object | `{native_expiry: bool, early_end: "yes"|"krl"|"no"}` |
| `state` | string | `provisioning`, `active`, `updating`, `revoking`, `revoked`, `failed`, `revoke_failed` |
| `installed` | any, omitted | Executor's non-secret record of what it installed |
| `details` | string, omitted | Executor's text for the page (≤2000) |
| `valid_until` | time, omitted | |
| `active_since` | time, omitted | |
| `last_error` | string, omitted | |
| `has_artifact` | bool | Fetch with `GET /request/{id}/artifact` |
| `updated_at` | time | |

## Scope

Source: `internal/scope/scope.go`.

### Schema

A one-off request's `scope` is a schema. Unknown keys in the schema are
refused (`422 invalid`; `400 bad-request` in a standing request's schema).

```json
{"fields": [
  {"name": "hosts", "type": "set", "label": "Hosts",
   "items": [{"key": "db-1", "label": "Primary"}, {"key": "db-2"}],
   "min_items": 1, "requested": ["db-1", "db-2"]},
  {"name": "role", "type": "level", "values": ["read", "write", "admin"], "requested": "write"},
  {"name": "rows", "type": "number", "min": 1, "unit": "rows", "requested": 1000},
  {"name": "break_glass", "type": "flag", "requested": true},
  {"name": "ticket", "type": "text", "requested": "OPS-4411"}
]}
```

| Field key | Type | Applies to | Rules |
|---|---|---|---|
| `name` | string | all | `^[a-z][a-z0-9_]{0,31}$`, unique |
| `type` | string | all | `set`, `level`, `number`, `flag`, `text` |
| `label` | string | all | ≤200 bytes |
| `requested` | JSON | all | Required; not `null`; must be valid for the type |
| `items` | `[{key, label?, description?}]` | set | 1–64 items; `key` non-empty, ≤200, unique; `label` ≤200; `description` ≤1000 |
| `min_items` | int | set | Minimum items an approval keeps; `0` or absent means 1 |
| `values` | string[] | level | 1–64 levels, least to most privileged |
| `min` | number | number | Lowest value an approval may grant |
| `unit` | string | number | Display only |

At most 16 fields. Keys that don't belong to a field's type (e.g. `items` on
a `level`) are not checked. Errors in the schema are `422 invalid` with
detail `invalid scope schema: ...`. A request with no scope may omit `scope`
or send `null`.

### Field types

| Type | `requested` | An approver may grant | Validation of `requested` |
|---|---|---|---|
| `set` | array of item keys | A subset with at least `min_items` items | Known, unique keys; at least `min_items` |
| `level` | one of `values` | The same or a lower level | Must be in `values` |
| `number` | number | A number ≤ requested and ≥ `min` | ≥ `min` if set |
| `flag` | bool | `false`, or `true` only if requested `true` | bool |
| `text` | string | Exactly the requested text (read-only) | ≤1000 bytes |

### Values and narrowing

Votes (`POST /request/{id}/vote`) and cases (`POST /standing/{key}/requests`)
send values, not a schema: an object from field name to a value of the
field's type.

```json
{"hosts": ["db-1"], "role": "read", "rows": 500, "break_glass": false}
```

- A field left out keeps its requested value.
- An unknown field name, a `null`, a wrong JSON type, an unknown or duplicate
  set key, or anything outside the requested value is `422 scope-widened`,
  with the field and reason in `detail`.
- Sets are normalized to item order, levels and texts to strings, numbers to
  JSON numbers. The granted scope in a vote is always complete (every field).

Per type:

```json
{"hosts": ["db-2"]}          // set: subset of requested, ≥ min_items
{"role": "read"}             // level: index ≤ requested index
{"rows": 10}                 // number: min ≤ value ≤ requested
{"break_glass": false}       // flag: true only if requested true
{"ticket": "OPS-4411"}       // text: must equal requested
```

For a case, the values are the case's requested values and are checked the
same way against the standing request's schema; failure there is
`422 scope-widened` (`requested scope exceeds the standing request: ...`).

### Intersection

The result's scope is the intersection of all live approvals: set
intersection, the lower level, the lower number, flag AND, and text
unchanged. A set intersection may contain fewer than `min_items` items, even
none; it is still the only scope every approver agreed to.

### Duration policy

`duration` on a request or standing request:

```json
{"requested": "4h", "until": "2026-12-18T18:00:00Z", "required": true}
```

| Key | Type | Rules |
|---|---|---|
| `requested` | duration | For up to this long, from when enough people approve. 0 to 720h |
| `until` | time | Not past this, whenever people approve. In the future, within 720h. Not allowed on a standing request |
| `required` | bool | Needs `requested` > 0 or `until` |

Out-of-range values are `422 invalid`; a string that isn't a duration is
`400 bad-request`. Effect on votes:

- An approval without `duration` gets `requested` (if > 0), and one without
  `until` gets the requested `until`. With neither it is open-ended.
- An approval with `duration` must be > 0 (else `422 scope-widened`), ≤720h,
  and ≤ `requested` when `requested` > 0 (else `422 duration-too-long`).
- An approval with `until` must be in the future (else `422 scope-widened`),
  within 720h, and not after the requested `until` (else `422
  duration-too-long`).
- The approval ends at `approved_at` + duration or at `until`, whichever comes
  first. `approved_at` is set once, when the requirements are first met, so a
  later vote can shorten the time but not restart it.
- `required` has no effect at vote time beyond the rules above: any request
  with `requested` > 0 or `until` yields time-limited approvals. It is checked when a
  standing request binds a workflow instance (see
  [Create standing](#post-standing)).

## Asker endpoints

### POST /requests

Create a one-off request, or a case of one of the client's own standing
requests. Client tokens only.

Headers: `Idempotency-Key` (optional, see [Idempotency](#idempotency)).

| Field | Type | Required | Rules |
|---|---|---|---|
| `to` | string or string[] | one-off | 1–20 distinct human names. Each must be active and own or have accepted the client |
| `quorum` | int | one-off, if `to` has >1 name | 1 to `len(to)`; default 1 for one recipient |
| `veto` | bool | no | Default `true` |
| `min_human_approvals` | int | no | 0 to `quorum` |
| `title` | string | one-off | 1–200 bytes after trimming |
| `justification` | string | no | ≤8000 bytes; Markdown |
| `question` | string | no | ≤1000 bytes |
| `scope` | schema / values | no | One-off: a [schema](#schema). Case: [values](#values-and-narrowing) |
| `duration` | duration policy | no | See [Duration policy](#duration-policy). Case: `requested` may lower the standing maximum, not raise it; `until` may be added |
| `fresh_auth` | duration | no | > 0. Votes by humans need a sign-in this recent; agents can't vote and seats never route to agents. Case: may only tighten the standing value |
| `priority` | string | no | `low`, `normal` (default), `high` |
| `expires_at` | time | no | In the future. Default: for a case the standing `default_expiry`; else 24h from now if `quorum` > 1; else none. Never later than `duration.until` |
| `revisable` | bool | no | Default `true`. `false` closes the request with its first result |
| `callback` | string | no | https URL, ≤2048, under the client's [allowlist](#callbacks-allowlist) |
| `context` | object | no | JSON object, ≤16 KiB |
| `renews` | string | no | Id of an earlier request of this client |
| `standing` | string | case | Standing request key; must belong to this client and not be archived |
| `public_key` | string | case, if the standing schema has a `public_key` field | Fills that read-only text field |

For a case, `to`, `quorum`, `veto`, `min_human_approvals`, `title` and
`question` are ignored; they come from the standing request.

```json
{"to": ["alice", "bob"], "quorum": 2, "title": "Deploy v1.2 to prod",
 "justification": "Release train 42", "duration": {"requested": "1h"},
 "callback": "https://ci.example/hooks/approval"}
```

Responses:

- `201 Created`, `Location: /request/{id}`, body: the request document.
- `200 OK`: idempotent replay, the original document.

Errors: `400 bad-request` (malformed JSON, an unparsable duration, `"to" must
be a name or a list of names`); `422 invalid` (any rule above); `422
scope-widened` (a case's scope); `422 client-not-accepted` (`cannot ask "x"`);
`422 callback-not-allowed`; `404 not-found` (unknown, archived or foreign
standing key); `429 rate-limited`.

### GET /requests

List the client's requests, newest first. Client tokens only.

| Query | Meaning |
|---|---|
| `state` | Filter by state |
| `cursor`, `limit` | See [Pagination](#pagination) |

`200`: `{"requests": [RequestDoc...], "next_cursor": "<id>"}`.

### GET /request/{id}

Read a request; optionally wait for a change. Clients (own requests), humans
and agents (visible requests).

| Query | Meaning |
|---|---|
| `wait` | Long-poll up to this duration (max 60s) |
| `after_revision` | Return once `revision` exceeds this; default 0. Non-negative integer, else `400 bad-request` |

With `wait` and no `after_revision`, the call returns as soon as the request
has any result. `200`: the request document. `404 not-found`.

```sh
curl -H "Authorization: Bearer $APC" "$S/request/$ID?wait=60s&after_revision=2"
```

### POST /request/{id}/withdraw

End a `pending` request. Client tokens only; own requests. Body optional:

| Field | Type | Rules |
|---|---|---|
| `note` | string | ≤2000 |

`200`: the document, state `withdrawn`. `409 closed` if the request is not
pending (close a resolved one instead). No callback is sent for a withdrawal;
seat holders are notified.

### POST /request/{id}/close

Close a resolved (`approved` or `rejected`) request: no further vote changes.
A closed approval with `valid_until` still lapses at that time. Client tokens
only. Body optional:

| Field | Type | Rules |
|---|---|---|
| `acted_on` | int | Result revision you acted on, 1 to `revision` (else `422 invalid`) |
| `note` | string | ≤2000 |

`200`: the document, state `closed`. `409 closed` if not approved or
rejected.

## Voter endpoints

### POST /request/{id}/vote

Cast or change the caller's seat's vote. Humans and agents. The caller must
be a seat's assignee, or a human anywhere in a seat's chain; otherwise
`404`. Agents are limited to 60 votes a minute.

| Field | Type | Required | Rules |
|---|---|---|---|
| `choice` | string | yes | `approve` or `reject` |
| `expected_vote_rev` | int | yes (0 for the first vote) | Must equal the seat's current `vote_rev` |
| `scope` | values | no | Approvals only: narrowed values |
| `duration` | duration | no | Approvals only: for up to this long, from `approved_at`. `"0"` ends the seat's existing approval now |
| `until` | time | no | Approvals only: not past this |
| `note` | string | no | ≤2000 |

```json
{"choice": "approve", "expected_vote_rev": 0, "scope": {"role": "read"}, "duration": "30m"}
```

`200`: the updated request document (including any new result revision).

Rules and errors:

| Condition | Status `type` |
|---|---|
| `choice` not approve/reject; unparsable `duration` | 422 `invalid` |
| A reject with `scope`, `duration` or `until`; `duration: "0"` with `until` | 422 `invalid` |
| A duration that, counted from `approved_at`, is already over | 422 `invalid` |
| `duration: "0"` without a current approve vote on the seat | 422 `invalid` |
| `expected_vote_rev` mismatch | 409 `vote-conflict` (detail names the current `vote_rev`) |
| Request not `pending`/`approved`/`rejected`; an approval of a never-approved request past `expires_at` | 409 `closed` |
| Agent changing a vote cast by someone else | 403 `forbidden` |
| Agent voting on a request with `fresh_auth` | 403 `forbidden` |
| Human whose token's `auth_time` is older than `min(--vote-max-auth-age, fresh_auth)` | 401 `step-up-required`, `Location: /r/{id}` |
| Human approval on a workflow instance with `evidence: oidc` | 401 `verified-vote-required`, `Location: /r/{id}` |
| Scope outside the request | 422 `scope-widened` |
| Duration over requested or 720h; `until` later than requested or over 720h away | 422 `duration-too-long` |
| Agent over 60/min | 429 `rate-limited` |

Race handling: read the seat's `vote.vote_rev` (0 if `vote` is `null`), send
it as `expected_vote_rev`. On `409 vote-conflict`, re-read and decide again.
Votes on one request are serialized in the database.

A human voting through the API uses the `auth_time` of the token: an
`approval login` token carries the OIDC sign-in time; an admin-issued token
carries its issue time. `--vote-max-auth-age` 0 disables the server-wide
limit; `fresh_auth` still applies.

### POST /request/{id}/delegate

Hand the caller's place on a `pending` request to another actor. Humans
only. A later delegation by the same human for the same request replaces the
earlier one.

| Field | Type | Required | Rules |
|---|---|---|---|
| `to` | string | yes | Name of an active human or agent, not the caller |
| `note` | string | no | ≤2000 |

`200`: the request document. Errors: `404` (not visible), `409 closed` (not
pending), `403 forbidden` (nothing on the request routes to the caller),
`422 invalid` (no active actor; self), `422 delegation-cycle` (cycle or more
than 4 hops), `422 already-seated` (the delegate can't take the seat).

### POST /request/{id}/escalate

Hand a delegated seat back up the chain. Humans and agents; the caller must
be a seat's assignee and not its owner. The caller is skipped for that seat
from then on. Body optional: `{"note": "..."}` (≤2000).

`200`: the request document. `409 closed` (not pending), `403 forbidden`
(not a delegated assignee).

### GET /me/inbox

Pending requests where the caller is a seat's assignee and that seat has not
voted. Ordered by priority (high first), then request id. Unpaginated.
Humans and agents.

| Query | Meaning |
|---|---|
| `wait` | Long-poll until the inbox is non-empty (max 60s) |

`200`: `{"requests": [RequestDoc...]}`.

### GET /me/history

Requests the caller has voted on, newest request id first. Paged
(`cursor`, `limit`). `200`: `{"requests": [...], "next_cursor": "<id>"}`.

## Standing requests

Standing request object:

| Field | Type | Notes |
|---|---|---|
| `id` | string | |
| `key` | string | |
| `client` | ref | Client cases are filed under |
| `owner` | ref | Owning human |
| `panel` | ref[] | Seat owners, in seat order |
| `quorum`, `veto`, `min_human_approvals` | | |
| `title`, `question` | string | |
| `description` | string, omitted | |
| `scope` | schema | Requested values are the per-case maximum |
| `duration` | duration policy, omitted | `requested` is the per-case maximum |
| `default_expiry` | duration, omitted | Cases' `expires_at` default |
| `fresh_auth` | duration, omitted | |
| `requesters` | object, omitted | Who may file cases for themselves |
| `workflow` | string, omitted | Workflow instance name |
| `created_at` | time | |
| `archived` | bool | |

### GET /standing

Clients, humans, agents. Non-archived standing requests the caller may see,
by key. A client sees its own; a human or agent sees those it owns, sits on
the panel of, holds a standing delegation for, or may file cases of.
Unpaginated. `200`: `{"standing": [...]}`.

### GET /standing/{key}

Same visibility. `200`: the object. `404` otherwise (including archived).

### POST /standing

Create. Humans only.

| Field | Type | Required | Rules |
|---|---|---|---|
| `client` | string | yes | Name of a non-revoked client the caller owns (else `422 invalid`) |
| `key` | string | yes | `^[a-z][a-z0-9-]{0,62}$`, unique (else `409 conflict`) |
| `panel` | string[] | yes | 1–20 distinct human names; active, own or accepted the client (else `422 client-not-accepted`) |
| `quorum` | int | no | 1 to `len(panel)`; default 1 |
| `veto` | bool | no | Default `true` |
| `min_human_approvals` | int | no | 0 to `quorum` |
| `title` | string | yes | 1–200 after trimming |
| `question` | string | no | ≤1000 |
| `description` | string | no | ≤8000 |
| `scope` | schema | no | [Schema](#schema) |
| `duration` | duration policy | no | Without `until` |
| `default_expiry` | duration | no | > 0 |
| `fresh_auth` | duration | no | > 0 |
| `requesters` | object | no | `{"humans": [...], "agents": [...], "claims": {"groups": ["oncall"]}}`. `"*"` means any active one. `claims` matches a human's OIDC claims (string or list of strings) |
| `workflow` | string | no | Workflow instance name. Admins only (else `403 forbidden`) |

A workflow binding is checked: the instance exists; `ssh-ca` and
`ssh-authorized-keys` need a `text` field `public_key` and a `level` field
`account`, and `ssh-authorized-keys` a `set` field `hosts`; an instance
without native expiry, or with a `max_duration`, needs `duration` with
`requested` > 0 and `required: true`; `requested` may not exceed the
instance's `max_duration`. Failures are `422 invalid`.

`201`: the standing request.

### PUT /standing/{key}

Replace the policy. Owner only; same body and rules. `client` and `key` are
accepted and ignored. Existing cases keep what they were filed with. If the
standing request is or becomes workflow-backed, the caller must be an admin.
`200`: the object. `404` if not the owner or archived.

### POST /standing/{key}/archive

Stop new cases. Owner only. `204`. `404` if not the owner or already
archived.

### POST /standing/{key}/requests

File a case for yourself. Humans and agents listed in (or matching)
`requesters`; others get `404`. Body: the [`POST /requests`](#post-requests)
fields that apply to cases: `justification`, `scope` (values), `duration`,
`fresh_auth`, `priority`, `expires_at`, `revisable`, `context`, `renews`,
`public_key`. `callback` is refused (`422 invalid`); requesters wait on the
request instead. `Idempotency-Key` supported.

The requester never holds a seat: it is removed from the panel. If fewer
seats than `quorum` or `min_human_approvals` remain, `422
not-enough-approvers`.

`201` (or `200` on replay): the request document, with `requested_by` set.

## Delegations

Delegation object:

| Field | Type | Notes |
|---|---|---|
| `id` | string | |
| `delegator`, `delegate` | ref | |
| `scope_kind` | string | `request` or `standing` |
| `scope_id` | string | Request id or standing request id |
| `scope_name` | string | Request title or standing key |
| `note` | string, omitted | |
| `created_at` | time | |
| `revoked_at` | time, omitted | |

### GET /delegations

Live delegations the caller gave or received, newest first. Unpaginated.
Humans and agents. `200`: `{"delegations": [...]}`.

### POST /delegations

Delegate the caller's seat on every case of a standing request, current open
ones and future ones. Humans only. The caller must sit on the panel or be a
standing delegate already (else `404`).

| Field | Type | Required | Rules |
|---|---|---|---|
| `standing` | string | yes | Key |
| `to` | string | yes | Active human or agent name, not the caller |
| `note` | string | no | ≤2000 |

`201`: the delegation. Errors as for
[request delegation](#post-requestiddelegate), except `already-seated` and
`closed`: where a delegate can't take a particular case's seat, that case is
skipped. Re-delegating replaces the
caller's previous delegation for that standing request.

### POST /delegations/{id}/revoke

Revoke a live delegation. The delegator may, and so may any human whose own
live delegation leads to the delegator. `204`. `404` otherwise (or already
revoked). Seats re-route at once.

## Identity, channels and settings

### GET /me

Any token kind; pending accounts allowed.

```json
{"id": "...", "kind": "human", "name": "alice", "state": "active",
 "roles": ["admin"], "auth_time": "2026-12-17T09:00:00Z"}
```

`roles` and `auth_time` appear for humans only. Clients report state
`active`.

### Channels

Notification channels of the caller (humans and agents). The web inbox needs
no channel.

Channel object:

| Field | Type | Notes |
|---|---|---|
| `id` | string | |
| `kind` | string | `email`, `signal`, `webhook` |
| `address` | string | |
| `verified` | bool | |
| `verified_at` | time, omitted | |
| `enabled` | bool | |
| `min_priority` | string | `low`, `normal`, `high` |
| `include_summary` | bool | Include the first 280 characters of the justification |
| `quiet` | object, omitted | `{"start": "22:00", "end": "07:00", "tz": "Europe/Berlin"}`; non-`high` notifications wait until the window ends |
| `created_at` | time | |

`GET /me/channels` → `200 {"channels": [...]}` (creation order).

`POST /me/channels` body:

| Field | Type | Required | Rules |
|---|---|---|---|
| `kind` | string | yes | `email`, `signal`, `webhook` |
| `address` | string | yes | email: a bare RFC 5322 address. signal: E.164 (`+15551234567`). webhook: https URL without credentials or fragment, ≤2048, not a literal non-public IP outside the allowed ranges |
| `min_priority` | string | no | Default `low` |
| `include_summary` | bool | no | Default `true` |
| `quiet` | object | no | `start`/`end` `HH:MM`; `tz` an IANA zone, default UTC |
| `enabled` | bool | no | Ignored on create (channels start enabled) |

`201`: `{"channel": {...}, "secret": "whsec_..."}`. `secret` appears only
for webhooks, only here. Errors: `422 invalid`, `422
destination-not-allowed` (webhook URL), `409 conflict` (duplicate channel),
`422 invalid` for webhooks when the server has no secret key, more than 10
channels, or more than 10 created in 24h.

Verification starts on create unless the channel is an email equal to the
human's verified OIDC email. Email: a link (24h). Signal: a 6-digit code
(15 minutes). Webhook: a challenge POST (see
[Webhook verification](#webhook-verification)).

| Route | Body | Success | Notes |
|---|---|---|---|
| `PATCH /me/channels/{id}` | Any of `min_priority`, `include_summary`, `quiet`, `enabled`. `kind`/`address` must be absent or unchanged | `200` channel | Changing kind or address is `422 invalid`; add a new channel |
| `DELETE /me/channels/{id}` | none | `204` | Undelivered notifications are dropped |
| `POST /me/channels/{id}/verify` | `{"code": "123456"}` | `204` | Wrong or expired code: `422 invalid`. 10 wrong tries per channel, ever. Already verified: `204` |
| `POST /me/channels/{id}/resend` | none | `202` | New code. At most 5 sends per channel, one per minute; already verified, too many: `422 invalid` |
| `POST /me/channels/{id}/test` | none | `202` | Queues a test notification. Unverified: `422 invalid` |

### PUT /me/settings

Humans only.

| Field | Type | Rules |
|---|---|---|
| `result_fyi` | string | `off` or `every`: whether the human hears when a delegate votes their seat |

`204`. Other values: `422 invalid`.

### POST /unsubscribe/{id}

RFC 8058 one-click unsubscribe from email `List-Unsubscribe`. No token; the
query parameter `t` is an HMAC of the channel id under the server key. Valid:
`200 text/plain`, the channel is disabled. Invalid MAC or unknown channel:
`404`. Without `--secret-key-file` no links are issued.

## Callbacks allowlist

A client's callback URLs and HMAC secret are kept by the client's owner.
Human tokens; the caller must own the client (else `404`).

`GET /clients/{name}/callbacks` → `200 {"allow": ["https://ci.example/hooks/"]}`.

`PUT /clients/{name}/callbacks` replaces the list:

| Field | Type | Rules |
|---|---|---|
| `allow` | string[] | ≤20 prefixes; each an https URL with host, no credentials, query or fragment, ≤2048 |
| `rotate` | bool | Issue a new secret. Send `allow` too: the list is always replaced, so `{"rotate": true}` alone **empties it** |

`200`: `{"allow": [...], "secret": "cbsec_..."}`. `secret` appears on the
first PUT for the client and when `rotate` is true; store it then. Without a
server key: `422 no-secret-key`. Revoked client: `404`.

A callback URL matches a prefix when the scheme is https, the host and port
equal the prefix's (host case-insensitive), the path equals the prefix path
or continues it at a `/` boundary (a prefix with path `/` or empty matches
any path), the URL has no credentials or fragment, and no path segment is
`.` or `..` (also when percent-encoded). The client must have a secret. The
allowlist is checked again at every delivery; a callback whose URL no longer
matches fails permanently and is not retried.

## Workflow requester endpoints

For cases of workflow-backed standing requests. The caller (human or agent)
must be the request's `requested_by`; others get `404`.

### GET /request/{id}/artifact

`200`: `{"artifact": "..."}`, e.g. an SSH certificate. `404` if there is
none, the grant is revoked, or the server has no secret key.

### POST /request/{id}/relinquish

End the requester's approval now: a new result revision `lapsed`, reason
`relinquished`; the grant is revoked. `200`: the request document. `409
closed` if the current result is not `approved`.

### POST /request/{id}/retry-grant

Re-queue a `failed` grant while the approval is still valid. Requester or an
admin. `200`: the request document. `409 conflict` (grant not failed), `409
closed` (approval no longer valid), `404` (no grant).

### GET /workflows

Clients, humans, agents. All workflow instances, by name. Unpaginated.
`200`: `{"workflows": [Instance...]}`.

Instance object:

| Field | Type | Notes |
|---|---|---|
| `id`, `name`, `type` | string | Types: `ssh-authorized-keys`, `ssh-ca`, `onecli`, `exec` |
| `executor_group` | string | Executors in this group run it |
| `config` | object, omitted | Non-secret display config |
| `limits` | object | `{"max_duration": "8h0m0s", "evidence": "oidc"}`, each omitted when unset |
| `capabilities` | object | `{native_expiry, early_end}` |
| `created_at`, `updated_at` | time | |

## Executor API

Executors run next to the resource, hold its secrets, and carry out grants.
They poll the server; the server never connects to them. All routes below
take an `apx_` token of an active executor. `{id}` in
`/executor/{id}/...` must be the caller's own executor id (from registration
or `GET /me`); any other id is `404`. A pending executor gets `403
pending-approval`. An executor with no groups never receives tasks.

### Task lifecycle

- An approval of a workflow-backed request creates a grant (`provisioning`)
  and queues a `grant` task. A later approved revision queues an `update`;
  `rejected` or `lapsed` queues a `revoke`. A new task supersedes queued
  grant/update tasks of the same grant; a queued revoke is never superseded.
- Tasks of one grant run in order: only the oldest unfinished task of a grant
  can be claimed.
- A lease lasts 2 minutes from claim or the last heartbeat. A lease past its
  expiry is free to be claimed again (by any executor in the group).
- Fencing: every lease call must present a lease id that is held by the
  calling executor, still `leased`, and not expired. Anything else is `410
  lease-gone`; stop work on that task.
- If a newer task for the same grant is already queued when a result is
  reported, the result is recorded but the grant's state is left to the newer
  task.
- Failures: grant and update tasks retry with backoff (10s doubling to 5
  minutes) until `retryable: false` or 15 minutes (`--grant-retry-limit`)
  after the task was created; then the grant is `failed` and anything
  installed is revoked. Revoke tasks never give up; after 5 minutes
  (`--revoke-alert-after`) or a non-retryable failure the grant is
  `revoke_failed` (alerting) and the revoke keeps retrying.
- A grant or update task nobody completes within the retry limit fails the
  same way.

### POST /executor/{id}/tasks

Claim the next ready task in the executor's groups. Body optional:

| Field | Type | Rules |
|---|---|---|
| `instances` | string[] | Limit to these instance names |
| `version` | string | Executor version, recorded (≤100) |

Query: `wait` (long poll, max 60s). Each call records `last_seen_at`.

`200`: a task. `204`: none within `wait`.

| Field | Type | Notes |
|---|---|---|
| `lease_id` | string | Use in `/lease/{lease_id}/...` |
| `kind` | string | `grant`, `update`, `revoke` |
| `grant_id`, `request_id` | string | |
| `instance`, `type` | string | |
| `scope` | values, omitted | Granted scope (grant/update) |
| `valid_until` | time, omitted | Grant/update |
| `requester` | object | `{id, name, kind, email?, subject?, issuer?}` |
| `public_key` | string, omitted | From the `public_key` scope field |
| `installed` | JSON, omitted | The last outcome's `installed` record for this grant |
| `schema` | schema, omitted | Instances with `evidence: oidc` only |
| `evidence` | array, omitted | Instances with `evidence: oidc`: `[{seat, vote_rev, scope, duration_ms, until_ms, token}]` (0 when the vote gives no such limit), one per current human approval with an ID token |
| `expires_at` | time | Lease expiry |

A grant or update task whose request is no longer approved when claimed is
superseded instead of returned (a revoke follows).

### POST /lease/{id}/heartbeat

Extend the lease to now + 2 minutes. No body. `200 {"expires_at": "..."}`.
`410 lease-gone`.

### PUT /lease/{id}/result

Report success.

| Field | Type | Rules |
|---|---|---|
| `installed` | JSON | ≤16 KiB, valid JSON. Non-secret record; returned in later tasks and `GET /executor/{id}/grants` |
| `artifact` | string | Under 64 KiB, since the whole body is capped at 64 KiB. Handed to the requester; stored sealed. Never a private key |
| `details` | string | Shown on the page; truncated to 2000 |

`204`. `410 lease-gone`, `422 invalid`. A grant/update outcome with an
`artifact` on a server without a secret key fails the grant.

### POST /lease/{id}/failure

| Field | Type | Notes |
|---|---|---|
| `reason` | string | Truncated to 2000; shown as `last_error` |
| `retryable` | bool | `false` gives up a grant/update at once |

`204`. `410 lease-gone`.

### GET /executor/{id}/grants

Grants of an instance that are not `revoked`, for reconcile, by grant id.

| Query | Meaning |
|---|---|
| `instance` | Required. Must be in one of the executor's groups (else `404`) |
| `cursor`, `limit` | `limit` 1–500, default 500 |

`200`: `{"grants": [{grant_id, request_id, state, valid_until?, installed?}],
"next_cursor": "<grant id>"}`.

### Executor-side endpoint: GET /authorized-keys

Served by an executor in `ssh-authorized-keys` command mode on its own
listener (`command.listen`), not by the server. Used by `approval
authorized-keys` from sshd's `AuthorizedKeysCommand`.

- `Authorization: Bearer <contents of command.token_file>` (the file must not
  be group- or world-readable, ≥16 characters). Wrong token: `401`.
- Query `host`, `account`. Unknown host or account: `200` with an empty body.
- `200 text/plain`: one `authorized_keys` line per live grant. `503` if the
  token file or key state can't be read.

## Admin endpoints

Human tokens with the stated role; without it, `404 not-found`.

### GET /admin/actors (`actor_admin`)

| Query | Meaning |
|---|---|
| `state` | `pending`, `active`, `suspended`, `rejected` |
| `cursor` | Last actor name of the previous page |
| `limit` | 1–500, default 100 |

`200`: `{"actors": [{id, kind, name, email?, state, description?, operator?,
roles?, created_at, approved_at?}], "next_cursor": "<name>"}`.

### POST /admin/actor/{id}/{verb} (`actor_admin`)

`verb`: `approve` (pending → active), `reject` (pending → rejected),
`suspend` (active → suspended), `resume` (suspended → active). No body.

`200`: `{id, kind, name, email?, state}`. Errors: unknown verb `404`; own
account `403 forbidden`; acting on an admin without being admin `403
forbidden`; illegal transition `409 conflict`. Suspending or rejecting
re-routes the actor's open seats; resuming routes them back.

### GET /admin/audit (`view_all`)

| Query | Meaning |
|---|---|
| `action` | Action prefix, e.g. `request.` or `actor.approve` |
| `target` | Target id |
| `cursor`, `limit` | `limit` 1–500, default 100 |

`200`: `{"entries": [{id, at, actor_kind, actor_id, action, target_kind,
target_id, detail}], "next_cursor": "<id>"}`.

### GET /admin/stats (`view_all`)

`200`:

```json
{"pending_by_priority": {"low": 0, "normal": 2, "high": 0},
 "actors": {"human": {"active": 3}, "agent": {"pending": 1}},
 "oldest_pending_seconds": 125.4, "open": 4,
 "resolved_24h": {"approved": 5, "rejected": 1},
 "extra": {"approval_outbox_pending": 0, "approval_grants_revoke_failed": 0}}
```

`open` counts approved or rejected requests not yet closed. `extra` holds
gauges from the outbox, grants, executors and OIDC health.

### GET /admin/version (`view_all`)

`200`: `{"version": "..."}`.

### PUT /admin/workflows/{name} (`admin`)

Create or replace a workflow instance. `name` matches
`^[a-z][a-z0-9._-]{0,63}$`.

| Field | Type | Required | Rules |
|---|---|---|---|
| `type` | string | yes | `ssh-authorized-keys`, `ssh-ca`, `onecli`, `exec` |
| `executor_group` | string | yes | Same name pattern |
| `config` | object | no | Non-secret, valid JSON, <16 KiB. For `ssh-ca`, a `krl` key sets `early_end: krl` |
| `limits` | object | no | `max_duration` (duration), `evidence` (`""` or `"oidc"`) |
| `capabilities` | object | `exec` only | `{native_expiry, early_end: yes|krl|no}`; other types use built-in values |

`200`: the instance. `422 invalid` on any rule.

### GET /admin/executors (`admin`)

`200`: `{"executors": [{id, name, description?, state, groups, version?,
last_seen_at?, created_at}]}`, pending first, then by name. Unpaginated.

### POST /admin/executor/{id}/{verb} (`admin`)

`{id}` is the executor id. `verb`: `approve`, `reject`, `suspend`, `resume`
(same transitions as actors), or `groups` (any state, groups only). Body
optional: `{"groups": ["prod"]}` (≤20 names, same pattern); when present it
replaces the groups (sorted, deduplicated). An executor leaving `active`
releases its leases back to the queue.

`200`: the executor. `409 conflict` (illegal transition or unknown verb),
`404` (unknown id), `422 invalid` (groups).

## Registration and CLI login

### POST /agents

No token. Creates a pending agent and returns its token once.

| Field | Type | Required | Rules |
|---|---|---|---|
| `name` | string | yes | `^[a-z][a-z0-9._-]{0,63}$`, unique (else `409 conflict`) |
| `operator` | string | yes | Name of an active human (else `422 invalid`) |
| `description` | string | no | ≤2000 |

`201`: `{"id", "name", "token": "apa_...", "state": "pending"}`. `409
conflict` when 100 agents are already pending. `429 rate-limited`. An agent
still pending after `--pending-actor-ttl` (default 14 days) is deleted with its
token.

### POST /executors

No token. Creates a pending executor.

| Field | Type | Required | Rules |
|---|---|---|---|
| `name` | string | yes | Same pattern, unique |
| `description` | string | no | ≤2000 |

`201`: `{"id", "name", "token": "apx_...", "state": "pending"}`. `409
conflict` when 20 executors are pending. `429 rate-limited`.

### POST /auth/cli/token

Redeems a CLI login code for an `aph_` token. No token. The flow:

1. The CLI makes a PKCE verifier and its S256 challenge (43–128 characters)
   and opens `GET /auth/cli?challenge=C&port=P` in a browser (`port`
   1024–65535 optional).
2. The signed-in human approves (`POST /auth/cli`). The browser is
   redirected to `http://127.0.0.1:P/callback?code=...`, or the page shows
   the code when no port was given. Codes last 2 minutes.
3. The CLI posts the code and verifier:

```json
{"code": "...", "verifier": "..."}
```

`200`: `{"token": "aph_...", "expires_in": 2592000}`. The token carries the
browser sign-in's `auth_time`. A wrong verifier burns the code.

Errors here are not problem documents: a bad, used or expired code is `400`
with `{"type": "about:blank#invalid-code", "title": "invalid code",
"detail": "..."}` and `Content-Type: application/json`; the rate limit (20,
refill 1 per 6s per IP) is `429` with body `{"title":"rate-limited"}` and
`Content-Type: text/plain`.

## Callback and webhook payloads

Deliveries go through a transactional outbox: at least once, possibly out of
order, retried with backoff (30s doubling per attempt, capped at 1h, plus up
to 20% jitter) until a 2xx, a permanent error, or 24h. Any non-2xx response
(including a redirect) is a failure and is retried. Each call has a 10s
timeout: answer within that and do the work afterwards.

Every POST carries `Content-Type: application/json`, `User-Agent:
approval-service` (except webhook verification) and:

```
X-Approval-Timestamp: <unix seconds>
X-Approval-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>
X-Approval-Event-Id:  <event id>
```

The secret is the client's `cbsec_...` for callbacks and the channel's
`whsec_...` for webhooks. Verify over the raw body with a constant-time
compare, reject timestamps more than 5 minutes from now, and dedupe on
`X-Approval-Event-Id`. Example:
[notifications.md](notifications.md#signatures).

Egress: https only, no redirects, no proxy; non-public destinations are
refused at connect time after DNS resolution, unless allowed by
`--egress-allow-cidr` or `--allow-private-callbacks` (RFC 1918 and `fc00::/7`
only). Link-local and cloud metadata addresses stay blocked whatever is
allowed. A blocked destination is a permanent failure.

### Asker callback

Sent to the request's `callback` URL.

```json
{"event_id": "...", "event": "resolved", "revision": 1, "request": { /* request document */ }}
```

| `event` | When |
|---|---|
| `resolved` | First result (from pending) |
| `revised` | A later approved/rejected revision |
| `lapsed` | The result lapsed (expiry, end-now, relinquish) |
| `expired` | Pending past `expires_at` |
| `closed` | The request was closed (by the asker, auto-close, `revisable: false`, or after a grant's revoke) |

`revision` is the request's revision when the event was planned. `request`
is the document as it stands at delivery time. Keep the highest `revision`.
Withdrawals send no callback.

### Webhook notification

```json
{"type": "notification", "event_id": "...", "event": "assigned",
 "url": "https://approvals.example/r/...", "text": "...",
 "notice": {"event": "assigned", "request_id": "...", "code": "K7Q-2MX",
            "title": "...", "client": "...", "priority": "normal",
            "needed": "2 of 3", "summary": "..."}}
```

`event` values: `assigned`, `delegated`, `escalated`, `reminder`,
`resolved_without_you`, `overridden`, `lapsing`, `lapsed`, `withdrawn`,
`expired`, `closed`, `grant_active`, `grant_failed`, `revoke_failed`,
`result_fyi`, `test`. `notice` fields (all optional): `event`, `request_id`,
`code`, `channel_id`, `title`, `client`, `priority`, `needed`, `duration`,
`until`, `expires_at`, `valid_until`, `status`, `summary`, `by`, `note`, `standing`.
`summary` is blanked when the channel's `include_summary` is false.
Notifications never carry scope values or context.

### Webhook verification

```json
{"type": "verify", "event_id": "...", "challenge": "C"}
```

Answer `2xx` with body `{"challenge": "C"}`. Anything else is retried.

## Health, readiness and metrics

| Route | Listener | Response |
|---|---|---|
| `GET /healthz` | main | `200 text/plain "ok\n"` always |
| `GET /readyz` | main | `200 "ready\n"` if a write transaction on the database succeeds within 5s; else `503` problem `not-ready` with the error in `detail` |
| `GET /metrics` | `--metrics-listen` only | Prometheus text (`text/plain; version=0.0.4`): service counters and histograms, gauges from `/admin/stats` data, Go process metrics |

`/readyz` does not check the IdP or notification delivery; watch
`approval_oidc_discovery_up` and `approval_outbox_overdue_seconds` on
`/metrics`. `/metrics` has no authentication; keep its listener private. It
is not served on the main listener.

## HTML UI routes

Served on the main listener with a browser session (OIDC sign-in), CSRF
tokens and cross-origin protection. Not part of the JSON API.

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Redirect to `/inbox` |
| GET | `/inbox` | Pending, open and delegated requests |
| GET | `/r/{id}` | Request page; every notification links here |
| GET | `/r/{id}/panel` | Live part of the request page (polled) |
| POST | `/r/{id}/vote`, `/r/{id}/delegate`, `/r/{id}/escalate` | Vote (incl. step-up and verified approvals), delegate, escalate |
| POST | `/r/{id}/done`, `/r/{id}/retry-grant` | Relinquish a grant; retry a failed grant |
| GET | `/auth/login` | Start OIDC sign-in (`?return=`) |
| GET | `/auth/callback` | OIDC redirect URI |
| POST | `/auth/logout` | Sign out |
| GET, POST | `/auth/cli` | Approve a CLI login |
| GET | `/notifications`; POST `/notifications/add`, `/notifications/fyi`, `/notifications/{id}/{verb}` | Channels (`code`, `resend`, `test`, `delete`, `settings`) and FYI setting |
| GET | `/channels/{id}/verify` | Email verification link |
| GET | `/unsubscribe/{id}` | Unsubscribe confirmation (the POST acts) |
| GET | `/my/delegations`; POST `/my/delegations/new`, `/my/delegations/{id}/revoke` | Delegations |
| GET | `/standing-requests`, `/standing-requests/new`, `/standing-requests/{key}`; POST `/standing-requests/new`, `/standing-requests/{key}/edit`, `/standing-requests/{key}/archive` | Standing requests |
| GET, POST | `/s/{key}/new` | File a case |
| GET | `/clients`; POST `/clients/new`, `/clients/accept`, `/clients/{name}/{verb}` | Clients (`unaccept`, `revoke`, `callbacks`) |
| GET | `/actors`; POST `/actors/{id}/state`, `/actors/{id}/role` | Actor administration |
| GET | `/audit`, `/dashboard` | Audit log, stats |
| GET | `/executors`; POST `/executors/{id}` | Executor administration |
| GET | `/static/{name}` | Assets |
