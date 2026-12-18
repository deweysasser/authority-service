# Concepts

This is the model behind the approval service: who the actors are, what a
request is, how votes become a result, how delegation routes a seat, and what
is recorded. It describes what the server does, as implemented in
`internal/store`, `internal/result`, `internal/scope` and `internal/route`. For
the wire format see [api.md](api.md); for commands, [cli.md](cli.md); for
server flags, [configuration.md](configuration.md).

## Contents

- [Overview](#overview)
- [Actors](#actors)
  - [Kinds and tokens](#kinds-and-tokens)
  - [Actor states](#actor-states)
  - [Roles](#roles)
  - [Client acceptance: who may ask whom](#client-acceptance-who-may-ask-whom)
  - [Visibility](#visibility)
- [Requests](#requests)
  - [Request fields](#request-fields)
  - [Request states](#request-states)
  - [Transitions](#transitions)
- [Seats and panels](#seats-and-panels)
- [Votes and vote revisions](#votes-and-vote-revisions)
- [Results and result revisions](#results-and-result-revisions)
  - [How the result is computed](#how-the-result-is-computed)
  - [Quorum, veto and min_human_approvals](#quorum-veto-and-min_human_approvals)
- [Scope](#scope)
  - [Field types and narrowing](#field-types-and-narrowing)
  - [Granted scope](#granted-scope)
- [Duration, valid_until, lapse and end](#duration-valid_until-lapse-and-end)
- [Close, acted_on and auto-close](#close-acted_on-and-auto-close)
- [Expiry](#expiry)
- [Standing requests and cases](#standing-requests-and-cases)
- [Delegation](#delegation)
  - [Routing](#routing)
  - [Limits](#limits)
  - [Escalation](#escalation)
  - [Revocation](#revocation)
- [Step-up authentication](#step-up-authentication)
- [Audit log](#audit-log)
- [Retention](#retention)
- [Limits reference](#limits-reference)

## Overview

An **asker** files a **request** for scoped, time-limited approval. The request
has a **panel** of **seats**, each owned by a human. Each seat casts at most one
current **vote**; votes may be changed. Every change of the votes is fed to a
pure function that produces the **result**. Each distinct result is a numbered
**result revision**. The asker follows the revisions (long-poll or callback),
acts on the latest one, and **closes** the request: no more votes.

Silence is never approval. A request with no result is `pending`; it ends as
`expired` if `expires_at` passes first.

## Actors

### Kinds and tokens

| Kind | Token prefix | Created by | Can |
|---|---|---|---|
| human | `aph_` (CLI token) or browser session | First OIDC sign-in, or `admin create-human` | Own clients, own seats, vote (web and API), delegate, own standing requests, hold roles |
| agent | `apa_` | `POST /agents` (self-registration, pending) or `admin create-agent` (active) | Hold a delegated seat, vote via API, escalate, file cases it is listed for |
| client | `apc_` | `admin create-client`, or a human in the web UI (`/clients`) | Ask (create requests and cases), read, withdraw and close its own requests |
| executor | `apx_` | `executor register` (pending) | Carry out workflow grants; see [workflows.md](workflows.md) |

- Tokens are 256 random bits, base62-encoded after the prefix, stored only as a
  SHA-256 hash, and shown once.
- CLI tokens from `approval login` expire after 30 days. Tokens minted by
  `admin issue-token`, agent registration and client creation do not expire.
- Every agent has an **operator**: an active human named at registration.
- Every client has an **owner**: a human. A human may own at most 50 clients
  when creating them in the web UI. Only the owner revokes a client (which
  revokes its tokens) and maintains its callback allowlist.
- Names (actors and clients) match `^[a-z][a-z0-9._-]{0,63}$` and are unique.
- A human's identity is `(issuer, subject)` from the ID token. Email and
  display name are refreshed at each sign-in and are for display only. A human
  created by `admin create-human` has no OIDC identity: signing in later via
  OIDC creates a separate actor. Use such humans for API-only access.
- The name of an OIDC human is derived at first sign-in from
  `preferred_username`, else the email's local part, lowercased, with other
  characters replaced by `-`. A taken name gets `-2`, `-3`, ...

### Actor states

| State | Meaning | Token / session |
|---|---|---|
| `pending` | Awaiting approval | Authenticates, but reaches only `GET /me` (API) and a "pending" page (web) |
| `active` | Normal | Full access for its kind |
| `suspended` | Temporarily disabled | Refused |
| `rejected` | Registration refused | Refused |

| Verb | From | To |
|---|---|---|
| `approve` | pending | active |
| `reject` | pending | rejected |
| `suspend` | active | suspended |
| `resume` | suspended | active |

Any other verb/state combination is a `409 conflict`.

- New OIDC humans start `pending`, unless an `--oidc-auto-approve` rule matches
  their ID token claims or they are the bootstrap admin (see
  [configuration.md](configuration.md#bootstrap-admin)).
- Self-registered agents start `pending`; at most 100 agents may be pending at
  once.
- Pending actors with no seat and no client are deleted after
  `--pending-actor-ttl` (default 336h), with their tokens and sessions.
- Changing an actor's state re-routes every open request where it is, or could
  be, in a seat's chain (see [Routing](#routing)).
- Who may change a state: the offline `admin set-actor` command, or a human with
  `actor_admin` (or `admin`) via the API or the web UI. Nobody may change their
  own state, and only an `admin` may change an admin's state.

### Roles

Roles are held only by humans. `admin` implies the other two.

| Role | Grants |
|---|---|
| `admin` | Everything below; workflow instances and executors; granting and revoking roles in the web UI; retrying any failed grant; creating or changing workflow-backed standing requests |
| `actor_admin` | List actors; approve, reject, suspend, resume actors (`/admin/actors`, `/actors`) |
| `view_all` | See every request; stats (`GET /admin/stats`), version, dashboard; audit log (`GET /admin/audit`, `/audit`) |

Roles are granted with `admin grant` (offline) or by an admin on the web UI's
actors page. An admin cannot revoke their own `admin` role in the web UI.

### Client acceptance: who may ask whom

A client may name a human in a request's `to` (or a standing request's
`panel`) only if that human is **active** and either **owns** the client or has
**accepted** it. Acceptance is recorded by:

- `admin accept-client --human H --client C` (offline), or
- the human on the web UI's clients page (accept by client name).

A human may stop accepting a client; seats on requests already filed are not
changed, but new requests cannot name them. A target that does not exist, is
not active or has not accepted gets the same `422 client-not-accepted`, so a
client cannot probe for names.

### Visibility

A request is visible to:

- its client (every request it filed, and every case on its standing requests,
  including those filed by a requester: the client, not the requester, can
  withdraw and close them),
- its requester (cases filed by a human or agent for themselves),
- every actor in any seat's chain, every seat's assignee, and each seat's current voter
  (not one whose vote was replaced),
- humans with `view_all`.

Everyone else gets `404`, the same as for a request that does not exist. IDs
are UUIDv7.

## Requests

A request is either **one-off** (the asker supplies title, panel and scope
schema) or a **case** of a standing request (policy comes from the standing
request; the asker supplies values). See
[Standing requests and cases](#standing-requests-and-cases).

### Request fields

Input fields (body of `POST /requests`; see [api.md](api.md) for the wire
format):

| Field | One-off | Case | Meaning |
|---|---|---|---|
| `to` | required | ignored | 1-20 human names (a single string is accepted). Each becomes a seat, in order. No duplicates. |
| `standing` | — | required | Standing request key |
| `quorum` | default 1; required if `to` has more than one name | from standing | Approvals needed, 1..seats |
| `veto` | default `true` | from standing | Any reject rejects |
| `min_human_approvals` | default 0 | from standing | 0..quorum |
| `title` | required, 1-200 chars | from standing | |
| `justification` | ≤8000 chars | ≤8000 chars | Asker's text, Markdown, shown sanitized |
| `question` | ≤1000 chars | from standing | |
| `scope` | schema `{"fields": [...]}` | values `{"field": value}` | See [Scope](#scope) |
| `duration` | `{"requested": "4h", "until": "<time>", "required": bool}` | `{"requested": ..., "until": ...}`, `requested` ≤ standing maximum | See [Duration](#duration-valid_until-lapse-and-end) |
| `fresh_auth` | optional, e.g. `"10m"` | may only tighten the standing value | See [Step-up](#step-up-authentication) |
| `priority` | `low`, `normal` (default), `high` | same | Inbox order, channel filtering |
| `expires_at` | RFC 3339, must be in the future; default 24h if `quorum` > 1 | default: now + standing `default_expiry`, else the same | See [Expiry](#expiry) |
| `revisable` | default `true` | default `true` | `false` closes the request together with its first result |
| `callback` | https URL ≤2048 chars on the client's allowlist | same (clients only) | See [notifications.md](notifications.md) |
| `context` | JSON object ≤16 KiB | same | Opaque to the server, shown to approvers |
| `renews` | id of an earlier request of the same client | same | Informational link to the request this replaces |
| `public_key` | — | required if the standing scope has a `public_key` field | Fills that read-only field |

`Idempotency-Key` (header): a repeat with the same key from the same client
(and, for cases, the same requester) returns the original request with `200`
instead of creating a new one.

Fields of the request document (what `GET /request/{id}` returns):

| Field | Meaning |
|---|---|
| `id` | UUIDv7 |
| `code` | Short code, `XXX-XXX` from `23456789ABCDEFGHJKMNPQRSTUVWXYZ` (e.g. `K7Q-2MX`), for checking a link in band |
| `state` | See [Request states](#request-states) |
| `revision` | Number of result revisions so far (0 while there is no result) |
| `client` | `{id, name, kind}` of the asker |
| `standing` | `{id, name, kind}` for a case (`name` is the key) |
| `requested_by` | The human or agent that filed a case for itself, else `null` |
| `fresh_auth`, `renews` | As filed |
| `title`, `justification`, `question` | As filed (justification and question emptied after `--resolved-retention`) |
| `scope` | Schema with `requested` values |
| `duration` | Duration policy, if any |
| `quorum`, `veto`, `min_human_approvals`, `priority`, `revisable` | Policy |
| `context` | As filed |
| `seats` | See [Seats and panels](#seats-and-panels) |
| `tally` | `{approve, reject, not_voted}` over current votes. While pending, an approval whose `until` has passed counts as not voted |
| `result` | The latest result revision, or `null` |
| `history` | Every result revision, oldest first |
| `created_at`, `expires_at`, `approved_at`, `resolved_at`, `closed_at` | Timestamps (`approved_at` = the requirements were first met, which starts durations; `resolved_at` = first result) |
| `acted_on`, `close_note` | Set by close (`close_note` by withdraw too) |
| `url` | `{public-url}/r/{id}`, the approval page |
| `server_time` | The server's clock, for comparing with `valid_until` |
| `grant` | Workflow grant state, for workflow-backed cases (see [workflows.md](workflows.md)) |

### Request states

| State | Open | Votes accepted | Meaning |
|---|---|---|---|
| `pending` | yes | yes | No result yet |
| `approved` | yes | yes | Latest result is approved; may still be revised |
| `rejected` | yes | yes | Latest result is rejected; may still be revised |
| `closed` | no | no | The asker (or the server) closed it to votes. A time-limited approval in it can still be re-issued or lapse |
| `lapsed` | no | no | An approval ran out, was ended, or was relinquished. Terminal |
| `withdrawn` | no | no | The asker withdrew it while pending. Terminal |
| `expired` | no | no | `expires_at` passed while pending. Terminal |

A request is **terminal** (nothing more is expected; only a requester
relinquishing a closed, open-ended approval can still change it) when it is `lapsed`,
`withdrawn` or `expired`, or `closed` with a result that is not a time-limited
approval. Long-polls and `approval watch` stop at terminal.

### Transitions

| From | To | Trigger |
|---|---|---|
| pending | approved | Live approvals reach quorum and `min_human_approvals` |
| pending | rejected | A reject with veto (`veto`), or quorum unreachable because of rejects (`no-quorum`) |
| pending | withdrawn | Asker withdraws |
| pending | expired | `expires_at` passes (checked every second) |
| approved | approved | New revision: granted scope or `valid_until` changed (a vote narrowed, or the earliest approval ran out while others still meet quorum) |
| approved | rejected | A reject with veto (`veto`), or an approval changed to reject without veto (`quorum-lost`) |
| approved | lapsed | Quorum lost because an approval ran out or was ended (`lapsed`), or the requester relinquished (`relinquished`) |
| rejected | approved | Votes change so quorum is met |
| approved, rejected | closed | Asker closes; or `--auto-close-after` (default 720h) after the last revision; or immediately with the first result if `revisable` is `false` |
| closed (approved, time-limited) | closed | New revision: the earliest approval ran out and the rest still meet quorum |
| closed (approved) | lapsed | `valid_until` passes, or the requester relinquished |

A resolved request never returns to `pending`.

## Seats and panels

A **seat** is one approver slot. The **panel** is the set of seats: the `to`
list of a one-off request, or the standing request's `panel`, minus the
requester for a self-filed case.

| Field | Meaning |
|---|---|
| `seat` | Seat number, 1-based, in panel order |
| `owner` | The human the seat was created for. Never changes. |
| `assignee` | Who currently holds the seat: the last actor in `chain` |
| `chain` | Owner first, then each delegate in turn |
| `vote` | The seat's current vote, or `null` |

- One actor, one seat: an actor is assignee of at most one seat on a request,
  and routing never moves an actor onto a second seat (see
  [Routing](#routing)).
- The requester of a case never holds or controls a seat.
- The seat's assignee, or **any human in its chain**, may vote the seat.
- The inbox (`GET /me/inbox`, `approval inbox`) lists pending requests where the
  caller is a seat's assignee and the seat has not voted, or its approval's
  `until` passed before enough others approved. `high` priority first, then
  oldest first.

## Votes and vote revisions

A vote is `approve` or `reject`, with, for an approval, an optional narrowed
scope, duration and `until`, and for either a note (≤2000 chars, visible to
everyone on the request).

- Each seat has a sequence of votes numbered `vote_rev` 1, 2, 3, ...; the
  highest is current. Earlier votes stay in the database.
- A vote must carry `expected_vote_rev` equal to the seat's current `vote_rev`
  (0 if it has not voted). A mismatch is `409 vote-conflict`: someone else
  changed the seat's vote. The CLI fills it in automatically.
- Votes are accepted while the request is `pending`, `approved` or `rejected`.
  After close, `409 closed`.
- A reject takes no scope, duration or `until`.
- An agent may change only its own vote; it cannot overwrite a vote cast by a
  human on the same seat. A human up the chain may overwrite an agent's vote.
- An agent may not vote on a request with `fresh_auth` (`403`).
- Agents are limited to 60 votes a minute (burst 60, refill 1/s).
- Each vote records the actor, the seat's chain at the time, the voter's
  `auth_time` (humans), and, for verified approvals, the ID token (see
  [workflows.md](workflows.md)).
- Writes are serialized: votes on one request cannot interleave, and each vote
  is committed together with its result recomputation and audit entry.

## Results and result revisions

A result has `status`, `reason`, `scope` (approvals), `valid_until`
(time-limited approvals), `tally` and `at`.

| Status | Reasons |
|---|---|
| `approved` | `quorum` |
| `rejected` | `veto`, `no-quorum`, `quorum-lost` |
| `lapsed` | `lapsed`, `relinquished` |

A new result revision is recorded only when the computed result differs from
the current one (status, reason, `valid_until` or scope). `revision` on the
request is the latest revision number. Every revision is kept in `history` and
is delivered to the asker (see [notifications.md](notifications.md)).

The asker acts on the latest result's `scope` and `valid_until`, not on what it
asked for. `server_time` in every document lets the asker compare clocks.

### How the result is computed

`internal/result.Compute`, run in the transaction of every vote, and by the
timer (every second) when an approved result's `valid_until` passes. When an
approval's `until` passes while the request is pending, the result doesn't
change: the seat goes back to its assignee's inbox with a reminder.

1. If the current result is `lapsed`, it stays (terminal).
2. **Live approvals** are approve votes that haven't ended: their `until` is
   unset or in the future, and so is `approved_at` + their duration. Before
   `approved_at` is set, durations don't count down.
3. With `veto`, any current reject → `rejected` (`veto`).
4. If live approvals ≥ `quorum` and live human approvals ≥
   `min_human_approvals` → `approved` (`quorum`). Scope = intersection of the
   live approvals' scopes; `valid_until` = the earliest end among them.
5. If the current result was `approved` and step 4 fails: `lapsed` if any
   approval has run out (or was ended), else `rejected` (`quorum-lost`).
6. If live approvals + open seats < `quorum`, or live human approvals +
   open seats < `min_human_approvals` → `rejected` (`no-quorum`). Open seats
   haven't voted, or their approval has ended and they can approve again. A
   rejecting seat is judged on its current vote, even though it could change.
7. Otherwise the current result stands (`pending` stays `pending`, `rejected`
   stays `rejected`).

Consequence: when the earliest of several approvals runs out but the rest
still meet quorum, the result is re-issued as `approved` with the next
`valid_until`, which may be later than before.

### Quorum, veto and min_human_approvals

- **Quorum**: M of N seats. A one-off request to one human defaults to 1; to
  several, `quorum` is required.
- **Veto** (default on): a single reject rejects. With `veto: false`
  (`ask --no-veto`) rejects are not counted except as seats that are no longer
  available, so a request is rejected only when quorum becomes unreachable.
- **min_human_approvals**: at least this many of the live approvals must come
  from humans, so agents alone cannot form a quorum. 0..quorum.
- Open ballot: every seat holder sees every vote and note.

## Scope

The asker declares **typed fields**, each with a `requested` value. Approvers
may only **narrow**. Limits: at most 16 fields; field names match
`^[a-z][a-z0-9_]{0,31}$`; labels ≤200 chars.

```json
{"fields": [
  {"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]},
  {"name": "role", "type": "level", "values": ["read", "write", "admin"], "requested": "write"},
  {"name": "rows", "type": "number", "min": 1, "unit": "rows", "requested": 1000},
  {"name": "notify_team", "type": "flag", "requested": true},
  {"name": "ticket", "type": "text", "requested": "OPS-4411"}
]}
```

### Field types and narrowing

| Type | Declaration | Narrowing allowed | Intersection of two approvals |
|---|---|---|---|
| `set` | `items` (1-64, unique `key`, optional `label`, `description`); `min_items` (default 1); `requested`: array of keys | Any subset of the requested keys with at least `min_items` | Set intersection (may fall below `min_items`) |
| `level` | `values` (1-64), least to most privileged; `requested`: one of them | Same or lower level | The lower level |
| `number` | optional `min`, `unit`; `requested`: number ≥ `min` | ≤ requested and ≥ `min` | The smaller |
| `flag` | `requested`: bool | `true` → `false` only | AND |
| `text` | `requested`: string ≤1000 chars | None: read-only, must equal requested | Unchanged |

An approval that widens a field, names an unknown field, or sends a malformed
value gets `422 scope-widened`. A field omitted from a vote keeps its
requested value.

### Granted scope

- Each approval's granted scope is normalized and complete (every field).
- The result's scope is the intersection of all **live** approvals.
- For a case, the requested values must themselves fit within the standing
  request's schema (whose `requested` values act as the maximum).

## Duration, valid_until, lapse and end

An approval can be limited in two ways, separately or together:

| | `duration`: "for up to 30 minutes" | `until`: "not past 18:00" |
|---|---|---|
| Clock | Starts when enough people have approved | A fixed time, whenever people approve |
| Before enough have approved | Doesn't run down | Can pass: that seat is asked again and the request stays pending |

The asker's duration policy is `{"requested": "<duration>", "until": "<time>",
"required": <bool>}`, each optional. `requested` is 0..720h (30 days); `until`
must be in the future and within 720h. `required: true` needs one of the two. A
workflow-backed standing request must have `requested` and `required` if the
instance has no native expiry or sets a `max_duration`. A standing request
can't have an `until`; each case may give its own.

What a vote grants:

| The vote gives | The request has | Granted |
|---|---|---|
| nothing | | what was requested; open-ended if nothing was |
| a duration ≤ `requested` | `requested` | the given duration |
| a duration > `requested` | `requested` | refused, `422 duration-too-long` |
| an `until` not after the requested one | `until` | the given `until` |
| a later `until` | `until` | refused, `422 duration-too-long` |
| either (≤720h) | not that one | the given limit, as well as the requested one |

- **The clock** starts when the approval requirements are first met (the
  document's `approved_at`), and starts once. An approval ends at
  `approved_at` + its duration, or at its `until`, whichever comes first. If
  Alice gives 30 minutes and Bob, approving later, an hour, the result ends 30
  minutes after Bob's approval.
- A later vote can shorten the time, not restart it, even if the approval was
  taken back in between. A duration that is already over counted from
  `approved_at` is refused (`422 invalid`). To extend, file a new request
  (optionally with `renews`).
- With a workflow, the clock starts at the approval, not when the key or
  certificate is installed.
- The result's `valid_until` is the earliest among live approvals.
- When an approved result's `valid_until` passes (timer, every second), it is
  recomputed: re-issued with the next `valid_until` if quorum still
  holds, else **lapsed**. The asker is told either way.
- **End now** (`approval end`, or a vote with duration `"0"`): the seat's
  existing approval is re-cast with `until` = now and the same scope. It
  applies only to a current approval of that seat. It usually lapses the
  result; on a pending request it takes the approval back and the seat can
  vote again.
- **Relinquish** (`approval done`, `POST /request/{id}/relinquish`): the
  requester of a case lapses its own approved result at once (reason
  `relinquished`), including on a closed request.
- Askers should enforce `valid_until` themselves; lapse notifications are the
  backstop.

## Close, acted_on and auto-close

- Only the asking client closes a request, and only when `approved` or
  `rejected`. Close takes an optional `acted_on` (the result revision the asker
  acted on, 1..current) and a note (≤2000 chars).
- After close no vote, delegation or escalation is accepted. A closed request
  that holds a time-limited approval still lapses at `valid_until`.
- Every result revision before close was delivered with its revision number;
  `acted_on` records which one the asker used, so later revisions it did not
  see are visible as such.
- **Auto-close**: resolved requests whose last result revision is older than
  `--auto-close-after` (default 720h) are closed by the server with note
  `auto-closed` (checked hourly).
- **`revisable: false`**: the request closes in the same transaction as its
  first result.
- **Withdraw** is the pending-state counterpart: the client withdraws a
  pending request; a resolved one must be closed instead.

## Expiry

`expires_at` bounds how long a request may stay **pending**. The server checks
every second; a pending request past `expires_at` becomes `expired` (terminal)
and the asker is told. Once a request has been approved it has no effect; one
that was only rejected can't be approved any more after it (`409 closed`). `ask
--expires 2h` sets it relative to now. A case without `expires_at` gets the
standing request's `default_expiry`, if any.

A request that needs more than one approval and has neither gets **24 hours**,
so that a first approval doesn't wait forever for the others. A request with a
duration `until` expires then at the latest: nobody can approve it afterwards.

## Standing requests and cases

A standing request is a named, reusable class of request owned by a human, on
one of the owner's clients. Each filing is a **case**: an ordinary request
whose title, question, panel and policy come from the standing request.

| Field | Meaning |
|---|---|
| `key` | `^[a-z][a-z0-9-]{0,62}$`, unique; fixed at creation |
| `client` | Name of a client the creator owns; fixed at creation |
| `owner` | The creating human; only the owner updates or archives |
| `panel` | 1-20 active humans who own or accepted the client. Checked again for every case: one member suspended or no longer accepting the client blocks all new cases (`422 client-not-accepted`) |
| `quorum` | Default 1 |
| `veto` | Default true |
| `min_human_approvals` | 0..quorum |
| `title` | Required, ≤200 chars |
| `question` | ≤1000 chars |
| `description` | ≤8000 chars |
| `scope` | Schema; its `requested` values are the maximum a case may request |
| `duration` | Policy; `requested` is the maximum a case may request |
| `default_expiry` | `expires_at` for cases that give none |
| `fresh_auth` | Step-up for every case; a case may tighten it |
| `requesters` | Who may file cases for themselves: `{"humans": [...], "agents": [...], "claims": {"groups": ["oncall"]}}`. `"*"` means any active one. `claims` matches humans whose last ID token has the claim (string or array) containing any listed value. |
| `workflow` | Workflow instance that carries approvals out; see [workflows.md](workflows.md) |
| `archived` | Archived: no new cases, and no longer listed or shown, even to its owner |

Who files cases:

- **The standing request's client**, with `POST /requests` and `standing`
  (`approval ask --standing KEY`). Other clients get `404`.
- **A listed requester** (human or agent) for itself, with
  `POST /standing/{key}/requests` (`approval request KEY`). The requester is
  removed from the panel (no self-approval); if the remaining seats are fewer
  than `quorum` or `min_human_approvals`, `422 not-enough-approvers`.
  Requesters cannot set `callback`.

Rules:

- Updates replace the whole policy and apply only to future cases.
- Only admins create, bind or unbind a workflow, or edit a workflow-backed
  standing request.
- A standing request is visible to its client, owner, panel, standing
  delegates and requesters it admits.

## Delegation

A human may hand what routes to them to another active actor (human or
agent):

- **Request-scoped**: one pending request (`approval delegate <id> --to X`).
  The caller must be in a seat's chain.
- **Standing-scoped**: every case of a standing request, current and future
  (`approval delegate --standing KEY --to X`). The caller must be on the panel
  or already a standing delegate of it. Open cases (pending, approved,
  rejected) are re-routed at once.

A new delegation by the same human for the same scope replaces the previous
one. Only humans delegate; agents escalate instead.

### Routing

Each seat's chain is recomputed whenever a delegation, escalation or actor
state changes. Starting from the owner, a hop to the current actor's delegate
is taken (request-scoped delegations win over standing-scoped ones) unless:

- the current actor is not a human (agents end the chain),
- the target is already in the chain (no cycles),
- the target escalated out of this seat,
- the target is the case's requester,
- the target is not active,
- the request has `fresh_auth` and the target is not a human,
- the target holds, controls or has voted on another seat (one actor, one
  seat),
- the chain already has 4 hops.

The last actor in the chain is the assignee. On a pending request a new
assignee is asked to vote; on a resolved request the seat moves silently
(audited). A request-scoped delegation whose delegate would not end up in the
caller's seat chain is refused with `422 already-seated`. A standing-scoped
delegation is recorded regardless; on a case where a hop is not taken, the
seat simply stays with the previous actor.

### Limits

- At most 4 hops (chain of 5 actors).
- No cycles: `422 delegation-cycle`.
- Agents cannot delegate (`403`).
- Delegating to yourself is refused.

### Escalation

An assignee that is not the seat's owner (an agent, or a delegated human)
may **escalate** a pending request: it is skipped for that seat on that request
and the seat routes back to the previous hop. The note is shown to the human.

### Revocation

A delegation is revoked by its delegator, or by any human whose own live
delegation (same scope) leads to the delegator: anyone up the chain. Seats are
re-routed at once. Anyone up the chain can also vote the seat directly.

## Step-up authentication

Votes by humans require a recent sign-in.

- The required age is `--vote-max-auth-age` (default 12h; 0 disables), or the
  request's `fresh_auth` if shorter. `fresh_auth` alone applies when the
  server-wide limit is 0.
- The sign-in time is the ID token's `auth_time`. A browser session carries it;
  a CLI token from `approval login` carries the `auth_time` of the browser
  session that approved the login; a token from `admin issue-token` carries
  its issue time.
- Web UI: a stale sign-in sends the browser to the IdP with
  `max_age=<age in seconds>` and, if configured, `acr_values`
  (`--oidc-acr-values`); the vote form is restored afterwards. If the returned
  `auth_time` is still older than the limit (plus 2 minutes of clock skew), or
  missing, sign-in is refused. The returned `acr` claim is not checked.
- API: a stale sign-in gets `401 step-up-required` with `Location:` the
  approval page. Re-run `approval login` or vote on the page.
- Requests with `fresh_auth` are never routed to agents, and agents cannot
  vote on them.
- Each vote stores its `auth_time`; the audit entry includes it.
- Verified approvals (workflow instances with `--evidence`) force a fresh
  sign-in (`max_age=0`, `prompt=login`, within 5 minutes) per approval; see
  [workflows.md](workflows.md) and [security.md](security.md).

## Audit log

Changes to requests, votes, results, actors, roles, delegations, standing
requests and grants are written to the `audit` table in the same transaction
as the change. Not audited: personal notification settings, the retention
purge, and the revoke implied by replacing a delegation (only the new
`delegation.create` is). Entries never contain secrets or asker content (notes,
justification, scope values).

| Field | Meaning |
|---|---|
| `id` | Increasing integer |
| `at` | Time |
| `actor_kind` | `human`, `agent`, `client`, `executor`, `system` (server timers), `admin-cli` (offline commands) |
| `actor_id` | Who |
| `action` | See below |
| `target_kind`, `target_id` | What |
| `detail` | JSON: ids, counts, statuses, revisions, times |

Actions: `request.create`, `request.vote`, `request.result`, `request.reroute`,
`request.escalate`, `request.withdraw`, `request.close`, `request.expire`,
`request.relinquish`; `delegation.create`, `delegation.revoke`;
`standing.create`, `standing.update`, `standing.archive`; `actor.create`,
`actor.register`, `actor.approve`, `actor.reject`, `actor.suspend`,
`actor.resume`, `actor.prune`; `role.grant`, `role.revoke`; `token.create`;
`client.create`, `client.accept`, `client.unaccept`, `client.revoke`,
`client.update_callbacks`; `channel.create`, `channel.update`,
`channel.delete`, `channel.verify`, `channel.unsubscribe`; `auth.login`,
`auth.logout`; `workflow.put`; `executor.register`, `executor.approve`,
`executor.reject`, `executor.suspend`, `executor.resume`, `executor.groups`;
`grant.provision`, `grant.update`, `grant.revoke`, `grant.retry`,
`grant.fail`, `grant.revoke_fail`.

Read it with `GET /admin/audit` (filters `action` prefix and `target`,
cursor paging, `limit` ≤500, default 100) or the web UI's `/audit` page;
both need `view_all`. The
audit log is not purged by retention. The process log carries a separate
stream of events; see [observability.md](observability.md).

## Retention

Hourly, the server:

- closes resolved requests past `--auto-close-after`;
- deletes the bodies of finished requests (`closed`, `lapsed`, `withdrawn`,
  `expired`) older than `--resolved-retention` (default 8760h), measured from
  `closed_at`, else `resolved_at`, else `created_at`, once no time-limited
  approval is in force and no grant is unrevoked: justification, question,
  context, vote notes and evidence tokens. The title, results, scope, votes,
  close, withdraw, delegation and escalation notes, and audit remain;
- prunes delivered and failed outbox rows older than 7 days;
- deletes expired sessions and sign-in state;
- prunes pending actors past `--pending-actor-ttl`.

The first hourly pass runs one hour after start.

## Limits reference

| Limit | Value |
|---|---|
| Seats per request / panel | 20 |
| Title | 200 chars |
| Justification, description | 8000 chars |
| Question | 1000 chars |
| Note (vote, close, withdraw, delegate, escalate) | 2000 chars |
| Context | 16 KiB JSON object |
| Scope fields | 16 |
| Set items / level values | 64 |
| Text field value | 1000 chars |
| Duration | 720h |
| Delegation hops | 4 |
| Callback URL | 2048 chars |
| JSON request body | 64 KiB |
| Long-poll wait | 60s |
| Request creation | per client (or requester): burst 120, 1/s |
| Agent votes | per agent: burst 60, 1/s |
| Agent and executor registration | per source address: burst 5, 1/min |
| Web and CLI sign-in | per source address: burst 20, 1 per 6s |
| Pending agents | 100 |
| Clients per human (web UI) | 50 |
