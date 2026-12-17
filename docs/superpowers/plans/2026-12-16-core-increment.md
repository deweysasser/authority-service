# Core increment (spec phases 0–1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working approval server: a client creates a request with scope and duration, humans vote over the API/CLI, the result function computes approved/rejected/lapsed, and the asker long-polls for the result.

**Architecture:** One Go binary (`approval`) from the golang-program template. Pure packages (`scope`, `result`) hold the rules; `store` owns SQLite and runs every vote in one write transaction that calls `result.Compute`; `server` is a thin net/http layer with bearer-token auth, problem+json errors, long-poll wakeups and a 1 s timer for expiry and lapse.

**Tech Stack:** Go 1.26, kong, zerolog, modernc.org/sqlite, google/uuid, testify.

**Spec:** Approval Service Spec (draft r5): §4.2, §4.4–4.7, §5.4, §6.1–6.2, §11 (CLI).

## Global Constraints

- Module `github.com/deweysasser/authority-service`; binary name `approval-service` (the template derives it from the module; spec examples say `approval`).
- Tokens: 256-bit random, base62, prefixes `apc_` (client), `aph_` (human), `apa_` (agent), `apx_` (executor); stored as sha256 hex only.
- IDs are UUIDv7. Requests the caller can't see return 404.
- Errors are RFC 9457 `application/problem+json` with `type` slugs from spec §6.
- A change and its audit row commit in one transaction. Audit details never contain notes, justification, scope values or tokens.
- Timestamps stored as Unix milliseconds UTC; clock injected for tests.
- Run `gofmt -l -w` on changed files before any commit.

## Deferred to later increments (not in this plan)

OIDC, web UI and approval page, delegation and routing beyond seat owner, standing requests, notifications/outbox/callbacks, agents voting (needs delegation), workflows/executors, metrics.

## Review Focus

1. Approver sends a scope that widens the request (extra set item, higher level, number above requested, flag turned on) → `422 scope-widened`, nothing stored. (Task 2 tests.)
2. A vote change removes an approval needed for quorum while the request is `approved` → must not stay `approved`. Lapse if the approval ran out or was ended, otherwise `rejected` with reason `quorum-lost`. (Task 3 tests; spec §4.6 step 4 updated to match.)
3. Two votes on the same seat race → second gets `409 vote-conflict`, never two current votes. (Task 5 test.)
4. Long-poll caller with `after_revision` equal to current revision and a request that lapses while waiting → returns promptly with `lapsed`. (Task 6 test.)
5. Unknown or other-client request id, and a human with no seat → 404, indistinguishable from a missing id. (Task 6 test.)

---

### Task 1: Skeleton

**Files:** template copy (done), `README.md`, `CLAUDE.md`, `program/program.go` (subcommands).

- [ ] `program.Options` gains kong subcommands `Server ServerCmd`, `Admin AdminCmd`, and the client commands from Task 7. `make vet` and `make test` pass.

### Task 2: `internal/scope`

**Produces:**
- `type Schema struct{ Fields []Field }`, `type Field struct{ Name, Type, Label string; Items []Item; Values []string; Min *float64; Unit string; MinItems int; Requested json.RawMessage }`, `type Item struct{ Key, Label, Description string }`
- `type Values map[string]json.RawMessage`
- `func (s Schema) Validate() error` — ≤16 fields, ≤64 items, names `^[a-z][a-z0-9_]{0,31}$` unique, types `set|level|number|flag|text`, requested value well-formed and inside the declared items/values/min.
- `func (s Schema) Requested() Values`
- `func (s Schema) Grant(granted Values) (Values, error)` — missing fields take the requested value; unknown field, wrong type or widening returns `ErrWidened` (wrapped with the field name); sets normalized to item order.
- `func (s Schema) Intersect(a, b Values) Values` — set ∩, lower level, lower number, flag AND, text unchanged.
- `type DurationPolicy struct{ Requested Duration; Required bool }`, `type Duration time.Duration` (JSON `"4h"`), `func (p *DurationPolicy) Grant(d *time.Duration) (*time.Duration, error)` — nil d → requested (nil if no policy); d > requested → `ErrDurationTooLong`; required with no requested is a schema error.

Tests: table tests for each field type's narrowing and widening, `min_items`, number `min`, normalization, intersection, duration rules.

### Task 3: `internal/result`

**Produces:** `type Vote struct{ Seat int; Approve bool; Human bool; Scope scope.Values; ValidUntil *time.Time }`, `type Status string` (`pending|approved|rejected|lapsed`), `type Result struct{ Status Status; Scope scope.Values; ValidUntil *time.Time; Reason string }`, `type Input struct{ Seats, Quorum, MinHuman int; Veto bool; Votes []Vote; Current Result; Schema scope.Schema; Now time.Time }`, `func Compute(in Input) Result`.

Rules: spec §4.6, with step 4 as decided in Review Focus 2. Reasons: `quorum`, `veto`, `no-quorum`, `quorum-lost`, `lapsed`. `lapsed` is terminal (Compute returns Current unchanged when Current is lapsed). Resolved never returns to pending.

Tests: every row of the spec §4.6 example table, veto after approval, quorum-lost vs lapsed, min-human, scope intersection and earliest `valid_until`, sticky resolved.

### Task 4: `internal/auth` tokens

**Produces:** `NewToken(kind Kind) (string, error)`, `HashToken(string) string`, `ParseToken(string) (Kind, string, error)`, `Equal(a, b string) bool`; `Kind` = `client|human|agent|executor`.

Tests: prefix/length/base62 validation, round trip, malformed input rejected before hashing.

### Task 5: `internal/store`

**Files:** `store.go` (Open, writer/reader pools, `tx`), `migrate.go` + `migrations/0001_init.sql` (tables from spec §4.7 needed here: actors, humans, tokens, clients, client_acceptance, requests, seats, votes, result_revisions, audit), `actors.go`, `clients.go`, `tokens.go`, `requests.go`, `votes.go`, `timers.go`, `audit.go`.

**Produces:**
- `Open(Config{Path string; Now func() time.Time}) (*Store, error)`, `Close() error`
- `CreateHuman(ctx, name, email string) (Actor, error)`, `CreateAgent(ctx, name string, operatorID string) (Actor, error)`, `ActorByName(ctx, name) (Actor, error)`
- `CreateClient(ctx, ownerID, name string) (Client, string /*token*/, error)`, `AcceptClient(ctx, humanID, clientID string) error`
- `IssueToken(ctx, kind auth.Kind, principalID string) (string, error)`, `Authenticate(ctx, token string) (Principal, error)`
- `CreateRequest(ctx, clientID string, nr NewRequest, idemKey string) (Request, bool /*replayed*/, error)`
- `Request(ctx, id string) (Request, error)` (full document incl. seats, votes, history)
- `Vote(ctx, VoteInput{RequestID, ActorID string; Approve bool; Scope scope.Values; Duration *time.Duration; EndNow bool; Note string; ExpectedRev int}) (Request, error)`
- `Withdraw(ctx, clientID, id, note string) (Request, error)`, `CloseRequest(ctx, clientID, id string, actedOn *int, note string) (Request, error)`
- `Inbox(ctx, actorID string) ([]Request, error)`
- `RunTimers(ctx, now time.Time) ([]string /*changed ids*/, error)` — expires pending requests past `expires_at`, recomputes approved requests past `result_valid_until`.
- Errors: `ErrNotFound`, `ErrConflict`, `ErrClosed`, `ErrNotSeated`, `ErrInvalid`, plus `scope.ErrWidened`, `scope.ErrDurationTooLong` passed through.

Tests: create → vote → approved with narrowed scope; D5 acceptance enforced; idempotency replay; vote conflict; lapse via timers; end-now lapses at once; withdraw only while pending; close blocks votes; audit rows written in the same tx (a forced audit failure rolls back the vote).

### Task 6: `internal/server`

**Produces:** `New(Config{Store *store.Store; Now func() time.Time; PublicURL string}) *Server`, `(*Server) Handler() http.Handler`, `(*Server) RunTimers(ctx)`.

Routes (spec §6.1–6.2): `POST /requests`, `GET /requests`, `GET /request/{id}?wait=&after_revision=`, `POST /request/{id}/withdraw`, `POST /request/{id}/close`, `GET /me`, `GET /me/inbox?wait=`, `POST /request/{id}/vote`. A `hub` wakes long-pollers on change (per request id and per actor). `wait` capped at 60 s.

Tests (httptest): full flow, 404 rules, long-poll wakeup on vote and on lapse, problem+json shapes.

### Task 7: CLI and admin

**Files:** `program/server_cmd.go`, `program/admin_cmd.go` (`create-human`, `create-agent`, `create-client`, `accept-client`, `issue-token`; opens the DB directly), `internal/client/client.go`, `program/client_cmds.go` (`ask`, `status`, `watch`, `vote`, `withdraw`, `close`, `inbox`). Env `APPROVAL_SERVER`, `APPROVAL_TOKEN`. `ask --wait` exit codes: 0 approved, 10 rejected, 11 expired, 12 withdrawn, 13 lapsed, 1 error.

Tests: a CLI end-to-end test that starts the server on a random port, runs admin commands against the DB, asks, votes with a narrowed scope, and checks `ask --wait` output and exit code.
