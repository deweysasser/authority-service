# CLI reference

One binary is the server, the offline admin tool, the asker's and approver's
client, the workflow executor and the sshd helper. This page lists every
command with its flags, environment variables, output and exit codes, grouped
by who runs it. The model behind the commands is in
[concepts.md](concepts.md); server flags are in
[configuration.md](configuration.md).

## Contents

- [Naming](#naming)
- [Global flags](#global-flags)
- [Server and token](#server-and-token)
- [Output, logs and exit codes](#output-logs-and-exit-codes)
- [Getting started](#getting-started): `login`, `open`
- [Asker](#asker): `ask`, `status`, `watch`, `withdraw`, `close`
- [Approver and agent](#approver-and-agent): `inbox`, `vote`, `end`
- [Delegation](#delegation): `delegate`, `escalate`, `delegations`
- [Standing requests](#standing-requests): `standing list|create|update|archive`
- [Channels and callbacks](#channels-and-callbacks): `channels ...`, `callbacks`
- [Workflows and executors](#workflows-and-executors): `request`, `done`,
  `retry-grant`, `workflows ...`, `executor ...`, `executors ...`,
  `authorized-keys`
- [Admin (offline)](#admin-offline): `admin ...`
- [Server](#server): `server`

## Naming

`make` builds `./authority-service` (the Makefile names the binary after the
checkout directory). This page calls it `approval`:

```sh
make
ln -s authority-service approval     # or: alias approval=./authority-service
```

In the container image the binary is `/authority-service`.

## Global flags

Accepted by every command.

| Flag | Default | Meaning |
|---|---|---|
| `-h`, `--help` | | Help for the command |
| `--version` | | Print the version and exit 0 |
| `--debug` | off | Debug logging |
| `--quiet` | off | Warnings and errors only |
| `--output-format` | `auto` | Log format on stderr: `auto` (console when stderr is a TTY, else JSONL), `terminal`, `jsonl` |

## Server and token

Commands that call the API take:

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--server` | `APPROVAL_SERVER` | `http://127.0.0.1:8080` | Server base URL |
| `--token` | `APPROVAL_TOKEN` | saved login token | `apc_` (client), `aph_` (human), `apa_` (agent) |

Token precedence: `--token`, then `APPROVAL_TOKEN`, then the token saved by
`approval login` for the **same server URL** (compared after trimming a
trailing `/`; `http://localhost:8080` and `http://127.0.0.1:8080` are
different entries). An expired saved token is ignored.

Saved tokens live in `credentials.json`:

| Location | When |
|---|---|
| `$XDG_CONFIG_HOME/approval/credentials.json` | `XDG_CONFIG_HOME` is set to an absolute path (any OS) |
| `~/.config/approval/credentials.json` | Linux and other Unix |
| `~/Library/Application Support/approval/credentials.json` | macOS |
| `%AppData%\approval\credentials.json` | Windows |

The file is written with mode 0600 (directory 0700) and holds one entry per
server:

```json
{"servers": {"https://approvals.example": {"token": "aph_...", "expires_at": "2027-01-16T10:00:00Z"}}}
```

`login` and `open` take `--server` only. `executor run`, `executor register`,
`executor test`, `authorized-keys` and `admin ...` have their own connection
flags, listed with each.

## Output, logs and exit codes

- Command output goes to stdout. Logs and progress (including `ask`'s link and
  code) go to stderr.
- A malformed command line prints the parser's message on **stdout** and exits 1.
- Other errors are logged (`Program failed`) and exit 1. API errors show the problem
  type, status and detail, e.g. `not-found (404)`,
  `scope-widened (422): scope widened: hosts: "db-3" was not requested`. See
  [api.md](api.md) for the problem types.
- Flags with `,...` in their synopsis (`--to`, `--allow`, `--set`, `--group`)
  split their value on commas; escape a literal one as `\,`. See the `--set` notes under [vote](#vote) and
  [request](#request).

`ask --wait`, `watch` and `request` (while waiting for the result) exit by the
request's final document:

| Exit | When |
|---|---|
| 0 | Approved (state `approved`, or `closed` with an approved result) |
| 10 | Rejected (result `rejected`, open or closed) |
| 11 | Expired |
| 12 | Withdrawn |
| 13 | Lapsed |
| 1 | Error (including bad arguments) |

## Getting started

### login

```
approval login [--server URL] [--no-browser] [--timeout 5m]
```

Signs the CLI in as a human through the web UI and saves an `aph_` token
(valid 30 days) for that server. Requires OIDC sign-in on the server.

| Flag | Default | Meaning |
|---|---|---|
| `--server` | `$APPROVAL_SERVER` or `http://127.0.0.1:8080` | Server |
| `--no-browser` | off | Print the URL; after approving in any browser, paste the code shown |
| `--timeout` | `5m` | How long to wait for the browser |

Flow: the CLI listens on `127.0.0.1:<random port>`, opens
`{server}/auth/cli?challenge=...&port=...` (PKCE S256), you sign in and confirm,
and the browser is redirected to the loopback listener with a one-time code
(valid 2 minutes) that the CLI redeems at `POST /auth/cli/token`. Without a
display (Linux, no `DISPLAY`/`WAYLAND_DISPLAY`), the URL is printed instead of
opened.

The token carries the browser session's sign-in time. Votes need a sign-in
younger than `--vote-max-auth-age` (12h default), so a token from an old
browser session fails votes with `step-up-required`; sign in on the web again,
then re-run `login`.

```sh
approval login --server https://approvals.example
approval login --no-browser          # on a remote shell
```

### open

```
approval open <id> [--server URL] [--print]
```

Opens `{server}/r/<id>` in a browser, or prints it with `--print` or when no
browser can be started.

## Asker

Asker commands use a client token (`apc_`); `status` and `watch` also work
with any token that can see the request.

### ask

```
approval ask (--to NAMES | --standing KEY) [flags]
```

Creates a request. Prints `request <id>`, `approval link: <url>` and
`code: <code>` to stderr at once (to hand to an approver in band), then the
request on stdout.

| Flag | Default | Meaning |
|---|---|---|
| `--to` | | Comma-separated human names: one seat each. Exactly one of `--to`, `--standing` |
| `--standing` | | File a case of this standing request (this client's own) |
| `--quorum` | 1 with one human | Approvals needed; required with more than one human. Ignored for cases |
| `--no-veto` | veto on | A reject does not veto; only approvals count |
| `--min-human` | 0 | Approvals that must come from humans |
| `--title` | | Title (required for one-off; ignored for cases) |
| `--justification` | | Why (Markdown, ≤8000 chars) |
| `--justification-file` | | Read the justification from a file, `-` for stdin. Overrides `--justification` |
| `--question` | | The question (one-off) |
| `--scope-file` | | One-off: scope schema `{"fields": [...]}`. Case: requested values `{"field": value}`. `-` for stdin |
| `--duration` | | For up to this long, from when enough people approve, e.g. `4h` (Go syntax, ≤720h). For a case: ≤ the standing maximum |
| `--until` | | Not past this time, whenever people approve: `18:00` (the next one) or `"2026-12-18 18:00"` in local time, or RFC 3339. Within 720h. Works with or without `--duration` |
| `--duration-required` | off | Mark approvals as necessarily time-limited (one-off). Ignored without `--duration` or `--until` |
| `--priority` | `normal` | `low`, `normal`, `high` |
| `--expires` | 24h if `--quorum` > 1 | Expire the request if still pending after this long, e.g. `2h` (sets `expires_at`) |
| `--idempotency-key` | | Same key from the same client returns the original request |
| `--wait` | off | Long-poll until the first result or a terminal state; exit by the table above |
| `--json` | off | Print the full request document |

For a case (`--standing`), only `--justification`, `--justification-file`,
`--scope-file`, `--duration`, `--until`, `--priority`, `--expires`, `--idempotency-key`,
`--wait` and `--json` apply; panel, quorum, veto, title and question come from
the standing request.

Not available from the CLI (use the API, [api.md](api.md)): `callback`,
`context`, `renews`, `fresh_auth`, `revisable`.

```sh
export APPROVAL_TOKEN=apc_...
approval ask --to alice --title "Deploy v1.2 to prod" \
    --justification "Release train 42" --duration 1h --wait

approval ask --to alice,bob --quorum 2 --min-human 2 \
    --title "Read prod DB" --justification-file why.md \
    --scope-file scope.json --duration 4h --duration-required --priority high

approval ask --standing prod-sudo --scope-file values.json --duration 2h --wait
```

`scope.json` (one-off):

```json
{"fields": [
  {"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]},
  {"name": "role", "type": "level", "values": ["read", "write"], "requested": "write"}
]}
```

`values.json` (case): `{"hosts": ["db-2"], "role": "read"}`.

### status

```
approval status <id> [--json]
```

Prints the request once: id, code, state, title; the latest result (revision,
status, reason, granted scope, `valid_until`); each seat's owner and vote.
`--json` prints the full document. Exits 0 regardless of state.

### watch

```
approval watch <id> [--after-revision N] [--json]
```

Long-polls and prints a line for each new result revision
(`rev 2 approved (quorum) until 2026-12-18T03:20:58Z`), then `request <state>`
when the request is terminal, and exits by the table above. With `--json`, one
document per line and no final state line. It prints only the latest revision
at each poll, so earlier ones can be skipped: `approval status <id> --json` has
them all in `history`.

A time-limited approval is not terminal even when closed: `watch` runs until it
lapses (13). It exits 0 only for a closed approval with no time limit, and 10
for a closed rejection.

| Flag | Default | Meaning |
|---|---|---|
| `--after-revision` | 0 | Print only revisions after this one |
| `--json` | off | Full documents, JSONL |

### withdraw

```
approval withdraw <id> [--note TEXT]
```

Withdraws a **pending** request. A resolved request must be closed instead
(`409 closed`).

### close

```
approval close <id> [--acted-on REV] [--note TEXT]
```

Closes an `approved` or `rejected` request: no further vote changes. A closed
time-limited approval still lapses at `valid_until`.

| Flag | Meaning |
|---|---|
| `--acted-on` | Result revision the asker acted on (1..current); omitted if 0 |
| `--note` | What was done (≤2000 chars) |

## Approver and agent

These use a human (`aph_`) or agent (`apa_`) token.

### inbox

```
approval inbox [--wait] [--json]
```

Lists pending requests where you are a seat's assignee and the seat has not
voted, high priority first: `<id>  <code>  <priority>  <title>  (from <client>)`.

| Flag | Meaning |
|---|---|
| `--wait` | If empty, wait up to 60s for something to arrive |
| `--json` | Full documents, as a JSON array |

### vote

```
approval vote <id> approve|reject [--scope-file F] [--set NAME=JSON ...] [--duration D] [--until T] [--note TEXT]
```

Casts or changes your seat's vote. The CLI reads the request and fills in
`expected_vote_rev` from your seat (assignee, or anywhere in its chain); a
concurrent change gives `409 vote-conflict`.

| Flag | Meaning |
|---|---|
| `--scope-file` | Narrowed values `{"field": value}`; omitted fields keep the requested value |
| `--set` | Narrow one field, `name=JSON`: `role='"read"'`, `rows=100`, `hosts='["db-2"]'`. Applied after `--scope-file` |
| `--duration` | For up to this long, from when enough people approve, e.g. `1h`. At most what was requested |
| `--until` | Not past this time, as for [`ask`](#ask). Not later than what was requested |
| `--note` | Shown to everyone on the request |

A reject takes no scope, duration or until. Errors: `422 scope-widened`,
`422 duration-too-long`, `401 step-up-required` (sign in again),
`401 verified-vote-required` (vote on the web page), `403` (agent on a
`fresh_auth` request, or overwriting a human's vote).

`--set` splits on commas, so a JSON array with more than one element breaks:
`--set 'hosts=["db-1","db-2"]'` fails with `want name=JSON`. Escape the commas
(`--set 'hosts=["db-1"\,"db-2"]'`) or use `--scope-file`.

```sh
approval vote 01a2... approve --set 'role="read"' --duration 30m --note "read only"
approval vote 01a2... approve --scope-file narrowed.json
approval vote 01a2... reject --note "not during the freeze"
```

### end

```
approval end <id> [--note TEXT]
```

Ends your current approval on the request now (re-casts it with
`until` = now). Usually lapses the result; on a still-pending request it
takes your approval back, and you can vote again. Requires a current approve
vote on your seat and an open request.

## Delegation

### delegate

```
approval delegate <id> --to NAME [--note TEXT]
approval delegate --standing KEY --to NAME [--note TEXT]
```

Humans only. Hands your place on one pending request, or on every case of a
standing request (current open cases and future ones), to an active human or
agent. A new delegation for the same request or standing request replaces your
previous one. Give a request id or `--standing`, not both.

| Flag | Meaning |
|---|---|
| `--to` | Actor to delegate to (required) |
| `--standing` | Standing request key |
| `--note` | Note for the delegate |

Errors: `422 delegation-cycle` (cycle or more than 4 hops),
`422 already-seated` (the delegate can't take the seat: it holds, voted or
escalated one, is the requester, or is an agent on a `fresh_auth` request), `403`
(agents), `409 closed` (request not pending).

### escalate

```
approval escalate <id> [--note TEXT]
```

Hands a delegated seat back up the chain: you are skipped for that seat on
that request. For an assignee that is not the seat's owner (an agent, or a
delegated human); the request must be pending. The note is shown to the
human.

### delegations

```
approval delegations [--revoke ID]
```

Lists live delegations you gave or received
(`<id>  <delegator> → <delegate>  request|standing <title or key>`), or
revokes one. You may revoke your own, or any whose delegator your own
delegation leads to.

## Standing requests

### standing list

```
approval standing [list] [--json]
```

Lists standing requests you can see: `<key> <quorum> of <panel>  <title>
(client <c>, owner <o>)`. Clients see their own; humans and agents see those
they own, sit on, are a standing delegate of, or may file cases of. Archived
ones are not listed.

### standing create

```
approval standing create <file>
```

Human token. Creates a standing request from a JSON file. `client` must be a
client you own; every panel member must own or have accepted it. Workflow-backed
ones need the `admin` role.

```json
{
  "client": "deploy-bot",
  "key": "prod-sudo",
  "panel": ["alice", "bob"],
  "quorum": 1,
  "veto": true,
  "min_human_approvals": 1,
  "title": "sudo on prod",
  "question": "Grant sudo on these hosts?",
  "description": "Used by on-call.",
  "scope": {"fields": [{"name": "hosts", "type": "set", "items": [{"key": "db-1"}, {"key": "db-2"}], "requested": ["db-1", "db-2"]}]},
  "duration": {"requested": "4h", "required": true},
  "default_expiry": "2h",
  "fresh_auth": "10m",
  "requesters": {"humans": ["*"], "agents": [], "claims": {"groups": ["oncall"]}},
  "workflow": ""
}
```

Field meanings: [concepts.md](concepts.md#standing-requests-and-cases).

### standing update

```
approval standing update <key> <file>
```

Owner only. Replaces the policy (same JSON; `client` and `key` are ignored).
Existing cases are unchanged. Prints nothing on success.

### standing archive

```
approval standing archive <key>
```

Owner only. No new cases. Prints nothing on success.

## Channels and callbacks

Details of delivery, verification and signing: [notifications.md](notifications.md).

### channels list

```
approval channels [list] [--json]
```

Lists your channels: `<id>  <kind> <address> verified|unverified[,disabled]
min=<priority> [quiet HH:MM-HH:MM TZ]`.

### channels add

```
approval channels add email|signal|webhook <address> [flags]
```

| Flag | Default | Meaning |
|---|---|---|
| `--min-priority` | `low` | Skip notifications below `low`, `normal` or `high` |
| `--no-summary` | off | Omit the justification's first lines |
| `--quiet-start` | | Start of quiet hours, `HH:MM`; non-high notices wait |
| `--quiet-end` | | End of quiet hours, `HH:MM` |
| `--tz` | `UTC` | Time zone of quiet hours (IANA name) |

Prints the channel id. Address: an email address, an E.164 number
(`+15551234567`), or an `https://` URL. Verification: email is auto-verified
when it equals your verified OIDC email, else a link is mailed; Signal sends a
code (enter it with `channels verify`); a webhook must echo a challenge. A
webhook's signing secret is printed once on stderr. Webhooks need the server's
`--secret-key-file`.

### channels verify

```
approval channels verify <id> <code>
```

### channels resend

```
approval channels resend <id>
```

Sends a new verification code or link.

### channels test

```
approval channels test <id>
```

### channels rm

```
approval channels rm <id>
```

### callbacks

```
approval callbacks <client> [--allow URL,...] [--rotate]
```

Client owner (human token). Without flags, prints the client's callback
allowlist. `--allow` replaces the list (https prefixes, no credentials, query
or fragment; at most 20). The first time a list is set, and with `--rotate`,
a new signing secret `cbsec_...` is printed once on stderr. Requires the
server's `--secret-key-file` (`422 no-secret-key` otherwise).

```sh
approval callbacks deploy-bot --allow https://ci.example/hooks/approval/
approval callbacks deploy-bot --rotate
```

## Workflows and executors

How workflows, executors and grants work: [workflows.md](workflows.md).

### request

```
approval request <standing> [flags]
```

Files a case of a standing request for yourself (human or agent token; you
must be among its `requesters`), prints the link and code, waits for the
result, then waits for the grant. For an `ssh-ca` grant it writes
`<key>-cert.pub` and loads the key into `ssh-agent` for the grant's lifetime.

| Flag | Meaning |
|---|---|
| `-s`, `--set` | `field=value`: sets as `a,b,c`, flags `true`/`false`, numbers, levels and text as-is |
| `--scope-file` | Requested values as a JSON object (`--set` applied after) |
| `-d`, `--duration` | For up to this long, from when it is approved (≤ the standing maximum) |
| `--until` | Not past this time, as for [`ask`](#ask) |
| `-j`, `--justification` | Why (Markdown) |
| `--justification-file` | From a file, `-` for stdin |
| `--key` | Public key file (default: `~/.ssh/approval_<standing>`, generated as ed25519 if missing). Sent only when the scope has a `public_key` field |
| `--no-wait` | Print the link and exit |
| `--no-agent` | Don't load the certificate into `ssh-agent` |
| `--json` | Print the document as JSON |

Exit: as in the table above while waiting for the result; after approval, 1 if
the grant settles in any state but `active` (if `failed`, retry with
`retry-grant`).

`--set` splits on commas before the command sees the value, so
`-s hosts=db-1,db-2` fails with `--set "db-2": want field=value`. Escape them
(`-s 'hosts=db-1\,db-2'`) or use `--scope-file`.

On a standing request with no workflow, `request` waits indefinitely for a
grant after approval; use `--no-wait`, or `ask --standing` from the client.

```sh
approval request prod-ssh -s account=app -s hosts=db-2 -d 1h -j "OPS-4411"
```

### done

```
approval done <id> [--json]
```

Relinquishes your approval now: the result lapses (`relinquished`) and a
workflow grant is revoked. Only the case's requester.

### retry-grant

```
approval retry-grant <id>
```

Re-queues a `failed` grant while its result is still valid. The requester or
an admin.

### workflows list

```
approval workflows [list] [--json]
```

### workflows put

```
approval workflows put <name> --type TYPE --group GROUP [flags]
```

Admin. Creates or replaces a workflow instance.

| Flag | Meaning |
|---|---|
| `--type` | `ssh-authorized-keys`, `ssh-ca`, `onecli`, `exec` (required) |
| `--group` | Executor group that runs it (required) |
| `--max-duration` | Longest grant standing requests bound to it may ask for |
| `--krl` | `ssh-ca`: the executor publishes a KRL, so grants can end early |
| `--native-expiry` | `exec`: the mechanism expires grants itself |
| `--early-end` | `exec`: `yes`, `krl`, `no` (default `yes` when `--native-expiry` is given) |
| `--evidence` | Verified approvals (configure `evidence` on the executor too) |

### executor run

```
approval executor run --config FILE [--state DIR] [--server URL] [--token apx_...]
```

Runs an executor. `run` is the default subcommand, so `approval executor
--config FILE` is equivalent.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--config` | | | Executor YAML (required, must exist) |
| `--state` | | `/var/lib/approval-executor` | State directory |
| `--server` | `APPROVAL_SERVER` | config `server` | Overrides the config |
| `--token` | `APPROVAL_TOKEN` | config `token_file` | Executor token |

### executor register

```
approval executor register --server URL --name NAME [--description TEXT]
```

Registers a pending executor (no token needed; rate-limited per address).
Prints the `apx_` token on stdout once. `--server` (`APPROVAL_SERVER`) is
required.

### executor test

```
approval executor test --config FILE --instance NAME [flags]
```

Runs grant, update, revoke and reconcile for one instance against its real
target, without the server.

| Flag | Default | Meaning |
|---|---|---|
| `--state` | temporary directory | State directory |
| `-s`, `--set` | | Granted value `field=value` (sets `a,b`; same comma caveat as `request`) |
| `--requester` | `approval-test` | Requester name to map |
| `--key` | throwaway key | Public key file |
| `--duration` | `5m` | Validity of the test grant |

### executors

```
approval executors [list] [--json]
approval executors approve|groups <executor> --group G[,G...]
approval executors reject|suspend|resume <executor>
```

Admin. `<executor>` is a name or id. `approve` moves a pending executor to
active with the given groups; `groups` replaces an executor's groups;
`suspend` releases its leases.

### authorized-keys

```
approval authorized-keys --executor URL --host NAME --token-file FILE [--ca-file FILE] [--timeout 5s] <account>
```

sshd `AuthorizedKeysCommand` helper for `ssh-authorized-keys` in command mode.
Prints the account's currently approved keys from the executor's key server.
On any error it prints no keys and exits non-zero.

```
AuthorizedKeysCommand /usr/local/bin/authority-service authorized-keys --executor https://exec-a:7441 --host db-2 --token-file /etc/approval/akc.token --ca-file /etc/approval/akc-ca.pem %u
AuthorizedKeysCommandUser approval-akc
```

## Admin (offline)

`admin` commands open the SQLite database directly. Run them where the data
directory is (in a container: `docker compose exec approval /authority-service
admin ...`). They work while the server runs. Anyone who can run them has full
control; see [security.md](security.md). Changes are audited as `admin-cli`.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--data` | `APPROVAL_DATA` | `./data` | Data directory holding `approval.db` |

### admin create-human

```
approval admin create-human --name NAME [--email EMAIL]
```

Creates an active human with no OIDC identity (an OIDC sign-in later creates
a separate actor). Pair with `issue-token` for API-only humans.

### admin create-agent

```
approval admin create-agent --name NAME --operator HUMAN
```

Creates an active agent. Mint its token with `issue-token`.

### admin create-client

```
approval admin create-client --owner HUMAN --name NAME
```

Creates a client and prints `token apc_...` once.

### admin accept-client

```
approval admin accept-client --human HUMAN --client CLIENT
```

Lets the client ask the human.

### admin issue-token

```
approval admin issue-token --actor NAME
```

Mints a non-expiring `aph_` or `apa_` token and prints it once. A human
token's sign-in time is its issue time, so it can vote for
`--vote-max-auth-age` after issue.

### admin list-actors

```
approval admin list-actors [--state pending|active|suspended|rejected]
```

Prints `<id>  <kind> <state> <name> [roles]`, all pages.

### admin set-actor

```
approval admin set-actor --name NAME --verb approve|reject|suspend|resume
```

### admin grant / admin revoke

```
approval admin grant  --name HUMAN --role admin|actor_admin|view_all
approval admin revoke --name HUMAN --role admin|actor_admin|view_all
```

```sh
approval admin --data /var/lib/approval list-actors --state pending
approval admin --data /var/lib/approval set-actor --name alice --verb approve
approval admin --data /var/lib/approval grant --name alice --role actor_admin
```

## Server

```
approval server [flags]
```

Runs the server. Every flag and environment variable is in
[configuration.md](configuration.md).
