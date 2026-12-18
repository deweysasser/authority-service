# authority-service

Ask humans (or agents they delegate to) for scoped, time-limited approval, and
get the answer back. One Go binary, one SQLite file.

- **Askers** (CI jobs, access brokers, AI agents) hold `apc_` client tokens and
  file a request: a title, a justification, an optional typed scope and an
  optional duration.
- **Approvers** get a summary and a link by email, Signal, webhook or the web
  inbox. Every link goes to `/r/{id}`, behind OIDC sign-in. The link carries no
  secret.
- Approvers may **narrow** what was asked (fewer hosts, a lower role, less
  time) but never widen it. The asker learns the result, and every later
  revision, by long-poll or by an HMAC-signed callback.
- Optionally, an **executor** near the resource carries the approval out (SSH
  certificates, `authorized_keys` lines, your own commands) and takes it back
  when the approval ends.

The binary builds as `authority-service`. The examples call it `approval`:
`ln -s authority-service approval`, or an alias.

## Quick start

About ten minutes. You run the server with a development identity provider,
then play both sides: a client that asks, and the humans who answer. You need
Docker with Compose, Go 1.26, `openssl` and a browser.

### 1. Start the stack

```sh
git clone https://github.com/deweysasser/authority-service && cd authority-service

(cd deploy/secrets && umask 022 \
  && openssl rand -hex 32 > secret.key \
  && openssl rand -hex 32 > oidc_client_secret)
docker compose -f deploy/docker-compose.yml up -d --build

make && ln -sf authority-service approval && export PATH=$PWD:$PATH
export APPROVAL_SERVER=http://localhost:8080
C() { docker compose -f deploy/docker-compose.yml "$@"; }
```

This starts the server on <http://localhost:8080>, Dex as the OIDC provider
(users `admin@example.com`, `alice@example.com` and `bob@example.com`, password
`password`), Mailpit to catch email on <http://localhost:8025>, and a small
VictoriaMetrics/VictoriaLogs/vmalert stack. Details:
[deploy/README.md](deploy/README.md).

### 2. Sign in and become admin

Open <http://localhost:8080> and sign in as `admin@example.com`. The server was
started with `APPROVAL_BOOTSTRAP_ADMIN=admin@example.com`, so this first
sign-in creates the human `admin` and makes it an administrator. Every later
human starts **pending** until an admin activates them.

Sign the CLI in as the same person, and add an email channel. It is verified
automatically because it matches the email your identity provider vouched for.

```sh
approval login                        # opens the browser; confirm, and the CLI gets a 30-day aph_ token
approval channels add email admin@example.com
approval channels
```
```
01a28713-2905-7024-9072-3511a0f48f79  email   admin@example.com              verified min=low
```

### 3. Create a client: the thing that asks

Askers are **clients**: non-human identities owned by a human. Admin commands
work offline against the database, so they run inside the container:

```sh
C exec approval /authority-service admin create-client --owner admin --name demo
```
```
created client demo (01a28713-29bc-7710-8ae6-29af47154ab5)
token apc_...
```

The token is shown once. Keep it in a variable: `DEMO=apc_...`. A client may
ask only its owner and humans who have accepted it.

### 4. Ask, and approve

In one terminal, ask as the client and wait for the answer:

```sh
APPROVAL_TOKEN=$DEMO approval ask --to admin \
  --title "Deploy v1.2 to prod" --justification "Release train 42" \
  --duration 1h --wait
```
```
request 01a28713-3686-7c78-818c-f17594f17cb4
approval link: http://localhost:8080/r/01a28713-3686-7c78-818c-f17594f17cb4
code: N7D-PCK
```

The link and the short code go to stderr at once. The code is for reading out
in band ("approve N7D-PCK for me?"). An email is already waiting in Mailpit:
*[approval] Your approval is needed: Deploy v1.2 to prod (N7D-PCK)*.

In a second terminal, be the approver. Open the link and press **Approve**, or
use the CLI. Here the approver also cuts the requested hour to 30 minutes:

```sh
approval inbox
```
```
01a28713-3686-7c78-818c-f17594f17cb4  N7D-PCK  normal  Deploy v1.2 to prod  (from demo)
```
```sh
approval vote 01a28713-3686-7c78-818c-f17594f17cb4 approve --duration 30m --note "ok, keep it short"
```

The first terminal returns, exit status 0:

```
01a28713-3686-7c78-818c-f17594f17cb4  N7D-PCK  [approved]  Deploy v1.2 to prod
result rev 1: approved (quorum)
  valid until 2026-12-18T03:25:58Z
  seat 1 admin: approve by admin ("ok, keep it short")
```

The asker acts on the **result**, not on what it asked for: here, 30 minutes
until `valid until`. `ask --wait` and `watch` exit `0` approved, `10` rejected,
`11` expired, `12` withdrawn, `13` lapsed, `1` on error, so a shell script or CI
step can gate on them.

### 5. Ask for something specific, and get less

A request can carry a typed **scope**: sets, levels, numbers, flags, text. The
asker declares the fields and what it wants. Each approver may only narrow.

```sh
cat > scope.json <<'EOF'
{"fields": [
  {"name": "hosts", "type": "set",
   "items": [{"key": "db-1"}, {"key": "db-2"}, {"key": "db-3"}],
   "requested": ["db-1", "db-2", "db-3"]},
  {"name": "role", "type": "level", "values": ["read", "write", "admin"], "requested": "admin"}
]}
EOF
APPROVAL_TOKEN=$DEMO approval ask --to admin --title "DB maintenance" \
  --justification "Reindex after migration 0042" --scope-file scope.json --duration 2h --wait
```

Approve only `db-2`, with `write`, for 30 minutes:

```sh
approval vote <id> approve --set 'hosts=["db-2"]' --set 'role="write"' --duration 30m \
  --note "db-2 only, write is enough"
```
```
01a28714-4426-7db3-8814-07ad9d87ab21  9XN-4PN  [approved]  DB maintenance
result rev 1: approved (quorum)
  hosts: ["db-2"]
  role: "write"
  valid until 2026-12-18T03:26:24Z
  seat 1 admin: approve by admin ("db-2 only, write is enough")
```

Going beyond the request is refused: a host that wasn't asked for gives
`422 scope-widened`, and a longer duration gives `422 duration-too-long`. A vote
can be changed until the request is closed. A new vote **replaces** the old
one: fields you don't narrow, and the time limits, go back to what was requested.
Each change is a new result revision, which the asker sees.

`--set` splits on commas, so escape them in a set with several items
(`--set 'hosts=["db-1"\,"db-2"]'`), or use `--scope-file` with a values file such
as `{"hosts": ["db-1", "db-2"]}`.

When the asker has acted, it closes the request and says which revision it
acted on. After that, nothing can change:

```sh
APPROVAL_TOKEN=$DEMO approval close <id> --acted-on 1 --note "reindex done"
```

### 6. Two approvers, and a veto

Open a private browser window and sign in as `alice@example.com`. She is
pending. Activate her, and let the `demo` client ask her:

```sh
C exec approval /authority-service admin set-actor --name alice --verb approve
C exec approval /authority-service admin accept-client --human alice --client demo
```

Ask both, needing both:

```sh
APPROVAL_TOKEN=$DEMO approval ask --to admin,alice --quorum 2 \
  --title "Rotate prod TLS keys" --justification "Annual rotation" --duration 1h --wait
```

Approve from your terminal (`approval vote <id> approve`) and as alice in the
private window. The result is `approved (quorum)` with both seats listed.

By default any rejection vetoes. Ask again with `--title "Drop the staging DB"`;
approve as admin and reject as alice. `ask` exits `10`:

```
01a28714-cbe9-7652-a99f-a5d47fb80a22  SXQ-H6Q  [rejected]  Drop the staging DB
result rev 1: rejected (veto)
  seat 1 admin: approve by admin
  seat 2 alice: reject by alice ("staging is in use this week")
```

`--no-veto` makes a reject count only as a missing approval, and
`--min-human N` stops delegated agents from forming a quorum alone.

### 7. Approvals end

A time-limited approval **lapses** at `valid until`, and the asker is told.
Nothing extends it; the asker files a new request. `--duration 30m` means "for up
to 30 minutes", counted from when enough people have approved. `--until 18:00`
means "not past 18:00", whenever they approve. Askers and approvers can use either
or both.

```sh
APPROVAL_TOKEN=$DEMO approval ask --to admin --title "Temp shell on build-7" \
  --justification "Debug flaky runner" --duration 1m
approval vote <id> approve
APPROVAL_TOKEN=$DEMO approval watch <id>        # one line per revision
```
```
rev 1 approved (quorum) until 2026-12-18T02:58:06Z
rev 2 lapsed (lapsed)
request lapsed
```

`watch` exits `13` a minute later. An approver can end their approval early
with `approval end <id> --note "incident over"`.

### 8. Clean up

```sh
C down -v          # remove the containers and the data volume
```

### What you saw, and what's next

| You did | Read more |
|---|---|
| Clients, humans, pending actors, seats, quorum, veto, narrowing, lapse | [docs/concepts.md](docs/concepts.md) |
| `ask`, `vote`, `watch`, `close` and the rest of the CLI | [docs/cli.md](docs/cli.md) |
| The same calls over HTTP, including long-poll and idempotency | [docs/api.md](docs/api.md) |
| Email; also Signal, webhooks, and signed callbacks to the asker | [docs/notifications.md](docs/notifications.md) |
| Not shown: **standing requests** (a named, reusable class of request with a fixed panel and scope), **delegation** to agents, and **step-up** sign-in for sensitive votes | [docs/concepts.md](docs/concepts.md) |
| Not shown: **workflows**, where an executor issues SSH certificates or keys on approval and revokes them when it ends | [docs/workflows.md](docs/workflows.md) |

The quick start's stack is for development only. It uses plain HTTP, a
password-database IdP, a mail sink, and it turns off the step-up check
(`APPROVAL_VOTE_MAX_AUTH_AGE: "0"`) because the Dex version it uses puts no
`auth_time` in its ID tokens. For a real deployment see [docs/deployment.md](docs/deployment.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/concepts.md](docs/concepts.md) | The model: actors, requests, results, votes, scope, durations, standing requests, delegation, step-up |
| [docs/cli.md](docs/cli.md) | Every command and flag, by role |
| [docs/api.md](docs/api.md) | HTTP API reference: auth, errors, every endpoint, executor API, callback payloads |
| [docs/configuration.md](docs/configuration.md) | Every server flag and environment variable; OIDC, secrets, proxies |
| [docs/notifications.md](docs/notifications.md) | Channels, delivery, quiet hours, callbacks and their signatures |
| [docs/workflows.md](docs/workflows.md) | Workflows and executors: `ssh-ca`, `ssh-authorized-keys`, `exec`, `onecli`, verified approvals |
| [docs/deployment.md](docs/deployment.md) | Running it for real: IdP, TLS, secrets, backups, upgrades |
| [docs/observability.md](docs/observability.md) | Logs, metrics, alert rules |
| [docs/security.md](docs/security.md) | Threat model and the defenses for each threat |

## Development

```sh
make            # build ./authority-service
make test       # go test -v ./...
make vet
make tools      # staticcheck, gocritic, gosec
make image      # docker image (distroless)
```

Run `gofmt -l -w` on changed Go files before committing.
