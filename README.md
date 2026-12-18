# approval-service

Ask humans (or agents they delegate to) for scoped, time-limited approval, and
get the answer back. One Go binary, one SQLite file.

- **Askers** (CI, access brokers, AI agents) hold `apc_` client tokens and
  `POST /requests` with a title, justification, typed scope and optional
  duration.
- **Approvers** get a summary and a link on email, Signal, webhook or the web
  inbox. Every link goes to `/r/{id}`, behind OIDC sign-in. The link carries
  no secret.
- The asker learns the result, and every later revision, by long-poll or by an
  HMAC-signed callback.

The binary builds as `approval-service`. Examples below call it `approval`
(`ln -s approval-service approval`, or an alias).

## Concepts

| Term | Meaning |
|---|---|
| Request | What is asked: title, justification (Markdown, asker's text), question, requested scope and duration, quorum, priority, `expires_at`. Returns a `url` and a short `code` (`K7Q-2MX`) the asker may hand to an approver in band. |
| Result | `approved` (granted scope + `valid_until`), `rejected` (`veto`, `quorum-lost`, `no-quorum`), or `lapsed`. Numbered revisions; revisable until the asker **closes** the request. The asker acts on the result's scope and `valid_until`, not on what it asked for. |
| Vote | One seat's approve/reject, with its own narrowed scope, duration and note. Changeable until close (`expected_vote_rev` guards races). |
| Seat / panel | One approver slot, owned by a human; the panel is the set of seats (1–20). One actor per seat. |
| Quorum / veto | M of N live approvals. By default any reject vetoes (`--no-veto` / `veto:false` to only count approvals). `min_human_approvals` stops agents alone from forming a quorum. Open ballot. |
| Scope narrowing | Asker declares typed fields (`set`, `level`, `number`, `flag`, `text`). Approvers may only narrow (untick items, lower a level or number, turn a flag off). Widening is refused (`422 scope-widened`). Granted scope = intersection of all live approvals. |
| Duration | Requested duration, optionally required. Approvers may shorten it. `valid_until` = earliest among live approvals; at that time the result **lapses** and the asker is told. **End now** (`approval end`) ends it early. No extension: file a new request with `renews`. |
| Standing request | A named, reusable class of request (`prod-sudo`) owned by a human: fixed panel, quorum, scope schema, duration policy. Each filing is a **case** (`ask --standing`). |
| Delegation | A seat owner hands a request, or every case of a standing request, to another actor. Humans may re-delegate (≤4 hops, no cycles); agents can't, but can **escalate** back. Anyone up the chain can still vote the seat or revoke. |
| Step-up | Votes need a sign-in no older than `--vote-max-auth-age` (12h); a request or standing request may demand `fresh_auth` (e.g. `10m`), which re-authenticates at the IdP with `max_age` (and `--oidc-acr-values`). Each vote records its `auth_time`. |
| Actors | Humans (OIDC; `aph_` CLI tokens via `approval login`), agents (`apa_`, operated by a human, vote via API only), clients (`apc_`, owned by a human, can't vote). New actors are `pending` until an admin (or `--oidc-auto-approve`) activates them. A client may ask its owner and humans who have accepted it. |

Request states: `pending` → `approved`/`rejected` (resolved, still open) →
`closed`/`lapsed`; or `withdrawn` (asker) / `expired` (`expires_at` passed
unresolved). Silence is never approval.

**Workflows** carry an approval out (spec §9). A standing request bound to a
workflow instance lets requesters file cases for themselves; an **executor**,
deployed near the resource and holding its secrets, installs the grant, changes
it when the result narrows, and takes it back when the result ends. Built-in
types: `ssh-authorized-keys` (tagged lines with `expiry-time=`), `ssh-ca`
(short-lived certificates, optional KRL for early end) and `exec` (your own
commands, JSON in and out). Expiry is enforced three times: natively where the
mechanism can, by the executor on its own clock (even with the server down),
and by the server's lapse timer plus periodic reconcile. Revoking never gives
up; a stuck revoke alerts (`approval_grants_revoke_failed`). Only admins can
create or edit a workflow-backed standing request.

## Quick start (compose)

Dev stack: server, Dex (OIDC; users `admin@example.com`, `alice@example.com`,
`bob@example.com`, password `password`), Mailpit, VictoriaMetrics/Logs,
vmalert. Details in [deploy/README.md](deploy/README.md).

```sh
# secrets (git-ignored)
(cd deploy/secrets && umask 022 && openssl rand -hex 32 > secret.key && openssl rand -hex 32 > oidc_client_secret)

docker compose -f deploy/docker-compose.yml up -d --build
make                                   # host CLI: ./approval-service
export APPROVAL_SERVER=http://localhost:8080
C="docker compose -f deploy/docker-compose.yml"
```

1. Open <http://localhost:8080>, sign in as `admin@example.com`. It becomes
   admin (`--bootstrap-admin`), actor name `admin`.
2. Sign the CLI in and add an email channel (auto-verified: it matches the
   verified OIDC email). Mail lands in Mailpit at <http://localhost:8025>.

   ```sh
   approval login
   approval channels add email admin@example.com
   ```

3. Create a client owned by `admin` (prints the `apc_` token once):

   ```sh
   $C exec approval /approval-service admin create-client --owner admin --name demo
   ```

4. Ask, as the client:

   ```sh
   APPROVAL_TOKEN=apc_... approval ask --to admin \
       --title "Deploy v1.2 to prod" --justification "Release train 42" \
       --duration 1h --wait
   ```

   stderr shows the link and code at once; `--wait` blocks.

5. Open the link (or `approval open <id>`), approve. `ask` prints the result and
   exits 0. Or from the CLI: `approval vote <id> approve --duration 30m`.

Second approver: sign in as `alice@example.com` (pending), then

```sh
$C exec approval /approval-service admin set-actor --name alice --verb approve
$C exec approval /approval-service admin accept-client --human alice --client demo
APPROVAL_TOKEN=apc_... approval ask --to admin,alice --quorum 2 --title ... --justification ... --wait
```

## CLI

Global: `--debug`, `--quiet`, `--output-format auto|jsonl|terminal`, `--version`.
API commands take `--server` (`APPROVAL_SERVER`, default `http://127.0.0.1:8080`)
and `--token` (`APPROVAL_TOKEN`; default: the token saved by `approval login`
in `<user config dir>/approval/credentials.json`, e.g. `~/.config/approval/`).

```sh
# Server
approval server [flags]                       # see Configuration

# Asker (apc_ token)
approval ask --to alice,bob --quorum 2 [--no-veto] [--min-human N] \
    --title T (--justification S | --justification-file F|-) [--question Q] \
    [--scope-file scope.json] [--duration 4h [--duration-required]] \
    [--priority low|normal|high] [--expires 2h] [--idempotency-key K] [--wait] [--json]
approval ask --standing prod-sudo --scope-file values.json --duration 2h --wait
approval status <id> [--json]
approval watch <id> [--after-revision N] [--json]   # one line per result revision until terminal
approval withdraw <id> [--note S]
approval close <id> [--acted-on REV] [--note S]
#  ask --wait / watch exit: 0 approved, 10 rejected, 11 expired, 12 withdrawn, 13 lapsed, 1 error

# Human / agent (aph_ / apa_ token)
approval login [--no-browser] [--timeout 5m]  # browser OIDC → aph_ token (30 days)
approval open <id> [--print]
approval inbox [--wait] [--json]
approval vote <id> approve|reject [--scope-file narrowed.json] [--set role='"read"'] \
    [--duration 1h] [--note S]
approval end <id> [--note S]                  # end my time-limited approval now
approval delegate <id> --to bob [--note S]
approval delegate --standing prod-sudo --to db-bot
approval escalate <id> --note S               # agent: hand the seat back
approval delegations [--revoke <delegation-id>]
approval standing [list] [--json]
approval standing create standing.json        # {client, key, panel, quorum, title, scope, duration, ...}
approval standing update <key> standing.json
approval standing archive <key>
approval channels [list] [--json]
approval channels add email|signal|webhook <address> [--min-priority low|normal|high] \
    [--no-summary] [--quiet-start HH:MM --quiet-end HH:MM --tz Zone]
approval channels verify <id> <code>
approval channels resend|test|rm <id>
approval callbacks <client> [--allow https://a/,https://b/] [--rotate]   # client owner

# Admin (offline: opens the SQLite DB in --data / APPROVAL_DATA)
approval admin list-actors [--state pending|active|suspended|rejected]
approval admin set-actor --name N --verb approve|reject|suspend|resume
approval admin grant  --name N --role admin|actor_admin|view_all
approval admin revoke --name N --role admin|actor_admin|view_all
approval admin create-human --name N [--email E]
approval admin create-agent --name N --operator HUMAN
approval admin create-client --owner HUMAN --name N        # prints apc_ token once
approval admin accept-client --human HUMAN --client N
approval admin issue-token --actor N                       # prints aph_/apa_ token once
```

Workflows (requesters, admins, executors):

```sh
approval request prod-ssh --set account=app --set hosts=db-2 -d 1h -j "OPS-4411"
#   sends only a public key (generates ~/.ssh/approval_prod-ssh unless --key),
#   prints link + code, waits; writes <key>-cert.pub and ssh-add -t for ssh-ca
approval done <id>                                  # relinquish now
approval retry-grant <id>                           # after a failed grant
approval workflows put prod-ssh --type ssh-ca --group prod --max-duration 8h [--krl]
approval executor register --server URL --name zone-a      # prints apx_ token
approval executors approve zone-a --group prod
approval executor --config executor.yaml --state /var/lib/approval-executor
approval executor test --config executor.yaml --instance prod-ssh --set account=deploy
```

Executor config (secrets stay on the executor; `max_duration` is a hard local
limit the server can't override):

```yaml
server: https://approvals.example
token_file: /etc/approval/executor.token
reconcile_interval: 5m
instances:
  prod-ssh:
    type: ssh-ca
    max_duration: 8h
    config:
      ca_key: /etc/approval/ca            # 0400, executor user
      principals: {app: ["{user}"], deploy: [deploy]}
      user_pattern: "u-[a-z]+"          # required with {user}
      krl: {path: /var/lib/approval-executor/prod.krl, publish: [rsync, "{krl}", "bastion:/etc/ssh/revoked_keys"]}
  db-keys:
    type: ssh-authorized-keys
    max_duration: 4h
    config:
      hosts: {db-1: {ssh: "root@db-1.internal"}, db-2: {local: true}}
      accounts: [app, deploy]
```

`ssh-ca` `{user}` principals are the requester's name, so `{user}` requires
`user_pattern` (e.g. `"u-[a-z]+"`): only names of that shape, which no system or
service account has, can become principals. `reserved` lists further names
`{user}` may never be.

`ssh-authorized-keys` running as root edits a key file in a directory the
account controls *as that account* (`runuser`, `setpriv` or `su`), so nothing
the account plants there (a symlink, say) is followed with root's rights. Root
edits in place only in a root-owned directory nobody else can write, e.g.
`AuthorizedKeysFile /etc/ssh/keys/%u`. Locks are waited on for at most 20s.
Remote hosts need a POSIX login shell for the ssh user (not csh/tcsh), and
for the drop to the account, `runuser`, `setpriv` or util-linux `su`
(macOS/BSD `su` won't do).

Run one executor per workflow instance: executors in a group share the
task queue safely (leases are fenced), but two executors reconciling the
same instance may each see the other's fresh grant as an orphan.

**Verified approvals** (`workflows put … --evidence`, spec §9.6): every human
approval on that instance goes through a fresh IdP sign-in whose OIDC nonce is a
hash of the instance, request, requester (name and IdP identity), scope
declaration, seat, vote revision, granted scope and duration. The ID token is
stored with the vote and handed to the executor with the task. An executor
instance with an `evidence` section verifies the tokens against the IdP's keys
and recomputes the quorum itself, so a compromised server can't forge approvals:

```yaml
instances:
  root-ssh:
    type: ssh-ca
    max_duration: 1h
    evidence:
      issuer: https://dex.example
      client_id: approval
      approvals: 2                # distinct verified humans (seats and subjects)
      max_auth_age: 10m
      require_claims: [groups=sre]
    config: {…}
```

Agents can still vote on such requests, but their votes don't count at the
executor; API votes by humans get `401 verified-vote-required`.

**`ssh-authorized-keys` command mode**: instead of editing files on hosts, the
executor serves current keys to sshd's `AuthorizedKeysCommand` (instant revoke,
nothing on the hosts' disks; logins need the executor reachable):

```yaml
  db-keys:
    type: ssh-authorized-keys
    max_duration: 4h
    config:
      mode: command
      command: {listen: "10.0.0.5:7441", token_file: /etc/approval/akc.token,
                tls_cert: /etc/approval/akc.crt, tls_key: /etc/approval/akc.key}
      hosts: {db-1: {}, db-2: {}}
      accounts: [app, deploy]
```

```
# /etc/ssh/sshd_config on db-2
AuthorizedKeysCommand /usr/local/bin/approval-service authorized-keys --executor https://exec-a:7441 --host db-2 --token-file /etc/approval/akc.token --ca-file /etc/approval/akc-ca.pem %u
AuthorizedKeysCommandUser approval-akc
```

Scope file for `ask` is a schema (`{"fields": [...]}`, spec §4.5); for
`vote --scope-file` and `ask --standing` it is values (`{"field": value}`).

## Configuration (`approval server`)

| Flag | Env | Default | |
|---|---|---|---|
| `--data` | `APPROVAL_DATA` | `./data` | Data directory (`approval.db`, created 0700) |
| `--listen` | `APPROVAL_LISTEN` | `127.0.0.1:8080` | UI + API |
| `--metrics-listen` | `APPROVAL_METRICS_LISTEN` | (off) | Separate `/metrics` listener; keep private |
| `--public-url` | `APPROVAL_PUBLIC_URL` | `http://<listen>` | Base of every link and of the OIDC redirect (`/auth/callback`). `https://` enables `__Host-`/`Secure` cookies |
| `--trust-proxy` | `APPROVAL_TRUST_PROXY` | false | Behind exactly one proxy: client IP from the last `X-Forwarded-For` hop |
| `--vote-max-auth-age` | `APPROVAL_VOTE_MAX_AUTH_AGE` | `12h` | Oldest sign-in a human may vote under (0 disables) |
| `--pending-actor-ttl` | — | `336h` | Prune actors pending this long |
| `--auto-close-after` | — | `720h` | Close resolved requests this long after their last revision |
| `--oidc-issuer` | `APPROVAL_OIDC_ISSUER` | (off) | Without it, web sign-in is disabled |
| `--oidc-client-id` | `APPROVAL_OIDC_CLIENT_ID` | | |
| `--oidc-client-secret-file` | `APPROVAL_OIDC_CLIENT_SECRET_FILE` | | Trailing whitespace trimmed |
| `--oidc-auto-approve` | `APPROVAL_OIDC_AUTO_APPROVE` | | `claim=value` rules activating new humans (e.g. `groups=approvers`, `hd=example.com`) |
| `--oidc-acr-values` | `APPROVAL_OIDC_ACR_VALUES` | | `acr_values` on step-up sign-ins |
| `--bootstrap-admin` | `APPROVAL_BOOTSTRAP_ADMIN` | | Verified email or `sub` made admin at first sign-in while no admin exists |
| `--session-ttl` | `APPROVAL_SESSION_TTL` | `12h` | Browser session lifetime |
| `--secret-key-file` | `APPROVAL_SECRET_KEY_FILE` | | 32 bytes (raw, hex or base64). Seals callback/webhook secrets and artifacts. Without it callbacks, webhooks and unsubscribe links are disabled |
| `--smtp-url` | `APPROVAL_SMTP_URL` | | `smtps://user:pass@host:465` or `smtp://host:587` (STARTTLS required; `?insecure=1` allows plaintext, local relays only) |
| `--smtp-from` | `APPROVAL_SMTP_FROM` | | Required with `--smtp-url` |
| `--signal-rpc` | `APPROVAL_SIGNAL_RPC` | | signal-cli JSON-RPC HTTP endpoint, e.g. `http://signal-cli:3000/api/v1/rpc` |
| `--signal-account` | `APPROVAL_SIGNAL_ACCOUNT` | | Sending number (E.164) |
| `--egress-allow-cidr` | `APPROVAL_EGRESS_ALLOW_CIDR` | | Non-public ranges callbacks/webhooks may reach (internal receivers) |

Health: `GET /healthz` (liveness), `GET /readyz` (database writable) on the
main listener. `/readyz` deliberately ignores the IdP and notification
delivery, so an outage there never takes the executor endpoints (and revokes)
out of rotation; watch `approval_oidc_discovery_up` and
`approval_outbox_overdue_seconds` instead (alerts in `deploy/alerts.yml`).

## Notifications and callbacks

Every notification is a summary plus the `/r/{id}` link; nothing in a channel
is actionable, and replies are not read. Delivery goes through a
transactional outbox: at-least-once, exponential backoff (30s doubling, capped
at 1h, jittered), given up after 24h or on a permanent error. Each delivery
carries an event id; dedupe on it.

Channels (per actor; the web inbox is always on), with `min_priority` and quiet
hours (non-`high` held until the window ends):

- **email**: auto-verified when it equals the verified OIDC email, else a
  signed link (24h). `List-Unsubscribe` one-click disables it. Header
  `X-Approval-Event-Id`.
- **signal**: E.164 number, verified by a 6-digit code entered on the page.
  Send-only via signal-cli `daemon --http` JSON-RPC (`send` with `account`).
- **webhook**: https URL; secret shown once at `channels add`. Verification
  POSTs `{"type":"verify","event_id":...,"challenge":C}`; the receiver must
  answer 2xx with `{"challenge":C}`. Notifications POST
  `{"type":"notification","event_id","event","url","text","notice"}`.

**Callbacks** (asker side): set `"callback": "https://..."` on
`POST /requests` (the API; `ask` has no flag). The URL must start with a
prefix on the client's allowlist, maintained by the client's owner
(`approval callbacks <client> --allow ...`; the signing secret `cbsec_...` is
printed once, re-issue with `--rotate`). Body:
`{"event_id","event":"resolved|revised|lapsed|expired|closed","revision","request"}`.
Delivery is at-least-once and may be out of order: keep the highest
`revision`.

**Signature** (callbacks and webhooks):

```
X-Approval-Timestamp: <unix seconds>
X-Approval-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>
X-Approval-Event-Id:  <event id>
```

Verify over the raw body, constant-time compare, reject timestamps more than
5 minutes from now, dedupe on `X-Approval-Event-Id`:

```go
func verify(secret string, h http.Header, body []byte) bool {
	ts := h.Get("X-Approval-Timestamp")
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(t, 0)).Abs() > 5*time.Minute {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	want := "v1=" + hex.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(want), []byte(h.Get("X-Approval-Signature")))
}
```

Egress for callbacks and webhooks: https only, no redirects, no proxy, and
non-public addresses (RFC 1918, loopback, link-local, CGNAT, NAT64, 6to4, ...)
refused at connect time, after DNS, so rebinding doesn't help. Use
`--egress-allow-cidr` for internal receivers.

## Security notes

- **Links carry no secret.** `/r/{id}` requires OIDC sign-in as a seat holder;
  anything you can't see is 404 (UUIDv7 ids). All links use the one
  `--public-url`; the page shows the asking client, its owner and the short
  code.
- **OIDC:** code flow with PKCE S256, `state`, `nonce`, exact redirect URI,
  single issuer, full ID token validation. Identity is `(iss, sub)`; email and
  name are display only. No local passwords.
- **Stolen session:** step-up via `--vote-max-auth-age` and per-request
  `fresh_auth` (`max_age`, optional `acr_values`). Run with an `https://`
  public URL in production: only then are cookies `__Host-` and `Secure`.
- **Spam / phishing via requests:** a client may ask only its owner and humans
  who accepted it (every panel member); per-client rate limits; the
  justification is shown as the asker's text (sanitized Markdown, strict CSP,
  no inline script). CSRF tokens, cross-origin protection,
  `frame-ancestors 'none'`.
- **Over-granting:** narrow-only scope and duration, checked server-side. One
  actor per seat; `min_human_approvals` keeps agents from forming a quorum
  alone. Votes serialize on the request row.
- **Agents** act only under explicit, revocable delegation; their votes are
  visible to all; owners are told when a delegate votes; agents can escalate.
  Treat request content as untrusted input (prompt injection).
- **Silent change after acting:** close with `acted_on`; all prior changes are
  delivered with revision numbers. `server_time` is in every document; askers
  enforce `valid_until` themselves, lapse callbacks are the backstop.
- **SSRF:** callback allowlist + egress guard (above).
- **At rest:** tokens are 256-bit, stored as sha256, shown once, prefixed
  (`apc_`, `aph_`, `apa_`) for secret scanners. Callback/webhook secrets are
  sealed with `--secret-key-file`. Back up the key with the database; losing it
  invalidates the sealed secrets.
- **Operational:** keep `--metrics-listen` private; set `--trust-proxy` only
  behind exactly one proxy; admin commands open the DB directly, so access to
  the data directory is full control.

Logs never contain tokens, OIDC codes, justification, question, context, scope
values, notes or channel addresses.

## Observability

Logs: zerolog JSONL on stderr when stderr is not a TTY (or
`--output-format jsonl`), fields `time`, `level`, `message`. Delivery events:
`notify.sent`, `notify.retry`, `notify.failed`, `callback.sent` (with
`outbox_id`, `event`, `target`, `channel`, `attempts`); plus an `http` access
line per request. Votes, results, sign-ins and actor changes are recorded in
the audit log (DB), not the process log. (Spec §12's `request.*` / `auth.*`
log events are not emitted yet.)

Metrics (`--metrics-listen`, `GET /metrics`):

| Metric | Type | Labels |
|---|---|---|
| `approval_requests_created_total` | counter | `kind` |
| `approval_votes_total` | counter | `choice`, `voter_kind`, `narrowed` |
| `approval_results_total` | counter | `status`, `reason` |
| `approval_time_to_result_seconds` | histogram | |
| `approval_granted_duration_seconds` | histogram | |
| `approval_lapse_lag_seconds` | histogram | |
| `approval_step_up_total` | counter | `result` (`required`, `ok`, `stale`) |
| `approval_notifications_total` | counter | `channel`, `result` (`ok`, `retry`, `failed`) |
| `approval_callbacks_total` | counter | `result` |
| `approval_requests_pending` | gauge | `priority` |
| `approval_requests_oldest_pending_seconds` | gauge | |
| `approval_requests_open` | gauge | resolved but not closed |
| `approval_actors` | gauge | `kind`, `state` |
| `approval_outbox_pending` | gauge | |
| `approval_outbox_failed` | gauge | |

Plus Go process metrics. Alert rules: [deploy/alerts.yml](deploy/alerts.yml).

## Development

```sh
make            # build ./approval-service
make test       # go test -v ./...
make vet
make tools      # staticcheck, gocritic, gosec
make image      # docker image (distroless)
```

Run `gofmt -l -w` on changed Go files before committing. Design spec: "Approval
Service Spec" (sections referenced above as §N).
