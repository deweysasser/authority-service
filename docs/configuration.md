# Server configuration

`approval server` is configured entirely by flags or the matching
`APPROVAL_*` environment variables. This page lists every flag, the formats of
the secret files, how to register the server with an OpenID Connect identity
provider, the bootstrap admin, running behind a reverse proxy, the data
directory and its backup, and the email and Signal senders. Deployment recipes
are in [deployment.md](deployment.md); the security reasoning is in
[security.md](security.md).

## Contents

- [Minimal production example](#minimal-production-example)
- [Flag syntax](#flag-syntax)
- [Flags](#flags)
  - [Listeners and URLs](#listeners-and-urls)
  - [Lifecycle and retention](#lifecycle-and-retention)
  - [Workflow grants](#workflow-grants)
  - [Sign-in (OIDC)](#sign-in-oidc)
  - [Secrets](#secrets)
  - [Email](#email)
  - [Signal](#signal)
  - [Outbound callbacks and webhooks](#outbound-callbacks-and-webhooks)
- [Fixed limits and timers](#fixed-limits-and-timers)
- [Secret file formats](#secret-file-formats)
- [OIDC identity provider setup](#oidc-identity-provider-setup)
- [Bootstrap admin](#bootstrap-admin)
- [Reverse proxies and --trust-proxy](#reverse-proxies-and---trust-proxy)
- [Data directory and backup](#data-directory-and-backup)
- [SMTP URL forms](#smtp-url-forms)
- [Signal setup](#signal-setup)
- [Health endpoints](#health-endpoints)

## Minimal production example

```sh
export APPROVAL_DATA=/var/lib/approval
export APPROVAL_LISTEN=127.0.0.1:8080
export APPROVAL_PUBLIC_URL=https://approvals.example
export APPROVAL_REQUIRE_TLS=true
export APPROVAL_TRUST_PROXY=true
export APPROVAL_METRICS_LISTEN=127.0.0.1:9090
export APPROVAL_OIDC_ISSUER=https://idp.example
export APPROVAL_OIDC_CLIENT_ID=approval
export APPROVAL_OIDC_CLIENT_SECRET_FILE=/etc/approval/oidc_client_secret
export APPROVAL_BOOTSTRAP_ADMIN=alice@example.com
export APPROVAL_SECRET_KEY_FILE=/etc/approval/secret.key
export APPROVAL_SMTP_URL='smtps://approval%40example.com:PASSWORD@smtp.example:465'
export APPROVAL_SMTP_FROM=approval@example.com
approval server
```

## Flag syntax

- A flag on the command line overrides its environment variable.
- Durations use Go syntax: `90s`, `15m`, `12h`, `720h`. There is no `d` unit.
- Booleans: `--require-tls`, or `APPROVAL_REQUIRE_TLS=true`.
- List flags take comma-separated values, on the command line and in the
  environment: `APPROVAL_OIDC_AUTO_APPROVE=groups=approvers,hd=example.com`.

## Flags

### Listeners and URLs

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--listen` | `APPROVAL_LISTEN` | host:port | `127.0.0.1:8080` | UI, API, `/healthz`, `/readyz`. Plain HTTP: terminate TLS in a proxy |
| `--metrics-listen` | `APPROVAL_METRICS_LISTEN` | host:port | off | Separate listener serving only `GET /metrics`, unauthenticated. Keep it private. See [observability.md](observability.md) |
| `--public-url` | `APPROVAL_PUBLIC_URL` | URL | `http://<bound listen address>` | Base of every link (`/r/{id}`, verification, unsubscribe) and of the OIDC redirect URI `{public-url}/auth/callback`. A trailing `/` is dropped. `https://` makes cookies `Secure` and `__Host-` prefixed |
| `--require-tls` | `APPROVAL_REQUIRE_TLS` | bool | false | Refuse to start unless the public URL starts with `https://` |
| `--trust-proxy` | `APPROVAL_TRUST_PROXY` | bool | false | Behind exactly one reverse proxy: take the client address from the last `X-Forwarded-For` entry. See [below](#reverse-proxies-and---trust-proxy) |
| `--data` | `APPROVAL_DATA` | path | `./data` | Data directory; see [below](#data-directory-and-backup) |

Set `--public-url` whenever `--listen` is not the address users reach:
with `--listen 0.0.0.0:8080` the default becomes `http://0.0.0.0:8080`.

### Lifecycle and retention

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--vote-max-auth-age` | `APPROVAL_VOTE_MAX_AUTH_AGE` | duration | `12h` | Oldest sign-in a human may vote under. `0` disables the server-wide limit (per-request `fresh_auth` still applies). See [concepts.md](concepts.md#step-up-authentication) |
| `--session-ttl` | `APPROVAL_SESSION_TTL` | duration | `12h` | Browser session lifetime |
| `--pending-actor-ttl` | `APPROVAL_PENDING_ACTOR_TTL` | duration | `336h` | Delete actors still pending after this long (only those with no seat and no client) |
| `--auto-close-after` | `APPROVAL_AUTO_CLOSE_AFTER` | duration | `720h` | Close resolved requests this long after their last result revision |
| `--resolved-retention` | `APPROVAL_RESOLVED_RETENTION` | duration | `8760h` | Delete finished requests' justification, question, context, vote notes and evidence tokens after this long. Results, scope, votes and the audit log stay |

A zero or negative value for the last three falls back to the built-in
default (`336h`, `720h`, `8760h`); they cannot be disabled.

### Workflow grants

See [workflows.md](workflows.md).

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--grant-retry-limit` | `APPROVAL_GRANT_RETRY_LIMIT` | duration | `15m` | Grant and update tasks give up after this long; the grant becomes `failed` |
| `--revoke-alert-after` | `APPROVAL_REVOKE_ALERT_AFTER` | duration | `5m` | A revoke not done after this long is marked `revoke_failed` (alerts); it keeps retrying |

### Sign-in (OIDC)

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--oidc-issuer` | `APPROVAL_OIDC_ISSUER` | URL | off | Issuer URL. Without it web sign-in and `approval login` are disabled (API tokens still work) |
| `--oidc-client-id` | `APPROVAL_OIDC_CLIENT_ID` | string | | Client id registered at the IdP; also the expected ID token audience |
| `--oidc-client-secret-file` | `APPROVAL_OIDC_CLIENT_SECRET_FILE` | path | | File holding the client secret; leading and trailing whitespace trimmed |
| `--oidc-auto-approve` | `APPROVAL_OIDC_AUTO_APPROVE` | list | | `claim=value` rules. A new human whose ID token matches any rule starts `active` instead of `pending`. Matches a string claim equal to `value`, a boolean claim whose `true`/`false` equals `value`, or an array claim containing `value` |
| `--oidc-acr-values` | `APPROVAL_OIDC_ACR_VALUES` | string | | `acr_values` sent on step-up and verified-approval sign-ins. The returned `acr` is not checked |
| `--bootstrap-admin` | `APPROVAL_BOOTSTRAP_ADMIN` | string | | `sub` or verified email of the first admin. See [below](#bootstrap-admin) |

### Secrets

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--secret-key-file` | `APPROVAL_SECRET_KEY_FILE` | path | off | 32-byte key. Seals callback secrets, webhook secrets and grant artifacts (AES-256-GCM) and signs unsubscribe links. Format: [below](#secret-file-formats) |

Without a secret key the server starts with a warning and:

- setting a callback allowlist fails (`422 no-secret-key`), so requests cannot
  carry callbacks;
- adding a webhook channel fails;
- emails carry no `List-Unsubscribe` link;
- a workflow grant that returns an artifact (e.g. an SSH certificate) fails.

### Email

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--smtp-url` | `APPROVAL_SMTP_URL` | URL | off | SMTP server. Forms: [below](#smtp-url-forms) |
| `--smtp-from` | `APPROVAL_SMTP_FROM` | address | | Envelope and header sender. Required with `--smtp-url` (startup error otherwise) |

Without `--smtp-url`, email channels can still be added but every delivery to
them fails permanently (`email is not configured`).

### Signal

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--signal-rpc` | `APPROVAL_SIGNAL_RPC` | URL | off | signal-cli JSON-RPC HTTP endpoint, e.g. `http://signal-cli:3000/api/v1/rpc` |
| `--signal-account` | `APPROVAL_SIGNAL_ACCOUNT` | E.164 | | Sending account number |

Without `--signal-rpc`, deliveries to Signal channels fail permanently.

### Outbound callbacks and webhooks

Callbacks and webhooks are https-only, follow no redirects, use no proxy, and
refuse non-public addresses at connect time (after DNS). These flags open
ranges for internal receivers. See [notifications.md](notifications.md) and
[security.md](security.md).

| Flag | Env | Type | Default | Meaning |
|---|---|---|---|---|
| `--egress-allow-cidr` | `APPROVAL_EGRESS_ALLOW_CIDR` | list of CIDRs | | Non-public ranges callbacks and webhooks may reach. An unparsable entry stops startup |
| `--allow-private-callbacks` | `APPROVAL_ALLOW_PRIVATE_CALLBACKS` | bool | false | Shorthand for `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7` |

Link-local (`169.254.0.0/16`, `fe80::/10`) and cloud metadata addresses
(`fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`) are never reachable,
whatever is allowed. Loopback is reachable only if listed explicitly (e.g.
`127.0.0.1/32`).

## Fixed limits and timers

Not configurable.

| What | Value |
|---|---|
| Request creation | Per client (or requester): burst 120, refill 1/s |
| Agent votes | Per agent: burst 60, refill 1/s |
| Agent (`POST /agents`) and executor registration | Per source address: burst 5, refill 1/min |
| Web sign-in and CLI token redemption | Per source address: burst 20, refill 1 per 6s |
| Rate-limit address key | IPv4 address; IPv6 `/64` |
| Long-poll wait | Capped at 60s |
| JSON body | 64 KiB |
| HTTP | Read header 10s, read 1m, idle 2m, header 64 KiB; no write timeout (long polls) |
| Shutdown | SIGINT/SIGTERM: stop accepting, drain up to 65s; a second signal exits at once |
| Expiry and lapse | Checked every 1s |
| Grant timers | Every 30s |
| Maintenance (auto-close, retention, outbox prune after 7 days, session purge, pending-actor prune) | Hourly, first run one hour after start |
| OIDC discovery health | Re-checked at most every 5 minutes |

## Secret file formats

### `--secret-key-file`

The file must decode to exactly 32 bytes. It is read as follows:

1. If the file is **exactly 32 bytes**, those bytes are the key, used as-is
   (no trimming).
2. Otherwise surrounding whitespace is trimmed and the text is decoded as
   **64 hex characters**, or as **base64** (43 characters unpadded or 44
   padded; standard or URL alphabet).
3. Anything else is a startup error: `secret key file must hold 32 bytes (raw,
   hex or base64)`.

A raw key with a trailing newline is 33 bytes and is rejected: a 32-character
text key plus newline is neither hex nor base64 of 32 bytes.

Generate one of:

```sh
umask 077
openssl rand -hex 32 > secret.key              # 64 hex + newline: accepted
openssl rand -base64 32 > secret.key           # 44 base64 + newline: accepted
head -c 32 /dev/urandom > secret.key           # 32 raw bytes: accepted
```

Keep the key with the database backup. Losing or changing it makes sealed
callback secrets, webhook secrets and stored grant artifacts unreadable, and
invalidates unsubscribe links: owners must re-issue callback secrets
(`approval callbacks <client> --rotate`) and webhook channels must be re-added.

### `--oidc-client-secret-file`

The whole file, with leading and trailing whitespace trimmed, is the client
secret.

## OIDC identity provider setup

Register the server at the IdP as an OpenID Connect **confidential client**
using the authorization code flow:

| Setting | Value |
|---|---|
| Redirect URI | `{public-url}/auth/callback`, exactly (e.g. `https://approvals.example/auth/callback`) |
| Grant type | Authorization code |
| PKCE | S256 (the server always sends a challenge) |
| Scopes | `openid email profile` |
| Client authentication | Client secret (put it in `--oidc-client-secret-file`) |
| ID token claims used | `sub`, `email`, `email_verified`, `name`, `preferred_username`, `auth_time`, plus any claims used by `--oidc-auto-approve` and standing-request `requesters.claims` |

If no secret file is given the server sends an empty client secret. Public
(secret-less) clients are untested; register a confidential one.

Requirements:

- **One issuer URL for browser and server.** The server fetches discovery and
  keys from `--oidc-issuer` and validates the ID token's `iss` against it
  exactly; the browser is sent to the authorization endpoint from that same
  discovery document. The issuer must therefore be reachable from the server
  and from users' browsers under the same URL.
- **Reachable at startup.** Discovery runs when the server starts; if it fails,
  the server exits. Afterwards IdP reachability is reported by the
  `approval_oidc_discovery_up` metric, not by `/readyz`.
- **`auth_time` in ID tokens.** Votes are checked against the sign-in time
  from `auth_time` (not `iat`). If the IdP omits it, every human vote fails
  step-up and step-up sign-ins are refused, unless `--vote-max-auth-age 0` and
  no request uses `fresh_auth`.
- **`max_age` honoured.** Step-up sends `max_age=<seconds>`; verified approvals
  send `max_age=0` and `prompt=login`. The server re-checks `auth_time` on
  return (2 minutes clock skew allowed) and refuses a sign-in that is too old.
- **`email_verified`.** Accepted as a boolean or the string `"true"`. Used for
  bootstrap matching and email channel auto-verification only.

Identity is `(iss, sub)`; email and name are display only. The ID token is
validated for signature, issuer, audience (`--oidc-client-id`), expiry and
nonce; the flow uses `state`, a nonce, and a browser-binding cookie.

Example with the dev stack's Dex (`deploy/dex/config.yaml`):

```yaml
staticClients:
  - id: approval
    name: Approval service
    secretEnv: DEX_APPROVAL_CLIENT_SECRET
    redirectURIs:
      - http://localhost:8080/auth/callback
```

## Bootstrap admin

`--bootstrap-admin` names the identity that becomes admin while the database
has no admin:

- It matches the ID token's `sub` exactly, or its `email` (case-insensitive)
  **only when** `email_verified` is true.
- At any sign-in of the matching identity, if no human holds `admin`, the
  actor is made `active` (if pending) and granted `admin`. Once an admin
  exists the flag has no effect, and an existing admin's state is never
  changed by it.
- If every admin is later removed, the bootstrap identity regains `admin` at
  its next sign-in.

Prefer `sub` when the IdP lets users edit their own email. Without OIDC, make
the first admin offline:

```sh
approval admin create-human --name alice --email alice@example.com
approval admin grant --name alice --role admin
approval admin issue-token --actor alice
```

## Reverse proxies and --trust-proxy

The server speaks plain HTTP; put TLS in a reverse proxy and set
`--public-url https://...` (and `--require-tls`).

- `--trust-proxy` affects only the address used as the rate-limit key (agent
  and executor registration, web sign-in, CLI token redemption). With it, the
  server uses the **rightmost** `X-Forwarded-For` entry: the one the proxy
  appended. Entries to its left are client-supplied and ignored.
- Set it only with **exactly one** proxy that appends `X-Forwarded-For`. With
  two proxies the rightmost entry is the outer proxy's address and every
  client shares one bucket. Without a proxy, setting it lets clients choose
  their own rate-limit key.
- Without `--trust-proxy` behind a proxy, every client shares the proxy's
  bucket (e.g. 20 sign-ins, then one per 6s, for everyone).
- Cookie security and links come from `--public-url`; `X-Forwarded-Proto` and
  `X-Forwarded-Host` are not used.
- Cross-origin protection on the web UI checks `Sec-Fetch-Site`, falling back
  to comparing `Origin` with `Host`; pass the original `Host` through.
- Long polls hold a response open up to 60s; set the proxy's read/response
  timeout above that (e.g. 90s).
- Proxy only the main listener. Keep `--metrics-listen` off the proxy.

Example (Caddy):

```
approvals.example {
    reverse_proxy 127.0.0.1:8080 {
        transport http {
            response_header_timeout 90s
        }
    }
}
```

## Data directory and backup

`--data` holds the SQLite database:

| Path | Mode | Content |
|---|---|---|
| `<data>/` | 0700 (created if missing) | |
| `<data>/approval.db` | 0600 | Everything: actors, token hashes, requests, votes, audit, outbox, sealed secrets |
| `<data>/approval.db-wal`, `-shm` | 0600 | SQLite write-ahead log |

- Migrations run automatically at startup.
- `approval admin ...` opens the same file directly and may run while the
  server is up. Access to the data directory is full control of the service.
- The container image runs as uid 1000; the data volume must be writable by
  it.

**Back up the database and the secret key together.** The key alone is
useless; the database without its key loses callback and webhook secrets and
grant artifacts.

Backup, online (SQLite's backup API; the `sqlite3` tool is not in the image,
run it on the host against the volume):

```sh
sqlite3 /var/lib/approval/approval.db ".backup '/backups/approval-$(date +%F).db'"
cp /etc/approval/secret.key /backups/
```

Or stop the server and copy `approval.db` together with any `-wal`/`-shm`
files. Restore by placing `approval.db` in an empty data directory and
starting the server with the same `--secret-key-file`.

## SMTP URL forms

| URL | Transport |
|---|---|
| `smtps://user:pass@host:465` | Implicit TLS (TLS 1.2+). Port defaults to 465 |
| `smtp://user:pass@host:587` | STARTTLS, required. Port defaults to 587. If the server does not offer STARTTLS, delivery fails |
| `smtp://host:25?insecure=1` | STARTTLS if offered, else plaintext. For a local relay or a test sink only |

- Credentials are optional; when present they are sent with `AUTH PLAIN`. Go's
  PLAIN client refuses to send them over an unencrypted connection except to
  `localhost`.
- Percent-encode special characters in the user and password
  (`@` → `%40`, `:` → `%3A`).
- The URL holds the password: prefer the environment variable to the flag, so
  it does not show in the process list.
- Each message has `From:` `--smtp-from`, `X-Approval-Event-Id`,
  `Auto-Submitted: auto-generated`, and, with a secret key, one-click
  `List-Unsubscribe`.

## Signal setup

The server sends through signal-cli's JSON-RPC HTTP daemon (send only; replies
are not read):

```sh
signal-cli -a +15550000000 daemon --http 0.0.0.0:3000
```

```sh
export APPROVAL_SIGNAL_RPC=http://signal-cli:3000/api/v1/rpc
export APPROVAL_SIGNAL_ACCOUNT=+15550000000
```

- Each message is a JSON-RPC `send` with `account` = `--signal-account`,
  `recipient` = the channel's number and `message` = the text; 30s timeout.
- The account must already be registered or linked in signal-cli. The dev
  stack's steps are in `deploy/README.md`.
- `--signal-account` is not checked at startup; if it is wrong, deliveries
  fail with signal-cli's error.
- The Signal endpoint is the operator's, so it is not subject to the egress
  guard; keep it on a private network.

## Health endpoints

On the main listener, unauthenticated:

| Path | Meaning |
|---|---|
| `GET /healthz` | Process is up: `ok` |
| `GET /readyz` | Database is writable: `ready`, else `503` |

`/readyz` ignores the IdP and notification delivery on purpose, so an outage
there never takes executor endpoints (and revokes) out of rotation. Watch
`approval_oidc_discovery_up` and the outbox metrics instead; see
[observability.md](observability.md).
