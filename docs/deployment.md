# Deployment

How to run the server for real, not the quick start's dev stack. It is one
binary (or one container) with one SQLite file. Production also needs four
things around it: an OIDC identity provider, TLS in front, a few secret files,
and backups. This page walks through them in order and links to
[configuration.md](configuration.md) for every flag.

## Contents

- [What you need](#what-you-need)
- [1. The binary or image](#1-the-binary-or-image)
- [2. The identity provider](#2-the-identity-provider)
- [3. Secrets](#3-secrets)
- [4. Run it](#4-run-it)
- [5. TLS and the public URL](#5-tls-and-the-public-url)
- [6. First sign-in](#6-first-sign-in)
- [7. Notifications](#7-notifications)
- [8. Monitoring](#8-monitoring)
- [9. Backups](#9-backups)
- [10. Upgrades](#10-upgrades)
- [Executors](#executors)
- [Checklist](#checklist)

## What you need

| | Why |
|---|---|
| An OIDC IdP that sends `auth_time` | All human sign-in, and the step-up check on votes |
| A TLS-terminating reverse proxy, or a platform that provides one | `__Host-`/`Secure` cookies need an `https://` public URL |
| Persistent storage for one directory | The SQLite database |
| An SMTP relay and/or a signal-cli daemon (optional) | Email and Signal notifications; the web inbox works without them |
| Prometheus-compatible scraping (recommended) | Metrics and the alert rules in `deploy/alerts.yml` |

## 1. The binary or image

CI publishes a distroless image to `ghcr.io/deweysasser/authority-service` on
every push to `main` (tag `main`) and on release tags `v*` (the tag itself and
`latest`; also `stable` unless the tag has a `-` suffix). Its entrypoint is `/authority-service`; it runs as uid 1000.

Pin a release tag or a digest, not `main` or `latest`. This service decides who
gets access to things, so an upgrade should be a decision, not something a
registry push does for you.

To build it yourself: `make` (binary) or `make image` (image).

## 2. The identity provider

Register a **confidential** OIDC client:

- Redirect URI: `{public-url}/auth/callback`, exactly. This is the only one.
  The CLI's `approval login` goes through the server, not the IdP, so it needs
  no extra redirect URI.
- Scopes: `openid email profile`. PKCE S256 is always used.
- The issuer URL must be reachable from the server, and be the same URL the
  browser sees.
- The IdP must put `auth_time` in its ID tokens, or every vote is refused
  under the default step-up window (it fails closed). Check a token from your
  IdP before relying on it: Dex, for one, has the claim only since v2.46. With an IdP that can't, set
  `--vote-max-auth-age 0` and accept that a stolen session can vote.
- `preferred_username` becomes the actor name, if present.

The server fetches the issuer's discovery document at startup and exits if it
can't. Start the IdP first.

Details: [configuration.md](configuration.md#oidc-identity-provider-setup).

## 3. Secrets

| File | Flag | Content |
|---|---|---|
| OIDC client secret | `--oidc-client-secret-file` | The secret; surrounding whitespace is trimmed |
| Sealing key | `--secret-key-file` | 32 random bytes as **64 hex characters** (`openssl rand -hex 32`), 43/44 base64 characters, or exactly 32 raw bytes with no trailing newline |

The sealing key protects callback and webhook signing secrets, unsubscribe
links and workflow artifacts in the database. Without it, callbacks and
webhooks are disabled. Store it in your secret manager and back it up with the
database (section 9).

Make each file readable only by the service's user (0400, or 0440 with a
group). Avoid the raw form: a key written with a trailing newline is 33 bytes
and the server refuses to start.

## 4. Run it

The smallest useful command line:

```sh
authority-service server \
  --data /var/lib/approval \
  --listen 127.0.0.1:8080 \
  --metrics-listen 127.0.0.1:9090 \
  --public-url https://approvals.example.com \
  --trust-proxy \
  --require-tls \
  --oidc-issuer https://id.example.com \
  --oidc-client-id approval \
  --oidc-client-secret-file /etc/approval/oidc_client_secret \
  --secret-key-file /etc/approval/secret.key \
  --bootstrap-admin you@example.com
```

Every flag has an `APPROVAL_*` environment variable. As a container
(Podman/Docker), the same thing:

```sh
docker run -d --name approval --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  -v /var/lib/approval:/data \
  -v /etc/approval:/run/secrets:ro \
  -e APPROVAL_DATA=/data \
  -e APPROVAL_LISTEN=0.0.0.0:8080 \
  -e APPROVAL_METRICS_LISTEN=0.0.0.0:9090 \
  -e APPROVAL_PUBLIC_URL=https://approvals.example.com \
  -e APPROVAL_TRUST_PROXY=true \
  -e APPROVAL_REQUIRE_TLS=true \
  -e APPROVAL_OIDC_ISSUER=https://id.example.com \
  -e APPROVAL_OIDC_CLIENT_ID=approval \
  -e APPROVAL_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret \
  -e APPROVAL_SECRET_KEY_FILE=/run/secrets/secret.key \
  -e APPROVAL_BOOTSTRAP_ADMIN=you@example.com \
  ghcr.io/deweysasser/authority-service:<tag> server
```

The data directory must be writable by the container's user: uid 1000, or
whatever you pass with `--user`. The image works with a read-only root
filesystem and no capabilities.

Run one server per database. Executors may be many; see
[workflows.md](workflows.md#placement).

## 5. TLS and the public URL

Terminate TLS in a reverse proxy and forward to `--listen`.

- `--public-url` is the base of every link in every notification and of the
  OIDC redirect. With `https://` it turns on `__Host-` and `Secure` cookies.
  `--require-tls` refuses to start without it.
- Set `--trust-proxy` only when there is exactly one proxy in front. The client
  IP, used for rate limits, is then the last `X-Forwarded-For` hop.
- Give it its own origin (`https://approvals.example.com/`). Routes are
  mounted at `/` and nothing strips a path prefix, and `__Host-` cookies
  require `Path=/`.

Details: [configuration.md](configuration.md#reverse-proxies-and---trust-proxy).

## 6. First sign-in

`--bootstrap-admin` names the first administrator, either by OIDC `sub`
(exact) or by email. Email only matches when the ID token says
`email_verified: true`, so if your IdP doesn't set that, use the `sub`. It
applies at any sign-in while no admin exists.

Then:

1. Sign in at the public URL. You are admin.
2. Decide how other humans are activated: by hand (the Actors page, or
   `approval admin set-actor --name N --verb approve`), or automatically by a
   claim with `--oidc-auto-approve groups=approvers`.
3. Create clients for the things that will ask:
   `approval admin create-client --owner <human> --name <client>`. In a
   container: `docker exec approval /authority-service admin ...`. Admin
   commands open the database directly.

## 7. Notifications

The web inbox always works. For email set `--smtp-url` and `--smtp-from`; for
Signal, `--signal-rpc` and `--signal-account`. Then each person adds their own
channels. See [notifications.md](notifications.md).

## 8. Monitoring

- Scrape `--metrics-listen` as job `approval`, and load
  [`deploy/alerts.yml`](../deploy/alerts.yml).
- Ship stderr (JSON lines) to your log store.
- Point a liveness probe at `/healthz` and a readiness probe at `/readyz`.

The alerts that matter most: `ApprovalServerDown`, `ApprovalIdPUnreachable`
(nobody can sign in), `ApprovalOutboxStuck` (notifications aren't going out)
and, with workflows, `ApprovalGrantRevokeFailed`. See
[observability.md](observability.md).

## 9. Backups

Back up the database and the sealing key **together**. A database restored
without its key loses every sealed secret.

- Online: SQLite's backup API on the host, e.g.
  `sqlite3 /var/lib/approval/approval.db ".backup '/backups/approval.db'"`.
  The image has no `sqlite3`. A backup tool that copies live SQLite files
  consistently works too.
- Offline: stop the server, copy `approval.db` plus any `-wal` and `-shm`
  files.

Restore: put `approval.db` in an empty data directory and start the server
with the same key. See
[configuration.md](configuration.md#data-directory-and-backup).

## 10. Upgrades

- Migrations run automatically at startup and only go forward.
- There is no downgrade check: an older binary starts against a newer database
  without complaint, and may misbehave. **Take a backup before every
  upgrade**, and roll back by restoring it together with the old version.
- Upgrade the server before the executors. Executors talk to the server's API.
  With verified approvals, upgrade both together: a server and an executor
  that sign different things refuse each other's approvals. See
  [workflows.md](workflows.md#verified-approvals-evidence).

## Executors

Workflows need an executor near each protected resource, holding that
resource's secrets (a CA key, SSH access to hosts). It is the same binary
(`authority-service executor run --config ...`). Placement, state, its own
`max_duration` limit and verified approvals are covered in
[workflows.md](workflows.md).

## Checklist

- [ ] Image pinned to a tag or digest
- [ ] OIDC client: confidential, exact redirect URI, and the IdP sends `auth_time`
- [ ] `--public-url` is `https://`; `--require-tls` set
- [ ] `--trust-proxy` only behind exactly one proxy
- [ ] Secret files owned by the service user, not world-readable; the key in hex or base64
- [ ] `--metrics-listen` on a private address, scraped as `job="approval"`
- [ ] Alert rules loaded
- [ ] Database and sealing key backed up together; a restore tested
- [ ] First admin signed in; an activation policy chosen
