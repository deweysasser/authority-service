# Example deployment

`docker-compose.yml` runs the approval server with a dev IdP, an SMTP sink and
a metrics/logging stack:

| Service | Image | Role |
|---|---|---|
| `approval` | built from `../Dockerfile` (`approval-service:dev`) | UI + API on `127.0.0.1:8080` (published via `dex`); `/metrics` on `:9090`, internal only |
| `dex` | `ghcr.io/dexidp/dex:v2.43.1` | OIDC issuer `http://localhost:5556/dex` (`dex/config.yaml`); static users |
| `mailpit` | `axllent/mailpit:v1.28` | SMTP sink (`mailpit:1025`); UI on `127.0.0.1:8025` |
| `signal-cli` | `registry.gitlab.com/packaging/signal-cli/signal-cli-native:latest` | Profile `signal` only. `daemon --http`, JSON-RPC at `/api/v1/rpc` |
| `victoria-metrics` | `victoriametrics/victoria-metrics:v1.156.0` | Scrapes `dex:9090` (`scrape.yml`); UI on `127.0.0.1:8428` |
| `victoria-logs` | `victoriametrics/victoria-logs:v1.54.0` | Log store; UI on `127.0.0.1:9428` |
| `vector` | `timberio/vector:0.61.0-alpine` | Ships `approval` logs to VictoriaLogs (`vector.yaml`) |
| `vmalert` | `victoriametrics/vmalert:v1.156.0` | Evaluates `alerts.yml`; state on `127.0.0.1:8880` |
| `data-init` | `busybox:1.37` | One-shot: chowns the data volume to uid 1000 |

**This is an example, not a production configuration.** Plain HTTP (so no
`__Host-` cookies), a static-password IdP with in-memory storage, an SMTP sink
with `?insecure=1`, world-readable secret files, no auth on the observability
services, Vector mounts the Docker socket, vmalert sends alerts nowhere.

### Why `approval` shares dex's network namespace

The OIDC issuer URL must be identical for the browser and the server.
`http://localhost:5556/dex` works from the host; `approval` runs with
`network_mode: service:dex`, so `localhost:5556` reaches Dex from inside it
too. Side effects: port 8080 is published on the `dex` service, other
containers reach the server as `dex:8080`/`dex:9090`, and recreating `dex`
requires recreating `approval` (`up -d --force-recreate approval`). To avoid
this, use issuer `http://dex:5556/dex` (in `dex/config.yaml` and
`APPROVAL_OIDC_ISSUER`), add `127.0.0.1 dex` to the host's `/etc/hosts`,
drop `network_mode`, and publish 8080 on `approval`.

## Run it

```sh
(cd deploy/secrets && umask 022 && openssl rand -hex 32 > secret.key && openssl rand -hex 32 > oidc_client_secret)
docker compose -f deploy/docker-compose.yml up -d --build
```

Sign in at <http://localhost:8080> as `admin@example.com` / `password` (admin
via `APPROVAL_BOOTSTRAP_ADMIN`). `alice@example.com` and `bob@example.com`
(same password) start pending. Then:

```sh
C="docker compose -f deploy/docker-compose.yml"
$C exec approval /approval-service admin list-actors
$C exec approval /approval-service admin set-actor --name alice --verb approve
$C exec approval /approval-service admin create-client --owner admin --name demo
```

See the root [README](../README.md) for the ask/vote walkthrough.

Tear down, keeping data: `docker compose -f deploy/docker-compose.yml down`.
Remove data too: add `-v`.

## Signal (optional)

signal-cli needs a registered or linked account in its volume before the
daemon is useful. Link to an existing phone (prints a `sgnl://` URI; render it
as a QR code and scan it in Signal → Linked devices):

```sh
C="docker compose -f deploy/docker-compose.yml"
$C --profile signal run --rm signal-cli link -n approval-dev
```

Then start with the endpoint and account set:

```sh
export APPROVAL_SIGNAL_RPC=http://signal-cli:3000/api/v1/rpc APPROVAL_SIGNAL_ACCOUNT=+15550000000
$C --profile signal up -d
approval channels add signal +15551234567     # code arrives over Signal
approval channels verify <channel-id> <code>
```

The image's entrypoint and volume ownership are as documented at
<https://packaging.gitlab.io/signal-cli/installation/docker/>; if the daemon
cannot write `/var/lib/signal-cli`, chown the `signal-data` volume to the
image's `signal-cli` user as shown there.

## Logs

The server writes zerolog JSONL (`time`, `level`, `message`, event fields) on
stderr. `vector.yaml` collects containers labelled `approval.logs=true`, adds
`service` (compose service name), and posts to:

```
http://victoria-logs:9428/insert/jsonline?_stream_fields=service,level&_msg_field=message&_time_field=time
```

Query in the VictoriaLogs UI (<http://127.0.0.1:9428/select/vmui/>):

```
message:notify.failed
target:callback | sort by (_time)
```

## Metrics and alerts

VictoriaMetrics scrapes the server every 15 s; query at
<http://127.0.0.1:8428/vmui/>, e.g. `approval_requests_pending` or
`approval_outbox_failed`.

`alerts.yml` defines `ApprovalServerDown`, `ApprovalGrantRevokeFailed`
(spec-only metric, inert until workflows exist), `ApprovalOutboxFailuresGrowing`,
`ApprovalNotificationsFailing`, `ApprovalNotificationsRetrying`,
`ApprovalCallbacksFailing`, `ApprovalOutboxBacklog`, `ApprovalRequestStale` and
`ApprovalPendingActors`. Check without running a stack:

```sh
docker run --rm -v "$PWD/deploy/alerts.yml:/alerts.yml:ro" \
    victoriametrics/vmalert:v1.156.0 -rule=/alerts.yml -dryRun
```

To deliver alerts, replace `-notifier.blackhole` with
`-notifier.url=<alertmanager URL>`.

## Moving toward production

A real IdP; an `https://` `--public-url` behind a TLS-terminating proxy (with
`--trust-proxy` if exactly one proxy); a real SMTP relay with STARTTLS or
`smtps`; secret files readable only by the service uid; metrics listener
private; authenticated access to VictoriaMetrics/Logs; pinned image tags;
backups of the data volume **and** `secret.key` together.
