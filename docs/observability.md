# Observability

What the server tells you about itself: a JSON log stream, Prometheus metrics
on a separate listener, health endpoints, and a set of alert rules in
[`deploy/alerts.yml`](../deploy/alerts.yml). Votes, results, sign-ins and actor
changes are also recorded in the **audit log** in the database, which is the
authoritative history; the process log is for operating the service.

## Contents

- [Logs](#logs)
- [Metrics](#metrics)
- [Health and readiness](#health-and-readiness)
- [Alerts](#alerts)
- [Workflow and executor signals](#workflow-and-executor-signals)

## Logs

zerolog JSON lines on stderr whenever stderr is not a terminal (or with
`--output-format jsonl`). Every line has `time`, `level` and `message`; most
have an `event` field naming what happened, plus event-specific fields.

| Event | Level | Meaning |
|---|---|---|
| `http` (message) | debug | One access line per request: `method`, `path`, `status`, `dur`. Needs `--debug` |
| `auth.login` | info | A human signed in: `actor_id`, `state`, `auth_time`, `evidence` |
| `auth.step_up` | info | The same, for a step-up or verified-approval sign-in |
| `auth.denied` | info | The access line of a 401 or 403 |
| `request.created`, `request.routed` | info | A request was filed and its seats assigned |
| `request.vote`, `request.result` | info | A vote was cast; the result changed |
| `request.escalated`, `request.lapsed` | info | A seat was handed back; an approval reached `valid_until` |
| `delegation.changed`, `actor.state` | info | Delegations and actor lifecycle |
| `notify.sent`, `notify.retry`, `notify.failed` | info / warn | Outbox delivery to a channel: `outbox_id`, `channel`, `target`, `attempts` |
| `callback.sent` | info | Outbox delivery to a client callback |
| `grant.*` | various | Workflow grants, see [workflows.md](workflows.md#metrics-and-alerts) |

Logs never contain tokens, OIDC codes, justifications, questions, context,
scope values, notes or channel addresses. Ids (request, actor, outbox) are
ordinary fields; if you ship logs to a store with indexed stream labels, don't
make them labels.

With the dev stack, logs go through Vector to VictoriaLogs, where `message` is
stored as `_msg`. Query by event: `event:notify.failed`,
`event:request.result | sort by (_time)`. See
[deploy/README.md](../deploy/README.md#logs).

## Metrics

Served on `--metrics-listen` (off by default) at `GET /metrics`, never on the
main listener. Keep it private: it is unauthenticated.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `approval_requests_created_total` | counter | `kind` | Requests filed |
| `approval_votes_total` | counter | `choice`, `voter_kind`, `narrowed` | Votes cast |
| `approval_results_total` | counter | `status`, `reason` | Results reached, e.g. `approved`/`quorum`, `rejected`/`veto` |
| `approval_time_to_result_seconds` | histogram | | Filing to first result |
| `approval_granted_duration_seconds` | histogram | | Longest time each approving vote could grant: its duration, or the time to its until if that is shorter |
| `approval_lapse_lag_seconds` | histogram | | `valid_until` to lapse processed |
| `approval_step_up_total` | counter | `result` (`required`, `ok`, `stale`, `evidence`) | Step-up sign-ins; `evidence` is a vote sent for a verified approval |
| `approval_notifications_total` | counter | `channel`, `result` (`ok`, `retry`, `failed`) | Notification attempts |
| `approval_callbacks_total` | counter | `result` | Callback attempts |
| `approval_requests_pending` | gauge | `priority` | Requests waiting for a result |
| `approval_requests_oldest_pending_seconds` | gauge | | Age of the oldest |
| `approval_requests_open` | gauge | | Resolved, not yet closed |
| `approval_actors` | gauge | `kind`, `state` | Actors by kind and state |
| `approval_outbox_pending` | gauge | | Outbox rows awaiting delivery |
| `approval_outbox_failed` | gauge | | Rows that gave up (from the DB; survives restarts) |
| `approval_outbox_overdue_seconds` | gauge | | How far past due the most overdue row is |
| `approval_oidc_discovery_up` | gauge | | 1 while the IdP's discovery document can be fetched |
| `approval_grants` | gauge | `instance`, `state` | Workflow grants not yet revoked |
| `approval_grants_revoke_failed` | gauge | | Grants whose revoke is failing |
| `approval_grant_tasks_total` | counter | `instance`, `kind`, `result` | Executor task reports |
| `approval_grant_task_latency_seconds` | histogram | `kind` | Task creation to report |
| `approval_executors` | gauge | `state` | Executors by state |
| `approval_executor_last_seen_seconds` | gauge | `executor` | Seconds since an executor last polled |

Plus Go runtime and process metrics. Scrape it as job `approval`, which is what
the alert rules expect.

## Health and readiness

On the main listener:

- `GET /healthz`: the process is up.
- `GET /readyz`: the database is writable.

`/readyz` deliberately ignores the IdP and notification delivery. An IdP outage
must not take the server out of a load balancer's rotation, because executors
need it to keep revoking grants. Watch `approval_oidc_discovery_up` and
`approval_outbox_overdue_seconds` for those instead.

## Alerts

[`deploy/alerts.yml`](../deploy/alerts.yml) holds Prometheus-compatible rules
(vmalert, Prometheus, or a Grafana import):

| Alert | Severity | Fires when |
|---|---|---|
| `ApprovalServerDown` | critical | `up{job="approval"} == 0` for 5m |
| `ApprovalGrantRevokeFailed` | critical | A grant can't be revoked: access is outliving its approval |
| `ApprovalExecutorSilent` | warning | An executor hasn't polled for 5 minutes |
| `ApprovalOutboxFailuresGrowing` | warning | `approval_outbox_failed` rose in the last 30m |
| `ApprovalNotificationsFailing` | warning | Any channel had failed deliveries in 30m |
| `ApprovalNotificationsRetrying` | warning | Sustained retries on a channel |
| `ApprovalCallbacksFailing` | warning | Callback deliveries failing |
| `ApprovalOutboxBacklog` | warning | More than 100 rows pending |
| `ApprovalOutboxStuck` | critical | The most overdue row is more than 15 minutes late |
| `ApprovalIdPUnreachable` | critical | `approval_oidc_discovery_up == 0`: nobody can sign in or vote |
| `ApprovalRequestStale` | warning | A request has waited more than 24h |
| `ApprovalPendingActors` | info | Someone is waiting for an admin to activate them |

Check the file without running a stack:

```sh
docker run --rm -v "$PWD/deploy/alerts.yml:/alerts.yml:ro" \
    victoriametrics/vmalert:v1.156.0 -rule=/alerts.yml -dryRun
```

## Workflow and executor signals

Grants, executor tasks, and the executor's own log lines are covered in
[workflows.md](workflows.md#metrics-and-alerts). The executor exposes no
metrics of its own; the server's `approval_executor_last_seen_seconds` and
`approval_grants_revoke_failed` are how you see it from outside.
