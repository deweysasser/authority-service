# Documentation

New here? Start with the [quick start](../README.md#quick-start) in the
top-level README: ten minutes with a local stack, playing both the asker and
the approvers.

| Document | Read it to |
|---|---|
| [concepts.md](concepts.md) | Understand the model: actors, requests, results, votes, scope, durations, standing requests, delegation, step-up |
| [cli.md](cli.md) | Look up any command or flag, by role |
| [api.md](api.md) | Integrate over HTTP: auth, errors, long-poll, idempotency, every endpoint, executor API, callback payloads |
| [configuration.md](configuration.md) | Configure the server: every flag and environment variable, OIDC, secrets, proxies, backups |
| [notifications.md](notifications.md) | Set up email, Signal and webhooks; receive and verify callbacks |
| [workflows.md](workflows.md) | Have approvals carried out automatically: SSH certificates, `authorized_keys`, your own commands, verified approvals |
| [deployment.md](deployment.md) | Run it in production, step by step, with a checklist |
| [observability.md](observability.md) | Logs, metrics, health endpoints and alert rules |
| [security.md](security.md) | The threat model and what defends against each threat |

The development stack is described in [deploy/README.md](../deploy/README.md).
`research/` and `superpowers/` hold design notes and plans, not user documentation.
