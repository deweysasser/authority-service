# Workflows and executors

A workflow carries out an approval. An admin defines a **workflow instance**
(`approval workflows put`) and binds a **standing request** to it. Requesters
file cases for themselves (`approval request`). When a case is approved, the
server creates a **grant** and queues tasks for it. An **executor**, deployed
near the resource and holding its secrets, leases those tasks, installs the
grant, changes it when the result narrows, and revokes it when the result
ends. The executor also revokes at each grant's deadline on its own clock and
reconciles what is installed against the server's list of live grants.

The CLI is called `approval` throughout (`ln -s authority-service approval`).

## Contents

- [Concepts](#concepts)
- [Grant lifecycle](#grant-lifecycle)
- [Expiry enforcement](#expiry-enforcement)
- [Defining an instance and a standing request](#defining-an-instance-and-a-standing-request)
- [Executors: registration, approval, groups](#executors-registration-approval-groups)
- [Executor configuration](#executor-configuration)
- [Type `ssh-ca`](#type-ssh-ca)
- [Type `ssh-authorized-keys`](#type-ssh-authorized-keys)
- [Type `exec`](#type-exec)
- [Type `onecli`](#type-onecli)
- [Verified approvals (evidence)](#verified-approvals-evidence)
- [Requester flow](#requester-flow)
- [Testing an instance: `executor test`](#testing-an-instance-executor-test)
- [Operations](#operations)
- [Worked example: SSH certificates end to end](#worked-example-ssh-certificates-end-to-end)
- [Executor API](#executor-api)

## Concepts

| Term | Meaning |
|---|---|
| Workflow type | Built-in implementation: `ssh-ca`, `ssh-authorized-keys`, `exec`, `onecli`. |
| Instance | A named, configured use of a type (`prod-ssh`). Defined twice: on the server (type, executor group, limits, capabilities) and on the executor (secrets, hosts, mapping). The names must match. |
| Executor group | Label on an instance. Only executors assigned that group lease its tasks. |
| Executor | `approval executor run`, holding an `apx_` token. Leases tasks, runs them, revokes at deadlines, reconciles. |
| Standing request (workflow-backed) | A standing request with `"workflow": "<instance>"` and a `requesters` list. Only admins create or change one. |
| Case | One filing of the standing request by a requester (`approval request`). The requester never holds a seat: no self-approval. |
| Grant | Execution state of one approved case. One grant per request. |
| Task | One unit of executor work: `grant`, `update` or `revoke`. Tasks of one grant run in order. |
| Installed | Non-secret record an executor returns for a grant (hosts, certificate serial). Sent back with every later task for that grant. |
| Artifact | What the requester receives (an SSH certificate). Stored sealed with the server's `--secret-key-file`. Never a private key. |
| Capabilities | `native_expiry` (the mechanism expires grants itself) and `early_end` (`yes`, `krl`, `no`): whether a grant can be taken back before it expires. Shown on the request page. |

Built-in capabilities on the server:

| Type | `native_expiry` | `early_end` |
|---|---|---|
| `ssh-authorized-keys` | true | `yes` |
| `ssh-ca` | true | `no`; `krl` with `workflows put --krl` |
| `exec` | false | `yes`; declared with `--native-expiry` / `--early-end` |
| `onecli` | false | `yes` |

The server's capabilities are declarations. They are not read from the
executor. Keep `--krl` in step with the executor's `krl` section, and the
`exec` flags with the executor's `native_expiry` / `early_end`. An
`ssh-authorized-keys` instance with `native_expiry: false` on the executor
still shows native expiry on the server.

## Grant lifecycle

### States

| State | Meaning |
|---|---|
| `provisioning` | Approved; a `grant` task is queued or running. |
| `active` | Installed. `active_since` set; artifact available. |
| `updating` | The result changed while active; an `update` task is queued or running. |
| `revoking` | The result ended; a `revoke` task is queued or running. |
| `revoked` | Removed. Final. `installed` and the artifact are cleared. |
| `failed` | A `grant` or `update` gave up. A cleanup `revoke` is queued if any executor touched the grant. |
| `revoke_failed` | A revoke is still not done after `--revoke-alert-after`, or failed permanently. Still retried. Alarms. |

### Transitions

| Event | Effect |
|---|---|
| Result becomes `approved` (first time) | Grant created `provisioning`; `grant` task queued. |
| Result revised (narrowed scope, shorter duration, a vote changed) while `active`/`updating` | `updating`; `update` task queued (supersedes a queued, not-yet-leased one). |
| Result revised while `provisioning` | A queued `grant` task reads the current result when leased. If one is already leased, an `update` follows it. |
| New approval revision while `failed` | `provisioning`; new `grant` task. |
| Result `rejected` or `lapsed` (expiry, `approval done`, `approval end`) | `revoking`; `revoke` task queued. If no task was ever attempted and nothing is installed: straight to `revoked`. |
| Revoke completes, result no longer live | `revoked`. A request whose result was `approved` or `rejected` is closed ("grant revoked"). |
| Revoke completes, result still approved | Cleanup after a failure: stays `failed` (retry offered). Otherwise re-provisioned with a new `grant` task. |
| `approval retry-grant <id>` | Only from `failed`, only while the result is approved and unexpired. `provisioning`; new `grant` task. Requester or admin. |

A queued revoke is never superseded by a grant or update. A grant or update
task leased after the result moved on is dropped (superseded); the revoke
follows.

### Retries and give-up

Task failures are reported by the executor as retryable or permanent.

| Task | Retryable failure | Permanent failure |
|---|---|---|
| `grant`, `update` | Re-queued with backoff (10s, doubling, capped at 5m). After `--grant-retry-limit` (default `15m`) since the task was created: the grant fails. | The grant fails at once. |
| `revoke` | Re-queued with backoff. Never gives up. After `--revoke-alert-after` (default `5m`): `revoke_failed`. | Re-queued with backoff; `revoke_failed` at once. |

`--grant-retry-limit` and `--revoke-alert-after` are `approval server` flags
(`APPROVAL_GRANT_RETRY_LIMIT`, `APPROVAL_REVOKE_ALERT_AFTER`).

The server also checks every 30 seconds:

- A `grant`/`update` task no executor finished within the retry limit (never
  leased, or its executor keeps dying) fails the grant: "no executor completed
  the task within the retry limit".
- A revoke queued or leased longer than `--revoke-alert-after` makes the grant
  `revoke_failed`, even if no executor ever reported a failure.

Failing closed: when a grant fails, whatever a partial grant or an earlier,
wider scope installed is taken back by a cleanup revoke; the grant stays
`failed`.

### Leases

An executor leases one task at a time (`POST /executor/{id}/tasks`, long-poll
up to 30s). A lease lasts 2 minutes; the executor heartbeats every 30
seconds. A lease that expires is given to the next executor that asks. Result
and failure reports are fenced: a report on a lost lease gets `410
lease-gone` and is discarded. An executor that loses its lease mid-task
abandons it; the new holder runs the task again (types are idempotent), and
reconcile and the local deadline take back anything stray.

### Orphans and reconcile

Every `reconcile_interval` (default 5m) the executor, per instance:

1. Lists the instance's grants from the server (`GET /executor/{id}/grants`,
   every page). Grants in `provisioning`, `active` or `updating` with
   `valid_until` in the future count as active. `failed`, `revoking` and
   expired grants do not.
2. Adds grants it recorded locally while the list was fetched.
3. Calls the type's `Reconcile` with the active set. The type removes what it
   installed for any other grant id and returns those ids.
4. Forgets the local records of what was removed. Logs
   `event=grant.reconcile` with the removed ids at `warn`. If any host failed,
   this step is skipped: what was removed on the others stays removed, but only
   a generic `reconcile` warning is logged.

If the server can't be asked, nothing is removed. What counts as "installed"
per type:

| Type | Reconcile scope |
|---|---|
| `ssh-authorized-keys` (file) | Every configured host × account file. Lines tagged `approval:<id>` for an inactive id are removed. Untagged lines are never touched. Unreachable hosts are skipped and reported. |
| `ssh-authorized-keys` (command) | The executor's key store. |
| `ssh-ca` | The ledger of issued certificates. Unexpired entries of inactive grants are revoked through the KRL; without a KRL they are kept until they expire and not reported. Expired entries are pruned. |
| `exec` | The `reconcile` command, if configured. Otherwise nothing. |
| `onecli` | Every allow-listed service on every mapped session not covered by an active grant, including ones attached by hand. |

## Expiry enforcement

Every grant has a `valid_until`. The clock starts when the request is approved,
not when the executor installs the grant. Three layers enforce it.

1. **Native.** The mechanism expires the grant itself:
   `expiry-time="…"` on authorized_keys lines, `valid_before` on
   certificates. `exec` and `onecli` have none unless declared.
2. **Executor deadline.** Before a grant or update runs, the executor writes
   the grant id, instance and `valid_until` to `<state>/state.json`. A loop
   checks it every second and revokes due grants itself, without the server
   (logged `event=grant.deadline`). Failing deadline revokes back off from 5s,
   doubling, to 5m. A grant that fails halfway (one host done, the next
   unreachable) is still revoked at its deadline.
3. **Server.** The server's timer lapses results at `valid_until` (checked
   every second) and queues the revoke; the executor's reconcile removes
   anything installed without a live grant; the 30-second grant timer raises
   `revoke_failed` for revokes that don't finish.

Revoking never gives up. A grant that can't be revoked raises
`approval_grants_revoke_failed` and the `ApprovalGrantRevokeFailed` alert.

## Defining an instance and a standing request

### `approval workflows put`

Admin only. Creates or **replaces** an instance: omitted flags reset (dropping
`--krl` sets early end back to `no`; dropping `--evidence` turns verified
approvals off).

```sh
approval workflows put <name> --type TYPE --group GROUP [--max-duration D]
    [--krl] [--native-expiry] [--early-end yes|krl|no] [--evidence]
```

| Flag | Meaning |
|---|---|
| `<name>` | Instance name. Must match the key under `instances:` in the executor config. `^[a-z][a-z0-9._-]{0,63}$`. |
| `--type` | `ssh-authorized-keys`, `ssh-ca`, `onecli` or `exec`. |
| `--group` | Executor group that runs it. Same name rules. |
| `--max-duration` | Longest duration a bound standing request may ask for. The executor's own `max_duration` is the hard limit. |
| `--krl` | `ssh-ca`: early end through a KRL (`early_end: krl`). |
| `--native-expiry` | `exec` only: declare native expiry. |
| `--early-end` | `exec` only: `yes` (default when `--native-expiry` is set alone), `krl`, `no`. |
| `--evidence` | Verified approvals. See [Verified approvals](#verified-approvals-evidence). |

`approval workflows` (or `workflows list [--json]`) lists instances; any
human, agent or client may list them.

### Workflow-backed standing request

`approval standing create file.json`, as an admin who owns the client. Fields
beyond an ordinary standing request:

| Field | Meaning |
|---|---|
| `workflow` | Instance name. |
| `requesters` | Who may file cases: `{"humans": [...], "agents": [...], "claims": {...}}`. `"*"` means any active human (or agent). `claims` matches a human's stored OIDC claims, e.g. `{"groups": ["oncall"]}` (any listed value). Without `requesters`, nobody can file. |

The server checks the binding:

| Instance type | Required scope fields |
|---|---|
| `ssh-ca` | `public_key` (`text`), `account` (`level`) |
| `ssh-authorized-keys` | `public_key` (`text`), `account` (`level`), `hosts` (`set`) |
| `exec`, `onecli` | none (`onecli` reads a `set` field `secrets`) |

- If the instance has no native expiry or has `--max-duration`, the standing
  request needs `"duration": {"requested": D, "required": true}`.
- `duration.requested` must not exceed `--max-duration`.
- `public_key` is read-only and filled from the requester's key at filing.
  Leave its `requested` as `""`.
- The panel holds humans: the owner, or humans who accepted the client
  (`approval admin accept-client`). The requester's own seat is dropped from
  their case; the remaining seats must still cover the quorum.

Scope fields the built-in types read:

| Field | Type | Read by |
|---|---|---|
| `account` | `level` | `ssh-ca` (principal set), `ssh-authorized-keys` (target account). Values least to most privileged. If absent and the executor has one account, that one is used. |
| `hosts` | `set` | `ssh-authorized-keys`. Item keys are the executor's host names. |
| `public_key` | `text` | `ssh-ca`, `ssh-authorized-keys`. |
| `pty` | `flag` | `ssh-ca` (`permit-pty`), `ssh-authorized-keys` (`pty`). |
| `port_forwarding` | `flag` | `ssh-ca` (`permit-port-forwarding`), `ssh-authorized-keys` (`port-forwarding`). |
| `agent_forwarding` | `flag` | `ssh-ca` (`permit-agent-forwarding`). |
| `secrets` | `set` | `onecli`. |

`exec` commands receive the whole granted scope.

## Executors: registration, approval, groups

```sh
# On the executor host: prints the apx_ token on stdout, once.
(umask 077; approval executor register --server https://approvals.example --name zone-a \
    --description "prod CA" > /etc/approval/executor.token)

# Admin:
approval executors                              # list: name, state, groups, version, last seen
approval executors approve zone-a --group prod  # pending -> active, with groups
approval executors groups zone-a --group prod,staging   # replace groups
approval executors suspend zone-a               # active -> suspended; its leases are released
approval executors resume zone-a                # suspended -> active
approval executors reject zone-a                # pending -> rejected
```

- Registration needs no token. It is rate-limited per address; at most 20
  executors may be pending at once. Names are unique.
- `<executor>` is the name or id. `--group` takes a comma list or repeats;
  at most 20 groups.
- An executor leases tasks only for instances that are both in its config and
  in one of its groups. With no groups it leases nothing.
- `executor run` may start before approval. Until the executor is active,
  claims fail ("an admin must approve it") and are retried with backoff (1s
  doubling to 1m). Deadline revokes run regardless.
- A suspended executor leases nothing and its reconcile removes nothing (the
  server refuses it). Its deadline loop keeps revoking. Released leases go to
  another executor in the group.
- `approval_executor_last_seen_seconds{executor}` is updated on every claim.

## Executor configuration

```sh
approval executor run --config executor.yaml [--state /var/lib/approval-executor] \
    [--server URL] [--token apx_...]
```

| Flag | Env | Default | |
|---|---|---|---|
| `--config` | | (required) | YAML config. |
| `--state` | | `/var/lib/approval-executor` | State directory. Created `0700`. |
| `--server` | `APPROVAL_SERVER` | config `server` | Overrides the config. |
| `--token` | `APPROVAL_TOKEN` | contents of config `token_file` | `apx_` token. |

`approval executor --config …` also works: `run` is the default subcommand.
The executor stops on SIGINT/SIGTERM.

The YAML is decoded strictly at the top level, per instance and in
`evidence`: an unknown key is an error. Keys inside an instance's `config`
section are **not** checked: a misspelt type key is silently ignored.
Durations are Go durations (`90s`, `5m`, `8h`).

### Top level

| Key | Type | Default | |
|---|---|---|---|
| `server` | string | — | Server base URL. Required unless `--server`. |
| `token_file` | path | — | File holding the `apx_` token; whitespace trimmed. Required unless `--token`. |
| `reconcile_interval` | duration | `5m` | Reconcile period. |
| `instances` | map name → instance | — | At least one. |

### Instance

| Key | Type | Default | |
|---|---|---|---|
| `type` | string | — | Required. `ssh-ca`, `ssh-authorized-keys`, `exec`, `onecli`. Must equal the server's type for the instance, or every task fails permanently. |
| `max_duration` | duration | — | Required, > 0. Hard local limit: a grant or update whose `valid_until` is more than `max_duration` + 1m away is refused permanently, whatever the server says. |
| `config` | map | — | Type-specific; see each type. |
| `evidence` | map | — | Optional. See [Verified approvals](#verified-approvals-evidence). |

Before any grant or update, the executor also refuses (permanently) a task
with no `valid_until` or one already past, and a task for an instance it
doesn't configure.

### State directory

| Path | Contents |
|---|---|
| `state.json` | Every grant this executor installed: instance, request id, `valid_until`, installed record. Drives deadline revokes. |
| `instances/<name>/` | Per-instance private state (`0700`). |
| `instances/<ssh-ca>/serial` | Last issued serial (file backend). |
| `instances/<ssh-ca>/issued.json` | Ledger: grant id, serial, `valid_before` of every live certificate. |
| `instances/<ssh-ca>/revoked.json` | Serials currently in the KRL. |
| `instances/<ssh-ca>/ca.pub`, `krl.spec`, `.lock` | KRL generation inputs; serial lock. |
| `instances/<ssh-authorized-keys>/keys.json` | Command mode key store. |
| `instances/<onecli>/` | Ledger of grant id → session and services. |

Writes are atomic (temp file, fsync, rename).

## Type `ssh-ca`

Signs the requester's public key into a short-lived OpenSSH **user
certificate**. The certificate is the artifact; `approval request` writes it
next to the key and loads both into `ssh-agent`.

### Config

| Key | Type | Default | |
|---|---|---|---|
| `backend` | string | `file` | `file`, `vault` or `step-ca`. |
| `ca_key` | path | — | `file` only, required: unencrypted OpenSSH private key. Refused if group- or world-accessible (use `0400`/`0600`). |
| `ca_public_key` | path | — | CA public key. Required with `krl` on an external backend. With `file`, must match `ca_key`. Every certificate's signer is checked against it. |
| `vault` | map | — | `backend: vault` only. |
| `step_ca` | map | — | `backend: step-ca` only. |
| `principals` | map level → list | — | Required. Account level (the `account` scope value) → certificate principals. `"{user}"` is the requester's name. Literal principals: `^[A-Za-z0-9_.@-]{1,64}$`. |
| `user_pattern` | regexp | — | Required if any level uses `{user}`. Anchored (`^(?:…)$`). The requester name must match it. |
| `reserved` | list | `[]` | More names `{user}` may never become. |
| `force_command` | string | — | `force-command` critical option. |
| `source_address` | string | — | `source-address` critical option: comma list of CIDRs/addresses, **no spaces**. |
| `krl` | map | — | Enables early end. See below. |
| `ssh_keygen` | string | `ssh-keygen` | Binary used to build the KRL. |
| `timeout` | duration string | `60s` | For `ssh-keygen`, `krl.publish` and backend HTTP calls. |

`krl`:

| Key | Type | Default | |
|---|---|---|---|
| `path` | path | — | Required. Where the KRL is written (`0644`, atomic rename; parent created `0755`). |
| `publish` | argv list | — | Run after each KRL change, no shell. `{krl}` in any argument is replaced by `path`. |

`vault` (Vault SSH secrets engine, `POST /v1/<mount>/sign/<role>`):

| Key | Type | |
|---|---|---|
| `url` | https URL | Required. No credentials, query or fragment. |
| `token_file` | path | Required. Vault token; re-read on every request; must not be group/world-accessible. |
| `mount` | string | Required, e.g. `ssh-client-signer`. |
| `role` | string | Required. |
| `namespace` | string | Optional `X-Vault-Namespace`. |
| `ca_file` | path | Optional PEM roots instead of the system's. |

The role needs `allow_user_certificates`, `allow_user_key_ids`,
`allowed_users` covering the principals, `allowed_extensions` covering the
`permit-*` flags in use, and no `default_extensions`. A `400` from Vault is a
permanent failure. The TTL sent is floored to whole seconds.

`step_ca` (smallstep step-ca, JWK provisioner, `POST /1.0/ssh/sign`):

| Key | Type | |
|---|---|---|
| `url` | https URL | Required. Must be one of step-ca's `dnsNames` (it is the token audience). |
| `root_file` | path | Optional PEM roots. |
| `provisioner` | string | Required. JWK provisioner name. |
| `provisioner_key_file` | path | Required. Private JWK (JSON) or its JWE; not group/world-accessible. |
| `provisioner_password_file` | path | Required if the key is a JWE (PBES2). |

step-ca's default SSH user template adds every `permit-*` extension, which the
executor refuses. Give the provisioner a template that emits only what was
asked for:

```
{"type": {{ toJson .Type }}, "keyId": {{ toJson .KeyID }},
 "principals": {{ toJson .Principals }},
 "extensions": {{ toJson .Insecure.User.extensions }},
 "criticalOptions": {{ toJson .Insecure.User.criticalOptions }}}
```

The step-ca request format is written against its API, not tested against a
live server. Test it against your step-ca version first.

### Certificates

| Field | Value |
|---|---|
| Type | user |
| Key | the requester's `public_key` (one plain key, no options, not a certificate) |
| Key ID | `approval:<request-id>:<requester-name>` |
| Principals | `principals[account]`, `{user}` replaced, duplicates removed |
| Valid after | now − 5m |
| Valid before | the grant's `valid_until` |
| Extensions | only the `permit-*` for `pty`, `port_forwarding`, `agent_forwarding` flags that are true |
| Critical options | `force_command`, `source_address` if set |
| Serial | `file`: the instance's counter (monotonic, durable before use). External: the CA's. |

Every certificate, from any backend, is checked before it is handed out:
user type, the requested key, serial ≠ 0, principals non-empty and a subset of
those asked for, `valid_before` no later than requested + 60s (and not
infinite), no unrequested extensions, every requested critical option present
and unchanged, signed by the CA key, valid signature. A failing certificate
is not handed out, is added to the KRL if one is configured, and fails the
task permanently.

### `{user}`, `user_pattern`, `reserved`

`{user}` makes the requester's actor name a login principal. A name is
refused (permanent failure) when:

- it doesn't match `^[a-z_][a-z0-9_.-]{0,31}$`;
- it doesn't match `user_pattern`;
- it is reserved: a built-in system account name (`root`, `admin`,
  `administrator`, `toor`, `daemon`, `bin`, `sys`, `sync`, `games`, `man`,
  `lp`, `mail`, `news`, `uucp`, `proxy`, `www-data`, `backup`, `list`, `irc`,
  `nobody`, `systemd-network`, `systemd-resolve`, `messagebus`, `sshd`,
  `syslog`, `ubuntu`, `ec2-user`, `centos`, `debian`, `admin1`, `operator`,
  `git`, `postgres`, `mysql`, `redis`, `nginx`, `apache`, `docker`,
  `ansible`, `vagrant`, `jenkins`, `deploy`), a name in `reserved`, or a
  literal principal of any level.

Pick `user_pattern` so that only personal names match: a prefix no service
account has (`"u-[a-z]+"`), or an explicit list (`"alice|bob"`).

### Grant, update, revoke

- **Grant** and **update** both issue a new certificate with a new serial,
  then revoke every other serial the grant holds (from `installed` and the
  ledger) through the KRL. A repeated grant (retried lease) therefore leaves
  exactly one live certificate. Without a KRL, earlier certificates stay
  valid until their own `valid_before`.
- After an update the requester's existing certificate is revoked (with a
  KRL). `approval request` fetches the artifact only once; fetch the new one
  from the API. This needs the requester's token in `APPROVAL_TOKEN`
  (`approval login` saves its token in `credentials.json`, not the
  environment), and the agent still holds the old certificate until it is
  reloaded:

  ```sh
  key=~/.ssh/approval_prod-ssh
  doc=$(curl -fsS -H "Authorization: Bearer $APPROVAL_TOKEN" \
      "$APPROVAL_SERVER/request/<id>/artifact") &&
    printf '%s\n' "$doc" | jq -er .artifact > "$key-cert.pub.new" &&
    mv "$key-cert.pub.new" "$key-cert.pub"
  ssh-add -d "$key"; ssh-add -t 30m "$key"    # at most what is left of the approval
  ```

- **Revoke** adds the grant's serials to the KRL and drops them from the
  ledger. Without a KRL it is a successful no-op: the certificate lives until
  `valid_before`. The request page then says the grant can't be ended early.

### KRL

- The executor keeps the set of revoked, unexpired serials
  (`revoked.json`), regenerates the whole KRL with
  `ssh-keygen -k -f <path>.new -s <state>/ca.pub <state>/krl.spec`, renames it
  over `path`, then runs `publish`. Expired serials are dropped on each
  regeneration.
- The KRL is written only when something is revoked. Create an empty one
  before hosts point `RevokedKeys` at it: `ssh-keygen -k -f <path>`.
- A failing `ssh-keygen` or `publish` fails the revoke, which is retried
  (task backoff, deadline backoff) and alarms after `--revoke-alert-after`.
- `publish` runs as the executor user, with its environment, under `timeout`.
  Typical: `[rsync, "{krl}", "bastion:/etc/ssh/revoked_keys"]`, or a script
  that copies to every host. Such a script must:
  - replace the file atomically (copy beside it, then rename): sshd refuses
    **all** public-key logins while `RevokedKeys` is missing or unreadable;
  - exit non-zero unless every host was updated. Nothing pushes the KRL again
    until the next revocation.
- A new host needs the current KRL before it trusts the CA.
- **One CA key and one KRL path per instance.** Each instance numbers its
  certificates from 1 and writes a whole KRL, so instances sharing a CA key
  revoke each other's serials, and instances sharing a KRL overwrite it.

### Hosts

OpenSSH configuration on each host (not managed by the executor):

```
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/approval_ca.pub
RevokedKeys       /etc/ssh/revoked_keys      # with krl
```

Without `AuthorizedPrincipalsFile`, sshd accepts a certificate for a login
only if one of its principals equals the account name. So `{user}` logs in
as the account named after the requester, and a literal principal (`deploy`)
logs in as that account.

## Type `ssh-authorized-keys`

Installs the requester's public key for a mapped account on the granted
hosts, tagged with the grant, and removes it again. Two modes: **file**
(edit `authorized_keys`) and **command** (serve keys to sshd's
`AuthorizedKeysCommand`).

### Config

| Key | Type | Default | |
|---|---|---|---|
| `mode` | string | `file` | `file` or `command`. |
| `hosts` | map name → host | — | Required. Names are what the `hosts` scope items carry. No whitespace. |
| `accounts` | list | — | Required. The `account` ladder. `^[a-z_][a-z0-9_.-]{0,31}$`, no duplicates. |
| `authorized_keys` | path template | `/home/{account}/.ssh/authorized_keys` | Absolute. Must contain `{account}` when there are several accounts. |
| `ssh_command` | argv list | `[ssh, -o, BatchMode=yes]` | Prefix; the destination and the remote command are appended. |
| `native_expiry` | bool | `true` | Add `expiry-time=` to each line. |
| `from` | string | — | Comma list of CIDRs/addresses; adds `from="…"`. No quotes or spaces. |
| `timeout` | duration string | `60s` | Per remote edit. |
| `command` | map | — | Required in command mode. |

Host (file mode: exactly one of `local`, `ssh`):

| Key | Type | |
|---|---|---|
| `local` | bool | Edit files on the executor's machine. |
| `ssh` | string | ssh destination (`root@db-2.internal`). No leading `-`, spaces, quotes or backslashes. |
| `authorized_keys` | path template | Per-host override of the instance template. |

In command mode hosts are names only (no `local`, `ssh` or
`authorized_keys`): `hosts: {db-1: {}, db-2: {}}`.

`command`:

| Key | Type | |
|---|---|---|
| `listen` | host:port | Required. Key server address. |
| `token_file` | path | Required. Bearer token the hosts' helper sends. Re-read per request; must not be group/world-readable; at least 16 characters. |
| `tls_cert`, `tls_key` | path | Both or neither. Without them the key server speaks plain HTTP, and anyone on the path can read the token and inject a login key. **Use TLS unless the key server is on the same host.** |

### Tagged lines

Each grant is one line per host:

```
restrict,expiry-time="20261218032239Z",pty,port-forwarding,from="10.0.0.0/8" ssh-ed25519 AAAA… approval:<grant-id>
```

- `restrict` always. `expiry-time` (UTC) unless `native_expiry: false`.
  `pty` and `port-forwarding` from the scope flags. `from` from config.
- The key is reduced to `type base64`; options, comments, extra lines and
  certificates in the submitted key are refused.
- The tag is the last field: `approval:<grant-id>`. Edits touch only tagged
  lines; everything else in the file is preserved.

Grant writes the line on every granted host (replacing a line with the same
tag). Update writes the new line on the hosts still in scope and removes the
grant's lines from every other host, and from the previous account's file if
the account changed. Revoke removes the grant's lines from the hosts and
account in `installed`; without `installed` it sweeps every configured host
and account.

### Editing files

Every edit: lock `<file>.lock`, read, filter tagged lines, append, write a
temp file in the same directory, fsync, rename. A new file is `0600`, owned
by the account; an existing file keeps its mode and owner. In a root-owned
directory such as `/etc/ssh/keys`, root's own files must be readable by the
account (sshd reads them as the account).

- **Locks** are waited on for at most 20s, then the task fails (retryable).
  Remote hosts lock with `flock -w 20` when `flock` exists; without `flock`
  there is no locking.
- Non-regular files and symlinks (directory, file or lock) are refused, and on
  local hosts files over 16 MiB.

**Local hosts** (`local: true`). If the executor runs as root and the account
is not root:

- the key directory must not be a symlink, and must be owned by the account
  or be root's alone all the way up (root-owned, not group/world-writable,
  each parent too, on both the written and the resolved path);
- every operation goes through an `os.Root` handle on that directory, so
  nothing inside can redirect it elsewhere;
- a missing `~/.ssh` is created `0700` and given to the account; its parent
  must exist and be the account's or root's alone.

There is no privilege drop for local hosts. Running as the account itself
needs none of this.

**Remote hosts** (`ssh:`). One ssh invocation per file edit runs a fixed POSIX
`sh` script; the mode, path, account, grant ids and key lines go on its stdin,
never on the command line. If the ssh user is root, the account is not root,
and the key directory is not root's alone all the way up, the script re-runs
itself **as the account**, with a scrubbed environment (`PATH` and its own
variables only), using the first available of:

1. `runuser -u <account>`
2. `setpriv --reuid --regid --init-groups`
3. util-linux `su -s /bin/sh -c … <account>`

Root edits in place only inside a root-owned directory nobody else can
write, e.g. `AuthorizedKeysFile /etc/ssh/keys/%u`. As root, a missing key
directory under a root-alone parent is created root-owned `0755`.

Remote host requirements:

- POSIX `sh` reachable through the ssh user's login shell (not csh/tcsh).
- `awk`, `mktemp`, `stat` (GNU `-c` or BSD `-f`), `find`, `dirname`,
  `basename`, `chown`, `mv`, `sync`, `id`; `flock` for locking.
- For the drop to the account: `runuser`, `setpriv` or util-linux `su`.
  macOS/BSD `su` lacks `-s`/`-c`.
- The ssh user can write the key file: root, or the account itself.
- Non-interactive auth from the executor (`BatchMode=yes` by default).

### Command mode

The executor stores each grant's line in `keys.json` and serves
`GET /authorized-keys?host=H&account=A` on `command.listen` with
`Authorization: Bearer <token>`. It returns the lines for that host and
account whose `valid_until` is still in the future. Unknown hosts or accounts
get an empty `200`. A grant is gone the moment it is revoked or expires;
nothing is written on hosts. Logins need the executor reachable.

On each host:

```
# /etc/ssh/sshd_config
AuthorizedKeysCommand /usr/local/bin/approval authorized-keys --executor https://exec-a:7441 --host db-2 --token-file /etc/approval/akc.token --ca-file /etc/approval/akc-ca.pem %u
AuthorizedKeysCommandUser approval-akc
```

`approval authorized-keys` flags:

| Flag | Default | |
|---|---|---|
| `<account>` | | `%u` |
| `--executor` | (required) | Key server base URL. |
| `--host` | (required) | This host's name in the instance's `hosts`. |
| `--token-file` | (required) | Same token as `command.token_file`; readable by `AuthorizedKeysCommandUser`. |
| `--ca-file` | | CA bundle for the executor's TLS certificate. |
| `--timeout` | `5s` | sshd is waiting. |

The helper follows no redirects, prints only well-formed key lines, and on
any error prints nothing and exits non-zero. sshd then falls back to
`AuthorizedKeysFile`.

## Type `exec`

Runs your commands for grant, update, revoke and reconcile.

### Config

| Key | Type | Default | |
|---|---|---|---|
| `grant` | argv list | — | Required. |
| `revoke` | argv list | — | Required. |
| `update` | argv list | — | Optional. Without it, update runs `revoke` then `grant`. |
| `reconcile` | argv list | — | Optional. Without it, reconcile does nothing. |
| `timeout` | duration string | `30s` | Per command. |
| `env` | list of names | `[PATH]` | Environment variables passed through from the executor. Nothing else is inherited. |
| `native_expiry` | bool | `false` | Reported by `executor test`. Declare it on the server too (`--native-expiry`). |
| `early_end` | string | `yes` | `yes`, `krl`, `no`. Same. |

Commands run directly (no shell), in their own process group, in the
executor's working directory. On timeout the whole group is killed.

### Input (stdin)

One JSON document. Grant, update, revoke:

```json
{
  "kind": "grant",
  "grant_id": "01a28710-dd2f-7a60-bd19-70eb88090a2c",
  "request_id": "01a28710-d53e-76f4-a223-d70255c68414",
  "instance": "db-role",
  "requester": {"name": "bob", "kind": "human", "email": "bob@example.com", "subject": "Cg…"},
  "scope": {"role": "read"},
  "valid_until": "2026-12-18T03:22:39.084Z",
  "public_key": "ssh-ed25519 AAAA…",
  "installed": {"user": "x"}
}
```

| Key | Present |
|---|---|
| `kind` | always: `grant`, `update`, `revoke` |
| `grant_id`, `instance` | always |
| `request_id` | when known (always from the server and the deadline loop) |
| `requester.name`, `requester.kind` | always; empty strings in a deadline revoke |
| `requester.email`, `requester.subject` | when set |
| `scope` | grant, update (the granted scope) |
| `valid_until` | grant, update. RFC 3339, may carry fractional seconds |
| `public_key` | when the standing request has a `public_key` field |
| `installed` | the last outcome's `installed`, when there is one. Absent on the `grant` half of an update without an `update` command. |

A revoke from the server carries `kind`, ids, `instance`, `requester` and
`installed`. A revoke at the executor's deadline carries only `grant_id`,
`request_id`, `instance` and `installed`. The revoke half of an update without
an `update` command also carries the **new** `scope`, `valid_until` and
`public_key`. Always revoke from `installed`.

A command is killed on timeout, when the executor loses the task's lease, and
when the executor shuts down.

Reconcile:

```json
{"kind": "reconcile", "instance": "db-role", "active": ["<grant-id>", "…"]}
```

### Output (stdout)

At most 1 MiB. Empty stdout is an empty result.

```json
{"state": "ok", "installed": {"user": "x"}, "artifact": "…", "details": "role read until 03:22Z"}
```

| Key | |
|---|---|
| `installed` | Any JSON, under 16 KiB. Non-secret. Comes back as `installed` on later tasks and at the deadline. |
| `artifact` | String under 64 KiB, handed to the requester (sealed on the server). Never a private key. |
| `details` | Shown on the request page (truncated to 2000 characters). |
| `state` | `"failed"` makes the run a (retryable) failure carrying `details`. Any other value is ignored. |

Reconcile prints `{"removed": ["<grant-id>", …]}`: the ids it took away.

### Exit status

| Status | Meaning |
|---|---|
| 0 | Success. |
| 3 | Permanent failure: retrying can't fix it. |
| other | Retryable failure. So are a timeout, stdout over 1 MiB, and unparseable stdout. |

Failures carry the last 1 KiB of stderr (control characters stripped).
Commands must be idempotent: a grant may run twice, and a revoke may find
nothing to remove.

### Example

```yaml
  db-role:
    type: exec
    max_duration: 1h
    config:
      grant: [/usr/local/lib/approval/db-role, grant]
      revoke: [/usr/local/lib/approval/db-role, revoke]
      reconcile: [/usr/local/lib/approval/db-role, reconcile]
      timeout: 20s
      env: [PATH, PGHOST]
```

## Type `onecli`

Gives a requester's existing OneCLI agent session access to allow-listed
OneCLI services (secrets), and takes it away. No native expiry: layers 2 and 3
enforce it.

| Key | Type | Default | |
|---|---|---|---|
| `url` | URL | — | API base, e.g. `https://onecli.internal:10256`. https unless `allow_http`. |
| `token_file` | path | — | Managing key (`oc_key_…`); not group/world-readable. |
| `services` | map name → id | — | Required. Allowlist: `secrets` scope item → OneCLI service id. |
| `sessions` | map name → id | — | Required. Requester actor name → agent session id. A requester not listed fails permanently. |
| `timeout` | duration string | `30s` | Per request. |
| `ca_file` | path | — | PEM roots instead of the system's. |
| `allow_http` | bool | `false` | Permit an `http://` url (tests). |

Reconcile treats every allow-listed service on every mapped session as owned
by the executor: anything not covered by an active grant is removed, including
access attached by hand. Access rows are shared: two grants giving one session
the same service share one row, and revoking one keeps it while the other
covers it.

## Verified approvals (evidence)

With verified approvals, a compromised server can't forge an approval the
executor will act on.

1. **Server:** `approval workflows put <name> … --evidence`. Every human
   approval on a request of that instance goes through a forced IdP sign-in
   (`max_age=0`, `prompt=login`) whose OIDC nonce is a hash of the instance, request,
   requester (name, issuer, subject), scope declaration, seat, vote revision,
   granted scope, duration and until. The ID token is stored with the vote. Humans
   voting through the API (`approval vote`) get `401 verified-vote-required`:
   vote on the web page. Agents can still vote, but their votes carry no
   evidence.
2. **Executor:** an `evidence` section on the instance. Grant and update
   tasks carry the scope declaration and the evidence of the current
   approving votes; the executor verifies them before acting.

`evidence`:

| Key | Type | Default | |
|---|---|---|---|
| `issuer` | URL | — | Required. OIDC issuer; keys fetched from its discovery document on first use. |
| `client_id` | string | — | Required. Expected audience. |
| `approvals` | int | `1` | Distinct verified humans needed. Set it to the panel's quorum. |
| `max_auth_age` | duration | `10m` | Largest gap between `auth_time` and the token's `iat` (+1m skew). |
| `require_claims` | list | `[]` | `claim=value` rules every approver must meet, e.g. `groups=sre`, `email_verified=true`. Matches a string, bool or number claim, or an element of a string array. |

Per token, the executor checks: IdP signature and audience (token expiry is
not checked; validity is bounded below); the nonce recomputed from the task;
`auth_time` present and fresh; the vote has a duration or an until, and an
until isn't before `valid_until`; the vote's scope covers the granted
scope; the approver is not the requester (issuer and subject); every
`require_claims` rule. It counts one approval per seat and per subject.
Durations count from when enough people approved. The executor can't see that
moment, but it can't be later than the last verified approval, so each
counted vote's duration, from the latest `iat` among them plus 2m slack, must
reach `valid_until`. So a compromised server can't invent an approval, but it
can start the clock as late as the last genuine one.

Fewer than `approvals` is a permanent failure listing the reasons. The task's
public key must equal the approved `public_key`.

Also refused permanently: a task with no evidence (the server instance lacks
`--evidence`) and a requester with no IdP identity (a human created with
`admin create-human` who never signed in). An unreachable IdP is a retryable
failure. Revoke tasks are never checked.

If an agent completes the quorum long after the humans voted, no verified
approval proves when the clock started, and the executor refuses the grant.
Have one of the humans vote again, then retry the grant.

The server and the executors must run versions that sign the same things:
upgrade them together, and have approvals given before the upgrade on
still-pending requests cast again.

The IdP must put `auth_time` in its ID tokens, and every claim named in
`require_claims` too. The server asks only for the scopes `openid email
profile`, so `groups` works only if the IdP includes it without a `groups`
scope.

```yaml
instances:
  root-ssh:
    type: ssh-ca
    max_duration: 1h
    evidence:
      issuer: https://idp.example
      client_id: approval
      approvals: 2
      max_auth_age: 10m
      require_claims: [groups=sre]
    config: {…}
```

## Requester flow

```sh
approval request <standing> [--set field=value]... [--scope-file values.json]
    [-d DURATION] [--until TIME] [-j TEXT | --justification-file F|-] [--key FILE.pub]
    [--no-wait] [--no-agent] [--json]
```

| Flag | |
|---|---|
| `-s, --set` | Requested value. `set`: `a\,b\,c` (escape the commas, and quote for the shell); `flag`: `true`/`false`; `number`; others as text. Applied over `--scope-file`. |
| `--scope-file` | JSON object of requested values. |
| `-d, --duration` | For up to this long, from the approval; at most the standing request's duration. Default: the standing request's. |
| `--until` | Not past this time: `18:00`, `"2026-12-18 18:00"` (local time) or RFC 3339. |
| `-j, --justification`, `--justification-file` | Markdown. |
| `--key` | Public key file to send. The private key is the same path without `.pub`. |
| `--no-wait` | Print the link and code, exit. |
| `--no-agent` | Don't `ssh-add` the certificate. |
| `--json` | Print the request document as JSON. |

What it does:

1. Reads the standing request. Requested values must fit within its scope.
2. If the scope has `public_key`: uses `--key`, else `~/.ssh/approval_<standing>`
   (`.pub` alongside), generating an ed25519 pair (`0600`) if missing. Only
   the public key is sent. Prints its SHA256 fingerprint.
3. Files the case; prints the request id, link and code on stderr.
4. Waits for the result. Rejected/expired/withdrawn/lapsed: prints the
   document and exits 10/11/12/13.
5. Approved: waits for the grant to settle (polls every 2s). A `failed`
   grant exits 1 with the error and a hint to run `approval retry-grant <id>`.
6. With an artifact and a key: writes the certificate to
   `<private key>-cert.pub` (`0600`). If `SSH_AUTH_SOCK` is set, runs
   `ssh-add -t <seconds until valid_until> <private key>`, which loads the key
   and its certificate with a matching lifetime.
7. Prints `granted until HH:MM` and the document; exits 0.

Related:

```sh
approval status <id> [--json]   # the "grant" object: state, installed, details, last_error, has_artifact
approval done <id>              # relinquish now: result lapses (reason relinquished), grant revoked
approval retry-grant <id>       # after a failed grant, while the approval is valid
```

## Testing an instance: `executor test`

Runs an instance against its real target without the server:

```sh
approval executor test --config executor.yaml --instance prod-ssh \
    [--set account=deploy] [--set 'hosts=db-1\,db-2'] [--requester NAME] \
    [--key id.pub] [--duration 5m] [--state DIR]
```

| Flag | Default | |
|---|---|---|
| `--set` | | Granted scope. Escape commas (`\,`): the flag splits on them. A value with a comma, or the field `hosts`, is a set; a value `strconv.ParseBool` accepts (`true`, `false`, `1`, `0`, …) is a flag; else text. |
| `--requester` | `approval-test` | Requester name. Must satisfy `user_pattern` for `{user}` levels. |
| `--key` | throwaway ed25519 | Public key file. |
| `--duration` | `5m` | Validity of the test grant. |
| `--state` | a temporary directory, removed after | State directory. |

Steps, each printed `ok` or `FAILED: …`: grant, grant again (idempotent),
update (1 minute shorter), reconcile keeping the grant, revoke, revoke again,
reconcile with nothing active. Then the capabilities. On failure it stops and
names the tag (`approval:test-<n>`) the target may still hold.

```
grant                  ok
grant again (idem)     ok
update                 ok
reconcile (keeps it)   ok
revoke                 ok
revoke again (idem)    ok
reconcile (empty)      ok
capabilities: native expiry true, early end krl
```

Cautions:

- It touches real targets: real hosts' key files, a real CA, real commands.
- The reconcile steps (the first one already) remove **every** other grant the
  instance can see: on a live `ssh-authorized-keys` instance it strips all
  tagged lines from all configured hosts; on `onecli`, all allow-listed
  access on mapped sessions.
- `ssh-ca` with `krl`: the test's state has its own serial counter and
  revoked set, but writes and publishes the instance's real `krl.path`. That
  KRL revokes the test's serials (1, 2, 3 on a fresh state), which are also
  the first serials of the real instance, and drops the real executor's
  revocations until it next regenerates the KRL. Always test a copy of the
  config with `krl` removed, or with `krl.path` pointing elsewhere and no
  `publish`. Testing before hosts trust the CA is not enough: the KRL would
  still revoke the first real certificates.
- `evidence` and `max_duration` are not checked. `--duration` must be over `1m`.

## Operations

### Placement

- **One executor per instance.** Executors in a group share the task queue
  safely (leases are fenced), but two executors reconciling the same instance
  may each see the other's fresh grant as an orphan. One executor may run
  many instances.
- Run the executor where the secrets and targets are: the CA key, the ssh
  key that reaches the hosts, the command mode listener.
- `ssh-authorized-keys` file mode: the executor user (or the remote ssh user)
  must be able to write the key files: root, or the account.

### State

- Keep `--state` on persistent storage and back it up with the config.
  `state.json` drives deadline revokes; without it, layer 2 forgets
  installed grants (reconcile still removes them).
- `ssh-ca`: losing `instances/<name>/` resets the serial counter (serials
  repeat) and the revoked set, so the next KRL no longer lists earlier
  revocations: certificates revoked early become valid again until their
  `valid_before`. `max_duration` bounds the exposure.
- Don't point two executors, or a running executor and `executor test`, at
  the same state directory.

### Server prerequisites

- `--secret-key-file`: required to store artifacts. Without it a grant that
  returns one (every `ssh-ca` grant) fails: "the server has no
  --secret-key-file to store the artifact".
- `--grant-retry-limit` (`15m`) and `--revoke-alert-after` (`5m`).

### Metrics and alerts

Server metrics (`--metrics-listen`, `GET /metrics`):

| Metric | Type | Labels | |
|---|---|---|---|
| `approval_grants` | gauge | `instance`, `state` | Grants not yet `revoked`. |
| `approval_grants_revoke_failed` | gauge | | Grants in `revoke_failed`. |
| `approval_grant_tasks_total` | counter | `instance`, `kind`, `result` (`ok`, `failed`) | Task reports. |
| `approval_grant_task_latency_seconds` | histogram | `kind` | Task creation to report. |
| `approval_executors` | gauge | `state` | |
| `approval_executor_last_seen_seconds` | gauge | `executor` | Active executors: seconds since last claim. |

Alerts in `deploy/alerts.yml`:

| Alert | Expression | |
|---|---|---|
| `ApprovalGrantRevokeFailed` (critical) | `approval_grants_revoke_failed > 0` | Access outlives its approval. |
| `ApprovalExecutorSilent` (warning) | `max by (executor) (approval_executor_last_seen_seconds) > 300` | Only native expiry and the executor's own deadlines protect its grants. |

The executor exposes no metrics. Its log is JSON on stderr when not a TTY.

| Event / message | Where | Level |
|---|---|---|
| `event=grant.task` (`leased`) | server | info |
| `event=grant.task_failed` | server | warn |
| `event=grant.state` | server | info |
| `event=grant.revoke_failed` | server | error |
| `task done`, `task failed` (`retryable`), `lease lost; task abandoned` | executor | info / warn |
| `event=grant.deadline` (`revoked at deadline`) | executor | info |
| `deadline revoke failed; retrying` | executor | error |
| `event=grant.reconcile` (`removed`) | executor | warn |
| `claim failed` (`retry_in`) | executor | warn |

Grant actions are also in the audit log: `grant.provision`, `grant.update`,
`grant.revoke`, `grant.fail`, `grant.revoke_fail`, `grant.retry`,
`request.relinquish`, `workflow.put`, `executor.<verb>`. Failed and
`revoke_failed` grants are listed on the executors page of the web UI.

## Worked example: SSH certificates end to end

Goal: people request short-lived SSH certificates for production. `user`
logs in as the person's own account; `deploy` as `deploy`. One approval from
the panel. Early end through a KRL.

Actors: `admin` (admin role, owns client `access`), `alice` (approver),
`bob` (requester). The server runs with `--secret-key-file`. Each person has
signed in on the web and run `approval login`. Commands run with
`APPROVAL_SERVER=https://approvals.example`.

### 1. Admin: the instance

```sh
approval workflows put prod-ssh --type ssh-ca --group prod --max-duration 8h --krl
```
```
prod-ssh: ssh-ca, group prod, early end krl
```

### 2. Executor host: CA, KRL, registration

```sh
install -d -m 0700 /etc/approval /var/lib/approval-executor
ssh-keygen -q -t ed25519 -N '' -C prod-ssh-ca -f /etc/approval/ca
chmod 400 /etc/approval/ca
ssh-keygen -k -f /var/lib/approval-executor/prod-ssh.krl     # empty KRL

approval executor register --server https://approvals.example --name zone-a \
    --description "prod-ssh CA" > /etc/approval/executor.token
chmod 600 /etc/approval/executor.token
```

Admin:

```sh
approval executors approve zone-a --group prod
```
```
zone-a: active, groups prod
```

### 3. Hosts

Copy `/etc/approval/ca.pub` to each host as `/etc/ssh/approval_ca.pub` and the
empty KRL as `/etc/ssh/revoked_keys`, then:

```
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/approval_ca.pub
RevokedKeys       /etc/ssh/revoked_keys
```

Accounts `alice`, `bob` and `deploy` exist on the hosts.

### 4. Executor config

`/etc/approval/executor.yaml`:

```yaml
server: https://approvals.example
token_file: /etc/approval/executor.token
instances:
  prod-ssh:
    type: ssh-ca
    max_duration: 8h
    config:
      ca_key: /etc/approval/ca
      principals:
        user: ["{user}"]
        deploy: [deploy]
      user_pattern: "alice|bob"
      krl:
        path: /var/lib/approval-executor/prod-ssh.krl
        publish: [/usr/local/sbin/push-krl, "{krl}"]   # copies to every host's /etc/ssh/revoked_keys
```

Test a copy without the KRL (see [cautions](#testing-an-instance-executor-test)),
then start it:

```sh
# Drops everything from krl: on, so this works only while krl is the last section.
# Keep the copy in a directory only the executor can write: it names commands to run.
sed '/krl:/,$d' /etc/approval/executor.yaml > /etc/approval/executor-test.yaml
approval executor test --config /etc/approval/executor-test.yaml --instance prod-ssh --set account=user --requester bob
rm /etc/approval/executor-test.yaml
approval executor run --config /etc/approval/executor.yaml --state /var/lib/approval-executor
```

### 5. Admin: the standing request

`prod-ssh.json`:

```json
{
  "client": "access",
  "key": "prod-ssh",
  "title": "SSH to production",
  "panel": ["admin", "alice"],
  "quorum": 1,
  "workflow": "prod-ssh",
  "requesters": {"humans": ["*"]},
  "duration": {"requested": "4h", "required": true},
  "scope": {"fields": [
    {"name": "account", "type": "level", "values": ["user", "deploy"], "requested": "deploy"},
    {"name": "pty", "type": "flag", "requested": true},
    {"name": "public_key", "type": "text", "requested": ""}
  ]}
}
```

`alice` must have accepted the client first
(`approval admin accept-client --human alice --client access`, on the server).

```sh
approval standing create prod-ssh.json
```
```
created standing request prod-ssh (01a28710-a68e-7b28-b441-24d32d9f1ab2)
```

### 6. bob requests

```sh
approval request prod-ssh --set account=user -d 1h -j "INC-2291: check replication lag"
```
```
generated /home/bob/.ssh/approval_prod-ssh
key SHA256:…
request 01a28710-d53e-76f4-a223-d70255c68414
approval link: https://approvals.example/r/01a28710-d53e-76f4-a223-d70255c68414
code: 4JC-QM2
```

It waits.

### 7. alice approves

On the link, or from the CLI, shortening to 30 minutes:

```sh
approval inbox
approval vote 01a28710-d53e-76f4-a223-d70255c68414 approve --duration 30m --note "ok for INC-2291"
```

The executor leases the grant task, signs the certificate and reports it.
bob's `request` continues:

```
approved; waiting for the grant…
wrote /home/bob/.ssh/approval_prod-ssh-cert.pub
granted until 03:22 UTC
```

```sh
ssh-keygen -L -f ~/.ssh/approval_prod-ssh-cert.pub
```
```
        Key ID: "approval:01a28710-d53e-76f4-a223-d70255c68414:bob"
        Serial: 1
        Valid: from 2026-12-17T21:47:39 to 2026-12-17T22:22:39
        Principals:
                bob
        Extensions:
                permit-pty
```

### 8. bob logs in

The key and certificate are in `ssh-agent` for 30 minutes:

```sh
ssh bob@db-1
```

Without an agent: `ssh -i ~/.ssh/approval_prod-ssh bob@db-1` (ssh picks up
`-cert.pub` beside the key).

### 9. Ending it

At 22:22 the certificate expires on its own, the executor revokes at its
deadline, and the server lapses the result. To end it sooner:

```sh
approval done 01a28710-d53e-76f4-a223-d70255c68414
```
```
01a28710-d53e-76f4-a223-d70255c68414  4JC-QM2  [lapsed]  SSH to production
result rev 2: lapsed (relinquished)
```

The executor adds serial 1 to the KRL and runs `push-krl`. Check a copy of
the certificate against the KRL:

```sh
ssh-keygen -Q -f /var/lib/approval-executor/prod-ssh.krl approval_prod-ssh-cert.pub
```
```
approval_prod-ssh-cert.pub (approval_prod-ssh-cert.pub): REVOKED
```

`approval status <id> --json` shows the grant `revoked`.

## Executor API

Executor endpoints (bearer `apx_` token unless noted):

| Method | Path | |
|---|---|---|
| `POST` | `/executors` | Register (no token). `{"name", "description"}` → `{"id", "name", "token", "state"}`. |
| `GET` | `/me` | Identity and state. |
| `POST` | `/executor/{id}/tasks?wait=30s` | Lease the next task. Body `{"instances": [...], "version": "..."}`. `200` with a task, `204` when none. |
| `POST` | `/lease/{lease}/heartbeat` | Extend the lease 2 minutes. `410 lease-gone` if lost. |
| `PUT` | `/lease/{lease}/result` | Outcome `{"installed", "artifact", "details"}`. `410` if lost. |
| `POST` | `/lease/{lease}/failure` | `{"reason", "retryable"}`. `410` if lost. |
| `GET` | `/executor/{id}/grants?instance=N[&limit=L][&cursor=C]` | An instance's grants that aren't `revoked` (so `failed` and `revoke_failed` too), in the executor's groups. Pages of at most 500; `next_cursor` absent on the last page. |

Requester and admin endpoints used by the CLI:

| Method | Path | Who | CLI |
|---|---|---|---|
| `POST` | `/standing/{key}/requests` | human, agent | `request` |
| `GET` | `/request/{id}/artifact` | the requester | `request` |
| `POST` | `/request/{id}/relinquish` | the requester | `done` |
| `POST` | `/request/{id}/retry-grant` | the requester, admin | `retry-grant` |
| `GET` | `/workflows` | human, agent, client | `workflows list` |
| `PUT` | `/admin/workflows/{name}` | admin | `workflows put` |
| `GET` | `/admin/executors` | admin | `executors list` |
| `POST` | `/admin/executor/{id}/{approve,reject,suspend,resume,groups}` | admin | `executors …` |

A task:

```json
{
  "lease_id": "…", "kind": "grant", "grant_id": "…", "request_id": "…",
  "instance": "prod-ssh", "type": "ssh-ca",
  "scope": {"account": "user", "pty": true, "public_key": "ssh-ed25519 …"},
  "valid_until": "2026-12-18T03:22:39.084Z",
  "requester": {"id": "…", "name": "bob", "kind": "human", "email": "…", "subject": "…", "issuer": "…"},
  "public_key": "ssh-ed25519 …",
  "installed": {…},
  "schema": {…}, "evidence": […],
  "expires_at": "…"
}
```

`scope`, `valid_until` and `public_key` are set on grant and update tasks only.
`schema` and `evidence` only for instances with `--evidence`.
