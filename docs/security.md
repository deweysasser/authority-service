# Security

What the service defends against, and how. An approval service is a target:
whoever can forge, steal or widen an approval gets whatever it guards. Each
section below names a threat and the controls against it. Configuration for
each control is in [configuration.md](configuration.md); workflow-specific
controls (executors, verified approvals) are in [workflows.md](workflows.md).

## Contents

- [Identity and sign-in](#identity-and-sign-in)
- [Links and visibility](#links-and-visibility)
- [Stolen sessions and tokens](#stolen-sessions-and-tokens)
- [Spam and phishing through requests](#spam-and-phishing-through-requests)
- [Over-granting](#over-granting)
- [Agents](#agents)
- [Silent change after the asker acted](#silent-change-after-the-asker-acted)
- [Server-side request forgery](#server-side-request-forgery)
- [Secrets at rest](#secrets-at-rest)
- [A compromised server](#a-compromised-server)
- [Operational rules](#operational-rules)
- [Known limits](#known-limits)

## Identity and sign-in

- Humans sign in only through OIDC: authorization code flow with PKCE S256,
  `state` and `nonce`, the exact redirect URI `{public-url}/auth/callback`, one
  issuer, and full ID token validation. There are no local passwords.
- A human's identity is `(iss, sub)`. Email and name are display only, except
  for two explicit uses: `--bootstrap-admin` (matched only when the IdP says
  `email_verified`) and email-channel auto-verification.
- New humans are **pending** until an admin activates them, or until an
  `--oidc-auto-approve` rule (`groups=approvers`) matches a claim. Pending
  actors can't vote and can't be asked. Unactivated actors are pruned after
  `--pending-actor-ttl`.
- `--bootstrap-admin` applies at any sign-in while **no** admin exists. If every
  admin is removed, that identity becomes admin again at its next sign-in.

## Links and visibility

- Notification links point to `/r/{id}` and carry no secret. The page requires
  sign-in as someone with a seat (or a delegation, or the `view_all` role).
- Anything you can't see is a 404, never a 403, and ids are UUIDv7, so ids
  can't be probed.
- Every link is built from the single `--public-url`. The page shows the
  asking client, its owner and the short code, so an approver can check the
  request is the one they were told about.

## Stolen sessions and tokens

- **Step-up.** A vote needs a sign-in no older than `--vote-max-auth-age`
  (default 12h), taken from the ID token's `auth_time`. A request or standing
  request can demand `fresh_auth` (e.g. `10m`): the server re-authenticates at
  the IdP with `max_age`, and with `--oidc-acr-values` if set. Each vote
  records its `auth_time`.
- If the IdP sends no `auth_time`, the sign-in time is unknown and step-up
  **fails closed**: votes are refused. Use an IdP that sends it (check a
  token: Dex, for one, has it only since v2.46), or turn step-up off
  with `--vote-max-auth-age 0` and accept the risk.
- `acr_values` is sent on step-up, but the `acr` that comes back is not
  checked. Enforce authentication strength at the IdP.
- With an `https://` public URL, cookies are `__Host-` prefixed and `Secure`.
  `--require-tls` refuses to start with a plain-HTTP public URL.
- Sessions last `--session-ttl` (12h). CLI tokens (`aph_`) last 30 days; a CLI
  sign-in is confirmed on a page that names the account, and its one-time code
  works for two minutes.
- Web forms carry CSRF tokens and the server applies Go's cross-origin
  protection. Pages are served with a strict CSP (no inline script) and
  `frame-ancestors 'none'`.

## Spam and phishing through requests

- A client may ask only its owner and humans who have **accepted** it. Every
  member of a panel must have accepted the client.
- Filing is rate-limited per caller (a burst of 120, then one per second), and
  channels per actor and callback prefixes per client are capped. See
  [api.md](api.md#rate-limits).
- The justification is the asker's text and is shown as such: sanitized
  Markdown under the strict CSP. Approvers should read it as an untrusted
  claim.

## Over-granting

- Scope and duration can only be **narrowed**, and the server checks it: a
  widening vote is refused with `422 scope-widened` or `422
  duration-too-long`. See [concepts.md](concepts.md).
- The granted scope is the intersection of all live approvals, and
  `valid_until` is the earliest end among them. Durations start once, when the
  requirements are first met: no later vote, by anyone, restarts them.
- One actor per seat. Votes on one request are serialized on its row, and
  `expected_vote_rev` guards against racing updates.
- `min_human_approvals` stops agents from forming a quorum by themselves.
- Silence is never approval. An unresolved request stays pending, and becomes
  `expired` at its `expires_at` if it has one (`ask --expires`, a standing
  request's `default_expiry`, or 24 hours when it needs more than one approval). The asker gets nothing it can act on.

## Agents

- Agents act only under an explicit, revocable delegation from a human. Their
  votes are visible to everyone on the request, and the seat owner is told when
  a delegate votes. A delegate can hand the seat back (escalate).
- Treat request content as untrusted input to an agent: a justification can
  carry a prompt injection aimed at an agent approver.

## Silent change after the asker acted

- The asker closes a request with `acted_on`, the revision it acted on. Every
  earlier revision is delivered, numbered.
- `server_time` is in every request document. Askers enforce `valid_until`
  themselves; lapse callbacks are the backstop.

## Server-side request forgery

Callbacks and webhooks are an outbound channel the asker partly controls:

- Callback URLs must be on an allowlist kept by the client's owner, matched by
  scheme, host, port and path boundary, with `.`/`..` segments refused, and
  re-checked at every delivery.
- `https://` only, no redirects, no proxy.
- Non-public addresses are refused at connect time, after DNS resolution, so
  DNS rebinding doesn't help. `--egress-allow-cidr` opens specific ranges.

Details: [notifications.md](notifications.md#egress-rules).

## Secrets at rest

- Tokens are 256-bit random, stored as SHA-256 hashes, shown once, and
  prefixed (`apc_`, `aph_`, `apa_`, `apx_`) so secret scanners recognise them.
- Callback and webhook signing secrets and grant artifacts are sealed with
  `--secret-key-file`, which also signs unsubscribe links. Back the key up
  **with** the database: losing it makes the sealed secrets unreadable and
  breaks the links.
- The process log never contains tokens, OIDC codes, justifications,
  questions, context, scope values, notes or channel addresses.

## A compromised server

For workflows, **verified approvals** (`workflows put --evidence`) bind every
human approval to a fresh IdP sign-in whose nonce commits to the request, the
scope, the time limits and the vote. The executor checks the ID tokens against the IdP's keys and
recomputes the quorum itself, so a compromised server can't forge an approval
the executor will act on. The executor's local `max_duration` is a limit the
server can't override. See [workflows.md](workflows.md).

## Operational rules

- Keep `--metrics-listen` private; it is unauthenticated.
- Set `--trust-proxy` only behind exactly one reverse proxy. With it, the client
  IP comes from the last `X-Forwarded-For` hop.
- Admin commands (`approval admin ...`) open the database directly. Access to
  the data directory is full control of the service.
- Give secret files to the service user only (0400 or 0440).

## Known limits

- **Ending a grant doesn't end open SSH sessions.** Expiry, the KRL and removing
  a key line stop new logins; a session already open stays open. Kill it on the
  host if that matters.
- Someone logged in to an account that owns its `authorized_keys` can add a key
  of their own, and reconcile never touches untagged lines. Use root-owned key
  files or command mode where that matters.
- `acr` is not verified (above).
- Without `auth_time` from the IdP, step-up can't work; it fails closed.
- Humans created with `admin create-human` are not linked to an OIDC identity;
  a later OIDC sign-in by the same person creates a separate actor.
