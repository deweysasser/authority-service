# Notifications and callbacks

Two directions of outbound messages. **Notifications** tell humans and agents
that something needs them: a summary and a link, by email, Signal or webhook,
plus the web inbox, which is always on. **Callbacks** tell the asking client
that its request's result changed. Both go through one transactional outbox
with retries, and both are signed or verified so a receiver can trust them.

## Contents

- [What a notification contains](#what-a-notification-contains)
- [Channels](#channels)
- [Priority and quiet hours](#priority-and-quiet-hours)
- [Delivery: the outbox](#delivery-the-outbox)
- [Callbacks](#callbacks)
- [Signatures](#signatures)
- [Egress rules](#egress-rules)
- [Server setup](#server-setup)

## What a notification contains

A notification is a summary and the request's `/r/{id}` link, built from
`--public-url`. Nothing in a channel is actionable and replies are not read:
voting always happens on the page (behind OIDC sign-in) or through the API.
The link carries no secret. Anyone without access to the request gets a 404.

A channel with `--no-summary` (`include_summary: false`) gets only the title,
code and link, not the justification text.

## Channels

Channels belong to an actor (human or agent) and are managed with
`approval channels` or on the web Notifications page. See [cli.md](cli.md#channels-and-callbacks)
and [api.md](api.md#channels).

| Kind | Address | Verification |
|---|---|---|
| `email` | an email address | Automatic when it equals the verified email from your IdP sign-in. Otherwise a verification link is mailed; it is valid for 24 hours. |
| `signal` | an E.164 number, `+15551234567` | A 6-digit code is sent over Signal, valid for 15 minutes; enter it with `approval channels verify <id> <code>` or on the page. |
| `webhook` | an `https://` URL | A verification POST that the receiver must echo (below). The signing secret is shown once, at `channels add`. |

An unverified channel receives nothing but its verification message.
`channels test <id>` sends a test notification; `channels resend <id>` sends a
new code; `channels rm <id>` removes it.

**Email** messages carry `X-Approval-Event-Id`, plus `List-Unsubscribe` and
`List-Unsubscribe-Post: List-Unsubscribe=One-Click`, so mail clients offer a
one-click unsubscribe that disables the channel. Unsubscribe links are signed
with the server's secret key and need `--secret-key-file`.

**Signal** is send-only, through a signal-cli daemon's JSON-RPC HTTP endpoint
(`signal-cli daemon --http`, method `send` with `account`). Not
`bbernhard/signal-cli-rest-api`, which is a different API.

**Webhook** verification: the server POSTs

```json
{"type": "verify", "event_id": "...", "challenge": "C"}
```

and the receiver must answer 2xx with `{"challenge": "C"}`. Notifications then
arrive as

```json
{"type": "notification", "event_id": "...", "event": "assigned", "url": "https://approvals.example/r/...", "text": "...", "notice": "..."}
```

signed as described in [Signatures](#signatures). Webhook secrets are sealed in
the database with `--secret-key-file`; without it, webhooks are disabled.

## Priority and quiet hours

Each request has a priority: `low`, `normal` (default) or `high`. Each channel
has a `min_priority` (`--min-priority`); notifications below it skip that
channel. They still appear in the web inbox.

A channel may have a daily quiet window (`--quiet-start 22:00 --quiet-end 07:00
--tz Europe/Berlin`). Notifications that aren't `high` are held until the
window ends, then delivered. `high` goes through at any hour.

## Delivery: the outbox

Every notification and callback is written to an outbox in the same database
transaction as the change that caused it, so nothing is lost on a crash.

- **At least once.** Receivers must deduplicate on the event id
  (`X-Approval-Event-Id`, or `event_id` in a JSON body).
- **Retries** with exponential backoff: 30 seconds, doubling per attempt,
  capped at one hour, with jitter.
- **Gives up** after 24 hours, or at once on a permanent error (for example an
  invalid address). The row is then counted in `approval_outbox_failed`.
- **Order is not guaranteed.** Callback receivers keep the highest `revision`.

Log events: `notify.sent`, `notify.retry`, `notify.failed`, `callback.sent`,
with `outbox_id`, `notification` (the event that caused it) and `target`, plus
`channel` for channels and `attempts` on a retry or failure. Metrics and
alerts: [observability.md](observability.md).

## Callbacks

A client can ask to be called back instead of, or as well as, long-polling.
Set `"callback": "https://..."` on `POST /requests` ([api.md](api.md#post-requests));
`approval ask` has no flag for it.

The URL must be on the client's **allowlist**, which the client's owner
maintains:

```sh
approval callbacks demo --allow https://ci.example/hooks/approval/
approval callbacks demo --rotate        # new signing secret, shown once
```

The first `--allow` creates the signing secret (`cbsec_...`) and prints it
once. Allowlist matching is not a plain string prefix:

- scheme, host and port must be equal;
- the callback's path must equal the entry's path, or continue it at a `/`
  boundary (`https://a/x` allows `https://a/x/y`, not `https://a/xy`);
- `.` and `..` path segments are refused, including percent-encoded forms;
- the allowlist is checked again at every delivery, so removing an entry stops
  pending callbacks to it.

Body:

```json
{"event_id": "...", "event": "resolved", "revision": 3, "request": { ... }}
```

`event` is one of `resolved`, `revised`, `lapsed`, `expired`, `closed`.
`request` is the full request document ([api.md](api.md#the-request-document)).
Withdrawing a request sends no callback.

## Signatures

Callbacks and webhooks carry:

```
X-Approval-Timestamp: <unix seconds>
X-Approval-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>
X-Approval-Event-Id:  <event id>
```

Verify over the raw body, compare in constant time, reject timestamps more
than five minutes from now, and deduplicate on the event id:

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

## Egress rules

Callbacks and webhooks:

- `https://` only; no redirects followed; no proxy.
- Non-public destinations are refused **at connect time, after DNS
  resolution**, so DNS rebinding doesn't get around it: RFC 1918, loopback,
  link-local, CGNAT, NAT64, 6to4 and similar ranges.
- `--egress-allow-cidr` opens specific non-public ranges for internal
  receivers, but never link-local or cloud metadata addresses. See [configuration.md](configuration.md).

## Server setup

| Channel | Server flags |
|---|---|
| email | `--smtp-url` (`smtps://user:pass@host:465`, or `smtp://host:587` with STARTTLS required; `?insecure=1` allows plaintext, for a local relay only) and `--smtp-from` |
| signal | `--signal-rpc` (e.g. `http://signal-cli:3000/api/v1/rpc`) and `--signal-account` (the sending number) |
| webhook, callbacks | `--secret-key-file` |

Full details: [configuration.md](configuration.md). The dev stack wires email to
Mailpit and has an optional Signal profile: [deploy/README.md](../deploy/README.md).
