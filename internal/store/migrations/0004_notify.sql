-- Notifications and callbacks (spec §7).

ALTER TABLE actors ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
-- result_fyi: tell seat owners when a delegate voted their seat: off | every.
ALTER TABLE actors ADD COLUMN result_fyi TEXT NOT NULL DEFAULT 'every';

-- Callbacks: owner-maintained URL prefixes, and the HMAC secret sealed
-- with --secret-key-file.
ALTER TABLE clients ADD COLUMN callback_allow TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN callback_secret_enc BLOB;

-- A notification endpoint of an actor. web and poll need no row.
CREATE TABLE channels (
    id              TEXT PRIMARY KEY,
    actor_id        TEXT NOT NULL REFERENCES actors(id),
    kind            TEXT NOT NULL CHECK (kind IN ('email', 'signal', 'webhook')),
    address         TEXT NOT NULL,
    secret_enc      BLOB,               -- webhook HMAC secret, sealed
    verified_at     INTEGER,
    verify_hash     TEXT,               -- sha256 of the pending verification code
    verify_expires  INTEGER,
    verify_tries    INTEGER NOT NULL DEFAULT 0, -- wrong guesses, never reset
    verify_sends    INTEGER NOT NULL DEFAULT 0,
    verify_sent_at  INTEGER,
    enabled         INTEGER NOT NULL DEFAULT 1,
    min_priority    TEXT NOT NULL DEFAULT 'low' CHECK (min_priority IN ('low', 'normal', 'high')),
    include_summary INTEGER NOT NULL DEFAULT 1,
    quiet_start     INTEGER,            -- minutes after local midnight
    quiet_end       INTEGER,
    tz              TEXT NOT NULL DEFAULT 'UTC',
    created_at      INTEGER NOT NULL,
    UNIQUE (actor_id, kind, address)
);

-- Written in the transaction of the change it reports; the dispatcher
-- delivers at least once with backoff (spec §7.2).
CREATE TABLE outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    TEXT NOT NULL UNIQUE,
    event       TEXT NOT NULL,          -- assigned, reminder, resolved, ...
    target      TEXT NOT NULL CHECK (target IN ('channel', 'callback', 'verify')),
    channel_id  TEXT REFERENCES channels(id),
    request_id  TEXT,
    actor_id    TEXT,                   -- recipient (channels)
    priority    TEXT NOT NULL DEFAULT 'normal',
    urgent      INTEGER NOT NULL DEFAULT 0, -- ignores quiet hours (revoke_failed)
    body        TEXT NOT NULL,          -- JSON
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_at     INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    done_at     INTEGER,
    failed_at   INTEGER,
    last_error  TEXT
);
CREATE INDEX outbox_due ON outbox(next_at) WHERE done_at IS NULL AND failed_at IS NULL;

-- Reminders and lapsing notices already sent (one per request, seat, kind).
CREATE TABLE reminders (
    request_id TEXT NOT NULL REFERENCES requests(id),
    seat       INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    at         INTEGER NOT NULL,
    PRIMARY KEY (request_id, seat, kind)
);
