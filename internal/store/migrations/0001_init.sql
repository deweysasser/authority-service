-- Core schema (spec §4.7). Times are Unix milliseconds UTC.

CREATE TABLE actors (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
    name        TEXT NOT NULL UNIQUE,
    email       TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL CHECK (state IN ('pending', 'active', 'suspended', 'rejected')),
    operator_id TEXT REFERENCES actors(id),
    created_at  INTEGER NOT NULL
);

CREATE TABLE clients (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES actors(id),
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE client_acceptance (
    human_id   TEXT NOT NULL REFERENCES actors(id),
    client_id  TEXT NOT NULL REFERENCES clients(id),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (human_id, client_id)
);

CREATE TABLE tokens (
    id             TEXT PRIMARY KEY,
    principal_kind TEXT NOT NULL CHECK (principal_kind IN ('client', 'human', 'agent', 'executor')),
    principal_id   TEXT NOT NULL,
    sha256         TEXT NOT NULL UNIQUE,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER,
    last_used_at   INTEGER,
    revoked_at     INTEGER
);

CREATE TABLE requests (
    id                  TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(id),
    code                TEXT NOT NULL,
    title               TEXT NOT NULL,
    justification       TEXT NOT NULL,
    question            TEXT NOT NULL,
    scope               TEXT NOT NULL,          -- scope.Schema JSON
    duration            TEXT,                   -- scope.DurationPolicy JSON
    quorum              INTEGER NOT NULL,
    veto                INTEGER NOT NULL,
    min_human_approvals INTEGER NOT NULL,
    priority            TEXT NOT NULL,
    context             TEXT,
    idempotency_key     TEXT,
    revisable           INTEGER NOT NULL,
    state               TEXT NOT NULL CHECK (state IN
                          ('pending', 'approved', 'rejected', 'lapsed', 'withdrawn', 'expired', 'closed')),
    revision            INTEGER NOT NULL DEFAULT 0,
    vote_seq            INTEGER NOT NULL DEFAULT 0,
    result_valid_until  INTEGER,
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER,
    resolved_at         INTEGER,
    closed_at           INTEGER,
    acted_on_revision   INTEGER,
    close_note          TEXT,
    UNIQUE (client_id, idempotency_key)
);

CREATE UNIQUE INDEX requests_open_code ON requests(code)
    WHERE state IN ('pending', 'approved', 'rejected');
CREATE INDEX requests_client ON requests(client_id, id);
CREATE INDEX requests_expiry ON requests(state, expires_at);
CREATE INDEX requests_lapse ON requests(state, result_valid_until);

CREATE TABLE seats (
    request_id  TEXT NOT NULL REFERENCES requests(id),
    seat_no     INTEGER NOT NULL,
    owner_id    TEXT NOT NULL REFERENCES actors(id),
    assignee_id TEXT NOT NULL REFERENCES actors(id),
    chain       TEXT NOT NULL,                 -- JSON array of actor ids, owner first
    PRIMARY KEY (request_id, seat_no),
    UNIQUE (request_id, assignee_id)
);

CREATE INDEX seats_assignee ON seats(assignee_id);
CREATE INDEX seats_owner ON seats(owner_id);

CREATE TABLE votes (
    request_id  TEXT NOT NULL,
    seat_no     INTEGER NOT NULL,
    vote_rev    INTEGER NOT NULL,
    approve     INTEGER NOT NULL,
    scope       TEXT,                          -- granted scope.Values JSON (approvals)
    valid_until INTEGER,
    note        TEXT NOT NULL DEFAULT '',
    actor_id    TEXT NOT NULL REFERENCES actors(id),
    chain       TEXT NOT NULL,
    at          INTEGER NOT NULL,
    PRIMARY KEY (request_id, seat_no, vote_rev),
    FOREIGN KEY (request_id, seat_no) REFERENCES seats(request_id, seat_no)
);

CREATE TABLE result_revisions (
    request_id  TEXT NOT NULL REFERENCES requests(id),
    revision    INTEGER NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('approved', 'rejected', 'lapsed')),
    scope       TEXT,
    valid_until INTEGER,
    reason      TEXT NOT NULL,
    tally       TEXT NOT NULL,
    at          INTEGER NOT NULL,
    PRIMARY KEY (request_id, revision)
);

CREATE TABLE audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    actor_kind  TEXT NOT NULL,
    actor_id    TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_action ON audit(action, at);
