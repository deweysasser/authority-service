-- Workflows, executors and grants (spec §9, §4.7).

CREATE TABLE workflow_instances (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    type           TEXT NOT NULL,
    executor_group TEXT NOT NULL,
    config         TEXT NOT NULL DEFAULT '{}', -- non-secret, for display
    limits         TEXT NOT NULL DEFAULT '{}',
    capabilities   TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE TABLE executors (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL CHECK (state IN ('pending', 'active', 'suspended', 'rejected')),
    groups       TEXT NOT NULL DEFAULT '[]',
    version      TEXT NOT NULL DEFAULT '',
    last_seen_at INTEGER,
    created_at   INTEGER NOT NULL,
    approved_by  TEXT
);

CREATE TABLE grants (
    id           TEXT PRIMARY KEY,
    request_id   TEXT NOT NULL UNIQUE REFERENCES requests(id),
    instance_id  TEXT NOT NULL REFERENCES workflow_instances(id),
    requester_id TEXT REFERENCES actors(id),
    state        TEXT NOT NULL,
    installed    TEXT,          -- the last outcome's non-secret record
    artifact_enc BLOB,          -- sealed; deleted at revoke
    details      TEXT NOT NULL DEFAULT '',
    valid_until  INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    active_since INTEGER,
    last_error   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX grants_instance ON grants(instance_id, state);

-- Tasks of one grant run one at a time, in seq order.
CREATE TABLE grant_tasks (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    id               TEXT NOT NULL UNIQUE,
    grant_id         TEXT NOT NULL REFERENCES grants(id),
    kind             TEXT NOT NULL CHECK (kind IN ('grant', 'update', 'revoke')),
    state            TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'done', 'failed', 'superseded')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_at          INTEGER NOT NULL,
    lease_id         TEXT UNIQUE,
    lease_expires_at INTEGER,
    executor_id      TEXT REFERENCES executors(id),
    created_at       INTEGER NOT NULL,
    leased_at        INTEGER,
    done_at          INTEGER,
    last_error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX grant_tasks_open ON grant_tasks(state, next_at);
CREATE INDEX grant_tasks_grant ON grant_tasks(grant_id, state);
