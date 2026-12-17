-- Standing requests, delegation, roles and actor lifecycle (spec §4.1, §4.3, §5).

ALTER TABLE actors ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE actors ADD COLUMN approved_by TEXT;
ALTER TABLE actors ADD COLUMN approved_at INTEGER;
-- OIDC claims from the last sign-in (JSON object), for requester and
-- auto-approve matching.
ALTER TABLE actors ADD COLUMN claims TEXT;

-- auth_time is when the human last proved who they are (OIDC sign-in, or
-- the admin issuing the token). Votes check it for step-up.
ALTER TABLE tokens ADD COLUMN auth_time INTEGER;

CREATE TABLE standing_requests (
    id                  TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL REFERENCES clients(id),
    key                 TEXT NOT NULL UNIQUE,
    owner_id            TEXT NOT NULL REFERENCES actors(id),
    panel               TEXT NOT NULL,          -- JSON array of human ids
    quorum              INTEGER NOT NULL,
    veto                INTEGER NOT NULL,
    min_human_approvals INTEGER NOT NULL,
    title               TEXT NOT NULL,
    question            TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    scope               TEXT NOT NULL,          -- scope.Schema JSON; requested = the most a case may ask
    duration            TEXT,                   -- scope.DurationPolicy JSON; requested = the maximum
    default_expiry_ms   INTEGER,
    fresh_auth_ms       INTEGER,
    requesters          TEXT,                   -- JSON {humans, agents, claims}
    workflow            TEXT,                   -- workflow instance name
    created_at          INTEGER NOT NULL,
    archived_at         INTEGER
);

ALTER TABLE requests ADD COLUMN standing_id TEXT REFERENCES standing_requests(id);
ALTER TABLE requests ADD COLUMN requested_by TEXT REFERENCES actors(id);
ALTER TABLE requests ADD COLUMN fresh_auth_ms INTEGER;
ALTER TABLE requests ADD COLUMN callback TEXT;
ALTER TABLE requests ADD COLUMN renews TEXT;

CREATE INDEX requests_standing ON requests(standing_id, state);

CREATE TABLE delegations (
    id           TEXT PRIMARY KEY,
    delegator_id TEXT NOT NULL REFERENCES actors(id),
    delegate_id  TEXT NOT NULL REFERENCES actors(id),
    scope_kind   TEXT NOT NULL CHECK (scope_kind IN ('request', 'standing')),
    scope_id     TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    revoked_at   INTEGER
);

-- One live delegation per delegator and scope.
CREATE UNIQUE INDEX delegations_live ON delegations(delegator_id, scope_kind, scope_id) WHERE revoked_at IS NULL;
CREATE INDEX delegations_scope ON delegations(scope_kind, scope_id) WHERE revoked_at IS NULL;
CREATE INDEX delegations_delegate ON delegations(delegate_id) WHERE revoked_at IS NULL;

CREATE TABLE escalation_skips (
    request_id TEXT NOT NULL REFERENCES requests(id),
    seat_no    INTEGER NOT NULL,
    actor_id   TEXT NOT NULL REFERENCES actors(id),
    note       TEXT NOT NULL DEFAULT '',
    at         INTEGER NOT NULL,
    PRIMARY KEY (request_id, seat_no, actor_id)
);

CREATE TABLE roles (
    actor_id   TEXT NOT NULL REFERENCES actors(id),
    role       TEXT NOT NULL CHECK (role IN ('admin', 'actor_admin', 'view_all')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (actor_id, role)
);

-- The sign-in a vote was made under (step-up, spec §5.1) and, for verified
-- approvals, the IdP-signed ID token (spec §9.6).
ALTER TABLE votes ADD COLUMN auth_time INTEGER;
ALTER TABLE votes ADD COLUMN evidence TEXT;
