-- OIDC sign-in, sessions and CLI login (spec §5.1).

ALTER TABLE actors ADD COLUMN oidc_iss TEXT;
ALTER TABLE actors ADD COLUMN oidc_sub TEXT;
ALTER TABLE actors ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE actors ADD COLUMN last_login_at INTEGER;
CREATE UNIQUE INDEX actors_oidc ON actors(oidc_iss, oidc_sub) WHERE oidc_iss IS NOT NULL;

-- Browser sessions. The cookie holds a random token; only its hash is kept.
CREATE TABLE sessions (
    id_hash    TEXT PRIMARY KEY,
    human_id   TEXT NOT NULL REFERENCES actors(id),
    created_at INTEGER NOT NULL,
    auth_time  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    csrf       TEXT NOT NULL
);
CREATE INDEX sessions_human ON sessions(human_id);
CREATE INDEX sessions_expiry ON sessions(expires_at);

-- In-flight OIDC authorization requests, keyed by the state parameter's
-- hash. payload keeps a form across a step-up round trip.
CREATE TABLE oidc_flows (
    state_hash TEXT PRIMARY KEY,
    nonce      TEXT NOT NULL,
    verifier   TEXT NOT NULL,
    return_to  TEXT NOT NULL,
    payload    TEXT,
    created_at INTEGER NOT NULL
);

-- One-time codes handed to `approval login`'s localhost listener and
-- exchanged (with the PKCE verifier) for an aph_ token.
CREATE TABLE cli_logins (
    code_hash  TEXT PRIMARY KEY,
    human_id   TEXT NOT NULL REFERENCES actors(id),
    challenge  TEXT NOT NULL,
    auth_time  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
