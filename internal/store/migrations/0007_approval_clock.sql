-- "For up to D" and "until T" are separate limits (spec §4.5). A duration
-- counts from requests.approved_at, when enough people first approved; a
-- vote's until is a fixed time.
ALTER TABLE votes RENAME COLUMN valid_until TO until;
ALTER TABLE votes ADD COLUMN duration_ms INTEGER;
ALTER TABLE requests ADD COLUMN approved_at INTEGER;

UPDATE requests SET approved_at = (
    SELECT min(v.at) FROM result_revisions v WHERE v.request_id = requests.id AND v.status = 'approved');

-- Requests that need several approvals and have no expiry get the new
-- default, so that an approval doesn't wait forever to start its clock.
UPDATE requests SET expires_at = (unixepoch() + 86400) * 1000
WHERE expires_at IS NULL AND approved_at IS NULL AND quorum > 1 AND state IN ('pending', 'rejected');

-- Approvals already counted, and those that have run out, keep the end they
-- were given. Live ones still waiting for others become durations, which
-- haven't started.
UPDATE votes SET duration_ms = until - at, until = NULL
WHERE until > at AND until > unixepoch() * 1000 AND request_id IN (SELECT id FROM requests WHERE state = 'pending');
