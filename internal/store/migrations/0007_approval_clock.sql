-- "For up to D" and "until T" are separate limits (spec §4.5). A duration
-- counts from requests.approved_at, when enough people first approved; a
-- vote's until is a fixed time.
ALTER TABLE votes RENAME COLUMN valid_until TO until;
ALTER TABLE votes ADD COLUMN duration_ms INTEGER;
ALTER TABLE requests ADD COLUMN approved_at INTEGER;

UPDATE requests SET approved_at = (
    SELECT min(v.at) FROM result_revisions v WHERE v.request_id = requests.id AND v.status = 'approved');

-- Approvals already counted keep the end they were given. Those still
-- waiting for others become durations, which haven't started.
UPDATE votes SET duration_ms = until - at, until = NULL
WHERE until > at AND request_id IN (SELECT id FROM requests WHERE state = 'pending');
