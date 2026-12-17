-- Votes by actor (vote history, "Voted" tab) and audit by target
-- (a request's or actor's history page), newest first.
CREATE INDEX votes_actor ON votes(actor_id, request_id);
CREATE INDEX audit_target ON audit(target_id, id);
