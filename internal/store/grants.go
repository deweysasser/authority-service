package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deweysasser/authority-service/internal/result"
	"github.com/deweysasser/authority-service/internal/workflow"
)

// Grant execution defaults (spec §9.2).
const (
	DefaultGrantRetryLimit  = 15 * time.Minute
	DefaultRevokeAlertAfter = 5 * time.Minute
	LeaseTTL                = 2 * time.Minute
	MaxArtifactBytes        = 64 << 10
	MaxInstalledBytes       = 16 << 10
	MaxGrantDetail          = 2000
	PurposeArtifact         = "grant-artifact"
	ReasonRelinquished      = "relinquished"
)

// ErrLeaseGone is a stale or unknown lease (fencing: HTTP 410).
var ErrLeaseGone = errors.New("lease gone")

// GrantPolicy tunes retries.
type GrantPolicy struct {
	RetryLimit  time.Duration // grant/update give up after this (then failed)
	RevokeAlert time.Duration // revoke is revoke_failed after this
}

// SetGrantPolicy sets the retry policy (zero fields keep the defaults).
func (s *Store) SetGrantPolicy(p GrantPolicy) {
	if p.RetryLimit > 0 {
		s.grantPolicy.RetryLimit = p.RetryLimit
	}
	if p.RevokeAlert > 0 {
		s.grantPolicy.RevokeAlert = p.RevokeAlert
	}
}

func (s *Store) policy() GrantPolicy {
	p := s.grantPolicy
	if p.RetryLimit <= 0 {
		p.RetryLimit = DefaultGrantRetryLimit
	}
	if p.RevokeAlert <= 0 {
		p.RevokeAlert = DefaultRevokeAlertAfter
	}
	return p
}

// Grant is the execution state of one approved, workflow-backed request.
type Grant struct {
	ID         string        `json:"id"`
	RequestID  string        `json:"-"`
	Instance   string        `json:"instance"`
	Type       string        `json:"type"`
	Caps       workflow.Caps `json:"capabilities"`
	State      string        `json:"state"`
	Installed  any           `json:"installed,omitempty"`
	Details    string        `json:"details,omitempty"`
	ValidUntil *time.Time    `json:"valid_until,omitempty"`
	Since      *time.Time    `json:"active_since,omitempty"`
	LastError  string        `json:"last_error,omitempty"`
	Artifact   bool          `json:"has_artifact"`
	Requester  string        `json:"-"`
	Updated    time.Time     `json:"updated_at"`
}

func backoff(attempts int) time.Duration {
	d := 10 * time.Second
	for i := 1; i < attempts && d < 5*time.Minute; i++ {
		d *= 2
	}
	return min(d, 5*time.Minute)
}

// requestWorkflow returns the instance id of a workflow-backed request.
func requestWorkflow(ctx context.Context, q querier, requestID string) (instanceID string, ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT i.id FROM requests r JOIN standing_requests s ON s.id = r.standing_id
		JOIN workflow_instances i ON i.name = s.workflow WHERE r.id = ? AND s.workflow IS NOT NULL`, requestID).Scan(&instanceID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return instanceID, err == nil, err
}

// queueTask adds a task for a grant, superseding queued ones. Tasks of a
// grant run in order; a leased one finishes first.
func (s *Store) queueTask(ctx context.Context, tx *sql.Tx, grantID, kind string) error {
	now := toMS(s.now())
	// A queued revoke is never superseded by a grant or update: it takes
	// back what is installed (a failed grant's cleanup, say) and runs
	// first, since tasks of a grant run in order.
	q := `UPDATE grant_tasks SET state = 'superseded', done_at = ? WHERE grant_id = ? AND state = 'queued'`
	if kind != workflow.KindRevoke {
		q += ` AND kind != 'revoke'`
	}
	if _, err := tx.ExecContext(ctx, q, now, grantID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO grant_tasks (id, grant_id, kind, state, next_at, created_at)
		VALUES (?,?,?,?,?,?)`, newID(), grantID, kind, "queued", now, now); err != nil {
		return err
	}
	return s.emit(ctx, tx, Event{Kind: EvGrant, Status: "queued"})
}

func (s *Store) setGrantState(ctx context.Context, tx *sql.Tx, grantID, requestID, state, prev string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE grants SET state = ?, updated_at = ? WHERE id = ?`,
		state, toMS(s.now()), grantID); err != nil {
		return err
	}
	return s.emit(ctx, tx, Event{Kind: EvGrant, RequestID: requestID, Status: state, PrevStatus: prev})
}

// planGrants is the transactional hook that turns result changes into
// grant tasks (spec §9.2): they are never lost.
func (s *Store) planGrants(ctx context.Context, tx *sql.Tx, ev Event) error {
	if ev.Kind != EvResult {
		return nil
	}
	inst, ok, err := requestWorkflow(ctx, tx, ev.RequestID)
	if err != nil || !ok {
		return err
	}
	var gid, state string
	var installed sql.NullString
	var leased int
	err = tx.QueryRowContext(ctx, `SELECT id, state, installed,
		(SELECT count(*) FROM grant_tasks t WHERE t.grant_id = g.id AND t.state = 'leased')
		FROM grants g WHERE request_id = ?`, ev.RequestID).Scan(&gid, &state, &installed, &leased)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	now := toMS(s.now())
	switch ev.Status {
	case string(result.Approved):
		var vu sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT result_valid_until FROM requests WHERE id = ?`, ev.RequestID).
			Scan(&vu); err != nil {
			return err
		}
		if !exists {
			var requester sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT requested_by FROM requests WHERE id = ?`, ev.RequestID).
				Scan(&requester); err != nil {
				return err
			}
			gid = newID()
			if _, err := tx.ExecContext(ctx, `INSERT INTO grants (id, request_id, instance_id, requester_id, state,
				valid_until, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)`,
				gid, ev.RequestID, inst, requester, workflow.StateProvisioning, vu, now, now); err != nil {
				return err
			}
			if err := s.emit(ctx, tx, Event{Kind: EvGrant, RequestID: ev.RequestID, Status: workflow.StateProvisioning}); err != nil {
				return err
			}
			return s.queueTask(ctx, tx, gid, workflow.KindGrant)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET valid_until = ?, updated_at = ? WHERE id = ?`, vu, now, gid); err != nil {
			return err
		}
		switch state {
		case workflow.StateActive, workflow.StateUpdating:
			if err := s.setGrantState(ctx, tx, gid, ev.RequestID, workflow.StateUpdating, state); err != nil {
				return err
			}
			return s.queueTask(ctx, tx, gid, workflow.KindUpdate)
		case workflow.StateProvisioning:
			// A queued grant task reads the current result when leased; a
			// running one is followed by an update.
			if leased > 0 {
				return s.queueTask(ctx, tx, gid, workflow.KindUpdate)
			}
		case workflow.StateFailed:
			// A new approval revision tries again.
			if err := s.setGrantState(ctx, tx, gid, ev.RequestID, workflow.StateProvisioning, state); err != nil {
				return err
			}
			return s.queueTask(ctx, tx, gid, workflow.KindGrant)
		}
		// Revoking: finishRevoke re-provisions if the result is approved by then.
		return nil
	case string(result.Rejected), string(result.Lapsed):
		if !exists {
			return nil
		}
		return s.startRevoke(ctx, tx, gid, ev.RequestID, state, installed.Valid, leased > 0)
	}
	return nil
}

func (s *Store) startRevoke(ctx context.Context, tx *sql.Tx, gid, requestID, state string, installed, leased bool) error {
	switch state {
	case workflow.StateRevoking, workflow.StateRevoked, workflow.StateRevokeFailed:
		return nil
	}
	var tried int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM grant_tasks WHERE grant_id = ? AND (attempts > 0 OR state = 'leased')`,
		gid).Scan(&tried); err != nil {
		return err
	}
	if !installed && !leased && tried == 0 {
		// Nothing was ever attempted: nothing to take back.
		if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'superseded', done_at = ?
			WHERE grant_id = ? AND state = 'queued'`, toMS(s.now()), gid); err != nil {
			return err
		}
		return s.finishRevoke(ctx, tx, gid, requestID, state)
	}
	if err := s.setGrantState(ctx, tx, gid, requestID, workflow.StateRevoking, state); err != nil {
		return err
	}
	return s.queueTask(ctx, tx, gid, workflow.KindRevoke)
}

func (s *Store) finishRevoke(ctx context.Context, tx *sql.Tx, gid, requestID, prev string) error {
	// Nothing is installed now. What comes next depends on the result as
	// it stands, not on how the grant got here.
	var rst string
	var rvu sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT state, result_valid_until FROM requests WHERE id = ?`, requestID).
		Scan(&rst, &rvu); err != nil {
		return err
	}
	live := rst == ReqApproved && (!rvu.Valid || rvu.Int64 > toMS(s.now()))
	if !live {
		// Rejected, lapsed or ended: revoked, and the request closes. A
		// failure's reason stays on record.
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET installed = NULL, artifact_enc = NULL WHERE id = ?`, gid); err != nil {
			return err
		}
		if err := s.setGrantState(ctx, tx, gid, requestID, workflow.StateRevoked, prev); err != nil {
			return err
		}
		if rst == ReqApproved || rst == ReqRejected {
			return s.closeTx(ctx, tx, System, requestID, nil, "grant revoked")
		}
		return nil
	}
	// Still approved. The cleanup after a failed grant or update (its last
	// grant/update task failed) leaves the grant failed, so Retry is
	// offered; otherwise it was approved again while the revoke ran, and is
	// provisioned afresh.
	var lastFailed bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT state = 'failed' FROM grant_tasks
		WHERE grant_id = ? AND kind != 'revoke' ORDER BY seq DESC LIMIT 1), 0)`, gid).Scan(&lastFailed); err != nil {
		return err
	}
	if prev == workflow.StateFailed || (prev == workflow.StateRevokeFailed && lastFailed) {
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET installed = NULL, artifact_enc = NULL WHERE id = ?`, gid); err != nil {
			return err
		}
		if prev != workflow.StateFailed {
			return s.setGrantState(ctx, tx, gid, requestID, workflow.StateFailed, prev)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE grants SET installed = NULL, artifact_enc = NULL, last_error = '' WHERE id = ?`,
		gid); err != nil {
		return err
	}
	if err := s.setGrantState(ctx, tx, gid, requestID, workflow.StateProvisioning, prev); err != nil {
		return err
	}
	return s.queueTask(ctx, tx, gid, workflow.KindGrant)
}

// ---- Executor API ----

// executorGroups returns an active executor's groups.
func (s *Store) executorGroups(ctx context.Context, q querier, id string) ([]string, error) {
	var state, groups string
	if err := q.QueryRowContext(ctx, `SELECT state, groups FROM executors WHERE id = ?`, id).Scan(&state, &groups); err != nil {
		return nil, ErrNotFound
	}
	if state != StateActive {
		return nil, ErrForbidden
	}
	var gs []string
	_ = json.Unmarshal([]byte(groups), &gs)
	return gs, nil
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// ClaimTask leases the next ready task for an executor, limited to its
// groups and, if given, to the instances it runs. nil means none.
func (s *Store) ClaimTask(ctx context.Context, executorID, version string, instances []string) (*workflow.Task, error) {
	var task *workflow.Task
	err := s.write(ctx, func(tx *sql.Tx) error {
		now := s.now()
		groups, err := s.executorGroups(ctx, tx, executorID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE executors SET last_seen_at = ?, version = COALESCE(NULLIF(?, ''), version) WHERE id = ?`,
			toMS(now), truncate(version, 100), executorID); err != nil {
			return err
		}
		if len(groups) == 0 {
			return nil
		}
		q := `SELECT t.id, t.kind, t.grant_id, g.request_id, i.name, i.type, g.installed, g.requester_id
			FROM grant_tasks t JOIN grants g ON g.id = t.grant_id JOIN workflow_instances i ON i.id = g.instance_id
			WHERE (t.state = 'queued' OR (t.state = 'leased' AND t.lease_expires_at < ?)) AND t.next_at <= ?
			  AND i.executor_group IN (` + placeholders(len(groups)) + `)
			  AND t.seq = (SELECT min(o.seq) FROM grant_tasks o WHERE o.grant_id = t.grant_id AND o.state IN ('queued', 'leased'))`
		args := []any{toMS(now), toMS(now)}
		for _, g := range groups {
			args = append(args, g)
		}
		if len(instances) > 0 {
			q += ` AND i.name IN (` + placeholders(len(instances)) + `)`
			for _, n := range instances {
				args = append(args, n)
			}
		}
		q += ` ORDER BY t.next_at, t.seq LIMIT 1`
		var t workflow.Task
		var taskID string
		var installed, requester sql.NullString
		err = tx.QueryRowContext(ctx, q, args...).Scan(&taskID, &t.Kind, &t.GrantID, &t.RequestID, &t.Instance, &t.Type,
			&installed, &requester)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if installed.Valid {
			t.Installed = json.RawMessage(installed.String)
		}
		if t.Kind != workflow.KindRevoke {
			req, err := loadRequest(ctx, tx, t.RequestID, s.now())
			if err != nil {
				return err
			}
			if req.Result == nil || req.Result.Status != string(result.Approved) {
				// The result moved on; a revoke follows.
				_, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'superseded', done_at = ? WHERE id = ?`,
					toMS(now), taskID)
				return err
			}
			t.Scope, t.ValidUntil = req.Result.Scope, req.Result.ValidUntil
			if err := attachEvidence(ctx, tx, &t, &req); err != nil {
				return err
			}
			t.PublicKey = workflow.String(req.Result.Scope, PublicKeyField)
			if t.PublicKey == "" {
				for _, f := range req.Scope.Fields {
					if f.Name == PublicKeyField {
						_ = json.Unmarshal(f.Requested, &t.PublicKey)
					}
				}
			}
		}
		if requester.Valid {
			var iss, sub sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT id, name, kind, COALESCE(email, ''), oidc_iss, oidc_sub FROM actors WHERE id = ?`,
				requester.String).Scan(&t.Requester.ID, &t.Requester.Name, &t.Requester.Kind, &t.Requester.Email, &iss, &sub); err != nil {
				return err
			}
			t.Requester.Issuer, t.Requester.Subject = iss.String, sub.String
		}
		t.LeaseID = newID()
		t.ExpiresAt = now.Add(LeaseTTL)
		if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'leased', lease_id = ?, lease_expires_at = ?,
			executor_id = ?, leased_at = ?, attempts = attempts + 1 WHERE id = ?`,
			t.LeaseID, toMS(t.ExpiresAt), executorID, toMS(now), taskID); err != nil {
			return err
		}
		task = &t
		return nil
	})
	return task, err
}

type lease struct {
	taskID, grantID, requestID, kind, instance, gstate string
	attempts                                           int
	created                                            time.Time
	current                                            bool // no newer task waits
}

// leaseFor finds a live lease held by the executor (fencing).
func (s *Store) leaseFor(ctx context.Context, tx *sql.Tx, executorID, leaseID string) (lease, error) {
	var l lease
	var exp, created int64
	err := tx.QueryRowContext(ctx, `SELECT t.id, t.grant_id, g.request_id, t.kind, i.name, g.state, t.attempts,
		t.lease_expires_at, t.created_at,
		NOT EXISTS (SELECT 1 FROM grant_tasks o WHERE o.grant_id = t.grant_id AND o.seq > t.seq AND o.state = 'queued')
		FROM grant_tasks t JOIN grants g ON g.id = t.grant_id JOIN workflow_instances i ON i.id = g.instance_id
		WHERE t.lease_id = ? AND t.executor_id = ? AND t.state = 'leased'`, leaseID, executorID).
		Scan(&l.taskID, &l.grantID, &l.requestID, &l.kind, &l.instance, &l.gstate, &l.attempts, &exp, &created, &l.current)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && exp < toMS(s.now())) {
		return lease{}, ErrLeaseGone
	}
	if err != nil {
		return lease{}, err // a database error is not a lost lease
	}
	l.created = fromMS(created)
	return l, nil
}

// Heartbeat extends a lease.
func (s *Store) Heartbeat(ctx context.Context, executorID, leaseID string) (time.Time, error) {
	exp := s.now().Add(LeaseTTL)
	err := s.write(ctx, func(tx *sql.Tx) error {
		if _, err := s.leaseFor(ctx, tx, executorID, leaseID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET lease_expires_at = ? WHERE lease_id = ?`, toMS(exp), leaseID)
		return err
	})
	return exp, err
}

// CompleteTask records a task's outcome.
func (s *Store) CompleteTask(ctx context.Context, executorID, leaseID string, out workflow.Outcome) error {
	if len(out.Installed) > MaxInstalledBytes || (len(out.Installed) > 0 && !json.Valid(out.Installed)) {
		return invalid("installed must be JSON under %d bytes", MaxInstalledBytes)
	}
	if len(out.Artifact) > MaxArtifactBytes {
		return invalid("artifact over %d bytes", MaxArtifactBytes)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		l, err := s.leaseFor(ctx, tx, executorID, leaseID)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'done', done_at = ?, lease_id = NULL, last_error = ''
			WHERE id = ?`, toMS(now), l.taskID); err != nil {
			return err
		}
		labels := map[string]string{"instance": l.instance, "kind": l.kind, "result": "ok"}
		if err := s.emit(ctx, tx, Event{Kind: EvGrantTask, Labels: labels, Value: now.Sub(l.created).Seconds()}); err != nil {
			return err
		}
		auditDetail := map[string]any{"instance": l.instance, "grant": l.grantID}
		if len(out.Installed) > 0 {
			var inst any
			_ = json.Unmarshal(out.Installed, &inst)
			auditDetail["installed"] = inst
		}
		if l.kind == workflow.KindRevoke {
			if err := s.audit(ctx, tx, By{Kind: "executor", ID: executorID}, "grant.revoke", "request", l.requestID, auditDetail); err != nil {
				return err
			}
			if !l.current {
				return nil
			}
			return s.finishRevoke(ctx, tx, l.grantID, l.requestID, l.gstate)
		}
		var inst sql.NullString
		if len(out.Installed) > 0 {
			inst = sql.NullString{String: string(out.Installed), Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET installed = ?, details = ?, last_error = '', updated_at = ?
			WHERE id = ?`, inst, truncate(out.Details, MaxGrantDetail), toMS(now), l.grantID); err != nil {
			return err
		}
		action := "grant.provision"
		if l.kind == workflow.KindUpdate {
			action = "grant.update"
		}
		if err := s.audit(ctx, tx, By{Kind: "executor", ID: executorID}, action, "request", l.requestID, auditDetail); err != nil {
			return err
		}
		if !l.current {
			return nil // a newer task (update or revoke) follows
		}
		var art []byte
		if out.Artifact != "" {
			if s.sealer == nil {
				return s.failGrant(ctx, tx, l, "the server has no --secret-key-file to store the artifact")
			}
			if art, err = s.sealer.Seal(PurposeArtifact+":"+l.grantID, []byte(out.Artifact)); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET artifact_enc = ?, active_since = COALESCE(active_since, ?)
			WHERE id = ?`, art, toMS(now), l.grantID); err != nil {
			return err
		}
		return s.setGrantState(ctx, tx, l.grantID, l.requestID, workflow.StateActive, l.gstate)
	})
}

// FailTask records a failed task: retry with backoff, or give up (grant
// and update only; revoke never gives up).
func (s *Store) FailTask(ctx context.Context, executorID, leaseID string, f workflow.Failure) error {
	reason := truncate(strings.ToValidUTF8(f.Reason, "?"), MaxGrantDetail)
	return s.write(ctx, func(tx *sql.Tx) error {
		l, err := s.leaseFor(ctx, tx, executorID, leaseID)
		if err != nil {
			return err
		}
		now := s.now()
		pol := s.policy()
		labels := map[string]string{"instance": l.instance, "kind": l.kind, "result": "failed"}
		if err := s.emit(ctx, tx, Event{Kind: EvGrantTask, Labels: labels, Value: now.Sub(l.created).Seconds()}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET last_error = ?, updated_at = ? WHERE id = ?`,
			reason, toMS(now), l.grantID); err != nil {
			return err
		}
		giveUp := l.kind != workflow.KindRevoke && (!f.Retryable || now.Sub(l.created) >= pol.RetryLimit)
		if giveUp {
			if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'failed', done_at = ?, lease_id = NULL, last_error = ?
				WHERE id = ?`, toMS(now), reason, l.taskID); err != nil {
				return err
			}
			if !l.current {
				return nil
			}
			return s.failGrant(ctx, tx, l, reason)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'queued', lease_id = NULL, lease_expires_at = NULL,
			next_at = ?, last_error = ? WHERE id = ?`, toMS(now.Add(backoff(l.attempts))), reason, l.taskID); err != nil {
			return err
		}
		if l.kind == workflow.KindRevoke && l.gstate != workflow.StateRevokeFailed &&
			(!f.Retryable || now.Sub(l.created) >= pol.RevokeAlert) {
			if err := s.audit(ctx, tx, By{Kind: "executor", ID: executorID}, "grant.revoke_fail", "request", l.requestID,
				map[string]any{"instance": l.instance, "grant": l.grantID}); err != nil {
				return err
			}
			return s.setGrantState(ctx, tx, l.grantID, l.requestID, workflow.StateRevokeFailed, l.gstate)
		}
		return nil
	})
}

func (s *Store) failGrant(ctx context.Context, tx *sql.Tx, l lease, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE grants SET last_error = ? WHERE id = ?`, reason, l.grantID); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, System, "grant.fail", "request", l.requestID,
		map[string]any{"instance": l.instance, "grant": l.grantID}); err != nil {
		return err
	}
	if err := s.setGrantState(ctx, tx, l.grantID, l.requestID, workflow.StateFailed, l.gstate); err != nil {
		return err
	}
	// Fail closed: whatever a partial grant or an earlier, wider scope
	// left installed is taken back; the grant stays failed. Nothing to
	// take back if no executor ever touched it.
	var touched bool
	if err := tx.QueryRowContext(ctx, `SELECT installed IS NOT NULL OR EXISTS (SELECT 1 FROM grant_tasks t
		WHERE t.grant_id = g.id AND (t.attempts > 0 OR t.state = 'leased')) FROM grants g WHERE id = ?`, l.grantID).
		Scan(&touched); err != nil {
		return err
	}
	if !touched {
		return nil
	}
	return s.queueTask(ctx, tx, l.grantID, workflow.KindRevoke)
}

// RunGrantTimers marks revokes that have waited too long (never leased, or
// leased and lost) as revoke_failed, so the alarm fires even when no
// executor reports a failure.
func (s *Store) RunGrantTimers(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := s.failStuckTasks(ctx, tx); err != nil {
			return err
		}
		cutoff := toMS(s.now().Add(-s.policy().RevokeAlert))
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT g.id, g.request_id FROM grants g JOIN grant_tasks t ON t.grant_id = g.id
			WHERE g.state IN ('revoking', 'failed') AND t.kind = 'revoke' AND t.state IN ('queued', 'leased') AND t.created_at < ?`, cutoff)
		if err != nil {
			return err
		}
		type pair struct{ g, r string }
		var ps []pair
		for rows.Next() {
			var p pair
			if err := rows.Scan(&p.g, &p.r); err != nil {
				rows.Close()
				return err
			}
			ps = append(ps, p)
		}
		if err := closeRows(rows); err != nil {
			return err
		}
		for _, p := range ps {
			if err := s.audit(ctx, tx, System, "grant.revoke_fail", "request", p.r, map[string]any{"grant": p.g}); err != nil {
				return err
			}
			if err := s.setGrantState(ctx, tx, p.g, p.r, workflow.StateRevokeFailed, ""); err != nil {
				return err
			}
		}
		return nil
	})
}

// failStuckTasks gives up grant and update tasks no executor finished
// within the retry limit (none claimed them, or their executor keeps
// dying): the grant fails and the requester hears of it.
func (s *Store) failStuckTasks(ctx context.Context, tx *sql.Tx) error {
	now := s.now()
	rows, err := tx.QueryContext(ctx, `SELECT t.id, t.grant_id, g.request_id, t.kind, i.name, g.state, t.attempts, t.created_at
		FROM grant_tasks t JOIN grants g ON g.id = t.grant_id JOIN workflow_instances i ON i.id = g.instance_id
		WHERE t.kind IN ('grant', 'update') AND t.created_at < ?
		  AND (t.state = 'queued' OR (t.state = 'leased' AND t.lease_expires_at < ?))
		  AND g.state IN ('provisioning', 'updating')`, toMS(now.Add(-s.policy().RetryLimit)), toMS(now))
	if err != nil {
		return err
	}
	var ls []lease
	for rows.Next() {
		var l lease
		var created int64
		if err := rows.Scan(&l.taskID, &l.grantID, &l.requestID, &l.kind, &l.instance, &l.gstate, &l.attempts, &created); err != nil {
			_ = rows.Close()
			return err
		}
		l.created, l.current = fromMS(created), true
		ls = append(ls, l)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	const reason = "no executor completed the task within the retry limit"
	failed := map[string]bool{}
	for _, l := range ls {
		if _, err := tx.ExecContext(ctx, `UPDATE grant_tasks SET state = 'failed', done_at = ?, lease_id = NULL, last_error = ?
			WHERE id = ?`, toMS(now), reason, l.taskID); err != nil {
			return err
		}
		if failed[l.grantID] {
			continue // one failure (audit, event, cleanup) per grant
		}
		failed[l.grantID] = true
		if err := s.failGrant(ctx, tx, l, reason); err != nil {
			return err
		}
	}
	return nil
}

// ActiveGrants lists an instance's grants that may be installed, for
// reconcile, after the grant id cursor. The executor must be in the
// instance's group.
func (s *Store) ActiveGrants(ctx context.Context, executorID, instance, after string, limit int) ([]workflow.ActiveGrant, error) {
	groups, err := s.executorGroups(ctx, s.r, executorID)
	if err != nil {
		return nil, err
	}
	in, err := s.InstanceByName(ctx, instance)
	if err != nil {
		return nil, err
	}
	member := false
	for _, g := range groups {
		member = member || g == in.Group
	}
	if !member {
		return nil, ErrNotFound
	}
	// Everything not finally revoked counts: a grant still provisioning or
	// failing to revoke must not be "reconciled" behind its task's back.
	rows, err := s.r.QueryContext(ctx, `SELECT id, request_id, state, valid_until, installed FROM grants
		WHERE instance_id = ? AND state NOT IN ('revoked') AND id > ? ORDER BY id LIMIT ?`, in.ID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []workflow.ActiveGrant{}
	for rows.Next() {
		var g workflow.ActiveGrant
		var vu sql.NullInt64
		var inst sql.NullString
		if err := rows.Scan(&g.GrantID, &g.RequestID, &g.State, &vu, &inst); err != nil {
			return nil, err
		}
		g.ValidUntil = ptrMS(vu)
		if inst.Valid {
			g.Installed = json.RawMessage(inst.String)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GrantFor returns a request's grant (ErrNotFound if it has none).
func (s *Store) GrantFor(ctx context.Context, requestID string) (Grant, error) {
	var g Grant
	var inst, requester sql.NullString
	var vu, since sql.NullInt64
	var art []byte
	var updated int64
	var caps string
	err := s.r.QueryRowContext(ctx, `SELECT g.id, g.request_id, i.name, i.type, i.capabilities, g.state, g.installed, g.details,
		g.valid_until, g.active_since, g.last_error, g.artifact_enc, g.requester_id, g.updated_at
		FROM grants g JOIN workflow_instances i ON i.id = g.instance_id WHERE g.request_id = ?`, requestID).
		Scan(&g.ID, &g.RequestID, &g.Instance, &g.Type, &caps, &g.State, &inst, &g.Details, &vu, &since, &g.LastError, &art,
			&requester, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, ErrNotFound
	}
	if err != nil {
		return Grant{}, err
	}
	_ = json.Unmarshal([]byte(caps), &g.Caps)
	if inst.Valid {
		_ = json.Unmarshal([]byte(inst.String), &g.Installed)
	}
	g.ValidUntil, g.Since, g.Artifact, g.Requester, g.Updated = ptrMS(vu), ptrMS(since), len(art) > 0, requester.String, fromMS(updated)
	return g, nil
}

// InstanceForRequest returns the workflow instance behind a request, if any.
func (s *Store) InstanceForRequest(ctx context.Context, requestID string) (Instance, bool, error) {
	id, ok, err := requestWorkflow(ctx, s.r, requestID)
	if err != nil || !ok {
		return Instance{}, false, err
	}
	in, err := scanInstance(s.r.QueryRowContext(ctx, `SELECT `+instanceCols+` FROM workflow_instances WHERE id = ?`, id))
	return in, err == nil, err
}

// Artifact returns a grant's artifact to its requester.
func (s *Store) Artifact(ctx context.Context, p Principal, requestID string) (string, error) {
	var gid, state string
	var requester sql.NullString
	var art []byte
	err := s.r.QueryRowContext(ctx, `SELECT id, state, requester_id, artifact_enc FROM grants WHERE request_id = ?`, requestID).
		Scan(&gid, &state, &requester, &art)
	if err != nil || requester.String != p.ID || len(art) == 0 || state == workflow.StateRevoked {
		return "", ErrNotFound
	}
	if s.sealer == nil {
		return "", ErrNotFound
	}
	b, err := s.sealer.Open(PurposeArtifact+":"+gid, art)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Relinquish ends the requester's own approval now (spec §9.3): the result
// lapses and the grant is revoked.
func (s *Store) Relinquish(ctx context.Context, p Principal, requestID string) (Request, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		req, err := loadRequest(ctx, tx, requestID, s.now())
		if err != nil {
			return ErrNotFound
		}
		if req.RequestedBy == nil || req.RequestedBy.ID != p.ID {
			return ErrNotFound
		}
		if req.Result == nil || req.Result.Status != string(result.Approved) {
			return fmt.Errorf("%w: nothing to relinquish", ErrClosed)
		}
		if err := s.audit(ctx, tx, p.By(), "request.relinquish", "request", requestID, nil); err != nil {
			return err
		}
		return s.recordResult(ctx, tx, req, result.Result{Status: result.Lapsed, Reason: ReasonRelinquished}, s.now())
	})
	if err != nil {
		return Request{}, err
	}
	return s.Request(ctx, requestID)
}

// RetryGrant re-queues a failed grant while its result is still valid.
func (s *Store) RetryGrant(ctx context.Context, p Principal, isAdmin bool, requestID string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		req, err := loadRequest(ctx, tx, requestID, s.now())
		if err != nil {
			return ErrNotFound
		}
		if !isAdmin && (req.RequestedBy == nil || req.RequestedBy.ID != p.ID) {
			return ErrNotFound
		}
		var gid, state string
		if err := tx.QueryRowContext(ctx, `SELECT id, state FROM grants WHERE request_id = ?`, requestID).Scan(&gid, &state); err != nil {
			return ErrNotFound
		}
		if state != workflow.StateFailed {
			return fmt.Errorf("%w: the grant is %s", ErrConflict, state)
		}
		if req.Result == nil || req.Result.Status != string(result.Approved) ||
			(req.Result.ValidUntil != nil && !req.Result.ValidUntil.After(s.now())) {
			return fmt.Errorf("%w: the approval is no longer valid", ErrClosed)
		}
		if err := s.audit(ctx, tx, p.By(), "grant.retry", "request", requestID, map[string]any{"grant": gid}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET last_error = '' WHERE id = ?`, gid); err != nil {
			return err
		}
		if err := s.setGrantState(ctx, tx, gid, requestID, workflow.StateProvisioning, state); err != nil {
			return err
		}
		return s.queueTask(ctx, tx, gid, workflow.KindGrant)
	})
}

// GrantStats feeds approval_grants and approval_grants_revoke_failed.
func (s *Store) GrantStats(ctx context.Context) (map[[2]string]int, int, error) {
	return grantCounts(ctx, s.r)
}

// grantCounts counts live grants by instance and state, and the
// revoke_failed total.
func grantCounts(ctx context.Context, q Querier) (map[[2]string]int, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT i.name, g.state, count(*) FROM grants g
		JOIN workflow_instances i ON i.id = g.instance_id WHERE g.state != 'revoked' GROUP BY i.name, g.state`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[[2]string]int{}
	failed := 0
	for rows.Next() {
		var inst, state string
		var n int
		if err := rows.Scan(&inst, &state, &n); err != nil {
			return nil, 0, err
		}
		out[[2]string{inst, state}] = n
		if state == workflow.StateRevokeFailed {
			failed += n
		}
	}
	return out, failed, rows.Err()
}

// grantGauges adds approval_grants, approval_grants_revoke_failed,
// approval_executors and approval_executor_last_seen_seconds (spec §12).
func (s *Store) grantGauges(ctx context.Context, q Querier, st *Stats) error {
	counts, failed, err := grantCounts(ctx, q)
	if err != nil {
		return err
	}
	for k, n := range counts {
		st.Extra[fmt.Sprintf(`approval_grants{instance=%q,state=%q}`, k[0], k[1])] = float64(n)
	}
	st.Extra["approval_grants_revoke_failed"] = float64(failed)
	rows, err := q.QueryContext(ctx, `SELECT name, state, last_seen_at FROM executors`)
	if err != nil {
		return err
	}
	defer rows.Close()
	byState := map[string]int{}
	for rows.Next() {
		var name, state string
		var seen sql.NullInt64
		if err := rows.Scan(&name, &state, &seen); err != nil {
			return err
		}
		byState[state]++
		if state == StateActive && seen.Valid {
			st.Extra[fmt.Sprintf(`approval_executor_last_seen_seconds{executor=%q}`, name)] =
				s.now().Sub(fromMS(seen.Int64)).Seconds()
		}
	}
	for k, n := range byState {
		st.Extra[fmt.Sprintf(`approval_executors{state=%q}`, k)] = float64(n)
	}
	return rows.Err()
}

// GrantAlarm is a grant needing attention (failed or revoke_failed).
type GrantAlarm struct {
	RequestID string    `json:"request_id"`
	Title     string    `json:"title"`
	Instance  string    `json:"instance"`
	State     string    `json:"state"`
	LastError string    `json:"last_error"`
	Updated   time.Time `json:"updated_at"`
}

// GrantAlarms lists grants in failed or revoke_failed, revoke_failed first.
func (s *Store) GrantAlarms(ctx context.Context) ([]GrantAlarm, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT g.request_id, r.title, i.name, g.state, g.last_error, g.updated_at
		FROM grants g JOIN requests r ON r.id = g.request_id JOIN workflow_instances i ON i.id = g.instance_id
		WHERE g.state IN ('failed', 'revoke_failed') ORDER BY g.state = 'failed', g.updated_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GrantAlarm
	for rows.Next() {
		var a GrantAlarm
		var upd int64
		if err := rows.Scan(&a.RequestID, &a.Title, &a.Instance, &a.State, &a.LastError, &upd); err != nil {
			return nil, err
		}
		a.Updated = fromMS(upd)
		out = append(out, a)
	}
	return out, rows.Err()
}

// attachEvidence gives a grant or update task of an evidence instance the
// request's scope declaration and the current approving votes' evidence,
// for the executor to verify (spec §9.6).
func attachEvidence(ctx context.Context, tx *sql.Tx, t *workflow.Task, req *Request) error {
	var limitsJSON string
	if err := tx.QueryRowContext(ctx, `SELECT limits FROM workflow_instances WHERE name = ?`, t.Instance).Scan(&limitsJSON); err != nil {
		return err
	}
	var limits InstanceLimits
	_ = json.Unmarshal([]byte(limitsJSON), &limits)
	if limits.Evidence != workflow.EvidenceOIDC {
		return nil
	}
	schema := req.Scope
	t.Schema = &schema
	rows, err := tx.QueryContext(ctx, `SELECT v.seat_no, v.vote_rev, v.scope, COALESCE(v.duration_ms, 0), COALESCE(v.until, 0), v.evidence
		FROM votes v WHERE v.request_id = ? AND v.approve = 1 AND v.evidence IS NOT NULL
		  AND v.vote_rev = (SELECT max(w.vote_rev) FROM votes w WHERE w.request_id = v.request_id AND w.seat_no = v.seat_no)
		ORDER BY v.seat_no`, req.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	t.Evidence = []workflow.Evidence{}
	for rows.Next() {
		var e workflow.Evidence
		var sc string
		if err := rows.Scan(&e.Seat, &e.VoteRev, &sc, &e.DurationMS, &e.UntilMS, &e.Token); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(sc), &e.Scope); err != nil {
			return err
		}
		t.Evidence = append(t.Evidence, e)
	}
	return rows.Err()
}
