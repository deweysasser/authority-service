package store

import (
	"context"
	"database/sql"
)

// EventKind names something that happened to a request.
type EventKind string

// Request events. Hooks turn them into outbox rows (notifications,
// callbacks) and grant tasks in the same transaction; listeners see them
// after commit (long-poll wakeups).
const (
	EvCreated     EventKind = "created"     // request created
	EvAssigned    EventKind = "assigned"    // a seat's assignee changed to Actor (also at creation)
	EvVote        EventKind = "vote"        // Actor voted on Seat; PrevActor cast the vote it replaced
	EvResult      EventKind = "result"      // a new result revision (Status, PrevStatus, Revision)
	EvWithdrawn   EventKind = "withdrawn"   // the asker withdrew
	EvExpired     EventKind = "expired"     // nobody answered in time
	EvClosed      EventKind = "closed"      // the asker (or the system) closed
	EvEscalated   EventKind = "escalated"   // Actor escalated Seat back to the human PrevActor
	EvDelegated   EventKind = "delegated"   // a delegation to Actor was created (RequestID empty for standing)
	EvReminder    EventKind = "reminder"    // an unvoted assignee needs a nudge
	EvLapsing     EventKind = "lapsing"     // the approval ends soon
	EvGrant       EventKind = "grant"       // a workflow grant changed state (Status), or a task was queued
	EvGrantTask   EventKind = "grant_task"  // an executor finished a task (Labels: instance, kind, result)
	EvActorChange EventKind = "actor"       // an actor's state changed (Actor, Status)
	EvRevokeAlarm EventKind = "revoke_fail" // revocation keeps failing
	EvOutbox      EventKind = "outbox"      // an outbox row was written (listeners only; no hooks)
)

// Event is one thing that happened, recorded in the transaction that did it.
type Event struct {
	Kind       EventKind
	RequestID  string
	Seat       int
	Actor      string // the actor the event is about
	PrevActor  string
	Status     string
	PrevStatus string
	Revision   int
	Note       string
	Standing   string
	// Labels and Value carry metric details (spec §12): never content.
	Labels map[string]string
	Value  float64
}

// TxHook runs in the transaction of every event; an error aborts the change.
type TxHook func(ctx context.Context, tx *sql.Tx, ev Event) error

// AddHook registers a transactional hook. Call before serving.
func (s *Store) AddHook(h TxHook) { s.hooks = append(s.hooks, h) }

// AddListener registers a post-commit listener. Call before serving.
func (s *Store) AddListener(l func([]Event)) { s.listeners = append(s.listeners, l) }

// emit records ev in tx: hooks run now, listeners after commit. An event
// emitted by a hook (a close following a result, say) is queued and
// handled after the current event's hooks have all run, so every hook
// sees an event before the changes its follow-ups make, and listeners get
// events in cause-then-effect order.
func (s *Store) emit(ctx context.Context, tx *sql.Tx, ev Event) error {
	s.evMu.Lock()
	if q, busy := s.pending[tx]; busy {
		s.pending[tx] = append(q, ev)
		s.evMu.Unlock()
		return nil
	}
	s.pending[tx] = nil // busy
	s.evMu.Unlock()
	defer func() {
		s.evMu.Lock()
		delete(s.pending, tx)
		s.evMu.Unlock()
	}()
	for queue := []Event{ev}; len(queue) > 0; {
		e := queue[0]
		queue = queue[1:]
		s.evMu.Lock()
		s.events[tx] = append(s.events[tx], e)
		s.evMu.Unlock()
		for _, h := range s.hooks {
			if err := h(ctx, tx, e); err != nil {
				return err
			}
		}
		s.evMu.Lock()
		queue = append(queue, s.pending[tx]...)
		s.pending[tx] = nil
		s.evMu.Unlock()
	}
	return nil
}
