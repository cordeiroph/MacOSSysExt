// Package authagg aggregates per-client auth decisions for Endpoint Security
// AUTH events and calls a respond function as soon as the outcome is known:
// immediately on the first deny vote, once all clients have allowed, or when
// the timeout fires.
package authagg

import (
	"log/slog"
	"sync"
	"time"
)

// RespondFunc is called with the final allow/deny decision for an auth event.
type RespondFunc func(eventID string, allow bool) error

// pendingEvent tracks the in-flight state for one AUTH event.
type pendingEvent struct {
	timer     *time.Timer
	remaining map[string]bool // session IDs still expected to respond
	total     int             // original expected count, for logging
}

// Aggregator collects per-session auth decisions and calls the respond
// function as soon as the outcome is certain:
//   - First deny vote: resolved immediately as deny; remaining votes ignored.
//   - All clients allow: resolved as allow.
//   - Timeout: resolved as allow (safety net).
//
// The timeout should be shorter than the sysext authTimeout so the aggregator
// always resolves before the sysext safety-net fires.
type Aggregator struct {
	mu      sync.Mutex
	pending map[string]*pendingEvent // eventID → entry
	timeout time.Duration
	respond RespondFunc
}

// New returns an Aggregator that calls respond with the aggregated decision.
func New(timeout time.Duration, respond RespondFunc) *Aggregator {
	return &Aggregator{
		pending: make(map[string]*pendingEvent),
		timeout: timeout,
		respond: respond,
	}
}

// Expect registers an AUTH event and the set of session IDs expected to
// respond. If sessionIDs is empty the event is auto-allowed immediately.
func (a *Aggregator) Expect(eventID string, sessionIDs []string) {
	if len(sessionIDs) == 0 {
		if err := a.respond(eventID, true); err != nil {
			slog.Warn("auto-allow failed (no clients)", "event_id", eventID, "error", err)
		}
		return
	}

	remaining := make(map[string]bool, len(sessionIDs))
	for _, id := range sessionIDs {
		remaining[id] = true
	}
	total := len(sessionIDs)

	// The timer is created before the map entry is stored. If the timer fires
	// in the nanosecond window before the entry is inserted (extremely unlikely
	// given the 4-second timeout), the callback finds ok=false and does nothing;
	// the sysext 5-second safety-net then auto-allows as a fallback. This
	// ordering is required: the timer must be created before the lock is taken
	// so that the entry's timer field can be set atomically under the lock.
	timer := time.AfterFunc(a.timeout, func() {
		a.mu.Lock()
		entry, ok := a.pending[eventID]
		if ok {
			delete(a.pending, eventID)
		}
		a.mu.Unlock()

		if ok {
			got := total - len(entry.remaining)
			slog.Warn("auth timeout — auto-allowing",
				"event_id", eventID, "responded", got, "expected", total)
			if err := a.respond(eventID, true); err != nil {
				slog.Error("auto-allow (timeout) failed", "event_id", eventID, "error", err)
			}
		}
	})

	a.mu.Lock()
	a.pending[eventID] = &pendingEvent{
		timer:     timer,
		remaining: remaining,
		total:     total,
	}
	a.mu.Unlock()
}

// Record records sessionID's decision for eventID.
//
// Only sessions that were included in the original Expect call are accepted.
// Responses from other sessions are silently ignored, preventing any client
// from resolving an event it did not receive.
func (a *Aggregator) Record(eventID, sessionID string, allow bool) error {
	a.mu.Lock()
	entry, ok := a.pending[eventID]
	if !ok {
		// Already resolved (timeout or all answered) — ignore gracefully.
		a.mu.Unlock()
		return nil
	}

	if !entry.remaining[sessionID] {
		// Session did not receive this event or already responded.
		a.mu.Unlock()
		return nil
	}

	delete(entry.remaining, sessionID)

	if !allow {
		// First deny: resolve immediately — no need to wait for remaining clients.
		delete(a.pending, eventID)
		a.mu.Unlock()
		entry.timer.Stop()
		return a.respond(eventID, false)
	}

	if len(entry.remaining) > 0 {
		a.mu.Unlock()
		return nil // still waiting for more allow votes
	}

	// All expected clients allowed — resolve as allow.
	delete(a.pending, eventID)
	a.mu.Unlock()

	entry.timer.Stop()
	return a.respond(eventID, true)
}

// ClientDisconnected removes sessionID from all pending events it was
// expected to answer and resolves any that are now fully accounted for.
// This prevents auth events from hanging until the sysext timeout when a
// client disconnects mid-flight.
func (a *Aggregator) ClientDisconnected(sessionID string) {
	a.mu.Lock()
	var toResolve []string
	for eventID, entry := range a.pending {
		if !entry.remaining[sessionID] {
			continue
		}
		delete(entry.remaining, sessionID)
		if len(entry.remaining) == 0 {
			entry.timer.Stop()
			toResolve = append(toResolve, eventID)
			delete(a.pending, eventID)
		}
	}
	a.mu.Unlock()

	// A deny would have already resolved the event in Record, so any event
	// that reaches this point had all-allow votes from the clients that
	// responded — resolve as allow.
	for _, eventID := range toResolve {
		if err := a.respond(eventID, true); err != nil {
			slog.Error("resolve on client disconnect failed",
				"event_id", eventID, "error", err)
		}
	}
}

// Close auto-allows all pending auth events and stops the aggregator.
// Must be called before the sysext client is destroyed so that RespondAuth
// can still deliver the decisions to the ES framework.
func (a *Aggregator) Close() {
	a.mu.Lock()
	pending := make([]string, 0, len(a.pending))
	for eventID, entry := range a.pending {
		entry.timer.Stop()
		pending = append(pending, eventID)
	}
	a.pending = make(map[string]*pendingEvent)
	a.mu.Unlock()

	for _, eventID := range pending {
		if err := a.respond(eventID, true); err != nil {
			slog.Error("auto-allow on close failed", "event_id", eventID, "error", err)
		}
	}
}
