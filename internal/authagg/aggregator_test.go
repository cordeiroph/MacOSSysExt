package authagg_test

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/authagg"
)

// shortTimeout keeps the timeout tests fast without making the suite slow.
const shortTimeout = 30 * time.Millisecond

// captureRespond returns an Aggregator and a channel that receives every
// (allow bool) decision the aggregator emits.
func captureRespond(t *testing.T, timeout time.Duration) (*authagg.Aggregator, chan bool) {
	t.Helper()
	decisions := make(chan bool, 8)
	agg := authagg.New(timeout, func(eventID string, allow bool) error {
		decisions <- allow
		return nil
	})
	return agg, decisions
}

// ─── Expect ───────────────────────────────────────────────────────────────────

func TestAggregator_Expect_EmptySessionIDs_AutoAllow(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)

	agg.Expect("ev-1", nil)

	select {
	case allow := <-decisions:
		if !allow {
			t.Error("auto-allow should emit true")
		}
	case <-time.After(50 * time.Millisecond):
		t.Error("expected immediate auto-allow, timed out")
	}
}

// ─── Record — happy paths ─────────────────────────────────────────────────────

func TestAggregator_Record_SingleClient_Allow(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"sess-a"})

	if err := agg.Record("ev-1", "sess-a", true); err != nil {
		t.Fatalf("Record: %v", err)
	}

	select {
	case allow := <-decisions:
		if !allow {
			t.Error("single allow should produce allow decision")
		}
	case <-time.After(50 * time.Millisecond):
		t.Error("timed out waiting for decision")
	}
}

func TestAggregator_Record_SingleClient_Deny(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"sess-a"})

	if err := agg.Record("ev-1", "sess-a", false); err != nil {
		t.Fatalf("Record: %v", err)
	}

	select {
	case allow := <-decisions:
		if allow {
			t.Error("single deny should produce deny decision")
		}
	case <-time.After(50 * time.Millisecond):
		t.Error("timed out waiting for decision")
	}
}

func TestAggregator_Record_MultipleClients_AllAllow(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"a", "b", "c"})

	for _, sess := range []string{"a", "b", "c"} {
		if err := agg.Record("ev-1", sess, true); err != nil {
			t.Fatalf("Record(%s): %v", sess, err)
		}
	}

	select {
	case allow := <-decisions:
		if !allow {
			t.Error("all-allow should produce allow")
		}
	case <-time.After(50 * time.Millisecond):
		t.Error("timed out")
	}
}

func TestAggregator_Record_MultipleClients_AnyDenyBlocks(t *testing.T) {
	tests := []struct {
		name  string
		votes map[string]bool // sessionID → allow
	}{
		{"first denies", map[string]bool{"a": false, "b": true, "c": true}},
		{"last denies", map[string]bool{"a": true, "b": true, "c": false}},
		{"all deny", map[string]bool{"a": false, "b": false, "c": false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			agg, decisions := captureRespond(t, shortTimeout)
			sessions := make([]string, 0, len(tt.votes))
			for k := range tt.votes {
				sessions = append(sessions, k)
			}
			agg.Expect("ev-1", sessions)

			for sess, allow := range tt.votes {
				if err := agg.Record("ev-1", sess, allow); err != nil {
					t.Fatalf("Record(%s): %v", sess, err)
				}
			}

			select {
			case allow := <-decisions:
				if allow {
					t.Error("any-deny should produce deny decision")
				}
			case <-time.After(50 * time.Millisecond):
				t.Error("timed out")
			}
		})
	}
}

func TestAggregator_Record_Deny_ImmediateWithoutWaitingForOthers(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"a", "b", "c"})

	// Only "a" responds — with a deny.
	if err := agg.Record("ev-1", "a", false); err != nil {
		t.Fatalf("Record: %v", err)
	}

	// Decision must arrive immediately, before b or c respond.
	select {
	case allow := <-decisions:
		if allow {
			t.Error("deny from one client should produce deny immediately")
		}
	case <-time.After(20 * time.Millisecond):
		t.Error("deny should fire immediately without waiting for remaining clients")
	}

	// Subsequent votes for the same event must be silently ignored.
	if err := agg.Record("ev-1", "b", true); err != nil {
		t.Fatalf("Record b after resolution: %v", err)
	}
	if err := agg.Record("ev-1", "c", false); err != nil {
		t.Fatalf("Record c after resolution: %v", err)
	}

	select {
	case <-decisions:
		t.Error("no further decisions should be emitted after early deny")
	case <-time.After(20 * time.Millisecond):
		// expected
	}
}

func TestAggregator_Record_Deny_ExactlyOneRespondCall(t *testing.T) {
	var calls atomic.Int32
	agg := authagg.New(shortTimeout, func(_ string, _ bool) error {
		calls.Add(1)
		return nil
	})

	agg.Expect("ev-1", []string{"a", "b"})
	_ = agg.Record("ev-1", "a", false) // deny → immediate resolve
	_ = agg.Record("ev-1", "b", false) // should be ignored

	time.Sleep(shortTimeout * 3) // ensure timer would have fired if not stopped
	if n := calls.Load(); n != 1 {
		t.Errorf("respond called %d times; want exactly 1", n)
	}
}

// ─── Record — guard rails ─────────────────────────────────────────────────────

func TestAggregator_Record_WrongSession_Ignored(t *testing.T) {
	agg, decisions := captureRespond(t, 50*time.Millisecond)
	agg.Expect("ev-1", []string{"sess-a"})

	// sess-b was not in the expected set — should not count.
	if err := agg.Record("ev-1", "sess-b", false); err != nil {
		t.Fatalf("Record wrong session should not error: %v", err)
	}

	select {
	case <-decisions:
		t.Error("wrong session response should not trigger resolution")
	case <-time.After(20 * time.Millisecond):
		// expected: still waiting
	}
}

func TestAggregator_Record_AlreadyResolved_Ignored(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"sess-a"})
	_ = agg.Record("ev-1", "sess-a", true) // resolves the event
	<-decisions                            // consume it

	// Second call should be ignored gracefully.
	if err := agg.Record("ev-1", "sess-a", false); err != nil {
		t.Fatalf("Record after resolution should not error: %v", err)
	}

	select {
	case <-decisions:
		t.Error("second response to resolved event should not emit a decision")
	case <-time.After(20 * time.Millisecond):
		// expected
	}
}

func TestAggregator_Record_UnknownEvent_Ignored(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)

	if err := agg.Record("nonexistent", "sess-a", true); err != nil {
		t.Fatalf("Record unknown event should not error: %v", err)
	}

	select {
	case <-decisions:
		t.Error("unknown event should not emit a decision")
	case <-time.After(20 * time.Millisecond):
		// expected
	}
}

// ─── Timeout ──────────────────────────────────────────────────────────────────

func TestAggregator_Timeout_AutoAllow(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"sess-a", "sess-b"})
	// sess-a responds, sess-b never does.
	_ = agg.Record("ev-1", "sess-a", true)

	select {
	case allow := <-decisions:
		if !allow {
			t.Error("timeout should auto-allow")
		}
	case <-time.After(shortTimeout * 5):
		t.Error("timeout did not fire")
	}
}

func TestAggregator_Timeout_DoesNotFireAfterResolution(t *testing.T) {
	var calls atomic.Int32
	agg := authagg.New(shortTimeout, func(_ string, _ bool) error {
		calls.Add(1)
		return nil
	})

	agg.Expect("ev-1", []string{"sess-a"})
	_ = agg.Record("ev-1", "sess-a", true) // resolves immediately

	// Wait longer than the timeout to ensure the timer was stopped.
	time.Sleep(shortTimeout * 3)

	if n := calls.Load(); n != 1 {
		t.Errorf("respond called %d times; want exactly 1", n)
	}
}

// ─── ClientDisconnected ───────────────────────────────────────────────────────

func TestAggregator_ClientDisconnected_LastExpected_Resolves(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	agg.Expect("ev-1", []string{"sess-a", "sess-b"})
	_ = agg.Record("ev-1", "sess-a", true) // allow vote, still waiting for sess-b

	// sess-b disconnects before responding — all remaining votes were allow,
	// so the event should resolve as allow.
	agg.ClientDisconnected("sess-b")

	select {
	case allow := <-decisions:
		if !allow {
			t.Error("disconnect after all-allow votes should resolve as allow")
		}
	case <-time.After(50 * time.Millisecond):
		t.Error("disconnect should resolve event, timed out")
	}
}

func TestAggregator_ClientDisconnected_DenyAlreadyFired_NoDoubleResolve(t *testing.T) {
	var calls atomic.Int32
	agg := authagg.New(shortTimeout, func(_ string, allow bool) error {
		calls.Add(1)
		return nil
	})
	agg.Expect("ev-1", []string{"sess-a", "sess-b"})

	// sess-a votes deny — event resolves immediately.
	_ = agg.Record("ev-1", "sess-a", false)

	// sess-b disconnects after the event was already resolved.
	// ClientDisconnected must not emit a second decision.
	agg.ClientDisconnected("sess-b")

	time.Sleep(20 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Errorf("respond called %d times after deny+disconnect; want exactly 1", n)
	}
}

func TestAggregator_ClientDisconnected_NotExpected_NoEffect(t *testing.T) {
	agg, decisions := captureRespond(t, 50*time.Millisecond)
	agg.Expect("ev-1", []string{"sess-a"})

	// sess-x was never registered for ev-1 — should have no effect.
	agg.ClientDisconnected("sess-x")

	select {
	case <-decisions:
		t.Error("disconnect of unrelated session should not resolve event")
	case <-time.After(20 * time.Millisecond):
		// expected
	}
}

func TestAggregator_ClientDisconnected_NoOpenEvents_NoOp(t *testing.T) {
	agg, decisions := captureRespond(t, shortTimeout)
	// No events registered — disconnect should be a no-op.
	agg.ClientDisconnected("sess-a")

	select {
	case <-decisions:
		t.Error("unexpected decision with no pending events")
	case <-time.After(20 * time.Millisecond):
		// expected
	}
}

// ─── Close ────────────────────────────────────────────────────────────────────

func TestAggregator_Close_AutoAllowsAllPending(t *testing.T) {
	var mu sync.Mutex
	var allowed []string
	agg := authagg.New(time.Second, func(eventID string, allow bool) error {
		mu.Lock()
		if allow {
			allowed = append(allowed, eventID)
		}
		mu.Unlock()
		return nil
	})

	agg.Expect("ev-1", []string{"a"})
	agg.Expect("ev-2", []string{"b"})
	agg.Expect("ev-3", []string{"c"})

	agg.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(allowed) != 3 {
		t.Errorf("Close should auto-allow all pending events, got %v", allowed)
	}
}

func TestAggregator_Close_EmptyPending_NoOp(t *testing.T) {
	var calls atomic.Int32
	agg := authagg.New(shortTimeout, func(_ string, _ bool) error {
		calls.Add(1)
		return nil
	})

	agg.Close() // no pending events

	if n := calls.Load(); n != 0 {
		t.Errorf("Close with no pending should not call respond, called %d times", n)
	}
}

func TestAggregator_Close_RespondError_DoesNotPanic(t *testing.T) {
	agg := authagg.New(time.Second, func(_ string, _ bool) error {
		return errors.New("sysext closed")
	})

	agg.Expect("ev-1", []string{"a"})
	// Should not panic even when respond returns an error.
	agg.Close()
}

// ─── Concurrent safety ────────────────────────────────────────────────────────

func TestAggregator_ConcurrentRecordAndDisconnect(t *testing.T) {
	var calls atomic.Int32
	agg := authagg.New(100*time.Millisecond, func(_ string, _ bool) error {
		calls.Add(1)
		return nil
	})

	const events = 20
	for i := range events {
		eventID := fmt.Sprintf("ev-%d", i)
		agg.Expect(eventID, []string{"s1", "s2"})
	}

	var wg sync.WaitGroup
	for i := range events {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			eventID := fmt.Sprintf("ev-%d", i)
			_ = agg.Record(eventID, "s1", true)
			_ = agg.Record(eventID, "s2", true)
		}(i)
	}
	wg.Wait()

	// All events should have been resolved (by Record or timeout).
	time.Sleep(150 * time.Millisecond)
	if n := calls.Load(); n == 0 {
		t.Error("expected at least some decisions to be emitted")
	}
}
