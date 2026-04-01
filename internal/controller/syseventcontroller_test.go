package controller_test

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/authagg"
	"github.com/cordeiroph/MacOSSysExt/internal/controller"
	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
	"github.com/cordeiroph/MacOSSysExt/internal/eventbus"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// ─── helpers ──────────────────────────────────────────────────────────────────

const testTimeout = 50 * time.Millisecond

func newComponents(t *testing.T, respondFn authagg.RespondFunc) (*controller.Handler, *eventbus.EventBus) {
	t.Helper()
	if respondFn == nil {
		respondFn = func(_ string, _ bool) error { return nil }
	}
	bus := eventbus.New()
	agg := authagg.New(testTimeout, respondFn)
	return controller.NewHandlerForTest(bus, agg), bus
}

func drainCh(ch <-chan *pb.EventNotification, d time.Duration) []*pb.EventNotification {
	var out []*pb.EventNotification
	deadline := time.After(d)
	for {
		select {
		case n := <-ch:
			out = append(out, n)
		case <-deadline:
			return out
		}
	}
}

// ─── HandleEvent — notify ─────────────────────────────────────────────────────

func TestHandler_HandleEvent_NotifyEvent_Dispatched(t *testing.T) {
	h, bus := newComponents(t, nil)

	c, _ := bus.Add("sess-1", "c", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})

	h.HandleEvent(esevents.Event{
		EventType:   int(pb.ESEventNotifyFork),
		IsAuth:      false,
		ProcessPath: "/bin/bash",
		ChildPID:    2,
	})

	events := drainCh(c.Notify(), 50*time.Millisecond)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Fork == nil || events[0].Fork.ChildPID != 2 {
		t.Errorf("unexpected Fork payload: %+v", events[0].Fork)
	}
}

// ─── HandleEvent — auth ───────────────────────────────────────────────────────

func TestHandler_HandleEvent_AuthEvent_NoClients_AutoAllow(t *testing.T) {
	var responded atomic.Int32
	h, _ := newComponents(t, func(_ string, _ bool) error {
		responded.Add(1)
		return nil
	})

	// No clients — Aggregator receives empty sessionIDs and auto-allows.
	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventAuthOpen),
		EventID:   "ev-no-clients",
		IsAuth:    true,
	})

	time.Sleep(20 * time.Millisecond)
	if n := responded.Load(); n != 1 {
		t.Errorf("expected immediate auto-allow, respond called %d times", n)
	}
}

func TestHandler_HandleEvent_AuthEvent_RegistersWithAggregator(t *testing.T) {
	var responded atomic.Int32
	h, _ := newComponents(t, func(_ string, _ bool) error {
		responded.Add(1)
		return nil
	})

	_, cleanup, err := h.OnSubscribe("sess-1", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	if err != nil {
		t.Fatalf("OnSubscribe: %v", err)
	}
	defer cleanup()

	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventAuthOpen),
		EventID:   "ev-auth-1",
		IsAuth:    true,
	})

	// The aggregator is now expecting sess-1 to respond.
	disconnect, err := h.OnMessage("sess-1", &pb.ClientMessage{
		Decision: &pb.AuthDecision{EventID: "ev-auth-1", Allow: true},
	})
	if err != nil {
		t.Fatalf("OnMessage: %v", err)
	}
	if disconnect {
		t.Error("decision should not disconnect")
	}

	time.Sleep(20 * time.Millisecond)
	if n := responded.Load(); n != 1 {
		t.Errorf("expected 1 respond call after vote, got %d", n)
	}
}

// ─── OnSubscribe ─────────────────────────────────────────────────────────────

func TestHandler_OnSubscribe_DeliverEvents(t *testing.T) {
	h, _ := newComponents(t, nil)

	ch, cleanup, err := h.OnSubscribe("sess-A", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})
	if err != nil {
		t.Fatalf("OnSubscribe: %v", err)
	}
	defer cleanup()

	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventNotifyFork), ProcessPath: "/bin/sh", ChildPID: 77,
	})

	if got := drainCh(ch, 50*time.Millisecond); len(got) != 1 {
		t.Errorf("expected 1 event, got %d", len(got))
	}
}

func TestHandler_OnSubscribe_Cleanup_RemovesClient(t *testing.T) {
	h, _ := newComponents(t, nil)

	ch, cleanup, err := h.OnSubscribe("sess-B", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})
	if err != nil {
		t.Fatalf("OnSubscribe: %v", err)
	}
	cleanup()

	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventNotifyFork), ProcessPath: "/bin/sh",
	})

	if got := drainCh(ch, 20*time.Millisecond); len(got) != 0 {
		t.Errorf("after cleanup no events should arrive, got %d", len(got))
	}
}

func TestHandler_OnSubscribe_Cleanup_ResolvesInFlightAuth(t *testing.T) {
	var responded atomic.Int32
	h, _ := newComponents(t, func(_ string, _ bool) error {
		responded.Add(1)
		return nil
	})

	_, cleanup, err := h.OnSubscribe("sess-C", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	if err != nil {
		t.Fatalf("OnSubscribe: %v", err)
	}

	// Dispatch AUTH — sess-C is now in the expected set.
	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventAuthOpen),
		EventID:   "ev-pending",
		IsAuth:    true,
	})

	// Client disconnects before responding — aggregator should resolve it.
	cleanup()

	time.Sleep(20 * time.Millisecond)
	if n := responded.Load(); n != 1 {
		t.Errorf("expected auth event resolved on disconnect, respond called %d times", n)
	}
}

// ─── OnMessage ────────────────────────────────────────────────────────────────

func TestHandler_OnMessage_Decision_DenyVoteBlocks(t *testing.T) {
	var lastAllow atomic.Bool
	var calls atomic.Int32
	h, _ := newComponents(t, func(_ string, allow bool) error {
		lastAllow.Store(allow)
		calls.Add(1)
		return nil
	})

	_, cleanup, _ := h.OnSubscribe("sess-D", &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	defer cleanup()

	h.HandleEvent(esevents.Event{
		EventType: int(pb.ESEventAuthOpen), EventID: "ev-d", IsAuth: true,
	})

	disconnect, err := h.OnMessage("sess-D", &pb.ClientMessage{
		Decision: &pb.AuthDecision{EventID: "ev-d", Allow: false},
	})
	if err != nil {
		t.Fatalf("OnMessage: %v", err)
	}
	if disconnect {
		t.Error("decision should not disconnect")
	}

	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 1 {
		t.Errorf("respond called %d times; want 1", calls.Load())
	}
	if lastAllow.Load() {
		t.Error("deny vote should produce deny decision")
	}
}

func TestHandler_OnMessage_Disconnect_ReturnsTrue(t *testing.T) {
	h, _ := newComponents(t, nil)

	disconnect, err := h.OnMessage("sess-E", &pb.ClientMessage{Disconnect: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !disconnect {
		t.Error("Disconnect message should return disconnect=true")
	}
}

func TestHandler_OnMessage_ReSubscribe_Ignored(t *testing.T) {
	h, _ := newComponents(t, nil)

	disconnect, err := h.OnMessage("sess-F", &pb.ClientMessage{
		Subscribe: &pb.SubscriptionConfig{ID: "c"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if disconnect {
		t.Error("re-subscription should not disconnect")
	}
}

func TestHandler_OnMessage_Unknown_Ignored(t *testing.T) {
	h, _ := newComponents(t, nil)

	disconnect, err := h.OnMessage("sess-G", &pb.ClientMessage{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if disconnect {
		t.Error("unknown message should not disconnect")
	}
}

// ─── Sysext subscription management ──────────────────────────────────────────

func newComponentsWithSubs(
	t *testing.T,
	subscribeFn func([]int) error,
	unsubscribeFn func([]int) error,
) *controller.Handler {
	t.Helper()
	bus := eventbus.New()
	agg := authagg.New(testTimeout, func(_ string, _ bool) error { return nil })
	return controller.NewHandlerForTestWithSubs(bus, agg, subscribeFn, unsubscribeFn)
}

func sortedInts(s []int) []int {
	c := append([]int(nil), s...)
	sort.Ints(c)
	return c
}

func TestHandler_OnSubscribe_CallsSubscribeSys_ForNewTypes(t *testing.T) {
	var mu sync.Mutex
	var subscribedCalls [][]int

	h := newComponentsWithSubs(t,
		func(types []int) error {
			mu.Lock()
			subscribedCalls = append(subscribedCalls, sortedInts(types))
			mu.Unlock()
			return nil
		},
		nil,
	)

	// Client A: subscribes AUTH_OPEN and NOTIFY_FORK — both are new.
	_, cleanup, err := h.OnSubscribe("sess-A", &pb.SubscriptionConfig{
		ID:         "a",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen, pb.ESEventNotifyFork},
	})
	if err != nil {
		t.Fatalf("OnSubscribe A: %v", err)
	}
	defer cleanup()

	// Client B: NOTIFY_FORK already covered; AUTH_EXEC is new.
	_, cleanup2, err := h.OnSubscribe("sess-B", &pb.SubscriptionConfig{
		ID:         "b",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork, pb.ESEventAuthExec},
	})
	if err != nil {
		t.Fatalf("OnSubscribe B: %v", err)
	}
	defer cleanup2()

	mu.Lock()
	calls := subscribedCalls
	mu.Unlock()

	if len(calls) != 2 {
		t.Fatalf("expected 2 subscribe calls, got %d: %v", len(calls), calls)
	}
	// First call: AUTH_OPEN(2) and NOTIFY_FORK(5).
	wantA := sortedInts([]int{int(pb.ESEventAuthOpen), int(pb.ESEventNotifyFork)})
	if !slices.Equal(calls[0], wantA) {
		t.Errorf("call[0] = %v; want %v", calls[0], wantA)
	}
	// Second call: AUTH_EXEC(4) only.
	wantB := []int{int(pb.ESEventAuthExec)}
	if !slices.Equal(calls[1], wantB) {
		t.Errorf("call[1] = %v; want %v", calls[1], wantB)
	}
}

func TestHandler_OnSubscribe_Cleanup_CallsUnsubscribeSys(t *testing.T) {
	var mu sync.Mutex
	var unsubscribedCalls [][]int

	h := newComponentsWithSubs(t,
		func([]int) error { return nil },
		func(types []int) error {
			mu.Lock()
			unsubscribedCalls = append(unsubscribedCalls, sortedInts(types))
			mu.Unlock()
			return nil
		},
	)

	_, cleanupA, _ := h.OnSubscribe("sess-A", &pb.SubscriptionConfig{
		ID:         "a",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen, pb.ESEventNotifyFork},
	})
	_, cleanupB, _ := h.OnSubscribe("sess-B", &pb.SubscriptionConfig{
		ID:         "b",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})

	// A disconnects: AUTH_OPEN is now unused; FORK is still covered by B.
	cleanupA()

	mu.Lock()
	calls := append([][]int(nil), unsubscribedCalls...)
	mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("after A disconnect: want 1 unsubscribe call, got %d: %v", len(calls), calls)
	}
	if !slices.Equal(calls[0], []int{int(pb.ESEventAuthOpen)}) {
		t.Errorf("unsubscribe call = %v; want [AUTH_OPEN]", calls[0])
	}

	// B disconnects: FORK is now unused.
	cleanupB()

	mu.Lock()
	calls = append([][]int(nil), unsubscribedCalls...)
	mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("after B disconnect: want 2 unsubscribe calls total, got %d: %v", len(calls), calls)
	}
	if !slices.Equal(calls[1], []int{int(pb.ESEventNotifyFork)}) {
		t.Errorf("unsubscribe call[1] = %v; want [NOTIFY_FORK]", calls[1])
	}
}

func TestHandler_OnSubscribe_SharedType_NotUnsubscribedUntilLastClient(t *testing.T) {
	var mu sync.Mutex
	var unsubscribedCalls [][]int

	h := newComponentsWithSubs(t,
		func([]int) error { return nil },
		func(types []int) error {
			mu.Lock()
			unsubscribedCalls = append(unsubscribedCalls, types)
			mu.Unlock()
			return nil
		},
	)

	// Three clients all want NOTIFY_FORK.
	_, c1, _ := h.OnSubscribe("s1", &pb.SubscriptionConfig{ID: "1", EventTypes: []pb.ESEventType{pb.ESEventNotifyFork}})
	_, c2, _ := h.OnSubscribe("s2", &pb.SubscriptionConfig{ID: "2", EventTypes: []pb.ESEventType{pb.ESEventNotifyFork}})
	_, c3, _ := h.OnSubscribe("s3", &pb.SubscriptionConfig{ID: "3", EventTypes: []pb.ESEventType{pb.ESEventNotifyFork}})

	c1() // disconnect 1 — FORK still needed by 2 and 3
	c2() // disconnect 2 — FORK still needed by 3

	mu.Lock()
	n := len(unsubscribedCalls)
	mu.Unlock()
	if n != 0 {
		t.Errorf("unsubscribe called %d times before last client disconnected; want 0", n)
	}

	c3() // disconnect 3 — FORK no longer needed

	mu.Lock()
	calls := append([][]int(nil), unsubscribedCalls...)
	mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("want 1 unsubscribe call after last client, got %d", len(calls))
	}
}

func TestHandler_OnSubscribe_SubscribeError_RollsBackAndReturnsError(t *testing.T) {
	// First call fails; subsequent calls on the same handler must succeed,
	// proving that the ref-count was decremented on rollback.
	var callCount int
	h := newComponentsWithSubs(t,
		func([]int) error {
			callCount++
			if callCount == 1 {
				return fmt.Errorf("es subscribe failed")
			}
			return nil
		},
		nil,
	)

	_, cleanup, err := h.OnSubscribe("sess-A", &pb.SubscriptionConfig{
		ID:         "a",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	if err == nil {
		defer cleanup()
		t.Fatal("expected error from OnSubscribe when subscribeSys fails")
	}

	// Retry on the same handler with a different session. If rollback was correct
	// AUTH_OPEN is still unregistered and subscribeSys must be called again.
	_, cleanup2, err2 := h.OnSubscribe("sess-B", &pb.SubscriptionConfig{
		ID:         "b",
		EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	if err2 != nil {
		t.Fatalf("second OnSubscribe failed unexpectedly: %v", err2)
	}
	defer cleanup2()
	if callCount != 2 {
		t.Errorf("subscribeSys called %d times; want 2 (once failed, once successful)", callCount)
	}
}

func TestHandler_OnSubscribe_NoNewTypes_DoesNotCallSubscribeSys(t *testing.T) {
	var called bool
	h := newComponentsWithSubs(t,
		func([]int) error { called = true; return nil },
		nil,
	)

	// First client establishes AUTH_OPEN.
	_, c1, _ := h.OnSubscribe("s1", &pb.SubscriptionConfig{
		ID: "a", EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	defer c1()
	called = false // reset after first subscribe

	// Second client wants the same type — no new types, subscribeSys must not be called.
	_, c2, err := h.OnSubscribe("s2", &pb.SubscriptionConfig{
		ID: "b", EventTypes: []pb.ESEventType{pb.ESEventAuthOpen},
	})
	if err != nil {
		t.Fatalf("OnSubscribe: %v", err)
	}
	defer c2()

	if called {
		t.Error("subscribeSys called for type already active — should be skipped")
	}
}

