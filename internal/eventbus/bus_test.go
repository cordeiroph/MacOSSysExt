package eventbus_test

import (
	"sync"
	"testing"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
	"github.com/cordeiroph/MacOSSysExt/internal/eventbus"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// ─── helpers ──────────────────────────────────────────────────────────────────

func basicCfg(eventTypes ...pb.ESEventType) *pb.SubscriptionConfig {
	return &pb.SubscriptionConfig{ID: "test-client", EventTypes: eventTypes}
}

func authOpenEvent() esevents.Event {
	return esevents.Event{
		EventType:   int(pb.ESEventAuthOpen),
		EventID:     "ev-1",
		IsAuth:      true,
		ProcessPath: "/usr/bin/bash",
		PID:         100,
		FilePath:    "/etc/passwd",
		OpenFlags:   2,
	}
}

func drain(ch <-chan *pb.EventNotification, d time.Duration) []*pb.EventNotification {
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

// ─── Add / Remove — active type tracking ─────────────────────────────────────

func TestEventBus_Add_ReturnsNewTypes(t *testing.T) {
	b := eventbus.New()

	// First client: both types are new.
	_, newA := b.Add("s-a", "a", basicCfg(pb.ESEventAuthOpen, pb.ESEventNotifyFork))
	if len(newA) != 2 {
		t.Fatalf("Add A: want 2 new types, got %v", newA)
	}

	// Second client: FORK already active, only OPEN is new → no new types,
	// but AUTH_EXEC is new.
	_, newB := b.Add("s-b", "b", basicCfg(pb.ESEventNotifyFork, pb.ESEventAuthExec))
	if len(newB) != 1 || pb.ESEventType(newB[0]) != pb.ESEventAuthExec {
		t.Fatalf("Add B: want [AUTH_EXEC], got %v", newB)
	}
}

func TestEventBus_Remove_ReturnsRemovedTypes(t *testing.T) {
	b := eventbus.New()
	b.Add("s-a", "a", basicCfg(pb.ESEventAuthOpen, pb.ESEventNotifyFork))
	b.Add("s-b", "b", basicCfg(pb.ESEventNotifyFork)) // shares FORK with A

	// Removing A: AUTH_OPEN is gone (nobody else subscribes), FORK stays (B has it).
	removed := b.Remove("s-a")
	if len(removed) != 1 || pb.ESEventType(removed[0]) != pb.ESEventAuthOpen {
		t.Fatalf("Remove A: want [AUTH_OPEN], got %v", removed)
	}

	// Removing B: FORK is now gone.
	removed = b.Remove("s-b")
	if len(removed) != 1 || pb.ESEventType(removed[0]) != pb.ESEventNotifyFork {
		t.Fatalf("Remove B: want [NOTIFY_FORK], got %v", removed)
	}
}

func TestEventBus_Remove_Unknown_ReturnsEmpty(t *testing.T) {
	b := eventbus.New()
	if removed := b.Remove("nonexistent"); len(removed) != 0 {
		t.Errorf("Remove unknown: want [], got %v", removed)
	}
}

func TestEventBus_Add_AlreadyActiveTypes_ReturnsEmpty(t *testing.T) {
	b := eventbus.New()
	b.Add("s-a", "a", basicCfg(pb.ESEventAuthOpen, pb.ESEventNotifyFork))

	// Second client subscribes to types already covered — no new types.
	_, newTypes := b.Add("s-b", "b", basicCfg(pb.ESEventAuthOpen, pb.ESEventNotifyFork))
	if len(newTypes) != 0 {
		t.Errorf("Add with already-active types: want [], got %v", newTypes)
	}
}

func TestEventBus_Add_NoEventTypes_ReturnsEmpty(t *testing.T) {
	b := eventbus.New()
	_, newTypes := b.Add("s", "c", &pb.SubscriptionConfig{ID: "c"})
	if len(newTypes) != 0 {
		t.Errorf("Add with no event types: want [], got %v", newTypes)
	}
}

func TestEventBus_NewWithOptions_CustomBufSize(t *testing.T) {
	b := eventbus.NewWithOptions(eventbus.Options{NotifyBufSize: 2})
	c, _ := b.Add("s", "c", basicCfg(pb.ESEventAuthOpen))

	// Fill the 2-entry buffer.
	b.Dispatch(authOpenEvent())
	b.Dispatch(authOpenEvent())

	// Third dispatch must be dropped.
	extra := authOpenEvent()
	extra.IsAuth = false
	if r := b.Dispatch(extra); len(r) != 0 {
		t.Errorf("expected drop with buf=2, got recipients %v", r)
	}
	if got := drain(c.Notify(), 20*time.Millisecond); len(got) != 2 {
		t.Errorf("expected 2 buffered events, got %d", len(got))
	}
}

func TestEventBus_DroppedTotal_IncrementedOnDrop(t *testing.T) {
	b := eventbus.NewWithOptions(eventbus.Options{NotifyBufSize: 1})
	c, _ := b.Add("s", "c", basicCfg(pb.ESEventAuthOpen))

	b.Dispatch(authOpenEvent()) // fills buffer
	extra := authOpenEvent()
	extra.IsAuth = false
	b.Dispatch(extra) // should be dropped after grace period

	if got := c.DroppedTotal(); got != 1 {
		t.Errorf("DroppedTotal = %d; want 1", got)
	}
}

func TestEventBus_Stats_ReturnsDropCounts(t *testing.T) {
	b := eventbus.NewWithOptions(eventbus.Options{NotifyBufSize: 1})
	b.Add("s1", "a", basicCfg(pb.ESEventAuthOpen))
	b.Add("s2", "b", basicCfg(pb.ESEventAuthOpen))

	b.Dispatch(authOpenEvent()) // fills both buffers
	extra := authOpenEvent()
	extra.IsAuth = false
	b.Dispatch(extra) // drops for both after grace period

	stats := b.Stats()
	if stats["s1"] != 1 {
		t.Errorf("Stats[s1] = %d; want 1", stats["s1"])
	}
	if stats["s2"] != 1 {
		t.Errorf("Stats[s2] = %d; want 1", stats["s2"])
	}
}

func TestEventBus_ConcurrentActiveTypes_NoRace(t *testing.T) {
	// Exercises activeTypes ref-counting under concurrent Add/Remove.
	// The race detector is the real guard here.
	b := eventbus.New()
	const goroutines = 8
	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "s" + string(rune('a'+i))
			types := []pb.ESEventType{pb.ESEventNotifyFork, pb.ESEventAuthOpen}
			if i%2 == 0 {
				types = []pb.ESEventType{pb.ESEventAuthExec, pb.ESEventNotifyFork}
			}
			_, newTypes := b.Add(id, "c", &pb.SubscriptionConfig{EventTypes: types})
			_ = newTypes
			b.Remove(id)
		}(i)
	}
	wg.Wait()
}

// ─── Add / Remove / Dispatch ──────────────────────────────────────────────────

func TestEventBus_Dispatch_ReturnsRecipients(t *testing.T) {
	b := eventbus.New()
	c, _ := b.Add("sess-1", "client-1", basicCfg(pb.ESEventAuthOpen))

	recipients := b.Dispatch(authOpenEvent())

	if len(recipients) != 1 || recipients[0] != "sess-1" {
		t.Errorf("recipients = %v; want [sess-1]", recipients)
	}
	events := drain(c.Notify(), 50*time.Millisecond)
	if len(events) != 1 {
		t.Errorf("received %d events; want 1", len(events))
	}
}

func TestEventBus_Remove_StopsDelivery(t *testing.T) {
	b := eventbus.New()
	c, _ := b.Add("sess-1", "client-1", basicCfg(pb.ESEventAuthOpen))
	b.Remove("sess-1")

	recipients := b.Dispatch(authOpenEvent())

	if len(recipients) != 0 {
		t.Errorf("expected no recipients after Remove, got %v", recipients)
	}
	events := drain(c.Notify(), 20*time.Millisecond)
	if len(events) != 0 {
		t.Errorf("expected no events after Remove, got %d", len(events))
	}
}

func TestEventBus_MultipleClients_AllReceive(t *testing.T) {
	b := eventbus.New()
	c1, _ := b.Add("sess-1", "client-1", basicCfg(pb.ESEventAuthOpen))
	c2, _ := b.Add("sess-2", "client-2", basicCfg(pb.ESEventAuthOpen))

	recipients := b.Dispatch(authOpenEvent())

	if len(recipients) != 2 {
		t.Errorf("want 2 recipients, got %v", recipients)
	}
	for _, c := range []<-chan *pb.EventNotification{c1.Notify(), c2.Notify()} {
		if len(drain(c, 50*time.Millisecond)) != 1 {
			t.Error("expected each client to receive one event")
		}
	}
}

// ─── Event-type filter ────────────────────────────────────────────────────────

func TestEventBus_Dispatch_TypeFilter(t *testing.T) {
	tests := []struct {
		name        string
		subscribed  []pb.ESEventType
		eventType   pb.ESEventType
		wantDeliver bool
	}{
		{"matching type", []pb.ESEventType{pb.ESEventAuthOpen}, pb.ESEventAuthOpen, true},
		{"non-matching type", []pb.ESEventType{pb.ESEventAuthExec}, pb.ESEventAuthOpen, false},
		{"multiple types — match", []pb.ESEventType{pb.ESEventNotifyFork, pb.ESEventAuthOpen}, pb.ESEventAuthOpen, true},
		{"multiple types — no match", []pb.ESEventType{pb.ESEventNotifyFork, pb.ESEventAuthExec}, pb.ESEventAuthOpen, false},
		{"no subscription", nil, pb.ESEventAuthOpen, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := eventbus.New()
			c, _ := b.Add("sess-1", "c", basicCfg(tt.subscribed...))

			ev := authOpenEvent()
			ev.EventType = int(tt.eventType)
			recipients := b.Dispatch(ev)

			got := len(recipients) == 1
			if got != tt.wantDeliver {
				t.Errorf("deliver=%v want %v", got, tt.wantDeliver)
			}
			_ = drain(c.Notify(), 5*time.Millisecond) // clear
		})
	}
}

// ─── Path filtering ───────────────────────────────────────────────────────────

func TestMatchesPattern(t *testing.T) {
	tests := []struct {
		pattern     string
		processPath string
		want        bool
	}{
		// absolute prefix
		{"/usr/bin", "/usr/bin/bash", true},
		{"/usr/bin", "/usr/bin", true},
		{"/usr/bin", "/usr/binary", false},   // no false prefix match
		{"/usr/bin", "/usr/bin/deep/path", true},
		{"/usr/bin/", "/usr/bin/bash", true}, // trailing slash normalised
		{"/tmp", "/tmpfiles/foo", false},

		// binary name glob
		{"bash", "/bin/bash", true},
		{"bash", "/usr/local/bin/bash", true},
		{"bash", "/bin/zsh", false},
		{"python*", "/usr/bin/python3", true},
		{"python*", "/usr/bin/python", true},
		{"python*", "/usr/bin/ruby", false},
		{"*.sh", "/usr/local/bin/setup.sh", true},
		{"*.sh", "/usr/local/bin/setup.py", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"→"+tt.processPath, func(t *testing.T) {
			t.Parallel()
			b := eventbus.New()
			// Use IgnoredProcessPaths to exercise matchesPattern indirectly.
			cfg := &pb.SubscriptionConfig{
				EventTypes:          []pb.ESEventType{pb.ESEventAuthOpen},
				IgnoredProcessPaths: []string{tt.pattern},
			}
			b.Add("s", "c", cfg)
			ev := authOpenEvent()
			ev.ProcessPath = tt.processPath
			r := b.Dispatch(ev)
			blocked := len(r) == 0
			if blocked != tt.want {
				t.Errorf("pattern=%q path=%q: blocked=%v want blocked=%v",
					tt.pattern, tt.processPath, blocked, tt.want)
			}
		})
	}
}

func TestEventBus_IgnoredProcessPaths(t *testing.T) {
	b := eventbus.New()
	cfg := &pb.SubscriptionConfig{
		EventTypes:          []pb.ESEventType{pb.ESEventAuthOpen},
		IgnoredProcessPaths: []string{"/usr/bin"},
	}
	b.Add("s", "c", cfg)

	blocked := esevents.Event{
		EventType: int(pb.ESEventAuthOpen), ProcessPath: "/usr/bin/bash", IsAuth: true,
	}
	allowed := esevents.Event{
		EventType: int(pb.ESEventAuthOpen), ProcessPath: "/bin/bash", IsAuth: true,
	}

	if r := b.Dispatch(blocked); len(r) != 0 {
		t.Errorf("blocked event should not be dispatched, got recipients %v", r)
	}
	if r := b.Dispatch(allowed); len(r) != 1 {
		t.Errorf("allowed event should be dispatched, got recipients %v", r)
	}
}

func TestEventBus_WatchedProcessPaths(t *testing.T) {
	b := eventbus.New()
	cfg := &pb.SubscriptionConfig{
		EventTypes:          []pb.ESEventType{pb.ESEventAuthOpen},
		WatchedProcessPaths: []string{"bash"},
	}
	b.Add("s", "c", cfg)

	inList := esevents.Event{EventType: int(pb.ESEventAuthOpen), ProcessPath: "/bin/bash"}
	notInList := esevents.Event{EventType: int(pb.ESEventAuthOpen), ProcessPath: "/bin/zsh"}

	if r := b.Dispatch(inList); len(r) != 1 {
		t.Errorf("watched process should be dispatched, got %v", r)
	}
	if r := b.Dispatch(notInList); len(r) != 0 {
		t.Errorf("unwatched process should not be dispatched, got %v", r)
	}
}

func TestEventBus_IgnoredBeforeWatched(t *testing.T) {
	b := eventbus.New()
	cfg := &pb.SubscriptionConfig{
		EventTypes:          []pb.ESEventType{pb.ESEventAuthOpen},
		IgnoredProcessPaths: []string{"/usr/bin"},
		WatchedProcessPaths: []string{"bash"},
	}
	b.Add("s", "c", cfg)

	// /usr/bin/bash matches both ignored prefix AND watched binary name.
	// IgnoredProcessPaths is evaluated first → should be suppressed.
	ev := esevents.Event{EventType: int(pb.ESEventAuthOpen), ProcessPath: "/usr/bin/bash"}
	if r := b.Dispatch(ev); len(r) != 0 {
		t.Errorf("ignored paths should take priority over watched paths, got %v", r)
	}
}

// ─── Buffer-full drop ─────────────────────────────────────────────────────────

func TestEventBus_BufferFull_DropsEvent(t *testing.T) {
	b := eventbus.New()
	c, _ := b.Add("s", "c", basicCfg(pb.ESEventAuthOpen))

	// Fill the default buffer without reading.
	const bufferSize = eventbus.DefaultNotifyBufSize
	for i := range bufferSize {
		ev := authOpenEvent()
		ev.EventID = "ev-" + string(rune('0'+i%10))
		b.Dispatch(ev)
	}

	// Next dispatch should be dropped (buffer full).
	extra := authOpenEvent()
	extra.EventID = "extra"
	extra.IsAuth = false // not auth so we don't worry about RespondAuth
	r := b.Dispatch(extra)
	if len(r) != 0 {
		t.Errorf("expected drop when buffer is full, got recipients %v", r)
	}

	// Channel should hold exactly bufferSize events.
	received := drain(c.Notify(), 20*time.Millisecond)
	if len(received) != bufferSize {
		t.Errorf("buffer holds %d events; want %d", len(received), bufferSize)
	}
}

// ─── Notification builder ─────────────────────────────────────────────────────

func TestEventBus_BuildNotification_EventTypes(t *testing.T) {
	tests := []struct {
		name      string
		event     esevents.Event
		checkNotif func(t *testing.T, n *pb.EventNotification)
	}{
		{
			name: "AUTH_OPEN",
			event: esevents.Event{
				EventType: int(pb.ESEventAuthOpen), IsAuth: true, EventID: "e1",
				ProcessPath: "/bin/bash", PID: 1,
				FilePath: "/etc/hosts", OpenFlags: 3,
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Open == nil {
					t.Fatal("Open field should be set")
				}
				if n.Open.Path != "/etc/hosts" {
					t.Errorf("Open.Path = %q; want /etc/hosts", n.Open.Path)
				}
				if n.Open.Fflag != 3 {
					t.Errorf("Open.Fflag = %d; want 3", n.Open.Fflag)
				}
				if !n.IsAuth {
					t.Error("IsAuth should be true")
				}
			},
		},
		{
			name: "AUTH_EXEC",
			event: esevents.Event{
				EventType: int(pb.ESEventAuthExec), IsAuth: true,
				ProcessPath: "/usr/bin/sh", FilePath: "/usr/bin/python3",
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Exec == nil {
					t.Fatal("Exec field should be set")
				}
				if n.Exec.Path != "/usr/bin/python3" {
					t.Errorf("Exec.Path = %q; want /usr/bin/python3", n.Exec.Path)
				}
			},
		},
		{
			name: "NOTIFY_FORK",
			event: esevents.Event{
				EventType: int(pb.ESEventNotifyFork),
				ProcessPath: "/bin/sh", ChildPID: 999,
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Fork == nil {
					t.Fatal("Fork field should be set")
				}
				if n.Fork.ChildPID != 999 {
					t.Errorf("Fork.ChildPID = %d; want 999", n.Fork.ChildPID)
				}
			},
		},
		{
			name: "NOTIFY_EXIT",
			event: esevents.Event{
				EventType: int(pb.ESEventNotifyExit),
				ProcessPath: "/bin/sh", ExitStatus: 1,
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Exit == nil {
					t.Fatal("Exit field should be set")
				}
				if n.Exit.Stat != 1 {
					t.Errorf("Exit.Stat = %d; want 1", n.Exit.Stat)
				}
			},
		},
		{
			name: "AUTH_RENAME",
			event: esevents.Event{
				EventType: int(pb.ESEventAuthRename), IsAuth: true,
				ProcessPath: "/bin/mv", FilePath: "/tmp/src", DestPath: "/tmp/dst",
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Rename == nil {
					t.Fatal("Rename field should be set")
				}
				if n.Rename.Source != "/tmp/src" || n.Rename.Destination != "/tmp/dst" {
					t.Errorf("Rename = %+v; want src=/tmp/src dst=/tmp/dst", n.Rename)
				}
			},
		},
		{
			name: "AUTH_UNLINK",
			event: esevents.Event{
				EventType: int(pb.ESEventAuthUnlink), IsAuth: true,
				ProcessPath: "/bin/rm", FilePath: "/tmp/secret",
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Unlink == nil {
					t.Fatal("Unlink field should be set")
				}
				if n.Unlink.Path != "/tmp/secret" {
					t.Errorf("Unlink.Path = %q; want /tmp/secret", n.Unlink.Path)
				}
			},
		},
		{
			name: "NOTIFY_WRITE",
			event: esevents.Event{
				EventType: int(pb.ESEventNotifyWrite),
				ProcessPath: "/bin/vi", FilePath: "/tmp/out",
			},
			checkNotif: func(t *testing.T, n *pb.EventNotification) {
				t.Helper()
				if n.Write == nil {
					t.Fatal("Write field should be set")
				}
				if n.Write.Path != "/tmp/out" {
					t.Errorf("Write.Path = %q; want /tmp/out", n.Write.Path)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := eventbus.New()
			c, _ := b.Add("s", "c", &pb.SubscriptionConfig{
				EventTypes: []pb.ESEventType{pb.ESEventType(tt.event.EventType)},
			})

			b.Dispatch(tt.event)

			notifs := drain(c.Notify(), 50*time.Millisecond)
			if len(notifs) != 1 {
				t.Fatalf("expected 1 notification, got %d", len(notifs))
			}
			tt.checkNotif(t, notifs[0])

			// Verify common fields.
			n := notifs[0]
			if n.EventType != pb.ESEventType(tt.event.EventType) {
				t.Errorf("EventType = %v; want %v", n.EventType, tt.event.EventType)
			}
			if n.PID != int32(tt.event.PID) {
				t.Errorf("PID = %d; want %d", n.PID, tt.event.PID)
			}
			// ClientID must no longer be present (removed from struct)
		})
	}
}

// ─── Concurrent safety ────────────────────────────────────────────────────────

func TestEventBus_ConcurrentAddDispatchRemove(t *testing.T) {
	b := eventbus.New()
	const goroutines = 10
	const events = 50

	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sessID := "sess-" + string(rune('a'+i))
			c, _ := b.Add(sessID, "c", basicCfg(pb.ESEventAuthOpen))
			for range events {
				b.Dispatch(authOpenEvent())
			}
			b.Remove(sessID)
			// drain to avoid goroutine leak
			drain(c.Notify(), 5*time.Millisecond)
		}(i)
	}
	wg.Wait()
}
