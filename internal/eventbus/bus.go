// Package eventbus fans ES events out to registered gRPC client sessions
// with per-client filtering.
package eventbus

import (
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// DefaultNotifyBufSize is the default per-client notification channel capacity
// used by New(). Tests that assert on buffer-full behaviour should reference
// this constant rather than hard-coding 256.
const DefaultNotifyBufSize = 256

// Options controls EventBus tunables.
type Options struct {
	// NotifyBufSize is the per-client notification channel capacity.
	// Defaults to 256 when zero or negative.
	NotifyBufSize int
}

// ─── compiled filter ──────────────────────────────────────────────────────────

// compiledPattern is a pre-parsed path filter entry. It is built once at
// subscription time so pattern parsing does not occur on every dispatched event.
//
//   - Absolute patterns (start with "/"): directory-boundary prefix match.
//   - Relative patterns: filepath.Match glob against filepath.Base(processPath).
type compiledPattern struct {
	absPrefix string // non-empty: abs-path match at directory boundary
	glob      string // non-empty: glob match against binary name
}

// matches reports whether processPath satisfies this pattern.
func (cp compiledPattern) matches(processPath string) bool {
	if cp.absPrefix != "" {
		return processPath == cp.absPrefix ||
			strings.HasPrefix(processPath, cp.absPrefix+"/")
	}
	if cp.glob != "" {
		matched, _ := filepath.Match(cp.glob, filepath.Base(processPath))
		return matched
	}
	return false
}

// compilePattern parses a single path pattern string. Invalid glob patterns are
// logged and treated as no-match rather than causing a hard error.
func compilePattern(p string) compiledPattern {
	if strings.HasPrefix(p, "/") {
		return compiledPattern{absPrefix: strings.TrimRight(p, "/")}
	}
	// Validate the glob at compile time to surface bad patterns early.
	if _, err := filepath.Match(p, ""); err != nil {
		slog.Warn("invalid glob pattern skipped at subscription time",
			"pattern", p, "error", err)
		return compiledPattern{}
	}
	return compiledPattern{glob: p}
}

func compilePatterns(patterns []string) []compiledPattern {
	out := make([]compiledPattern, len(patterns))
	for i, p := range patterns {
		out[i] = compilePattern(p)
	}
	return out
}

// ─── Client ───────────────────────────────────────────────────────────────────

// Client holds per-session subscription state.
// SessionID is assigned by the server; Label is the client-provided display name.
type Client struct {
	SessionID       string
	Label           string
	eventTypeSet    map[pb.ESEventType]struct{}
	ignoredPatterns []compiledPattern
	watchedPatterns []compiledPattern
	notify          chan *pb.EventNotification
	droppedTotal    atomic.Uint64
}

// Notify returns the read-only channel the gRPC server streams from.
func (c *Client) Notify() <-chan *pb.EventNotification {
	return c.notify
}

// DroppedTotal returns the cumulative number of events dropped for this client
// because its notification buffer was full.
func (c *Client) DroppedTotal() uint64 {
	return c.droppedTotal.Load()
}

// ─── EventBus ─────────────────────────────────────────────────────────────────

// EventBus maintains the registry of connected clients and fans ES events
// out to matching subscribers. It tracks a reference-counted union of all
// active event types so the caller knows exactly which ES event types to
// subscribe or unsubscribe from as clients connect and disconnect.
type EventBus struct {
	mu            sync.RWMutex
	clients       map[string]*Client     // sessionID → client
	activeTypes   map[pb.ESEventType]int // ref-counted union of subscribed event types
	notifyBufSize int
}

// New returns a ready-to-use EventBus with default options.
func New() *EventBus { return NewWithOptions(Options{}) }

// NewWithOptions returns an EventBus configured by opts.
func NewWithOptions(o Options) *EventBus {
	buf := o.NotifyBufSize
	if buf <= 0 {
		buf = DefaultNotifyBufSize
	}
	return &EventBus{
		clients:       make(map[string]*Client),
		activeTypes:   make(map[pb.ESEventType]int),
		notifyBufSize: buf,
	}
}

// Add registers a new client session. sessionID must be unique (server-assigned).
// label is the client-provided display name used for logging only.
//
// The second return value is the set of event types that are newly active
// across all clients — i.e. types this client needs that no other client was
// already subscribed to. The caller should forward these to sysext.Subscribe.
func (b *EventBus) Add(sessionID, label string, cfg *pb.SubscriptionConfig) (*Client, []int) {
	set := make(map[pb.ESEventType]struct{}, len(cfg.EventTypes))
	for _, et := range cfg.EventTypes {
		set[et] = struct{}{}
	}
	c := &Client{
		SessionID:       sessionID,
		Label:           label,
		eventTypeSet:    set,
		ignoredPatterns: compilePatterns(cfg.IgnoredProcessPaths),
		watchedPatterns: compilePatterns(cfg.WatchedProcessPaths),
		notify:          make(chan *pb.EventNotification, b.notifyBufSize),
	}
	b.mu.Lock()
	b.clients[sessionID] = c
	var newTypes []int
	for et := range set {
		b.activeTypes[et]++
		if b.activeTypes[et] == 1 {
			// First subscriber for this event type.
			newTypes = append(newTypes, int(et))
		}
	}
	b.mu.Unlock()
	return c, newTypes
}

// Remove unregisters a client session and returns the event types that are
// no longer needed by any remaining client. The caller should forward these
// to sysext.Unsubscribe.
func (b *EventBus) Remove(sessionID string) []int {
	b.mu.Lock()
	c := b.clients[sessionID]
	delete(b.clients, sessionID)
	var removedTypes []int
	if c != nil {
		for et := range c.eventTypeSet {
			b.activeTypes[et]--
			if b.activeTypes[et] == 0 {
				delete(b.activeTypes, et)
				removedTypes = append(removedTypes, int(et))
			}
		}
	}
	b.mu.Unlock()
	return removedTypes
}

// Stats returns a snapshot of per-client drop counts keyed by session ID.
// Useful for health checks and observability.
func (b *EventBus) Stats() map[string]uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	m := make(map[string]uint64, len(b.clients))
	for id, c := range b.clients {
		m[id] = c.droppedTotal.Load()
	}
	return m
}

// Dispatch sends event to every client whose filter accepts it.
// Returns the session IDs of clients that successfully received the event.
//
// Dispatch blocks for at most 1ms per slow client before dropping the event,
// giving the consumer goroutine one scheduler turn to catch up. This is safe
// because Dispatch runs on the sysext processEvents goroutine (not the CGo
// callback), so a brief stall does not hold back the kernel. For AUTH events
// the aggregator budget is 4 s, so 1ms per client is negligible.
func (b *EventBus) Dispatch(event esevents.Event) []string {
	b.mu.RLock()
	snapshot := make([]*Client, 0, len(b.clients))
	for _, c := range b.clients {
		snapshot = append(snapshot, c)
	}
	b.mu.RUnlock()

	et := pb.ESEventType(event.EventType)
	var received []string
	for _, c := range snapshot {
		if _, ok := c.eventTypeSet[et]; !ok {
			continue
		}
		if !passesFilter(c.ignoredPatterns, c.watchedPatterns, event.ProcessPath) {
			continue
		}
		notif := buildNotification(event)
		select {
		case c.notify <- notif:
			received = append(received, c.SessionID)
		default:
			// Give the consumer a short grace period before dropping.
			// time.Sleep avoids allocating a timer on every full-buffer event.
			time.Sleep(time.Millisecond)
			select {
			case c.notify <- notif:
				received = append(received, c.SessionID)
			default:
				total := c.droppedTotal.Add(1)
				slog.Warn("event dropped: client buffer full after grace period",
					"label", c.Label,
					"session", c.SessionID,
					"event_id", event.EventID,
					"total_drops", total,
				)
			}
		}
	}
	return received
}

// ─── filtering ────────────────────────────────────────────────────────────────

// passesFilter returns true when processPath is not ignored and satisfies the
// watched patterns. Ignored patterns are evaluated first so an ignored path
// always wins over a watched one.
func passesFilter(ignored, watched []compiledPattern, processPath string) bool {
	for _, p := range ignored {
		if p.matches(processPath) {
			return false
		}
	}
	if len(watched) == 0 {
		return true
	}
	for _, p := range watched {
		if p.matches(processPath) {
			return true
		}
	}
	return false
}

// ─── notification builder ─────────────────────────────────────────────────────

func buildNotification(e esevents.Event) *pb.EventNotification {
	et := pb.ESEventType(e.EventType)
	n := &pb.EventNotification{
		EventID:     e.EventID,
		EventType:   et,
		PID:         int32(e.PID),
		ProcessPath: e.ProcessPath,
		IsAuth:      e.IsAuth,
	}
	switch et {
	case pb.ESEventNotifyOpen, pb.ESEventAuthOpen:
		n.Open = &pb.OpenEvent{Path: e.FilePath, Fflag: int32(e.OpenFlags)}
	case pb.ESEventNotifyExec, pb.ESEventAuthExec:
		n.Exec = &pb.ExecEvent{Path: e.FilePath}
	case pb.ESEventNotifyFork:
		n.Fork = &pb.ForkEvent{ChildPID: int32(e.ChildPID)}
	case pb.ESEventNotifyExit:
		n.Exit = &pb.ExitEvent{Stat: int32(e.ExitStatus)}
	case pb.ESEventNotifyUnlink, pb.ESEventAuthUnlink:
		n.Unlink = &pb.UnlinkEvent{Path: e.FilePath}
	case pb.ESEventNotifyRename, pb.ESEventAuthRename:
		n.Rename = &pb.RenameEvent{Source: e.FilePath, Destination: e.DestPath}
	case pb.ESEventNotifyWrite, pb.ESEventAuthWrite:
		n.Write = &pb.WriteEvent{Path: e.FilePath}
	}
	return n
}
