// Package monitor contains gRPC message types and service definition for the
// macOS Endpoint Security monitor. Messages are plain Go structs serialised
// with JSON; see codec.go for the custom gRPC codec that enables this.
package monitor

// ESEventType mirrors the proto ESEventType enum.
type ESEventType int32

const (
	ESEventUnknown       ESEventType = 0
	ESEventNotifyOpen    ESEventType = 1
	ESEventAuthOpen      ESEventType = 2
	ESEventNotifyExec    ESEventType = 3
	ESEventAuthExec      ESEventType = 4
	ESEventNotifyFork    ESEventType = 5
	ESEventNotifyExit    ESEventType = 6
	ESEventAuthUnlink    ESEventType = 7
	ESEventNotifyUnlink  ESEventType = 8
	ESEventAuthRename    ESEventType = 9
	ESEventNotifyRename  ESEventType = 10
	ESEventNotifyWrite   ESEventType = 11
	ESEventAuthWrite     ESEventType = 12
)

func (e ESEventType) IsAuth() bool {
	switch e {
	case ESEventAuthOpen, ESEventAuthExec, ESEventAuthUnlink,
		ESEventAuthRename, ESEventAuthWrite:
		return true
	}
	return false
}

// ─── Client → Server ─────────────────────────────────────────────────────────

// ClientMessage wraps a single client action. Exactly one field should be set.
type ClientMessage struct {
	Subscribe  *SubscriptionConfig `json:"subscribe,omitempty"`
	Decision   *AuthDecision       `json:"decision,omitempty"`
	// Disconnect requests a graceful close of the stream.
	Disconnect bool                `json:"disconnect,omitempty"`
}

// SubscriptionConfig is the first message sent by the client after opening the
// bidirectional stream.
type SubscriptionConfig struct {
	// ID uniquely identifies this client connection.
	ID string `json:"id"`
	// EventTypes lists the ES event types the client wants to receive.
	EventTypes []ESEventType `json:"event_types"`
	// IgnoredProcessPaths contains process path patterns to suppress. If a
	// process path matches any entry, the event is not dispatched.
	IgnoredProcessPaths []string `json:"ignored_process_paths,omitempty"`
	// WatchedProcessPaths, when non-empty, restricts dispatch to processes
	// whose path matches at least one entry. Acts as an allow-list.
	WatchedProcessPaths []string `json:"watched_process_paths,omitempty"`
}

// AuthDecision resolves a pending AUTH event.
type AuthDecision struct {
	// EventID must match EventNotification.EventID.
	EventID string `json:"event_id"`
	// Allow true → allow the operation; false → deny.
	Allow bool `json:"allow"`
}

// ─── Server → Client ─────────────────────────────────────────────────────────

// EventNotification is sent by the server for every matching ES event.
type EventNotification struct {
	// EventID is non-empty for AUTH events; echo it back in AuthDecision.
	EventID     string      `json:"event_id,omitempty"`
	EventType   ESEventType `json:"event_type"`
	PID         int32       `json:"pid"`
	ProcessPath string      `json:"process_path"`
	IsAuth      bool        `json:"is_auth,omitempty"`

	// Exactly one of the following is non-nil depending on EventType.
	Open   *OpenEvent   `json:"open,omitempty"`
	Exec   *ExecEvent   `json:"exec,omitempty"`
	Rename *RenameEvent `json:"rename,omitempty"`
	Unlink *UnlinkEvent `json:"unlink,omitempty"`
	Fork   *ForkEvent   `json:"fork,omitempty"`
	Exit   *ExitEvent   `json:"exit,omitempty"`
	Write  *WriteEvent  `json:"write,omitempty"`
}

// ─── Event-specific payloads ─────────────────────────────────────────────────

type OpenEvent struct {
	Path  string `json:"path"`
	Fflag int32  `json:"fflag,omitempty"`
}

type ExecEvent struct {
	Path string   `json:"path"`
	Args []string `json:"args,omitempty"`
}

type RenameEvent struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type UnlinkEvent struct {
	Path string `json:"path"`
}

type ForkEvent struct {
	ChildPID int32 `json:"child_pid"`
}

type ExitEvent struct {
	Stat int32 `json:"stat"`
}

type WriteEvent struct {
	Path string `json:"path"`
}
