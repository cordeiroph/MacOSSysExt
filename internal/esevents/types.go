// Package esevents defines the Event struct that sysext dispatches to
// subscribers. It has no CGo dependency so packages such as handler can be
// built and tested without the Endpoint Security framework headers.
package esevents

// Event carries all fields extracted from a single ES event.
// Fields are JSON-tagged so callers can marshal events for transport or logging.
// The EventID field is used to correlate auth decisions back to the event.
type Event struct {
	EventType   int    `json:"event_type"`
	EventID     string `json:"event_id,omitempty"` // non-empty for AUTH events
	IsAuth      bool   `json:"is_auth"`
	ProcessPath string `json:"process_path"`
	PID         int    `json:"pid"`

	// event-specific fields
	FilePath   string `json:"file_path,omitempty"`
	DestPath   string `json:"dest_path,omitempty"`
	OpenFlags  int    `json:"open_flags,omitempty"`
	ChildPID   int    `json:"child_pid,omitempty"`
	ExitStatus int    `json:"exit_status,omitempty"`
}
