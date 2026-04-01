package monitor

import (
	"reflect"
	"strings"
	"testing"
)

func TestJSONCodec_Name(t *testing.T) {
	c := jsonCodec{}
	if got := c.Name(); got != "proto" {
		t.Errorf("Name() = %q; want %q", got, "proto")
	}
}

func TestJSONCodec_MarshalUnmarshal_EventNotification(t *testing.T) {
	tests := []struct {
		name string
		msg  *EventNotification
	}{
		{
			name: "open_notify",
			msg: &EventNotification{
				EventType:   ESEventNotifyOpen,
				PID:         1234,
				ProcessPath: "/usr/bin/cat",
				Open:        &OpenEvent{Path: "/etc/passwd", Fflag: 0},
			},
		},
		{
			name: "open_auth",
			msg: &EventNotification{
				EventID:     "evt-abc",
				EventType:   ESEventAuthOpen,
				PID:         5678,
				ProcessPath: "/usr/bin/open",
				IsAuth:      true,
				Open:        &OpenEvent{Path: "/private/var/db/sudo", Fflag: 2},
			},
		},
		{
			name: "exec_notify",
			msg: &EventNotification{
				EventType:   ESEventNotifyExec,
				ProcessPath: "/bin/sh",
				Exec:        &ExecEvent{Path: "/bin/sh", Args: []string{"-c", "ls"}},
			},
		},
		{
			name: "fork_notify",
			msg: &EventNotification{
				EventType: ESEventNotifyFork,
				Fork:      &ForkEvent{ChildPID: 999},
			},
		},
		{
			name: "exit_notify",
			msg: &EventNotification{
				EventType: ESEventNotifyExit,
				Exit:      &ExitEvent{Stat: 1},
			},
		},
		{
			name: "rename_notify",
			msg: &EventNotification{
				EventType: ESEventNotifyRename,
				Rename:    &RenameEvent{Source: "/tmp/a", Destination: "/tmp/b"},
			},
		},
		{
			name: "unlink_notify",
			msg: &EventNotification{
				EventType: ESEventNotifyUnlink,
				Unlink:    &UnlinkEvent{Path: "/tmp/file.txt"},
			},
		},
		{
			name: "write_notify",
			msg: &EventNotification{
				EventType: ESEventNotifyWrite,
				Write:     &WriteEvent{Path: "/tmp/out.log"},
			},
		},
	}

	c := jsonCodec{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := c.Marshal(tt.msg)
			if err != nil {
				t.Fatalf("Marshal() error: %v", err)
			}
			if len(data) == 0 {
				t.Fatal("Marshal() returned empty bytes")
			}

			got := &EventNotification{}
			if err := c.Unmarshal(data, got); err != nil {
				t.Fatalf("Unmarshal() error: %v", err)
			}

			if !reflect.DeepEqual(tt.msg, got) {
				t.Errorf("roundtrip mismatch:\ngot:  %+v\nwant: %+v", got, tt.msg)
			}
		})
	}
}

func TestJSONCodec_MarshalUnmarshal_ClientMessage(t *testing.T) {
	tests := []struct {
		name string
		msg  *ClientMessage
	}{
		{
			name: "subscribe",
			msg: &ClientMessage{
				Subscribe: &SubscriptionConfig{
					ID:         "test-client",
					EventTypes: []ESEventType{ESEventNotifyOpen, ESEventAuthOpen},
					IgnoredProcessPaths: []string{"/usr/bin"},
					WatchedProcessPaths: []string{"/app"},
				},
			},
		},
		{
			name: "subscribe_minimal",
			msg: &ClientMessage{
				Subscribe: &SubscriptionConfig{
					ID:         "min",
					EventTypes: []ESEventType{ESEventNotifyExec},
				},
			},
		},
		{
			name: "decision_allow",
			msg: &ClientMessage{
				Decision: &AuthDecision{EventID: "evt-1", Allow: true},
			},
		},
		{
			name: "decision_deny",
			msg: &ClientMessage{
				Decision: &AuthDecision{EventID: "evt-2", Allow: false},
			},
		},
		{
			name: "disconnect",
			msg:  &ClientMessage{Disconnect: true},
		},
	}

	c := jsonCodec{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := c.Marshal(tt.msg)
			if err != nil {
				t.Fatalf("Marshal() error: %v", err)
			}

			got := &ClientMessage{}
			if err := c.Unmarshal(data, got); err != nil {
				t.Fatalf("Unmarshal() error: %v", err)
			}

			if !reflect.DeepEqual(tt.msg, got) {
				t.Errorf("roundtrip mismatch:\ngot:  %+v\nwant: %+v", got, tt.msg)
			}
		})
	}
}

func TestJSONCodec_Unmarshal_InvalidJSON(t *testing.T) {
	c := jsonCodec{}
	var msg EventNotification
	if err := c.Unmarshal([]byte("{not valid json}"), &msg); err == nil {
		t.Error("Unmarshal() expected error for invalid JSON, got nil")
	}
}

func TestJSONCodec_Marshal_NilFields_OmitEmpty(t *testing.T) {
	c := jsonCodec{}
	msg := &EventNotification{
		EventType: ESEventNotifyFork,
		Fork:      &ForkEvent{ChildPID: 42},
	}

	data, err := c.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal() error: %v", err)
	}

	// Fields tagged omitempty with zero/nil values must not appear in JSON output.
	json := string(data)
	for _, absent := range []string{`"open"`, `"exec"`, `"rename"`, `"unlink"`, `"exit"`, `"write"`, `"event_id"`, `"is_auth"`} {
		if strings.Contains(json, absent) {
			t.Errorf("expected %q to be absent from JSON output, got: %s", absent, json)
		}
	}
}
