package esevents_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
)

func TestEvent_JSONRoundtrip(t *testing.T) {
	tests := []struct {
		name  string
		event esevents.Event
	}{
		{
			name: "auth open",
			event: esevents.Event{
				EventType:   2,
				EventID:     "auth-42",
				IsAuth:      true,
				ProcessPath: "/usr/bin/bash",
				PID:         1234,
				FilePath:    "/etc/passwd",
				OpenFlags:   1,
			},
		},
		{
			name: "notify fork",
			event: esevents.Event{
				EventType:   5,
				IsAuth:      false,
				ProcessPath: "/usr/bin/ssh",
				PID:         5678,
				ChildPID:    5679,
			},
		},
		{
			name: "notify rename",
			event: esevents.Event{
				EventType:   10,
				ProcessPath: "/bin/mv",
				PID:         99,
				FilePath:    "/tmp/src",
				DestPath:    "/tmp/dst",
			},
		},
		{
			name:  "zero value",
			event: esevents.Event{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.event)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			var got esevents.Event
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if got != tt.event {
				t.Errorf("roundtrip mismatch:\n got  %+v\n want %+v", got, tt.event)
			}
		})
	}
}

func TestEvent_OmitemptyFields(t *testing.T) {
	e := esevents.Event{
		EventType:   5,
		ProcessPath: "/bin/bash",
		PID:         100,
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	s := string(data)
	for _, field := range []string{"event_id", "file_path", "dest_path", "child_pid", "exit_status", "open_flags"} {
		if strings.Contains(s, `"`+field+`"`) {
			t.Errorf("field %q should be omitted with zero value, got JSON: %s", field, s)
		}
	}
}

func TestEvent_IsAuthPresent(t *testing.T) {
	e := esevents.Event{IsAuth: true, EventID: "e1"}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(data), `"is_auth":true`) {
		t.Errorf("expected is_auth field in JSON, got: %s", data)
	}
	if !strings.Contains(string(data), `"event_id":"e1"`) {
		t.Errorf("expected event_id field in JSON, got: %s", data)
	}
}
