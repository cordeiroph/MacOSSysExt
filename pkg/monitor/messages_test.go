package monitor

import (
	"testing"
)

func TestESEventType_IsAuth(t *testing.T) {
	tests := []struct {
		name      string
		eventType ESEventType
		wantAuth  bool
	}{
		{"Unknown", ESEventUnknown, false},
		{"NotifyOpen", ESEventNotifyOpen, false},
		{"AuthOpen", ESEventAuthOpen, true},
		{"NotifyExec", ESEventNotifyExec, false},
		{"AuthExec", ESEventAuthExec, true},
		{"NotifyFork", ESEventNotifyFork, false},
		{"NotifyExit", ESEventNotifyExit, false},
		{"AuthUnlink", ESEventAuthUnlink, true},
		{"NotifyUnlink", ESEventNotifyUnlink, false},
		{"AuthRename", ESEventAuthRename, true},
		{"NotifyRename", ESEventNotifyRename, false},
		{"NotifyWrite", ESEventNotifyWrite, false},
		{"AuthWrite", ESEventAuthWrite, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.eventType.IsAuth(); got != tt.wantAuth {
				t.Errorf("ESEventType(%d).IsAuth() = %v; want %v", tt.eventType, got, tt.wantAuth)
			}
		})
	}
}

func TestESEventType_Constants(t *testing.T) {
	// Verify constants have the expected numeric values as defined in monitor.proto.
	tests := []struct {
		name  string
		got   ESEventType
		want  ESEventType
	}{
		{"Unknown", ESEventUnknown, 0},
		{"NotifyOpen", ESEventNotifyOpen, 1},
		{"AuthOpen", ESEventAuthOpen, 2},
		{"NotifyExec", ESEventNotifyExec, 3},
		{"AuthExec", ESEventAuthExec, 4},
		{"NotifyFork", ESEventNotifyFork, 5},
		{"NotifyExit", ESEventNotifyExit, 6},
		{"AuthUnlink", ESEventAuthUnlink, 7},
		{"NotifyUnlink", ESEventNotifyUnlink, 8},
		{"AuthRename", ESEventAuthRename, 9},
		{"NotifyRename", ESEventNotifyRename, 10},
		{"NotifyWrite", ESEventNotifyWrite, 11},
		{"AuthWrite", ESEventAuthWrite, 12},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("ES%s = %d; want %d", tt.name, tt.got, tt.want)
			}
		})
	}
}
