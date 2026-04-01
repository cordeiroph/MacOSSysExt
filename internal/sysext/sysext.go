// Package sysext wraps the macOS Endpoint Security framework via CGo.
// It creates an ES client with no initial subscriptions; callers use
// Subscribe/Unsubscribe to adjust the active event set at runtime as clients
// connect and disconnect. Events are forwarded to an EventReceiver on a
// dedicated goroutine, keeping the CGo callback wait-free.
//
// AUTH event decisions are resolved via RespondAuth; if no response arrives
// within authTimeout the operation is auto-allowed.
//
// Lifecycle:
//
//	sys, err := sysext.New(receiver)   // creates ES client, no subscriptions yet
//	sys.Subscribe([]int{1, 5})         // add event types (can also be called later)
//	sys.Start()                        // begin delivery (call after all deps ready)
//	defer sys.Close()
package sysext

/*
#cgo CXXFLAGS: -x objective-c++ -std=c++14
#cgo LDFLAGS:  -lEndpointSecurity -lbsm -framework Foundation

#include "bridge.h"
*/
import "C"

import (
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
)

// authTimeout is how long sysext waits for the receiver to respond to an
// AUTH event before auto-allowing the operation.
const authTimeout = 5 * time.Second

// Event is re-exported so callers only need to import this package.
type Event = esevents.Event

// EventReceiver is implemented by the component that processes ES events.
// HandleEvent must not block; heavy work must be dispatched to a goroutine.
type EventReceiver interface {
	HandleEvent(event Event)
}

// pendingAuth tracks an in-flight AUTH event waiting for a decision.
type pendingAuth struct {
	msgPtr uintptr
	timer  *time.Timer
}

// dispatchItem carries the data for one ES event through the internal queue.
type dispatchItem struct {
	event      Event
	authMsgPtr uintptr
}

// SysExt manages the ES client lifecycle and forwards events to the receiver.
type SysExt struct {
	mu         sync.Mutex
	client     *C.es_client_t
	receiver   EventReceiver
	dispatchCh chan dispatchItem

	authMu       sync.Mutex
	pendingAuths map[string]*pendingAuth // eventID → entry
}

// globalSysExtPtr is the singleton instance required by the CGo callback.
// Using atomic.Pointer makes reads in goHandleEvent lock-free.
var globalSysExtPtr atomic.Pointer[SysExt]

// globalCreateMu serialises New/Close to prevent concurrent initialisation.
var globalCreateMu sync.Mutex

// New creates an ES client, subscribes to the managed event types, and
// registers receiver as the event handler.
//
// Call Start after all components that HandleEvent depends on are initialised
// to begin event delivery. Only one SysExt may exist per process at a time.
func New(receiver EventReceiver) (*SysExt, error) {
	globalCreateMu.Lock()
	defer globalCreateMu.Unlock()

	if globalSysExtPtr.Load() != nil {
		return nil, fmt.Errorf("sysext: only one instance allowed per process")
	}

	var result C.es_new_client_result_t
	client := C.create_es_client(&result)
	if client == nil {
		return nil, esResultError(result)
	}

	s := &SysExt{
		client:       client,
		receiver:     receiver,
		dispatchCh:   make(chan dispatchItem, 512),
		pendingAuths: make(map[string]*pendingAuth),
	}
	globalSysExtPtr.Store(s)
	return s, nil
}

// Start begins delivering ES events to the receiver on a background goroutine.
// Must be called after all components HandleEvent depends on are ready to
// avoid nil-pointer races during startup.
func (s *SysExt) Start() {
	go s.processEvents()
}

// RespondAuth delivers the allow/deny decision for a pending AUTH event to
// the ES framework. Must be called exactly once per AUTH event.
func (s *SysExt) RespondAuth(eventID string, allow bool) error {
	s.authMu.Lock()
	entry, ok := s.pendingAuths[eventID]
	if !ok {
		s.authMu.Unlock()
		return fmt.Errorf("unknown or already resolved auth event %q", eventID)
	}
	delete(s.pendingAuths, eventID)
	msgPtr := entry.msgPtr
	s.authMu.Unlock()

	entry.timer.Stop()
	return s.respondRaw(msgPtr, allow)
}

// Subscribe adds proto event type integers to the active ES subscription.
// Safe to call concurrently and before or after Start. Unknown proto values
// are silently skipped by the C bridge.
func (s *SysExt) Subscribe(types []int) error {
	if len(types) == 0 {
		return nil
	}
	ctypes := make([]C.int, len(types))
	for i, t := range types {
		ctypes[i] = C.int(t)
	}
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return fmt.Errorf("es client already closed")
	}
	ret := C.subscribe(client, &ctypes[0], C.int(len(ctypes)))
	if ret != C.ES_RETURN_SUCCESS {
		return fmt.Errorf("es subscribe failed (es_return_t=%d)", int(ret))
	}
	return nil
}

// Unsubscribe removes proto event type integers from the active ES subscription.
// Unknown proto values are silently skipped.
func (s *SysExt) Unsubscribe(types []int) error {
	if len(types) == 0 {
		return nil
	}
	ctypes := make([]C.int, len(types))
	for i, t := range types {
		ctypes[i] = C.int(t)
	}
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return fmt.Errorf("es client already closed")
	}
	ret := C.unsubscribe(client, &ctypes[0], C.int(len(ctypes)))
	if ret != C.ES_RETURN_SUCCESS {
		return fmt.Errorf("es unsubscribe failed (es_return_t=%d)", int(ret))
	}
	return nil
}

// Close destroys the ES client and stops event delivery.
// Pending auth timers are cancelled; the ES framework handles cleanup.
func (s *SysExt) Close() {
	s.mu.Lock()
	client := s.client
	s.client = nil
	s.mu.Unlock()

	if client == nil {
		return
	}

	// Stop all pending auth timers to prevent post-close timer fires.
	s.authMu.Lock()
	for _, entry := range s.pendingAuths {
		entry.timer.Stop()
	}
	s.pendingAuths = make(map[string]*pendingAuth)
	s.authMu.Unlock()

	// destroy_es_client blocks until all in-flight CGo callbacks complete.
	// After it returns goHandleEvent will never run again — safe to close ch.
	C.destroy_es_client(client)
	close(s.dispatchCh)

	globalSysExtPtr.CompareAndSwap(s, nil)
}

// ─── internal ─────────────────────────────────────────────────────────────────

// processEvents drains the dispatch channel on a dedicated goroutine.
// It exits when the channel is closed by Close.
func (s *SysExt) processEvents() {
	for item := range s.dispatchCh {
		s.dispatch(item.event, item.authMsgPtr)
	}
}

func (s *SysExt) respondRaw(msgPtr uintptr, allow bool) error {
	// The mutex is released before the CGo call. CGo callbacks re-enter Go on
	// the same goroutine stack and could dead-lock if a Go mutex were held
	// across the boundary. Load client under the lock then drop it before
	// calling into C, consistent with Subscribe and Unsubscribe.
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	if client == nil {
		return fmt.Errorf("es client already closed")
	}
	result := C.respond_event(client, C.uintptr_t(msgPtr), C.bool(allow))
	if result != C.ES_RESPOND_RESULT_SUCCESS {
		return fmt.Errorf("es respond failed (es_respond_result_t=%d)", int(result))
	}
	return nil
}

// dispatch registers a pending auth entry then calls the receiver.
// The entry is registered before the receiver is called so that RespondAuth
// called synchronously from HandleEvent always finds the entry.
func (s *SysExt) dispatch(event Event, authMsgPtr uintptr) {
	if authMsgPtr != 0 {
		if s.receiver == nil {
			if err := s.respondRaw(authMsgPtr, true); err != nil {
				slog.Error("auto-allow (no receiver) failed",
					"event_id", event.EventID, "error", err)
			}
			return
		}

		timer := time.AfterFunc(authTimeout, func() {
			s.authMu.Lock()
			_, ok := s.pendingAuths[event.EventID]
			if ok {
				delete(s.pendingAuths, event.EventID)
			}
			s.authMu.Unlock()

			if ok {
				slog.Warn("auth timeout — auto-allowing", "event_id", event.EventID)
				if err := s.respondRaw(authMsgPtr, true); err != nil {
					slog.Error("auto-allow (timeout) failed", "event_id", event.EventID, "error", err)
				}
			}
		})

		s.authMu.Lock()
		s.pendingAuths[event.EventID] = &pendingAuth{msgPtr: authMsgPtr, timer: timer}
		s.authMu.Unlock()
	}

	if s.receiver != nil {
		s.receiver.HandleEvent(event)
	}
}

// ─── CGo callback ─────────────────────────────────────────────────────────────

// goHandleEvent is called by bridge.cpp on the ES libdispatch queue.
// It copies all C data into Go memory immediately, then enqueues the item
// for async processing so the callback returns as fast as possible.
//
//export goHandleEvent
func goHandleEvent(cdata *C.es_event_data_t) {
	s := globalSysExtPtr.Load()
	if s == nil {
		return
	}

	authMsgPtr := uintptr(cdata.auth_msg_ptr)
	event := Event{
		EventType:   int(cdata.event_type),
		EventID:     C.GoString(&cdata.event_id[0]),
		IsAuth:      authMsgPtr != 0,
		ProcessPath: C.GoString(&cdata.process_path[0]),
		PID:         int(cdata.pid),
		FilePath:    C.GoString(&cdata.file_path[0]),
		DestPath:    C.GoString(&cdata.dest_path[0]),
		OpenFlags:   int(cdata.open_flags),
		ChildPID:    int(cdata.child_pid),
		ExitStatus:  int(cdata.exit_status),
	}

	select {
	case s.dispatchCh <- dispatchItem{event, authMsgPtr}:
	default:
		// Queue full: auth events must be resolved immediately to avoid
		// blocking the kernel. Notify-only events can be safely dropped.
		if authMsgPtr != 0 {
			slog.Warn("dispatch queue full — auto-allowing auth event", "event_id", event.EventID)
			if err := s.respondRaw(authMsgPtr, true); err != nil {
				slog.Error("auto-allow (queue full) failed", "error", err)
			}
		}
	}
}

// ─── error helpers ────────────────────────────────────────────────────────────

func esResultError(r C.es_new_client_result_t) error {
	msgs := map[C.es_new_client_result_t]string{
		C.ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:    "missing entitlement com.apple.developer.endpoint-security.client",
		C.ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:   "run as root (sudo)",
		C.ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT: "invalid argument",
		C.ES_NEW_CLIENT_RESULT_ERR_INTERNAL:         "internal error",
		C.ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: "too many ES clients",
	}
	if msg, ok := msgs[r]; ok {
		return fmt.Errorf("es_new_client: %s", msg)
	}
	return fmt.Errorf("es_new_client: unknown result %d", int(r))
}
