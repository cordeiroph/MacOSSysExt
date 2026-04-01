// Package controller wires sysext, the EventBus, the AuthAggregator, and the
// gRPC server together. Call Init to start the full stack, Close to shut it
// down cleanly.
package controller

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/cordeiroph/MacOSSysExt/internal/authagg"
	"github.com/cordeiroph/MacOSSysExt/internal/esevents"
	"github.com/cordeiroph/MacOSSysExt/internal/eventbus"
	grpcserver "github.com/cordeiroph/MacOSSysExt/internal/grpc"
	"github.com/cordeiroph/MacOSSysExt/internal/sysext"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// controllerAuthTimeout is the per-event deadline for collecting client
// decisions. It is intentionally shorter than sysext.authTimeout (5 s) so
// the aggregator always resolves the event before the sysext safety-net fires.
const controllerAuthTimeout = 4 * time.Second

// Config holds all tunables for Init.
type Config struct {
	// Addr is the gRPC listen address. Use "host:port" for TCP or
	// "unix:///abs/path" for a Unix domain socket.
	Addr string

	// Token is the shared bearer token clients must present.
	// Empty string disables authentication.
	Token string

	// CertFile and KeyFile enable TLS when both are non-empty.
	// They are paths to PEM-encoded certificate and private key files.
	CertFile string
	KeyFile  string

	// ClientCertFile, when non-empty, enables mutual TLS and pins the server
	// to only accept the client whose certificate matches this file.
	// Requires CertFile and KeyFile to be set.
	ClientCertFile string

	// NotifyBufSize overrides the per-client event channel capacity (default 256).
	// Larger values trade memory for fewer drops under burst load.
	NotifyBufSize int
}

// Handler is the central coordinator. It implements sysext.EventReceiver
// (receiving raw ES events) and grpcserver.MessageHandler (bridging gRPC
// client messages back to the ES framework).
type Handler struct {
	bus            *eventbus.EventBus
	agg            *authagg.Aggregator
	grpcSrv        *grpcserver.Server
	closeSys       func()
	subscribeSys   func([]int) error // nil in tests; wired to sys.Subscribe in Init
	unsubscribeSys func([]int) error // nil in tests; wired to sys.Unsubscribe in Init
	fatalErr       chan error        // receives a fatal gRPC serve error after Init
}

// ─── adapter types ────────────────────────────────────────────────────────────
//
// These thin wrappers make it explicit which interface each component consumes
// from Handler, and provide insertion points for future middleware (e.g.
// metrics or rate-limiting) without modifying Handler itself.

type esEventReceiver struct{ h *Handler }

func (r esEventReceiver) HandleEvent(ev esevents.Event) { r.h.HandleEvent(ev) }

type grpcMessageHandler struct{ h *Handler }

func (m grpcMessageHandler) OnSubscribe(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error) {
	return m.h.OnSubscribe(sessionID, cfg)
}

func (m grpcMessageHandler) OnMessage(sessionID string, msg *pb.ClientMessage) (bool, error) {
	return m.h.OnMessage(sessionID, msg)
}

// ─── lifecycle ────────────────────────────────────────────────────────────────

// Init creates sysext, wires all components, starts the gRPC server, and
// then begins ES event delivery. The two-phase start (New then Start) ensures
// that HandleEvent can never be called before h.agg and h.bus are assigned.
func Init(cfg Config) (*Handler, error) {
	h := &Handler{
		bus:      eventbus.NewWithOptions(eventbus.Options{NotifyBufSize: cfg.NotifyBufSize}),
		fatalErr: make(chan error, 1),
	}

	sys, err := sysext.New(esEventReceiver{h})
	if err != nil {
		return nil, fmt.Errorf("sysext: %w", err)
	}

	// Wire the aggregator's respond callback to sysext.RespondAuth.
	h.agg = authagg.New(controllerAuthTimeout, sys.RespondAuth)
	h.closeSys = sys.Close
	h.subscribeSys = sys.Subscribe
	h.unsubscribeSys = sys.Unsubscribe

	srv := grpcserver.New(grpcMessageHandler{h}, cfg.Token)
	if cfg.CertFile != "" {
		srv.WithTLS(cfg.CertFile, cfg.KeyFile)
		if cfg.ClientCertFile != "" {
			srv.WithClientCertPin(cfg.ClientCertFile)
		}
	}
	if err := srv.Init(cfg.Addr); err != nil {
		sys.Close()
		return nil, fmt.Errorf("grpc: %w", err)
	}
	h.grpcSrv = srv

	// Monitor for fatal serve errors in the background and propagate them
	// through h.fatalErr so callers can react (e.g. exit the process).
	if ch := srv.ServeErr(); ch != nil {
		go func() {
			if err := <-ch; err != nil {
				slog.Error("gRPC server stopped unexpectedly", "error", err)
				h.fatalErr <- err
			}
			close(h.fatalErr)
		}()
	} else {
		close(h.fatalErr)
	}

	// Start event delivery only after all components are ready.
	// This eliminates the nil-pointer race between New and event arrival.
	sys.Start()
	return h, nil
}

// Close drains pending auth events, stops the gRPC server, then shuts down
// sysext. The drain order is important: auth decisions must be delivered to
// sysext before the ES client is destroyed.
func (h *Handler) Close() {
	if h.grpcSrv != nil {
		h.grpcSrv.Stop() // waits for all streams to finish
	}
	if h.agg != nil {
		h.agg.Close() // auto-allow any remaining pending events
	}
	if h.closeSys != nil {
		h.closeSys()
	}
}

// FatalErr returns a channel that receives a fatal gRPC serve error and is then
// closed. If the server stopped cleanly the channel is closed without a value.
// Callers should select on this channel alongside OS signals to detect
// unexpected server death and initiate shutdown.
func (h *Handler) FatalErr() <-chan error {
	return h.fatalErr
}

// HandleEvent implements sysext.EventReceiver. It dispatches the event to all
// matching gRPC clients via the EventBus and registers AUTH events with the
// Aggregator so that client decisions are collected and forwarded to sysext.
func (h *Handler) HandleEvent(event esevents.Event) {
	recipients := h.bus.Dispatch(event)
	if event.IsAuth {
		// Expect may resolve immediately (auto-allow) if recipients is empty.
		h.agg.Expect(event.EventID, recipients)
	}
}

// OnSubscribe implements grpcserver.MessageHandler. It registers the session
// in the EventBus, updates the sysext subscription to cover any new event
// types this client requires, and returns a notification channel for the gRPC
// server to stream from.
func (h *Handler) OnSubscribe(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error) {
	c, newTypes := h.bus.Add(sessionID, cfg.ID, cfg)

	// Subscribe sysext to event types no other client was already watching.
	if len(newTypes) > 0 && h.subscribeSys != nil {
		if err := h.subscribeSys(newTypes); err != nil {
			h.bus.Remove(sessionID) // rollback: types were never subscribed
			return nil, nil, fmt.Errorf("sysext subscribe: %w", err)
		}
	}

	cleanup := func() {
		// Unsubscribe event types no longer needed by any remaining client.
		removedTypes := h.bus.Remove(sessionID)
		if len(removedTypes) > 0 && h.unsubscribeSys != nil {
			if err := h.unsubscribeSys(removedTypes); err != nil {
				slog.Warn("sysext unsubscribe on client disconnect", "error", err)
			}
		}
		// Release the client from any in-flight auth aggregations so those
		// events are not held open until the sysext timeout fires.
		h.agg.ClientDisconnected(sessionID)
	}

	return c.Notify(), cleanup, nil
}

// OnMessage implements grpcserver.MessageHandler. It routes auth decisions to
// the Aggregator and handles control messages.
func (h *Handler) OnMessage(sessionID string, msg *pb.ClientMessage) (disconnect bool, err error) {
	switch {
	case msg.Decision != nil:
		// Record validates that sessionID is in the expected set for the event,
		// so a client cannot resolve an event it did not receive.
		return false, h.agg.Record(msg.Decision.EventID, sessionID, msg.Decision.Allow)

	case msg.Disconnect:
		return true, nil

	default:
		return false, nil
	}
}
