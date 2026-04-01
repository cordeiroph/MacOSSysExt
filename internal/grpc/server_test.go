package grpcserver_test

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	grpcserver "github.com/cordeiroph/MacOSSysExt/internal/grpc"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// ─── parseAddr ────────────────────────────────────────────────────────────────

// parseAddr is unexported so we test it indirectly by checking that Init
// succeeds for each address form. We also export it via export_test.go.

func TestParseAddr(t *testing.T) {
	tests := []struct {
		addr    string
		network string
		address string
	}{
		{":50051", "tcp", ":50051"},
		{"localhost:50051", "tcp", "localhost:50051"},
		{"0.0.0.0:0", "tcp", "0.0.0.0:0"},
		{"unix:///tmp/test.sock", "unix", "/tmp/test.sock"},
		{"unix:///var/run/es.sock", "unix", "/var/run/es.sock"},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			gotNet, gotAddr := grpcserver.ParseAddr(tt.addr)
			if gotNet != tt.network {
				t.Errorf("network = %q; want %q", gotNet, tt.network)
			}
			if gotAddr != tt.address {
				t.Errorf("address = %q; want %q", gotAddr, tt.address)
			}
		})
	}
}

// ─── newSessionID ─────────────────────────────────────────────────────────────

func TestNewSessionID_Format(t *testing.T) {
	id := grpcserver.NewSessionID()
	if len(id) != 16 {
		t.Errorf("session ID length = %d; want 16", len(id))
	}
	for _, c := range id {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Errorf("session ID %q contains non-hex character %q", id, c)
		}
	}
}

func TestNewSessionID_Unique(t *testing.T) {
	const n = 1000
	seen := make(map[string]bool, n)
	for range n {
		id := grpcserver.NewSessionID()
		if seen[id] {
			t.Fatalf("duplicate session ID generated: %q", id)
		}
		seen[id] = true
	}
}

// ─── integration test setup ───────────────────────────────────────────────────

// mockHandler implements grpcserver.MessageHandler for testing.
type mockHandler struct {
	onSubscribe func(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error)
	onMessage   func(sessionID string, msg *pb.ClientMessage) (bool, error)
}

func (m *mockHandler) OnSubscribe(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error) {
	if m.onSubscribe != nil {
		return m.onSubscribe(sessionID, cfg)
	}
	ch := make(chan *pb.EventNotification, 1)
	return ch, func() { close(ch) }, nil
}

func (m *mockHandler) OnMessage(sessionID string, msg *pb.ClientMessage) (bool, error) {
	if m.onMessage != nil {
		return m.onMessage(sessionID, msg)
	}
	return false, nil
}

// startServerOnPort creates a server, binds to a random port via net.Listen,
// passes that address to Init, and returns a usable gRPC client.
func startServerOnPort(t *testing.T, h grpcserver.MessageHandler, token string) (pb.ESMonitorClient, func()) {
	t.Helper()

	// Get a free port.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := lis.Addr().String()
	lis.Close() // Release; small TOCTOU window acceptable in tests.

	srv := grpcserver.New(h, token)
	if err := srv.Init(addr); err != nil {
		t.Fatalf("srv.Init(%s): %v", addr, err)
	}

	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		srv.Stop()
		t.Fatalf("grpc.NewClient: %v", err)
	}

	stop := func() {
		conn.Close()
		srv.Stop()
	}
	t.Cleanup(stop)

	return pb.NewESMonitorClient(conn), stop
}

// subscribe sends the initial SubscriptionConfig and returns the open stream.
func subscribe(t *testing.T, ctx context.Context, client pb.ESMonitorClient, cfg *pb.SubscriptionConfig) pb.ESMonitor_SubscribeClient {
	t.Helper()
	stream, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := stream.Send(&pb.ClientMessage{Subscribe: cfg}); err != nil {
		t.Fatalf("send SubscriptionConfig: %v", err)
	}
	return stream
}

// ─── bearer token authentication ─────────────────────────────────────────────

func TestServer_Auth_NoToken_AcceptsAll(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stream := subscribe(t, ctx, client, &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})
	// Sending disconnect should succeed (server accepted the connection).
	if err := stream.Send(&pb.ClientMessage{Disconnect: true}); err != nil {
		t.Errorf("unexpected send error: %v", err)
	}
}

func TestServer_Auth_ValidToken_Accepted(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "secret-token")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer secret-token")

	stream := subscribe(t, ctx, client, &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})
	_ = stream.Send(&pb.ClientMessage{Disconnect: true})
}

func TestServer_Auth_InvalidToken_Rejected(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "secret-token")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer wrong-token")

	stream, err := client.Subscribe(ctx)
	if err != nil {
		// Connection-level error before Subscribe — also acceptable.
		return
	}
	// The error surfaces on the first Recv after the server rejects auth.
	if err := stream.Send(&pb.ClientMessage{Subscribe: &pb.SubscriptionConfig{ID: "c"}}); err != nil {
		return // send itself may fail
	}
	_, err = stream.Recv()
	if err == nil {
		t.Error("expected authentication error, got nil")
	}
}

func TestServer_Auth_MissingToken_Rejected(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "secret-token")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// No authorization metadata.

	stream, err := client.Subscribe(ctx)
	if err != nil {
		return
	}
	_ = stream.Send(&pb.ClientMessage{Subscribe: &pb.SubscriptionConfig{ID: "c"}})
	_, err = stream.Recv()
	if err == nil {
		t.Error("expected unauthenticated error, got nil")
	}
}

// ─── Subscribe protocol ───────────────────────────────────────────────────────

func TestServer_Subscribe_FirstMessageMustBeConfig(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stream, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	// Send a decision instead of a SubscriptionConfig.
	_ = stream.Send(&pb.ClientMessage{
		Decision: &pb.AuthDecision{EventID: "x", Allow: true},
	})
	_, err = stream.Recv()
	if err == nil {
		t.Error("expected error when first message is not SubscriptionConfig")
	}
}

func TestServer_Subscribe_EmptyClientID_Rejected(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stream, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	_ = stream.Send(&pb.ClientMessage{
		Subscribe: &pb.SubscriptionConfig{ID: ""}, // empty ID
	})
	_, err = stream.Recv()
	if err == nil {
		t.Error("expected error for empty client ID")
	}
}

// ─── Event delivery ───────────────────────────────────────────────────────────

func TestServer_Subscribe_EventsForwardedToClient(t *testing.T) {
	notifCh := make(chan *pb.EventNotification, 4)
	h := &mockHandler{
		onSubscribe: func(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error) {
			return notifCh, func() {}, nil
		},
	}

	client, _ := startServerOnPort(t, h, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stream := subscribe(t, ctx, client, &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})

	// Inject an event from the server side.
	notifCh <- &pb.EventNotification{
		EventType: pb.ESEventNotifyFork,
		PID:       42,
		Fork:      &pb.ForkEvent{ChildPID: 99},
	}

	notif, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if notif.Fork == nil || notif.Fork.ChildPID != 99 {
		t.Errorf("unexpected notification: %+v", notif)
	}
}

// ─── Disconnect ───────────────────────────────────────────────────────────────

func TestServer_Subscribe_DisconnectMessage_ClosesStream(t *testing.T) {
	client, _ := startServerOnPort(t, &mockHandler{}, "")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	stream := subscribe(t, ctx, client, &pb.SubscriptionConfig{
		ID:         "c",
		EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
	})

	if err := stream.Send(&pb.ClientMessage{Disconnect: true}); err != nil {
		t.Fatalf("send Disconnect: %v", err)
	}

	// Server should close the stream; Recv should return EOF or a closed-stream error.
	_, err := stream.Recv()
	if err == nil {
		t.Error("expected stream to be closed after Disconnect, got nil error")
	}
	if err != io.EOF && !isClosedStreamErr(err) {
		// Any stream-closed error is acceptable.
		t.Logf("stream closed with: %v (acceptable)", err)
	}
}

// ─── SessionID forwarded to handler ──────────────────────────────────────────

func TestServer_Subscribe_SessionIDIsUniquePerConnection(t *testing.T) {
	var sessions []string
	var mu = new(struct{ sync.Mutex })
	h := &mockHandler{
		onSubscribe: func(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error) {
			mu.Lock()
			sessions = append(sessions, sessionID)
			mu.Unlock()
			ch := make(chan *pb.EventNotification, 1)
			return ch, func() { close(ch) }, nil
		},
	}

	client, _ := startServerOnPort(t, h, "")

	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		stream := subscribe(t, ctx, client, &pb.SubscriptionConfig{
			ID:         "c",
			EventTypes: []pb.ESEventType{pb.ESEventNotifyFork},
		})
		_ = i
		_ = stream.Send(&pb.ClientMessage{Disconnect: true})
		_, _ = stream.Recv()
		cancel()
	}

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()

	if len(sessions) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(sessions))
	}
	seen := make(map[string]bool)
	for _, s := range sessions {
		if seen[s] {
			t.Errorf("duplicate session ID: %q", s)
		}
		seen[s] = true
	}
}

func isClosedStreamErr(err error) bool {
	if err == nil {
		return false
	}
	if err == io.EOF {
		return true
	}
	_, ok := status.FromError(err)
	return ok
}
