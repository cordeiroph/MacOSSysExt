// Package grpcserver implements the ESMonitor gRPC transport layer.
// All message routing is delegated to a MessageHandler provided at construction.
package grpcserver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/cordeiroph/MacOSSysExt/internal/certpin"
	pb "github.com/cordeiroph/MacOSSysExt/pkg/monitor"
)

// MessageHandler processes messages exchanged on a client stream.
// sessionID is a server-assigned opaque identifier unique to the connection.
type MessageHandler interface {
	// OnSubscribe is called with the server-assigned sessionID and the client's
	// SubscriptionConfig. It returns a channel of events to stream and a
	// cleanup function that must be called when the stream closes.
	OnSubscribe(sessionID string, cfg *pb.SubscriptionConfig) (<-chan *pb.EventNotification, func(), error)

	// OnMessage is called for every ClientMessage after the initial subscribe.
	// Returning disconnect=true causes the server to close the stream.
	OnMessage(sessionID string, msg *pb.ClientMessage) (disconnect bool, err error)
}

// Server manages the gRPC listener and delegates message handling.
type Server struct {
	handler        MessageHandler
	token          string
	certFile       string
	keyFile        string
	clientCertFile string    // non-empty enables mTLS with cert pinning
	grpcSrv        *grpc.Server
	serveErr       <-chan error // receives fatal Serve errors after Init
}

// New creates a Server. Set token to "" to disable bearer-token authentication.
func New(handler MessageHandler, token string) *Server {
	return &Server{handler: handler, token: token}
}

// WithTLS configures the server to use TLS. certFile and keyFile are paths to
// PEM-encoded certificate and private key files. Returns the receiver for chaining.
func (s *Server) WithTLS(certFile, keyFile string) *Server {
	s.certFile = certFile
	s.keyFile = keyFile
	return s
}

// WithClientCertPin enables mutual TLS and pins the accepted client to the
// certificate at clientCertFile. The server will require a client certificate
// and reject any whose SPKI SHA-256 does not match the pin derived from
// clientCertFile. Must be called after WithTLS. Returns the receiver for chaining.
func (s *Server) WithClientCertPin(clientCertFile string) *Server {
	s.clientCertFile = clientCertFile
	return s
}

// Init binds to addr, registers the ESMonitor service, and starts accepting
// connections in a background goroutine.
//
// addr may be:
//   - "host:port"        — TCP (e.g. ":50051")
//   - "unix:///abs/path" — Unix domain socket
//
// Init waits up to 5 ms for an immediate startup failure (e.g. port conflict)
// before returning. Fatal errors that arrive later are available via ServeErr.
func (s *Server) Init(addr string) error {
	network, address := parseAddr(addr)
	lis, err := net.Listen(network, address)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	var opts []grpc.ServerOption
	if s.certFile != "" {
		tlsCfg, err := s.buildTLSConfig()
		if err != nil {
			return err
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}

	s.grpcSrv = grpc.NewServer(opts...)
	pb.RegisterESMonitorServer(s.grpcSrv, s)

	serveErr := make(chan error, 1)
	go func() {
		slog.Info("grpc listening", "addr", addr)
		if err := s.grpcSrv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			slog.Error("grpc serve error", "error", err)
			serveErr <- err
		}
		close(serveErr)
	}()

	// Give Serve a short window to detect fast-fail conditions (port conflict,
	// invalid cert, etc.) before returning control to the caller.
	select {
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("grpc serve: %w", err)
		}
		// Channel closed without error — server exited cleanly (test scenario).
	case <-time.After(5 * time.Millisecond):
		// Server is running; expose the channel for late-failure monitoring.
		s.serveErr = serveErr
	}
	return nil
}

// ServeErr returns a channel that receives any fatal Serve error after Init.
// The channel is closed when the server stops cleanly. May be nil if the
// server stopped within the Init fast-fail window.
func (s *Server) ServeErr() <-chan error {
	return s.serveErr
}

// buildTLSConfig constructs the server tls.Config. When clientCertFile is set
// it enables mutual TLS and pins the accepted client certificate by SPKI hash.
func (s *Server) buildTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS credentials: %w", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	if s.clientCertFile != "" {
		pin, err := certpin.LoadPin(s.clientCertFile)
		if err != nil {
			return nil, fmt.Errorf("load client cert pin: %w", err)
		}
		tlsCfg.ClientAuth = tls.RequireAnyClientCert
		tlsCfg.VerifyPeerCertificate = certpin.Verifier(pin)
		slog.Info("mTLS enabled — client cert pinned", "cert", s.clientCertFile)
	}

	return tlsCfg, nil
}

// Stop performs a graceful shutdown, waiting for in-flight RPCs to complete.
func (s *Server) Stop() {
	if s.grpcSrv != nil {
		s.grpcSrv.GracefulStop()
	}
}

// Subscribe is the gRPC bidirectional streaming handler.
func (s *Server) Subscribe(stream pb.ESMonitor_SubscribeServer) error {
	if err := s.authenticate(stream.Context()); err != nil {
		return err
	}

	// First message must be a SubscriptionConfig.
	first, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("receiving subscription config: %w", err)
	}
	cfg := first.Subscribe
	if cfg == nil {
		return status.Error(codes.InvalidArgument, "first message must be a SubscriptionConfig")
	}
	if cfg.ID == "" {
		return status.Error(codes.InvalidArgument, "SubscriptionConfig.id must not be empty")
	}

	sessionID := newSessionID()
	slog.Info("client connected",
		"label", cfg.ID,
		"session", sessionID,
		"events", cfg.EventTypes,
		"ignored", cfg.IgnoredProcessPaths,
		"watched", cfg.WatchedProcessPaths,
	)

	events, cleanup, err := s.handler.OnSubscribe(sessionID, cfg)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer func() {
		cleanup()
		slog.Info("client disconnected", "label", cfg.ID, "session", sessionID)
	}()

	ctx := stream.Context()
	// done is closed when Subscribe returns, ensuring the send goroutine never
	// calls stream.Send after the stream has been torn down by the framework.
	done := make(chan struct{})
	defer close(done)
	sendDone := make(chan error, 1)

	// Forward events from the handler to the client stream.
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				sendDone <- ctx.Err()
				return
			case notif, ok := <-events:
				if !ok {
					sendDone <- nil
					return
				}
				if err := stream.Send(notif); err != nil {
					sendDone <- err
					return
				}
			}
		}
	}()

	// Receive messages from the client and delegate to the handler.
	recvErr := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			disconnect, err := s.handler.OnMessage(sessionID, msg)
			if err != nil {
				// Handler errors (e.g. malformed decision, unknown event ID) are
				// logged but not surfaced to the client. The client has no safe
				// recovery path for individual message errors on a bidi stream, and
				// closing the stream for a single bad message would be overly
				// disruptive. The log entry is the operator signal.
				slog.Warn("handler error", "session", sessionID, "error", err)
			}
			if disconnect {
				recvErr <- nil
				return
			}
		}
	}()

	select {
	case err := <-sendDone:
		return err
	case err := <-recvErr:
		if err == io.EOF {
			return nil
		}
		return err
	}
}

// authenticate verifies the bearer token using a constant-time comparison
// to prevent timing side-channel attacks.
func (s *Server) authenticate(ctx context.Context) error {
	if s.token == "" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return status.Error(codes.Unauthenticated, "missing authorization header")
	}
	bearer := strings.TrimPrefix(vals[0], "Bearer ")
	if subtle.ConstantTimeCompare([]byte(bearer), []byte(s.token)) != 1 {
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	return nil
}

// parseAddr splits a "unix:///abs/path" address into ("unix", "/abs/path")
// and returns ("tcp", addr) for everything else.
// Only the canonical three-slash form (unix:///abs/path) is accepted; two-slash
// URIs (unix://host/path) are treated as TCP addresses to avoid silently
// producing a relative socket path.
func parseAddr(addr string) (network, address string) {
	if strings.HasPrefix(addr, "unix:///") {
		return "unix", strings.TrimPrefix(addr, "unix://")
	}
	return "tcp", addr
}

// newSessionID returns a random 16-character hex session identifier.
func newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is unrecoverable on a healthy system.
		panic("crypto/rand: " + err.Error())
	}
	return fmt.Sprintf("%x", b)
}
