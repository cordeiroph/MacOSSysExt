package monitor

import (
	"context"

	"google.golang.org/grpc"
)

// ─── Server-side interface ────────────────────────────────────────────────────

// ESMonitorServer is implemented by the gRPC server.
type ESMonitorServer interface {
	Subscribe(ESMonitor_SubscribeServer) error
}

// ESMonitor_SubscribeServer is the server-side half of the bidirectional stream.
type ESMonitor_SubscribeServer interface {
	Send(*EventNotification) error
	Recv() (*ClientMessage, error)
	grpc.ServerStream
}

type esMonitorSubscribeServer struct{ grpc.ServerStream }

func (s *esMonitorSubscribeServer) Send(m *EventNotification) error {
	return s.ServerStream.SendMsg(m)
}

func (s *esMonitorSubscribeServer) Recv() (*ClientMessage, error) {
	m := new(ClientMessage)
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}

// RegisterESMonitorServer registers the service implementation with a gRPC server.
func RegisterESMonitorServer(s *grpc.Server, srv ESMonitorServer) {
	s.RegisterService(&esMonitorServiceDesc, srv)
}

var esMonitorServiceDesc = grpc.ServiceDesc{
	ServiceName: "monitor.ESMonitor",
	HandlerType: (*ESMonitorServer)(nil),
	Methods:     []grpc.MethodDesc{},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "Subscribe",
			Handler:       esMonitorSubscribeHandler,
			ServerStreams: true,
			ClientStreams: true,
		},
	},
	Metadata: "monitor.proto",
}

func esMonitorSubscribeHandler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(ESMonitorServer).Subscribe(&esMonitorSubscribeServer{stream})
}

// ─── Client-side interface ────────────────────────────────────────────────────

// ESMonitorClient is the gRPC client stub.
type ESMonitorClient interface {
	Subscribe(ctx context.Context, opts ...grpc.CallOption) (ESMonitor_SubscribeClient, error)
}

// ESMonitor_SubscribeClient is the client-side half of the bidirectional stream.
type ESMonitor_SubscribeClient interface {
	Send(*ClientMessage) error
	Recv() (*EventNotification, error)
	grpc.ClientStream
}

type esMonitorClient struct{ cc grpc.ClientConnInterface }

// NewESMonitorClient returns a new client stub connected through cc.
func NewESMonitorClient(cc grpc.ClientConnInterface) ESMonitorClient {
	return &esMonitorClient{cc}
}

func (c *esMonitorClient) Subscribe(ctx context.Context, opts ...grpc.CallOption) (ESMonitor_SubscribeClient, error) {
	stream, err := c.cc.NewStream(ctx, &esMonitorServiceDesc.Streams[0], "/monitor.ESMonitor/Subscribe", opts...)
	if err != nil {
		return nil, err
	}
	return &esMonitorSubscribeClient{stream}, nil
}

type esMonitorSubscribeClient struct{ grpc.ClientStream }

func (c *esMonitorSubscribeClient) Send(m *ClientMessage) error {
	return c.ClientStream.SendMsg(m)
}

func (c *esMonitorSubscribeClient) Recv() (*EventNotification, error) {
	m := new(EventNotification)
	if err := c.ClientStream.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}
