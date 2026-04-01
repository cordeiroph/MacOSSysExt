package monitor

import (
	"encoding/json"

	"google.golang.org/grpc/encoding"
)

func init() {
	// Override the default "proto" codec with a JSON implementation.
	// This lets us use plain Go structs as gRPC message types without
	// running protoc or implementing protoreflect.Message.
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Name() string { return "proto" }

func (jsonCodec) Marshal(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

func (jsonCodec) Unmarshal(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}
