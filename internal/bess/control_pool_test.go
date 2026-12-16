package bess

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/descriptorpb"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

type countingConn struct {
	id     int
	calls  atomic.Int64
	closed atomic.Bool
}

func (c *countingConn) Invoke(context.Context, string, any, any, ...grpc.CallOption) error {
	c.calls.Add(1)
	return nil
}

func (c *countingConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	c.calls.Add(1)
	return nil, errors.New("fake stream")
}

func (c *countingConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestControlConnsAlternateAndCloseEveryConnection(t *testing.T) {
	a, b := &countingConn{id: 0}, &countingConn{id: 1}
	pool := &controlConns{conns: []controllingConn{a, b}}
	for i := 0; i < 4; i++ {
		if err := pool.Invoke(context.Background(), "/bess.pb.v2.Control/GetCapabilities", nil, nil); err != nil {
			t.Fatalf("Invoke: %v", err)
		}
	}
	for i := 0; i < 4; i++ {
		if _, err := pool.NewStream(context.Background(), &grpc.StreamDesc{}, "/bess.pb.v2.Control/ApplyTransaction"); err == nil {
			t.Fatal("fake NewStream returned no error")
		}
	}
	if got := a.calls.Load(); got != 4 {
		t.Fatalf("first connection saw %d calls, want 4", got)
	}
	if got := b.calls.Load(); got != 4 {
		t.Fatalf("second connection saw %d calls, want 4", got)
	}
	if err := pool.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !a.closed.Load() || !b.closed.Load() {
		t.Fatal("Close did not close every connection")
	}
}

func TestDialUsesBothControlConnections(t *testing.T) {
	server := grpc.NewServer()
	pb.RegisterControlServer(server, countedErasePeer{plugin: &descriptorpb.FileDescriptorSet{}})
	lis := bufconn.Listen(1 << 16)
	go server.Serve(lis)
	t.Cleanup(server.Stop)
	var dials atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := Dial(ctx, "passthrough:///bess", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		dials.Add(1)
		return lis.DialContext(ctx)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := dials.Load(); got != kControlConnections {
		t.Fatalf("Dial opened %d connections, want %d", got, kControlConnections)
	}
}
