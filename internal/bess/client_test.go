// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	reflectionpb "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	sdk "github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	"github.com/krsna1729/upf/internal/scaletest"
)

type countedErasePeer struct {
	pb.UnimplementedControlServer
	plugin *descriptorpb.FileDescriptorSet
}

func (p countedErasePeer) GetSchema(context.Context, *pb.GetSchemaRequest) (*pb.GetSchemaResponse, error) {
	return &pb.GetSchemaResponse{DaemonEpoch: 7, Descriptors: p.plugin}, nil
}

func (countedErasePeer) ListTransactionResources(context.Context, *pb.ListTransactionResourcesRequest) (*pb.ListTransactionResourcesResponse, error) {
	return &pb.ListTransactionResourcesResponse{DaemonEpoch: 7}, nil
}

func (countedErasePeer) GetCapabilities(context.Context, *pb.GetCapabilitiesRequest) (*pb.GetCapabilitiesResponse, error) {
	return &pb.GetCapabilitiesResponse{DaemonEpoch: 7}, nil
}

func TestRefreshRequiresDaemonAndPluginCountedEraseSchema(t *testing.T) {
	for _, tc := range []struct {
		name       string
		plugin     bool
		reflection bool
		observed   bool
		want       bool
	}{
		{"supported", true, true, true, true},
		{"legacy daemon", true, true, false, false},
		{"legacy plugin", false, true, true, false},
		{"reflection unavailable", true, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := grpc.NewServer()
			plugin := &descriptorpb.FileDescriptorProto{
				Name:    proto.String("upf_datapath.proto"),
				Package: proto.String("upf.pb"),
				Syntax:  proto.String("proto3"),
				MessageType: []*descriptorpb.DescriptorProto{{
					Name: proto.String("UpfSessionKey"),
				}},
			}
			if tc.plugin {
				plugin.MessageType = append(plugin.MessageType, &descriptorpb.DescriptorProto{
					Name: proto.String("SessionEraseCounts"),
				})
			}
			peer := countedErasePeer{plugin: &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{plugin}}}
			pb.RegisterControlServer(server, peer)
			if tc.reflection {
				control := protodesc.ToFileDescriptorProto((&pb.TransactionOpResult{}).ProtoReflect().Descriptor().ParentFile())
				if !tc.observed {
					for _, msg := range control.GetMessageType() {
						if msg.GetName() == "TransactionOpResult" {
							msg.Field = msg.Field[:2] // older daemon: only status and error
						}
					}
				}
				fd, err := protodesc.NewFile(control, protoregistry.GlobalFiles)
				if err != nil {
					t.Fatal(err)
				}
				files := new(protoregistry.Files)
				if err := files.RegisterFile(fd); err != nil {
					t.Fatal(err)
				}
				reflectionpb.RegisterServerReflectionServer(server,
					reflection.NewServer(reflection.ServerOptions{DescriptorResolver: files}))
			}
			lis := bufconn.Listen(1 << 16)
			go server.Serve(lis)
			t.Cleanup(server.Stop)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := Dial(ctx, "passthrough:///bess", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return lis.DialContext(ctx)
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if got := c.SupportsCountedErase(); got != tc.want {
				t.Fatalf("daemon counted erase support=%v, want %v", got, tc.want)
			}
		})
	}
}

type admissionWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *admissionWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

// A deadline while waiting for the admission slot is a definite cancellation:
// no schema lookup, encoding, SDK request or slot release has happened.
func TestApplyCancellationWhileWaitingForSlot(t *testing.T) {
	c := &Client{inFlight: make(chan struct{}, 1)}
	c.inFlight <- struct{}{}
	defer func() { <-c.inFlight }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiting := &admissionWaitContext{Context: ctx, waiting: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- c.Apply(waiting, Change{Resource: "never-looked-up", Value: Fields(struct{}{})})
	}()
	select {
	case <-waiting.waiting:
	case <-time.After(time.Second):
		t.Fatal("Apply did not reach cancellable admission")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Apply returned %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled Apply remained blocked on admission")
	}
	if len(c.inFlight) != 1 {
		t.Fatal("cancelled Apply released another transaction's slot")
	}
}

type receiptConnection struct {
	grpc.ClientConnInterface
	found bool
	epoch uint64
	rec   *pb.TransactionRecord
	asked string
}

func (c *receiptConnection) Invoke(_ context.Context, method string, in, out any, _ ...grpc.CallOption) error {
	if method != pb.Control_GetTransaction_FullMethodName {
		return errors.New("unexpected write during receipt lookup")
	}
	c.asked = in.(*pb.GetTransactionRequest).GetRequestId()
	reply := out.(*pb.GetTransactionResponse)
	reply.Known, reply.DaemonEpoch, reply.Record = c.found, c.epoch, c.rec
	return nil
}

func TestRecoverApplyRequiresOriginalReceiptAndEpoch(t *testing.T) {
	const id, epoch = "original", 1
	for _, tc := range []struct {
		name    string
		found   bool
		epoch   uint64
		id      string
		outcome pb.TransactionRecord_Outcome
		known   bool
		refused bool
	}{
		{"missing", false, epoch, "", pb.TransactionRecord_OUTCOME_UNSPECIFIED, false, false},
		{"applied", true, epoch, id, pb.TransactionRecord_OUTCOME_APPLIED, true, false},
		{"refused", true, epoch, id, pb.TransactionRecord_OUTCOME_REJECTED, true, true},
		{"different receipt", true, epoch, "other", pb.TransactionRecord_OUTCOME_REJECTED, false, false},
		{"different epoch", true, epoch + 1, id, pb.TransactionRecord_OUTCOME_REJECTED, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &receiptConnection{found: tc.found, epoch: tc.epoch,
				rec: &pb.TransactionRecord{RequestId: tc.id, Outcome: tc.outcome}}
			client := &Client{sdk: sdk.NewClient(conn, sdk.DefaultRetryPolicy())}
			applyErr := &TransportError{RequestID: id}
			known, err := client.RecoverApply(context.Background(), applyErr)
			if known || err != nil || conn.asked != "" {
				t.Fatal("an ordinary Apply error does not prove that it never resent after a journal miss")
			}
			known, err = client.RecoverApply(context.Background(), &unansweredApply{TransportError: applyErr, epoch: epoch})
			var refused *RejectedError
			if conn.asked != id || known != tc.known || errors.As(err, &refused) != tc.refused {
				t.Fatalf("lookup %q: known=%v error=%v", conn.asked, known, err)
			}
		})
	}
}

type unfencedResetPeer struct{ grpc.ClientConnInterface }

func (unfencedResetPeer) Invoke(_ context.Context, _ string, _, reply any, _ ...grpc.CallOption) error {
	// An older peer applies the reset but does not know the fence fields.
	resp := reply.(*pb.ResetResourcesResponse)
	resp.Removed = 1
	resp.DaemonEpoch = 7
	return nil
}

func TestResetResourcesRejectsUnfencedPeerOnlyWhenRequested(t *testing.T) {
	c := &Client{sdk: sdk.NewClient(unfencedResetPeer{}, sdk.DefaultRetryPolicy()), epoch: 7}
	ctx := context.Background()
	if _, err := c.ResetResources(ctx, true, "pdr/rules"); err == nil {
		t.Fatal("accepted an older daemon's unacknowledged reset as a reader fence")
	}
	if got, err := c.ResetResources(ctx, false, "pdr/rules"); err != nil || got != 1 {
		t.Fatalf("unfenced reset with an older daemon: removed %d, err %v", got, err)
	}
}

type clearStorePeer struct {
	grpc.ClientConnInterface
	statusCalls int
}

func (p *clearStorePeer) Invoke(_ context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	switch resp := reply.(type) {
	case *pb.ListTransactionResourcesResponse:
		resp.DaemonEpoch = 7
	case *pb.InvokeActionResponse:
		var sequence uint64
		switch args.(*pb.InvokeActionRequest).GetAction() {
		case "clear_tracked":
			sequence = 2
		case "clear_status":
			p.statusCalls++
			// Ticket 1 is a completed clear from a previous run.
			sequence = uint64(p.statusCalls)
		default:
			return errors.New("unexpected store action")
		}
		result, err := anypb.New(wrapperspb.UInt64(sequence))
		resp.Result, resp.DaemonEpoch = result, 7
		return err
	default:
		return fmt.Errorf("unexpected RPC %s", method)
	}
	return nil
}

func TestClearStoreWaitsForItsOwnCompletion(t *testing.T) {
	files, err := protodesc.NewFiles(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name:    proto.String("module_msg.proto"),
		Package: proto.String("bess.pb"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("PacketStoreCommandClearArg"),
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	peer := &clearStorePeer{}
	c := &Client{sdk: sdk.NewClient(peer, sdk.DefaultRetryPolicy()), files: files}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.ClearStore(ctx, "buf"); err != nil {
		t.Fatal(err)
	}
	if peer.statusCalls != 2 {
		t.Fatalf("clear returned before its own completion: %d status calls", peer.statusCalls)
	}
}

// TestUintFieldOnASchemaWithoutIt is the fallback a daemon running an older
// plugin needs: its schema has no stamp and clock fields at all, so a reading
// must carry no times and no panic -- a nil descriptor inside the reporting
// loop would take the node's reports down with it.
func TestUintFieldOnASchemaWithoutIt(t *testing.T) {
	fdp := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("old.proto"),
		Package: proto.String("old"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("Response"),
			Field: []*descriptorpb.FieldDescriptorProto{{
				Name:   proto.String("packets"),
				Number: proto.Int32(1),
				Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:   descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum(),
			}},
		}},
	}
	file, err := protodesc.NewFile(fdp, nil)
	if err != nil {
		t.Fatalf("building the old schema: %v", err)
	}
	md := file.Messages().ByName("Response")
	m := dynamicpb.NewMessage(md)
	if got := uintField(m, "first_packet_ns"); got != 0 {
		t.Errorf("a field the schema does not have read as %d, want 0", got)
	}
	if got := uintField(m, "read_monotonic_ns"); got != 0 {
		t.Errorf("a field the schema does not have read as %d, want 0", got)
	}
	m.Set(md.Fields().ByName("packets"), protoreflect.ValueOfUint64(7))
	if got := uintField(m, "packets"); got != 7 {
		t.Errorf("a field the schema has read as %d, want 7", got)
	}
}

// TestPacketTimePlacesAStampOnTheWallClock pins the conversion the counting
// module's stamps need: they are nanoseconds of the module's monotonic clock,
// and the reading carries the wall clock it read at, which is what an SMF's
// Time of First/Last Packet (TS 29.244 8.2.44, 8.2.45) is measured against.
// Both zeros and stamps older than the reading are unknown, never an instant.
func TestPacketTimePlacesAStampOnTheWallClock(t *testing.T) {
	wall := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	const mono = 600_000_000_000 // ten minutes into the daemon's monotonic clock
	cases := []struct {
		name  string
		stamp uint64
		want  time.Time
	}{
		{"a packet before the reading", mono - 250_000_000, wall.Add(-250 * time.Millisecond)},
		{"a packet at the reading's own instant", mono, wall},
		{"a packet stamped as the reading ran", mono + 1000, wall.Add(time.Microsecond)},
		{"no packet counted", 0, time.Time{}},
		{"the previous window's last packet (a reissued id)", mono - 60_000_000_000, wall.Add(-time.Minute)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := packetTime(c.stamp, mono, wall.UnixNano()); !got.Equal(c.want) {
				t.Errorf("packetTime(%d) = %v, want %v", c.stamp, got, c.want)
			}
		})
	}
}

// A graph's get_counts argument is the same message on the wire without table
// and works with the old schema. An appliance request selects exactly one of
// its counter tables; a daemon lacking that field must refuse it, never
// silently read a different table.
func TestCounterCommandTableSelection(t *testing.T) {
	for _, withTable := range []bool{false, true} {
		client := &Client{files: countArgFiles(t, withTable)}
		for _, restart := range []bool{false, true} {
			module, got, err := client.countRequest("cnt_ul", restart, []uint32{7, 9})
			if err != nil || module != "cnt_ul" {
				t.Fatalf("graph command: module %q, error %v", module, err)
			}
			want, err := client.Message("upf.pb.UrrCountCommandGetCountsArg",
				map[string]any{"action_ids": []uint32{7, 9}, "restart_window": restart})
			if err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(onTheWire(t, got), want) {
				t.Errorf("graph argument changed: got %v, want %v", got, want)
			}
			for _, table := range []string{"counters_ul", "counters_dl", "buffer_counters"} {
				module, arg, err := client.countRequest("upf/"+table, restart, []uint32{7, 9})
				if !withTable {
					if err == nil {
						t.Error("appliance command accepted by a schema without table")
					}
					continue
				}
				if err != nil || module != "upf" {
					t.Fatalf("appliance command: module %q, error %v", module, err)
				}
				m := onTheWire(t, arg).ProtoReflect()
				if got := m.Get(m.Descriptor().Fields().ByName("table")).String(); got != table {
					t.Errorf("selected table %q, want %q", got, table)
				}
				m.Clear(m.Descriptor().Fields().ByName("table"))
				if !proto.Equal(m.Interface(), want) {
					t.Errorf("appliance changed other arguments: got %v, want %v", m, want)
				}
			}
		}
	}
}

// onTheWire is m as the daemon reads it: marshaled, then parsed by its own
// schema, so a field m carries pre-encoded is a field again.
func onTheWire(t *testing.T, m proto.Message) proto.Message {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out := m.ProtoReflect().New().Interface()
	if err := proto.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

// countArgFiles is a schema holding UrrCountCommandGetCountsArg, with the
// appliance's table selector or without it (a graph daemon's older plugin).
func countArgFiles(t *testing.T, withTable bool) *protoregistry.Files {
	t.Helper()
	fields := []*descriptorpb.FieldDescriptorProto{
		{Name: proto.String("action_ids"), Number: proto.Int32(1),
			Label: descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
			Type:  descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum()},
		{Name: proto.String("restart_window"), Number: proto.Int32(2),
			Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
			Type:  descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum()},
	}
	if withTable {
		fields = append(fields, &descriptorpb.FieldDescriptorProto{
			Name: proto.String("table"), Number: proto.Int32(3),
			Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
			Type:  descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
		})
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: proto.String("counts.proto"), Package: proto.String("upf.pb"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("UrrCountCommandGetCountsArg"), Field: fields,
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry := new(protoregistry.Files)
	if err := registry.RegisterFile(file); err != nil {
		t.Fatal(err)
	}
	return registry
}

// TestACountRequestDoesNotAllocatePerRule: the report tick names every counted
// rule, so building a get_counts argument costs a constant per call, not an
// allocation per ActionId (an id boxed into an interface is one).
func TestACountRequestDoesNotAllocatePerRule(t *testing.T) {
	client := &Client{files: countArgFiles(t, true)}
	scaletest.AllocsFollowChange(t, func(rules int) func() {
		ids := make([]uint32, rules)
		for i := range ids {
			ids[i] = uint32(1000 + i)
		}
		return func() {
			if _, _, err := client.countRequest("upf/counters_ul", true, ids); err != nil {
				t.Fatal(err)
			}
		}
	}, [2]int{64, 8000}, 0)
}

// TestAPacketRateReplyDecodesIntoTheSliceItIsGiven: a get_status reply is read
// off the wire by upf_datapath.proto's field numbers and appended to the
// caller's slice; a query that names several QERs reuses one slice.
func TestAPacketRateReplyDecodesIntoTheSliceItIsGiven(t *testing.T) {
	states := []PacketRateStatus{
		{ID: 7, Remaining: 3, RemainingAdditional: 1,
			ValidityUnixNS: 1_900_000_000_000_000_000, Used: 2, UsedAdditional: 1},
		{ID: 9, Remaining: 0, ValidityUnixNS: 1_900_000_000_000_000_000, Used: 10},
	}
	var reply []byte
	for _, s := range states {
		var msg []byte
		for field, v := range []uint64{uint64(s.ID), uint64(s.Remaining),
			uint64(s.RemainingAdditional), s.ValidityUnixNS,
			uint64(s.Used), uint64(s.UsedAdditional)} {
			msg = protowire.AppendTag(msg, protowire.Number(field+1), protowire.VarintType)
			msg = protowire.AppendVarint(msg, v)
		}
		reply = protowire.AppendTag(reply, 3, protowire.BytesType)
		reply = protowire.AppendBytes(reply, msg)
	}
	prior := PacketRateStatus{ID: 1, Remaining: 5}
	got, err := appendPacketRates([]PacketRateStatus{prior}, reply)
	if err != nil || len(got) != 1+len(states) {
		t.Fatalf("decoded %d quotas after the one held (%v), want %d",
			len(got)-1, err, len(states))
	}
	if got[0] != prior {
		t.Errorf("appending replaced the quota held before: %+v", got[0])
	}
	for i, want := range states {
		if got[1+i] != want {
			t.Errorf("quota %d decoded as %+v, want %+v", i, got[1+i], want)
		}
	}
	if allocs := testing.AllocsPerRun(10, func() { got, _ = appendPacketRates(got[:0], reply) }); allocs > 0 {
		t.Errorf("a reply of %d quotas into the caller's slice made %.0f allocations, want 0",
			len(states), allocs)
	}
}

// TestACountReplyDecodesIntoTheSliceItIsGiven: a get_counts reply is read off
// the wire and appended to the caller's slice -- every field of every rule,
// each stamp placed on the wall clock by the reading's own clock pair, which
// follows the rules -- and a tick that hands back last tick's slice allocates
// nothing for its 10,000 rules.
func TestACountReplyDecodesIntoTheSliceItIsGiven(t *testing.T) {
	const rules = 10_000
	const mono, wall = uint64(5_000_000_000), uint64(1_700_000_000_000_000_000)
	var reply []byte
	for i := range uint64(rules) {
		var rule []byte
		for field, v := range []uint64{1000 + i, i, 100 * i, mono - 1000, mono - 10} {
			rule = protowire.AppendTag(rule, protowire.Number(field+1), protowire.VarintType)
			rule = protowire.AppendVarint(rule, v)
		}
		reply = protowire.AppendTag(reply, 1, protowire.BytesType)
		reply = protowire.AppendBytes(reply, rule)
	}
	for field, v := range []uint64{mono, wall} {
		reply = protowire.AppendTag(reply, protowire.Number(field+2), protowire.VarintType)
		reply = protowire.AppendVarint(reply, v)
	}
	prior := RuleCount{ActionID: 1}
	got, err := appendCounts([]RuleCount{prior}, reply)
	if err != nil || len(got) != 1+rules {
		t.Fatalf("decoded %d rules after the one held (%v), want %d", len(got)-1, err, rules)
	}
	if got[0] != prior {
		t.Errorf("appending replaced the rule held before: %+v", got[0])
	}
	want := RuleCount{ActionID: 1007, Packets: 7, Octets: 700,
		First: time.Unix(0, int64(wall)-1000), Last: time.Unix(0, int64(wall)-10)}
	if got[1+7] != want {
		t.Errorf("rule 7 decoded as %+v, want %+v", got[1+7], want)
	}
	if allocs := testing.AllocsPerRun(10, func() { got, _ = appendCounts(got[:0], reply) }); allocs > 0 {
		t.Errorf("a reply of %d rules into last tick's slice made %.0f allocations, want 0", rules, allocs)
	}
}
