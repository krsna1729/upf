// SPDX-License-Identifier: BSD-3-Clause

// Package bess is what the UPF's session layer needs from BESS: the Go SDK
// (github.com/krsna1729/bess/sdk/go), the daemon's own schema, and one
// transaction per session change.
//
// A change is a resource by name ("at/actions", "pdr/rules") with typed struct
// payloads. The messages are built from the descriptor set the daemon reports
// (control_v2.GetSchema), so the UPF needs no generated code for BESS's protobufs
// or the datapath plugin's: the daemon's schema remains the contract.
//
// Nothing here holds session state. A compiler rebuilds a session from the PFCP
// message it is handling, and a restarted controller rebuilds it from the
// sessions the SMF replays (see docs/design.md).
package bess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	reflection "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/protobuf/encoding/protojson"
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
	"github.com/krsna1729/upf/internal/txtrace"
)

// kMaxInFlight bounds concurrent transactions to one daemon. The engine has a
// cascade budget: past it every transaction slows and answers `busy`, so a
// client that fires hundreds of applies at once stalls the control plane
// instead of going faster (measured: 256 concurrent applies to one session
// graph answered 8 and then stalled for 30 s at a time).
const kMaxInFlight = 32

// kControlConnections is how many HTTP/2 transports carry the SDK's streams.
// Each stream has its own reply path, and one HTTP/2 connection's reader and
// flow-control window serialize replies; two transports let the daemon's
// writes and Go's receives run in parallel without batching delays.
const kControlConnections = 2

type controllingConn interface {
	grpc.ClientConnInterface
	Close() error
}

// controlConns round-robins unary RPCs and new streams over several gRPC
// connections to the same daemon. gRPC keeps one HTTP/2 transport per ClientConn,
// so streams spread across these connections use independent readers and
// flow-control windows. Close closes every connection.
type controlConns struct {
	conns []controllingConn
	next  atomic.Uint64
}

func (p *controlConns) pick() controllingConn {
	n := p.next.Add(1) - 1
	return p.conns[n%uint64(len(p.conns))]
}

func (p *controlConns) Invoke(ctx context.Context, method string, args any, reply any, opts ...grpc.CallOption) error {
	return p.pick().Invoke(ctx, method, args, reply, opts...)
}

func (p *controlConns) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return p.pick().NewStream(ctx, desc, method, opts...)
}

func (p *controlConns) Close() error {
	errs := make([]error, 0, len(p.conns))
	for _, conn := range p.conns {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Client is one bessd's control endpoint plus its schema.
type Client struct {
	sdk  *sdk.Client
	conn *controlConns

	inFlight chan struct{}

	mu           sync.Mutex
	files        *protoregistry.Files
	types        map[string]sdk.Resource
	epoch        uint64
	version      string
	countedErase bool
}

// Dial connects to bessd's gRPC endpoint and reads its schema. Transactions
// go over persistent streams, one per transaction the client lets in flight:
// each stream carries one outstanding attempt with its own receipt, so the
// bound and the stream count are the same number. The streams are spread over
// two gRPC connections so their replies have independent transport readers.
// opts carries, e.g., the TLSCredentials of a TLS listener; without them the
// connections are plaintext.
func Dial(ctx context.Context, target string, opts ...grpc.DialOption) (*Client, error) {
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(sdk.MaxMessageBytes),
			grpc.MaxCallSendMsgSize(sdk.MaxMessageBytes)),
	}, opts...)
	conns := make([]controllingConn, 0, kControlConnections)
	for range kControlConnections {
		conn, err := grpc.NewClient(target, opts...)
		if err != nil {
			for _, prev := range conns {
				prev.Close()
			}
			return nil, fmt.Errorf("bess: dial %s: %w", target, err)
		}
		conns = append(conns, conn)
	}
	pool := &controlConns{conns: conns}
	client, err := sdk.NewClientWithTransactionStreams(pool, sdk.DefaultRetryPolicy(), kMaxInFlight)
	if err != nil {
		pool.Close()
		return nil, err
	}
	c := &Client{sdk: client, conn: pool, inFlight: make(chan struct{}, kMaxInFlight)}
	if err := c.Refresh(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Close closes the connections.
func (c *Client) Close() error {
	c.sdk.Close() // cancels the streams; the SDK borrows c.conn
	return c.conn.Close()
}

// SDK is the underlying client, for the calls this package does not wrap
// (metrics, events, the pipeline).
func (c *Client) SDK() *sdk.Client { return c.sdk }

// Refresh re-reads the daemon's schema and resource names. A plugin import, a
// graph change or a daemon restart makes this necessary.
func (c *Client) Refresh(ctx context.Context) error {
	schema, err := c.sdk.Schema(ctx)
	if err != nil {
		return fmt.Errorf("bess: schema: %w", err)
	}
	files, err := protodesc.NewFiles(schema.GetDescriptors())
	if err != nil {
		return fmt.Errorf("bess: schema descriptors: %w", err)
	}
	resources, err := c.sdk.Resources(ctx, true)
	if err != nil {
		return fmt.Errorf("bess: resources: %w", err)
	}
	caps, err := c.sdk.Capabilities(ctx)
	if err != nil {
		return fmt.Errorf("bess: capabilities: %w", err)
	}
	// The plugin's response type establishes what the session erase emits.
	// Independently, the daemon's own control schema must have the field
	// that carries it. The SDK's compiled descriptors prove neither.
	countedErase := false
	if schema.GetDaemonEpoch() != 0 && schema.GetDaemonEpoch() == caps.GetDaemonEpoch() {
		if _, err := files.FindDescriptorByName("upf.pb.SessionEraseCounts"); err == nil {
			countedErase = supportsObserved(c.reflectedControlSchema(ctx))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.files, c.types = files, resources
	c.epoch, c.version = caps.GetDaemonEpoch(), caps.GetDaemonVersion()
	c.countedErase = countedErase
	return nil
}

// SupportsCountedErase reports whether the last Refresh found both halves
// of the counted session erase protocol.
func (c *Client) SupportsCountedErase() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.countedErase
}

// GetSchema exports plugin/resource descriptors, not the control service.
// Reflection is optional in bessd; without it, keep the pre-erase read.
func (c *Client) reflectedControlSchema(ctx context.Context) [][]byte {
	if c.conn == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	stream, err := reflection.NewServerReflectionClient(c.conn).ServerReflectionInfo(ctx)
	if err != nil {
		return nil
	}
	if err := stream.Send(&reflection.ServerReflectionRequest{
		MessageRequest: &reflection.ServerReflectionRequest_FileContainingSymbol{
			FileContainingSymbol: "bess.pb.v2.TransactionOpResult",
		},
	}); err != nil {
		return nil
	}
	reply, err := stream.Recv()
	if err != nil {
		return nil
	}
	return reply.GetFileDescriptorResponse().GetFileDescriptorProto()
}

func supportsObserved(files [][]byte) bool {
	for _, raw := range files {
		var file descriptorpb.FileDescriptorProto
		if proto.Unmarshal(raw, &file) != nil || file.GetPackage() != "bess.pb.v2" {
			continue
		}
		for _, msg := range file.GetMessageType() {
			if msg.GetName() != "TransactionOpResult" {
				continue
			}
			for _, f := range msg.GetField() {
				if f.GetName() == "observed" && f.GetNumber() == 3 &&
					f.GetType() == descriptorpb.FieldDescriptorProto_TYPE_BYTES &&
					f.GetLabel() == descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL {
					return true
				}
			}
		}
	}
	return false
}

// Epoch is the daemon epoch the last Refresh saw (0 before one).
func (c *Client) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

// Version is the daemon's version string.
func (c *Client) Version() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// Resource is a transactional resource the daemon reports ("<module>/<table>").
func (c *Client) Resource(name string) (sdk.Resource, error) {
	c.mu.Lock()
	r, ok := c.types[name]
	c.mu.Unlock()
	if !ok {
		return sdk.Resource{}, fmt.Errorf(
			"bess: no resource %q: the module registering it is not in the graph", name)
	}
	return r, nil
}

// ResourceNames lists the resources the daemon has, sorted.
func (c *Client) ResourceNames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := make([]string, 0, len(c.types))
	for name := range c.types {
		names = append(names, name)
	}
	return names
}

// Message builds a message of the named protobuf type from field values, which
// are named as the JSON form of the message (the same names a manifest uses).
func (c *Client) Message(typ string, fields map[string]any) (proto.Message, error) {
	md, err := c.descriptor(typ)
	if err != nil {
		return nil, err
	}
	return messageOf(md, typ, fields)
}

// wire is Message for an action's argument, which is only marshalled: its
// fields go on already encoded (encoded), as the message's unknown fields,
// which a dynamic message marshals verbatim; countRequest's action ids ride
// the same way. Reading a field of the message reads its default. A type with
// required fields of its own takes Message's path, because the marshal's
// required-field check cannot see a field carried as unknown.
func (c *Client) wire(buf []byte, typ string, fields map[string]any) (proto.Message, []byte, error) {
	md, err := c.descriptor(typ)
	if err != nil {
		return nil, buf, err
	}
	if md.RequiredNumbers().Len() == 0 {
		if piece, ok, b := encoded(buf, md, fields); ok {
			m := dynamicpb.NewMessage(md)
			m.SetUnknown(piece)
			return m, b, nil
		}
	}
	m, err := messageOf(md, typ, fields)
	return m, buf, err
}

// encoded is fields as md's wire form, appended to buf, where encode converts
// them; the bytes Message would marshal to. Building a message field by field
// only to marshal it was most of what a session establishment allocated. The
// piece is capped and never written again, so it stays valid whatever buf's
// later growth does, for as long as anyone holds it.
func encoded(buf []byte, md protoreflect.MessageDescriptor, fields map[string]any) ([]byte, bool, []byte) {
	if fields == nil {
		return nil, false, buf
	}
	start := len(buf)
	b, ok := encode(buf, md, fields)
	if !ok {
		return nil, false, buf // what encode wrote past len(buf) is no one's
	}
	return b[start:len(b):len(b)], true, b
}

func (c *Client) descriptor(typ string) (protoreflect.MessageDescriptor, error) {
	c.mu.Lock()
	files := c.files
	c.mu.Unlock()
	if files == nil {
		return nil, errors.New("bess: no schema: call Refresh")
	}
	d, err := files.FindDescriptorByName(protoreflect.FullName(typ))
	if err != nil {
		return nil, fmt.Errorf("bess: no type %s in the schema", typ)
	}
	md, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("bess: %s is not a message", typ)
	}
	return md, nil
}

func messageOf(md protoreflect.MessageDescriptor, typ string, fields map[string]any) (proto.Message, error) {
	m := dynamicpb.NewMessage(md)
	if fields == nil || fill(m, fields) {
		return m, nil
	}
	// The JSON path decides whatever fill does not convert exactly, on a
	// message of its own: fill may have set part of m.
	m = dynamicpb.NewMessage(md)
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("bess: %s fields: %w", typ, err)
	}
	if err := protojson.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("bess: %s from %s: %w", typ, raw, err)
	}
	return m, nil
}

// messageFrom unpacks an Any the daemon sent. The type comes from the daemon's
// own schema: the process's global registry knows none of the daemon's
// messages, so anypb.UnmarshalNew would answer "proto: not found" for every
// entry of every resource.
func (c *Client) messageFrom(a *anypb.Any) (proto.Message, error) {
	name := a.MessageName()
	if name == "" {
		return nil, fmt.Errorf("an entry with no type name (%q)", a.GetTypeUrl())
	}
	c.mu.Lock()
	files := c.files
	c.mu.Unlock()
	if files == nil {
		return nil, errors.New("bess: no schema: call Refresh")
	}
	d, err := files.FindDescriptorByName(name)
	if err != nil {
		return nil, fmt.Errorf("bess: no type %s in the schema", name)
	}
	md, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("bess: %s is not a message", name)
	}
	m := dynamicpb.NewMessage(md)
	if err := a.UnmarshalTo(m); err != nil {
		return nil, err
	}
	return m, nil
}

// messageMap is the inverse of Message: a message's fields as the JSON form
// names them, ready to hand back to Message. Numbers stay json.Number, because
// a key carrying a 64-bit id must not pass through a float.
func messageMap(m proto.Message) (map[string]any, error) {
	raw, err := protojson.Marshal(m)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	fields := map[string]any{}
	if err := dec.Decode(&fields); err != nil {
		return nil, err
	}
	return fields, nil
}

// RuleCount is what one rule's traffic measured: the ActionId its counter is
// keyed by, and the packets and the IP octets of them that crossed the rule,
// with every worker's plane summed (a reading is exact for each cell -- a
// worker writes only its own -- not one global instant).
//
// First and Last are when the rule's first and last counted packet crossed, as
// absolute time: the module stamps them on its own monotonic clock and the
// reading carries the wall clock it read them at, so this side places them on
// the clock an SMF reads (TS 29.244 8.2.44, 8.2.45). First is the first packet
// since the previous reading -- a reading clears it, so each reporting window
// measures its own start -- and either is zero when no packet was counted.
type RuleCount struct {
	ActionID uint32
	Packets  uint64
	Octets   uint64
	First    time.Time
	Last     time.Time
}

// Observed is what one applied change's operation returned, when the daemon
// reports it. An erase of a session's entry returns the counters its rules
// measured at the erase (BESS D-210), as SessionEraseCounts decodes them.
type Observed struct {
	Resource string
	Bytes    []byte
}

// ObservedApplier can pass operation bytes through to its caller. Counted
// erase additionally requires positive support from the connected daemon.
type ObservedApplier interface {
	SupportsCountedErase() bool
	ApplyObserved(ctx context.Context, changes ...Change) ([]Observed, error)
}

// AppendRuleCounts asks a counting module for the counters of the named rules,
// or of every rule it holds when none are named, through the module's own
// get_counts action, and for the next window, and appends them to dst: a
// caller that reads every tick hands back the slice it was given, and the
// readings -- one per counted rule of every session -- cost nothing new. The
// module clears each rule's first-packet stamp when a reading asks it to, so
// a diagnostic read of the same command (an operator's, a test's) finds the
// window's first packet where the last report left it. The message names are
// the plugin's (datapath/upf_datapath.proto), so a graph without that module
// -- or one built against another schema -- is an error here and not an empty
// reading: a reporter that read silence as zero usage would report nothing
// forever.
//
// counters is a module whose one counter table the command reads (UrrCount,
// "cnt_ul"), or "<module>/<table>" for a module that owns several (the
// appliance's "upf/counters_ul"): the table is then the argument's `table`
// field, which a one-table module's argument does not carry at all.
func (c *Client) AppendRuleCounts(ctx context.Context, dst []RuleCount, counters string,
	actionIDs ...uint32) ([]RuleCount, error) {
	return c.ruleCounts(ctx, dst, counters, true, actionIDs...)
}

// PeekRuleCounts is AppendRuleCounts without opening the next window, into a
// slice of its own: the module keeps each rule's first-packet stamp, so the
// caller that has not yet done what the stamp is for can read again. The
// Downlink Data Report path reads this way -- a report the SMF never took must
// be offered again, and a reading that cleared the stamp would lose it -- and
// clears it by reading the ordinary way once the report is delivered
// (ConfirmDownlinks).
func (c *Client) PeekRuleCounts(ctx context.Context, counters string, actionIDs ...uint32) ([]RuleCount, error) {
	return c.ruleCounts(ctx, nil, counters, false, actionIDs...)
}

// PacketRateStatus is one quota's reading from a PacketRate module's
// get_status (upf_datapath.proto's PacketRateStatus): the counts still allowed
// in the primary and additional windows, the absolute time those counts are
// valid until, and what each window has charged.
type PacketRateStatus struct {
	ID                  uint32
	Remaining           uint32
	RemainingAdditional uint32
	ValidityUnixNS      uint64
	Used                uint32
	UsedAdditional      uint32
}

// PacketRateStatuses reads the quotas the ids name from a PacketRate module.
// The argument names the ids in one packed field, and the reply is read
// straight off the wire by its field numbers: a status query is a PFCP
// exchange, not the packet path, but it names every QER the SMF asked about in
// one round trip. An empty ids asks for every live quota.
func (c *Client) PacketRateStatuses(ctx context.Context, module string, ids ...uint32) ([]PacketRateStatus, error) {
	arg, _, err := c.wire(nil, "upf.pb.PacketRateCommandGetStatusArg", map[string]any{})
	if err != nil {
		return nil, err
	}
	m := arg.ProtoReflect()
	fd := m.Descriptor().Fields().ByName("ids")
	if fd == nil {
		return nil, errors.New("bess: upf.pb.PacketRateCommandGetStatusArg has no ids")
	}
	if len(ids) > 0 {
		size := 0
		for _, id := range ids {
			size += protowire.SizeVarint(uint64(id))
		}
		head := m.GetUnknown()
		raw := make([]byte, 0, len(head)+protowire.SizeTag(fd.Number())+protowire.SizeBytes(size))
		raw = append(raw, head...)
		raw = protowire.AppendTag(raw, fd.Number(), protowire.BytesType)
		raw = protowire.AppendVarint(raw, uint64(size))
		for _, id := range ids {
			raw = protowire.AppendVarint(raw, uint64(id))
		}
		m.SetUnknown(raw)
	}
	result, err := c.sdk.InvokeAction(ctx, module, "get_status", arg)
	if err != nil {
		return nil, fmt.Errorf("bess: %s get_status: %w", module, err)
	}
	if result.MessageName() != "upf.pb.PacketRateCommandGetStatusResponse" {
		return nil, fmt.Errorf("bess: %s get_status answered %s", module, result.GetTypeUrl())
	}
	return appendPacketRates(nil, result.GetValue())
}

// AppendPacketRateStatuses decodes a quota resource's observed erase.
func AppendPacketRateStatuses(dst []PacketRateStatus, b []byte) ([]PacketRateStatus, error) {
	return appendPacketRates(dst, b)
}

// appendPacketRates reads PacketRateCommandGetStatusResponse's repeated
// `rates` (field 3) by upf_datapath.proto's field numbers.
func appendPacketRates(dst []PacketRateStatus, b []byte) ([]PacketRateStatus, error) {
	for rest := b; len(rest) > 0; {
		num, typ, _, sub, n := consumeField(rest)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		rest = rest[n:]
		if num != 3 || typ != protowire.BytesType {
			continue
		}
		var s PacketRateStatus
		for f := sub; len(f) > 0; {
			fnum, ftyp, fv, _, fn := consumeField(f)
			if fn < 0 {
				return nil, protowire.ParseError(fn)
			}
			f = f[fn:]
			if ftyp != protowire.VarintType {
				continue
			}
			switch fnum {
			case 1:
				s.ID = uint32(fv)
			case 2:
				s.Remaining = uint32(fv)
			case 3:
				s.RemainingAdditional = uint32(fv)
			case 4:
				s.ValidityUnixNS = fv
			case 5:
				s.Used = uint32(fv)
			case 6:
				s.UsedAdditional = uint32(fv)
			}
		}
		dst = append(dst, s)
	}
	return dst, nil
}

// countRequest builds the command's module and argument. Graph requests omit
// table entirely so their wire encoding and old daemon schemas stay unchanged.
func (c *Client) countRequest(counters string, restart bool, actionIDs []uint32) (string, proto.Message, error) {
	module, table, _ := strings.Cut(counters, "/")
	argFields := map[string]any{"restart_window": restart}
	if table != "" {
		argFields["table"] = table
	}
	arg, _, err := c.wire(nil, "upf.pb.UrrCountCommandGetCountsArg", argFields)
	if err != nil {
		return module, nil, err
	}
	// The ids go on already encoded, as the packed field the daemon reads,
	// after the argument's other fields (wire carries those encoded too):
	// Message's map boxes each id into an interface, and so does dynamicpb's
	// own List.Append when it type-checks one -- an allocation per rule, and a
	// tick names every counted rule. The dynamic message carries the bytes as
	// unknown and marshals them verbatim, so the wire holds action_ids either
	// way.
	m := arg.ProtoReflect()
	fd := m.Descriptor().Fields().ByName("action_ids")
	if fd == nil {
		return module, nil, errors.New("bess: upf.pb.UrrCountCommandGetCountsArg has no action_ids")
	}
	if len(actionIDs) > 0 {
		size := 0
		for _, id := range actionIDs {
			size += protowire.SizeVarint(uint64(id))
		}
		head := m.GetUnknown()
		raw := make([]byte, 0, len(head)+protowire.SizeTag(fd.Number())+protowire.SizeBytes(size))
		raw = append(raw, head...)
		raw = protowire.AppendTag(raw, fd.Number(), protowire.BytesType)
		raw = protowire.AppendVarint(raw, uint64(size))
		for _, id := range actionIDs {
			raw = protowire.AppendVarint(raw, uint64(id))
		}
		m.SetUnknown(raw)
	}
	return module, arg, nil
}

// ruleCounts appends the reading to dst, and returns dst as it was on an error.
func (c *Client) ruleCounts(ctx context.Context, dst []RuleCount, counters string, restart bool,
	actionIDs ...uint32) ([]RuleCount, error) {
	module, arg, err := c.countRequest(counters, restart, actionIDs)
	if err != nil {
		return dst, err
	}
	txtrace.Mark(ctx, "bess.counts_enter", "")
	result, err := c.sdk.InvokeAction(ctx, module, "get_counts", arg)
	txtrace.Mark(ctx, "bess.counts_leave", "")
	if err != nil {
		return dst, fmt.Errorf("bess: %s get_counts: %w", counters, err)
	}
	if result.MessageName() != "upf.pb.UrrCountCommandGetCountsResponse" {
		return dst, fmt.Errorf("bess: %s get_counts answered %s", counters, result.GetTypeUrl())
	}
	out, err := appendCounts(dst, result.GetValue())
	if err != nil {
		return dst, fmt.Errorf("bess: %s get_counts: %w", counters, err)
	}
	return out, nil
}

// appendCounts appends a UrrCountCommandGetCountsResponse read straight off
// the wire, by upf_datapath.proto's field numbers, to dst: the dynamic message
// it replaces cost several allocations per rule, and a tick reads every
// counted rule. The reading's clock -- the monotonic stamp the per-rule stamps
// are in and the wall clock at the same instant -- follows the rules on the
// wire, so it is found first. A field the daemon's plugin predates is absent
// and reads 0: the times are then unknown, never invented.
func appendCounts(dst []RuleCount, b []byte) ([]RuleCount, error) {
	var mono, wall uint64
	rules := 0
	for rest := b; len(rest) > 0; {
		num, typ, v, _, n := consumeField(rest)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		rest = rest[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			rules++
		case num == 2 && typ == protowire.VarintType:
			mono = v
		case num == 3 && typ == protowire.VarintType:
			wall = v
		}
	}
	out := slices.Grow(dst, rules)
	for rest := b; len(rest) > 0; {
		num, typ, _, rule, n := consumeField(rest)
		rest = rest[n:]
		if num != 1 || typ != protowire.BytesType {
			continue
		}
		var r RuleCount
		var first, last uint64
		for len(rule) > 0 {
			num, typ, v, _, n := consumeField(rule)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			rule = rule[n:]
			if typ != protowire.VarintType {
				continue
			}
			switch num {
			case 1:
				r.ActionID = uint32(v)
			case 2:
				r.Packets = v
			case 3:
				r.Octets = v
			case 4:
				first = v
			case 5:
				last = v
			}
		}
		r.First = packetTime(first, mono, int64(wall))
		r.Last = packetTime(last, mono, int64(wall))
		out = append(out, r)
	}
	return out, nil
}

// SessionEraseCounts decodes what a session's erase observed (BESS D-210):
// each direction's counter reply, as the get_counts call before the erase
// would have answered it. Either slice is empty when that direction counted
// nothing.
func SessionEraseCounts(b []byte) (up, down []RuleCount, err error) {
	for rest := b; len(rest) > 0; {
		num, typ, _, sub, n := consumeField(rest)
		if n < 0 {
			return nil, nil, protowire.ParseError(n)
		}
		rest = rest[n:]
		if typ != protowire.BytesType {
			continue
		}
		switch num {
		case 1:
			if up, err = appendCounts(up, sub); err != nil {
				return nil, nil, err
			}
		case 2:
			if down, err = appendCounts(down, sub); err != nil {
				return nil, nil, err
			}
		}
	}
	return up, down, nil
}

// consumeField is the field at the head of b: its number and wire type, its
// value as a varint or as a length-delimited field's bytes (the two kinds a
// counts reply carries), and its length on the wire, negative when b is not a
// field. A field of any other type is skipped whole.
func consumeField(b []byte) (num protowire.Number, typ protowire.Type, v uint64, sub []byte, n int) {
	num, typ, n = protowire.ConsumeTag(b)
	if n < 0 {
		return 0, 0, 0, nil, n
	}
	var m int
	switch typ {
	case protowire.VarintType:
		v, m = protowire.ConsumeVarint(b[n:])
	case protowire.BytesType:
		sub, m = protowire.ConsumeBytes(b[n:])
	default:
		m = protowire.ConsumeFieldValue(num, typ, b[n:])
	}
	if m < 0 {
		return 0, 0, 0, nil, m
	}
	return num, typ, v, sub, n + m
}

// uintField is a uint field of a message the daemon's own schema defines, or 0
// when that schema has no such field: a plugin built before a field existed
// must read as "no value", never as a panic.
func uintField(m protoreflect.Message, name string) uint64 {
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		return 0
	}
	return m.Get(fd).Uint()
}

// packetTime places a rule's stamp -- nanoseconds of the module's own monotonic
// clock -- on the wall clock, from the pair the reading carried: the module
// stamped the packet's arrival and then, when the reading ran, stamped the wall
// clock at the same instant, so a packet's absolute time is that wall clock
// less the time between the packet and the reading. A zero stamp ("no packet
// counted") is unknown -- time.Time's zero value, never an invented instant --
// and a stamp older than this reading (a rule whose ActionId was reissued)
// converts to an earlier instant, which the caller gates on: a window in which
// nothing was counted carries no time to report.
func packetTime(stamp, mono uint64, wallNs int64) time.Time {
	if stamp == 0 {
		return time.Time{}
	}
	return time.Unix(0, wallNs+int64(stamp)-int64(mono))
}

// Change is one resource edit of a session's transaction: a map resource's key
// and value, or a singleton's value alone. A nil Value erases the key.
type Change struct {
	Resource string
	Key      Payload
	Value    Payload
}

// ReleaseFlow tells a packet store to send the packets it holds for one flow
// out of its release gate, and DropFlow tells it to discard them. Both are the
// CP function's "new instruction" arriving at a flow that was buffering
// (TS 29.244 5.2.4.1: "the UP function shall stop applying buffering when new
// instruction is received from the CP function. The buffered packets shall be
// either dropped or forwarded"), and both are commands rather than resource
// writes because that is the split the daemon's D-129 makes: a command acts on
// the state a module holds -- here, the packets -- while a resource write is
// configuration.
//
// The call is *accepted*, not completed. release, drop and clear are
// THREAD_SAFE commands that enqueue a request into the store's own ring
// (core/modules/packet_store.cc), so a worker running the module is no reason to
// stop it, and the store's owner task applies the request on a later run: the
// answer says nothing about the packets. A caller that needs the effect reads it
// back -- `ps/flows`, the store's drop and release counters, GetDesc.
//
// A flow the store holds nothing for is a no-op, and the commands answer
// success for it. The only refusal left is ENOSPC, the request ring being full.
//
// The flow id is the value the store is keyed by: the ActionId the classifier
// wrote, which is also the PDR's action record and tunnel key. The argument's
// type and fields come from the daemon's own schema, as every message this
// client builds does.
func (c *Client) ReleaseFlow(ctx context.Context, module string, id uint32) error {
	arg, _, err := c.wire(nil, "bess.pb.PacketStoreCommandReleaseArg",
		map[string]any{"id": id, "gate": 0})
	if err != nil {
		return err
	}
	if _, err := c.sdk.InvokeAction(ctx, module, "release", arg); err != nil {
		return fmt.Errorf("bess: %s release %d: %w", module, id, err)
	}
	return nil
}

// DropFlow is ReleaseFlow's other half: the held packets are freed instead of
// forwarded, which is what a session that is going away wants (and what the
// DROBU flag asks for while one stays). It is accepted the same way -- the store
// frees on a later task run, and a flow it holds nothing for is the same no-op.
// Dropping is what frees the packets: erasing the flow's `flows` entry is
// configuration only.
func (c *Client) DropFlow(ctx context.Context, module string, id uint32) error {
	arg, _, err := c.wire(nil, "bess.pb.PacketStoreCommandDropArg", map[string]any{"id": id})
	if err != nil {
		return err
	}
	if _, err := c.sdk.InvokeAction(ctx, module, "drop", arg); err != nil {
		return fmt.Errorf("bess: %s drop %d: %w", module, id, err)
	}
	return nil
}

// ClearStore waits until the owner has cleared both held packets and packets
// queued for release. Posting the command alone does not fence ID reuse.
func (c *Client) ClearStore(ctx context.Context, module string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	arg, _, err := c.wire(nil, "bess.pb.PacketStoreCommandClearArg", map[string]any{})
	if err != nil {
		return err
	}
	sequence := func(action string) (uint64, error) {
		result, err := c.sdk.InvokeAction(ctx, module, action, arg)
		if err != nil {
			return 0, fmt.Errorf("bess: %s %s: %w", module, action, err)
		}
		var value wrapperspb.UInt64Value
		if result == nil || result.UnmarshalTo(&value) != nil {
			return 0, fmt.Errorf("bess: %s %s did not return a clear sequence", module, action)
		}
		return value.GetValue(), nil
	}
	ticket, err := sequence("clear_tracked")
	if err != nil {
		return err
	}
	if ticket == 0 {
		return fmt.Errorf("bess: %s clear_tracked returned a zero ticket", module)
	}
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		completed, err := sequence("clear_status")
		if err != nil {
			return err
		}
		if completed >= ticket {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("bess: waiting for %s clear %d: %w", module, ticket, ctx.Err())
		case <-poll.C:
		}
	}
}

// Apply writes every change in one transaction. The daemon validates all of
// them, applies all or nothing, and a change whose own resource is missing is
// refused rather than half-applied (control_v2's D-129 semantics). The error is
// the SDK's typed one, so a caller can tell a refusal from a conflict, a busy
// dataplane or an unknown outcome. What the operations returned is dropped; use
// ApplyObserved when it is needed.
func (c *Client) Apply(ctx context.Context, changes ...Change) error {
	return c.apply(ctx, nil, false, changes...)
}

// ApplyRecoverable retains the identity of an unanswered transaction. It
// never resends after an unanswered attempt: a journal miss would not prove
// that a new attempt's rejection is the original outcome.
func (c *Client) ApplyRecoverable(ctx context.Context, changes ...Change) error {
	return c.apply(ctx, nil, true, changes...)
}

type unansweredApply struct {
	*TransportError
	epoch uint64
}

func (e *unansweredApply) Unwrap() error { return e.TransportError }

// RecoverApply looks up an original ApplyRecoverable outcome, without writing
// anything. known distinguishes a receipt (nil for applied, error for refused)
// from a miss, a failed lookup or a daemon whose epoch we are not bound to.
func (c *Client) RecoverApply(ctx context.Context, applyErr error) (known bool, err error) {
	var pending *unansweredApply
	if !errors.As(applyErr, &pending) {
		return false, nil
	}
	found, record, epoch, err := c.sdk.GetTransaction(ctx, pending.RequestID)
	if err != nil {
		return false, err
	}
	if !found || epoch != pending.epoch || record.GetRequestId() != pending.RequestID {
		return false, nil
	}
	switch record.GetOutcome() {
	case pb.TransactionRecord_OUTCOME_APPLIED:
		return true, nil
	case pb.TransactionRecord_OUTCOME_REJECTED:
		return true, &RejectedError{Record: record}
	default:
		return false, nil
	}
}

// ApplyObserved is Apply that also returns what each applied change's
// operation returned, in change order and only for the changes that returned
// bytes. An empty transaction is refused, as Apply refuses it.
func (c *Client) ApplyObserved(ctx context.Context, changes ...Change) ([]Observed, error) {
	var out []Observed
	err := c.apply(ctx, &out, false, changes...)
	return out, err
}

// apply is Apply, appending each change's observed bytes to out when out is
// not nil.
func (c *Client) apply(ctx context.Context, out *[]Observed, recoverable bool, changes ...Change) (result error) {
	var committing bool
	if recoverable {
		defer func() {
			if result == nil {
				return
			}
			var stale *StaleResourceError
			if !committing || errors.As(result, &stale) ||
				errors.Is(result, context.Canceled) || errors.Is(result, context.DeadlineExceeded) {
				// Once sent, the SDK wraps a lost answer as TransportError.
				// Plain context and encoding errors did not change the daemon.
				result = &InvalidRequestError{Message: result.Error()}
			}
		}()
	}
	if len(changes) == 0 {
		return errors.New("bess: empty transaction")
	}
	// Bound concurrent transactions. The daemon's engine has a cascade budget,
	// and past it every transaction slows and answers busy; firing hundreds of
	// applies at once therefore stalls the control plane instead of going
	// faster. Holding this slot until the commit returns is the whole fix.
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.inFlight <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.inFlight }()

	var opts []sdk.TxOption
	if recoverable {
		opts = []sdk.TxOption{sdk.WithoutResendAfterUnknown()}
	}
	tx := c.sdk.Transaction(opts...)
	var epoch uint64
	txtrace.Mark(ctx, "bess.encode_enter", tx.RequestID)
	// Payload bytes belong to this transaction. Struct payloads retain only
	// their actual fields; every field is read without an interface box.
	buf := make([]byte, 0, 64*len(changes))
	for i, ch := range changes {
		r, err := c.Resource(ch.Resource)
		if err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
		if i == 0 {
			epoch = r.DaemonEpoch
		}
		if r.Kind == pb.TransactionResource_KIND_SINGLETON {
			if ch.Value == nil {
				return fmt.Errorf("change %d: resource %q is a singleton: it has no key to erase",
					i, ch.Resource)
			}
			vmd, err := c.descriptor(r.ValueType)
			if err != nil {
				return fmt.Errorf("change %d: %w", i, err)
			}
			var v []byte
			v, buf, err = encodePayload(buf, vmd, ch.Value)
			if err != nil {
				return fmt.Errorf("change %d: %w", i, err)
			}
			err = tx.SetEncoded(r, v)
			if err != nil {
				return fmt.Errorf("change %d (%s): %w", i, ch.Resource, err)
			}
			continue
		}
		if ch.Key == nil {
			return fmt.Errorf("change %d: resource %q is a map: it needs a key", i, ch.Resource)
		}
		kmd, err := c.descriptor(r.KeyType)
		if err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
		var k []byte
		k, buf, err = encodePayload(buf, kmd, ch.Key)
		if err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
		if ch.Value == nil {
			err = tx.EraseEncoded(r, k)
			if err != nil {
				return fmt.Errorf("change %d (%s): %w", i, ch.Resource, err)
			}
			continue
		}
		vmd, err := c.descriptor(r.ValueType)
		if err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
		var v []byte
		v, buf, err = encodePayload(buf, vmd, ch.Value)
		if err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
		err = tx.UpsertEncoded(r, k, v)
		if err != nil {
			return fmt.Errorf("change %d (%s): %w", i, ch.Resource, err)
		}
	}
	txtrace.Mark(ctx, "bess.encode_leave", tx.RequestID)
	committing = true
	applied, err := tx.Commit(ctx)
	if err != nil {
		var unanswered *TransportError
		if recoverable && errors.As(err, &unanswered) && unanswered.RequestID == tx.RequestID {
			return &unansweredApply{TransportError: unanswered, epoch: epoch}
		}
		return err
	}
	if out != nil {
		for i, op := range applied.Record.GetOps() {
			if i >= len(changes) || len(op.GetObserved()) == 0 {
				continue
			}
			*out = append(*out, Observed{Resource: changes[i].Resource, Bytes: op.GetObserved()})
		}
	}
	return nil
}

// Entry is one entry of a resource as the daemon holds it: the key and value
// it was written with, still packed. A value is nil for a resource whose value
// the daemon keeps to itself.
type Entry struct {
	Key   map[string]any
	Value map[string]any
}

// decodeEntry turns one wire entry into the key/value maps a caller reads:
// the packed Any decoded against the daemon's schema, then JSON fields.
func (c *Client) decodeEntry(resource string, e *pb.ResourceEntry) (Entry, error) {
	var key, value map[string]any
	if e.GetKey() != nil {
		msg, err := c.messageFrom(e.GetKey())
		if err != nil {
			return Entry{}, fmt.Errorf("bess: %s entry key: %w", resource, err)
		}
		key, err = messageMap(msg)
		if err != nil {
			return Entry{}, fmt.Errorf("bess: %s entry key: %w", resource, err)
		}
	}
	if e.GetValue() != nil {
		msg, err := c.messageFrom(e.GetValue())
		if err != nil {
			return Entry{}, fmt.Errorf("bess: %s entry value: %w", resource, err)
		}
		value, err = messageMap(msg)
		if err != nil {
			return Entry{}, fmt.Errorf("bess: %s entry value: %w", resource, err)
		}
	}
	return Entry{Key: key, Value: value}, nil
}

// ResourcePages reads one resource in pages and calls visit for every entry,
// so a table above the daemon's 64 MiB message limit is readable: no page
// carries the whole table. The daemon snapshots the table when the call
// starts, so the pages are one generation's. A page may be empty only for a
// resource with no entries.
func (c *Client) ResourcePages(ctx context.Context, name string, visit func(Entry) error) error {
	control := c.sdk.Control()
	if control == nil {
		return errors.New("bess: this client has no control transport for a streamed read")
	}
	stream, err := control.ReadResource(ctx, &pb.ReadResourceRequest{Resource: name})
	if err != nil {
		return fmt.Errorf("bess: reading %s: %w", name, err)
	}
	for {
		page, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("bess: reading %s: %w", name, err)
		}
		for _, e := range page.GetEntries() {
			entry, err := c.decodeEntry(name, e)
			if err != nil {
				return err
			}
			if err := visit(entry); err != nil {
				return err
			}
		}
	}
}

// ResetResources empties the named map resources in the daemon, without
// reading their keys first: the daemon converges each to no entries and
// applies the erases in batches. Unlisted resources are untouched; a
// singleton has no entries and is a no-op. It returns the number of entries
// removed. The request names the daemon epoch this client last saw, so a
// restart between the read and the reset is refused instead of erasing the
// new daemon's tables.
// When waitForReaders is true, it requires positive evidence that the daemon
// waited for old packet tasks; an older daemon might ignore the request flag.
func (c *Client) ResetResources(ctx context.Context, waitForReaders bool, names ...string) (uint64, error) {
	if len(names) == 0 {
		return 0, nil
	}
	control := c.sdk.Control()
	if control == nil {
		return 0, errors.New("bess: this client has no control transport for a reset")
	}
	epoch := c.Epoch()
	resp, err := control.ResetResources(ctx, &pb.ResetResourcesRequest{
		Resources:      names,
		DaemonEpoch:    epoch,
		WaitForReaders: waitForReaders,
	})
	if err != nil {
		return 0, fmt.Errorf("bess: resetting %v: %w", names, err)
	}
	if waitForReaders && !resp.GetReadersDrained() {
		return 0, errors.New("bess: reset did not acknowledge the packet reader fence; upgrade bessd")
	}
	if waitForReaders && (epoch == 0 || resp.GetDaemonEpoch() != epoch) {
		return 0, fmt.Errorf("bess: reset reader fence acknowledged for daemon epoch %d, expected %d",
			resp.GetDaemonEpoch(), epoch)
	}
	return resp.GetRemoved(), nil
}

// Contents reads the current entries of the named resources in one round trip
// (Pipeline with include_resources). Every name must be a resource the daemon
// has: one it does not -- a module the graph does not load -- fails the read
// (the daemon's ReadResources answers ENOENT, "no resource ...
// (ListTransactionResources lists them)"), it does not come back empty.
//
// Naming several resources packs all of them into one response, and the daemon
// refuses a response above its 64 MiB message limit with RESOURCE_EXHAUSTED
// ("name fewer resources"). Use ResourcePages for a table that may be large;
// Contents is for a small table or a singleton.
func (c *Client) Contents(ctx context.Context, names ...string) (map[string][]Entry, error) {
	snap, err := c.sdk.Pipeline(ctx, sdk.WithResources(names...))
	if err != nil {
		return nil, fmt.Errorf("bess: pipeline: %w", err)
	}
	got, unique := map[string][]Entry{}, map[string]bool{}
	for _, rc := range snap.Pipeline.GetResources() {
		if unique[rc.GetName()] {
			continue
		}
		unique[rc.GetName()] = true
		entries := got[rc.GetName()]
		for _, e := range rc.GetEntries() {
			entry, err := c.decodeEntry(rc.GetName(), e)
			if err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
		got[rc.GetName()] = entries
	}
	if len(got) == 0 {
		return nil, fmt.Errorf("bess: the daemon listed no contents for %v: it predates include_resources, or its graph has none of them", names)
	}
	return got, nil
}

// -- typed errors --------------------------------------------------------------
//
// The SDK's error types, so a caller of this package needs no second import to
// tell a refusal from a conflict, a busy dataplane or an unknown outcome.

type (
	InvalidRequestError   = sdk.InvalidRequestError
	ConflictError         = sdk.ConflictError
	RejectedError         = sdk.RejectedError
	BusyError             = sdk.BusyError
	TransportError        = sdk.TransportError
	PipelineConflictError = sdk.PipelineConflictError
	DaemonRestartedError  = sdk.DaemonRestartedError
	StaleResourceError    = sdk.StaleResourceError
)

// DrainErrors takes the peer Error Indications a GTP-U responder recorded
// since the previous drain (drain_errors, datapath/upf_datapath.proto): the TEID
// each one named, once per indication, and the running count of those its full
// rings lost. A drain consumes what it returns, so one caller -- the report
// loop -- owns it. It is independent of usage counters: a graph may enable the
// gate-2 responder without a URR counter.
func (c *Client) DrainErrors(ctx context.Context, module string) ([]uint32, uint64, error) {
	arg, err := c.Message("upf.pb.GtpuResponderCommandDrainErrorsArg", nil)
	if err != nil {
		return nil, 0, err
	}
	result, err := c.sdk.InvokeAction(ctx, module, "drain_errors", arg)
	if err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_errors: %w", module, err)
	}
	response, err := c.Message("upf.pb.GtpuResponderCommandDrainErrorsResponse", nil)
	if err != nil {
		return nil, 0, err
	}
	if err := result.UnmarshalTo(response); err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_errors answered %s: %w", module, result.GetTypeUrl(), err)
	}
	m := response.ProtoReflect()
	list := m.Get(m.Descriptor().Fields().ByName("teids")).List()
	out := make([]uint32, 0, list.Len())
	for i := range list.Len() {
		out = append(out, uint32(list.Get(i).Uint()))
	}
	return out, uintField(m, "dropped"), nil
}

// EndMarker is one End Marker a GTP-U responder recorded (TS 29.281 7.3.2):
// the logical endpoint it arrived on and this UPF's local TEID it named.
type EndMarker struct {
	EndpointID uint32
	TEID       uint32
}

// DrainEndMarkers takes the End Markers a GTP-U responder recorded since the
// previous drain (drain_end_markers, datapath/upf_datapath.proto), each
// returned once, and the running count of those its full rings lost. A drain
// consumes what it returns, so one caller -- the report loop -- owns it.
func (c *Client) DrainEndMarkers(ctx context.Context, module string) ([]EndMarker, uint64, error) {
	arg, err := c.Message("upf.pb.GtpuResponderCommandDrainEndMarkersArg", nil)
	if err != nil {
		return nil, 0, err
	}
	result, err := c.sdk.InvokeAction(ctx, module, "drain_end_markers", arg)
	if err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_end_markers: %w", module, err)
	}
	response, err := c.Message("upf.pb.GtpuResponderCommandDrainEndMarkersResponse", nil)
	if err != nil {
		return nil, 0, err
	}
	if err := result.UnmarshalTo(response); err != nil {
		return nil, 0, fmt.Errorf("bess: %s drain_end_markers answered %s: %w", module, result.GetTypeUrl(), err)
	}
	fields := response.ProtoReflect().Descriptor().Fields()
	list := response.ProtoReflect().Get(fields.ByName("end_markers")).List()
	out := make([]EndMarker, 0, list.Len())
	for i := range list.Len() {
		entry := list.Get(i).Message()
		out = append(out, EndMarker{
			EndpointID: uint32(uintField(entry, "endpoint_id")),
			TEID:       uint32(uintField(entry, "teid")),
		})
	}
	return out, uintField(response.ProtoReflect(), "dropped"), nil
}
