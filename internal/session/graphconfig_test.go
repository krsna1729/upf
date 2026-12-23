// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/steer"
)

// testArgType is one message carrying every argument field the binder reads,
// under the names the module and port arguments give them: the binder reads
// arguments by field name, so one type stands in for all of them.
var testArgType = func() protoreflect.MessageDescriptor {
	opt := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()
	field := func(name string, n int32, typ descriptorpb.FieldDescriptorProto_Type, typeName string) *descriptorpb.FieldDescriptorProto {
		f := &descriptorpb.FieldDescriptorProto{Name: proto.String(name), JsonName: proto.String(name),
			Number: proto.Int32(n), Label: opt, Type: typ.Enum()}
		if typeName != "" {
			f.TypeName = proto.String(typeName)
		}
		return f
	}
	const (
		u64 = descriptorpb.FieldDescriptorProto_TYPE_UINT64
		u32 = descriptorpb.FieldDescriptorProto_TYPE_UINT32
		str = descriptorpb.FieldDescriptorProto_TYPE_STRING
		bln = descriptorpb.FieldDescriptorProto_TYPE_BOOL
		msg = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
	)
	fields := field("fields", 1, msg, ".t.Field")
	fields.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	workerOf := field("worker_of", 21, u32, "")
	workerOf.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	resultFields := field("result_fields", 22, msg, ".t.Field")
	resultFields.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: proto.String("t.proto"), Package: proto.String("t"), Syntax: proto.String("proto3"),
		EnumType: []*descriptorpb.EnumDescriptorProto{{Name: proto.String("RouteMode"),
			Value: []*descriptorpb.EnumValueDescriptorProto{
				{Name: proto.String("ROUTE_MODE_NEXT_HOP_ID"), Number: proto.Int32(0)},
				{Name: proto.String("ROUTE_MODE_DESTINATION"), Number: proto.Int32(1)}}}},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Field"), Field: []*descriptorpb.FieldDescriptorProto{
				field("attr_name", 1, str, ""), field("offset", 2, u32, ""), field("num_bytes", 3, u32, ""),
				field("value_offset", 4, u32, "")}},
			{Name: proto.String("Sub"), Field: []*descriptorpb.FieldDescriptorProto{
				field("capacity", 1, u32, ""), field("max_actions", 2, u32, ""), field("max_qers", 3, u32, ""),
				field("max_fteids", 4, u32, "")}},
			{Name: proto.String("Router"), Field: []*descriptorpb.FieldDescriptorProto{
				field("route_by_destination", 1, bln, ""), field("max_domains", 2, u32, ""),
				field("max_ipv4_routes", 3, u32, ""), field("max_ipv6_routes", 4, u32, "")}},
			{Name: proto.String("Arg"), Field: []*descriptorpb.FieldDescriptorProto{
				fields,
				field("mode", 2, descriptorpb.FieldDescriptorProto_TYPE_ENUM, ".t.RouteMode"),
				field("max_domains", 3, u64, ""), field("capacity", 4, u64, ""),
				field("track_errors", 5, bln, ""), field("track_end_markers", 6, bln, ""),
				field("track_echo_responses", 7, bln, ""), field("port", 8, str, ""),
				field("path", 9, str, ""), field("confirm_connect", 10, bln, ""),
				field("session", 11, msg, ".t.Sub"), field("meter", 12, msg, ".t.Sub"),
				field("tunnel_attr", 13, str, ""), field("counters", 14, msg, ".t.Sub"),
				field("decap", 15, msg, ".t.Sub"), field("atsss", 16, msg, ".t.Sub"),
				field("router", 17, msg, ".t.Router"), field("qid", 18, u32, ""),
				field("worker_exclusive", 19, bln, ""), field("owner_attr", 20, str, ""),
				workerOf, resultFields}},
		},
	}, nil)
	if err != nil {
		panic(err)
	}
	return file.Messages().ByName("Arg")
}()

func TestPDRResultOwnerField(t *testing.T) {
	m := bess.GraphModule{
		Name: "pdr_ul", Class: "WildcardMatch",
		Arg: testArg(t, `{"result_fields":[
			{"attr_name":"action_id","value_offset":0,"num_bytes":4},
			{"attr_name":"steer_owner","value_offset":24,"num_bytes":4}]}`),
	}
	attr, off, err := pdrResultOwner(m, resultSize)
	if err != nil {
		t.Fatalf("pdrResultOwner: %v", err)
	}
	if attr != "steer_owner" || off != 24 {
		t.Errorf("pdrResultOwner = %q, %d; want steer_owner, 24", attr, off)
	}
	for _, tc := range []struct {
		name string
		arg  string
		want string
	}{
		{name: "overlap", arg: `{"result_fields":[{"attr_name":"steer_owner","value_offset":20,"num_bytes":4}]}`, want: "want 24 after the base result"},
		{name: "gap", arg: `{"result_fields":[{"attr_name":"steer_owner","value_offset":28,"num_bytes":4}]}`, want: "want 24 after the base result"},
		{name: "width", arg: `{"result_fields":[{"attr_name":"steer_owner","value_offset":24,"num_bytes":8}]}`, want: "must be 4 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.Arg = testArg(t, tc.arg)
			if _, _, err := pdrResultOwner(m, resultSize); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("pdrResultOwner = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func testArg(t *testing.T, js string) protoreflect.Message {
	t.Helper()
	if js == "" {
		return nil
	}
	m := dynamicpb.NewMessage(testArgType)
	if err := protojson.Unmarshal([]byte(js), m); err != nil {
		t.Fatalf("%s: %v", js, err)
	}
	return m
}

const normalizedKey = `{"fields": [{"attr_name": "pdr_src_hi", "num_bytes": 8}, {"attr_name": "pdr_src_lo", "num_bytes": 8},
	{"attr_name": "pdr_dst_hi", "num_bytes": 8}, {"attr_name": "pdr_dst_lo", "num_bytes": 8},
	{"attr_name": "pdr_sport", "num_bytes": 2}, {"attr_name": "pdr_dport", "num_bytes": 2},
	{"attr_name": "pdr_flow", "num_bytes": 8}%s]}`

// shippedGraph is deploy/upf.yaml's shape: every role, the normalized PDR
// key, one responder tracking all three logs behind decap0 gate 2, and a
// confirmed marker port per transport domain.
func shippedGraph(t *testing.T) bess.Graph {
	t.Helper()
	mod := func(name, class, arg string) bess.GraphModule {
		return bess.GraphModule{Name: name, Class: class, Arg: testArg(t, arg)}
	}
	return bess.Graph{
		Modules: []bess.GraphModule{
			mod("decap0", "GtpuDecap", ""),
			mod("pdr_ul", "WildcardMatch", strings.Replace(normalizedKey, "%s", "", 1)),
			mod("pdr_dl", "WildcardMatch", strings.Replace(normalizedKey, "%s", `, {"attr_name": "route_domain", "num_bytes": 4}`, 1)),
			mod("mt_ul", "Meter", `{"capacity": 4096}`),
			mod("mt_dl", "Meter", `{"capacity": 4096}`),
			mod("enc", "GtpuEncap", ""),
			mod("rt", "Router", ""),
			mod("cnt_ul", "UrrCount", ""),
			mod("cnt_dl", "UrrCount", ""),
			mod("pr_ul", "PacketRate", ""),
			mod("pr_dl", "PacketRate", ""),
			mod("echo0", "GtpuResponder", `{"track_errors": true, "track_end_markers": true, "track_echo_responses": true}`),
			mod("cp_in_n3", "PortInc", `{"port": "cp_marker_n3"}`),
			mod("cp_in_n9", "PortInc", `{"port": "cp_marker_n9"}`),
		},
		Ports: []bess.GraphPort{
			{Name: "cp_marker_n3", Driver: "UnixSocketPort", Arg: testArg(t, `{"path": "/run/em.sock.1", "confirm_connect": true}`)},
			{Name: "cp_marker_n9", Driver: "UnixSocketPort", Arg: testArg(t, `{"path": "/run/em.sock.2", "confirm_connect": true}`)},
		},
		Connections: []bess.GraphConnection{{Upstream: "decap0", OGate: 2, Downstream: "echo0"}},
		Capacity: map[string]uint64{
			"enc/tunnels": 1 << 16, "cnt_ul/counters": 1 << 15, "cnt_dl/counters": 1 << 16,
			"pr_ul/rates": 2048, "pr_dl/rates": 1 << 16, "decap0/fteids": 1 << 17,
		},
	}
}

func module(g *bess.Graph, name string) *bess.GraphModule {
	for i := range g.Modules {
		if g.Modules[i].Name == name {
			return &g.Modules[i]
		}
	}
	return nil
}

func withoutModule(g bess.Graph, name string) bess.Graph {
	g.Modules = slices.DeleteFunc(slices.Clone(g.Modules), func(m bess.GraphModule) bool { return m.Name == name })
	return g
}

// TestTheShippedGraphBindsEveryRole: the binding of upf.yaml's shape is the
// configuration its old flags had to restate, read from the graph instead.
func TestTheShippedGraphBindsEveryRole(t *testing.T) {
	cfg, b, err := ConfigFromGraph(shippedGraph(t))
	if err != nil {
		t.Fatal(err)
	}
	if b.Target != TargetGraph || cfg.Appliance != "" || cfg.GTPUDecap != "decap0" {
		t.Errorf("target %s, appliance %q, decap %q", b.Target, cfg.Appliance, cfg.GTPUDecap)
	}
	if cfg.Up.PDRTable != "pdr_ul" || cfg.Up.Meters != "mt_ul" || cfg.Up.PacketRates != "pr_ul" ||
		cfg.Up.Tunnels != "enc" || cfg.Up.Counters != "cnt_ul" ||
		cfg.Down.PDRTable != "pdr_dl" || cfg.Down.Meters != "mt_dl" || cfg.Down.Tunnels != "enc" ||
		cfg.Down.Counters != "cnt_dl" || cfg.Down.PacketRates != "pr_dl" {
		t.Errorf("directions: up %+v, down %+v", cfg.Up, cfg.Down)
	}
	wantUp := []Field{SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, SrcPort, DstPort, FlowKey}
	if !slices.Equal(cfg.Up.PDRFields, wantUp) || !slices.Equal(cfg.Down.PDRFields, append(wantUp, RouteDomain)) {
		t.Errorf("PDR keys: up %v, down %v", cfg.Up.PDRFields, cfg.Down.PDRFields)
	}
	if cfg.GTPUErrors != "echo0" || cfg.GTPUEndMarkers != "echo0" || b.Echo != "echo0" {
		t.Errorf("tracking: errors %q, end markers %q, echo %q", cfg.GTPUErrors, cfg.GTPUEndMarkers, b.Echo)
	}
	if cfg.EndMarker != "/run/em.sock" || !slices.Equal(b.MarkerDomains, []uint32{1, 2}) {
		t.Errorf("markers: base %q, domains %v", cfg.EndMarker, b.MarkerDomains)
	}
	// Each pool is the smallest table keyed by its id.
	if cfg.MaxActions != 1<<15 || cfg.MaxMeters != 2048 || cfg.MaxTEIDs != 1<<17 {
		t.Errorf("pools: actions %d, meters %d, TEIDs %d", cfg.MaxActions, cfg.MaxMeters, cfg.MaxTEIDs)
	}
	// A hop-mode Router keys no domain table: only the PDR key bounds them.
	if cfg.RouteMode != RouteByHop || b.MaxDomains != routing.MaxDomains {
		t.Errorf("route mode %v, max domains %d", cfg.RouteMode, b.MaxDomains)
	}
	if cfg.Atsss != "" || cfg.Buffering != nil {
		t.Errorf("absent roles bound: atsss %q, buffering %+v", cfg.Atsss, cfg.Buffering)
	}
}

// TestBindingFollowsTheGraph: each optional role is on exactly when the graph
// has its module, the route mode and domain bound are the Router's, and the
// meter pool falls back to the Meter's own default.
func TestBindingFollowsTheGraph(t *testing.T) {
	g := withoutModule(withoutModule(shippedGraph(t), "cnt_ul"), "pr_dl")
	cfg, b, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Up.Counters != "" || cfg.Down.PacketRates != "" || cfg.Down.Counters != "cnt_dl" {
		t.Errorf("optional roles: up counters %q, down packet rates %q", cfg.Up.Counters, cfg.Down.PacketRates)
	}
	if !slices.ContainsFunc(b.Roles, func(r BoundRole) bool { return r.Role == "cnt_ul" && r.Module == "" && r.Off != "" }) {
		t.Errorf("the absent cnt_ul is not logged with what it turns off: %+v", b.Roles)
	}

	g = shippedGraph(t)
	module(&g, "rt").Arg = testArg(t, `{"mode": "ROUTE_MODE_DESTINATION", "max_domains": 3}`)
	module(&g, "mt_ul").Arg = nil
	delete(g.Capacity, "pr_ul/rates")
	cfg, b, err = ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RouteMode != RouteByDestination || b.MaxDomains != 3 {
		t.Errorf("destination mode: %v, max domains %d", cfg.RouteMode, b.MaxDomains)
	}
	if cfg.MaxMeters != graphMeterDefault {
		t.Errorf("a Meter applied without an argument holds %d, not %d", graphMeterDefault, cfg.MaxMeters)
	}

	g = shippedGraph(t)
	g.Modules = append(g.Modules, bess.GraphModule{Name: "buf", Class: "PacketStore"},
		bess.GraphModule{Name: "cnt_buf", Class: "UrrCount"},
		bess.GraphModule{Name: "atsss", Class: "AtsssSteer", Arg: testArg(t, `{"tunnel_attr": "tunnel_id"}`)})
	module(&g, "enc").Arg = testArg(t, `{"tunnel_attr": "tunnel_id"}`)
	g.Connections = append(g.Connections, bess.GraphConnection{Upstream: "pdr_dl", OGate: 3, Downstream: "cnt_buf"})
	g.Connections = append(g.Connections, bess.GraphConnection{Upstream: "cnt_buf", Downstream: "buf"})
	g.Capacity["buf/flows"] = 512
	cfg, _, err = ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Buffering == nil || *cfg.Buffering != (Buffering{Store: "buf", Counter: "cnt_buf", Gate: 3}) ||
		cfg.Atsss != "atsss" || cfg.MaxActions != 512 {
		t.Errorf("buffering %+v, atsss %q, actions %d", cfg.Buffering, cfg.Atsss, cfg.MaxActions)
	}
}

// TestBindingRefusesWhatCannotServe: a graph upfd cannot serve correctly is
// refused at startup, naming the module or port at fault.
func TestBindingRefusesWhatCannotServe(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*bess.Graph)
		want   string
	}{
		"no decap0":           {func(g *bess.Graph) { *g = withoutModule(*g, "decap0") }, `"decap0"`},
		"rt of another class": {func(g *bess.Graph) { module(g, "rt").Class = "IPLookup" }, `"rt"`},
		"unknown PDR field": {func(g *bess.Graph) {
			module(g, "pdr_ul").Arg = testArg(t, `{"fields": [{"offset": 27, "num_bytes": 4}]}`)
		}, "offset:27/4"},
		"two error trackers": {func(g *bess.Graph) {
			g.Modules = append(g.Modules, bess.GraphModule{Name: "echo1", Class: "GtpuResponder",
				Arg: testArg(t, `{"track_errors": true}`)})
		}, "track_errors"},
		"tracker off decap0 gate 2": {func(g *bess.Graph) { g.Connections[0].OGate = 1 }, "gate 2"},
		"marker without a domain": {func(g *bess.Graph) {
			g.Ports[0].Arg = testArg(t, `{"path": "/run/em.sock", "confirm_connect": true}`)
		}, "cp_marker_n3"},
		"marker with a noncanonical domain": {func(g *bess.Graph) {
			g.Ports[0].Arg = testArg(t, `{"path": "/run/em.sock.01", "confirm_connect": true}`)
		}, "cp_marker_n3"},
		"marker without confirm_connect": {func(g *bess.Graph) {
			g.Ports[1].Arg = testArg(t, `{"path": "/run/em.sock.2"}`)
		}, "confirm_connect"},
		"buffer store without its gate": {func(g *bess.Graph) {
			g.Modules = append(g.Modules, bess.GraphModule{Name: "buf", Class: "PacketStore"},
				bess.GraphModule{Name: "cnt_buf", Class: "UrrCount"})
		}, "cnt_buf"},
		"buffer counter not wired to the store": {func(g *bess.Graph) {
			g.Modules = append(g.Modules, bess.GraphModule{Name: "buf", Class: "PacketStore"},
				bess.GraphModule{Name: "cnt_buf", Class: "UrrCount"})
			g.Connections = append(g.Connections, bess.GraphConnection{Upstream: "pdr_dl", OGate: 3, Downstream: "cnt_buf"})
		}, "must lead to"},
		"atsss with no tunnel attribute": {func(g *bess.Graph) {
			g.Modules = append(g.Modules, bess.GraphModule{Name: "atsss", Class: "AtsssSteer"})
		}, "tunnel_attr"},
		"atsss and enc on different attributes": {func(g *bess.Graph) {
			g.Modules = append(g.Modules, bess.GraphModule{Name: "atsss", Class: "AtsssSteer",
				Arg: testArg(t, `{"tunnel_attr": "tunnel_id"}`)})
			module(g, "enc").Arg = testArg(t, `{"tunnel_attr": "mar_tunnel"}`)
		}, "tunnel_attr"},
	} {
		t.Run(name, func(t *testing.T) {
			g := shippedGraph(t)
			c.change(&g)
			if _, _, err := ConfigFromGraph(g); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want an error naming %s", err, c.want)
			}
		})
	}
}

// TestAMarkerPortNothingReadsIsIgnored: a cp_marker port no PortInc reads
// would swallow every End Marker and Echo Request, so it binds nothing.
func TestAMarkerPortNothingReadsIsIgnored(t *testing.T) {
	g := withoutModule(withoutModule(shippedGraph(t), "cp_in_n3"), "cp_in_n9")
	cfg, b, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EndMarker != "" || b.MarkerDomains != nil {
		t.Errorf("unread ports bound: %q %v", cfg.EndMarker, b.MarkerDomains)
	}
}

// TestTheApplianceBindsItself: one module serves every role; the
// session-major layout comes from its argument with the module's own zero
// defaults, and echo tracking follows its flag.
func TestTheApplianceBindsItself(t *testing.T) {
	g := bess.Graph{Modules: []bess.GraphModule{{Name: "upf", Class: "UpfSessionAppliance",
		Arg: testArg(t, `{"session": {"max_actions": 8}, "counters": {"capacity": 16384},
			"decap": {"max_fteids": 4096}, "atsss": {"capacity": 2048}, "track_echo_responses": true}`)}},
		Capacity: map[string]uint64{"upf/policies": 2048, "upf/buffer_counters": 16384}}
	cfg, b, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if b.Target != TargetSessionMajor || cfg.Appliance != "upf" || b.Echo != "upf" ||
		cfg.Sessions == nil || *cfg.Sessions != (SessionLayout{MaxSessions: 1 << 16, Actions: 8, QERs: 4}) {
		t.Fatalf("target %s appliance %q echo %q sessions %+v", b.Target, cfg.Appliance, b.Echo, cfg.Sessions)
	}
	if cfg.MaxActions != 1<<14 || cfg.MaxPolicies != 2048 || cfg.MaxMeters != 1<<19+1 || cfg.MaxTEIDs != 4096 ||
		cfg.Buffering == nil || cfg.GTPUEndMarkers != "upf" {
		t.Errorf("pools action/policy/meter/teid %d/%d/%d/%d, buffering %+v, end markers %q",
			cfg.MaxActions, cfg.MaxPolicies, cfg.MaxMeters, cfg.MaxTEIDs, cfg.Buffering, cfg.GTPUEndMarkers)
	}
	g.Modules[0].Class, g.Modules[0].Arg = "UpfAppliance", nil
	if cfg, b, err = ConfigFromGraph(g); err != nil || b.Target != TargetAppliance || b.Echo != "" ||
		cfg.MaxActions != 1<<14 || cfg.MaxPolicies != 2048 {
		t.Errorf("masked appliance: %v, target %s, echo %q, pools %d/%d",
			err, b.Target, b.Echo, cfg.MaxActions, cfg.MaxPolicies)
	}
	g.Modules[0].Class, g.Modules[0].Arg = "UpfSessionAppliance", testArg(t, `{"session": {"max_actions": 17}}`)
	if _, _, err := ConfigFromGraph(g); err == nil {
		t.Error("17 actions per session was accepted")
	}
}

// TestTheApplianceBindsInnerDestinationRouting reads the inner Router's mode
// and domain bound from the appliance argument, as the graph target reads them
// from its Router module.
func TestTheApplianceBindsInnerDestinationRouting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arg     string
		mode    RouteMode
		domains uint32
	}{
		{"destination", `{"router": {"route_by_destination": true, "max_domains": 4}}`, RouteByDestination, 4},
		{"destination default domain", `{"router": {"route_by_destination": true}}`, RouteByDestination, 1},
		{"hop", `{"router": {"max_ipv4_routes": 16}}`, RouteByHop, routing.MaxDomains},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := bess.Graph{Modules: []bess.GraphModule{{Name: "upf", Class: "UpfAppliance", Arg: testArg(t, tc.arg)}}}
			cfg, b, err := ConfigFromGraph(g)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.RouteMode != tc.mode || b.MaxDomains != tc.domains {
				t.Errorf("route mode %v, max domains %d; want %v, %d", cfg.RouteMode, b.MaxDomains, tc.mode, tc.domains)
			}
		})
	}
}

// TestSessionMajorPoolsFitTheModule: session-major does not register
// per-table resources, so its action, meter and F-TEID pools come from the
// module arguments; the steering-policy pool is not capped by them.
func TestSessionMajorPoolsFitTheModule(t *testing.T) {
	const sessions = 1131072
	g := bess.Graph{
		Modules: []bess.GraphModule{{Name: "upf", Class: "UpfSessionAppliance",
			Arg: testArg(t, `{"session": {"capacity": 1131072, "max_actions": 2, "max_qers": 2},
				"counters": {"capacity": 2262144}, "decap": {"max_fteids": 2097152},
				"atsss": {"capacity": 65536}}`)}},
		Capacity: map[string]uint64{
			"upf/sessions": sessions, "upf/buffer_counters": 2262144, "upf/policies": 65536,
		},
	}
	cfg, b, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if b.Target != TargetSessionMajor || cfg.MaxActions != 2262144 || cfg.MaxPolicies != 65536 ||
		cfg.MaxMeters != sessions*4+1 || cfg.MaxTEIDs != 2097152 {
		t.Errorf("target %s pools action/policy/meter/teid %d/%d/%d/%d", b.Target,
			cfg.MaxActions, cfg.MaxPolicies, cfg.MaxMeters, cfg.MaxTEIDs)
	}
}

// TestSessionMajorPoolDefaults: zero arguments use the module's defaults.
func TestSessionMajorPoolDefaults(t *testing.T) {
	g := bess.Graph{Modules: []bess.GraphModule{{Name: "upf", Class: "UpfSessionAppliance",
		Arg: testArg(t, `{}`)}}}
	cfg, _, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxActions != 65536 || cfg.MaxPolicies != 65536 || cfg.MaxTEIDs != 65536 ||
		cfg.MaxMeters != 2*65536*4+1 {
		t.Errorf("pools action/policy/meter/teid %d/%d/%d/%d",
			cfg.MaxActions, cfg.MaxPolicies, cfg.MaxMeters, cfg.MaxTEIDs)
	}
}

// TestTheGraphPolicyPoolIsIndependent: steering policies have their own
// resource capacity and do not lower the action-id bound.
func TestTheGraphPolicyPoolIsIndependent(t *testing.T) {
	g := shippedGraph(t)
	g.Modules = append(g.Modules, bess.GraphModule{Name: "atsss", Class: "AtsssSteer",
		Arg: testArg(t, `{"tunnel_attr": "tunnel_id"}`)})
	module(&g, "enc").Arg = testArg(t, `{"tunnel_attr": "tunnel_id"}`)
	g.Capacity["atsss/policies"] = 512
	cfg, _, err := ConfigFromGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxActions != 1<<15 || cfg.MaxPolicies != 512 {
		t.Errorf("actions %d, policies %d", cfg.MaxActions, cfg.MaxPolicies)
	}
	delete(g.Capacity, "atsss/policies")
	module(&g, "atsss").Arg = testArg(t, `{"tunnel_attr": "tunnel_id", "capacity": 1024}`)
	if cfg, _, err = ConfigFromGraph(g); err != nil || cfg.MaxActions != 1<<15 || cfg.MaxPolicies != 1024 {
		t.Errorf("argument fallback: %v, actions %d, policies %d", err, cfg.MaxActions, cfg.MaxPolicies)
	}
	module(&g, "atsss").Arg = testArg(t, `{"tunnel_attr": "tunnel_id"}`)
	if cfg, _, err = ConfigFromGraph(g); err != nil || cfg.MaxPolicies != 65536 {
		t.Errorf("default fallback: %v, policies %d", err, cfg.MaxPolicies)
	}
}

// TestTheDigestFollowsWhatCompiles: a checkpoint is replayed only under the
// same binding, so the digest moves when what a session compiles to does.
func TestTheDigestFollowsWhatCompiles(t *testing.T) {
	_, b, err := ConfigFromGraph(shippedGraph(t))
	if err != nil {
		t.Fatal(err)
	}
	_, same, _ := ConfigFromGraph(shippedGraph(t))
	_, other, err := ConfigFromGraph(withoutModule(shippedGraph(t), "pr_ul"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Digest() == "" || b.Digest() != same.Digest() || b.Digest() == other.Digest() {
		t.Errorf("digests %q, %q, %q", b.Digest(), same.Digest(), other.Digest())
	}
}

// The steering hash is set after ConfigFromGraph; WithSteer extends the graph
// digest so a checkpoint is not replayed under another hash.
func TestTheDigestFollowsTheSteeringHash(t *testing.T) {
	_, b, err := ConfigFromGraph(shippedGraph(t))
	if err != nil {
		t.Fatal(err)
	}
	h := steer.Hash{Key: []byte{1, 2, 3, 4, 5, 6, 7, 8}, V4Offset: 4, V6Offset: 16, TEIDOffset: 0, V6PrefixBits: 64, IndexBits: 8}
	withA := b.WithSteer(&Steer{Hash: h})
	if b.Digest() == withA.Digest() {
		t.Fatal("the steering hash did not enter the binding digest")
	}
	h.IndexBits = 7
	if withA.Digest() == b.WithSteer(&Steer{Hash: h}).Digest() {
		t.Fatal("a different steering hash kept the binding digest")
	}
	if b.WithSteer(nil).Digest() != b.Digest() {
		t.Fatal("a nil steering configuration changed the digest")
	}
	layout := &Steer{Hash: h, Workers: []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}}, WorkerOf: []uint16{0, 1}}
	if b.WithSteer(layout).Digest() == b.WithSteer(&Steer{Hash: h}).Digest() {
		t.Fatal("the steering worker layout did not enter the binding digest")
	}
	layout.Workers[0].Weight = 2
	if b.WithSteer(layout).Digest() == b.WithSteer(&Steer{Hash: h, Workers: []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}}, WorkerOf: []uint16{0, 1}}).Digest() {
		t.Fatal("a different steering worker weight kept the binding digest")
	}
}
