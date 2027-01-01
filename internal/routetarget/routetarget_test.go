// SPDX-License-Identifier: BSD-3-Clause

package routetarget

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/krsna1729/bess/sdk/go/router"
)

// applianceArg is the subset of upf.pb.UpfApplianceArg the adapter reads,
// with datapath/upf_datapath.proto's field numbers.
func applianceArg(t *testing.T, text string) protoreflect.Message {
	t.Helper()
	u32, str, b := descriptorpb.FieldDescriptorProto_TYPE_UINT32, descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_BOOL
	field := func(name string, n int32, typ descriptorpb.FieldDescriptorProto_Type, repeated bool, msg string) *descriptorpb.FieldDescriptorProto {
		label := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL
		if repeated {
			label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED
		}
		f := &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: typ.Enum(), Label: &label}
		if msg != "" {
			f.TypeName = proto.String(msg)
		}
		return f
	}
	m, enum := descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, descriptorpb.FieldDescriptorProto_TYPE_ENUM
	value := func(name string, n int32) *descriptorpb.EnumValueDescriptorProto {
		return &descriptorpb.EnumValueDescriptorProto{Name: proto.String(name), Number: proto.Int32(n)}
	}
	file, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name: proto.String("upf_subset.proto"), Package: proto.String("upf.pb"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("UpfApplianceInterface"), Field: []*descriptorpb.FieldDescriptorProto{
				field("output_gate", 2, u32, false, ""), field("id", 3, u32, false, ""), field("n6", 4, b, false, ""),
				field("addresses", 9, str, true, "")}},
			{Name: proto.String("UpfApplianceNextHopClass"), Field: []*descriptorpb.FieldDescriptorProto{
				field("egress_gate", 1, u32, false, ""), field("action", 2, enum, false, ".upf.pb.UpfApplianceNextHopClass.Action"),
				field("output_gate", 3, u32, false, "")},
				EnumType: []*descriptorpb.EnumDescriptorProto{{Name: proto.String("Action"),
					Value: []*descriptorpb.EnumValueDescriptorProto{value("OUTPUT", 0), value("ENCAP", 1), value("REINJECT_DL", 2)}}}},
			{Name: proto.String("UpfApplianceRouterArg"), Field: []*descriptorpb.FieldDescriptorProto{
				field("max_next_hops", 1, u32, false, ""), field("max_domains", 2, u32, false, ""), field("max_groups", 3, u32, false, ""),
				field("max_ipv4_routes", 4, u32, false, ""), field("max_ipv6_routes", 5, u32, false, ""),
				field("max_neighbors", 6, u32, false, ""), field("route_by_destination", 13, b, false, "")}},
			{Name: proto.String("UpfApplianceArg"), Field: []*descriptorpb.FieldDescriptorProto{
				field("router", 10, m, false, ".upf.pb.UpfApplianceRouterArg"),
				field("transport_router", 11, m, false, ".upf.pb.UpfApplianceRouterArg"),
				field("interfaces", 12, m, true, ".upf.pb.UpfApplianceInterface"),
				field("next_hop_classes", 14, m, true, ".upf.pb.UpfApplianceNextHopClass")}},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := dynamicpb.NewMessage(file.Messages().ByName("UpfApplianceArg"))
	if err := protojson.Unmarshal([]byte(text), msg); err != nil {
		t.Fatal(err)
	}
	return msg
}

// The appliance's own defaults (InitSlow): 4096 hops, three transport
// domains with 64 routes per family, resolver capacity min(1024, hops); the
// inner router is next-hop-only unless it routes by destination; each side
// resolves on its own interfaces by their own ids, the inner one only where
// the next-hop class of the id outputs on that interface.
func TestTheAdapterAppliesTheApplianceDefaults(t *testing.T) {
	arg := applianceArg(t, `{"interfaces": [
		{"id": 1, "addresses": ["192.0.2.1/24", "2001:db8:1::1/64"]},
		{"id": 2, "addresses": ["192.0.2.3/24"]},
		{"id": 1, "n6": true, "output_gate": 4, "addresses": ["192.0.2.2/24"]},
		{"id": 3, "n6": true, "output_gate": 4, "addresses": ["198.51.100.2/24"]},
		{"id": 4, "n6": true, "output_gate": 4, "addresses": ["203.0.113.2/24"]},
		{"id": 5, "n6": true, "output_gate": 4, "addresses": ["100.64.0.2/24"]}],
		"next_hop_classes": [{"egress_gate": 0, "output_gate": 4}, {"egress_gate": 3, "action": "ENCAP"},
			{"egress_gate": 4, "output_gate": 5}]}`)
	got, err := Adapter(Transport)("UpfAppliance", arg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Prefix != "transport_" || got.Mode != router.Destination || got.MaxNextHops != 4096 || got.MaxDomains != 3 ||
		got.MaxIPv4Routes != 64 || got.MaxIPv6Routes != 64 || got.MaxNeighbors != 1024 || got.NeighborAction != "get_transport_neighbors" ||
		fmt.Sprint(got.Interfaces) != "map[1:[192.0.2.1/24 2001:db8:1::1/64] 2:[192.0.2.3/24]]" {
		t.Fatalf("transport %+v", got)
	}
	inner, err := Adapter(Inner)("UpfSessionAppliance", arg)
	if err != nil {
		t.Fatal(err)
	}
	if inner.Prefix != "" || inner.Mode != router.NextHop || inner.MaxDomains != 1 || inner.MaxIPv4Routes != 0 || inner.NeighborAction != "get_neighbors" ||
		fmt.Sprint(inner.Interfaces) != "map[1:[192.0.2.2/24]]" {
		t.Fatalf("inner %+v", inner)
	}

	arg = applianceArg(t, `{"router": {"route_by_destination": true, "max_ipv4_routes": 16, "max_next_hops": 512, "max_domains": 2},
		"transport_router": {"max_next_hops": 100, "max_neighbors": 7, "max_groups": 8}, "interfaces": [{"id": 3, "addresses": ["10.0.0.1/24"]}]}`)
	inner, err = Adapter(Inner)("UpfAppliance", arg)
	if err != nil || inner.Mode != router.Destination || inner.MaxIPv4Routes != 16 || inner.MaxIPv6Routes != 0 ||
		inner.MaxDomains != 2 || inner.MaxNextHops != 512 || inner.MaxNeighbors != 0 || inner.Interfaces != nil {
		t.Fatalf("inner by destination %+v %v", inner, err)
	}
	got, err = Adapter(Transport)("UpfAppliance", arg)
	if err != nil || got.MaxNextHops != 100 || got.MaxNeighbors != 7 || got.MaxGroups != 8 {
		t.Fatalf("transport %+v %v", got, err)
	}
	if _, err := Adapter(Transport)("Router", arg); err == nil {
		t.Fatal("described a Router as an appliance")
	}
}
