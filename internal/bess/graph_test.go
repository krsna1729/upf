// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"bytes"
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestGraphManifestCarriesTrafficClasses(t *testing.T) {
	var m graphManifest
	data := []byte(`{"ports":[{"name":"n3","driver":"PMDPort","num_rx_queues":2}],` +
		`"workers":[{"wid":0},{"wid":1}],` +
		`"traffic_classes":[{"name":"root","wid":1},{"name":"child","parent":"root"}],` +
		`"tasks":[{"module":"q0","wid":0},{"module":"q1","parent":"child"}]}`)
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Ports) != 1 || m.Ports[0].NumRxQueues != 2 {
		t.Fatalf("ports = %+v", m.Ports)
	}
	if len(m.Workers) != 2 || len(m.TrafficClasses) != 2 || len(m.Tasks) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	if m.TrafficClasses[1].Name != "child" || m.TrafficClasses[1].Parent != "root" {
		t.Fatalf("traffic classes = %+v", m.TrafficClasses)
	}
	if m.Tasks[1].Parent != "child" || m.Tasks[1].WID != nil {
		t.Fatalf("tasks = %+v", m.Tasks)
	}
}

func TestPortRSSReadsExplicitPMDConfiguration(t *testing.T) {
	opt := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()
	rep := descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:    proto.String("port_msg.proto"),
		Package: proto.String("test"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("PortArg"),
			Field: []*descriptorpb.FieldDescriptorProto{
				{Name: proto.String("rss_key"), Number: proto.Int32(10), Label: opt, Type: descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum()},
				{Name: proto.String("rss_hf"), Number: proto.Int32(11), Label: opt, Type: descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum()},
				{Name: proto.String("rss_reta"), Number: proto.Int32(12), Label: rep, Type: descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum()},
			},
		}},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	m := dynamicpb.NewMessage(fd.Messages().ByName("PortArg"))
	fields := m.Descriptor().Fields()
	key := []byte("0123456789abcdef")
	m.Set(fields.ByName("rss_key"), protoreflect.ValueOfBytes(key))
	m.Set(fields.ByName("rss_hf"), protoreflect.ValueOfUint64(0x4000000000000104))
	list := m.Mutable(fields.ByName("rss_reta")).List()
	for _, q := range []uint32{0, 1, 0, 1} {
		list.Append(protoreflect.ValueOfUint32(q))
	}

	gotKey, gotHF, gotReta := portRSS(m.ProtoReflect())
	if !bytes.Equal(gotKey, key) {
		t.Fatalf("rss_key = %q, want %q", gotKey, key)
	}
	if gotHF != 0x4000000000000104 {
		t.Fatalf("rss_hf = %#x, want %#x", gotHF, uint64(0x4000000000000104))
	}
	if len(gotReta) != 4 || gotReta[0] != 0 || gotReta[1] != 1 || gotReta[2] != 0 || gotReta[3] != 1 {
		t.Fatalf("rss_reta = %v, want [0 1 0 1]", gotReta)
	}
	if key, hf, reta := portRSS(nil); key != nil || hf != 0 || reta != nil {
		t.Fatalf("portRSS(nil) = %v, %d, %v", key, hf, reta)
	}
}
