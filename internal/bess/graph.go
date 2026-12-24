// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/anypb"

	pb "github.com/krsna1729/bess/sdk/go/controlv2"
)

// Graph is a pipeline with each module's and port's Init argument decoded by
// the daemon's schema: what upfd binds its session layer to
// (session.ConfigFromGraph).
type Graph struct {
	Modules        []GraphModule
	Ports          []GraphPort
	Connections    []GraphConnection
	Workers        []GraphWorker
	TrafficClasses []GraphTrafficClass
	Tasks          []GraphTask
	// Capacity is each resource's size as the daemon reports it
	// ("<module>/<table>", GetResourceStatus has_capacity). Nil for a graph
	// read from a manifest: nothing is applied, so nothing is sized.
	Capacity map[string]uint64
}

// GraphModule is one module. Arg is nil when the module was applied without
// an argument, which the module reads as its defaults.
type GraphModule struct {
	Name, Class string
	Arg         protoreflect.Message
}

// GraphPort is one port; Arg as for GraphModule.
type GraphPort struct {
	Name, Driver string
	NumRxQueues  uint32
	NumTxQueues  uint32
	Arg          protoreflect.Message
	RSSKey       []byte
	RSSHF        uint64
	RSSRETA      []uint32
}

// GraphWorker is a desired worker and its optional explicit core.
type GraphWorker struct {
	WID  int32
	Core *int32
}

// GraphTrafficClass is one scheduling class a task can be placed under.
// WID is -1 when the class itself is not pinned to a worker.
type GraphTrafficClass struct {
	Name   string
	Parent string
	WID    int32
}

// GraphTask is one explicit module-task placement. An unset WID and empty
// Parent leave the placement to the daemon.
type GraphTask struct {
	Module string
	Task   uint32
	Parent string
	WID    *int32
}

// GraphConnection is one edge: upstream's output gate to downstream's input
// gate.
type GraphConnection struct {
	Upstream   string
	OGate      uint32
	Downstream string
	IGate      uint32
}

// AppliedGraph is the daemon's applied pipeline and its resources' sizes.
func (c *Client) AppliedGraph(ctx context.Context) (Graph, error) {
	snap, err := c.sdk.Pipeline(ctx)
	if err != nil {
		return Graph{}, fmt.Errorf("bess: pipeline: %w", err)
	}
	p := snap.Pipeline
	g := Graph{Capacity: map[string]uint64{}}
	for _, m := range p.GetModules() {
		arg, err := c.argFrom(m.GetArg())
		if err != nil {
			return Graph{}, fmt.Errorf("bess: module %s: %w", m.GetName(), err)
		}
		g.Modules = append(g.Modules, GraphModule{Name: m.GetName(), Class: m.GetMclass(), Arg: arg})
	}
	for _, port := range p.GetPorts() {
		arg, err := c.argFrom(port.GetArg())
		if err != nil {
			return Graph{}, fmt.Errorf("bess: port %s: %w", port.GetName(), err)
		}
		key, hf, reta := portRSS(arg)
		g.Ports = append(g.Ports, GraphPort{
			Name: port.GetName(), Driver: port.GetDriver(),
			NumRxQueues: port.GetNumRxQueues(), NumTxQueues: port.GetNumTxQueues(),
			Arg: arg, RSSKey: key, RSSHF: hf, RSSRETA: reta,
		})
	}
	for _, e := range p.GetConnections() {
		g.Connections = append(g.Connections, GraphConnection{
			Upstream: e.GetUpstream(), OGate: e.GetOgate(), Downstream: e.GetDownstream(), IGate: e.GetIgate(),
		})
	}
	for _, tc := range p.GetTrafficClasses() {
		g.TrafficClasses = append(g.TrafficClasses, GraphTrafficClass{
			Name: tc.GetName(), Parent: tc.GetParent(), WID: tc.GetWid(),
		})
	}
	for _, w := range p.GetWorkers() {
		var core *int32
		if w.Core != nil {
			v := *w.Core
			core = &v
		}
		g.Workers = append(g.Workers, GraphWorker{WID: w.GetWid(), Core: core})
	}
	for _, t := range p.GetTasks() {
		var wid *int32
		if t.Wid != nil {
			v := *t.Wid
			wid = &v
		}
		g.Tasks = append(g.Tasks, GraphTask{Module: t.GetModule(), Task: t.GetTask(), Parent: t.GetParent(), WID: wid})
	}
	status, err := c.sdk.Control().GetResourceStatus(ctx, &pb.GetResourceStatusRequest{})
	if err != nil {
		return Graph{}, fmt.Errorf("bess: resource status: %w", err)
	}
	for _, r := range status.GetResources() {
		if r.GetHasCapacity() {
			g.Capacity[r.GetName()] = r.GetCapacity()
		}
	}
	return g, nil
}

func (c *Client) argFrom(a *anypb.Any) (protoreflect.Message, error) {
	if a == nil {
		return nil, nil
	}
	m, err := c.messageFrom(a)
	if err != nil {
		return nil, err
	}
	return m.ProtoReflect(), nil
}

type graphManifest struct {
	Ports []struct {
		Name, Driver string
		NumRxQueues  uint32 `json:"num_rx_queues"`
		NumTxQueues  uint32 `json:"num_tx_queues"`
		Arg          json.RawMessage
	}
	Modules []struct {
		Name, Mclass string
		Arg          json.RawMessage
	}
	Connections []struct {
		Upstream, Downstream string
		Ogate, Igate         uint32
	}
	Workers []struct {
		WID  int32  `json:"wid"`
		Core *int32 `json:"core"`
	}
	TrafficClasses []struct {
		Name   string `json:"name"`
		Parent string `json:"parent"`
		WID    int32  `json:"wid"`
	} `json:"traffic_classes"`
	Tasks []struct {
		Module string `json:"module"`
		Task   uint32 `json:"task"`
		Parent string `json:"parent"`
		WID    *int32 `json:"wid"`
	}
}

// GraphFromJSON reads a manifest's ports, modules and connections, given as
// JSON in the manifest's own field names, typing each argument the way the
// daemon would: by the init_arg_type its schema names for the class or driver.
// It applies nothing, so the result has no capacities.
func (c *Client) GraphFromJSON(ctx context.Context, data []byte) (Graph, error) {
	var manifest graphManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Graph{}, fmt.Errorf("bess: manifest: %w", err)
	}
	schema, err := c.sdk.Schema(ctx)
	if err != nil {
		return Graph{}, fmt.Errorf("bess: schema: %w", err)
	}
	classes, drivers := map[string]string{}, map[string]string{}
	for _, s := range schema.GetModuleClasses() {
		classes[s.GetName()] = s.GetInitArgType()
	}
	for _, s := range schema.GetPortDrivers() {
		drivers[s.GetName()] = s.GetInitArgType()
	}
	var g Graph
	for _, m := range manifest.Modules {
		typ, ok := classes[m.Mclass]
		if !ok {
			return Graph{}, fmt.Errorf("bess: module %s: no class %s in the schema", m.Name, m.Mclass)
		}
		arg, err := c.argFromJSON(typ, m.Arg)
		if err != nil {
			return Graph{}, fmt.Errorf("bess: module %s: %w", m.Name, err)
		}
		g.Modules = append(g.Modules, GraphModule{Name: m.Name, Class: m.Mclass, Arg: arg})
	}
	for _, port := range manifest.Ports {
		typ, ok := drivers[port.Driver]
		if !ok {
			return Graph{}, fmt.Errorf("bess: port %s: no driver %s in the schema", port.Name, port.Driver)
		}
		arg, err := c.argFromJSON(typ, port.Arg)
		if err != nil {
			return Graph{}, fmt.Errorf("bess: port %s: %w", port.Name, err)
		}
		key, hf, reta := portRSS(arg)
		g.Ports = append(g.Ports, GraphPort{
			Name: port.Name, Driver: port.Driver,
			NumRxQueues: port.NumRxQueues, NumTxQueues: port.NumTxQueues,
			Arg: arg, RSSKey: key, RSSHF: hf, RSSRETA: reta,
		})
	}
	for _, e := range manifest.Connections {
		g.Connections = append(g.Connections, GraphConnection{
			Upstream: e.Upstream, OGate: e.Ogate, Downstream: e.Downstream, IGate: e.Igate,
		})
	}
	for _, w := range manifest.Workers {
		g.Workers = append(g.Workers, GraphWorker{WID: w.WID, Core: w.Core})
	}
	for _, tc := range manifest.TrafficClasses {
		g.TrafficClasses = append(g.TrafficClasses, GraphTrafficClass{
			Name: tc.Name, Parent: tc.Parent, WID: tc.WID,
		})
	}
	for _, t := range manifest.Tasks {
		g.Tasks = append(g.Tasks, GraphTask{Module: t.Module, Task: t.Task, Parent: t.Parent, WID: t.WID})
	}
	return g, nil
}

// portRSS reads the PMDPortArg RSS fields from a dynamic port argument. Ports
// whose driver has no such fields return empty values.
func portRSS(arg protoreflect.Message) (key []byte, hf uint64, reta []uint32) {
	if arg == nil || !arg.IsValid() {
		return nil, 0, nil
	}
	fields := arg.Descriptor().Fields()
	if fd := fields.ByName("rss_key"); fd != nil && fd.Kind() == protoreflect.BytesKind {
		key = append([]byte(nil), arg.Get(fd).Bytes()...)
	}
	if fd := fields.ByName("rss_hf"); fd != nil && fd.Kind() == protoreflect.Uint64Kind {
		hf = arg.Get(fd).Uint()
	}
	if fd := fields.ByName("rss_reta"); fd != nil && fd.IsList() {
		list := arg.Get(fd).List()
		reta = make([]uint32, 0, list.Len())
		for i := 0; i < list.Len(); i++ {
			reta = append(reta, uint32(list.Get(i).Uint()))
		}
	}
	return key, hf, reta
}

func (c *Client) argFromJSON(typ string, raw json.RawMessage) (protoreflect.Message, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	md, err := c.descriptor(typ)
	if err != nil {
		return nil, err
	}
	m := dynamicpb.NewMessage(md)
	if err := protojson.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("%s from %s: %w", typ, raw, err)
	}
	return m, nil
}
