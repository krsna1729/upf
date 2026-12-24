// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/steer"
)

func steerGraphTestConfig() *Steer {
	key, err := hex.DecodeString("6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa")
	if err != nil {
		panic(err)
	}
	return &Steer{
		Hash: steer.Hash{
			Key: key, IndexBits: 1,
			V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, TEIDOffset: 8,
		},
		Workers:  []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}},
		WorkerOf: []uint16{0, 1},
	}
}

func steerGraphTestManifest(t *testing.T, key []byte) bess.Graph {
	t.Helper()
	port := func(name string) bess.GraphPort {
		hf := uint64(1 << 23) // RTE_ETH_RSS_GTPU
		if name == "n6" {
			hf = 1<<2 | 1<<8 | 1<<53 | 1<<62 // IPv4|IPv6|L3_PRE64|L3_DST_ONLY
		}
		return bess.GraphPort{
			Name: name, Driver: "PMDPort", NumRxQueues: 2,
			RSSKey: append([]byte(nil), key...), RSSHF: hf,
			RSSRETA: []uint32{0, 1},
		}
	}
	worker := func(v int32) *int32 { return &v }
	queue := func(name, port string, qid uint32) bess.GraphModule {
		return bess.GraphModule{
			Name: name, Class: "QueueInc",
			Arg: testArg(t, fmt.Sprintf(`{"port":%q,"qid":%d}`, port, qid)),
		}
	}
	return bess.Graph{
		Ports: []bess.GraphPort{port("n3"), port("n6")},
		Modules: []bess.GraphModule{
			queue("n3_q0", "n3", 0), queue("n3_q1", "n3", 1),
			queue("n6_q0", "n6", 0), queue("n6_q1", "n6", 1),
		},
		Tasks: []bess.GraphTask{
			{Module: "n3_q0", WID: worker(0)},
			{Module: "n3_q1", WID: worker(1)},
			{Module: "n6_q0", WID: worker(0)},
			{Module: "n6_q1", WID: worker(1)},
		},
	}
}

func TestValidateSteerGraphAcceptsMatchingManifest(t *testing.T) {
	s := steerGraphTestConfig()
	if err := ValidateSteerGraph(steerGraphTestManifest(t, s.Hash.Key), s); err != nil {
		t.Fatalf("ValidateSteerGraph: %v", err)
	}
	withoutLayout := steerGraphTestConfig()
	withoutLayout.Workers, withoutLayout.WorkerOf = nil, nil
	if err := ValidateSteerGraph(steerGraphTestManifest(t, withoutLayout.Hash.Key), withoutLayout); err != nil {
		t.Fatalf("ValidateSteerGraph without worker layout: %v", err)
	}
}

func TestValidateSteerGraphRefusesSplitPortsWithoutWorkerLayout(t *testing.T) {
	s := steerGraphTestConfig()
	s.Workers, s.WorkerOf = nil, nil
	g := steerGraphTestManifest(t, s.Hash.Key)
	g.Ports[1].RSSRETA = []uint32{1, 0}
	err := ValidateSteerGraph(g, s)
	if err == nil || !strings.Contains(err.Error(), "n3 rss_reta[0] reaches worker 0 but n6 reaches worker 1") {
		t.Fatalf("ValidateSteerGraph = %v, want the n3/n6 worker disagreement", err)
	}
}

func TestValidateSteerGraphResolvesTrafficClassPlacement(t *testing.T) {
	s := steerGraphTestConfig()
	g := steerGraphTestManifest(t, s.Hash.Key)
	for i := range g.Tasks {
		w := *g.Tasks[i].WID
		g.Tasks[i].WID = nil
		if w == 0 {
			g.Tasks[i].Parent = "class0"
		} else {
			g.Tasks[i].Parent = "class1"
		}
	}
	g.TrafficClasses = []bess.GraphTrafficClass{
		{Name: "class0", WID: 0},
		// A child's own wid is ignored; its root's wid 1 wins.
		{Name: "class1", Parent: "root", WID: 0},
		{Name: "root", WID: 1},
	}
	if err := ValidateSteerGraph(g, s); err != nil {
		t.Fatalf("ValidateSteerGraph with traffic classes: %v", err)
	}
	g.TrafficClasses = g.TrafficClasses[:1]
	g.TrafficClasses[0].WID = -1
	err := ValidateSteerGraph(g, s)
	if err == nil || !strings.Contains(err.Error(), "no explicit worker task placement") {
		t.Fatalf("ValidateSteerGraph without a pinned class = %v", err)
	}
}

func TestValidateSteerGraphRefusesMismatches(t *testing.T) {
	s := steerGraphTestConfig()
	cases := []struct {
		name string
		want string
		edit func(*bess.Graph)
	}{
		{
			name: "rss key",
			want: "does not match the -steer key",
			edit: func(g *bess.Graph) { g.Ports[0].RSSKey[0] ^= 0xff },
		},
		{
			name: "missing rss_hf",
			want: "rss_hf 0x0 must be destination-only",
			edit: func(g *bess.Graph) { g.Ports[1].RSSHF = 0 },
		},
		{
			name: "n3 outer tuple rss",
			want: "must be RTE_ETH_RSS_GTPU",
			edit: func(g *bess.Graph) { g.Ports[0].RSSHF = 1 << 2 },
		},
		{
			name: "n6 source rss",
			want: "destination-only IPv4/IPv6",
			edit: func(g *bess.Graph) { g.Ports[1].RSSHF |= 1 << 63 },
		},
		{
			name: "single receive queue",
			want: "needs at least two",
			edit: func(g *bess.Graph) { g.Ports[0].NumRxQueues = 1 },
		},
		{
			name: "missing queue reader",
			want: "queue 1 has no QueueInc reader",
			edit: func(g *bess.Graph) {
				g.Modules = g.Modules[:1]
			},
		},
		{
			name: "missing task placement",
			want: "no explicit worker task placement",
			edit: func(g *bess.Graph) {
				g.Tasks = g.Tasks[:1]
			},
		},
		{
			name: "task under unpinned class",
			want: "no explicit worker task placement",
			edit: func(g *bess.Graph) {
				g.Tasks[0].WID = nil
				g.Tasks[0].Parent = "class0"
				g.TrafficClasses = []bess.GraphTrafficClass{{Name: "class0", WID: -1}}
			},
		},
		{
			name: "RETA worker mismatch",
			want: "reaches queue 0 on worker 1",
			edit: func(g *bess.Graph) {
				// Queue 0 now runs on worker 1, while RETA index 0 still
				// names the worker-0 slot.
				g.Tasks[0].WID = steerPtrInt32(1)
				g.Tasks[1].WID = steerPtrInt32(0)
			},
		},
		{
			name: "missing RETA",
			want: "rss_reta has 0 entries",
			edit: func(g *bess.Graph) {
				g.Ports[0].RSSRETA = nil
			},
		},
		{
			name: "RETA length",
			want: "rss_reta has 1 entries",
			edit: func(g *bess.Graph) {
				g.Ports[0].RSSRETA = []uint32{0}
			},
		},
		{
			name: "RETA queue range",
			want: "names queue 2",
			edit: func(g *bess.Graph) {
				g.Ports[0].RSSRETA[1] = 2
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := steerGraphTestManifest(t, s.Hash.Key)
			tc.edit(&g)
			err := ValidateSteerGraph(g, s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateSteerGraph = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateSteerGraphRefusesExclusiveMeterWithoutOwnerDispatch(t *testing.T) {
	s := steerGraphTestConfig()
	g := steerGraphTestManifest(t, s.Hash.Key)
	g.Modules = append(g.Modules, bess.GraphModule{
		Name: "mt_ul", Class: "Meter",
		Arg: testArg(t, `{"worker_exclusive":true}`),
	})
	err := ValidateSteerGraph(g, s)
	if err == nil || !strings.Contains(err.Error(), "has no UpfOwnerDispatch module") {
		t.Fatalf("ValidateSteerGraph = %v, want the missing owner dispatch refusal", err)
	}
}

func TestValidateSteerGraphChecksOwnerDispatchMapping(t *testing.T) {
	s := steerGraphTestConfig()
	g := steerGraphTestManifest(t, s.Hash.Key)
	g.Modules = append(g.Modules, bess.GraphModule{
		Name: "own_ul", Class: "UpfOwnerDispatch",
		Arg: testArg(t, `{"owner_attr":"steer_owner","worker_of":[1,0]}`),
	})
	err := ValidateSteerGraph(g, s)
	if err == nil || !strings.Contains(err.Error(), "worker_of[0] = worker 1") {
		t.Fatalf("ValidateSteerGraph = %v, want the owner table mismatch", err)
	}
}

func steerGraphWithExclusiveOwner(t *testing.T) (bess.Graph, *Steer) {
	t.Helper()
	s := steerGraphTestConfig()
	g := steerGraphTestManifest(t, s.Hash.Key)
	wid := func(v int32) *int32 { return &v }
	g.Modules = append(g.Modules,
		bess.GraphModule{Name: "pdr_ul", Class: "WildcardMatch",
			Arg: testArg(t, `{"result_fields":[{"attr_name":"steer_owner","value_offset":24,"num_bytes":4}]}`)},
		bess.GraphModule{Name: "mt_ul", Class: "Meter",
			Arg: testArg(t, `{"worker_exclusive":true}`)},
		bess.GraphModule{Name: "own_ul", Class: "UpfOwnerDispatch",
			Arg: testArg(t, `{"owner_attr":"steer_owner","worker_of":[0,1]}`)},
		bess.GraphModule{Name: "q0", Class: "Queue"},
		bess.GraphModule{Name: "q1", Class: "Queue"},
		bess.GraphModule{Name: "h0", Class: "Queue"},
		bess.GraphModule{Name: "h1", Class: "Queue"},
	)
	g.Tasks = append(g.Tasks,
		bess.GraphTask{Module: "q0", WID: wid(0)},
		bess.GraphTask{Module: "q1", WID: wid(1)},
		bess.GraphTask{Module: "h0", WID: wid(0)},
		bess.GraphTask{Module: "h1", WID: wid(1)},
	)
	g.Connections = append(g.Connections,
		bess.GraphConnection{Upstream: "pdr_ul", Downstream: "own_ul"},
		bess.GraphConnection{Upstream: "own_ul", Downstream: "mt_ul"},
		bess.GraphConnection{Upstream: "own_ul", Downstream: "q0", OGate: 1},
		bess.GraphConnection{Upstream: "own_ul", Downstream: "q1", OGate: 2},
		bess.GraphConnection{Upstream: "own_ul", Downstream: "h0", OGate: 65},
		bess.GraphConnection{Upstream: "own_ul", Downstream: "h1", OGate: 66},
		bess.GraphConnection{Upstream: "q0", Downstream: "own_ul", IGate: 1},
		bess.GraphConnection{Upstream: "q1", Downstream: "own_ul", IGate: 1},
		bess.GraphConnection{Upstream: "h0", Downstream: "own_ul", IGate: 1},
		bess.GraphConnection{Upstream: "h1", Downstream: "own_ul", IGate: 1},
	)
	return g, s
}

func TestValidateSteerGraphAcceptsWiredOwnerDispatch(t *testing.T) {
	g, s := steerGraphWithExclusiveOwner(t)
	if err := ValidateSteerGraph(g, s); err != nil {
		t.Fatalf("ValidateSteerGraph: %v", err)
	}
}

func TestValidateSteerGraphRefusesMeterBypasses(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		edit func(*bess.Graph)
	}{
		{
			name: "pdr bypasses owner dispatch",
			want: "want UpfOwnerDispatch",
			edit: func(g *bess.Graph) {
				g.Connections = []bess.GraphConnection{
					{Upstream: "pdr_ul", Downstream: "mt_ul"},
					{Upstream: "own_ul", Downstream: "mt_ul"},
					{Upstream: "own_ul", Downstream: "q0", OGate: 1},
					{Upstream: "own_ul", Downstream: "q1", OGate: 2},
					{Upstream: "own_ul", Downstream: "h0", OGate: 65},
					{Upstream: "own_ul", Downstream: "h1", OGate: 66},
					{Upstream: "q0", Downstream: "own_ul", IGate: 1},
					{Upstream: "q1", Downstream: "own_ul", IGate: 1},
					{Upstream: "h0", Downstream: "own_ul", IGate: 1},
					{Upstream: "h1", Downstream: "own_ul", IGate: 1},
				}
			},
		},
		{
			name: "extra meter input",
			want: "has input from pdr_ul",
			edit: func(g *bess.Graph) {
				g.Connections = append(g.Connections, bess.GraphConnection{Upstream: "pdr_ul", Downstream: "mt_ul", OGate: 1})
			},
		},
		{
			name: "extra queue input",
			want: "has input from pdr_ul",
			edit: func(g *bess.Graph) {
				g.Connections = append(g.Connections, bess.GraphConnection{Upstream: "pdr_ul", Downstream: "q0", OGate: 1})
			},
		},
		{
			name: "missing handoff gate",
			want: "has no handoff gate 2",
			edit: func(g *bess.Graph) {
				g.Connections = slices.DeleteFunc(g.Connections, func(c bess.GraphConnection) bool {
					return c.Upstream == "own_ul" && c.Downstream == "q1"
				})
			},
		},
		{
			name: "wrong queue worker",
			want: "runs on worker 0; want worker 1",
			edit: func(g *bess.Graph) {
				for i := range g.Tasks {
					if g.Tasks[i].Module == "q1" && g.Tasks[i].WID != nil {
						g.Tasks[i].WID = steerPtrInt32(0)
					}
				}
			},
		},
		{
			name: "queue leads elsewhere",
			want: "leads to",
			edit: func(g *bess.Graph) {
				for i := range g.Connections {
					if g.Connections[i].Upstream == "q1" && g.Connections[i].Downstream == "own_ul" {
						g.Connections[i].Downstream = "mt_ul"
						g.Connections[i].IGate = 0
					}
				}
			},
		},
		{
			name: "missing local hold gate",
			want: "has no local hold gate 66",
			edit: func(g *bess.Graph) {
				g.Connections = slices.DeleteFunc(g.Connections, func(c bess.GraphConnection) bool {
					return c.Upstream == "own_ul" && c.Downstream == "h1"
				})
			},
		},
		{
			name: "queue enters owner gate zero",
			want: "want own_ul igate 1",
			edit: func(g *bess.Graph) {
				for i := range g.Connections {
					if g.Connections[i].Upstream == "h1" {
						g.Connections[i].IGate = 0
					}
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, s := steerGraphWithExclusiveOwner(t)
			tc.edit(&g)
			err := ValidateSteerGraph(g, s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateSteerGraph = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func steerPtrInt32(v int32) *int32 { return &v }
