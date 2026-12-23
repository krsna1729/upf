// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/hex"
	"fmt"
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

func steerPtrInt32(v int32) *int32 { return &v }
