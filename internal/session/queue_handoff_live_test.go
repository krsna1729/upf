// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/bess"
)

// TestLiveDatapathHasNoQueueHandoffs runs at the end of ci/multiworker.sh's
// packet lane. The appliance and session-major targets have no datapath Queue
// other than the fixture output Queues. The graph also keeps its per-worker
// End Marker relay Queues; each relay Queue must be fed only by its
// same-numbered worker. An unexpected Queue, including an owner-handoff Queue
// on a path that has no owner dispatch, fails the test.
func TestLiveDatapathHasNoQueueHandoffs(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" || os.Getenv("UPF_LANE") != "multiworker" {
		t.Skip("set UPF_BESS_TARGET and UPF_LANE=multiworker (ci/multiworker.sh does)")
	}
	fixture := os.Getenv("UPF_TARGET")
	allowed := map[string]bool{"q_n6": true, "q_n3": true}
	switch fixture {
	case "graph":
		allowed["em_relay_0"] = true
		allowed["em_relay_1"] = true
	case "appliance", "session-major":
	default:
		t.Fatalf("UPF_TARGET is %q, want graph, appliance or session-major", fixture)
	}

	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatalf("dialing %s: %v", target, err)
	}
	defer client.Close()
	samples, err := client.SDK().Metrics(ctx)
	if err != nil {
		t.Fatalf("reading metrics: %v", err)
	}
	seen := make(map[string]map[string]float64)
	for _, s := range samples {
		labels := s.GetLabels()
		if s.GetName() != "bess_module_observations_total" ||
			labels["observation"] != "handoff_packets" || s.GetValue() == 0 {
			continue
		}
		module, worker := labels["module"], labels["worker"]
		if !allowed[module] {
			t.Errorf("unexpected Queue handoff: module=%s worker=%s packets=%.0f; only fixture output queues may enqueue packets",
				module, worker, s.GetValue())
			continue
		}
		if worker == "" {
			t.Errorf("Queue %s handoff_packets has no worker label", module)
			worker = "?"
		}
		if strings.HasPrefix(module, "em_relay_") && module != "em_relay_"+worker {
			t.Errorf("End Marker relay Queue %s is fed by worker %s; each relay Queue must stay on its own worker", module, worker)
		}
		if seen[module] == nil {
			seen[module] = make(map[string]float64)
		}
		seen[module][worker] += s.GetValue()
	}
	for _, module := range []string{"q_n6", "q_n3"} {
		var total float64
		for _, value := range seen[module] {
			total += value
		}
		if total == 0 {
			t.Errorf("fixture output Queue %s recorded no handoff packets; the lane did not carry packets through it", module)
		}
	}
	var parts []string
	for module, workers := range seen {
		var workerParts []string
		for worker, value := range workers {
			workerParts = append(workerParts, fmt.Sprintf("worker%s=%.0f", worker, value))
		}
		sort.Strings(workerParts)
		parts = append(parts, fmt.Sprintf("%s[%s]", module, strings.Join(workerParts, ",")))
	}
	sort.Strings(parts)
	t.Logf("%s multiworker Queue handoff packets (fixture output queues only): %s", fixture, strings.Join(parts, " "))
}
