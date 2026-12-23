// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"os"
	"testing"

	"github.com/krsna1729/upf/internal/bess"
)

// TestLiveOwnerDispatch drives UpfOwnerDispatch on two workers. ci/graph-bindings.sh
// applies a Source graph whose sources set steer_owner 0 and 1 on workers 0
// and 1. It moves owner 0 from worker 0 to worker 1 while workers are paused,
// then checks that owner 0 crosses q1 while owner 1 stays on its local gate 0.
func TestLiveOwnerDispatch(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/graph-bindings.sh does) to run against a live bessd")
	}
	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatalf("dialing %s: %v", target, err)
	}
	defer client.Close()
	sdk := client.SDK()
	defer func() { _ = sdk.ResumeWorkers(ctx) }()

	gate := func(module, gate string) float64 {
		t.Helper()
		samples, err := sdk.Metrics(ctx)
		if err != nil {
			t.Fatalf("reading metrics: %v", err)
		}
		for _, s := range samples {
			labels := s.GetLabels()
			if s.GetName() == "bess_gate_packets_total" && labels["module"] == module &&
				labels["direction"] == "out" && labels["gate"] == gate {
				return s.GetValue()
			}
		}
		return 0
	}
	queueStatus := func(module string) (enqueued, dequeued uint64) {
		t.Helper()
		arg, err := client.Message("bess.pb.QueueCommandGetStatusArg", nil)
		if err != nil {
			t.Fatalf("building %s get_status argument: %v", module, err)
		}
		result, err := sdk.InvokeAction(ctx, module, "get_status", arg)
		if err != nil {
			t.Fatalf("%s get_status: %v", module, err)
		}
		response, err := client.Message("bess.pb.QueueCommandGetStatusResponse", nil)
		if err != nil {
			t.Fatalf("building %s get_status answer: %v", module, err)
		}
		if err := result.UnmarshalTo(response); err != nil {
			t.Fatalf("%s get_status answered %s: %v", module, result.GetTypeUrl(), err)
		}
		fields := response.ProtoReflect().Descriptor().Fields()
		return response.ProtoReflect().Get(fields.ByName("enqueued")).Uint(),
			response.ProtoReflect().Get(fields.ByName("dequeued")).Uint()
	}

	// Both owners start on their own worker: every packet must leave gate 0
	// directly to the sink, with neither handoff Queue seeing an enqueue.
	waitUntil(t, func() bool {
		return gate("src0", "0") > 0 && gate("src1", "0") > 0 && gate("own", "0") > 0
	}, func() string {
		return "the two Sources did not reach the owner dispatch local gate"
	})
	if err := sdk.PauseWorkers(ctx); err != nil {
		t.Fatalf("pausing workers: %v", err)
	}
	owner0Before := gate("own", "0")
	if q0, dq0 := queueStatus("q0"); q0 != 0 || dq0 != 0 {
		t.Fatalf("owner0/worker0 local path enqueued q0: enqueued=%d dequeued=%d", q0, dq0)
	}
	if q1, dq1 := queueStatus("q1"); q1 != 0 || dq1 != 0 {
		t.Fatalf("owner1/worker1 local path enqueued q1: enqueued=%d dequeued=%d", q1, dq1)
	}
	if g := gate("own", "1"); g != 0 {
		t.Fatalf("local run emitted %v packets on handoff gate 1", g)
	}
	if g := gate("own", "2"); g != 0 {
		t.Fatalf("local run emitted %v packets on handoff gate 2", g)
	}

	// Move owner index 0 to worker 1 with workers paused and both handoff
	// queues empty. Worker 0's owner0 stream must cross gate 2 into q1; q0
	// must stay empty and worker 1's owner1 stream must remain local.
	if err := client.Apply(ctx, bess.Change{
		Resource: "own/settings",
		Value: bess.Fields(struct {
			WorkerOf []uint32 `json:"worker_of"`
		}{WorkerOf: []uint32{1, 1}}),
	}); err != nil {
		t.Fatalf("moving owner 0 to worker 1: %v", err)
	}
	if err := sdk.ResumeWorkers(ctx); err != nil {
		t.Fatalf("resuming workers after the move: %v", err)
	}
	waitUntil(t, func() bool {
		enqueued, dequeued := queueStatus("q1")
		return gate("own", "2") > 0 && enqueued > 0 && dequeued > 0
	}, func() string {
		return "owner0 did not hand off through q1 to the sink"
	})
	if err := sdk.PauseWorkers(ctx); err != nil {
		t.Fatalf("pausing workers after the move: %v", err)
	}
	if q0, iq0 := queueStatus("q0"); q0 != 0 || iq0 != 0 {
		t.Fatalf("owner0's handoff reached q0 instead of q1: enqueued=%d dequeued=%d", q0, iq0)
	}
	if gate("own", "0") <= owner0Before {
		t.Fatalf("owner1's local path stopped emitting on gate 0 after owner0 moved: before=%v after=%v",
			owner0Before, gate("own", "0"))
	}
	if q1, dq1 := queueStatus("q1"); q1 == 0 || dq1 == 0 {
		t.Fatalf("q1 did not carry owner0's handoff: enqueued=%d dequeued=%d", q1, dq1)
	}
}
