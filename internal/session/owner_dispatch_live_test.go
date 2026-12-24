// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/krsna1729/upf/internal/bess"
)

// TestLiveOwnerDispatch drives UpfOwnerDispatch on two workers. ci/graph-bindings.sh
// applies a Source graph whose src0 sets owner 0 on worker 0, src1 sets owner 1
// on worker 1, and srcm sets owner 0 on worker 1. It arms the debug pause hook
// on worker 0, moves owner 0 to worker 1 with a held index, checks the grace
// period cannot complete while worker 0 is paused, holds q1 and h1 during the
// move, then drains the handoff queue before the local hold queue and clears
// the held index.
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
	queueStatus := func(module string) (count, enqueued, dequeued uint64) {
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
		return response.ProtoReflect().Get(fields.ByName("count")).Uint(),
			response.ProtoReflect().Get(fields.ByName("enqueued")).Uint(),
			response.ProtoReflect().Get(fields.ByName("dequeued")).Uint()
	}
	boolField := func(m proto.Message, name string) bool {
		t.Helper()
		fields := m.ProtoReflect().Descriptor().Fields()
		return m.ProtoReflect().Get(fields.ByName(protoreflect.Name(name))).Bool()
	}
	setHold := func(module string, hold bool) {
		t.Helper()
		if err := client.Apply(ctx, bess.Change{
			Resource: module + "/hold",
			Value: bess.Fields(struct {
				Hold bool `json:"hold"`
			}{Hold: hold}),
		}); err != nil {
			t.Fatalf("setting %s/hold=%v: %v", module, hold, err)
		}
	}
	setOwners := func(workerOf, held []uint32) {
		t.Helper()
		if err := client.Apply(ctx, bess.Change{
			Resource: "own/settings",
			Value: bess.Fields(struct {
				WorkerOf []uint32 `json:"worker_of"`
				Held     []uint32 `json:"held"`
			}{WorkerOf: workerOf, Held: held}),
		}); err != nil {
			t.Fatalf("setting owner workers %v held %v: %v", workerOf, held, err)
		}
	}
	debugPause := func(op string, worker, owner uint32) (hit, released bool) {
		t.Helper()
		arg, err := client.Message("upf.pb.UpfOwnerDispatchCommandDebugPauseArg", map[string]any{
			"op": op, "worker": worker, "owner_index": owner,
		})
		if err != nil {
			t.Fatalf("building debug_pause %s argument: %v", op, err)
		}
		result, err := sdk.InvokeAction(ctx, "own", "debug_pause", arg)
		if err != nil {
			t.Fatalf("debug_pause %s: %v", op, err)
		}
		response, err := client.Message("upf.pb.UpfOwnerDispatchCommandDebugPauseResponse", nil)
		if err != nil {
			t.Fatalf("building debug_pause answer: %v", err)
		}
		if err := result.UnmarshalTo(response); err != nil {
			t.Fatalf("debug_pause %s answered %s: %v", op, result.GetTypeUrl(), err)
		}
		return boolField(response, "hit"), boolField(response, "released")
	}
	graceAction := func(action string) bool {
		t.Helper()
		arg, err := client.Message("upf.pb.UpfOwnerDispatchCommandGraceArg", nil)
		if err != nil {
			t.Fatalf("building %s argument: %v", action, err)
		}
		result, err := sdk.InvokeAction(ctx, "own", action, arg)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		response, err := client.Message("upf.pb.UpfOwnerDispatchCommandGraceResponse", nil)
		if err != nil {
			t.Fatalf("building %s answer: %v", action, err)
		}
		if err := result.UnmarshalTo(response); err != nil {
			t.Fatalf("%s answered %s: %v", action, result.GetTypeUrl(), err)
		}
		return boolField(response, "complete")
	}

	// Both owners start on their own worker. srcm (owner 0 on worker 1) must
	// cross q0; q1 and h1 stay empty.
	waitUntil(t, func() bool {
		_, q0e, q0d := queueStatus("q0")
		return gate("src0", "0") > 0 && gate("src1", "0") > 0 && gate("own", "0") > 0 &&
			q0e > 0 && q0d > 0
	}, func() string {
		return "the initial owner dispatch traffic did not reach the local and handoff paths"
	})
	for _, workers := range [][]uint32{{0}, {0, 1, 0}} {
		if err := client.Apply(ctx, bess.Change{
			Resource: "own/settings",
			Value: bess.Fields(struct {
				WorkerOf []uint32 `json:"worker_of"`
				Held     []uint32 `json:"held"`
			}{WorkerOf: workers, Held: []uint32{}}),
		}); err == nil {
			t.Fatalf("setting worker_of with %d entries was accepted", len(workers))
		}
	}
	if _, q1e, _ := queueStatus("q1"); q1e != 0 {
		t.Fatalf("initial owner0 traffic unexpectedly entered q1: enqueued=%d", q1e)
	}
	if _, h1e, _ := queueStatus("h1"); h1e != 0 {
		t.Fatalf("initial owner0 traffic unexpectedly entered h1: enqueued=%d", h1e)
	}

	// The target worker's Queues hold both handoff and local packets. Wait one
	// grace period after setting hold so no Queue task is still past its hold
	// check when the owner flips.
	setHold("q1", true)
	setHold("h1", true)
	graceAction("start_grace")
	waitUntil(t, func() bool {
		return graceAction("get_grace")
	}, func() string {
		return "the hold grace period did not complete"
	})

	// Pause worker 0 after it reads the old owner table and before it leaves
	// UpfOwnerDispatch. The RCU grace period for the move cannot complete while
	// this worker is held in the packet path.
	debugPause("arm", 0, 0)
	waitUntil(t, func() bool {
		hit, _ := debugPause("status", 0, 0)
		return hit
	}, func() string {
		return "debug_pause did not hit a worker0 owner0 packet"
	})
	setOwners([]uint32{1, 1}, []uint32{0})

	if graceAction("get_grace") {
		t.Fatal("the move grace period completed while worker 0 was paused in the packet path")
	}
	waitUntil(t, func() bool {
		_, h1e, del := queueStatus("h1")
		return h1e > 0 && del == 0
	}, func() string {
		return "worker 1's local hold queue did not buffer owner0 packets"
	})
	if _, q1e, q1d := queueStatus("q1"); q1e != 0 || q1d != 0 {
		t.Fatalf("q1 released before the paused worker resumed: enqueued=%d dequeued=%d", q1e, q1d)
	}

	// Resume worker 0. Its in-flight batch still uses the old owner table and
	// leaves gate 0; later local packets hand off to q1, which is held.
	debugPause("release", 0, 0)
	waitUntil(t, func() bool {
		_, q1e, q1d := queueStatus("q1")
		_, h1e, h1d := queueStatus("h1")
		return q1e > 0 && q1d == 0 && h1e > 0 && h1d == 0
	}, func() string {
		return "held q1/h1 did not buffer owner0 traffic after worker 0 resumed"
	})
	if !graceAction("get_grace") {
		t.Fatal("the move grace period did not complete after worker 0 became quiescent")
	}

	// Drain handoffs before locals, then clear held so local owner0 traffic
	// goes directly to gate 0 again.
	setHold("q1", false)
	waitUntil(t, func() bool {
		count, enq, deq := queueStatus("q1")
		return count == 0 && enq > 0 && deq == enq
	}, func() string {
		return "q1 did not drain its handoff packets"
	})
	setHold("h1", false)
	waitUntil(t, func() bool {
		count, enq, deq := queueStatus("h1")
		return count == 0 && enq > 0 && deq == enq
	}, func() string {
		return "h1 did not drain its local hold packets"
	})
	setOwners([]uint32{1, 1}, []uint32{})
	waitUntil(t, func() bool {
		return graceAction("get_grace")
	}, func() string {
		return "clearing held did not leave the move grace period complete"
	})
	// The clear-write grace guarantees no worker still reads the held={0}
	// table, so h1 can receive no more enqueues; post-clear traffic must grow
	// the handoff queue and local gate instead.
	_, q1Before, _ := queueStatus("q1")
	_, h1Before, _ := queueStatus("h1")
	ownBefore := gate("own", "0")
	waitUntil(t, func() bool {
		_, q1e, _ := queueStatus("q1")
		_, h1e, _ := queueStatus("h1")
		return q1e > q1Before && h1e == h1Before && gate("own", "0") > ownBefore
	}, func() string {
		return "owner0 did not continue on q1 after the live move"
	})
}

// TestLiveOwnerDispatchNoHold is the negative half of the live move lane. It
// pauses worker 0 inside UpfOwnerDispatch, flips owner 0 to worker 1 with
// held index 0 but without holding h1, and waits for the debug assertion to
// abort the daemon. Worker 0 cannot report a quiescent state while paused, so
// the move grace period stays incomplete and h1's packet reaches the new owner
// before that grace period.
func TestLiveOwnerDispatchNoHold(t *testing.T) {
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

	boolField := func(m proto.Message, name string) bool {
		t.Helper()
		fields := m.ProtoReflect().Descriptor().Fields()
		return m.ProtoReflect().Get(fields.ByName(protoreflect.Name(name))).Bool()
	}
	debugPause := func(op string, worker, owner uint32) (hit, released bool) {
		t.Helper()
		arg, err := client.Message("upf.pb.UpfOwnerDispatchCommandDebugPauseArg", map[string]any{
			"op": op, "worker": worker, "owner_index": owner,
		})
		if err != nil {
			t.Fatalf("building debug_pause %s argument: %v", op, err)
		}
		result, err := sdk.InvokeAction(ctx, "own", "debug_pause", arg)
		if err != nil {
			t.Fatalf("debug_pause %s: %v", op, err)
		}
		response, err := client.Message("upf.pb.UpfOwnerDispatchCommandDebugPauseResponse", nil)
		if err != nil {
			t.Fatalf("building debug_pause answer: %v", err)
		}
		if err := result.UnmarshalTo(response); err != nil {
			t.Fatalf("debug_pause %s answered %s: %v", op, result.GetTypeUrl(), err)
		}
		return boolField(response, "hit"), boolField(response, "released")
	}

	debugPause("arm", 0, 0)
	waitUntil(t, func() bool {
		hit, _ := debugPause("status", 0, 0)
		return hit
	}, func() string {
		return "debug_pause did not hit a worker0 owner0 packet"
	})

	// The flip names owner 0 held, but neither h1 nor q1 is held. The move
	// must therefore reach a new worker before its grace period completes.
	// The apply itself can lose its connection if the assertion fires before
	// the answer; the poll below proves the daemon is gone either way.
	_ = client.Apply(ctx, bess.Change{
		Resource: "own/settings",
		Value: bess.Fields(struct {
			WorkerOf []uint32 `json:"worker_of"`
			Held     []uint32 `json:"held"`
		}{WorkerOf: []uint32{1, 1}, Held: []uint32{0}}),
	})
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sdk.Metrics(ctx); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the no-hold move did not abort the daemon")
}
