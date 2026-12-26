// SPDX-License-Identifier: BSD-3-Clause

package bess

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestTransactionStreamCancellationUnderLoad needs the idle stage fixture
// (ci/idle-stages.yaml, the same ExactMatch shape as bessbench -stages 1
// -stage-graph-only). It checks that callers cancelled while healthy work is
// in flight return promptly, do not cancel healthy siblings, and leave the
// admission slots free. ci/cancel-under-load.sh runs it against that fixture
// with UPF_REQUIRE_IDLE_STAGE set, so a missing fixture fails instead of
// skipping; without UPF_BESS_TARGET it skips with the other live client tests.
func TestTransactionStreamCancellationUnderLoad(t *testing.T) {
	c := liveClient(t)
	const resource = "stage0/rules"
	if _, err := c.Resource(resource); err != nil {
		if os.Getenv("UPF_REQUIRE_IDLE_STAGE") != "" {
			t.Fatalf("needs the idle stage fixture: %v", err)
		}
		t.Skip("needs the idle stage fixture: ci/idle-stages.yaml")
	}
	type ruleKey struct {
		Fields [][]byte `json:"fields"`
	}
	type ruleValue struct {
		Gate uint64 `json:"gate"`
	}
	key := func(i int) Payload {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], 0x0e000000+uint32(i))
		return Fields(ruleKey{Fields: [][]byte{raw[:]}})
	}
	change := func(i int, gate uint64) Change {
		return Change{Resource: resource, Key: key(i), Value: Fields(ruleValue{Gate: gate})}
	}
	const healthyWorkers, healthyIterations = 48, 200
	const cancelWorkers, cancelIterations = 16, 80
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ready, work := sync.WaitGroup{}, sync.WaitGroup{}
	start := make(chan struct{})
	ready.Add(healthyWorkers + cancelWorkers)
	var healthyOK, cancelRuns atomic.Int64
	var errMu sync.Mutex
	var healthyErr error
	var waits []time.Duration
	kinds := map[string]int{}
	recordErr := func(err error) {
		errMu.Lock()
		if healthyErr == nil {
			healthyErr = err
		}
		errMu.Unlock()
	}
	for i := range healthyWorkers {
		work.Add(1)
		go func(id int) {
			defer work.Done()
			ready.Done()
			<-start
			for n := range healthyIterations {
				callCtx, stop := context.WithTimeout(ctx, 5*time.Second)
				err := c.Apply(callCtx, change(id, uint64(1+n%2)))
				stop()
				if err != nil {
					recordErr(fmt.Errorf("healthy caller %d transaction %d: %w", id, n, err))
					return
				}
				healthyOK.Add(1)
			}
		}(i)
	}
	for i := range cancelWorkers {
		work.Add(1)
		go func(id int) {
			defer work.Done()
			ready.Done()
			<-start
			for n := range cancelIterations {
				callCtx, stop := context.WithCancel(ctx)
				done := make(chan error, 1)
				started := make(chan struct{})
				go func(target int) {
					close(started)
					done <- c.Apply(callCtx, change(target, uint64(1+n%2)))
				}((id*3 + n) % healthyWorkers)
				<-started
				// Hit both the admission wait and an admitted caller.
				time.Sleep(time.Duration(50*(1+n%8)) * time.Microsecond)
				cancelled := time.Now()
				stop()
				select {
				case err := <-done:
					wait := time.Since(cancelled)
					if wait > time.Second {
						recordErr(fmt.Errorf("cancelled caller %d transaction %d returned after %s", id, n, wait))
						return
					}
					kind := cancellationKind(err)
					if kind != "canceled" && kind != "canceled-unknown" &&
						kind != "applied-before-cancel" && kind != "deadline" &&
						kind != "deadline-unknown" {
						recordErr(fmt.Errorf("cancelled caller %d transaction %d: %v (%s)",
							id, n, err, kind))
						return
					}
					errMu.Lock()
					waits = append(waits, wait)
					kinds[kind]++
					errMu.Unlock()
					cancelRuns.Add(1)
				case <-time.After(5 * time.Second):
					recordErr(fmt.Errorf("cancelled caller %d transaction %d did not return", id, n))
					return
				}
			}
		}(i)
	}
	ready.Wait()
	started := time.Now()
	close(start)
	work.Wait()
	elapsed := time.Since(started)
	if healthyErr != nil {
		t.Fatal(healthyErr)
	}
	if got, want := healthyOK.Load(), int64(healthyWorkers*healthyIterations); got != want {
		t.Fatalf("healthy transactions=%d, want %d", got, want)
	}
	if got, want := cancelRuns.Load(), int64(cancelWorkers*cancelIterations); got != want {
		t.Fatalf("cancelled requests=%d, want %d", got, want)
	}
	if len(c.inFlight) != 0 {
		t.Fatalf("admission slots left occupied: %d", len(c.inFlight))
	}
	checkCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	err := c.Apply(checkCtx, change(0, 1))
	stop()
	if err != nil {
		t.Fatalf("transaction after cancellation storm: %v", err)
	}
	for i := range healthyWorkers {
		cleanupCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		err := c.Apply(cleanupCtx, Change{Resource: resource, Key: key(i)})
		stop()
		if err != nil {
			t.Fatalf("cleanup rule %d: %v", i, err)
		}
	}
	sort.Slice(waits, func(i, j int) bool { return waits[i] < waits[j] })
	quantile := func(p float64) time.Duration {
		return waits[int(float64(len(waits)-1)*p)]
	}
	t.Logf("cancel-under-load: healthy=%d cancels=%d elapsed=%s rate=%.0f/s kinds=%v cancel-return-p50=%s p99=%s max=%s",
		healthyOK.Load(), cancelRuns.Load(), elapsed.Round(time.Millisecond),
		float64(healthyOK.Load())/elapsed.Seconds(), kinds,
		quantile(.5).Round(time.Microsecond), quantile(.99).Round(time.Microsecond),
		waits[len(waits)-1].Round(time.Microsecond))
}

func cancellationKind(err error) string {
	if err == nil {
		return "applied-before-cancel"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	if status.Code(err) == codes.Canceled {
		return "canceled"
	}
	if status.Code(err) == codes.DeadlineExceeded {
		return "deadline"
	}
	var transport *TransportError
	if errors.As(err, &transport) {
		switch transport.Code {
		case codes.Canceled:
			return "canceled-unknown"
		case codes.DeadlineExceeded:
			return "deadline-unknown"
		}
		return "transport"
	}
	return fmt.Sprintf("%T: %v", err, err)
}
