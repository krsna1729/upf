// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/krsna1729/upf/internal/scaletest"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// countedEstablishment is the session n4bench establishes at scale
// (docs/design.md, "upfd's own memory"): establishment's two PDRs, two FARs
// and QER, and a volume-quota URR on the uplink PDR.
func countedEstablishment(cpSEID uint64, ueIP string) *message.SessionEstablishmentRequest {
	req := establishment(cpSEID, ueIP)
	children, err := req.CreatePDR[0].CreatePDR()
	if err != nil {
		panic(err)
	}
	req.CreatePDR[0] = ie.NewCreatePDR(append(children, ie.NewURRID(7))...)
	req.CreateURR = []*ie.IE{ie.NewCreateURR(ie.NewURRID(7), ie.NewMeasurementMethod(0, 1, 0),
		ie.NewReportingTriggers(0, 1), ie.NewVolumeQuota(1, 1<<50, 0, 0))}
	return req
}

// TestASessionHoldsAtMostItsBytes: the heap a session leaves in use is what
// bounds the sessions a pod holds (cmd/upfd's admission refuses past a share
// of the limit), so it is pinned here, per session, over enough sessions that
// the compiler's own maps are amortised.
func TestASessionHoldsAtMostItsBytes(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("heap measurement: the race detector's shadow inflates retained bytes")
	}
	const n = 20000
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var c *Compiler
	per := scaletest.HeapPerItem(t, n, func(n int) {
		c = New(testConfig(), &discardApplier{}, quietLogger())
		for i := range n {
			ue := fmt.Sprintf("10.%d.%d.%d", 1+i>>16, i>>8&0xff, i&0xff)
			if got := cause(t, c.Establish(countedEstablishment(uint64(0x10000+i), ue))); got != ie.CauseRequestAccepted {
				t.Fatalf("establishment %d answered cause %d", i, got)
			}
		}
	})
	runtime.ReadMemStats(&after)
	live := float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / n
	t.Logf("%.1f B of live objects per session", live)
	// 2,550 B before the session-memory series (perf/upfd-session-memory):
	// rare fields behind pointers, interned shared provisioning, walked
	// caches. 1,511 B after it; 1,403 B with pointer-free records
	// (store.go); 1,395 B with rule identities as store blobs; 1,369 B
	// with F-TEID owners in a flat index; 1,319 B with the session sets as
	// bitsets over slots; 1,195 B with the records in segmented slabs
	// (slab.go); 1,225 B with packet rates (#109, #124); 1,242 B once the
	// write lock pushed the Session into the next size class (#133), 1,226 B
	// with it packed back (TestASessionFitsItsSizeClass).
	if live > 1255 {
		t.Errorf("a session retains %.0f B of live objects, want at most 1255", live)
	}
	// Before the layout changes: 4,543-4,665 B. After rule maps, PDR
	// derived fields, pending state and URR padding: 3,050-3,224 B. After
	// the session-memory series: 2,022-2,109 B. Pointer-free records:
	// 1,739 B. Rule identities as store blobs: 1,660 B. F-TEID owners in a
	// flat index: 1,631 B. Session sets as bitsets: 1,567 B. Records in
	// slabs: 1,276 B. Packet rates: 1,302-1,316 B. The write lock's size
	// class: 1,327-1,351 B, over this bound on most runs.
	if per > 1340 {
		t.Errorf("a session holds %.0f B of heap, want at most 1340", per)
	}
	runtime.KeepAlive(c)
}

// TestASessionFitsItsSizeClass: a Session is one allocation per session, so
// a byte that pushes it past a malloc size class costs every session the
// whole step to the next class -- 152 B rounds to 160 -- and the heap bound
// above sees that only through run-to-run noise.
func TestASessionFitsItsSizeClass(t *testing.T) {
	if got := unsafe.Sizeof(Session{}); got > 144 {
		t.Errorf("a Session is %d B, want at most 144 (the size class; reorder its fields by alignment)", got)
	}
}

// footprint is what build leaves live, per item, after a GC: heap bytes in
// live objects, heap bytes the collector must scan for pointers
// (/gc/scan/heap:bytes) and heap objects (/gc/heap/objects:objects).
type footprint struct{ live, scan, objects float64 }

func measureFootprint(n int, build func()) footprint {
	samples := []metrics.Sample{{Name: "/gc/scan/heap:bytes"}, {Name: "/gc/heap/objects:objects"}}
	read := func() (uint64, uint64, uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		metrics.Read(samples)
		return m.HeapAlloc, samples[0].Value.Uint64(), samples[1].Value.Uint64()
	}
	defer debug.SetGCPercent(debug.SetGCPercent(100))
	read() // a process's first reading leaves objects of its own (32 on Go 1.27)
	a0, s0, o0 := read()
	build()
	a1, s1, o1 := read()
	per := func(a, b uint64) float64 { return float64(int64(b)-int64(a)) / float64(n) }
	return footprint{live: per(a0, a1), scan: per(s0, s1), objects: per(o0, o1)}
}

// establishCounted establishes n counted sessions on c and returns their SEIDs.
func establishCounted(t *testing.T, c *Compiler, n int) []uint64 {
	seids := make([]uint64, 0, n)
	for i := range n {
		ue := fmt.Sprintf("10.%d.%d.%d", 1+i>>16, i>>8&0xff, i&0xff)
		resp, ok := c.Establish(countedEstablishment(uint64(0x10000+i), ue)).(*message.SessionEstablishmentResponse)
		if !ok || cause(t, resp) != ie.CauseRequestAccepted {
			t.Fatalf("establishment %d was not accepted", i)
		}
		seids = append(seids, upFSEID(t, resp))
	}
	return seids
}

// TestASessionIsFewObjectsTheCollectorBarelyScans: the collector's work is
// the bytes it scans and the objects it marks, so a million sessions cost what
// their pointer-holding objects cost. 894.5 B scanned and 17.03 objects per
// session before the records held handles instead of pointers (store.go);
// 566.7 B and 14.03 after; 431.3 B and 11.03 once rule identities and their
// owners left Go strings and maps for store blobs and a noscan index; 339.5 B
// once the F-TEID owners did too; 163.6 B and 2.03 once the records went into
// noscan slabs (slab.go), leaving the Session and its noscan record index;
// 94.1 B once the Session's pointers came first and byCP stopped holding a
// second pointer to it.
//
// The collector's scan accounting depends on the CPU. Where the AVX-512 set
// Go's span scanner wants is present (internal/runtime/gc/scan:
// HasFastScanSpanPacked), a dense span counts every marked object whole
// (mgcmark_greenteagc.go scanSpan), so the same heap reads 168-184 B per
// session on such runners (Intel Xeon 8370C, 8573C and 6975P-C, AMD EPYC
// 9V45) and 94 B on ones without it (AMD EPYC 7763, 9V74). The bound is on
// the pointer prefix the per-object scanner reads, so the measurement runs
// in a child process with that scanner forced (GODEBUG cpu.avx512vl=off is
// read at process start, so it cannot be set here). A GOAMD64=v4 build has
// no such option: AVX-512 is its baseline, and this test would read the
// dense figure there.
func TestASessionIsFewObjectsTheCollectorBarelyScans(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("collector scan measurement: the race detector's shadow changes the heap")
	}
	if os.Getenv(perObjectScanEnv) == "" {
		godebug := "cpu.avx512vl=off"
		if v := os.Getenv("GODEBUG"); v != "" {
			godebug = v + "," + godebug
		}
		args := []string{"-test.run=^" + t.Name() + "$", "-test.v", "-test.count=1"}
		if d, ok := t.Deadline(); ok {
			// The child times itself out with the parent rather than outlive it.
			args = append(args, "-test.timeout="+time.Until(d).String())
		}
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), perObjectScanEnv+"=1", "GODEBUG="+godebug)
		out, err := cmd.CombinedOutput()
		t.Logf("child (GODEBUG=%s):\n%s", godebug, out)
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("the child measurement failed: %v", err)
		}
		return
	}
	const n = 20000
	var c *Compiler
	f := measureFootprint(n, func() {
		c = New(testConfig(), &discardApplier{}, quietLogger())
		establishCounted(t, c, n)
	})
	t.Logf("live %.1f B, scanned %.1f B, %.2f objects per session", f.live, f.scan, f.objects)
	if f.scan > 99 {
		t.Errorf("the collector scans %.0f B per session, want at most 99", f.scan)
	}
	if f.objects > 2.15 {
		t.Errorf("a session is %.2f heap objects, want at most 2.15", f.objects)
	}
	runtime.KeepAlive(c)
}

// perObjectScanEnv marks the child process TestASessionIsFewObjectsTheCollectorBarelyScans
// measures in.
const perObjectScanEnv = "UPF_TEST_PER_OBJECT_SCAN"

// TestDeletedSessionsGiveTheStoreBack: deleting every session returns every
// table entry and blob it held, and establishing them again costs what it
// cost the first time -- the tables reuse what was freed rather than grow.
func TestDeletedSessionsGiveTheStoreBack(t *testing.T) {
	const n = 5000
	c := New(testConfig(), &discardApplier{}, quietLogger())
	live := func() [7]int {
		c.mu.Lock()
		defer c.mu.Unlock()
		st := &c.st
		return [7]int{st.exts.live, st.farExts.live, st.policies.live, st.limits.live, st.ends.live, st.sdfs.live, st.blobs.live}
	}
	segments := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p := c.st.blobs.segs.Load(); p != nil {
			return len(*p)
		}
		return 0
	}
	var first [7]int
	var firstSegs int
	for round := range 3 {
		seids := establishCounted(t, c, n)
		if round == 0 {
			first, firstSegs = live(), segments()
		} else if got := live(); got != first || segments() != firstSegs {
			t.Errorf("round %d holds %v entries in %d segments, the first held %v in %d", round, got, segments(), first, firstSegs)
		}
		for i, seid := range seids {
			if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, uint32(i+2), 0))); got != ie.CauseRequestAccepted {
				t.Fatalf("deleting session %d answered cause %d", i, got)
			}
		}
		if got := live(); got != [7]int{} || c.st.claimed != 0 {
			t.Fatalf("round %d: deleted sessions left %v entries (ext, farExt, policy, limits, end, sdf, blob) and %d claims", round, got, c.st.claimed)
		}
	}
}

// TestTheSessionSetsAreBitsOverReusedSlots: the usage tick's sets hold a bit
// per session over dense slots, not a map entry per SEID (27 B each at 20,000
// entries, 38 B at a million, the two maps a counted session was in); a
// deleted session leaves every set and its slot is the next one taken, so
// re-establishing as many sessions grows nothing.
func TestTheSessionSetsAreBitsOverReusedSlots(t *testing.T) {
	const n = 5000
	c := New(testConfig(), &discardApplier{}, quietLogger())
	bytes := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		b := 8*cap(c.slots.seids) + 4*cap(c.slots.free)
		for _, set := range []*sessionSet{&c.measured, &c.buffering, &c.usage.pending, &c.usage.spare, &c.usage.enforce} {
			b += 8 * cap(set.words)
		}
		return b
	}
	var steady int
	for round := range 3 {
		seids := establishCounted(t, c, n)
		c.mu.Lock()
		measured, slots := c.measured.len(), len(c.slots.seids)
		c.mu.Unlock()
		if measured != n || slots != n+1 {
			t.Fatalf("round %d: %d measured sessions over %d slots, want %d over %d", round, measured, slots, n, n+1)
		}
		switch got := bytes(); round {
		case 0:
			if per := float64(got) / n; per > 24 {
				t.Errorf("the session sets cost %.1f B per session, want at most 24", per)
			}
		case 1:
			steady = got // the free list has held every slot once
		default:
			if got != steady {
				t.Errorf("round %d: the session sets hold %d B, round 1 held %d", round, got, steady)
			}
		}
		for i, seid := range seids {
			if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, uint32(i+2), 0))); got != ie.CauseRequestAccepted {
				t.Fatalf("deleting session %d answered cause %d", i, got)
			}
		}
		c.mu.Lock()
		left := c.measured.len() + c.buffering.len() + c.usage.pending.len() + c.usage.enforce.len()
		free := len(c.slots.free)
		c.mu.Unlock()
		if left != 0 || free != n {
			t.Fatalf("round %d: deleted sessions left %d set members and %d of %d slots free", round, left, free, n)
		}
	}
}
