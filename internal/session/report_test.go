// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/scaletest"
)

func TestBatchAndSingleSessionEnforceTheSameQuotas(t *testing.T) {
	const (
		sessions = 8
		urrID    = 7
	)
	ctx := context.Background()
	// One clock for both ticks and for both compilers: a report's window is
	// the length between two readings, and the two paths have to read the same
	// numbers from the same instants.
	baseline, traffic := time.Unix(1_700_000_000, 0), time.Unix(1_700_000_000, 0).Add(time.Second)

	// Two compilers over the same scenario. bulk is ticked by EvaluateAll (the
	// reading under test); each is ticked by Evaluate per session, which is one
	// counter read per session -- the reading the tick used to make, and the
	// reports it must still decide.
	bulkRec, eachRec := &recorder{}, &recorder{}
	bulk, each := New(testConfig(), bulkRec, quietLogger()), New(testConfig(), eachRec, quietLogger())

	seids := make([]uint64, 0, sessions)
	for i := range sessions {
		cp := uint64(0x5010 + i)
		// Each session has its own complete F-TEID admission key and UE address.
		// The key includes endpoint, family, local address and TEID; different
		// sessions cannot claim the same full key.
		fteid, ue := uint32(0x2000+i), fmt.Sprintf("10.45.%d.%d", i/250, i%250+1)
		resp := bulk.Establish(urrSession(cp, fteid, ue, urrID, quotaURR(urrID, 100))).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("session %d: the measured session answered cause %d", i, got)
		}
		// A second, identical establishment for the per-session compiler: the
		// same sessions, the same ids (the local SEID is allocated in order),
		// and its own copy of the request.
		if got := cause(t, each.Establish(urrSession(cp, fteid, ue, urrID, quotaURR(urrID, 100)))); got != ie.CauseRequestAccepted {
			t.Fatalf("session %d: the measured session answered cause %d on the per-session compiler", i, got)
		}
		seids = append(seids, upFSEID(t, resp))
	}
	// EvaluateAll reports low SEID first; the per-session path below is walked
	// in the same order, so the two report lists are comparable element by
	// element.
	slices.Sort(seids)

	// Both establishments opened their windows at the host's clock; the two
	// compilers established at different instants, which the SMF never sees.
	// Pin their window starts to the test's baseline so the reports the two
	// paths decide carry the same base.
	for _, c := range []*Compiler{bulk, each} {
		c.mu.Lock()
		for _, seid := range seids {
			s := c.sessions[seid]
			u := s.URRs().at(urrID)
			if u == nil || !u.baselined {
				c.mu.Unlock()
				t.Fatalf("session %d has no baselined URR %d", seid, urrID)
			}
			u.reported = stampOf(baseline)
			c.scheduleUsage(s)
		}
		c.mu.Unlock()
	}

	// The tick at the shared window start reads the zero counters: nothing is
	// owed -- read once per counter module, for every session the tick then
	// judges in memory.
	if reports := bulk.EvaluateAll(ctx, baseline); len(reports) != 0 {
		t.Fatalf("the tick before traffic returned %d reports, want none", len(reports))
	}
	for _, seid := range seids {
		if reports, err := each.Evaluate(ctx, seid, baseline); err != nil || len(reports) != 0 {
			t.Fatalf("the baseline evaluation of session %d returned %d reports (%v), want none",
				seid, len(reports), err)
		}
	}

	// The traffic that spends every session's quota, as each counting module
	// holds it: one entry per rule its URRs measure. The fake answers the
	// module's bulk read from exactly this state.
	bulkRec.counts = map[string][]bess.RuleCount{testConfig().Up.Counters: measuredRules(t, bulk, seids)}
	eachRec.counts = map[string][]bess.RuleCount{testConfig().Up.Counters: measuredRules(t, each, seids)}

	// The eight enforcements land in one transaction, not one per session:
	// a tick's quota enforcement is a bounded batch (UG-R9).
	bulkRec.ops.Reset()
	bulkReports := bulk.EvaluateAll(ctx, traffic)

	var eachReports []Report
	for _, seid := range seids {
		reports, err := each.Evaluate(ctx, seid, traffic)
		if err != nil {
			t.Fatalf("evaluating session %d: %v", seid, err)
		}
		eachReports = append(eachReports, reports...)
	}

	if len(bulkReports) != sessions {
		t.Fatalf("the tick returned %d reports, want one per session (%d): %+v",
			len(bulkReports), sessions, bulkReports)
	}
	for _, r := range bulkReports {
		if r.Trigger != TriggerVolumeQuota || !r.Enforcing {
			t.Errorf("the tick's report for SEID %d is %v (enforcing %v), want the spent volume quota",
				r.SEID, r.Trigger, r.Enforcing)
		}
	}
	if !reflect.DeepEqual(bulkReports, eachReports) {
		t.Errorf("the tick's reports are not the per-session path's:\n tick: %+v\n each: %+v",
			bulkReports, eachReports)
	}
	scaletest.RPCsAtMost(t, &bulkRec.ops, "Apply", 1)
}

// urrSession is urrEstablishment with the session's own complete F-TEID key
// and UE address. The report-tick scenario covers many sessions; each key is
// exact, and the helper also builds the URR, PDR and FAR.
func urrSession(cpSEID uint64, fteid uint32, ueIP string, urrID uint32, urr *ie.IE) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, cpSEID, 1, 0,
		ie.NewFSEID(cpSEID, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(10),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				testFTEID(fteid),
				ie.NewUEIPAddress(0x02, ueIP, "", 0, 0)),
			ie.NewFARID(1), ie.NewURRID(urrID)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore))),
		urr,
	)
}

// measuredRules is every rule the sessions' URRs measure, as the counting
// module holds it: one entry per measured PDR, carrying the traffic that spends
// the URR's quota. The caller's compiler hands over the rules it would have
// named, so each fake is seeded with its own ids.
func measuredRules(t *testing.T, c *Compiler, seids []uint64) []bess.RuleCount {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []bess.RuleCount
	for _, seid := range seids {
		s := c.sessions[seid]
		if s == nil {
			t.Fatalf("session %d is not in the compiler: the two compilers did not allocate the same ids", seid)
		}
		for _, p := range pdrsInOrder(s) {
			if p.urrIDs.len() == 0 || p.actionID == 0 || p.drop {
				continue
			}
			// The quota is 100 octets and the reading is 120: every session's
			// quota is spent by this one tick.
			out = append(out, bess.RuleCount{ActionID: p.actionID, Packets: 3, Octets: 120})
		}
	}
	return out
}

// refuseSubscriber is the dataplane refusing every transaction that writes a
// rule for one subscriber address -- the way the engine refuses a whole
// transaction one of whose keys it will not take -- and taking the rest.
type refuseSubscriber struct {
	*recorder
	ip    []byte
	armed bool
}

func (r *refuseSubscriber) Apply(ctx context.Context, changes ...bess.Change) error {
	for _, ru := range rules(changes) {
		if r.armed && len(ru.values) > fieldSrcIP && bytes.Equal(ru.value(fieldSrcIP), r.ip) {
			r.ops.Add("Apply")
			return &bess.RejectedError{}
		}
	}
	return r.recorder.Apply(ctx, changes...)
}

// TestARefusedEnforcementBatchSettlesTheOthers: one session whose
// enforcement the dataplane refuses must not keep the batch's other sessions
// forwarding past their spent quotas (TS 29.244 5.2.2.2.1). The refused
// batch is retried one session at a time: the others settle, and only the
// refused one stays in the tick's set.
func TestARefusedEnforcementBatchSettlesTheOthers(t *testing.T) {
	const (
		sessions = 4
		urrID    = 7
		victim   = 1
	)
	ctx := context.Background()
	baseline, traffic := time.Unix(1_700_000_000, 0), time.Unix(1_700_000_001, 0)
	rec := &recorder{}
	ap := &refuseSubscriber{recorder: rec, ip: []byte{10, 45, 0, victim + 1}}
	c := New(testConfig(), ap, quietLogger())
	seids := make([]uint64, 0, sessions)
	for i := range sessions {
		cp := uint64(0x5110 + i)
		ue := fmt.Sprintf("10.45.0.%d", i+1)
		resp := c.Establish(urrSession(cp, uint32(0x2100+i), ue, urrID, quotaURR(urrID, 100))).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("session %d answered cause %d", i, got)
		}
		seids = append(seids, upFSEID(t, resp))
	}
	if reports := c.EvaluateAll(ctx, baseline); len(reports) != 0 {
		t.Fatalf("the tick before traffic returned %d reports, want none", len(reports))
	}
	rec.counts = map[string][]bess.RuleCount{testConfig().Up.Counters: measuredRules(t, c, seids)}
	rec.ops.Reset()
	ap.armed = true
	c.EvaluateAll(ctx, traffic)

	c.mu.Lock()
	defer c.mu.Unlock()
	for i, seid := range seids {
		s := c.sessions[seid]
		pending := s.slot != 0 && c.usage.enforce.has(s.slot)
		if i == victim {
			if !pending || !s.rewrite {
				t.Errorf("the refused session %d left the tick's set", i)
			}
			continue
		}
		if pending || s.rewrite {
			t.Errorf("session %d did not settle: a refused neighbour kept its enforcement out", i)
		}
	}
	// The batch, then one transaction per session of it.
	scaletest.RPCsAtMost(t, &rec.ops, "Apply", 1+sessions)
}

// An enforcement holds its session through settlement. No second write can
// take the model while the first is queued, and deletion follows the batch.
func TestAnEnforcementSettlesBeforeDeletion(t *testing.T) {
	ctx := context.Background()
	baseline, traffic := time.Unix(1_700_000_000, 0), time.Unix(1_700_000_001, 0)
	rec := &recorder{}
	c := New(testConfig(), rec, quietLogger())
	resp := c.Establish(urrSession(0x5120, 0x2200, "10.45.1.1", 7, quotaURR(7, 100))).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the establishment answered cause %d", got)
	}
	seid := upFSEID(t, resp)
	c.EvaluateAll(ctx, baseline)
	cells := map[uint32]reading{}
	for _, r := range measuredRules(t, c, []uint64{seid}) {
		cells[r.ActionID] = readingOf(r)
	}
	c.mu.Lock()
	s := c.sessions[seid]
	generation := s.writes
	c.mu.Unlock()
	_, pending, err := c.judge(seid, s, func(id uint32, _ bool) reading { return cells[id] }, nil, traffic, generation)
	if err != nil || pending == nil {
		t.Fatalf("the spent quota compiled no enforcement (%v)", err)
	}
	if s.writeMu.TryLock() {
		s.writeMu.Unlock()
		t.Error("queued enforcement did not reserve the session's write order")
	}
	if err := c.applyEnforcements(ctx, []*enforcement{pending}); err != nil {
		t.Fatalf("the queued enforcement answered %v", err)
	}
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 2, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("the deletion after settlement answered cause %d", got)
	}
	if len(rec.entries) != 0 {
		t.Fatalf("the session left %d meter or counter records", len(rec.entries))
	}
}

// A counted rule is 34 B of a get_counts reply on the wire (UG-B1).
const ruleOnWire = 34

// boundedReader is a counting module behind the daemon's message bound: a
// reading whose reply would pass scaletest.MessageBound is refused (and
// counted as "refused" in bound), and a reading that names no rule answers
// every rule the module holds. It counts the calls, the most rules one call
// named, and how often each ActionId was named. Its reply slice is reused, so
// what a tick allocates is the tick's.
type boundedReader struct {
	*recorder
	held  []uint32
	named []uint8
	most  int
	bound scaletest.MessageBytesAtMost
}

func (r *boundedReader) AppendRuleCounts(_ context.Context, dst []bess.RuleCount, module string,
	actionIDs ...uint32) ([]bess.RuleCount, error) {
	r.calls = append(r.calls, readCall{module: module, rules: len(actionIDs)})
	r.most = max(r.most, len(actionIDs))
	if len(actionIDs) == 0 {
		actionIDs = r.held
	}
	if err := r.bound.Reply(len(actionIDs) * ruleOnWire); err != nil {
		return dst, err
	}
	for _, id := range actionIDs {
		r.named[id]++
		dst = append(dst, bess.RuleCount{ActionID: id, Packets: 1, Octets: 100})
	}
	return dst, nil
}

// boundedTick is a compiler holding sessions × perSession rules its URRs
// measure, all counted by cnt_ul, behind a boundedReader. One session is
// established through PFCP and cloned with its own PDRs, URRs and ActionIds
// 1..sessions×perSession: millions of rules established one message at a time
// would cost minutes and gigabytes the tick's read is not about.
func boundedTick(t *testing.T, sessions, perSession int) (*Compiler, *boundedReader) {
	t.Helper()
	rules := sessions * perSession
	// The establishment takes its baseline reading from the module too; the
	// test counts the tick's readings, so make room for it and clear it below.
	reader := &boundedReader{recorder: &recorder{}, named: make([]uint8, rules+1)}
	c := New(testConfig(), reader, quietLogger())
	resp := c.Establish(urrSession(0x5010, 0x2000, "10.45.0.1", 7, quotaURR(7, 100))).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the measured session answered cause %d", got)
	}
	reader.calls, reader.most, reader.named = nil, 0, make([]uint8, rules+1)
	c.mu.Lock()
	defer c.mu.Unlock()
	seid := upFSEID(t, resp)
	model := c.sessions[seid]
	delete(c.sessions, seid)
	measured := pdrList(model)[0]
	reader.held = make([]uint32, 0, rules)
	for i := range sessions {
		s := Session{rs: model.rs, LocalSEID: seid + 1 + uint64(i), CPSEID: model.CPSEID}
		for j := range perSession {
			p := *measured
			p.id = uint16(j + 1)
			p.actionID = uint32(len(reader.held) + 1)
			reader.held = append(reader.held, p.actionID)
			if _, err := s.PDRs().add(p.id, p); err != nil {
				t.Fatal(err)
			}
		}
		for id, u := range model.URRs().all() {
			// The clones are established fresh for the tick under test: their
			// URRs have no base yet, so each must take its first reading from
			// this tick's counters.
			clone := *u
			clone.baselined = false
			if _, err := s.URRs().add(id, clone); err != nil {
				t.Fatal(err)
			}
		}
		c.sessions[s.LocalSEID] = &s
		c.track(&s)
	}
	return c, reader
}

// raceEnabled is set by race_test.go in a -race build.
var raceEnabled bool

// TestATickReadsEveryRuleUnderTheMessageBound is UG-B1: at 2.1M counted rules
// one reply holding them all is 71 MB, over the daemon's 64 MiB bound, and a
// tick that read each module in one call was refused every time -- no session
// read, no URR ever reported. Read in chunks of named ActionIds, every rule is
// named exactly once, no call passes the chunk cap or the bound, and every
// session's URR takes its first reading.
func TestATickReadsEveryRuleUnderTheMessageBound(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("2.1M rules: ~1.4 GB of heap")
	}
	const sessions, perSession = 32_813, 64 // 2,100,032 rules
	c, reader := boundedTick(t, sessions, perSession)
	c.EvaluateAll(context.Background(), time.Unix(1_700_000_000, 0))

	scaletest.RPCsAtMost(t, &reader.bound.Ops, "refused", 0)
	if reader.most > countChunk {
		t.Errorf("of %d readings the largest named %d rules: want each ≤ %d",
			len(reader.calls), reader.most, countChunk)
	}
	unread := 0
	for _, n := range reader.named[1:] {
		if n != 1 {
			unread++
		}
	}
	if unread != 0 {
		t.Errorf("%d of %d rules were not named exactly once", unread, len(reader.named)-1)
	}
	baselined := 0
	c.mu.Lock()
	for _, s := range c.sessions {
		if s.URRs().at(7).baselined {
			baselined++
		}
	}
	c.mu.Unlock()
	if baselined != sessions {
		t.Errorf("%d of %d sessions took their first reading", baselined, sessions)
	}
}

// TestAReportTakenBackIsDecidedAgain is UG-B2's other half: a report the loop
// could not queue is taken back, so the next tick reports the same usage under
// the same UR-SEQN instead of the window being lost to a moved base.
func TestAReportTakenBackIsDecidedAgain(t *testing.T) {
	rec := &recorder{}
	c := New(testConfig(), rec, quietLogger())
	resp := c.Establish(urrEstablishment(0x5010, 7, fullURR(7))).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the measured session answered cause %d", got)
	}
	seid := upFSEID(t, resp)
	ctx, at := context.Background(), time.Unix(1_700_000_000, 0)
	if reports := c.EvaluateAll(ctx, at); len(reports) != 0 {
		t.Fatalf("the tick before traffic returned %d reports, want none", len(reports))
	}
	// 2 MiB crosses the URR's 1 MiB volume threshold.
	var counts []bess.RuleCount
	s := sessionOf(t, c, seid)
	c.mu.Lock()
	for _, p := range pdrsInOrder(s) {
		if p.urrIDs.len() > 0 && p.actionID != 0 {
			counts = append(counts, bess.RuleCount{ActionID: p.actionID, Packets: 2, Octets: 2 << 20})
		}
	}
	c.mu.Unlock()
	rec.counts = map[string][]bess.RuleCount{testConfig().Up.Counters: counts}
	first := c.EvaluateAll(ctx, at.Add(time.Second))
	if len(first) != 1 || first[0].Up.Octets != 2<<20 {
		t.Fatalf("the threshold tick returned %+v, want one report of 2 MiB", first)
	}
	if !c.Unreport(first[0]) {
		t.Fatal("the tick's own report could not be taken back")
	}
	again := c.EvaluateAll(ctx, at.Add(2*time.Second))
	if len(again) != 1 || again[0].Up.Octets != first[0].Up.Octets || again[0].Seqn != first[0].Seqn {
		t.Errorf("after taking the report back the next tick returned %+v, want the same %d octets under UR-SEQN %d",
			again, first[0].Up.Octets, first[0].Seqn)
	}
	// A report something later has moved past cannot be taken back.
	if c.Unreport(first[0]) {
		t.Error("a report the next tick superseded was taken back")
	}
}
