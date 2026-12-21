// SPDX-License-Identifier: BSD-3-Clause
// Usage reporting: reading the dataplane's counters (the module the compiler
// writes an entry into for every rule a URR measures), deciding what the SMF
// must hear (TS 29.244 5.2.2.2.1, 5.2.2.3), and what a used-up quota does to
// the traffic. The decision is here, where the session model is; the report
// itself is a PFCP Session Report Request, which is the n4 layer's to send, so
// Evaluate hands over what is owed instead of sending it.
//
// **The window.** Every limit and the period are measured over the usage since
// the URR's last report, and a report opens a new window. A volume threshold
// that fired therefore does not fire again on the traffic it already reported,
// and a quota that stopped the traffic re-opens it only when the SMF
// provisions a new quota or threshold (an Update URR clears the flag, the same
// lever 5.2.2.2.1 gives it). The first window opens at provisioning
// (establishment or a modification): its base is the counters' reading taken
// before the transaction that installs the rules (baselineUsage, rebaseUsage),
// because the module's cells outlive an erased entry and the pool reissues
// action ids -- the reading may hold the previous rule's totals, and storing
// it as the base leaves the window with only this URR's usage. The alternative
// reading -- accumulate from provisioning and compare the running total --
// needs a second base per URR to keep the report's own window apart from the
// limit's, and this one gives the SMF the same control with the one base the
// model already has. A modification that changes which PDRs a URR measures
// rebases it from a reading taken before its transaction (rebaseUsage), so a
// newly counted cell's earlier totals stay outside the window.
//
// **Time.** The counting module stamps each rule's first packet since a reading
// and its last one, and a reading that asks for the next window clears the
// first. The controller therefore measures a time threshold and a time quota
// against the time the *window's* traffic ran -- the window's own first packet
// to the reading's last one -- which is the base the volume limits use, with
// the idle gaps taken out. A graph whose counters carry no stamp falls back to
// the window's length, the number the clock gives while the traffic is
// continuous.
package session

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"time"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/krsna1729/upf/internal/bess"
)

// Usage is what crossed the rules a URR measures: the packets and the octets of
// their IP packets, as the counting module holds them.
type Usage struct {
	Packets uint64
	Octets  uint64
}

// add is the sum of two readings.
func (u Usage) add(v Usage) Usage {
	return Usage{Packets: u.Packets + v.Packets, Octets: u.Octets + v.Octets}
}

// since is the usage between two readings of the same counters. A worker that
// restarted reads lower than before, and a difference that is not an increase
// is no usage at all: this way usage can be under-reported, never invented.
func (u Usage) since(prev Usage) Usage {
	if u.Packets <= prev.Packets || u.Octets <= prev.Octets {
		return Usage{}
	}
	return Usage{Packets: u.Packets - prev.Packets, Octets: u.Octets - prev.Octets}
}

// errNoSession marks a session the compiler does not hold: the SMF deleted it,
// which a caller that walks every session (EvaluateAll) meets as a race rather
// than as a failure.
var errNoSession = errors.New("no such session")

// errNoCounters marks a graph with no counting module this control plane can
// read: a URR of such a session would report nothing, and saying so is better
// than reporting zero forever (the compiler refuses such a session when it is
// established; an evaluation is the same fact found later).
var errNoCounters = errors.New("the dataplane of this graph holds no usage counters")

// Trigger is why a report is on its way: the reporting trigger that fired
// (TS 29.244 8.2.19).
type Trigger uint8

const (
	TriggerPeriod Trigger = iota
	TriggerVolumeThreshold
	TriggerTimeThreshold
	TriggerVolumeQuota
	TriggerTimeQuota
	// TriggerTermination is the report a deletion carries (TERMR, 8.2.41): the
	// usage a URR measured since its last report, given with the session's end.
	TriggerTermination
	// TriggerImmediate is the report a Query URR or QAURR asks for (IMMER).
	TriggerImmediate
	// TriggerEndMarker is EMRRE (8.2.41): an End Marker arrived on a local
	// F-TEID of a PDR the URR measures, and nothing else is due. A report due
	// for another reason carries EMRRE beside it (Report.EndMarker).
	TriggerEndMarker
)

// String names the trigger as a log line and a failure message do.
func (t Trigger) String() string {
	switch t {
	case TriggerPeriod:
		return "period"
	case TriggerVolumeThreshold:
		return "volume threshold"
	case TriggerTimeThreshold:
		return "time threshold"
	case TriggerVolumeQuota:
		return "volume quota"
	case TriggerTimeQuota:
		return "time quota"
	case TriggerTermination:
		return "termination"
	case TriggerImmediate:
		return "immediate"
	case TriggerEndMarker:
		return "end marker"
	}
	return "unknown trigger"
}

// reading is one rule's answer from a counting module: what it counted, and
// when its first and last counted packet crossed. The stamps cover the tick the
// reading was taken in -- a reading clears the first one -- and are zero when
// the module carries none (a plugin built before them) or nothing was counted
// since the previous reading.
type reading struct {
	Usage
	First, Last time.Time
}

// readings is a reading's answers as a decision looks them up: by the ActionId
// of the rule each belongs to and the rule's direction. An ActionId is one
// PDR's and a PDR is counted by one module, so a reading taken per module may
// ignore the direction; one reply that carries both directions (the session
// erase's, BESS D-210) must not let one direction's entry stand for the
// other's.
type readings func(actionID uint32, down bool) reading

// countChunk is the most rules one get_counts names. The daemon refuses a
// message over 64 MiB, and one reading of every counted rule passes that at
// ~2M rules (34 B a rule on the wire): that tick's reading failed every time,
// and no URR reported. A rule is at most 52 B on the wire (five varints at
// their widest, its tag and length), so a chunk's reply is at most ~3.3 MiB,
// and 2M rules are ~32 round trips per module.
const countChunk = 1 << 16

// Report is one report this UPF owes the SMF for one URR: why it is due, and
// the usage of the window it covers.
type Report struct {
	SEID   uint64 // the UP F-SEID, as the SMF knows it
	CPSEID uint64 // the CP function's, for the message's F-SEID
	// Peer is the association key that owns the session (the SMF's Node ID,
	// else its endpoint). Reports for two associations that reused a CP F-SEID
	// stay distinguishable.
	Peer  string
	URRID uint32

	// Trigger is the reason this report is due. One reason is carried even
	// where a window satisfies several (the SMF asked for whichever fires
	// first); a report that carries its own usage says what the others would.
	Trigger Trigger

	// Seqn is the UR-SEQN: the first report of a URR is 0 (5.2.2.3).
	Seqn uint32

	// Up and Down are the window's usage, by the direction the PDRs face.
	Up, Down Usage

	// Duration is the window's length: what a URR that measures time reports.
	Duration time.Duration

	// First and Last are when the window's first and last counted packet
	// crossed, from the dataplane's own stamps (TS 29.244 8.2.44, 8.2.45). A
	// graph whose counters carry no stamp leaves them zero, and the report then
	// omits them rather than inventing a time.
	First, Last time.Time

	// Enforcing says this report stops the traffic: a quota it carries is used
	// up, and the PDRs that name the URR now compile to a drop.
	Enforcing bool

	// RawUp, RawDown and DecidedAt are the reading this window was made from
	// and when it was decided: the base and the time the next window starts at.
	// They travel with the report because the base moves at decision time while
	// the message is delivered later, and the layer that delivers it is the one
	// that moves the *delivered* base (Compiler.ConfirmReport).
	RawUp, RawDown Usage
	DecidedAt      time.Time

	// Errors are the peer's Error Indications this report tells the SMF about:
	// tunnels this UPF sends into that the peer could not reach (TS 29.244
	// 5.10). A report that carries them and no URR is an Error Indication
	// Report -- the Report Type's ERIR bit and one Error Indication Report IE
	// per remote F-TEID, with no Usage Report IE -- and a URR report may carry
	// both, one message per tick. It is what the peer sent and this side has
	// not reported yet (erir.go).
	Errors []ErrorIndication

	// Linked is the rest of a linked group, when this report is the group's:
	// each is its own Usage Report IE, and every one of them -- this report's
	// URR included -- carries this report's UR-SEQN, which is what 8.2.71 means
	// by linked URRs sharing a sequence. It is empty for an unlinked URR, whose
	// report is exactly one Usage Report IE.
	Linked []LinkedUsage

	// EndMarker says an End Marker arrived on a local F-TEID of a PDR this
	// report's URR measures and asks for REEMR: the Usage Report Trigger
	// carries EMRRE (8.2.41, octet 7) whatever else it carries.
	EndMarker bool

	// bases are each member's base as this report found it, in the group's
	// order (the UR-SEQN's holder first): what Compiler.Unreport puts back.
	bases []urrBase

	// rawShift is the cumulative cell-set change at the reading RawUp/RawDown
	// was taken in, so ConfirmReport can translate it after a modification
	// (like urrBase.shift for the pre-decision bases).
	rawShift usageDelta
}

// urrBase is the part of a URR a report moves: the base its next window is
// measured from, and that window's stamps.
type urrBase struct {
	uid                     uint32
	reported                stamp
	lastUp, lastDown        Usage
	windowFirst, windowLast stamp
	shift                   usageDelta
}

// Absorb adds another undelivered report of the same session to r, URR by
// URR: the usage the other one carried reaches the SMF in r instead of being
// lost. r keeps its UR-SEQN; the reading the delivered base moves to on
// acceptance (ConfirmReport) is the later report's, and the base Unreport
// would put back is the earlier one's.
func (r *Report) Absorb(o Report) {
	window := func(up, down *Usage, d *time.Duration, first, last *time.Time,
		oUp, oDown Usage, oD time.Duration, oFirst, oLast time.Time) {
		*up, *down, *d = up.add(oUp), down.add(oDown), *d+oD
		if !oFirst.IsZero() && (first.IsZero() || oFirst.Before(*first)) {
			*first = oFirst
		}
		if oLast.After(*last) {
			*last = oLast
		}
	}
	later := o.DecidedAt.After(r.DecidedAt)
	merge := func(uid uint32, up, down Usage, d time.Duration, first, last time.Time, rawUp, rawDown Usage, rawShift usageDelta) {
		if uid == r.URRID {
			window(&r.Up, &r.Down, &r.Duration, &r.First, &r.Last, up, down, d, first, last)
			if later {
				r.RawUp, r.RawDown, r.rawShift = rawUp, rawDown, rawShift
			}
			return
		}
		for i := range r.Linked {
			l := &r.Linked[i]
			if l.URRID == uid {
				window(&l.Up, &l.Down, &l.Duration, &l.First, &l.Last, up, down, d, first, last)
				if later {
					l.RawUp, l.RawDown, l.rawShift = rawUp, rawDown, rawShift
				}
			}
		}
	}
	merge(o.URRID, o.Up, o.Down, o.Duration, o.First, o.Last, o.RawUp, o.RawDown, o.rawShift)
	for _, l := range o.Linked {
		merge(l.URRID, l.Up, l.Down, l.Duration, l.First, l.Last, l.RawUp, l.RawDown, l.rawShift)
	}
	r.Enforcing = r.Enforcing || o.Enforcing
	if later {
		r.DecidedAt = o.DecidedAt
	} else {
		r.bases = o.bases
	}
}

// LinkedUsage is one URR of a linked group (8.2.55) as the group's report
// carries it: the window its own rules measured, reported under the group's one
// UR-SEQN.
type LinkedUsage struct {
	URRID uint32

	// Up and Down are this URR's window's usage, by the direction the PDRs
	// face, and Duration, First and Last are that window, as Report's are.
	Up, Down Usage
	Duration time.Duration
	First    time.Time
	Last     time.Time

	// Enforcing says this URR's own quota brought the traffic down, so the SMF
	// knows which member of the group spent its quota.
	Enforcing bool

	// RawUp and RawDown are this member's own reading, as Report's are: the
	// group's report opens every member's next window, so the delivered base
	// moves for each of them.
	RawUp, RawDown Usage
	rawShift       usageDelta

	// EndMarker is Report.EndMarker for this member: its own REEMR saw one.
	EndMarker bool
}

// flags is the Reporting Trigger this report carries (8.2.19), as the two
// octets the IE holds: the bits are the ones a URR's own request sets, so the
// SMF reads back the trigger it asked for.
func (t Trigger) flags() (octet5, octet6 uint8) {
	switch t {
	case TriggerPeriod:
		return trigPeriodic, 0
	case TriggerVolumeThreshold:
		return trigVolumeTh, 0
	case TriggerTimeThreshold:
		return trigTimeTh, 0
	case TriggerVolumeQuota:
		return 0, trigVolQuota
	case TriggerTimeQuota:
		return 0, trigTimeQuota
	case TriggerTermination:
		return 0, trigTermination
	case TriggerImmediate:
		return trigImmediate, 0
	}
	return 0, 0
}

// IEs is this report as the IEs a Session Report Request carries (7.5.8.2): the
// Report Type, and the Usage Report with the URR, the UR-SEQN, the trigger and
// the volume measured. They are built here, in the package that decided the
// numbers, so the n4 layer sends what it is given and nothing else has to know
// which bit means which trigger.
func (r Report) IEs() []*ie.IE {
	// What this message carries decides its Report Type (8.2.21): a usage
	// report for the URR it leads with -- not an event report and not a
	// downlink-data report -- an Error Indication Report for a tunnel the peer
	// could not reach (5.10), and both when one tick owes both.
	erir, usar := 0, 0
	if len(r.Errors) > 0 {
		erir = 1
	}
	if r.URRID != 0 || len(r.Errors) == 0 {
		usar = 1
	}
	ies := []*ie.IE{ie.NewReportType(0, erir, usar, 0)}
	for _, e := range r.Errors {
		// One Error Indication Report per remote F-TEID (7.5.8.4): the F-TEID
		// the peer named, built the way this UPF advertises one, so the SMF
		// matches it to the FAR it provisioned.
		ies = append(ies, ie.NewErrorIndicationReport(createdFTEID(e.TEID, e.Addr)))
	}
	if usar == 0 {
		return ies
	}
	ies = append(ies, usageReportIE(ie.UsageReportWithinSessionReportRequest, r.URRID, r.Seqn, r.Trigger, r.EndMarker, r.Up, r.Down, r.Duration, r.First, r.Last))
	// A linked group is reported whole: each of the rest is its own Usage
	// Report IE, and every one of them carries this report's UR-SEQN -- the one
	// sequence the group shares (8.2.71).
	for _, g := range r.Linked {
		ies = append(ies, usageReportIE(ie.UsageReportWithinSessionReportRequest, g.URRID, r.Seqn, r.Trigger, g.EndMarker, g.Up, g.Down, g.Duration, g.First, g.Last))
	}
	return ies
}

// usageReportIE is one Usage Report within a Session Report Request (7.5.8.2):
// the URR, the UR-SEQN it is reported under, the trigger, and the volume and
// duration its window measured. Every Usage Report of one report shares that
// report's UR-SEQN, which is what links a group's URRs to the SMF. endMarker
// adds EMRRE to whatever trigger the report leads with.
func usageReportIE(typ ie.IEType, urrID, seqn uint32, trigger Trigger, endMarker bool, up, down Usage, duration time.Duration, first, last time.Time) *ie.IE {
	total := up.add(down)
	octet5, octet6 := trigger.flags()
	var octet7 uint8
	if endMarker {
		octet7 = trigEndMarkerReceived
	}
	usage := []*ie.IE{
		ie.NewURRID(urrID),
		ie.NewURSEQN(seqn),
		// Octets 5 to 7 of Figure 8.2.41-1, all three: a quota's or a
		// termination's bit is in octet 6, EMRRE in octet 7, and an IE that left
		// an octet out for being empty would move the later bits.
		ie.NewUsageReportTrigger(octet5, octet6, octet7),
		// All six counts: the SMF may bill either the total or the
		// directions, and the UPF knows all of them (8.2.44).
		ie.NewVolumeMeasurement(0x3f,
			total.Octets, up.Octets, down.Octets,
			total.Packets, up.Packets, down.Packets),
		ie.NewDurationMeasurement(duration),
	}
	// When the window's traffic ran, from the dataplane's own stamps: optional
	// IEs an SMF reads for a duration measurement (8.2.44, 8.2.45), omitted
	// rather than guessed when the counters carry none.
	if !first.IsZero() {
		usage = append(usage, ie.NewTimeOfFirstPacket(first))
	}
	if !last.IsZero() {
		usage = append(usage, ie.NewTimeOfLastPacket(last))
	}
	return ie.NewUsageReport(typ, usage...)
}

// EvaluateAll evaluates traffic-driven work and expired clock deadlines.
// Selected sessions are read in bounded batches, whole linked groups at a
// time. Idle volume-only sessions need neither a model walk nor a counter read.
// Reports retain low-SEID-first order; only the output, not the population, is
// sorted. Counter failures retain pending work and never become zero usage.
func (c *Compiler) EvaluateAll(ctx context.Context, now time.Time) []Report {
	return c.evaluateReports(ctx, now, true, true, true)
}

// EvaluateReportWakeups drains the nominated responder logs without polling
// traffic changes or taking the periodic usage work.
func (c *Compiler) EvaluateReportWakeups(ctx context.Context, now time.Time, errors, markers bool) []Report {
	return c.evaluateReports(ctx, now, false, errors, markers)
}

// EvaluateUsage evaluates periodic and traffic-driven URR work independently
// of the GTP-U responder logs.
func (c *Compiler) EvaluateUsage(ctx context.Context, now time.Time) []Report {
	return c.evaluateReports(ctx, now, true, false, false)
}

func (c *Compiler) evaluateReports(ctx context.Context, now time.Time, usage, drainErrors, drainMarkers bool) []Report {
	var work sessionSet
	if usage {
		c.collectUsageChanges(ctx)
		work = c.takeUsageWork(now)
		defer func() {
			work.clear()
			c.mu.Lock()
			c.usage.spare = work
			c.mu.Unlock()
		}()
	}

	var indications map[uint32]bool
	if drainErrors && c.cfg.GTPUErrors != "" {
		if reader, ok := c.counters.(ErrorReader); ok {
			read, dropped, err := reader.DrainErrors(ctx, c.target.Errors())
			if err != nil {
				c.log.Warn("session: error indications", "module", c.target.Errors(), "error", err)
			} else {
				if dropped > c.errorsDropped {
					c.log.Warn("session: error indications lost to a full ring", "module", c.target.Errors(),
						"lost", dropped-c.errorsDropped)
					c.errorsDropped = dropped
				}
				if len(read) > 0 {
					indications = make(map[uint32]bool, len(read))
					for _, teid := range read {
						indications[teid] = true
					}
				}
			}
		} else {
			c.log.Warn("session: error indications", "error", errNoCounters)
		}
	}
	var markers map[endMarkerKey]bool
	if drainMarkers && c.cfg.GTPUEndMarkers != "" {
		if reader, ok := c.counters.(EndMarkerReader); ok {
			read, dropped, err := reader.DrainEndMarkers(ctx, c.target.EndMarkers())
			if err != nil {
				c.log.Warn("session: end markers", "module", c.target.EndMarkers(), "error", err)
			} else {
				if dropped > c.markersDropped {
					c.log.Warn("session: end markers lost to a full ring", "module", c.target.EndMarkers(),
						"lost", dropped-c.markersDropped)
					c.markersDropped = dropped
				}
				if len(read) > 0 {
					markers = make(map[endMarkerKey]bool, len(read))
					for _, m := range read {
						markers[endMarkerKey{endpoint: m.EndpointID, teid: m.TEID}] = true
					}
				}
			}
		} else {
			c.log.Warn("session: end markers", "error", errNoCounters)
		}
	}
	if len(indications) > 0 || len(markers) > 0 {
		c.mu.Lock()
		// Error Indications can concern an unmeasured session. These rare
		// event-driven walks are not part of the ordinary idle tick.
		if len(indications) > 0 {
			for _, s := range c.sessions {
				work.add(c.slotOf(s))
			}
		} else {
			work.union(&c.measured)
		}
		c.mu.Unlock()
	}
	if work.len() == 0 {
		return nil
	}
	if c.usage.ids == nil {
		c.usage.ids = make(map[string][]uint32)
	}
	// The work set is this tick's own; the slots' sessions are read under the
	// lock, a page at a time.
	seids, slots := c.usage.seids[:0], c.usage.slots[:0]
	for from := uint32(0); ; {
		page := len(slots)
		slots, from = work.page(slots, from, tickHold)
		c.mu.Lock()
		for _, slot := range slots[page:] {
			seids = append(seids, c.slots.seids[slot])
		}
		c.mu.Unlock()
		if from == 0 {
			break
		}
	}
	c.usage.seids, c.usage.slots = seids, slots
	ids := c.usage.ids
	counts := func(id uint32, _ bool) reading { return c.usage.reading(id) }
	var out []Report
	var enforce []*enforcement
	var gens []uint64
	pendingChanges := 0
	for start := 0; start < len(seids); {
		for module, rules := range ids {
			ids[module] = rules[:0]
		}
		c.clearUsageRead()
		gens = gens[:0]
		end, rules := start, 0
		full := false
		for end < len(seids) && !full {
			c.mu.Lock()
			hold := min(end+tickHold, len(seids))
			for end < hold {
				s := c.sessions[seids[end]]
				if s != nil {
					if rules > 0 && rules+s.PDRs().len() > countChunk {
						full = true
						break
					}
					c.appendMeasuredRules(s, ids)
					gens = append(gens, s.writes)
					rules += s.PDRs().len()
				} else {
					gens = append(gens, 0)
					if seid := seids[end]; seid != 0 && c.slots.seids[slots[end]] == seid {
						// Listed before it was a session (resolve tracks an
						// establishment it compiles), and not one now.
						c.measured.remove(slots[end])
						c.usage.enforce.remove(slots[end])
						c.usage.timers.set(seid, time.Time{})
					}
				}
				end++
			}
			c.mu.Unlock()
			if rules >= countChunk {
				break
			}
		}
		failed := make(map[string]error)
		for module, rules := range ids {
			for len(rules) > 0 {
				chunk := rules[:min(len(rules), countChunk)]
				rules = rules[len(chunk):]
				before := len(c.usage.read)
				var err error
				if c.counters == nil {
					err = errNoCounters
				} else {
					c.usage.read, err = c.counters.AppendRuleCounts(ctx, c.usage.read, module, chunk...)
				}
				if err != nil {
					failed[module] = fmt.Errorf("reading %s: %w", module, err)
					break
				}
				c.indexUsageRead(before)
			}
		}
		for i, seid := range seids[start:end] {
			c.mu.Lock()
			s := c.sessions[seid]
			var unread error
			if s != nil && len(failed) > 0 {
				for _, p := range s.PDRs().all() {
					if module, ok := c.countedModule(p); ok && failed[module] != nil {
						unread = failed[module]
						break
					}
				}
				if unread != nil {
					c.queueUsage(s)
				}
			}
			c.mu.Unlock()
			if s == nil {
				continue
			}
			if unread != nil {
				c.log.Warn("session: usage evaluation", "seid", seid, "error", unread)
			} else {
				reports, pending, err := c.judge(seid, s, counts, markers, now, gens[i])
				if err != nil {
					c.log.Warn("session: usage evaluation", "seid", seid, "error", err)
				}
				out = append(out, reports...)
				if pending != nil {
					if pendingChanges > 0 && pendingChanges+len(pending.write.resources)+1 > sweepBatch {
						c.flushEnforcements(ctx, &enforce, &pendingChanges)
					}
					enforce = append(enforce, pending)
					pendingChanges += len(pending.write.resources) + 1
				}
			}
			if len(indications) > 0 {
				out = append(out, c.errorReports(seid, s, indications)...)
			}
		}
		start = end
	}
	c.flushEnforcements(ctx, &enforce, &pendingChanges)
	c.clearUsageRead()
	slices.SortStableFunc(out, func(a, b Report) int { return cmp.Compare(a.SEID, b.SEID) })
	return out
}

// Evaluate reads the counters of one session's URRs and decides what is due:
// each URR whose period has passed or whose threshold or quota is reached gets
// a Report, and a URR whose quota is used up stops the traffic of its PDRs --
// one transaction, the same way a modification writes them.
//
// This is the single-session reading: it asks the counting modules for exactly
// the rules this session measures. EvaluateAll instead reads selected work in
// bounded batches shared by multiple sessions.
//
// The counters are read before the model is judged, so a session the SMF
// modified or deleted while the reading was on the wire is checked again after
// it; a report for a session the SMF no longer has would be worse than none.
// The error is returned *alongside* whatever reports were decided: an
// enforcement the dataplane refused still leaves the SMF owed the report that
// says the quota is spent.
func (c *Compiler) Evaluate(ctx context.Context, seid uint64, now time.Time) ([]Report, error) {
	c.mu.Lock()
	s := c.sessions[seid]
	if s == nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("no session with local SEID %d: %w", seid, errNoSession)
	}
	// The rules to read, by the module that counts them: one per PDR a URR
	// measures. A PDR a used-up quota already stopped keeps its ActionId and
	// frozen counter; a drop PDR never given one has nothing to report.
	ids := c.measuredRules(s)
	generation := s.writes
	c.mu.Unlock()

	if len(ids) == 0 {
		return nil, nil
	}
	reader := c.counters
	if reader == nil {
		// The graph has no counting module this control plane can read, and the
		// session's URRs would report nothing: an error, not zero forever.
		return nil, errNoCounters
	}
	counts, err := readRules(ctx, func(ctx context.Context, module string, rules []uint32) ([]bess.RuleCount, error) {
		return reader.AppendRuleCounts(ctx, nil, module, rules...)
	}, ids)
	if err != nil {
		return nil, err
	}
	reports, pending, err := c.judge(seid, s, counts, nil, now, generation)
	if err != nil {
		return reports, err
	}
	if pending != nil {
		if err := c.applyEnforcement(ctx, pending); err != nil {
			return reports, fmt.Errorf("the dataplane refused the enforcement: %w", err)
		}
	}
	return reports, nil
}

// judge is the half of an evaluation that runs with the counters in hand:
// decide what this session's URRs owe from them and, when a quota is spent or
// an earlier enforcement must be retried, compile the enforcement that stops
// its traffic. It does not apply it: Evaluate applies one session's
// enforcement at once, and EvaluateAll applies a tick's compiled enforcements
// in bounded transactions (UG-R9). The read is the caller's: Evaluate reads
// one session's rules, EvaluateAll batches reads across selected sessions.
func (c *Compiler) judge(seid uint64, s *Session, counts readings, markers map[endMarkerKey]bool, now time.Time, generation uint64) (out []Report, pending *enforcement, result error) {
	// Do not wait here: a tick can already own other sessions awaiting
	// its batch. Leave this session queued for a fresh read next tick.
	if !s.writeMu.TryLock() {
		c.mu.Lock()
		if c.sessions[seid] == s {
			c.queueUsage(s)
		}
		c.mu.Unlock()
		return nil, nil, nil
	}
	defer func() {
		if pending == nil {
			s.writeMu.Unlock()
		}
	}()
	c.mu.Lock()
	if c.sessions[seid] != s {
		c.mu.Unlock()
		// The session went away while its counters were being read: the usage
		// belongs to a session the SMF no longer has.
		return nil, nil, nil
	}
	if s.writes != generation {
		// A modification compiled a new model after the counters were named:
		// this read does not cover the rules the model now measures.
		c.queueUsage(s)
		c.mu.Unlock()
		return nil, nil, nil
	}
	reports, stopped := c.decide(s, counts, markers, now)
	retry := c.usage.enforce.has(s.slot)
	c.scheduleUsage(s)
	c.mu.Unlock()

	if !stopped && !retry {
		return reports, nil, nil
	}
	// The enforcement is a dataplane change, and it is compiled the way a
	// modification compiles one: the PDRs that name the URR come out as drops.
	changes, _, err := c.compile(s)
	if err != nil {
		c.retryEnforcement(seid, s)
		return reports, nil, fmt.Errorf("compiling the enforcement: %w", err)
	}
	return reports, &enforcement{s: s, write: changes}, nil
}

// enforcement is one session's compiled quota enforcement, waiting for the
// transaction that lands it with its batch.
type enforcement struct {
	s     *Session
	write modelWrite
}

// foldEnforcementLocked folds a compiled enforcement into its session-major
// entry, the same way a modification's apply folds one. The caller holds the
// lock, and has checked that the session was not released: a released
// session's write would put back the records its deletion erased, and the
// session-major fold would allocate it a session id nothing frees.
func (c *Compiler) foldEnforcementLocked(e *enforcement) ([]bess.Change, error) {
	changes := e.write.resources
	if _, ok := c.target.(sessionTarget); !ok {
		return changes, nil
	}
	return c.foldSessionLocked(e.s, changes, e.write.entry)
}

// applyEnforcement lands one session's enforcement at once: the
// single-session path of Evaluate.
func (c *Compiler) applyEnforcement(ctx context.Context, e *enforcement) error {
	c.mu.Lock()
	if e.s.released {
		c.mu.Unlock()
		c.finishEnforcement(e, nil, false)
		return nil
	}
	changes, err := c.foldEnforcementLocked(e)
	c.mu.Unlock()
	if err != nil {
		c.finishEnforcement(e, err, false)
		return err
	}
	if len(changes) == 0 {
		c.finishEnforcement(e, nil, false)
		return nil
	}
	err = c.ap.Apply(ctx, changes...)
	c.finishEnforcement(e, err, true)
	return err
}

// applyEnforcements folds a batch's compiled enforcements into one
// transaction and settles what landed. Under the one lock hold that folds, a
// session released since its compile is dropped (its deletion already erased
// what the write would put back). A session whose fold refuses is completed
// with that error and stays in the tick's set; one whose fold has nothing to
// write is completed as landed. A definite refusal of a transaction that holds
// more than one session is retried one session at a time, the way the
// association end retries a refused batch: one session's refused key must not
// keep every other session of the batch past its spent quota tick after tick
// (TS 29.244 5.2.2.2.1). The returned error is the first one a session's
// changes met.
func (c *Compiler) applyEnforcements(ctx context.Context, batch []*enforcement) error {
	type foldedEnforcement struct {
		e       *enforcement
		changes []bess.Change
	}
	type refusedFold struct {
		e   *enforcement
		err error
	}
	var done []*enforcement // released, or nothing to write
	var refused []refusedFold
	folded := make([]foldedEnforcement, 0, len(batch))
	total := 0
	c.mu.Lock()
	for _, e := range batch {
		if e.s.released {
			done = append(done, e)
			continue
		}
		ch, err := c.foldEnforcementLocked(e)
		switch {
		case err != nil:
			refused = append(refused, refusedFold{e, err})
		case len(ch) == 0:
			done = append(done, e)
		default:
			folded = append(folded, foldedEnforcement{e, ch})
			total += len(ch)
		}
	}
	c.mu.Unlock()
	for _, e := range done {
		c.finishEnforcement(e, nil, false)
	}
	for _, r := range refused {
		c.finishEnforcement(r.e, r.err, false)
		c.log.Warn("session: usage evaluation", "seid", r.e.s.LocalSEID,
			"error", fmt.Errorf("compiling the enforcement: %w", r.err))
	}
	if len(folded) == 0 {
		return nil
	}
	changes := make([]bess.Change, 0, total)
	for _, f := range folded {
		changes = append(changes, f.changes...)
	}
	err := c.ap.Apply(ctx, changes...)
	var busy *bess.BusyError
	if err == nil || len(folded) == 1 || !definiteRefusal(err) || errors.As(err, &busy) {
		// Landed, one session's own refusal, an unknown outcome (the write
		// may have committed, so it is not sent again here), or a busy engine
		// that refuses every transaction alike.
		for _, f := range folded {
			c.finishEnforcement(f.e, err, true)
		}
		return err
	}
	// scale: one transaction per session of a refused batch, at most
	// sweepBatch changes in all (TestARefusedEnforcementBatchSettlesTheOthers).
	var first error
	for _, f := range folded {
		c.mu.Lock()
		gone := f.e.s.released
		c.mu.Unlock()
		if gone {
			c.finishEnforcement(f.e, nil, false)
			continue
		}
		one := c.ap.Apply(ctx, f.changes...)
		c.finishEnforcement(f.e, one, true)
		if one != nil && first == nil {
			first = one
		}
	}
	return first
}

// flushEnforcements applies the enforcements collected so far in one
// transaction and releases the batch. A refused transaction leaves every
// session of the batch in the tick's set (finishEnforcement), so the next
// tick retries.
func (c *Compiler) flushEnforcements(ctx context.Context, batch *[]*enforcement, changes *int) {
	if len(*batch) == 0 {
		return
	}
	if err := c.applyEnforcements(ctx, *batch); err != nil {
		c.log.Warn("session: usage evaluation", "sessions", len(*batch),
			"error", fmt.Errorf("the dataplane refused the enforcement: %w", err))
	}
	*batch = nil
	*changes = 0
}

// finishEnforcement completes one compiled enforcement: the same inflight,
// overlap and rewrite bookkeeping a modification's apply does, then either
// settle what landed or keep the session in the tick's set for a retry. sent
// says the session's changes reached the Apply call: a fold refusal, or an
// empty write, sent nothing and must not mark the session live.
func (c *Compiler) finishEnforcement(e *enforcement, err error, sent bool) {
	s := e.s
	defer s.writeMu.Unlock()
	c.mu.Lock()
	if sent {
		if _, ok := c.target.(sessionTarget); ok && (err == nil || !definiteRefusal(err)) {
			// What may now be in the dataplane: an unanswered write may have
			// committed, so the deletion erases the entry.
			s.sessionLive = true
		}
	}
	s.inflight--
	if err != nil {
		s.rewrite = true
	} else if !s.overlap {
		s.rewrite = false
	}
	if s.inflight == 0 {
		s.overlap = false
	}
	live := c.sessions[s.LocalSEID] == s
	switch {
	case !live:
		// A released session has no slot: its bit went with it.
		if s.slot != 0 {
			c.usage.enforce.remove(s.slot)
		}
	case err != nil:
		// The flag stays in the model, so the next evaluation compiles the
		// same enforcement again; until it lands the traffic keeps flowing
		// over a quota, which the report says.
		c.usage.enforce.add(c.slotOf(s))
		c.queueUsage(s)
	default:
		c.usage.enforce.remove(s.slot)
	}
	c.mu.Unlock()
	// A session that went while its write was in flight has nothing left to
	// settle: its release gave back every id and record.
	if err == nil && live {
		c.settle(s, nil)
	}
}

// retryEnforcement keeps a session whose enforcement could not even compile
// in the tick's set. The caller does not hold the lock.
func (c *Compiler) retryEnforcement(seid uint64, s *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessions[seid] == s {
		c.usage.enforce.add(c.slotOf(s))
		c.queueUsage(s)
	} else if s.slot != 0 {
		c.usage.enforce.remove(s.slot)
	}
}

// readingOf is one rule's answer from a counting module as the decision reads
// it.
func readingOf(rule bess.RuleCount) reading {
	return reading{
		Usage: Usage{Packets: rule.Packets, Octets: rule.Octets},
		First: rule.First, Last: rule.Last,
	}
}

// readRules reads the rules one session measures (measuredRules), one call
// per module: the single-session reading Evaluate and windowsOf make. read
// is the reader's AppendRuleCounts, or windowsOf's batched reading, whose
// reply may hold other sessions' rules as well.
func readRules(ctx context.Context, read func(ctx context.Context, module string, ids []uint32) ([]bess.RuleCount, error),
	ids map[string][]uint32) (readings, error) {
	cells := map[uint32]reading{}
	for module, rules := range ids {
		got, err := read(ctx, module, rules)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", module, err)
		}
		// scale: a batched reply is one round, at most countChunk rules.
		for _, rule := range got {
			cells[rule.ActionID] = readingOf(rule)
		}
	}
	return func(id uint32, _ bool) reading { return cells[id] }, nil
}

// countedModule is where this PDR's counters are read (Target.Counts), when the
// PDR has any: one entry per measured PDR is what compile.go writes, and a
// PDR a used-up quota already stopped compiles as a drop while keeping its
// counter entry, so the usage it counted before the stop stays in its window.
// It is the one predicate measuredRules and measuredModules walk the PDRs by,
// so a tick reads exactly the rules a per-session evaluation reads.
func (c *Compiler) countedModule(p *pdr) (string, bool) {
	if p.urrIDs.len() == 0 || p.actionID == 0 {
		return "", false
	}
	if c.direction(p).Counters == "" {
		return "", false
	}
	return c.target.Counts(counterTable(p.downlink())), true
}

// measuredRules is the rules a session's URRs measure, by the module that
// counts them: one entry per PDR a URR measures. The caller holds the lock.
func (c *Compiler) measuredRules(s *Session) map[string][]uint32 {
	ids := map[string][]uint32{}
	c.appendMeasuredRules(s, ids)
	return ids
}

// appendMeasuredRules appends the rules s's URRs measure to ids, by the module
// that counts them, and registers their owners in the usage work. The caller
// holds the lock.
func (c *Compiler) appendMeasuredRules(s *Session, ids map[string][]uint32) {
	// New and modified sessions are already queued. Register before reading,
	// so later dirty notifications can select them without an eager id-space
	// allocation during establishment.
	c.ownUsage(s)
	c.appendRuleIDs(s, ids)
}

// appendRuleIDs appends the rules s's URRs measure to ids, by the module that
// counts them, without registering their owners: an establishment's baseline
// reading comes before the session's first tick, and must not allocate the
// owner pages that tick's reading does. The caller holds the lock.
func (c *Compiler) appendRuleIDs(s *Session, ids map[string][]uint32) {
	for _, p := range pdrsInOrder(s) {
		if module, ok := c.countedModule(p); ok {
			ids[module] = append(ids[module], p.actionID)
		}
	}
}

// decide updates every URR's bookkeeping and returns the reports they owe, and
// whether any of them is enforcing something the dataplane has not been told
// yet. The caller holds the lock.
//
// URRs are judged one linked group at a time (8.2.55): a URR and the URRs it
// links to, directly or through others, are one group, and when any member owes
// a report the group is reported whole -- each member's own window, all under
// the one UR-SEQN the group shares (8.2.71). A URR with no link is a group of
// one and is reported exactly as it was before linking existed.
//
// A member whose triggers carry LIUSA (8.2.19) is the exception that proves the
// link: it is reported through the link, never on its own measurement, so it
// owes nothing itself and the group is due only where another member is. Its
// window still moves with the group's report, and its own limits still stop the
// traffic (quotaReached above), which is what the SMF reads in the report.
//
// markers are the End Markers that arrived since the last tick: a URR that
// asks for REEMR is due when one came in on a PDR it measures, from its first
// tick on -- an End Marker is an event, not a measurement, so it needs no
// baseline -- and a report due for another reason carries it too.
func (c *Compiler) decide(s *Session, counts readings, markers map[endMarkerKey]bool, now time.Time) ([]Report, bool) {
	var reports []Report
	stopped := false
	for _, members := range c.linkedGroups(s) {
		// One tick's reading per member, and what each owes from it.
		type memberState struct {
			uid            uint32
			trigger        Trigger
			due            bool
			endMarker      bool
			up, down       Usage // the window's usage
			rawUp, rawDown Usage // the cumulative reading, the next window's base
			window         time.Duration
			first, last    time.Time
		}
		// On the stack for the groups a session has in practice: this runs
		// for every measured session every tick.
		var held [4]memberState
		states := held[:0]
		anyDue := false
		for _, uid := range members {
			u := s.URRs().at(uid)
			l := c.limits(u)
			up, down, first, last := c.countsOf(s, uid, counts)
			st := memberState{uid: uid, rawUp: up, rawDown: down}
			st.endMarker = c.endMarkerArrived(s, uid, markers)
			if !u.baselined {
				// Provisioning takes its base before the rules go in
				// (baselineUsage, rebaseUsage). A URR still without one takes
				// this first reading as its baseline, not its usage.
				// It owes nothing itself, but the group it belongs to may
				// still be reported, and then it is carried with a zero window.
				u.baselined = true
				u.reported, u.lastUp, u.lastDown = stampOf(now), up, down
				u.deliveredUp, u.deliveredDown, u.deliveredAt = up, down, stampOf(now)
				if st.endMarker && !l.linkedReporting {
					st.trigger, st.due, anyDue = TriggerEndMarker, true, true
				}
				states = append(states, st)
				continue
			}
			window := now.Sub(u.reported.time())
			if window < 0 {
				window = 0
			}
			upWindow, downWindow := up.since(u.lastUp), down.since(u.lastDown)
			if !first.IsZero() && !last.Before(first) {
				// This reading counted packets: it is the window's first
				// activity when the window has none yet, and it is its last one.
				u.stamped = true
				if u.windowFirst.IsZero() {
					u.windowFirst = stampOf(first)
				}
				u.windowLast = stampOf(last)
			}
			// The time a window's traffic ran is what a time limit is measured
			// against -- the window's own first counted packet to its own last
			// one, the same base the volume limits use, with the idle between
			// them taken out. A graph whose counters carry no stamp at all
			// falls back to the window's length, the number the clock gives
			// while the traffic runs.
			windowActive := window
			if u.stamped {
				windowActive = 0
				if !u.windowFirst.IsZero() {
					windowActive = time.Duration(u.windowLast - u.windowFirst)
				}
			}
			st.up, st.down = upWindow, downWindow
			st.window = window
			st.first, st.last = windowTimes(u.windowFirst.time(), u.windowLast.time(), upWindow, downWindow)
			// A limit that is reached stops the traffic whether or not it is
			// the reason this report is going: a period that ends in the same
			// window as a quota must not swallow the enforcement.
			if l.quotaReached(upWindow, downWindow, windowActive) && !u.enforcing {
				u.enforcing = true
				stopped = true
			}
			trigger, due := l.due(upWindow, downWindow, window, windowActive)
			if l.linkedReporting {
				// LIUSA (8.2.19): this URR's report is the link's, owed when a
				// URR it is linked to is due, so its own triggers generate
				// nothing. Its window is still what the group's report carries
				// for it, and it is still opened by that report below.
				trigger, due = 0, false
			}
			if !due && st.endMarker && !l.linkedReporting {
				trigger, due = TriggerEndMarker, true
			}
			st.trigger, st.due = trigger, due
			if due {
				anyDue = true
			}
			states = append(states, st)
		}
		if !anyDue {
			continue
		}
		// The group is reported whole: the first member in order that is due
		// leads (its reason is the group's), the rest are carried with it, and
		// all of them share the group's one UR-SEQN -- the lowest id's, so it
		// is the same sequence however the members are ordered.
		seqn := s.URRs().at(members[0]).seqn
		lead := 0
		for i := range states {
			if states[i].due {
				lead = i
				break
			}
		}
		l := states[lead]
		r := Report{
			SEID: s.LocalSEID, CPSEID: s.CPSEID, Peer: c.peerNames[s.peerID()], URRID: l.uid,
			Trigger: l.trigger, Seqn: seqn,
			Up: l.up, Down: l.down,
			Duration: l.window, First: l.first, Last: l.last, Enforcing: s.URRs().at(l.uid).enforcing,
			RawUp: l.rawUp, RawDown: l.rawDown, DecidedAt: now, EndMarker: l.endMarker,
			rawShift: s.usageShift(l.uid),
		}
		for i, st := range states {
			if i == lead {
				continue
			}
			r.Linked = append(r.Linked, LinkedUsage{
				URRID: st.uid, Up: st.up, Down: st.down,
				Duration: st.window, First: st.first, Last: st.last,
				Enforcing: s.URRs().at(st.uid).enforcing,
				RawUp:     st.rawUp, RawDown: st.rawDown, EndMarker: st.endMarker,
				rawShift: s.usageShift(st.uid),
			})
			if s.URRs().at(st.uid).enforcing {
				r.Enforcing = true
			}
		}
		// The report opens every member's next window, and it is the SMF's
		// message that carries this usage: the counters are not reset (the
		// dataplane knows nothing of reports), so the base is what moves -- and
		// with it the window's own stamps, which the next tick writes afresh.
		// Where it was is kept with the report, for a report the SMF never
		// gets (Unreport).
		for _, st := range states {
			u := s.URRs().at(st.uid)
			r.bases = append(r.bases, urrBase{uid: st.uid, reported: u.reported, lastUp: u.lastUp,
				lastDown: u.lastDown, windowFirst: u.windowFirst, windowLast: u.windowLast,
				shift: s.usageShift(st.uid)})
			u.reported, u.lastUp, u.lastDown = stampOf(now), st.rawUp, st.rawDown
			u.windowFirst, u.windowLast = 0, 0
		}
		reports = append(reports, r)
		s.URRs().at(members[0]).seqn++
	}
	return reports, stopped
}

// linkedGroups yields a session's URRs as linked groups: the connected
// components of the Linked URR ID edges (8.2.55), each group's members sorted
// low to high, and the groups in order of their first member, so a session
// reports them in one order whatever the map's is. The link is undirected for
// grouping -- a URR "Y" may itself link to more URRs, and 5.2.2.4 makes the
// group everything reachable from any of them. A URR with no link is a group of
// one. A yielded group is valid only until the next one. The caller holds the
// lock.
//
// This runs for every measured session every tick, so it holds nothing on the
// session: with no links at all -- the usual session -- each URR is yielded
// alone, and only a session with links has its groups built. It is one call
// so that it inlines and a range over it keeps its body on the stack.
func (c *Compiler) linkedGroups(s *Session) iter.Seq2[int, []uint32] {
	return func(yield func(int, []uint32) bool) { c.walkLinkedGroups(s, yield) }
}

func (c *Compiler) walkLinkedGroups(s *Session, yield func(int, []uint32) bool) {
	linked := false
	for _, u := range s.URRs().all() {
		if c.limits(u).linked.len() != 0 {
			linked = true
			break
		}
	}
	if !linked {
		var one [1]uint32
		i := 0
		for id := range s.URRs().ordered() {
			one[0] = id
			if !yield(i, one[:]) {
				return
			}
			i++
		}
		return
	}
	for i, g := range c.buildLinkedGroups(s) {
		if !yield(i, g) {
			return
		}
	}
}

func (c *Compiler) buildLinkedGroups(s *Session) [][]uint32 {
	ids := urrIDsInOrder(s)
	parent := make(map[uint32]uint32, len(ids))
	for _, id := range ids {
		parent[id] = id
	}
	var find func(uint32) uint32
	find = func(x uint32) uint32 {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	for _, id := range ids {
		for _, lid := range c.linked(s.URRs().at(id)) {
			if _, ok := parent[lid]; ok {
				// resolve refuses a link the session cannot resolve, so a
				// missing one here is a session that never compiled; the guard
				// keeps such a link from inventing a group.
				parent[find(id)] = find(lid)
			}
		}
	}
	grouped := make(map[uint32][]uint32, len(ids))
	for _, id := range ids {
		root := find(id)
		grouped[root] = append(grouped[root], id)
	}
	groups := make([][]uint32, 0, len(grouped))
	for _, g := range grouped {
		groups = append(groups, g)
	}
	slices.SortFunc(groups, func(a, b []uint32) int { return cmp.Compare(a[0], b[0]) })
	return groups
}

// windowTimes are the stamps a report carries: the window's own first packet
// and the reading's last one, and none at all when the window counted nothing
// -- the dataplane's last stamp outlives the window that wrote it, and a report
// must not claim it as this window's.
func windowTimes(first, last time.Time, up, down Usage) (time.Time, time.Time) {
	if up.Packets == 0 && down.Packets == 0 {
		return time.Time{}, time.Time{}
	}
	return first, last
}

// countsOf is what the rules a URR measures have counted, per direction: the
// sum of their counters, keyed by each rule's own ActionId, and the window's
// own stamps: the earliest first packet and the latest last one among them. The
// caller holds the lock.
func (c *Compiler) countsOf(s *Session, uid uint32, counts readings) (up, down Usage, first, last time.Time) {
	for _, p := range pdrsInOrder(s) {
		if p.actionID == 0 || !slices.Contains(c.st.ids(&p.urrIDs), uid) {
			continue
		}
		dir := c.direction(p)
		if dir.Counters == "" {
			continue
		}
		cell := counts(p.actionID, p.downlink())
		if !p.downlink() {
			up = up.add(cell.Usage)
		} else {
			down = down.add(cell.Usage)
		}
		// The stamps of the rules that counted in this tick -- the ones whose
		// first stamp is set, because a reading clears it -- give the earliest
		// first packet and the latest last one. A rule that counted nothing
		// keeps its last stamp from an earlier tick, and that one is not this
		// window's.
		if !cell.First.IsZero() {
			if first.IsZero() || cell.First.Before(first) {
				first = cell.First
			}
			if cell.Last.After(last) {
				last = cell.Last
			}
		}
	}
	return up, down, first, last
}

// quotaReached reports whether a quota this URR measures is used up: the
// enforcement is the UPF's own doing (5.2.2.2.1), so the traffic stops whether
// or not the SMF asked for a report of it. windowActive is the time the
// window's traffic ran (for a time quota) and the counters are the window's.
func (l *urrLimits) quotaReached(up, down Usage, windowActive time.Duration) bool {
	if l.onVolQuota && l.volume && l.volQuota.reached(up.Octets, down.Octets) {
		return true
	}
	return l.onTimeQuota && l.duration && l.hasTimeQuota && windowActive >= l.timeQuota
}

// due is the reason this URR owes a report now, if it owes one: its period has
// passed, or a limit it measures is reached. window is the clock's length since
// the last report (what a period means) and windowActive the time the window's
// traffic ran (what a time limit means). The triggers are tried in the URR's
// own order, so a window that satisfies several reports the first of them.
func (l *urrLimits) due(up, down Usage, window, windowActive time.Duration) (Trigger, bool) {
	if l.periodic && window >= l.period {
		return TriggerPeriod, true
	}
	if l.onVolumeTh && l.volume && l.volThreshold.reached(up.Octets, down.Octets) {
		return TriggerVolumeThreshold, true
	}
	if l.onTimeTh && l.duration && l.hasTimeTh && windowActive >= l.timeThreshold {
		return TriggerTimeThreshold, true
	}
	if l.onVolQuota && l.volume && l.volQuota.reached(up.Octets, down.Octets) {
		return TriggerVolumeQuota, true
	}
	if l.onTimeQuota && l.duration && l.hasTimeQuota && windowActive >= l.timeQuota {
		return TriggerTimeQuota, true
	}
	return 0, false
}

// urrIDsInOrder is a session's URR ids, low to high: a session with several
// URRs reports them in one order whatever the map's is.
func urrIDsInOrder(s *Session) []uint32 {
	return s.URRs().ids()
}

// windowBase is which reading a window opens from (windowsOf): the base of the
// last report, delivered or not, or the last reading the SMF was told up to.
type windowBase int

const (
	sinceReport windowBase = iota
	sinceDelivery
)

// urrWindow is one URR's window as of a reading: the usage since its last
// report, and the cumulative reading the next window would start from.
type urrWindow struct {
	uid         uint32
	seqn        uint32 // the UR-SEQN the report carries: the group's
	up, down    Usage
	rawUp       Usage // the cumulative reading, the next window's base
	rawDown     Usage
	duration    time.Duration
	first, last time.Time
	groupLeader uint32
	reportedAt  stamp // the URR's base time when read: a tick that reported since has moved it
}

// baselineUsage sets the base of every URR an establishment provisions from
// the counters of the rules that measure it, before the transaction that
// installs them. Read then, the cells hold exactly what the previous holder of
// each ActionId counted (the cells outlive an erased entry, and the pool
// reissues ids only after the grace period, so nothing is still adding to
// them); that reading is the base the first window is measured from, and the
// usage between provisioning and the first tick is reported instead of lost.
// The reading opens the window's stamps too, so its first packet is the first
// one counted after the rule went in. Session-major counts in cells the
// session's own slot owns, reset when the slot is assigned and unreachable by
// action id before the transaction: its base is zero without a reading.
//
// The caller calls it after the compile has allocated the rules' ActionIds and
// before the transaction that installs them commits, so no packet of this
// session can have been counted yet.
//
// scale: one session's PDRs (capped by -max-pdrs) and URRs (-max-records),
// with one batched reading per counting module through the shared read batch;
// nothing walks the sessions.
func (c *Compiler) baselineUsage(ctx context.Context, s *Session) error {
	c.mu.Lock()
	_, native := c.target.(sessionTarget)
	reader := c.counters
	var ids map[string][]uint32
	if !native && reader != nil {
		ids = map[string][]uint32{}
		c.appendRuleIDs(s, ids)
	}
	c.mu.Unlock()
	if !native && reader == nil {
		// A stand-in applier has no counter reader (Evaluate says so when a
		// session is evaluated): there is nothing to read, and the first
		// reading stays the fallback base it always was.
		return nil
	}
	counts := readings(func(uint32, bool) reading { return reading{} })
	if len(ids) > 0 {
		var err error
		counts, err = readRules(ctx, func(ctx context.Context, module string, rules []uint32) ([]bess.RuleCount, error) {
			return c.reads.read(ctx, reader, module, rules)
		}, ids)
		if err != nil {
			return err
		}
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range s.URRs().all() {
		if u.baselined {
			continue
		}
		up, down, _, _ := c.countsOf(s, u.id, counts)
		u.baselined = true
		u.reported, u.lastUp, u.lastDown = stampOf(now), up, down
		u.deliveredUp, u.deliveredDown, u.deliveredAt = up, down, stampOf(now)
	}
	return nil
}

// usageDelta is a signed change to cumulative readings when a modification
// changes which cells a URR sums: newReading - oldReading. Magnitudes are
// unsigned; a set bit in negative selects subtraction for that counter.
type usageDelta struct {
	up, down Usage
	negative uint8
}

const (
	deltaUpPackets uint8 = 1 << iota
	deltaUpOctets
	deltaDownPackets
	deltaDownOctets
)

const maxUsageCounter = ^uint64(0)

func usageDifference(now, before uint64) (mag uint64, subtract bool) {
	if now >= before {
		return now - before, false
	}
	return before - now, true
}

// usageDeltaBetween is the signed change from the old cells' sum to the new
// cells' sum.
func usageDeltaBetween(oldUp, oldDown, newUp, newDown Usage) usageDelta {
	var d usageDelta
	var subtract bool
	d.up.Packets, subtract = usageDifference(newUp.Packets, oldUp.Packets)
	if subtract {
		d.negative |= deltaUpPackets
	}
	d.up.Octets, subtract = usageDifference(newUp.Octets, oldUp.Octets)
	if subtract {
		d.negative |= deltaUpOctets
	}
	d.down.Packets, subtract = usageDifference(newDown.Packets, oldDown.Packets)
	if subtract {
		d.negative |= deltaDownPackets
	}
	d.down.Octets, subtract = usageDifference(newDown.Octets, oldDown.Octets)
	if subtract {
		d.negative |= deltaDownOctets
	}
	return d
}

func addSignedUsage(a, b uint64, subA, subB bool) (mag uint64, subtract bool) {
	if a == 0 {
		return b, b != 0 && subB
	}
	if b == 0 {
		return a, subA
	}
	if subA == subB {
		if a > maxUsageCounter-b {
			return maxUsageCounter, subA
		}
		return a + b, subA
	}
	if a > b {
		return a - b, subA
	}
	if b > a {
		return b - a, subB
	}
	return 0, false
}

// addUsageDeltas adds two signed shifts, saturating instead of wrapping.
func addUsageDeltas(a, b usageDelta) usageDelta {
	var d usageDelta
	var subtract bool
	d.up.Packets, subtract = addSignedUsage(a.up.Packets, b.up.Packets,
		a.negative&deltaUpPackets != 0, b.negative&deltaUpPackets != 0)
	if subtract {
		d.negative |= deltaUpPackets
	}
	d.up.Octets, subtract = addSignedUsage(a.up.Octets, b.up.Octets,
		a.negative&deltaUpOctets != 0, b.negative&deltaUpOctets != 0)
	if subtract {
		d.negative |= deltaUpOctets
	}
	d.down.Packets, subtract = addSignedUsage(a.down.Packets, b.down.Packets,
		a.negative&deltaDownPackets != 0, b.negative&deltaDownPackets != 0)
	if subtract {
		d.negative |= deltaDownPackets
	}
	d.down.Octets, subtract = addSignedUsage(a.down.Octets, b.down.Octets,
		a.negative&deltaDownOctets != 0, b.negative&deltaDownOctets != 0)
	if subtract {
		d.negative |= deltaDownOctets
	}
	return d
}

func negateUsageDelta(d usageDelta) usageDelta {
	out := d
	out.negative = 0
	if d.up.Packets != 0 && d.negative&deltaUpPackets == 0 {
		out.negative |= deltaUpPackets
	}
	if d.up.Octets != 0 && d.negative&deltaUpOctets == 0 {
		out.negative |= deltaUpOctets
	}
	if d.down.Packets != 0 && d.negative&deltaDownPackets == 0 {
		out.negative |= deltaDownPackets
	}
	if d.down.Octets != 0 && d.negative&deltaDownOctets == 0 {
		out.negative |= deltaDownOctets
	}
	return out
}

// subUsageDeltas is now - then.
func subUsageDeltas(now, then usageDelta) usageDelta {
	return addUsageDeltas(now, negateUsageDelta(then))
}

func (d usageDelta) isZero() bool {
	return d.up.Packets == 0 && d.up.Octets == 0 && d.down.Packets == 0 && d.down.Octets == 0
}

func applyUsageDelta(v, mag uint64, subtract bool) uint64 {
	if subtract {
		if v < mag {
			return 0
		}
		return v - mag
	}
	if v > maxUsageCounter-mag {
		return maxUsageCounter
	}
	return v + mag
}

// applyUp translates an uplink reading from before this shift to after it.
func (d usageDelta) applyUp(u Usage) Usage {
	return Usage{
		Packets: applyUsageDelta(u.Packets, d.up.Packets, d.negative&deltaUpPackets != 0),
		Octets:  applyUsageDelta(u.Octets, d.up.Octets, d.negative&deltaUpOctets != 0),
	}
}

// applyDown translates a downlink reading from before this shift to after it.
func (d usageDelta) applyDown(u Usage) Usage {
	return Usage{
		Packets: applyUsageDelta(u.Packets, d.down.Packets, d.negative&deltaDownPackets != 0),
		Octets:  applyUsageDelta(u.Octets, d.down.Octets, d.negative&deltaDownOctets != 0),
	}
}

// usageShift is the cumulative cell-set change of one URR. The caller holds
// the compiler's lock.
func (s *Session) usageShift(uid uint32) usageDelta {
	if s.ext == nil || s.ext.usageShifts == nil {
		return usageDelta{}
	}
	return s.ext.usageShifts[uid]
}

func (s *Session) addUsageShift(uid uint32, delta usageDelta) {
	if delta.isZero() {
		return
	}
	next := addUsageDeltas(s.usageShift(uid), delta)
	if next.isZero() {
		if s.ext != nil && s.ext.usageShifts != nil {
			delete(s.ext.usageShifts, uid)
		}
		return
	}
	r := s.rareMut()
	if r.usageShifts == nil {
		r.usageShifts = map[uint32]usageDelta{}
	}
	r.usageShifts[uid] = next
}

// usageCell is one counting module's rule cell: the module that counts a
// PDR and the ActionId its counter is keyed by.
type usageCell struct {
	module   string
	actionID uint32
}

// countedCell is a usageCell in the direction a PDR reads its bank from.
type countedCell struct {
	usageCell
	down bool
}

// measuredCells returns, by URR id, the counted cells the PDRs naming it
// measure, and the set of every cell measured by any URR. countedModule is the
// same predicate a tick reads and countsOf sums, so the cells here are exactly
// the ones a report's reading would name.
func (c *Compiler) measuredCells(pdrs iter.Seq2[uint16, *pdr]) (map[uint32]map[countedCell]bool, map[usageCell]bool) {
	byURR := map[uint32]map[countedCell]bool{}
	all := map[usageCell]bool{}
	for _, p := range pdrs {
		module, ok := c.countedModule(p)
		if !ok {
			continue
		}
		cell := countedCell{usageCell{module: module, actionID: p.actionID}, p.downlink()}
		all[cell.usageCell] = true
		for _, uid := range c.st.ids(&p.urrIDs) {
			set := byURR[uid]
			if set == nil {
				set = map[countedCell]bool{}
				byURR[uid] = set
			}
			set[cell] = true
		}
	}
	return byURR, all
}

func sameCells(a, b map[countedCell]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for cell := range a {
		if !b[cell] {
			return false
		}
	}
	return true
}

func clampUsage(v, limit Usage) Usage {
	v.Packets = min(v.Packets, limit.Packets)
	v.Octets = min(v.Octets, limit.Octets)
	return v
}

// rebaseBase moves a window's base from oldReading to newReading when the
// rules it sums change, keeping as much of the window as the new cells can
// represent. A removed rule's counters cannot be represented, so each field
// is clamped to the new reading; the remaining cells' usage is kept rather
// than turning the whole window into zero.
func rebaseBase(oldReading, newReading, base Usage) Usage {
	window := oldReading.since(base)
	return Usage{
		Packets: newReading.Packets - min(window.Packets, newReading.Packets),
		Octets:  newReading.Octets - min(window.Octets, newReading.Octets),
	}
}

// rebaseUsage adjusts the bases of already-baselined URRs after a modification
// changed which counted cells they sum, and opens the first window of a URR
// the modification provisions, using a reading taken before the transaction
// that installs the changed rules. Without it a cell a modification adds
// carries its inherited totals -- the previous holder of its ActionId, or the
// counts it already had under another URR -- into a window whose base never
// included them, and the SMF is billed usage the URR never measured, or usage
// between provisioning and the first tick is lost. A session-major slot the
// transaction assigns is reset by the appliance, so its added cell reads zero.
//
// The cells that already existed under any old URR are read without opening a
// new window (peek), so another URR's first-packet stamps survive; a cell no old
// URR counted is read with the restart the establishment uses, clearing stale
// stamps. A dataplane without a peek reading is read the ordinary way, like the
// DDN path.
//
// A Query URR or QAURR in the same request read its window before this
// transaction over the old cells; its raw readings are translated into the new
// cells' coordinate too, so advanceAfter does not move the base back.
//
// scale: one session's PDRs before and after (bounded by -max-pdrs), and at most
// two reads per counting module (peek for existing cells, restart for fresh
// ones); no sessions walk and nothing is retained after the adjustment.
func (c *Compiler) rebaseUsage(ctx context.Context, s *Session, before *modelSnapshot, queried []urrWindow) error {
	c.mu.Lock()
	if s.released {
		c.mu.Unlock()
		return nil
	}
	reader := c.counters
	peek := c.peek
	oldCells, oldAll := c.measuredCells(before.pdrs().all())
	newCells, _ := c.measuredCells(pdrsInOrder(s))
	changed := map[uint32]bool{}
	affected := map[uint32]bool{}
	for uid, u := range s.URRs().all() {
		if !u.baselined {
			// A modification provisioned it: take its first base from the
			// cells before this transaction, so usage after provisioning is
			// reported rather than treated as the base.
			affected[uid] = true
			continue
		}
		if sameCells(oldCells[uid], newCells[uid]) {
			continue
		}
		changed[uid] = true
		affected[uid] = true
	}
	for _, w := range queried {
		if !sameCells(oldCells[w.uid], newCells[w.uid]) {
			affected[w.uid] = true
		}
	}
	cells := map[countedCell]bool{}
	for uid := range affected {
		for cell := range oldCells[uid] {
			cells[cell] = true
		}
		for cell := range newCells[uid] {
			cells[cell] = true
		}
	}
	c.mu.Unlock()
	if len(affected) == 0 || reader == nil {
		return nil
	}
	// Cells an old URR already counted keep their stamps and are peeked; a cell
	// no old URR counted is fresh to the reporting side and restarts its first
	// packet stamp (or falls back to a restart read without a peek reader).
	restart, preserve := map[string][]uint32{}, map[string][]uint32{}
	seen := map[usageCell]bool{}
	for cell := range cells {
		if seen[cell.usageCell] {
			continue
		}
		seen[cell.usageCell] = true
		if oldAll[cell.usageCell] && peek != nil {
			preserve[cell.module] = append(preserve[cell.module], cell.actionID)
		} else {
			restart[cell.module] = append(restart[cell.module], cell.actionID)
		}
	}
	for _, ids := range restart {
		slices.Sort(ids)
	}
	for _, ids := range preserve {
		slices.Sort(ids)
	}
	cellReadings := map[usageCell]reading{}
	readCells := func(byModule map[string][]uint32, appendRead bool) error {
		for module, ids := range byModule {
			for start := 0; start < len(ids); start += countChunk {
				chunk := ids[start:min(start+countChunk, len(ids))]
				var got []bess.RuleCount
				var err error
				if appendRead {
					got, err = c.reads.read(ctx, reader, module, chunk)
				} else {
					got, err = peek.PeekRuleCounts(ctx, module, chunk...)
				}
				if err != nil {
					return fmt.Errorf("reading %s: %w", module, err)
				}
				for _, rule := range got {
					cellReadings[usageCell{module: module, actionID: rule.ActionID}] = readingOf(rule)
				}
			}
		}
		return nil
	}
	if err := readCells(restart, true); err != nil {
		return err
	}
	if err := readCells(preserve, false); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.released {
		return nil
	}
	sum := func(set map[countedCell]bool) (up, down Usage) {
		for cell := range set {
			r := cellReadings[cell.usageCell].Usage
			if cell.down {
				down = down.add(r)
			} else {
				up = up.add(r)
			}
		}
		return up, down
	}
	type cellSum struct {
		oldUp, oldDown, newUp, newDown Usage
		delta                          usageDelta
	}
	sums := map[uint32]cellSum{}
	for uid := range affected {
		oldUp, oldDown := sum(oldCells[uid])
		newUp, newDown := sum(newCells[uid])
		sums[uid] = cellSum{
			oldUp: oldUp, oldDown: oldDown, newUp: newUp, newDown: newDown,
			delta: usageDeltaBetween(oldUp, oldDown, newUp, newDown),
		}
	}
	now := time.Now()
	for uid := range affected {
		u := s.URRs().at(uid)
		if u == nil || u.baselined {
			continue
		}
		cs := sums[uid]
		u.baselined = true
		u.reported, u.lastUp, u.lastDown = stampOf(now), cs.newUp, cs.newDown
		u.deliveredUp, u.deliveredDown, u.deliveredAt = cs.newUp, cs.newDown, stampOf(now)
	}
	for uid := range changed {
		u := s.URRs().at(uid)
		if u == nil || !u.baselined {
			continue
		}
		cs := sums[uid]
		u.lastUp = rebaseBase(cs.oldUp, cs.newUp, u.lastUp)
		u.lastDown = rebaseBase(cs.oldDown, cs.newDown, u.lastDown)
		u.deliveredUp = rebaseBase(cs.oldUp, cs.newUp, u.deliveredUp)
		u.deliveredDown = rebaseBase(cs.oldDown, cs.newDown, u.deliveredDown)
		s.addUsageShift(uid, cs.delta)
	}
	for i := range queried {
		cs, ok := sums[queried[i].uid]
		if !ok {
			continue
		}
		queried[i].rawUp = clampUsage(cs.delta.applyUp(queried[i].rawUp), cs.newUp)
		queried[i].rawDown = clampUsage(cs.delta.applyDown(queried[i].rawDown), cs.newDown)
	}
	return nil
}

// windowsOf reads the counters of the URRs a session holds and returns the
// requested ones' windows, in id order (nil asks for every URR). It is what a
// report the CP function asked for -- or the session's end -- is made of: the
// usage since the URR's last report, under the group's UR-SEQN (8.2.71).
//
// A URR with no base yet -- one whose provisioning could not read the
// counters, so its cells may hold another rule's totals -- reports an empty
// window: usage under-reported, never invented, as everywhere in this file.
// Counters that cannot be read are an error and the caller sends no report:
// one built from nothing would be a figure the SMF bills.
//
// It changes nothing in the model: a window the SMF is told about opens the
// next one only when the message that carried it has been answered
// (advanceAfter).
//
// base says which reading a window opens from: sinceReport for a window the
// caller is about to send (the last report's base, whether or not that report
// has been delivered yet), sinceDelivery for the session's last window, which
// must carry what the SMF has not been told rather than what the queue already
// holds (finding 20).
func (c *Compiler) windowsOf(ctx context.Context, s *Session, uids []uint32, now time.Time, base windowBase) ([]urrWindow, error) {
	c.mu.Lock()
	ids := c.measuredRules(s)
	c.mu.Unlock()
	if len(ids) > 0 && c.counters == nil {
		return nil, errNoCounters
	}
	reader := c.counters
	counts, err := readRules(ctx, func(ctx context.Context, module string, rules []uint32) ([]bess.RuleCount, error) {
		return c.reads.read(ctx, reader, module, rules)
	}, ids)
	if err != nil {
		return nil, err
	}
	return c.windowsFrom(s, uids, now, base, counts), nil
}

// windowsFrom is windowsOf with the reading already in hand: a deletion whose
// erase reported the counters (BESS D-210) builds the same windows with no
// get_counts call.
func (c *Compiler) windowsFrom(s *Session, uids []uint32, now time.Time, base windowBase, counts readings) []urrWindow {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []urrWindow
	for _, members := range c.linkedGroups(s) {
		seqn := s.URRs().at(members[0]).seqn
		for _, uid := range members {
			if uids != nil && !slices.Contains(uids, uid) {
				continue
			}
			u := s.URRs().at(uid)
			nowUp, nowDown, f, l := c.countsOf(s, uid, counts)
			fromUp, fromDown, fromAt := u.lastUp, u.lastDown, u.reported
			if base == sinceDelivery {
				// The session is ending: what the SMF has not been told is the
				// window, whatever the queue still holds (finding 20).
				fromUp, fromDown, fromAt = u.deliveredUp, u.deliveredDown, u.deliveredAt
			}
			w := urrWindow{
				uid: uid, seqn: seqn, rawUp: nowUp, rawDown: nowDown,
				duration: max(now.Sub(fromAt.time()), 0), groupLeader: members[0], reportedAt: u.reported,
			}
			if u.baselined {
				w.up, w.down = nowUp.since(fromUp), nowDown.since(fromDown)
				first, last := u.windowFirst.time(), u.windowLast.time()
				if !f.IsZero() && !l.Before(f) {
					if first.IsZero() {
						first = f
					}
					last = l
				}
				w.first, w.last = windowTimes(first, last, w.up, w.down)
			}
			out = append(out, w)
		}
	}
	slices.SortFunc(out, func(a, b urrWindow) int { return cmp.Compare(a.uid, b.uid) })
	return out
}

// usageReports is the windows as Usage Report IEs of the message type typ,
// under one trigger.
func usageReports(typ ie.IEType, trigger Trigger, windows []urrWindow) []*ie.IE {
	out := make([]*ie.IE, 0, len(windows))
	for _, w := range windows {
		out = append(out, usageReportIE(typ, w.uid, w.seqn, trigger, false, w.up, w.down, w.duration, w.first, w.last))
	}
	return out
}

// advanceAfter opens the next window of every URR a report was sent for: the
// report carried the usage since the base, so the base moves to the reading
// the report was made from, and the group's UR-SEQN moves on once (the same
// rule decide applies to a report of its own). It is called after the message
// that carried the report was accepted, so a refused modification leaves the
// SMF's next report covering the usage this one did not deliver.
func (c *Compiler) advanceAfter(s *Session, windows []urrWindow, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	bumped := map[uint32]bool{}
	for _, w := range windows {
		u := s.URRs().at(w.uid)
		if u == nil || u.reported != w.reportedAt {
			// Gone, or a reporting tick reported it since this reading: moving
			// the base back would report the same usage twice.
			continue
		}
		u.baselined = true
		u.reported, u.lastUp, u.lastDown = stampOf(now), w.rawUp, w.rawDown
		u.deliveredUp, u.deliveredDown, u.deliveredAt = w.rawUp, w.rawDown, stampOf(now)
		u.windowFirst, u.windowLast = 0, 0
		if lead := s.URRs().at(w.groupLeader); lead != nil && !bumped[w.groupLeader] {
			bumped[w.groupLeader] = true
			lead.seqn++
		}
	}
	c.scheduleUsage(s)
}

// Unreport takes back the decision of a report that will never be sent -- the
// session's queue had no room for it -- while it is still the latest its URRs
// made: their base, window stamps and the group's UR-SEQN go back to where the
// report found them, so the next tick decides that usage again rather than
// losing it, and the SMF sees no gap in the sequence. A report something later
// has already moved past (a modification that carried the window, a later
// tick) cannot be taken back, and the answer is false: the caller keeps its
// usage some other way (Report.Absorb).
func (c *Compiler) Unreport(r Report) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[r.SEID]
	if s == nil || len(r.bases) == 0 {
		return false
	}
	for _, b := range r.bases {
		if u := s.URRs().at(b.uid); u == nil || u.reported != stampOf(r.DecidedAt) {
			return false
		}
	}
	for _, b := range r.bases {
		u := s.URRs().at(b.uid)
		delta := subUsageDeltas(s.usageShift(b.uid), b.shift)
		u.reported = b.reported
		u.lastUp, u.lastDown = delta.applyUp(b.lastUp), delta.applyDown(b.lastDown)
		u.windowFirst, u.windowLast = b.windowFirst, b.windowLast
	}
	if holder := s.URRs().at(r.bases[0].uid); holder.seqn == r.Seqn+1 {
		holder.seqn--
	}
	c.queueUsage(s)
	c.scheduleUsage(s)
	return true
}

// ConfirmReport moves the delivered base of the URRs a report carried: the
// message that carried them was accepted, so the SMF has now been told that
// usage. decide moves lastUp/lastDown when a report is *decided*, because the
// queue holds it and the next tick must not report the same usage twice; this
// pair moves only here (and in advanceAfter, for a report a modification
// carried), so a session that ends while a report is still queued is reported
// from the last delivered reading and the usage that report held is not lost
// (docs/claims.md, finding 20).
//
// A session's reports are delivered in order -- the loop sends the head of the
// session's queue and holds the rest behind it -- so a delivery never moves the
// base back; a report whose URR is gone (the SMF removed it) moves nothing.
func (c *Compiler) ConfirmReport(ctx context.Context, r Report) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[r.SEID]
	if s == nil {
		return
	}
	delivered := func(uid uint32, up, down Usage, atReport usageDelta) {
		u := s.URRs().at(uid)
		if u == nil {
			return
		}
		delta := subUsageDeltas(s.usageShift(uid), atReport)
		up, down = delta.applyUp(up), delta.applyDown(down)
		u.deliveredUp, u.deliveredDown, u.deliveredAt = up, down, stampOf(r.DecidedAt)
	}
	delivered(r.URRID, r.RawUp, r.RawDown, r.rawShift)
	for _, l := range r.Linked {
		delivered(l.URRID, l.RawUp, l.RawDown, l.rawShift)
	}
}

// terminationReports is the Usage Report IE of every URR of a session that is
// ending, for the Session Deletion Response: "the UP function shall report the
// usage of each URR to the CP function in the Session Deletion Response"
// (TS 29.244 5.2.2.3.1, Table 7.5.7.2-1), trigger TERMR. It is what an SMF
// bills a session's last window from -- nothing else carries it, because the
// URR goes with the session. The reading happens before the dataplane erases
// the session's rules; the caller sends the answer only if the erase succeeds.
// The caller calls it for a session with a URR.
func (c *Compiler) terminationReports(ctx context.Context, s *Session, now time.Time) ([]*ie.IE, error) {
	windows, err := c.windowsOf(ctx, s, nil, now, sinceDelivery)
	if err != nil {
		return nil, err
	}
	return usageReports(ie.UsageReportWithinSessionDeletionResponse, TriggerTermination, windows), nil
}

// terminationReportsFrom builds the deletion's usage report from what the
// erase reported (BESS D-210), instead of reading the counters before it. The
// caller calls it for a session with a URR, after the erase applied: the
// session is still in the model, so the windows are the ones terminationReports
// builds from a read at the same moment.
func (c *Compiler) terminationReportsFrom(s *Session, now time.Time, observed []bess.Observed, resource string) []*ie.IE {
	var up, down []bess.RuleCount
	found := false
	for _, o := range observed {
		if o.Resource != resource {
			continue
		}
		found = true
		var err error
		up, down, err = bess.SessionEraseCounts(o.Bytes)
		if err != nil {
			c.log.Warn("session: no termination usage report", "seid", s.LocalSEID, "error", err)
			return nil
		}
		break
	}
	if !found {
		c.log.Warn("session: the erase reported no counters", "seid", s.LocalSEID)
		return nil
	}
	// Each direction's reply is its own index: an action the reply lists in
	// both (a daemon that reports a zero entry for a direction the action is
	// not counted in) must not have its uplink reading overwritten.
	upCells := make(map[uint32]reading, len(up))
	for _, r := range up {
		upCells[r.ActionID] = readingOf(r)
	}
	downCells := make(map[uint32]reading, len(down))
	for _, r := range down {
		downCells[r.ActionID] = readingOf(r)
	}
	windows := c.windowsFrom(s, nil, now, sinceDelivery, func(id uint32, down bool) reading {
		if down {
			return downCells[id]
		}
		return upCells[id]
	})
	return usageReports(ie.UsageReportWithinSessionDeletionResponse, TriggerTermination, windows)
}
