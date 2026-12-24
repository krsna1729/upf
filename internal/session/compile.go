// SPDX-License-Identifier: BSD-3-Clause

// The PFCP side of the session layer: reading a session message into the
// model below, resolving it into dataplane resources, and answering.
//
// The graph's rule shapes come from `deploy/upf.yaml`: `WildcardMatch` rules
// carry `{priority, gate, result}`; `result_fields` write the ActionId, meter
// IDs and next hop into metadata. One `Meter` handles each direction; session
// changes also write tunnel records and endpoint-scoped F-TEID admission keys.

package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"google.golang.org/grpc/codes"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
)

// The Apply Action flags a FAR can carry (TS 29.244 8.2.26, octet 5).
const (
	applyDrop = 0x01
	applyForw = 0x02
	applyBuff = 0x04
	// applyNOCP is "Notify CP function when the first downlink packet is
	// buffered": BUFF without it is an instruction to hold the packets and say
	// nothing, so the report is owed only when the SMF asked for it.
	applyNOCP = 0x08
	// applyDUPL is "Duplicate" (8.2.26 bit 5): the FAR names a second
	// forwarding FAR and every packet goes out both. No chain here branches a
	// packet to two actions, so the instruction cannot be honoured.
	applyDUPL = 0x10
)

// The bytes a rule whose FAR drops leaves on.
const dropGate = 8192 // DROP_GATE (core/gate.h)

// errNotExpressible marks a well-formed rule the dataplane cannot carry: a port
// *range* has no mask in a WildcardMatch key, and an address or prefix that is
// not IPv4 has no four-byte form in that key at all. The request is not
// malformed, so the SMF is told the rule failed, not that the message was
// wrong.
var errNotExpressible = errors.New("the rule cannot be expressed by a mask")

// errNoResources marks a session the UPF cannot carry for want of a resource:
// an F-TEID the allocator has none of, or one another session already holds.
// The SMF is told cause 75 ("no resources available"), which is what it retries
// or reconciles against; a rule failure (cause 73) would say the filter was
// wrong, and an accepted answer with no usable F-TEID would blackhole the
// uplink while claiming success. (Cause 74 is PFCP Entity In Congestion: the
// answer for a *busy* UPF, not for one whose id space is empty.)
var errNoResources = errors.New("no resources available")

// errMandatoryIE marks a request that omits an IE the spec makes mandatory in
// the shape it was sent: a FAR that forwards must carry forwarding parameters
// and those must name a Destination Interface (Tables 7.5.2.3-1 and
// 7.5.2.3-2), and a forward toward SGi-LAN/N6-LAN must carry a Forwarding
// Policy. The SMF is told cause 61 ("mandatory IE missing"), which names the
// fault the way cause 73 does not: the message is incomplete, and the SMF can
// send it again whole.
var errMandatoryIE = errors.New("a mandatory IE is missing")

// errSessionGone marks a merge or compile of a session releaseSession already
// let go of (a deletion or the association end overtook it): its records are
// freed, and new ones would belong to nobody. The SMF is told cause 65
// ("session context not found").
var errSessionGone = errors.New("the session is gone")

// idsOf returns a table's keys in order. Every transaction this compiler
// writes is built from these: a map's iteration order must never decide what
// the dataplane is told, or which id an object gets.
func idsOf[K ~uint16 | ~uint32, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// heldFlows is what a session's buffering holds right now: the ActionIds of the
// PDRs whose FAR asks for the packets to be held (p.buffer), plus the flows a
// modification already took off the graph whose records the dataplane still
// holds. It is the set a deletion and a DROBU modification both discard. The
// caller holds the lock.
func heldFlows(s *Session) []uint32 {
	var out []uint32
	for _, p := range s.PDRs().all() {
		if p.buffer && p.actionID != 0 {
			out = append(out, p.actionID)
		}
	}
	return append(out, removedFlows(s)...)
}

// pdrsInOrder and qersInOrder yield the session's objects in id order straight
// from its idMaps, allocating nothing for the handful a session names;
// pdrList and qerList are the same as new slices, for the callers that extend
// them. marsInOrder builds its slice: MARs are rare, and none costs nothing.
// Each returns one closure that makes one call: a range over it then inlines
// and keeps its body on the stack. Returning one of two closures (a nil
// guard's empty one) would not, and every loop would allocate its body.
func pdrsInOrder(s *Session) iter.Seq2[uint16, *pdr] {
	return func(yield func(uint16, *pdr) bool) {
		if s != nil {
			s.PDRs().walkOrdered(yield)
		}
	}
}

func qersInOrder(s *Session) iter.Seq2[uint32, *qer] {
	return func(yield func(uint32, *qer) bool) { s.QERs().walkOrdered(yield) }
}

func pdrList(s *Session) []*pdr { return s.PDRs().list() }

func qerList(s *Session) []*qer { return s.QERs().list() }

func marsInOrder(s *Session) []*mar {
	if s == nil || len(s.rare().MARs) == 0 {
		return nil
	}
	mars := s.rare().MARs
	out := make([]*mar, 0, len(mars))
	for _, id := range idsOf(mars) {
		out = append(out, mars[id])
	}
	return out
}

// sharedRateQER is the one QER a PDR's rates are enforced from: among the
// session's QERs that carry a rate, the one the most PDRs name -- ties going to
// the lower id, since the ids are walked in order.
//
// A PDR may name several QERs (7.5.2.2-1), each with its own gate and rates,
// but one rule's action carries one meter id: enforcing every QER's own bucket
// over one packet needs the dataplane to hold a bucket per QER and measure the
// packet against all of them, which this meter cannot do yet (finding 6,
// docs/claims.md). So the session picks one, and it picks deliberately:
// 5.2.1 attaches the session's own rate to a QER "associated to all the DL/UL
// PDRs of the PDU session", so the most-referenced QER is the aggregate cap --
// the one whose absence would let a session exceed its subscription -- while
// the last one the SMF happened to list is a rule nobody can predict.
//
// The gates are not this helper's business: every QER of a PDR is folded into
// the rule (a closed gate of any of them stops it).
func (c *Compiler) sharedRateQER(s *Session) (uint32, bool) {
	// One association per (PDR, QER): a PDR that names the same QER twice names
	// one rule, and counting it twice would let a duplication decide which
	// QER polices the session.
	refs := make(map[uint32]int, s.QERs().len())
	for _, p := range pdrsInOrder(s) {
		seen := make(map[uint32]bool, p.qerIDs.len())
		for _, qid := range c.st.ids(&p.qerIDs) {
			if seen[qid] {
				continue
			}
			seen[qid] = true
			refs[qid]++
		}
	}
	best, bestRefs, found := uint32(0), 0, false
	for _, q := range qersInOrder(s) {
		if !c.policy(q).hasRate {
			continue
		}
		// Ties fall to the lower id (the walk is in id order): where two QERs
		// are associated with the same PDRs -- a one-PDR session naming both,
		// say -- the message says nothing about which one the CP function meant
		// as the aggregate, and this is the only deterministic choice left.
		if refs[q.id] > bestRefs || !found {
			best, bestRefs, found = q.id, refs[q.id], true
		}
	}
	return best, found
}

// pdrReq is a Create PDR or an Update PDR, as the SMF sent it.
type pdrReq struct {
	// create says the IE was a Create PDR. An Update PDR carries only the IEs
	// that change, and merge keeps the stored value of one it leaves out
	// (Table 7.5.4.2-1 NOTE 1): hasPrecedence and hasPDI say which were
	// there, and a nil qerIDs or urrIDs is a list the update did not name.
	create        bool
	hasPrecedence bool
	hasPDI        bool
	// hasID says the PDR ID IE was there: 0 is a legal PDR ID (8.2.73's
	// sixteen-bit field has no reserved value), so the flag and the value are
	// two fields, the way the PDR's FAR reference is below.
	hasID        bool
	id           uint16
	precedence   uint32
	srcIfc       uint8
	ueIP         netip.Addr
	ue6          []netip.Prefix
	hasUEIP      bool
	chooseV4     bool
	chooseV6     bool
	chooseV6Bits int // prefix length a CHV6 request asks for; 0 means /64
	// ueIPDst is the PDI's 8.2.62 S/D bit: 1 names a destination IP address,
	// 0 names a source IP address. It is distinct from PDR direction; Access
	// traffic remains uplink even if this IE names a destination address.
	ueIPDst bool
	sdfs    []sdfFilter // the PDI's SDF filters, any of which matches
	// hasFarID says the FAR ID IE was there; the FAR it names is mandatory in
	// a Create PDR (Table 7.5.2.2-1), and FAR 0 is a legal FAR, so a PDR that
	// named none must not resolve to it.
	hasFarID bool
	farID    uint32
	// hasMAR and marID are the PDR's MAR ID (TS 29.244 8.2.34): when set, the
	// MAR's two accesses decide where the packet goes and the PDR's own FAR
	// must be absent. MAR 0 is not a policy this side serves.
	hasMAR bool
	marID  uint16
	qerIDs []uint32
	urrIDs []uint32

	// instance is the PDI's Network Instance (TS 29.244 8.2.4): the deployment
	// interface this rule belongs to, empty when the SMF named none.
	instance string

	// qfis are the PDI's QFIs (TS 29.244 8.2.89): the QoS flows this rule
	// selects, each one of 0..63, any of which matches. A PDI that names none
	// is the session's general rule for the flow, and the uplink table's qfi
	// field is masked out of its key -- so it keeps matching where a
	// QFI-specific rule does not. A named 0 is a flow like any other: the
	// decap writes a value above the range for a packet with no container
	// (datapath/pdu_session_qfi.h).
	qfis []uint8

	// An uplink PDR's PDI names an F-TEID: the TEID the SMF expects us to
	// use (0: ours to choose) and, for the address, usually 0.
	hasFTEID, hasChoose  bool
	teid                 uint32
	fteidIPv4, fteidIPv6 netip.Addr
	wantIPv4, wantIPv6   bool
	hasCHID              bool
	chid                 uint8

	// reference is the GTP-U reference point the PDI's Source Interface Type
	// (TS 29.244 8.2.118, Table 7.5.2.2-2) names for the local F-TEID: "n3"
	// or "n9" (an N9 or N19 tunnel between UPFs), empty when the PDI carried
	// none or a type that names no GTP-U endpoint of this UP.
	reference            string
	sourceDataForwarding bool
}

// marReq is one Create MAR or Update MAR (TS 29.244 7.5.2.8): the access
// forwarding action information for the 3GPP and non-3GPP accesses, and the
// mode that says how they are chosen between.
type marReq struct {
	create bool
	hasID  bool
	id     uint16

	hasFunctionality bool
	functionality    uint8
	hasMode          bool
	mode             uint8

	// haveAccess says which access IEs the message carried: an Update MAR may
	// name one access and keep the other as the session has it. removeAccess
	// is a null-length Update access IE, which deregisters that access.
	haveAccess   [2]bool
	removeAccess [2]bool
	access       [2]marAccess
}

type farReq struct {
	// hasID says the FAR ID IE was there; 0 is a legal FAR ID (8.2.74), so the
	// flag and the value are two fields.
	hasID    bool
	id       uint32
	apply    uint8
	destIfc  uint8
	teid     uint32
	peer     netip.Addr
	hasOuter bool

	// hasFwd says the message named the Forwarding Parameters IE at all: a
	// FAR that forwards must carry it (Table 7.5.2.3-1), and an IE with
	// nothing in it is still the IE -- the record it fills is what the checks
	// read.
	hasFwd bool

	// policy is the Forwarding Policy identifier (TS 29.244 8.2.23, IE type 41) the
	// forwarding parameters carried, and hasPolicy says they named one: it is
	// mandatory for a forward toward SGi-LAN/N6-LAN (Table 7.5.2.3-2), and it
	// is what the service fabric applies to the flow.
	policy    string
	hasPolicy bool

	// hasApply, hasDestIfc and hasInstance say which fields the message
	// carried. An Update FAR carries what changes (7.5.4.3), so a field it
	// leaves out keeps the value the session has: treating its zero as the new
	// value would stop a forward (no Apply Action), send an uplink forward back
	// out of N3 (destination interface 0 is the access side), or drop the
	// instance the forward leaves by (an empty one falls back to the PDI's).
	hasApply    bool
	hasDestIfc  bool
	hasInstance bool

	// instance is the Network Instance inside the Forwarding Parameters
	// (8.2.4): the interface this forward leaves by, empty when the SMF named
	// none. It is not the PDI's instance -- that one says which flow the rule
	// selects.
	instance string

	// hasBAR and barID are the FAR's BAR ID (8.2.55, one octet): the buffering
	// instruction this FAR's held packets live under.
	hasBAR bool
	barID  uint8

	// hasMarking and marking are the FAR's Transport Level Marking
	// (8.2.12, inside the Forwarding Parameters): what the SMF asks the outer
	// header's ToS/Traffic Class to carry, the DSCP in the high octet and the
	// mask in the low one. An Update FAR's omission keeps the value the
	// session has, the way the instance's does.
	hasMarking bool
	marking    uint16

	// reference is the GTP-U reference point the forwarding parameters'
	// Destination Interface Type (8.2.118) names for the outer header's local
	// end, as for pdrReq.reference: an Update FAR that names none keeps the
	// value the session has (Table 7.5.4.3-2 sends it when it changes).
	reference                            string
	hasInterfaceType, destDataForwarding bool
}

// barReq is a Create BAR or Update BAR as the message carried it (TS 29.244
// 7.5.2.6): the session's buffering instruction for the FARs that name it.
type barReq struct {
	// hasID says the BAR ID IE was there; 0 is a legal BAR ID (8.2.75).
	hasID bool
	id    uint8

	// hasDuration says the message carried the DL Buffering Duration IE
	// (8.2.29). The IE is a timer: a unit in bits 8-6 and a value in bits 5-1.
	// Two of its codes are not durations: unit and value both zero is the
	// deactivated code ("the timer is stopped"), which clears the session's
	// override rather than setting a zero duration, and the infinite unit is
	// hold-without-expiry, the one value that reaches the store as a timeout of
	// zero ("hold until the SMF says what to do"). The two are separate fields
	// because zero is a legal value of neither.
	hasDuration bool
	deactivated bool
	duration    time.Duration
	infinite    bool

	// hasCount says the message carried the DL Buffering Suggested Packet Count
	// (8.2.30). A zero is folded into "not instructed" by merge: a cap of no
	// packets is not an instruction an SMF sends.
	hasCount bool
	count    uint32
}

type qerReq struct {
	id      uint32
	gateUL  uint8
	gateDL  uint8
	mbUL    uint64
	mbDL    uint64
	hasRate bool

	// hasGBR and hasWindow say the message named 8.2.7's guaranteed rate and
	// 8.2.115's averaging window: both are optional, and an Update QER that
	// names neither keeps the session's.
	hasGBR    bool
	gbUL      uint64
	gbDL      uint64
	hasWindow bool
	window    time.Duration

	// hasQFI and qfi are the QER's QFI (TS 29.244 8.2.89): the QoS flow this
	// QER polices. It is optional -- Gate Status is the QER's one mandatory IE
	// -- so an Update QER that leaves it out keeps the flow the session holds.
	hasQFI bool
	qfi    uint8

	// Packet Rate (8.2.63). hasPacketRate says the IE was present: it replaces
	// both directions' rates, and an Update QER without it keeps the
	// session's. The IE's own flags say which directions it names; a unit is
	// Table 8.2.63.1's period in seconds. pktULSet/pktDLSet say the flag was
	// there, so a maximum of zero -- no packets at all -- is still a quota to
	// enforce rather than an absent one.
	hasPacketRate              bool
	pktULSet                   bool
	pktDLSet                   bool
	pktAddSet                  bool
	pktUL, pktDL               uint32
	pktUnitUL, pktUnitDL       uint32
	pktAddUL, pktAddDL         uint32
	pktAddUnitUL, pktAddUnitDL uint32

	// Packet Rate Status the CP seeded (8.2.139): the remaining counts and
	// the absolute validity (Unix ns; 0 when the IE named none). An Update
	// QER without the IE keeps the seed.
	hasSeed      bool
	seedUL       uint32
	seedDL       uint32
	seedAddUL    uint32
	seedAddDL    uint32
	seedValidity int64

	// QER Control Indications' RCSR bit (8.2.71): report the packet rate
	// status when the session is released (5.4.15.2 rule 3).
	hasRCSR bool
	rcsr    bool
}

type urrReq struct {
	// hasID says the URR ID IE was there; 0 is a legal URR ID (8.2.76).
	hasID bool
	id    uint32

	// create is a Create URR (7.5.2.4), whose Measurement Method and Reporting
	// Triggers are mandatory; an Update URR carries only what changes, so the
	// has* flags below say what it named.
	create      bool
	hasMethod   bool
	volume      bool
	duration    bool
	hasTriggers bool
	periodic    bool
	onVolumeTh  bool
	onTimeTh    bool
	onVolQuota  bool
	onTimeQuota bool
	onEndMarker bool
	// linkedReporting is LIUSA (8.2.19): the URR reports through its link
	// rather than on its own triggers. Which URRs that is is `linked` below.
	linkedReporting bool
	hasPeriod       bool
	period          time.Duration

	hasVolThreshold bool
	volThreshold    volumeLimit
	hasTimeTh       bool
	timeThreshold   time.Duration
	hasVolQuota     bool
	volQuota        volumeLimit
	hasTimeQuota    bool
	timeQuota       time.Duration

	// hasLinked and linked are the URR's Linked URR IDs (TS 29.244 8.2.55): the
	// other URRs it reports with, which the session groups and reports under one
	// UR-SEQN. An Update URR that names any replaces the set; one that names
	// none keeps it.
	hasLinked bool
	linked    []uint32
}

// The Measurement Method bits (TS 29.244 8.2.40, octet 5).
const (
	methodDuration = 0x01 // DURAT
	methodVolume   = 0x02 // VOLUM
	methodEvent    = 0x04 // EVENT
)

// The Reporting Triggers bits this UP implements (TS 29.244 8.2.19), one octet
// at a time: PERIO, VOLTH, TIMTH and LIUSA in the first, VOLQU and TIMQU in the
// second, REEMR in the third. Every other bit -- QUHTI, START, STOPT, DROTH,
// ENVCL, MACAR, EVETH, EVEQU, IPMJL, QUVTI, UPINT, and the spares -- is refused
// when the URR is read: a trigger the SMF asked for and this UP quietly ignores
// is a report the SMF never gets, and it bills from them. REEMR is further
// refused when the deployment drains no End Marker log (resolve).
var (
	triggersImplemented = [3]uint8{trigPeriodic | trigVolumeTh | trigTimeTh | trigLiusa, trigVolQuota | trigTimeQuota, trigEndMarker}
	triggersFirstOctet  = map[uint8]string{0x08: "QUHTI", 0x10: "START", 0x20: "STOPT", 0x40: "DROTH"}
	triggersSecondOctet = map[uint8]string{0x04: "ENVCL", 0x08: "MACAR", 0x10: "EVETH", 0x20: "EVEQU", 0x40: "IPMJL", 0x80: "QUVTI"}
	triggersThirdOctet  = map[uint8]string{0x01: "REEMR", 0x02: "UPINT"}
)

const (
	trigPeriodic  = 0x01 // PERIO (octet 5 bit 1)
	trigVolumeTh  = 0x02 // VOLTH (octet 5 bit 2)
	trigTimeTh    = 0x04 // TIMTH (octet 5 bit 3)
	trigLiusa     = 0x80 // LIUSA (octet 5 bit 8)
	trigVolQuota  = 0x01 // VOLQU (octet 6 bit 1)
	trigTimeQuota = 0x02 // TIMQU (octet 6 bit 2)
	trigEndMarker = 0x01 // REEMR (octet 7 bit 1)
	// trigEndMarkerReceived is EMRRE in the Usage Report Trigger (8.2.41,
	// octet 7 bit 5): the report REEMR asks for.
	trigEndMarkerReceived = 0x10
	// trigTermination is TERMR in the Usage Report Trigger (8.2.41, octet 6
	// bit 4). It is a *report's* trigger, not one an SMF can ask for, so
	// triggersImplemented does not carry it.
	trigTermination = 0x08
	// trigImmediate is IMMER in the Usage Report Trigger (octet 5 bit 8): a
	// report the CP function asked for with a Query URR.
	trigImmediate = 0x80
)

// triggerName names a bit the UP function does not implement, for the refusal.
func triggerName(octet byte, bit uint8) string {
	switch octet {
	case 5:
		return triggersFirstOctet[bit]
	case 6:
		return triggersSecondOctet[bit]
	default:
		return triggersThirdOctet[bit]
	}
}

// urrUnsupported is the IEs of a URR that change what the SMF would read from a
// report and that this UP does not implement: an event count, a monitoring
// time, an inactivity detector, a quota that expires on a timer, a limit on how
// many reports to send, a dropped-traffic threshold. Each is refused when the
// URR is read rather than silently not measured: the SMF bills from these
// reports, and one that arrives without what was asked for is worse than a rule
// failure it can act on. (The list is by IE name: the clause numbers of the
// refused ones are not this milestone's, and a wrong number in a refusal is
// worse than none.)
var urrUnsupported = map[ie.IEType]string{
	ie.MonitoringTime:            "Monitoring Time",
	ie.InactivityDetectionTime:   "Inactivity Detection Time",
	ie.QuotaHoldingTime:          "Quota Holding Time",
	ie.QuotaValidityTime:         "Quota Validity Time",
	ie.DroppedDLTrafficThreshold: "Dropped DL Traffic Threshold",
	ie.UserPlaneInactivityTimer:  "User Plane Inactivity Timer",
	ie.NumberOfReports:           "Number of Reports",
	ie.AggregatedURRs:            "Aggregated URRs",
	ie.TimeQuotaMechanism:        "Time Quota Mechanism",
	ie.EventThreshold:            "Event Threshold",
	ie.EventQuota:                "Event Quota",
	ie.SubsequentVolumeThreshold: "Subsequent Volume Threshold",
	ie.SubsequentTimeThreshold:   "Subsequent Time Threshold",
	ie.SubsequentVolumeQuota:     "Subsequent Volume Quota",
	ie.SubsequentTimeQuota:       "Subsequent Time Quota",
	ie.SubsequentEventThreshold:  "Subsequent Event Threshold",
	ie.SubsequentEventQuota:      "Subsequent Event Quota",
	ie.AdditionalMonitoringTime:  "Additional Monitoring Time",
}

// Establish implements n4.SessionHandler.
func (c *Compiler) Establish(req *message.SessionEstablishmentRequest) message.Message {
	return c.establishCounted(0, req, true)
}

// EstablishFrom implements n4.PeerSessionHandler for an association key.
func (c *Compiler) EstablishFrom(peer string, req *message.SessionEstablishmentRequest) message.Message {
	return c.establishCounted(c.peerIDFor(peer), req, true)
}

func (c *Compiler) establishCounted(peer uint64, req *message.SessionEstablishmentRequest, admit bool) message.Message {
	resp := c.establish(req, admit, peer)
	if answerCause(resp) != ie.CauseRequestAccepted {
		c.stats.refused.Add(1)
	}
	return resp
}

// establish is the establishment itself; establishCounted counts what it
// answered. admit says whether a new session is put to Config.Admit: a
// checkpoint replay (Restore) is the SMF's existing session, not a new one.
func (c *Compiler) establish(req *message.SessionEstablishmentRequest, admit bool, peer uint64) message.Message {
	ies := establishmentIEs(req)
	cpSEID, err := cpFSEID(ies)
	if err != nil {
		c.log.Warn("session: the establishment request names no CP F-SEID", "error", err)
		// The request carries no CP F-SEID at all, so there is none to answer
		// under either: the header's SEID is 0 (a session message always carries
		// the SEID field, and 0 names no session).
		return c.establishResponse(req, 0, 0, ie.CauseMandatoryIEMissing, nil)
	}
	var buf createScratch
	pdrs, fars, bars, qers, urrs, mars, err := parseCreate(ies, &buf)
	if err != nil {
		c.log.Warn("session: cannot read the establishment request", "error", err)
		return c.establishResponse(req, cpSEID, 0, parseCause(err), nil)
	}
	// UG-R10: a peer controls how many PDRs a session holds, and a drop PDR
	// takes no action id, so nothing else bounds the count. Refuse before the
	// merge allocates the model the compile would then copy. A checkpoint
	// replay is the SMF's existing session, so it keeps what it had. The
	// session's other record kinds -- FARs, QERs, URRs, BARs, MARs -- are the
	// peer's counts too, so -max-records caps each kind at the same point.
	if admit && (c.pdrCapRefuses(nil, pdrs, removals{}) ||
		c.recordCapRefuses(nil, fars, bars, qers, urrs, mars, removals{}) != noRecord) {
		c.log.Warn("session: the establishment names more records than one session may hold",
			"cp_seid", cpSEID, "pdrs", len(pdrs), "max_pdrs", c.cfg.MaxPDRs,
			"max_records", c.cfg.MaxRecords)
		return c.establishResponse(req, cpSEID, 0, ie.CauseNoResourcesAvailable, nil)
	}

	c.mu.Lock()
	// A retransmission of an establishment we already applied: answer as
	// before rather than allocating a second session for it.
	if s := c.findByCPPeer(peer, cpSEID); s != nil {
		created := c.createdPDRs(s)
		c.mu.Unlock()
		c.log.Info("session: establishment repeated", "cp_seid", cpSEID, "seid", s.LocalSEID)
		return c.establishResponse(req, s.CPSEID, s.LocalSEID, ie.CauseRequestAccepted, created)
	}
	key := cpKey{peer, cpSEID}
	if pending := c.establishing[key]; pending != nil {
		c.mu.Unlock()
		return c.recoverEstablishment(req, pending)
	}
	// A new session: refused before an id is taken when the node has no room
	// for it. Admit runs under c.mu, so it reads nothing of the compiler.
	if uint64(len(c.sessions))+uint64(c.reservedSessions) >= uint64(c.cfg.MaxSessions) {
		c.mu.Unlock()
		c.stats.unadmitted.Add(1)
		return c.establishResponse(req, cpSEID, 0, ie.CauseNoResourcesAvailable, nil)
	}
	if admit && c.cfg.Admit != nil && !c.cfg.Admit() {
		c.mu.Unlock()
		c.stats.unadmitted.Add(1)
		c.log.Debug("session: establishment not admitted", "cp_seid", cpSEID)
		return c.establishResponse(req, cpSEID, 0, ie.CauseNoResourcesAvailable, nil)
	}
	local := c.nextSEID
	c.nextSEID++
	c.reservedSessions++
	c.mu.Unlock()
	releaseReservation := true
	defer func() {
		if releaseReservation {
			c.mu.Lock()
			c.reservedSessions--
			c.mu.Unlock()
		}
	}()

	s := &Session{
		LocalSEID: local,
		CPSEID:    cpSEID,
		rs:        &c.recs,
	}
	if peer != 0 {
		s.rareMut().peer = peer
	}
	if err := c.merge(s, pdrs, fars, bars, qers, urrs, mars, removals{}); err != nil {
		c.log.Warn("session: cannot carry the establishment request",
			"cp_seid", cpSEID, "error", err)
		// merge allocates as it goes (the F-TEID among them) and refuses when a
		// later PDR names something the table cannot carry, or a value another
		// session holds: what it got through is this session's and is not going
		// anywhere.
		c.mu.Lock()
		c.releaseSession(s)
		c.mu.Unlock()
		return c.establishResponse(req, cpSEID, local, compileCause(err), nil)
	}

	changes, created, err := c.compileModel(s, nil, true)
	if err != nil {
		c.log.Warn("session: cannot compile the establishment request",
			"cp_seid", cpSEID, "error", err)
		// The compile allocated ids before it hit the error: they are this
		// session's and it is not becoming a session, so nothing else can
		// release them.
		c.mu.Lock()
		c.releaseSession(s)
		c.mu.Unlock()
		return c.establishResponse(req, cpSEID, local, compileCause(err), nil)
	}
	changes.recoverable = true
	// The window's base is the counter reading before the rules can count a
	// packet (report.go, baselineUsage): a read after the transaction could
	// miss what was counted between it and the read, and no read at all
	// would lose everything until the first tick.
	if err := c.baselineUsage(context.Background(), s); err != nil {
		c.log.Warn("session: cannot read the usage baseline",
			"cp_seid", cpSEID, "seid", local, "error", err)
		c.mu.Lock()
		c.releaseSession(s)
		c.mu.Unlock()
		return c.establishResponse(req, cpSEID, local, causeOf(err), nil)
	}
	if err := c.apply(context.Background(), s, changes); err != nil {
		if definiteRefusal(err) {
			c.log.Warn("session: the dataplane refused the session",
				"cp_seid", cpSEID, "seid", local, "error", err)
			c.mu.Lock()
			c.releaseSession(s)
			c.mu.Unlock()
		} else {
			c.log.Warn("session: establishment outcome unknown; keeping its reservation",
				"cp_seid", cpSEID, "seid", local, "error", err)
			raw, marshalErr := req.Marshal()
			if marshalErr != nil {
				c.log.Error("session: cannot retain the establishment request", "seid", local, "error", marshalErr)
			}
			c.mu.Lock()
			if c.establishing == nil {
				c.establishing = make(map[cpKey]*pendingEstablishment)
			}
			pending := &pendingEstablishment{
				session: s, request: raw, sequence: req.Sequence(), err: err,
			}
			pending.queue = c.establishmentQueue.PushBack(pending)
			c.establishing[key] = pending
			c.mu.Unlock()
			releaseReservation = false
		}
		return c.establishResponse(req, cpSEID, local, causeOf(err), nil)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	releaseReservation = false
	c.publishEstablishment(s, req)
	return c.establishResponse(req, cpSEID, local, ie.CauseRequestAccepted, created)
}

// recoverEstablishment resolves the original write, not another attempt at
// allocating or applying the session. N4 serializes requests by CP F-SEID.
func (c *Compiler) recoverEstablishment(req *message.SessionEstablishmentRequest, pending *pendingEstablishment) message.Message {
	s := pending.session
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	reject := func(cause uint8) message.Message {
		return c.establishResponse(req, s.CPSEID, 0, cause, nil)
	}
	ctx := context.Background()
	if pending.settled {
		return reject(ie.CauseRequestRejected)
	}
	if pending.retiring {
		// Cleanup has already claimed this session, or its association ended.
		c.reapEstablishment(ctx, pending, "a later establishment")
		return reject(ie.CauseRequestRejected)
	}
	// TS 29.244 §6.4: a corresponding response ends retransmission, and
	// only an outstanding request can take a response. A duplicate may
	// already be in flight when the SMF receives our terminal rejection.
	if seq := req.Sequence(); seq == pending.sequence || slices.Contains(pending.rejected[:pending.nRejects], seq) {
		return reject(ie.CauseRequestRejected)
	}
	// Keep the checkpoint's original sequence, but answer this exchange's
	// sequence. MarshalTo replaces the header's payload, so copy the header.
	original, header := *req, *req.Header
	original.Header = &header
	original.SetSequenceNumber(pending.sequence)
	raw, err := original.Marshal()
	if err != nil || !bytes.Equal(raw, pending.request) {
		return reject(ie.CauseRequestRejected)
	}
	known, refusal := c.recoverApply(ctx, pending.err)
	if !known {
		// Remember refused exchanges only while the candidate is retained.
		// If the peer keeps choosing new sequences for this CP F-SEID, stop
		// allowing promotion rather than growing replay history.
		if pending.nRejects < len(pending.rejected) {
			pending.rejected[pending.nRejects] = req.Sequence()
			pending.nRejects++
		} else {
			pending.retiring, pending.request = true, nil
		}
		return reject(ie.CauseRequestRejected)
	}
	if refusal != nil {
		c.discardEstablishment(pending)
		return reject(causeOf(refusal))
	}
	c.publishEstablishment(s, &original)
	c.mu.Lock()
	created := c.createdPDRs(s)
	c.mu.Unlock()
	return c.establishResponse(req, s.CPSEID, s.LocalSEID, ie.CauseRequestAccepted, created)
}

// publishEstablishment converts the existing reservation to a live session.
// The caller holds the session's write lock through checkpointing.
func (c *Compiler) publishEstablishment(s *Session, req *message.SessionEstablishmentRequest) {
	c.mu.Lock()
	c.sessions[s.LocalSEID] = s
	s.rewrite = false // the original complete write is now confirmed
	c.unreserveEstablishment(s)
	c.track(s)
	c.updateTransportPaths(s)
	c.byCPForLocked(s.peerID())[s.CPSEID] = s.LocalSEID
	c.st.trim(s)
	c.commitSteeringLocked(s)
	ue, pdrCount := s.UEIP, s.PDRs().len()
	c.mu.Unlock()
	c.stats.established.Add(1)
	c.checkpoint(kindEstablish, s.LocalSEID, req, c.checkpointAllocs(s))
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "session: established",
		slog.Uint64("cp_seid", s.CPSEID), slog.Uint64("seid", s.LocalSEID),
		slog.String("ue_ip", ue.String()), slog.Int("pdrs", pdrCount))
}

// Modify implements n4.SessionHandler. The merged model is resolved and
// validated in full; unchanged immutable selectors and resource values do not
// need to be materialized again for the graph or masked appliance.
func (c *Compiler) Modify(req *message.SessionModificationRequest) message.Message {
	return c.modifyCounted(req)
}

// ModifyFrom implements n4.PeerSessionHandler. MPAS lets any SMF of the same
// SMF set modify a session (TS 29.244 5.22.3); the server admits only
// associations of that set.
func (c *Compiler) ModifyFrom(_ string, req *message.SessionModificationRequest) message.Message {
	return c.modifyCounted(req)
}

func (c *Compiler) modifyCounted(req *message.SessionModificationRequest) message.Message {
	resp := c.modify(req)
	if answerCause(resp) == ie.CauseRequestAccepted {
		c.stats.modified.Add(1)
	} else {
		c.stats.refused.Add(1)
	}
	return resp
}

// modify is the modification itself; Modify counts what it answered.
func (c *Compiler) modify(req *message.SessionModificationRequest) message.Message {
	seid := req.SEID()
	c.mu.Lock()
	s := c.sessions[seid]
	c.mu.Unlock()
	// The header of the answer carries the SEID the SMF knows the session by,
	// and with no session in hand the only value left is the one it sent.
	hdr := seid
	if s != nil {
		hdr = s.CPSEID
	}
	if s == nil {
		return modifyResponse(req, hdr, ie.CauseSessionContextNotFound, nil)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.released {
		return modifyResponse(req, hdr, ie.CauseSessionContextNotFound, nil)
	}

	ies := modificationIEs(req)
	var buf createScratch
	pdrs, fars, bars, qers, urrs, mars, err := parseCreate(ies, &buf)
	if err != nil {
		c.log.Warn("session: cannot read the modification request", "seid", seid, "error", err)
		return modifyResponse(req, hdr, parseCause(err), nil)
	}
	rm := parseRemovals(ies)
	// UG-R10: the merged model's PDR count is what the compile walks and the
	// snapshot copies, and so are its FAR, QER, URR, BAR and MAR records --
	// each one a slab slot, a store blob and a copied snapshot entry. Refuse
	// growth past either cap before the snapshot stages the model, and before
	// the merge takes the request's records; a session already over a cap may
	// still change without growing.
	c.mu.Lock()
	kind := pdrRecord
	if !c.pdrCapRefuses(s, pdrs, rm) {
		kind = c.recordCapRefuses(s, fars, bars, qers, urrs, mars, rm)
	}
	c.mu.Unlock()
	if kind != noRecord {
		c.log.Warn("session: the modification would grow past the record cap",
			"seid", seid, "kind", kind.String(), "pdrs", len(pdrs), "max_pdrs", c.cfg.MaxPDRs,
			"max_records", c.cfg.MaxRecords)
		return modifyResponse(req, hdr, ie.CauseNoResourcesAvailable, nil)
	}
	// A Query Packet Rate Status names QERs the session holds; an unknown one
	// is refused before anything is applied, the way a Query URR naming an
	// unknown URR is.
	//
	// The quotas are read before anything is applied: 5.4.15.3 NOTE 2 has the
	// query "retrieve the current rate status applicable to the source system
	// before the UPF/PGW-U overwrites the QER parameters" the same message
	// carries. Read after, a new profile or seed in the message had already
	// restarted the quota, and the answer was the new allowance. A replayed
	// journal answers nobody and reads nothing.
	var rateReports []*ie.IE
	if len(req.QueryPacketRateStatus) > 0 {
		qids, err := c.queriedPacketRates(req, s)
		if err != nil {
			c.log.Warn("session: cannot read the packet-rate query", "seid", seid, "error", err)
			return modifyResponse(req, hdr, compileCause(err), nil)
		}
		if !c.restoring {
			if rateReports, err = c.packetRateReports(context.Background(), s, qids,
				ie.NewPacketRateStatusReportWithinSessionModificationResponse); err != nil {
				c.log.Warn("session: no packet-rate status for the query", "seid", seid, "error", err)
				return modifyResponse(req, hdr, ie.CauseRuleCreationModificationFailure, nil)
			}
		}
	}

	// Table 7.5.5.1-1: a Created PDR rides on a Modification Response only for
	// a PDI that asked the UP function to choose its F-TEID. An establishment
	// restates every PDR's tunnel, but a modification must not answer with a
	// tunnel the SMF did not ask to create.
	asked := map[uint16]bool{}
	for _, p := range pdrs {
		if (p.hasFTEID && p.teid == 0) || p.chooseV4 || p.chooseV6 {
			asked[p.id] = true
		}
	}

	// The usage reports this request owes (TS 29.244 5.2.2.3, 7.5.5.2): what a
	// Query URR or the QAURR flag asks for -- trigger IMMER -- and what a URR
	// the request removes measured since its last report -- TERMR. Both are
	// read before the merge, while the rules that count them still exist. A
	// replayed journal reports nothing: the counters it would read are not the
	// ones the original request saw.
	var queried, removed []urrWindow
	reportAt := time.Now()
	if !c.restoring {
		var err error
		if queried, removed, err = c.requestedWindows(context.Background(), req, s, rm.urrs, reportAt); err != nil {
			c.log.Warn("session: cannot report the usage the modification asked for", "seid", seid, "error", err)
			return modifyResponse(req, hdr, ie.CauseRuleCreationModificationFailure, nil)
		}
	}

	// TS 29.244 5.3.2: a modification that carries FAR(s) with a new
	// downstream F-TEID and the SNDEM flag asks this UPF to construct and send
	// End Marker packets on the tunnels it is leaving. The old tunnels are
	// read out of the session before the merge folds the new ones in, and the
	// markers go out after the transaction lands -- TS 29.281 7.3.2.2: "after
	// sending the last G-PDU that needs to be sent on a GTP-U tunnel" -- and
	// before this request is answered.
	var leaving []tunnelEndMarker
	if c.endMarkersConfigured() && sndem(modificationFlags(req)) {
		c.mu.Lock()
		leaving = c.leavingTunnels(s, fars)
		c.mu.Unlock()
	}

	// TS 29.244 8.2.31: DROBU asks this UPF to discard every packet the
	// session buffers, "prior to further applying the action specified in the
	// Apply Action value of the FARs". The flows are read out of the session
	// before the merge folds the new instruction in -- they are what is held
	// now, not what the request leaves buffering -- and are dropped once the
	// transaction has landed, the way a deletion's are (5.2.4.1 gives drop and
	// forward as the two ends of an instruction that stops buffering).
	var dropBuffered bool
	var buffered []uint32
	if drobu(modificationFlags(req)) {
		dropBuffered = true
		if c.BufferingConfigured() {
			c.mu.Lock()
			buffered = heldFlows(s)
			c.mu.Unlock()
		}
	}

	// merge takes the lock itself. A merge that fails validation goes back to
	// the model it started from: left half-applied, it would fail every later
	// message of the session the same way.
	// The snapshot's records name store handles the merge may stop naming:
	// s.copies keeps trim from giving them back until rollback or settle
	// has decided which model stands.
	c.mu.Lock()
	before, err := s.snapshot()
	if err == nil {
		s.copies++
		before.steerState = c.steerStateOf(s)
	}
	c.mu.Unlock()
	if err != nil {
		c.log.Warn("session: no room to stage the modification", "seid", seid, "error", err)
		return modifyResponse(req, hdr, compileCause(err), nil)
	}
	if err := c.merge(s, pdrs, fars, bars, qers, urrs, mars, rm); err != nil {
		c.mu.Lock()
		c.rollback(s, before)
		c.mu.Unlock()
		c.log.Warn("session: cannot carry the modification request", "seid", seid, "error", err)
		return modifyResponse(req, hdr, compileCause(err), nil)
	}

	changes, _, err := c.compileModel(s, &before, false)
	if err != nil {
		c.mu.Lock()
		c.rollback(s, before)
		c.mu.Unlock()
		c.log.Warn("session: cannot compile the modification request", "seid", seid, "error", err)
		return modifyResponse(req, hdr, compileCause(err), nil)
	}
	// The cells a modification adds to a URR whose window is already open
	// carry totals that window's base never included (the previous holder of a
	// reused ActionId, or another URR's counts): rebase from a reading taken
	// before the transaction installs the change (report.go, rebaseUsage).
	if err := c.rebaseUsage(context.Background(), s, &before, queried); err != nil {
		c.mu.Lock()
		// The compile raised inflight; no apply will run to lower it. Leave
		// the same bookkeeping as a failed apply before rolling the model back.
		if s.inflight > 0 {
			s.inflight--
		}
		s.rewrite = true
		if s.inflight == 0 {
			s.overlap = false
		}
		c.rollback(s, before)
		c.mu.Unlock()
		c.log.Warn("session: cannot read the usage baseline of the modification", "seid", seid, "error", err)
		return modifyResponse(req, hdr, causeOf(err), nil)
	}
	c.mu.Lock()
	created := c.createdPDRsFor(s, asked)
	pdrCount := s.PDRs().len()
	c.mu.Unlock()
	if err := c.apply(context.Background(), s, changes); err != nil {
		c.mu.Lock()
		if definiteRefusal(err) {
			c.rollback(s, before)
		} else {
			// The outcome is unknown: the merged model stands, as its ids do.
			before.release()
			s.copies--
			c.st.trim(s)
			c.commitSteeringLocked(s)
		}
		c.mu.Unlock()
		c.log.Warn("session: the dataplane refused the modification", "seid", seid, "error", err)
		return modifyResponse(req, hdr, causeOf(err), nil)
	}
	c.mu.Lock()
	c.commitSteeringLocked(s)
	c.mu.Unlock()
	// The flows this request took out of buffering, read before settle clears
	// the replaced and removed forms: the packets they hold are released once
	// the transaction has landed, so that they leave under the instruction this
	// very request wrote.
	var ending, discarded []uint32
	if c.BufferingConfigured() {
		c.mu.Lock()
		ending = endedFlows(s)
		discarded = removedFlows(s)
		c.mu.Unlock()
	}
	c.settle(s, &before)

	// The switch has landed: the last G-PDU on each old tunnel preceded this
	// point in the graph's own order, so the marker is what 7.3.2.2 asks for.
	// A marker that cannot be sent is a warning and a count, never a refusal:
	// the SMF's modification did take effect, and answering a failure would
	// make it re-apply a change that is already in force.
	//
	// A replayed journal sends none (c.restoring): those handovers happened in
	// an earlier run, and the TEID they named may since have been handed to
	// another subscriber -- a marker toward a context that now exists would
	// tell that peer a stream it is carrying has ended.
	if !c.restoring {
		for _, tunnel := range leaving {
			if err := c.sendTunnelEndMarker(tunnel); err != nil {
				c.stats.markerFailures.Add(1)
				c.log.Warn("session: an end marker was not sent", "seid", seid, "teid", tunnel.teid,
					"error", err)
				continue
			}
			c.stats.markers.Add(1)
		}
	}

	// The held packets go out now, for the same reason the end marker does: the
	// switch has landed. A replayed journal releases nothing -- the store's
	// contents died with the daemon that held them, and the flows it names may
	// since have been handed to another subscriber.
	if !c.restoring {
		if dropBuffered {
			// DROBU is the discard 8.2.31 asks for, and it covers the flows
			// this very request takes out of buffering too: the flag sends a
			// drop, so none of what was held is released.
			c.dropFlows(context.Background(), seid, buffered)
		} else {
			c.releaseFlows(context.Background(), seid, ending)
			// A PDR the request removed leaves nothing to forward to, so what
			// it held is dropped rather than released (5.2.4.1 gives the two
			// as the alternatives).
			c.dropFlows(context.Background(), seid, discarded)
		}
	}

	c.log.LogAttrs(context.Background(), slog.LevelInfo, "session: modified",
		slog.Uint64("seid", seid), slog.Int("pdrs", pdrCount), slog.Int("changes", len(changes.resources)))
	c.checkpoint(kindModify, s.LocalSEID, req, c.checkpointAllocs(s))
	// The queried URRs' next window opens now that the SMF has what this one
	// held; a request that failed above leaves it open, so the usage is
	// reported by the next one.
	c.advanceAfter(s, queried, reportAt)
	usage := usageReports(ie.UsageReportWithinSessionModificationResponse, TriggerImmediate, queried)
	usage = append(usage, usageReports(ie.UsageReportWithinSessionModificationResponse, TriggerTermination, removed)...)
	// The queried quotas, read before the merge (above).
	usage = append(usage, rateReports...)
	return modifyResponse(req, hdr, ie.CauseRequestAccepted, created, usage...)
}

// Delete implements n4.SessionHandler.
func (c *Compiler) Delete(req *message.SessionDeletionRequest) message.Message {
	return c.deleteCounted(req)
}

// DeleteFrom implements n4.PeerSessionHandler; see ModifyFrom.
func (c *Compiler) DeleteFrom(_ string, req *message.SessionDeletionRequest) message.Message {
	return c.deleteCounted(req)
}

func (c *Compiler) deleteCounted(req *message.SessionDeletionRequest) message.Message {
	resp := c.delete(req)
	switch answerCause(resp) {
	case ie.CauseRequestAccepted:
		c.stats.deleted.Add(1)
	case ie.CauseSessionContextNotFound:
		// A retransmitted deletion: the session is already gone, which is what
		// the SMF asked for, so it is neither a deletion nor a refusal.
	default:
		c.stats.refused.Add(1)
	}
	return resp
}

// delete is the deletion itself; Delete counts what it answered.
func (c *Compiler) delete(req *message.SessionDeletionRequest) message.Message {
	seid := req.SEID()
	c.mu.Lock()
	s := c.sessions[seid]
	c.mu.Unlock()
	hdr := seid
	if s != nil {
		hdr = s.CPSEID
	}
	if s == nil {
		// Already gone: the SMF gets the answer it wanted (a retransmitted
		// deletion must not be an error).
		return deleteResponse(req, hdr, ie.CauseSessionContextNotFound)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.released {
		return deleteResponse(req, hdr, ie.CauseSessionContextNotFound)
	}
	// The held packets go with the session: 5.2.4.1 has them "either dropped or
	// forwarded", and a session that no longer exists has no path to forward
	// them over. Read before remove erases the model.
	c.mu.Lock()
	held := heldFlows(s)
	counted := s.URRs().len() != 0
	c.mu.Unlock()
	// What each URR measured since its last report goes in the answer
	// (5.2.2.3.1): read now, while the rules that count it still exist. The
	// erase reports the same reading when the daemon does (BESS D-210), so the
	// deletion then waits for one round trip, not two.
	// One reading of the daemon's receipt support for the whole deletion: a
	// Refresh between two readings must not ask for counts it then cannot get.
	observer := c.observedErase()
	_, native := c.target.(sessionTarget)
	var usage []*ie.IE
	countedUsage := false
	if !c.restoring && counted {
		countedUsage = native && observer != nil
		if !countedUsage {
			var err error
			usage, err = c.terminationReports(context.Background(), s, time.Now())
			if err != nil {
				// The session is deleted whatever the counters say, as on the
				// graph and masked appliance: a failed reading cannot keep a
				// session alive. On a session-major peer without counted erase
				// this was the last chance to read the counters.
				c.log.Warn("session: no termination usage report", "seid", seid, "error", err)
			}
		}
	}
	// A QER that asked for its packet-rate status on release (RCSR) is read
	// from the native quota erase when the daemon returns operation bytes;
	// otherwise get_status reads it before the erase takes the record.
	var rateReports []*ie.IE
	var ratesFromErase []uint32
	if !c.restoring {
		if qids := c.releaseReports(s); len(qids) != 0 {
			if c.cfg.NativePacketRateCapacity != 0 && observer != nil {
				ratesFromErase = qids
			} else {
				var err error
				rateReports, err = c.packetRateReports(context.Background(), s, qids, ie.NewPacketRateStatusReport)
				if err != nil {
					c.log.Warn("session: no packet-rate release report", "seid", seid, "error", err)
				}
			}
		}
	}
	if !countedUsage && len(ratesFromErase) == 0 {
		observer = nil
	}
	usageFromErase, observedRates, err := c.removeWithReports(context.Background(), s, observer, countedUsage, ratesFromErase)
	if err != nil {
		c.log.Warn("session: the dataplane refused the deletion", "seid", seid, "error", err)
		return deleteResponse(req, hdr, causeOf(err))
	}
	if usage == nil {
		usage = usageFromErase
	}
	rateReports = append(rateReports, observedRates...)
	if !c.restoring {
		c.dropFlows(context.Background(), seid, held)
	}
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "session: deleted", slog.Uint64("seid", seid))
	c.checkpoint(kindDelete, seid, req, nil)
	return deleteResponse(req, hdr, ie.CauseRequestAccepted, append(usage, rateReports...)...)
}

// mergeBars folds a message's Create BAR / Update BAR parameters into the
// session's BARs. The caller holds the lock.
//
// An Update BAR carries what changes (7.5.4.3's update form is how a Session
// Modification Request or a Session Report Response hands the SMF's next
// instruction over): the parameters it names replace the ones before. All-zero
// Duration is the deactivated code rather than a value -- 8.2.29's timer is
// stopped -- so it clears the override, and a Suggested Packet Count of zero
// does the same, since "hold no packets" is not an instruction anyone sends.
func mergeBars(s *Session, bars []barReq) {
	for _, b := range bars {
		entry := s.rare().BARs[b.id]
		if entry == nil {
			entry = &bar{id: b.id}
			r := s.rareMut()
			if r.BARs == nil {
				r.BARs = map[uint8]*bar{}
			}
			r.BARs[b.id] = entry
		}
		if b.hasDuration {
			if b.deactivated {
				entry.hasDuration = false
			} else {
				entry.hasDuration, entry.duration, entry.infinite = true, b.duration, b.infinite
			}
		}
		if b.hasCount {
			entry.hasCount, entry.count = b.count > 0, b.count
		}
	}
}

// merge folds a request's objects into the session's model.
func (c *Compiler) merge(s *Session, pdrs []pdrReq, fars []farReq, bars []barReq, qers []qerReq,
	urrs []urrReq, mars []marReq, rm removals) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.released {
		return errSessionGone
	}
	c.st.beginRefs(s)
	defer c.st.finishRefs()
	c.prepareSteering(s, pdrs)
	for _, q := range qers {
		entry := s.QERs().at(q.id)
		// A GBR above the MBR is not a policy this side can hold: the committed
		// rate of a two-rate meter may not exceed its peak, and the SMF would
		// have asked for a guarantee above the ceiling (8.2.7, 8.2.8). The
		// comparison is against what the session would hold after this message,
		// because an Update QER that names only one of the two keeps the other.
		gbUL, gbDL, hasGBR := q.gbUL, q.gbDL, q.hasGBR
		mbUL, mbDL, hasRate := q.mbUL, q.mbDL, q.hasRate
		if entry != nil {
			old := c.policy(entry)
			if !hasGBR {
				gbUL, gbDL, hasGBR = old.gbUL, old.gbDL, old.hasGBR
			}
			if !hasRate {
				mbUL, mbDL, hasRate = old.mbUL, old.mbDL, old.hasRate
			}
		}
		if hasGBR && hasRate && (gbUL > mbUL || gbDL > mbDL) {
			return fmt.Errorf("%w: the QER %d's GBR is above its MBR, which no meter holds",
				errNotExpressible, q.id)
		}
		if entry == nil {
			var err error
			if entry, err = s.QERs().add(q.id, qer{id: q.id}); err != nil {
				return err
			}
		}
		// An Update QER carries what changed; every field it names replaces
		// the one before it. The provisioning is shared, so the change is made
		// on a copy.
		p := *c.policy(entry)
		p.gateUL, p.gateDL = q.gateUL, q.gateDL
		if q.hasQFI {
			// The QFI is optional in a QER (Gate Status is its one mandatory
			// IE), so an Update that leaves it out keeps the flow the session
			// holds: a QER that stopped naming its flow would quietly stop
			// marking the packets of it.
			p.hasQFI, p.qfi = true, q.qfi
		}
		if q.hasGBR {
			p.gbUL, p.gbDL, p.hasGBR = q.gbUL, q.gbDL, true
		}
		if q.hasWindow {
			p.window, p.hasWindow = q.window, true
		}
		if q.hasRate {
			p.mbUL, p.mbDL, p.hasRate = q.mbUL, q.mbDL, true
		}
		if q.hasPacketRate {
			p.hasPacketRate = true
			p.pktULSet, p.pktDLSet = q.pktULSet, q.pktDLSet
			p.pktAddSet = q.pktAddSet
			p.pktUL, p.pktUnitUL = q.pktUL, q.pktUnitUL
			p.pktDL, p.pktUnitDL = q.pktDL, q.pktUnitDL
			p.pktAddUL, p.pktAddUnitUL = q.pktAddUL, q.pktAddUnitUL
			p.pktAddDL, p.pktAddUnitDL = q.pktAddDL, q.pktAddUnitDL
		}
		if q.hasSeed {
			p.hasSeed = true
			p.seedUL, p.seedDL = q.seedUL, q.seedDL
			p.seedAddUL, p.seedAddDL = q.seedAddUL, q.seedAddDL
			p.seedValidity = q.seedValidity
		}
		if q.hasRCSR {
			p.rcsr = q.rcsr
		}
		before := *c.policy(entry)
		entry.policy = c.st.ownPolicy(s, p)
		// A Packet Rate or seed the message changed restarts the quota's
		// windows: the new epoch is what tells the dataplane this is a new
		// configuration, not state to keep counting in.
		if (q.hasPacketRate || q.hasSeed) && (entry.rateEpoch == 0 || !samePacketRate(&before, &p)) {
			c.rateEpochs++
			entry.rateEpoch = c.rateEpochs
		}
		// A Packet Rate Status the message carries is a seed the UP function
		// enforces first, until its counts are spent or its validity time
		// passes (5.4.15.2 rule 4): a new seed epoch restarts it. Nothing else
		// does, so a later profile change keeps the seed as far as it was used.
		if q.hasSeed {
			c.rateEpochs++
			entry.seedEpoch = c.rateEpochs
		}
		if q.hasRate {
			// Reserve a direction only once it can create a native record.
			// A zero-rate direction is never written; allocating its id would
			// make deletion erase a key that never existed. Keep an already
			// allocated id across later zero rates: its native record remains
			// owned until removal, and an unknown write must not free it.
			if entry.meterUL == 0 && p.mbUL != 0 {
				if id, err := c.meters.alloc(); err != nil {
					c.log.Warn("session: no meter id left for a QER", "qer", q.id)
				} else {
					entry.meterUL = id
				}
			}
			if entry.meterDL == 0 && p.mbDL != 0 {
				if id, err := c.meters.alloc(); err != nil {
					c.log.Warn("session: no meter id left for a QER", "qer", q.id)
				} else {
					entry.meterDL = id
				}
			}
		}
		if p.hasPacketRate {
			// A direction the message stops capping retires its quota id:
			// this transaction erases the record (compile) and settle hands
			// the id back once it lands. Keeping the id would leave the QER
			// naming a record that is gone, and every later erase of it --
			// the deletion's included -- would be refused. A later profile
			// for the direction takes a fresh id below.
			if entry.rateUL != 0 && !p.pktULSet {
				s.changes().retiredRates = append(s.changes().retiredRates, retiredRate{id: entry.rateUL})
				entry.rateUL = 0
			}
			if entry.rateDL != 0 && !p.pktDLSet {
				s.changes().retiredRates = append(s.changes().retiredRates, retiredRate{id: entry.rateDL, down: true})
				entry.rateDL = 0
			}
			// No quota id left is a session this UPF cannot carry as asked
			// (cause 72, as for an F-TEID): accepting it uncapped would
			// answer the SMF with a rate control that is not enforced. An
			// id taken for the other direction is released with the refusal
			// (releaseSession, rollback).
			if entry.rateUL == 0 && p.pktULSet && c.res(PacketRatesUplink) != "" {
				id, err := c.rates.alloc()
				if err != nil {
					return fmt.Errorf("%w: QER %d packet-rate id: %v", errNoResources, q.id, err)
				}
				entry.rateUL = id
			}
			if entry.rateDL == 0 && p.pktDLSet && c.res(PacketRatesDownlink) != "" {
				id, err := c.rates.alloc()
				if err != nil {
					return fmt.Errorf("%w: QER %d packet-rate id: %v", errNoResources, q.id, err)
				}
				entry.rateDL = id
			}
		}
	}
	for _, f := range fars {
		entry := s.FARs().at(f.id)
		var ext farExt
		if entry == nil {
			// A Create FAR: every field the message carries is the record's.
			var err error
			if entry, err = s.FARs().add(f.id, far{id: f.id, apply: f.apply, destIfc: f.destIfc}); err != nil {
				return err
			}
			ext.instance = f.instance
		} else {
			// An Update FAR carries what changes (7.5.4.3): a field the message
			// leaves out keeps the value the session has. The zero values are
			// not neutral here -- no Apply Action stops the forward,
			// destination interface 0 is the access side, which would send an
			// uplink forward back out of N3, and an empty instance falls back
			// to the PDI's -- so each of the three is merged only where the
			// message named it.
			ext = *c.farExt(entry)
			if f.hasApply {
				entry.apply = f.apply
			}
			if f.hasDestIfc {
				entry.destIfc = f.destIfc
			}
			if f.hasInstance {
				ext.instance = f.instance
			}
		}
		// What the forwarding parameters named, whether this message carried
		// the IE or an earlier one did: a forward's record is complete only
		// once something named each part of it.
		if f.hasFwd {
			entry.hasFwd = true
		}
		if f.hasDestIfc {
			entry.hasDestIfc = true
		}
		if f.hasPolicy {
			entry.hasPolicy = true
			ext.policy = f.policy
		}
		if f.hasOuter {
			entry.teid, entry.hasOuter = f.teid, true
			entry.setPeer(f.peer)
		}
		if f.hasBAR {
			entry.hasBAR, entry.barID = true, f.barID
		}
		if f.hasMarking {
			// The Transport Level Marking (8.2.12) merges like the instance: an
			// Update FAR that names none keeps the value the session has.
			entry.hasMarking, entry.marking = true, f.marking
		}
		if f.reference != "" {
			// The Destination Interface Type merges like the marking.
			ext.reference = f.reference
		}
		if f.hasInterfaceType {
			entry.destDataForwarding = f.destDataForwarding
		}
		if ext != *c.farExt(entry) {
			entry.ext = c.st.ownFarExt(s, ext)
		}
	}
	// What a FAR that forwards must carry (Tables 7.5.2.3-1 and 7.5.2.3-2),
	// read from the merged record: an Update FAR carries what changed, so a FAR
	// that forwards because of this message and named its forwarding
	// parameters in an earlier one is a complete FAR. A FAR that does not
	// forward is not checked -- there is no forward for the parameters to
	// describe, and a dropping FAR is how this UP is told to stop.
	for _, f := range fars {
		entry := s.FARs().at(f.id)
		if entry == nil || entry.apply&applyForw == 0 {
			continue
		}
		switch {
		case !entry.hasFwd:
			return fmt.Errorf(
				"%w: FAR %d's Apply Action forwards, and the Forwarding Parameters IE is mandatory then (Table 7.5.2.3-1)",
				errMandatoryIE, entry.id)
		case !entry.hasDestIfc:
			return fmt.Errorf(
				"%w: FAR %d's forwarding parameters name no Destination Interface, which is mandatory (Table 7.5.2.3-2)",
				errMandatoryIE, entry.id)
		case entry.destIfc > ie.DstInterface5GVNInternal:
			// The value is a 4-bit integer of which 0..5 are defined and 6..15
			// are Spare (Table 8.2.24-1): a forward toward a value no interface
			// names is a rule this UP cannot place, and the SMF is told so
			// rather than handed the direction's own hop.
			return fmt.Errorf(
				"%w: FAR %d names Destination Interface value %d, which the spec leaves spare (Table 8.2.24-1)",
				errNotExpressible, entry.id, entry.destIfc)
		case entry.destIfc == ie.DstInterfaceSGiLANN6LAN && !entry.hasPolicy:
			return fmt.Errorf(
				"%w: FAR %d forwards toward SGi-LAN/N6-LAN, and the Forwarding Policy IE is mandatory then (Table 7.5.2.3-2)",
				errMandatoryIE, entry.id)
		}
	}
	for _, m := range mars {
		entry := s.rare().MARs[m.id]
		if entry == nil {
			if !m.create {
				return fmt.Errorf("%w: the MAR %d is not in the session", errNotExpressible, m.id)
			}
			entry = &mar{id: m.id}
			r := s.rareMut()
			if r.MARs == nil {
				r.MARs = map[uint16]*mar{}
			}
			r.MARs[m.id] = entry
		}
		if m.hasFunctionality {
			if m.functionality != ie.SteeringFunctionalityATSSSLL {
				return fmt.Errorf(
					"%w: MAR %d asks for Steering Functionality %d; this UP applies ATSSS-LL only",
					errNotExpressible, m.id, m.functionality)
			}
		} else if m.create {
			return fmt.Errorf(
				"%w: Create MAR %d names no Steering Functionality (Table 7.5.2.8-1)",
				errMandatoryIE, m.id)
		}
		if m.hasMode {
			if m.mode != ie.SteeringModeActiveStandby {
				return fmt.Errorf(
					"%w: MAR %d asks for Steering Mode %d; this UP applies active/standby only",
					errNotExpressible, m.id, m.mode)
			}
			entry.mode = m.mode
		} else if m.create {
			return fmt.Errorf(
				"%w: Create MAR %d names no Steering Mode (Table 7.5.2.8-1)",
				errMandatoryIE, m.id)
		}
		for which := 0; which < 2; which++ {
			if !m.haveAccess[which] {
				continue
			}
			if m.removeAccess[which] {
				entry.accesses[which] = marAccess{}
				continue
			}
			if m.create {
				entry.accesses[which] = m.access[which]
				continue
			}
			// Update access IEs carry only the fields that changed
			// (Table 7.5.4.16-2): merge those, keep the rest.
			access := entry.accesses[which]
			if m.access[which].hasFarID {
				access.farID, access.hasFarID = m.access[which].farID, true
			}
			if m.access[which].hasPrior {
				access.priority, access.hasPrior = m.access[which].priority, true
			}
			if m.access[which].hasWeight {
				access.weight, access.hasWeight = m.access[which].weight, true
			}
			entry.accesses[which] = access
		}
		if !entry.accesses[0].hasFarID && !entry.accesses[1].hasFarID {
			return fmt.Errorf(
				"%w: MAR %d names no access forwarding action information", errMandatoryIE, m.id)
		}
	}
	mergeBars(s, bars)
	for _, u := range urrs {
		entry := s.URRs().at(u.id)
		if entry == nil {
			if !u.create {
				// An Update URR for a URR the session does not hold: the SMF
				// named something that is not there, and accepting it would
				// make a URR out of half a request.
				return fmt.Errorf("%w: the URR %d is not in the session", errNotExpressible, u.id)
			}
			if shifts := s.rare().usageShifts; shifts != nil {
				delete(shifts, u.id)
			}
			var err error
			if entry, err = s.URRs().add(u.id, urr{id: u.id, reported: stampOf(time.Now())}); err != nil {
				return err
			}
		}
		// An Update URR carries what changed (7.5.4.4); the fields it names
		// replace the ones before, and the ones it leaves out stay. The
		// provisioning is shared, so the change is made on a copy.
		l := *c.limits(entry)
		if u.hasMethod {
			l.volume, l.duration = u.volume, u.duration
		}
		if u.hasTriggers {
			l.periodic, l.onVolumeTh, l.onTimeTh = u.periodic, u.onVolumeTh, u.onTimeTh
			l.onVolQuota, l.onTimeQuota = u.onVolQuota, u.onTimeQuota
			l.onEndMarker = u.onEndMarker
			l.linkedReporting = u.linkedReporting
		}
		if u.hasPeriod {
			l.period = u.period
		}
		if u.hasVolThreshold {
			l.volThreshold = u.volThreshold
		}
		if u.hasTimeTh {
			l.timeThreshold, l.hasTimeTh = u.timeThreshold, true
		}
		if u.hasVolQuota {
			l.volQuota = u.volQuota
		}
		if u.hasTimeQuota {
			l.timeQuota, l.hasTimeQuota = u.timeQuota, true
		}
		if u.hasLinked {
			// The Linked URR IDs the update named replace the set; the links
			// themselves are checked once the whole message is folded in.
			l.linked = c.st.ownIDs(s, u.linked)
		}
		entry.limits = c.st.ownLimits(s, l)
		if u.hasVolQuota || u.hasTimeQuota || u.hasVolThreshold || u.hasTimeTh {
			// A new quota (or threshold) is the SMF granting more usage: the
			// drop a quota exhaustion put on this URR's PDRs is lifted, and the
			// next evaluation puts it back if the new limit is already reached.
			// This is the one place a provisioned quota re-opens the traffic
			// short of the session being deleted: a re-provisioned quota is not
			// spent by the traffic the old one paid for.
			entry.enforcing = false
		}
	}
	for _, id := range rm.pdrs {
		// The records stay in the dataplane until the next compile erases
		// them: it is the transaction that carries the removal out, so a
		// refused modification leaves both the PDR and its records. The
		// record moves to the removals, which own it until settle.
		if h := s.PDRs().take(id); h != 0 {
			s.changes().removed = append(s.changes().removed, h)
		}
	}
	for _, id := range rm.fars {
		// Nothing names a removed FAR's record (a snapshot holds a copy).
		s.FARs().drop(id)
	}
	for _, id := range rm.bars {
		for _, f := range s.FARs().all() {
			if f.hasBAR && f.barID == id {
				// The FAR still asks to buffer under a BAR the SMF has taken
				// away: the instruction is gone, so the association is dropped
				// rather than left dangling -- resolve writes the flow with the
				// store's own defaults, and the parameters the CP function
				// removes stop being applied, which is what 5.2.4.1 says
				// happens when the numbers end.
				f.hasBAR, f.barID = false, 0
			}
		}
		delete(s.rare().BARs, id)
	}
	for _, p := range pdrs {
		old := s.PDRs().at(p.id)
		if !p.create {
			if old == nil {
				return fmt.Errorf("%w: Update PDR names PDR %d, which the session does not hold",
					errNotExpressible, p.id)
			}
			// An Update PDR carries the IEs that change, and the UP function
			// keeps the stored value of one it leaves out (Table 7.5.4.2-1
			// NOTE 1). A PDI it leaves out is restored whole after the rule is
			// built below.
			if !p.hasPrecedence {
				p.precedence = old.precedence
			}
			if !p.hasFarID && !p.hasMAR {
				p.farID, p.hasMAR, p.marID = old.farID, old.hasMAR, old.marID
			}
		}
		// A request may remove a PDR and create it again; the removal folded in
		// above then says nothing about the PDR that is live now.
		s.forgetRemoval(p.id)
		if p.chooseV4 && !p.ueIP.IsValid() {
			a, err := c.allocateUE4(s, p.instance)
			if err != nil {
				return fmt.Errorf("PDR %d: %w", p.id, err)
			}
			p.ueIP = a
		}
		if p.chooseV6 && len(p.ue6) == 0 {
			prefix, err := c.allocateUE6(s, p.instance, p.chooseV6Bits)
			if err != nil {
				return fmt.Errorf("PDR %d: %w", p.id, err)
			}
			p.ue6 = []netip.Prefix{prefix}
		}
		pdr := &pdr{
			id: p.id, precedence: p.precedence, srcIfc: p.srcIfc,
			ue: ipOf(p.ueIP), hasUEIP: p.hasUEIP, ueIPDst: p.ueIPDst,
			farID:  p.farID,
			hasMAR: p.hasMAR, marID: p.marID,
			// After merge, hasChoose marks a TEID this UPF allocated (its N3
			// RSS hash reaches the owner index); an SMF-pinned value keeps false.
			hasFTEID: p.hasFTEID, hasChoose: p.hasFTEID && p.hasChoose && p.teid == 0, hasCHID: p.hasCHID, chid: p.chid,
			wantIPv4: p.wantIPv4, wantIPv6: p.wantIPv6,
		}
		if old != nil && p.qerIDs == nil {
			pdr.qerIDs = old.qerIDs
		} else {
			pdr.qerIDs = c.st.ownIDs(s, p.qerIDs)
		}
		if old != nil && p.urrIDs == nil {
			pdr.urrIDs = old.urrIDs
		} else {
			pdr.urrIDs = c.st.ownIDs(s, p.urrIDs)
		}
		if old != nil && !p.hasPDI {
			// An Update PDR with no PDI keeps the one the UP function stored
			// (Table 7.5.4.2-1): only a PDI it carries replaces it. The
			// F-TEID is carried over below, as for an update that names none.
			pdr.srcIfc, pdr.ueIPDst, pdr.ext = old.srcIfc, old.ueIPDst, old.ext
			pdr.sourceDataForwarding = old.sourceDataForwarding
			if old.hasUEIP {
				pdr.ue, pdr.hasUEIP = old.ue, true
				pdr.ue6 = old.ue6
			}
			pdr.sdfs = old.sdfs
		} else {
			pdr.ue6 = c.st.ownUE6(s, p.ue6)
			pdr.ext = c.st.ownExt(s, pdrExt{fteidIPv4: p.fteidIPv4, fteidIPv6: p.fteidIPv6,
				instance: p.instance, reference: p.reference, qfis: string(p.qfis),
				chooseUE4: p.chooseV4, chooseUE6: p.chooseV6})
			pdr.sourceDataForwarding = p.sourceDataForwarding
			pdr.sdfs = c.st.ownSDFs(s, p.sdfs)
		}
		var err error
		pdr.down, err = pdrDownlink(&c.st, pdr.srcIfc, pdr.hasUEIP, pdr.ueIPDst, &pdr.sdfs)
		if err != nil {
			return fmt.Errorf("PDR %d: %w", p.id, err)
		}
		if old != nil {
			// An update keeps the dataplane identity: the rule that already
			// selects this PDR keeps its action id, so a worker switching
			// between old and new state never sees a dangling reference.
			pdr.actionID = old.actionID
			pdr.writtenTunnel = old.writtenTunnel
			if !p.hasFTEID || old.down == pdr.down {
				pdr.teid = old.teid
				pdr.hasFTEID = old.hasFTEID
				pdr.endpointID, pdr.endpointFamily = old.endpointID, old.endpointFamily
				pdr.wantIPv4, pdr.wantIPv6 = old.wantIPv4, old.wantIPv6
				pdr.hasChoose, pdr.hasCHID, pdr.chid = old.hasChoose, old.hasCHID, old.chid
			}
			pdr.meterID = old.meterID
			// A PDR that keeps buffering keeps its episode: the SMF is owed one
			// Downlink Data Report per episode ("the first buffered DL packet"),
			// not one per modification. The buffering state itself is carried
			// over too, so that resolve can see a transition -- a PDR the
			// message rebuilds would otherwise look like it never buffered, and
			// the release its instruction owes would be missed.
			pdr.ddnSent, pdr.buffer = old.ddnSent, old.buffer
		}
		if p.hasFTEID {
			ext := c.ext(pdr)
			families := requestedFTEIDFamilies(pdr, ext)
			var endpoint FTEIDEndpoint
			if p.hasCHID && p.teid == 0 {
				if chosen, ok := s.rare().chids[p.chid]; ok {
					if chosen.SourceInterface != pdr.srcIfc || chosen.Instance != ext.instance ||
						!slices.Equal(chosen.Families, families) {
						return fmt.Errorf("%w: CHOOSE ID %d was reused with a different endpoint or family set", errNotExpressible, p.chid)
					}
					for _, candidate := range c.cfg.FTEIDEndpoints {
						if candidate.ID == chosen.EndpointID {
							endpoint = candidate
							break
						}
					}
					if endpoint.ID == 0 {
						return fmt.Errorf("%w: CHOOSE ID %d references an unavailable endpoint", errNotExpressible, p.chid)
					}
					if ref, _ := c.pdrReferencePoint(pdr); endpoint.ReferencePoint != ref {
						return fmt.Errorf("%w: CHOOSE ID %d was reused with a different endpoint or family set", errNotExpressible, p.chid)
					}
				} else {
					endpoint, err = c.fteidEndpoint(pdr)
				}
			} else {
				endpoint, err = c.fteidEndpoint(pdr)
			}
			if err != nil {
				return fmt.Errorf("PDR %d: %w", p.id, err)
			}
			for _, family := range families {
				if (family == 4 && !endpoint.IPv4.IsValid()) || (family == 6 && !endpoint.IPv6.IsValid()) {
					return fmt.Errorf("%w: CHOOSE ID %d endpoint lacks requested family %d", errNotExpressible, p.chid, family)
				}
			}
			if (ext.fteidIPv4.IsValid() && endpoint.IPv4 != ext.fteidIPv4) ||
				(ext.fteidIPv6.IsValid() && endpoint.IPv6 != ext.fteidIPv6) {
				return fmt.Errorf("%w: CHOOSE ID %d was reused with a different endpoint address", errNotExpressible, p.chid)
			}
			pdr.endpointID = endpoint.ID
			pdr.wantIPv4, pdr.wantIPv6 = slices.Contains(families, 4), slices.Contains(families, 6)
			pdr.endpointFamily = families[0]
			if p.teid != 0 {
				pdr.teid = p.teid
				pdr.hasChoose = false
				c.teids.reserve(p.teid)
			} else if p.hasChoose {
				pdr.hasChoose = true
				if p.hasCHID {
					chosen, ok := s.rare().chids[p.chid]
					if !ok {
						teid, err := c.allocSteeringTEID(s)
						if err != nil {
							return fmt.Errorf("%w: %v", errNoResources, err)
						}
						chosen = chosenFTEID{
							TEID: teid, EndpointID: endpoint.ID,
							Families: slices.Clone(families), SourceInterface: pdr.srcIfc,
							Instance: ext.instance,
						}
						r := s.rareMut()
						if r.chids == nil {
							r.chids = map[uint8]chosenFTEID{}
						}
						r.chids[p.chid] = chosen
					}
					pdr.teid = chosen.TEID
				} else {
					teid, err := c.allocSteeringTEID(s)
					if err != nil {
						return fmt.Errorf("%w: %v", errNoResources, err)
					}
					pdr.teid = teid
				}
			} else {
				return fmt.Errorf("%w: an F-TEID with TEID zero must carry CHOOSE", errNotExpressible)
			}
		}
		if p.ueIP.IsValid() && (p.srcIfc != ie.SrcInterfaceAccess || !p.ueIPDst) {
			s.UEIP = p.ueIP
		}
		// The form being replaced: its rule key, and the TEID it held, are
		// erased unless the transaction that carries this update writes them
		// (compile). It moves to the stale forms, which own it until settle;
		// the new form takes a slot of its own.
		oldH := s.PDRs().handle(p.id)
		if pdr, err = s.PDRs().add(p.id, *pdr); err != nil {
			return err
		}
		if oldH != 0 {
			s.changes().stale = append(s.changes().stale, oldH)
		}
		if pdr.teid != 0 {
			if err := c.claimFTEID(s, pdr); err != nil {
				return err
			}
		}
	}
	// A removed MAR that a PDR still names is refused: the PDR's only egress
	// would be gone, and the packet path would drop it with no cause the SMF
	// could see. This is read after the PDRs are folded in, so a message that
	// removes the PDR and its MAR together is accepted.
	for _, id := range rm.mars {
		for _, p := range s.PDRs().all() {
			if p.hasMAR && p.marID == id {
				return fmt.Errorf(
					"%w: MAR %d is still named by PDR %d", errNotExpressible, id, p.id)
			}
		}
		if old := s.rare().MARs[id]; old != nil {
			s.changes().removedMARs = append(s.changes().removedMARs, old)
			delete(s.rare().MARs, id)
		}
	}
	createdQERs := make(map[uint32]bool, len(qers))
	for _, q := range qers {
		createdQERs[q.id] = true
	}
	for _, id := range rm.qers {
		if createdQERs[id] {
			// The message also brings this QER (a replacement): the removal
			// says nothing about the QER that is live now, the way a PDR
			// removed and created again is not a removal (forgetRemoval).
			continue
		}
		if err := c.unlinkFromPDRs(s, id, func(p *pdr) *idList { return &p.qerIDs }); err != nil {
			return err
		}
		if h := s.QERs().take(id); h != 0 {
			// The QER goes. Its record moves to the removed QERs: the
			// transaction erases its meter and quota records (compile), and
			// settle frees it and hands its ids back once that lands.
			// Releasing them here would hand an id back to the pool that a
			// refused modification restores the QER to -- and that another
			// session would then police with while this one still names it.
			r := s.rareMut()
			r.removedQERs = append(r.removedQERs, h)
		}
	}
	for _, id := range rm.urrs {
		if c.urrLinkedByAnotherURR(s, id) {
			// Another URR of the session still links to this one (8.2.55):
			// removing it would leave that link dangling and the group's report
			// short a URR. The SMF updates the linking URR first.
			return fmt.Errorf("%w: the URR %d is still linked by another URR of the session",
				errNotExpressible, id)
		}
		if err := c.unlinkFromPDRs(s, id, func(p *pdr) *idList { return &p.urrIDs }); err != nil {
			return err
		}
		if shifts := s.rare().usageShifts; shifts != nil {
			delete(shifts, id)
		}
		s.URRs().drop(id)
	}
	// Only PDR membership/PDIs can change SDF definitions or packet direction.
	// FAR, QER, URR, BAR and MAR changes still go through resolve below.
	if len(pdrs) != 0 || len(rm.pdrs) != 0 {
		if err := c.resolveSDFIDs(s); err != nil {
			return err
		}
		for _, p := range s.PDRs().all() {
			down, err := pdrDownlink(&c.st, p.srcIfc, p.hasUEIP, p.ueIPDst, &p.sdfs)
			if err != nil {
				return fmt.Errorf("PDR %d: %w", p.id, err)
			}
			if p.down != down {
				p.rules = idList{}
			}
			p.down = down
		}
	}
	tunnelDirections := map[uint32]bool{}
	for _, p := range s.PDRs().all() {
		if p.teid == 0 {
			continue
		}
		if down, exists := tunnelDirections[p.teid]; exists && down != p.down {
			return fmt.Errorf("%w: F-TEID %#x has conflicting ingress directions", errNotExpressible, p.teid)
		}
		tunnelDirections[p.teid] = p.down
	}
	c.finishSteering(s)
	// Resolution and cross-rule validation run once in compileModel, under
	// its lock, so intervening usage enforcement is included in the write.
	return nil
}

// pdrDownlink resolves packet direction from the PDI's UE-address side when it
// is explicit, or from an SDF "assigned" side when the PDI omits that IE.
// Source Interface is only the ordinary fallback; Access is always uplink.
func pdrDownlink(st *store, srcIfc uint8, hasUEIP, ueIPDst bool, sdfs *idList) (bool, error) {
	if srcIfc == ie.SrcInterfaceAccess {
		return false, nil
	}
	if hasUEIP {
		return ueIPDst, nil
	}

	hasDirection, down := false, false
	for i := range sdfs.len() {
		sdf := st.sdfAt(sdfs, i)
		if sdf.bare {
			continue
		}
		if sdf.srcAssigned && sdf.dstAssigned {
			return false, fmt.Errorf("%w: an SDF filter marks the UE as both source and destination",
				errNotExpressible)
		}
		if !sdf.srcAssigned && !sdf.dstAssigned {
			continue
		}
		candidate := sdf.dstAssigned
		if hasDirection && down != candidate {
			return false, fmt.Errorf("%w: PDI SDF filters imply conflicting packet directions",
				errNotExpressible)
		}
		hasDirection, down = true, candidate
	}
	if hasDirection {
		return down, nil
	}
	return true, nil
}

// resolveMAR derives one MAR's two accesses into the packet path's numbers: the
// Router next hop each FAR leaves by, the tunnel record an access that adds an
// outer header names, and the preferred access the priority IE selects. It is
// called for every MAR the session holds, and is idempotent: a tunnel id
// allocated by an earlier compile is kept.
func (c *Compiler) resolveMAR(s *Session, m *mar) error {
	if m.mode != ie.SteeringModeActiveStandby {
		return fmt.Errorf("%w: MAR %d uses Steering Mode %d; this UP applies active/standby only",
			errNotExpressible, m.id, m.mode)
	}
	if m.policyID == 0 {
		id, err := c.policies.alloc()
		if err != nil {
			return fmt.Errorf("MAR %d: allocating a steering policy: %w", m.id, err)
		}
		m.policyID = id
	}
	ifc, err := c.marInterface(s, m.id)
	if err != nil {
		return err
	}
	active := -1
	for which := 0; which < 2; which++ {
		access := &m.accesses[which]
		if !access.hasFarID {
			// The access is not provisioned (the SMF omitted it, which
			// active/standby allows for an access with no standby).
			continue
		}
		switch access.priority {
		case ie.PriorityActive:
			if active != -1 {
				return fmt.Errorf("%w: MAR %d names both accesses active", errNotExpressible, m.id)
			}
			active = which
		case ie.PriorityStandby, ie.PriorityNoStandby:
			// No Standby is an access that is present but never selected as
			// the standby (Table 7.5.2.8-2). It remains a valid active/standby
			// access; it is not one of the unsupported modes.
		default:
			return fmt.Errorf(
				"%w: MAR %d's %s access has Priority %d; active/standby needs PriorityActive and PriorityStandby",
				errNotExpressible, m.id, []string{"3GPP", "non-3GPP"}[which], access.priority)
		}
	}
	if active == -1 {
		return fmt.Errorf("%w: MAR %d names no active access", errNotExpressible, m.id)
	}
	for which := 0; which < 2; which++ {
		access := &m.accesses[which]
		m.tunnelLocalAddresses[which] = netip.Addr{}
		m.transportRouteDomains[which] = 0
		if !access.hasFarID || access.priority == ie.PriorityNoStandby {
			s.retireTunnel(m.tunnelIDs[which])
			m.nextHops[which] = 0
			m.tunnelIDs[which] = 0
			continue
		}
		far := s.FARs().at(access.farID)
		if far == nil {
			return fmt.Errorf("%w: MAR %d's %s access names FAR %d, which the session does not hold",
				errNotExpressible, m.id, []string{"3GPP", "non-3GPP"}[which], access.farID)
		}
		if far.apply&applyForw == 0 {
			return fmt.Errorf("%w: MAR %d's %s access names FAR %d, which does not forward",
				errNotExpressible, m.id, []string{"3GPP", "non-3GPP"}[which], access.farID)
		}
		hop, err := c.egressHop(far, ifc, c.cfg.Down)
		if err != nil {
			return err
		}
		if hop == 0 {
			return fmt.Errorf(
				"%w: MAR %d's %s access has no Router next hop", errNotExpressible,
				m.id, []string{"3GPP", "non-3GPP"}[which])
		}
		m.nextHops[which] = hop
		if far.hasOuter {
			if c.cfg.Down.Tunnels == "" {
				return fmt.Errorf(
					"%w: MAR %d's %s access adds an outer header, but the graph has no downlink tunnel module",
					errNotExpressible, m.id, []string{"3GPP", "non-3GPP"}[which])
			}
			if m.tunnelIDs[which] == 0 {
				id, err := c.actions.alloc()
				if err != nil {
					return fmt.Errorf("MAR %d: allocating a tunnel for the %s access: %w",
						m.id, []string{"3GPP", "non-3GPP"}[which], err)
				}
				m.tunnelIDs[which] = id
			}
			endpoint, local, err := c.tunnelEndpoint(far, ifc)
			if err != nil {
				return fmt.Errorf("MAR %d's %s access: %w", m.id,
					[]string{"3GPP", "non-3GPP"}[which], err)
			}
			m.tunnelLocalAddresses[which] = local
			m.transportRouteDomains[which] = endpoint.TransportRouteDomain
		} else {
			s.retireTunnel(m.tunnelIDs[which])
			m.tunnelIDs[which] = 0
		}
	}
	// The preferred access is the active one; the field is an index because
	// that is what the packet path reads.
	m.preferred = uint32(active)
	// The PDR matcher writes the shared policy id, not the session-local MAR
	// id: two sessions may both use MAR 7 without sharing a policy.
	for _, p := range pdrsInOrder(s) {
		if p.hasMAR && p.marID == m.id {
			p.policyID = m.policyID
		}
	}
	return nil
}

// marInterface is the deployment interface a MAR's accesses leave by: the PDI
// interface of the PDR that names it. One MAR is one policy, so every PDR
// naming it must be in the same interface; two interfaces would need two
// policies for one pfcp MAR.
func (c *Compiler) marInterface(s *Session, id uint16) (routing.Interface, error) {
	var chosen routing.Interface
	found := false
	for _, p := range pdrsInOrder(s) {
		if !p.hasMAR || p.marID != id {
			continue
		}
		ifc, err := c.interfaceFor(p)
		if err != nil {
			return routing.Interface{}, err
		}
		if !found {
			chosen, found = ifc, true
			continue
		}
		if ifc.Instance != chosen.Instance || ifc.Domain != chosen.Domain {
			return routing.Interface{}, fmt.Errorf(
				"%w: MAR %d is named by PDRs in two network instances (%q and %q)",
				errNotExpressible, id, chosen.Instance, ifc.Instance)
		}
	}
	if found {
		return chosen, nil
	}
	if c.cfg.Instances != nil {
		return c.cfg.Instances.Default(), nil
	}
	return routing.Interface{}, nil
}

// retireTunnel records a tunnel record that an update stopped using. compile
// erases it and settle returns its id after the transaction lands; keeping it
// only on the MAR would lose it, because resolve overwrites the field.
func (s *Session) retireTunnel(id uint32) {
	if id == 0 {
		return
	}
	for _, old := range s.pending.retiredIDs() {
		if old == id {
			return
		}
	}
	s.changes().retiredTunnels = append(s.changes().retiredTunnels, id)
}

// resolve derives what each PDR's FAR and QERs mean for the dataplane: a
// forward or a drop, the meter of the QER this direction is policed by, and
// (downlink) the tunnel record the FAR's outer header creation names. compile
// calls it too, and that is not redundancy: a URR's enforcement changes the
// model with no message from the SMF (report.go), so what a transaction writes
// must follow the model as it is now rather than as the last message left it.
// The caller holds the lock.
func (c *Compiler) resolve(s *Session) error {
	if c.sessions[s.LocalSEID] == s {
		defer c.track(s)
	}
	// The one QER each PDR's rates come from, chosen for the session (finding
	// 6: one rule's action carries one meter id, so a PDR naming several
	// rate-bearing QERs is policed by one of them -- sharedRateQER says which
	// and why).
	shared, hasShared := c.sharedRateQER(s)
	// One rule carries one packet-rate id, so a PDR names at most one QER
	// that caps its direction's packet rate (checked below).
	// A Packet Rate is enforced by a module the deployment names: without it
	// the chain would carry a quota id no module reads, and the SMF would be
	// told a cap it does not have. Refused where the flags are missing, the
	// way a tunnel-less forward is.
	for _, q := range qersInOrder(s) {
		pol := c.policy(q)
		if !pol.hasPacketRate {
			continue
		}
		if pol.pktULSet && c.target.Resource(PacketRatesUplink) == "" {
			return fmt.Errorf(
				"%w: QER %d's uplink Packet Rate needs a PacketRate module for uplink",
				errNotExpressible, q.id)
		}
		if pol.pktDLSet && c.target.Resource(PacketRatesDownlink) == "" {
			return fmt.Errorf(
				"%w: QER %d's downlink Packet Rate needs a PacketRate module for downlink",
				errNotExpressible, q.id)
		}
	}
	linkedTo := make(map[uint32]bool, s.URRs().len())
	for _, uid := range urrIDsInOrder(s) {
		for _, lid := range c.linked(s.URRs().at(uid)) {
			if s.URRs().at(lid) == nil {
				// The link names a URR the session does not hold (the SMF
				// created or updated the URR with a Linked URR ID for something
				// it did not provision, or removed the target in the same
				// message): the group's report would name a URR nobody knows,
				// refused the way a PDR naming an unknown URR is.
				return fmt.Errorf(
					"%w: URR %d's Linked URR ID names URR %d, which the session does not hold",
					errNotExpressible, uid, lid)
			}
			linkedTo[lid] = true
		}
	}
	for _, id := range idsOf(s.rare().MARs) {
		if err := c.resolveMAR(s, s.rare().MARs[id]); err != nil {
			return err
		}
	}
	for _, uid := range urrIDsInOrder(s) {
		// LIUSA (8.2.19) is the link itself: a URR that asks for Linked Usage
		// Reporting has no report of its own -- the group's is owed when a URR
		// it is linked to is due -- so a LIUSA URR with no link in either
		// direction is a URR the SMF asked to hear about and never would.
		if l := c.limits(s.URRs().at(uid)); l.linkedReporting && l.linked.len() == 0 && !linkedTo[uid] {
			return fmt.Errorf(
				"%w: URR %d asks for Linked Usage Reporting (LIUSA), and no URR of the session is linked to it",
				errNotExpressible, uid)
		}
		// REEMR asks to hear of an End Marker, which only a drained End Marker
		// log sees: accepted without one, the report could never be sent.
		if c.limits(s.URRs().at(uid)).onEndMarker && c.cfg.GTPUEndMarkers == "" {
			return fmt.Errorf(
				"%w: URR %d asks for End Marker reception reports (REEMR), and this deployment tracks no End Markers",
				errNotExpressible, uid)
		}
	}
	pdrs := pdrsInOrder(s)
	var ue6 uint32
	ambiguousUE6 := false
	hasExplicitIPv4 := false
	// scale: scan only this session's MaxPDRs for explicit UE selectors.
	for _, p := range pdrs {
		if !p.hasUEIP || !p.subscriberSide() {
			continue
		}
		hasExplicitIPv4 = hasExplicitIPv4 || p.ue.IsValid()
		if p.ue6 != 0 {
			ambiguousUE6 = ambiguousUE6 || (ue6 != 0 && ue6 != p.ue6)
			ue6 = p.ue6
		}
	}
	if ue6 != 0 && !hasExplicitIPv4 {
		// A replacement PDI can remove IPv4 from an inherited dual-stack
		// selector. Do not carry the session's old IPv4 into that rule.
		s.UEIP = netip.Addr{}
	}
	for _, p := range pdrs {
		oldDomain, oldUE, oldUE6, oldRelay := p.domain, p.ue, p.ue6, p.relay
		far := s.FARs().at(p.farID)
		dir := c.direction(p)
		ifc, err := c.interfaceFor(p)
		if err != nil {
			return err
		}
		p.domain, p.resultDomain = ifc.Domain, ifc.Domain
		wasBuffering := p.buffer
		if p.hasMAR {
			// A MAR PDR has no FAR of its own: the MAR's selected access is
			// the egress, and AtsssSteer writes the next hop and tunnel it
			// names. The rule's action record still carries the PDR's meter
			// and counters, so this branch only decides the egress.
			if !p.down {
				return fmt.Errorf(
					"%w: PDR %d names a MAR on the uplink; this UP steers downlink accesses only",
					errNotExpressible, p.id)
			}
			if c.cfg.Atsss == "" {
				return fmt.Errorf(
					"%w: PDR %d names MAR %d, but the graph has no AtsssSteer module",
					errNotExpressible, p.id, p.marID)
			}
			m := s.rare().MARs[p.marID]
			if m == nil {
				return fmt.Errorf("%w: PDR %d names MAR %d, which the session does not hold",
					errNotExpressible, p.id, p.marID)
			}
			if err := c.resolveMAR(s, m); err != nil {
				return err
			}
			p.nextHop = 0
			p.drop, p.buffer, p.tunnel = false, false, noTunnel
		} else {
			hop, err := c.egressHop(far, ifc, dir)
			if err != nil {
				return err
			}
			p.nextHop = hop
			// The route domain the result writes is the PDI's, except for a
			// forward back into classification over 5G VN Internal, where it
			// is the forward's own instance -- the 5G VN group (TS 29.244 5.23),
			// which the second step's PDRs are keyed by. An N19 arrival's PDI
			// names the instance of its F-TEID's address (Table 7.5.2.2-2
			// NOTE 2) and its FAR the group's.
			if far != nil && far.destIfc == ie.DstInterface5GVNInternal {
				if egress, err := c.forwardEgress(far, ifc); err == nil {
					p.resultDomain = egress.Domain
				}
			}
			// A FAR that asks for buffering and not for forwarding (Apply Action
			// BUFF, 8.2.26) is the idle-UE downlink case: the packets are held and
			// the SMF is told they arrived. Where the deployment has a store
			// (Config.Buffering), the rule delivers them on that branch; where it
			// has none, they are dropped, because delivering traffic the SMF asked
			// to hold would be worse than dropping it (docs/claims.md's row
			// over 7.5.2.6).
			// Buffering is the downlink's: a BAR is the instruction for downlink data
			// (5.2.4.1), and only the downlink chain has the branch. A BUFF-only FAR
			// on an uplink PDR -- which no SMF should send -- keeps the drop it had,
			// rather than gating to a branch that is not in its chain.
			p.buffer = c.cfg.Buffering != nil && far != nil && p.downlink() &&
				far.apply&applyForw == 0 && far.apply&applyBuff != 0
			// The report is the SMF's to ask for: NOCP is set with BUFF (8.2.26),
			// and without it the held packets are reported to nobody.
			p.notify = p.buffer && far.apply&applyNOCP != 0
			p.drop = far == nil || (far.apply&applyForw == 0 && !p.buffer)
		}
		if !p.buffer {
			// The episode is over: this PDR no longer holds packets, so a later
			// BUFF is a new one and owes its own first-packet report (5.2.4.1),
			// and what the flow held is released once the transaction that
			// ended it has landed (5.2.4.1's "stop applying buffering when new
			// instruction is received").
			p.ddnSent = false
			if wasBuffering && p.actionID != 0 {
				s.changes().ending = append(s.changes().ending, p.actionID)
			}
		}
		if p.buffer && far.hasBAR && s.rare().BARs[far.barID] == nil {
			// The FAR names a BAR the session does not hold. 5.2.4.1 makes the
			// BAR the CP function's instruction ("the CP function needs to
			// provision a (possibly empty) BAR and associate it to the FARs"),
			// so buffering under numbers nobody sent is a guess -- refused the
			// way a PDR naming a URR the session does not have is.
			return fmt.Errorf("%w: PDR %d's FAR names BAR %d, which the session does not hold",
				errNotExpressible, p.id, far.barID)
		}
		p.meterID = 0
		p.packetRateID = 0
		p.tunnel = noTunnel
		p.tunnelEnd = 0
		p.encapQFI = 0
		p.hasEncapQFI = false
		var sharedUL, ownUL, sharedDL, ownDL uint32
		var rateID, rateQER uint32
		rateQERs := func(qid, id uint32) error {
			// 5.4.15.3 lets the SMF associate DL PDRs to both a Serving
			// PLMN rate control QER and a Small Data Rate Control one; each
			// caps the traffic, and one quota id per rule enforces only
			// one. Enforcing one of them while accepting both would tell the
			// SMF a cap the UP function does not apply.
			if rateQER != 0 && rateQER != qid {
				return fmt.Errorf(
					"%w: PDR %d names QERs %d and %d, which both cap its packet rate; one rule enforces one",
					errNotExpressible, p.id, rateQER, qid)
			}
			rateQER, rateID = qid, id
			return nil
		}
		for _, qid := range c.st.ids(&p.qerIDs) {
			q := s.QERs().at(qid)
			if q == nil {
				// A PDR naming a QER the session does not hold: the SMF named
				// something that is not there, and carrying the rule on without
				// it would give the flow no gate and no meter -- enforcement
				// the CP function asked for and silently did not get. Refused
				// the way a dangling URR or BAR reference is.
				return fmt.Errorf("%w: PDR %d's QER %d is not in the session",
					errNotExpressible, p.id, qid)
			}
			entry := c.policy(q)
			if entry.hasQFI {
				// A QER can request QFI insertion in either direction
				// (TS 29.244 Table 7.5.2.5-1); the last QER naming one wins.
				p.encapQFI, p.hasEncapQFI = entry.qfi, true
			}
			if !p.downlink() {
				if entry.gateUL == ie.GateStatusClosed {
					// A closed gate is an instruction to stop, not to hold: it
					// outranks the FAR's BUFF for this PDR. Every QER the PDR
					// names is folded this way -- a gate that is closed in any
					// of them stops the traffic, whichever one's rates win.
					p.drop, p.buffer = true, false
				}
				if entry.hasRate && entry.mbUL != 0 {
					// The direction's own rate: a QER that caps nothing
					// uplink (an MBR of zero there) leaves the PDR unmetered
					// rather than writing a meter that caps nothing. The
					// session's shared QER wins when the PDR names it; a PDR
					// that names only its own flow's QER keeps that QER's
					// meter, which is the enforcement it would have had
					// before the shared one was preferred.
					if hasShared && qid == shared {
						sharedUL = q.meterUL
					} else {
						ownUL = q.meterUL
					}
				}
				if entry.hasPacketRate && entry.pktULSet {
					if err := rateQERs(qid, q.rateUL); err != nil {
						return err
					}
				}
			} else {
				if entry.gateDL == ie.GateStatusClosed {
					p.drop, p.buffer = true, false
				}
				if entry.hasRate && entry.mbDL != 0 {
					if hasShared && qid == shared {
						sharedDL = q.meterDL
					} else {
						ownDL = q.meterDL
					}
				}
				if entry.hasPacketRate && entry.pktDLSet {
					if err := rateQERs(qid, q.rateDL); err != nil {
						return err
					}
				}
			}
		}
		if p.hasMAR && p.hasEncapQFI {
			return fmt.Errorf(
				"%w: PDR %d names MAR %d and a QER with a QFI; one MAR tunnel is shared by its PDRs, so a per-PDR QFI has no record to carry it",
				errNotExpressible, p.id, p.marID)
		}
		// The meter this PDR is policed by: the session's shared QER when the
		// PDR names it, else the last rate-bearing QER of its own (which is
		// what a PDR that names only a flow QER had before). The two are kept
		// apart as well, for a two-level Meter: the PDR result writes the flow
		// meter ID first, so a red flow bucket does not charge the shared session
		// bucket.
		switch {
		case p.downlink():
			p.ownMeterID, p.sharedMeterID = ownDL, sharedDL
			if sharedDL != 0 {
				p.meterID = sharedDL
			} else {
				p.meterID = ownDL
			}
		default:
			p.ownMeterID, p.sharedMeterID = ownUL, sharedUL
			if sharedUL != 0 {
				p.meterID = sharedUL
			} else {
				p.meterID = ownUL
			}
		}
		p.packetRateID = rateID
		if !p.hasMAR && far != nil && far.hasOuter && far.apply&applyForw != 0 && !p.drop {
			if dir.Tunnels == "" {
				// The FAR adds an outer header, so the forward's packets must
				// leave in a tunnel -- indirect data forwarding (Destination
				// Interface Access) or an N9 uplink (Destination Interface Core
				// with an Outer Header Creation). The tunnel's parameters are a
				// per-session record in the direction's encap module, and this
				// deployment names none: compiling the rule anyway would send
				// the packets to an encap that has no session for them, which
				// drops them (datapath/gtpu_encap.cc) -- a silent blackhole the
				// SMF never hears about.
				return fmt.Errorf(
					"%w: PDR %d's FAR adds an outer header, but the graph has no tunnel module for this direction",
					errNotExpressible, p.id)
			}
			endpoint, local, err := c.tunnelEndpoint(far, ifc)
			if err != nil {
				return fmt.Errorf("PDR %d's outer GTP-U tunnel: %w", p.id, err)
			}
			c.setTunnelEnd(s, p, local, endpoint.TransportRouteDomain)
			p.tunnel = tunnelSideOf(p.downlink())
		}
		for _, uid := range c.st.ids(&p.urrIDs) {
			if s.URRs().at(uid) == nil {
				// A PDR the SMF associated with a URR it did not provision (or
				// removed in the same message): the traffic would be counted by
				// nobody, and the report the SMF expects for that URR would
				// never arrive. A URR that exists but measures nothing is the
				// other half of this check, below.
				return fmt.Errorf("%w: PDR %d names the URR %d, which the session does not have",
					errNotExpressible, p.id, uid)
			}
			if dir.Counters == "" {
				// The graph has no counting module for this direction (a
				// deployment that does not charge, or a flag left empty): the
				// session would compile with a URR that measures nothing, and
				// every report from it would say zero -- the quietly-wrong
				// report this refusal exists to avoid.
				return fmt.Errorf(
					"%w: PDR %d names the URR %d, and this graph has no usage counters in that direction",
					errNotExpressible, p.id, uid)
			}
			if s.URRs().at(uid).enforcing {
				// The URR's quota is used up (5.2.2.2.1): the traffic of every
				// PDR that names it stops, by compiling to the drop gate. A
				// modification that provisions a new quota or threshold clears
				// the flag, which is how the SMF re-opens the traffic, and the
				// next transaction then writes the rule again with its action.
				p.drop = true
			}
		}
		// A PDR that names a local F-TEID and no address of its own, and
		// whose FAR hands the packet on -- into another GTP-U tunnel, or back
		// to classification over 5G VN Internal -- relays that tunnel: the
		// indirect data forwarding tunnel of an N2 handover (TS 23.502
		// 4.9.1.3.2 steps 11b and 11d), an N19 tunnel of a group-level N4
		// session (TS 23.501 5.8.2.13.1). The F-TEID identifies it (TS 29.244
		// 5.2.1), and what arrives on it is not this session's subscriber's
		// own uplink -- forwarded downlink, or another member's traffic -- so
		// the session's address is not keyed in (matchValue leaves the
		// fields open; the admission context is exact).
		p.relay = !p.hasUEIP && p.teid != 0 && far != nil && far.apply&applyForw != 0 &&
			(far.hasOuter || far.destIfc == ie.DstInterface5GVNInternal)
		if p.relay {
			p.ue, p.ue6 = ipAddr{}, 0
		} else if !p.hasUEIP {
			// The PDI names no address of its own, so the session's is the one
			// an SMF means (it may send the address on one direction only). An
			// uplink rule with the address masked out instead would match every
			// session's decapsulated packets at that precedence.
			if ambiguousUE6 {
				return fmt.Errorf("%w: PDR %d must name its IPv6 prefix; this session has different explicit selectors",
					errNotExpressible, p.id)
			}
			p.ue, p.ue6 = ipOf(s.UEIP), ue6
		}
		if c.cfg.Instances != nil && p.subscriberSide() && len(ifc.Pool) != 0 {
			if p.ue.IsValid() && !ifc.Serves(p.ueIP()) {
				return fmt.Errorf("%w: PDR %d's address %s is outside the pool of the network instance %q",
					errNotExpressible, p.id, p.ueIP(), ifc.Instance)
			}
			// The instance must serve the entire subscriber prefix, not
			// just its base address.
			for prefix := range c.st.ue6Prefixes(p.ue6) {
				if !slices.ContainsFunc(ifc.Pool, func(pool netip.Prefix) bool {
					return pool.Bits() <= prefix.Bits() && pool.Contains(prefix.Addr())
				}) {
					return fmt.Errorf("%w: PDR %d's prefix %s is outside the pool of the network instance %q",
						errNotExpressible, p.id, prefix, ifc.Instance)
				}
			}
		}
		if p.rules.n != 0 && (p.domain != oldDomain || p.ue != oldUE || p.ue6 != oldUE6 || p.relay != oldRelay) {
			// A FAR can change whether a local F-TEID relays other UEs'
			// packets. Its old selector must be erased just like a new PDI's.
			old := *p
			old.domain, old.ue, old.ue6, old.relay = oldDomain, oldUE, oldUE6, oldRelay
			if err := c.keepStale(s, old); err != nil {
				return err
			}
			p.rules = idList{}
		}
	}
	return nil
}

// interfaceFor resolves a PDR's PDI to the deployment's interface: the network
// instance the SMF named (TS 29.244 8.2.4), or the deployment's default when it
// named none. A name the deployment does not configure is a rule it cannot
// place -- before this was read, a PDI naming another instance was
// indistinguishable from one naming ours (docs/claims.md's row over
// 8.2.89/8.2.4).
func (c *Compiler) interfaceFor(p *pdr) (routing.Interface, error) {
	if c.cfg.Instances == nil {
		// The one-instance deployment: every rule is domain 0, and each
		// forward takes the direction's own next hop.
		return routing.Interface{}, nil
	}
	ifc := c.cfg.Instances.Default()
	if instance := c.ext(p).instance; instance != "" {
		found, ok := c.cfg.Instances.Lookup(instance)
		if !ok {
			return routing.Interface{}, fmt.Errorf(
				"%w: the PDI names the network instance %q, and this deployment serves %s",
				errNotExpressible, instance, strings.Join(c.cfg.Instances.Names(), ", "))
		}
		ifc = found
	}
	return ifc, nil
}

// forwardEgress is the interface a forward leaves by: the FAR's own Network
// Instance when it names one (TS 29.244 8.2.4 inside the Forwarding
// Parameters), and the PDI's interface otherwise. The two need not agree -- an
// uplink rule may select a flow in one instance and send it out of N9 toward
// another -- and a deployment that resolves no instances at all (no -instances)
// has the one interface, whose hop is the direction's own.
func (c *Compiler) forwardEgress(far *far, ifc routing.Interface) (routing.Interface, error) {
	return c.instanceEgress(c.farExt(far).instance, ifc)
}

// instanceEgress is forwardEgress for a FAR naming the network instance
// instance ("" for none).
func (c *Compiler) instanceEgress(instance string, ifc routing.Interface) (routing.Interface, error) {
	if instance == "" || c.cfg.Instances == nil {
		return ifc, nil
	}
	found, ok := c.cfg.Instances.Lookup(instance)
	if !ok {
		return routing.Interface{}, fmt.Errorf(
			"%w: the FAR's forwarding parameters name the network instance %q, and this deployment serves %s",
			errNotExpressible, instance, strings.Join(c.cfg.Instances.Names(), ", "))
	}
	return found, nil
}

// egressHop is where a PDR's forward leaves by: the deployment's egress table
// (internal/routing), read by the FAR's Destination Interface value (TS 29.244
// 8.2.24, Table 8.2.24-1) and by whether the FAR adds an outer header. It
// replaces the direction's own hop, which is what every forward took before the
// value was read at all: an uplink forward toward the access side used to leave
// for N6, and a forward toward the service LAN or the 5G VN silently took the
// data network's exit.
//
// The deployment declares what each egress is (the -instances flag's
// *-next-hop keys); a forward whose egress it declares nothing for is refused
// with the rule-failure cause, because sending it anywhere else would be
// forwarding traffic toward an interface the deployment never built.
//
// A FAR that does not forward -- a drop, or a BUFF-only FAR -- makes no egress
// decision: there is no forward to place, and in hop mode the hop returned here
// is unused (its rule delivers on the drop gate). In destination mode it is not
// unused: the action record names it as a reference to the routes table, and a
// nonzero one would name a route the deployment need not have (a routed graph
// with no hop for the direction's fallback hands the packet to a Router that
// never sees the buffering branch). Hop 0 is the mode's "no next hop", so a
// non-forwarding FAR in destination mode names that.
func (c *Compiler) egressHop(far *far, ifc routing.Interface, dir Direction) (uint32, error) {
	if far == nil || far.apply&applyForw == 0 {
		if c.cfg.RouteMode == RouteByDestination {
			return 0, nil
		}
		return dir.NextHop, nil
	}
	if c.cfg.RouteMode == RouteByDestination {
		return c.destinationHop(far, ifc)
	}
	switch far.destIfc {
	case ie.DstInterfaceAccess:
		egress, err := c.forwardEgress(far, ifc)
		if err != nil {
			return 0, err
		}
		if hop, ok := egress.Hop(routing.Egress{DestIfc: ie.DstInterfaceAccess, Tunnel: far.hasOuter}); ok {
			return hop, nil
		}
		// The access side: whichever direction the PDR is on, the forward
		// leaves through the encap, and a deployment that names no
		// -access-next-hop takes the downlink direction's own hop, which is the
		// encap's gate in every deployed graph.
		//
		// An uplink PDR forwarding toward the access side is indirect data
		// forwarding (TS 29.244 8.2.2 NOTE 2): the packets go back out of N3,
		// in a tunnel, toward the target gNB.
		if c.cfg.AccessNextHop != 0 {
			return c.cfg.AccessNextHop, nil
		}
		return c.cfg.Down.NextHop, nil

	case ie.DstInterfaceCore:
		egress, err := c.forwardEgress(far, ifc)
		if err != nil {
			return 0, err
		}
		if far.hasOuter {
			// An outer header and the core side is a tunnel out of the
			// instance: the far end of an N9 link, or the tunnel of an
			// indirect forward.
			if hop, ok := egress.Hop(routing.Egress{DestIfc: ie.DstInterfaceCore, Tunnel: true}); ok {
				return hop, nil
			}
			return 0, fmt.Errorf(
				"%w: the forward adds a tunnel out of %s, and this deployment declares no tunnel egress for it",
				errNotExpressible, egressName(egress, c.cfg.Instances))
		}
		// Plain IP out of the instance: the instance's own next hop is the
		// fallback, so a deployment that declares one egress per instance needs
		// no more keys than it always did.
		hop, ok := egress.Hop(routing.Egress{DestIfc: ie.DstInterfaceCore})
		if !ok {
			hop = c.baseHop(egress, dir)
		}
		if hop == 0 {
			// Nothing to forward by. An instance that declares no plain egress
			// is legal -- one that only re-injects (vn-next-hop) or only
			// tunnels has no data-network exit -- but a forward that needs one
			// has nowhere to go, and 0 is no Router next hop: the action record
			// would name a hop the Router drops, and the SMF's traffic would
			// disappear with no cause at the interface that could have named
			// the key. (For the one-instance deployment the hop is the
			// direction's own flag, which the same reasoning applies to.)
			what := "next-hop="
			if c.cfg.Instances == nil {
				what = "-n6-next-hop/-n3-next-hop"
			}
			return 0, fmt.Errorf(
				"%w: the forward leaves %s as plain IP, and this deployment declares no next hop for it (%s)",
				errNotExpressible, egressName(egress, c.cfg.Instances), what)
		}
		return hop, nil

	case ie.DstInterfaceSGiLANN6LAN:
		egress, err := c.forwardEgress(far, ifc)
		if err != nil {
			return 0, err
		}
		if hop, ok := egress.Hop(routing.Egress{DestIfc: ie.DstInterfaceSGiLANN6LAN, Tunnel: far.hasOuter}); ok {
			return hop, nil
		}
		if far.hasOuter {
			return 0, fmt.Errorf(
				"%w: the forward adds a tunnel toward SGi-LAN/N6-LAN, and this deployment declares no tunneled service-LAN egress for %s",
				errNotExpressible, egressName(egress, c.cfg.Instances))
		}
		return 0, fmt.Errorf(
			"%w: the forward names Destination Interface 2 (SGi-LAN/N6-LAN), and this deployment declares no service-LAN egress for %s",
			errNotExpressible, egressName(egress, c.cfg.Instances))

	case ie.DstInterface5GVNInternal:
		if far.hasOuter {
			// A re-injection is this UPF's own path: the packet goes back into
			// the subscriber-side chain, and there is no tunnel to add on the
			// way.
			return 0, fmt.Errorf(
				"%w: a forward toward 5G VN Internal (Destination Interface 5) re-enters this UP's own chain and adds no outer header",
				errNotExpressible)
		}
		egress, err := c.forwardEgress(far, ifc)
		if err != nil {
			return 0, err
		}
		if hop, ok := egress.Hop(routing.Egress{DestIfc: ie.DstInterface5GVNInternal}); ok {
			return hop, nil
		}
		return 0, fmt.Errorf(
			"%w: the forward names Destination Interface 5 (5G VN Internal), and this deployment declares no 5G VN egress for %s",
			errNotExpressible, egressName(egress, c.cfg.Instances))

	case ie.DstInterfaceCPFunction:
		// The CP function's own path (Table 8.2.24-1, value 3): a user plane
		// packet is not sent along it, and this UP has no such exit.
		return 0, fmt.Errorf(
			"%w: Destination Interface 3 (CP-function) is not one this UP serves", errNotExpressible)

	case ie.DstInterfaceLIFunction:
		// The lawful-interception exit (value 4): an X3 copy is a duplication
		// action, which is a different instruction from the forward this FAR
		// asks for.
		return 0, fmt.Errorf(
			"%w: Destination Interface 4 (LI Function) is not one this UP serves", errNotExpressible)

	default:
		// 6..15 are Spare (Table 8.2.24-1). merge refuses them for a FAR that
		// forwards; this is the same refusal for a record that reached resolve
		// by another path.
		return 0, fmt.Errorf(
			"%w: the FAR names Destination Interface value %d, which the spec leaves spare (Table 8.2.24-1)",
			errNotExpressible, far.destIfc)
	}
}

// destinationHop is egressHop for a Router in destination mode: the FAR's
// egress is not resolved to a next hop here -- the Router looks the packet's
// own destination up in its route domain -- so every forward that is
// expressible names hop 0. What stays this function's is the part the FIB
// cannot say: whether the Destination Interface value is one this UP serves,
// whether a re-injection adds an outer header, and whether the FAR forwards
// into the instance the packet was classified in.
//
// That last check is the mode's one real limit: the Router routes in the
// domain the packet carries (the ingress Vif wrote it), so a FAR that names a
// different egress instance would need the packet's domain rewritten between
// the table and the Router, which no module here does. Policy hops can express
// it; destination mode refuses it rather than routing in the wrong table.
func (c *Compiler) destinationHop(far *far, ifc routing.Interface) (uint32, error) {
	switch far.destIfc {
	case ie.DstInterfaceCPFunction, ie.DstInterfaceLIFunction:
		// CP-function and LI are refusals, as in hop mode.
		return c.destinationRefusal(far)

	case ie.DstInterfaceAccess, ie.DstInterfaceCore, ie.DstInterfaceSGiLANN6LAN, ie.DstInterface5GVNInternal:
		// Every expressible forward names hop 0: Access is the deployment's own
		// exit (the encap, or the indirect tunnel) and destination mode reaches
		// it by a route to its hop, so the action names none. The instance
		// check applies to Access too -- an Access FAR that names another
		// instance is exactly as unexpressible as a Core one: the Router routes
		// in the packet's own domain, and only the FAR's own egress being in
		// that domain keeps the access exit reachable.
		if far.destIfc == ie.DstInterface5GVNInternal && far.hasOuter {
			return 0, fmt.Errorf(
				"%w: a forward toward 5G VN Internal (Destination Interface 5) re-enters this UP's own chain and adds no outer header",
				errNotExpressible)
		}
		egress, err := c.forwardEgress(far, ifc)
		if err != nil {
			return 0, err
		}
		if egress.Domain != ifc.Domain {
			return 0, fmt.Errorf(
				"%w: the forward leaves %s, and destination routing looks the packet up in its own route domain (%s): a FAR that forwards into another instance needs policy next hops",
				errNotExpressible, egressName(egress, c.cfg.Instances),
				egressName(ifc, c.cfg.Instances))
		}
		return 0, nil
	}
	return c.destinationRefusal(far)
}

// destinationRefusal is the Destination Interface values destination mode
// refuses: the two this UP does not serve and the spare values, with the same
// wording hop mode uses.
func (c *Compiler) destinationRefusal(far *far) (uint32, error) {
	switch far.destIfc {
	case ie.DstInterfaceCPFunction:
		return 0, fmt.Errorf(
			"%w: Destination Interface 3 (CP-function) is not one this UP serves", errNotExpressible)
	case ie.DstInterfaceLIFunction:
		return 0, fmt.Errorf(
			"%w: Destination Interface 4 (LI Function) is not one this UP serves", errNotExpressible)
	}
	return 0, fmt.Errorf(
		"%w: the FAR names Destination Interface value %d, which the spec leaves spare (Table 8.2.24-1)",
		errNotExpressible, far.destIfc)
}

// baseHop is the hop an interface's plain egress falls back to when the
// deployment declares none for it: the instance's own next hop, and -- for the
// one-instance deployment, whose interface is the zero value -- the direction's.
func (c *Compiler) baseHop(ifc routing.Interface, dir Direction) uint32 {
	if c.cfg.Instances == nil {
		return dir.NextHop
	}
	return ifc.NextHop
}

// egressName names where a forward was to leave by, for a refusal: the network
// instance it resolved to, or the one-instance deployment when the deployment
// resolves no instances at all.
func egressName(ifc routing.Interface, d *routing.Domains) string {
	if d == nil {
		return "the network instance"
	}
	return fmt.Sprintf("the network instance %q", ifc.Instance)
}

// unlinkFromPDRs takes a removed QER or URR out of the list (ids) each PDR of
// the session names it in: the UP function stops applying a removed rule to
// the PDRs that referenced it (TS 29.244 5.2.2.3.1, 5.4.5). Each changed
// PDR's previous form joins the replaced ones, so compile erases the records
// (its counter entry, for one) that the new form no longer writes.
func (c *Compiler) unlinkFromPDRs(s *Session, id uint32, ids func(*pdr) *idList) error {
	for _, pid := range s.PDRs().ids() {
		p := s.PDRs().at(pid)
		list := ids(p)
		if !slices.Contains(c.st.ids(list), id) {
			continue
		}
		if err := c.keepStale(s, *p); err != nil {
			return err
		}
		*list = c.st.ownIDs(s, slices.DeleteFunc(slices.Clone(c.st.ids(list)), func(v uint32) bool { return v == id }))
	}
	return nil
}

// urrLinkedByAnotherURR reports whether another URR of the session links to
// this one (8.2.55). Removing a URR a live link still names would leave that
// link dangling, and the group's report would be missing the URR the SMF asked
// to hear about with it.
func (c *Compiler) urrLinkedByAnotherURR(s *Session, id uint32) bool {
	for uid, u := range s.URRs().all() {
		if uid == id {
			continue
		}
		if slices.Contains(c.linked(u), id) {
			return true
		}
	}
	return false
}

func (c *Compiler) chosenNamed(s *Session, chosen chosenFTEID) bool {
	for _, p := range s.PDRs().all() {
		if p.hasCHID && p.teid == chosen.TEID && p.endpointID == chosen.EndpointID &&
			p.srcIfc == chosen.SourceInterface && c.ext(p).instance == chosen.Instance &&
			slices.Equal(p.fteidFamilies(), chosen.Families) {
			return true
		}
	}
	return false
}

// fteidKeyNamed reports whether any live PDR in the session still references an
// exact family/address/endpoint/TEID admission key.
func (c *Compiler) fteidKeyNamed(s *Session, key fteidKey) bool {
	for _, p := range s.PDRs().all() {
		if p.teid == 0 {
			continue
		}
		keys, n := c.fteidKeysOf(p)
		if slices.Contains(keys[:n], key) {
			return true
		}
	}
	return false
}

func (c *Compiler) claimFTEID(s *Session, p *pdr) error {
	keys, n := c.fteidKeysOf(p)
	for _, key := range keys[:n] {
		if owner, ok := c.byFTEID.get(key); ok &&
			(owner.seid != s.LocalSEID || owner.down != p.down) {
			return fmt.Errorf("%w: F-TEID endpoint key is already owned", errNoResources)
		}
	}
	ctx, held := c.contextOf(s, p.down, p.endpointID, p.teid)
	if !held {
		// No key of this context is claimed, so none of keys is: a key that
		// is was refused above unless this session and direction own it.
		id, err := c.contexts.alloc()
		if err != nil {
			return fmt.Errorf("%w: F-TEID context: %v", errNoResources, err)
		}
		ctx = id
	}
	for _, key := range keys[:n] {
		if _, exists := c.byFTEID.get(key); exists {
			continue
		}
		c.byFTEID.put(key, fteidOwner{seid: s.LocalSEID, ctx: ctx, down: p.down})
	}
	p.fteidContext = ctx
	c.teids.reserve(p.teid)
	return nil
}

// writeCounter writes the counting module's entry for a PDR a URR measures: the
// entry is the whole test, keyed by the ActionId the rule carries, and its
// existence follows the PDR -- a rule that drops keeps it too, so that an erase
// always finds it (the engine refuses an erase of a key that is not there).
func (c *Compiler) writeCounter(p *pdr) []bess.Change {
	if c.direction(p).Counters == "" || p.urrIDs.len() == 0 || p.actionID == 0 {
		return nil
	}
	return []bess.Change{{
		Resource: c.res(counterTable(p.downlink())),
		Key:      bess.Fields(ActionKey{ActionID: p.actionID}),
		Value:    bess.Fields(struct{}{}),
	}}
}
func (c *Compiler) releaseFTEIDClaim(s *Session, p *pdr, force bool) {
	if p.teid == 0 {
		return
	}
	removed := false
	keys, n := c.fteidKeysOf(p)
	for _, key := range keys[:n] {
		if !force && c.fteidKeyNamed(s, key) {
			continue
		}
		owner, ok := c.byFTEID.get(key)
		if !ok || owner.seid != s.LocalSEID {
			continue
		}
		c.byFTEID.remove(key)
		removed = true
		if _, still := c.contextOf(s, owner.down, p.endpointID, p.teid); !still {
			c.contexts.release(owner.ctx)
		}
	}
	if removed && !c.teidClaimed(p.teid) && !sessionHasCHIDTEID(s, p.teid) {
		c.teids.release(p.teid)
	}
}
func sessionHasCHIDTEID(s *Session, teid uint32) bool {
	for _, chosen := range s.rare().chids {
		if chosen.TEID == teid {
			return true
		}
	}
	return false
}

// barOf is the BAR a PDR's FAR names, or nil when the FAR names none: the
// buffering instruction this flow's packets live under (TS 29.244 5.2.4.1,
// 8.2.55). A FAR that names no BAR has no SMF numbers of its own, and the
// store's module-wide arguments are the instruction for its flow.
func barOf(s *Session, far *far) *bar {
	if far == nil || !far.hasBAR {
		return nil
	}
	return s.rare().BARs[far.barID]
}

// writeFlowEntry writes the store's per-flow "flows" entry for a PDR that
// buffers: the numbers the SMF's BAR gives this flow -- 8.2.29's DL Buffering
// Duration as the store's timeout_ns and 8.2.30's DL Buffering Suggested Packet
// Count as its max_packets_per_flow -- keyed by the same ActionId the rule
// carries and the counter in front of the store is keyed by (BESS D-129), so
// one id resolves the rule, its flow and the SMF's own numbers for it.
//
// A parameter the SMF did not name is left out of the entry rather than written
// as zero: an absent field leaves the module's argument in force, a present
// timeout_ns of zero means this flow never expires, and a present
// max_packets_per_flow of zero means the module-wide per-flow default. The
// deactivated timer and the infinite unit are exactly that distinction, so the
// entry carries whatever the model holds and nothing more. The entry itself is
// written with the rule either way, so its life follows the PDR's (compile and
// a deletion erase it with the branch's counter).
func (c *Compiler) writeFlowEntry(bar *bar, p *pdr) []bess.Change {
	if b := c.cfg.Buffering; b == nil || b.Store == "" || p.actionID == 0 {
		return nil
	}
	value := FlowEntry{}
	if ns, ok := bar.timeoutNS(); ok {
		value.TimeoutNS = &ns
	}
	if bar != nil && bar.hasCount {
		value.MaxPacketsPerFlow = &bar.count
	}
	return []bess.Change{{
		Resource: c.res(Flows),
		Key:      bess.Fields(IDKey{ID: p.actionID}),
		Value:    bess.Fields(value),
	}}
}

// writeBufferCounter writes the counting module's entry for a PDR that buffers.
// The module sits on the BUFF branch, in front of the store, so its counters are
// what makes "the first buffered DL packet for this PDR" visible to the
// reporting side (TS 29.244 5.2.4.1) -- the direction's URR counter is a
// different instance, and a buffered packet leaves the chain at the rule's gate
// without ever reaching it.
func (c *Compiler) writeBufferCounter(p *pdr) []bess.Change {
	if b := c.cfg.Buffering; b == nil || b.Counter == "" || p.actionID == 0 {
		return nil
	}
	return []bess.Change{{
		Resource: c.res(BufferCounters),
		Key:      bess.Fields(ActionKey{ActionID: p.actionID}),
		Value:    bess.Fields(struct{}{}),
	}}
}

// Compare dataplane dependencies, not PFCP object identity: rate-only QER
// updates need meters but not classifiers, and FAR endpoint changes need
// tunnels but not classifiers or usage-counter upserts.
func samePDRRule(old, p *pdr) bool {
	return old != nil && old.rules == p.rules &&
		old.down == p.down && old.precedence == p.precedence &&
		old.drop == p.drop && old.buffer == p.buffer &&
		old.actionID == p.actionID && old.ownMeterID == p.ownMeterID &&
		old.sharedMeterID == p.sharedMeterID && old.nextHop == p.nextHop &&
		old.packetRateID == p.packetRateID &&
		old.resultDomain == p.resultDomain && old.hasMAR == p.hasMAR &&
		old.policyID == p.policyID
}

func samePDRCounter(old, p *pdr) bool {
	return old != nil && old.down == p.down && old.actionID == p.actionID &&
		(old.urrIDs.len() != 0) == (p.urrIDs.len() != 0)
}

// The PDR's chain does not determine the wire type on a forwarding tunnel:
// TS 38.415 5.4.1.1 uses DL PDU Session Information for data forwarding in
// either direction. Access-to-Access is also indirect forwarding without
// an explicit 3GPP Interface Type (TS 29.244 8.2.2 NOTE 2).
func (p *pdr) uplinkPDU(f *far) bool {
	return p.hasEncapQFI && !p.downlink() && f.destIfc != ie.DstInterfaceAccess &&
		!p.sourceDataForwarding && !f.destDataForwarding
}

func samePDRTunnel(before *modelSnapshot, s *Session, p *pdr) bool {
	if before == nil {
		return false
	}
	old := before.pdrs().at(p.id)
	// Drop/buffer compiles can resolve a FAR without publishing its tunnel.
	// Their model is not a written baseline when forwarding resumes.
	if old == nil || old.drop || old.buffer || old.tunnel != p.tunnel || old.writtenTunnel != p.tunnel ||
		old.actionID != p.actionID || old.tunnelEnd != p.tunnelEnd ||
		old.hasEncapQFI != p.hasEncapQFI || old.encapQFI != p.encapQFI {
		return false
	}
	a, b := before.fars().at(old.farID), s.FARs().at(p.farID)
	return a != nil && b != nil && a.teid == b.teid && a.peer() == b.peer() &&
		a.hasMarking == b.hasMarking && a.marking == b.marking && old.uplinkPDU(a) == p.uplinkPDU(b)
}

func (c *Compiler) sameQERMeter(before *modelSnapshot, q *qer, down bool) bool {
	if before == nil {
		return false
	}
	oldQ := before.qers().at(q.id)
	if oldQ == nil {
		return false
	}
	old, now := c.policy(oldQ), c.policy(q)
	if !old.hasRate || old.window != now.window {
		return false
	}
	if down {
		return oldQ.meterDL == q.meterDL && old.mbDL == now.mbDL && old.gbDL == now.gbDL
	}
	return oldQ.meterUL == q.meterUL && old.mbUL == now.mbUL && old.gbUL == now.gbUL
}

// samePacketRate says two provisionings hold the same Packet Rate and seed:
// what merge compares before restarting a quota's windows.
func samePacketRate(a, b *qerPolicy) bool {
	return a.hasPacketRate == b.hasPacketRate &&
		a.pktULSet == b.pktULSet && a.pktDLSet == b.pktDLSet &&
		a.pktAddSet == b.pktAddSet &&
		a.pktUL == b.pktUL && a.pktUnitUL == b.pktUnitUL &&
		a.pktDL == b.pktDL && a.pktUnitDL == b.pktUnitDL &&
		a.pktAddUL == b.pktAddUL && a.pktAddUnitUL == b.pktAddUnitUL &&
		a.pktAddDL == b.pktAddDL && a.pktAddUnitDL == b.pktAddUnitDL &&
		a.hasSeed == b.hasSeed &&
		a.seedUL == b.seedUL && a.seedDL == b.seedDL &&
		a.seedAddUL == b.seedAddUL && a.seedAddDL == b.seedAddDL &&
		a.seedValidity == b.seedValidity
}

// sameQERPacketRate says the snapshot's QER held this direction's quota
// unchanged: the same record id and the same epoch, which merge bumps only
// when the profile or the seed changes.
func (c *Compiler) sameQERPacketRate(before *modelSnapshot, q *qer, down bool) bool {
	if before == nil {
		return false
	}
	oldQ := before.qers().at(q.id)
	if oldQ == nil || oldQ.rateEpoch != q.rateEpoch || oldQ.seedEpoch != q.seedEpoch {
		return false
	}
	if down {
		return oldQ.rateDL == q.rateDL
	}
	return oldQ.rateUL == q.rateUL
}

// Admission depends on ingress PDIs and their resolved End Marker relays,
// not unrelated plain-N6 PDRs or FARs. Comparing those inputs once avoids
// constructing identical F-TEID keys, maps and relay lists for every update.
func (c *Compiler) sameAdmissions(before *modelSnapshot, s *Session) bool {
	if before == nil {
		return false
	}
	for id, old := range before.pdrs().all() {
		if old.teid != 0 {
			if p := s.PDRs().at(id); p == nil || p.teid == 0 {
				return false
			}
		}
	}
	for id, p := range s.PDRs().all() {
		if p.teid == 0 {
			continue
		}
		old := before.pdrs().at(id)
		if old == nil || old.teid != p.teid || old.endpointID != p.endpointID ||
			old.wantIPv4 != p.wantIPv4 || old.wantIPv6 != p.wantIPv6 ||
			old.endpointFamily != p.endpointFamily || old.down != p.down ||
			old.fteidContext != p.fteidContext || old.hasMAR != p.hasMAR ||
			old.tunnelEnd != p.tunnelEnd {
			return false
		}
		if p.hasMAR || !c.tunnelLocalAddress(p).IsValid() || c.transportRouteDomain(p) == 0 {
			continue
		}
		a, b := before.fars().at(old.farID), s.FARs().at(p.farID)
		if a == nil || b == nil {
			if a != b {
				return false
			}
		} else if a.hasOuter != b.hasOuter || a.teid != b.teid || a.peer() != b.peer() {
			return false
		}
	}
	return true
}

// qerHoldsMeter says a session's QERs still resolve to a meter id: the
// removal's erase of a PDR's meters is guarded by it, so a meter another PDR's
// QER still polices stays.
func qerHoldsMeter(s *Session, id uint32) bool {
	for _, q := range s.QERs().all() {
		if q.meterUL == id || q.meterDL == id {
			return true
		}
	}
	return false
}

// pdrCapRefuses reports whether a request would take the session past
// Config.MaxPDRs (UG-R10). adds are the request's PDRs and rm the ids it
// removes; a restated id counts once. A session already over the cap (a
// checkpoint written before the cap) may change as long as the change does not
// grow it, so it can still be modified down.
func (c *Compiler) pdrCapRefuses(s *Session, adds []pdrReq, rm removals) bool {
	ids := make(map[uint16]struct{}, len(adds))
	if s != nil {
		for id, _ := range s.PDRs().all() {
			ids[id] = struct{}{}
		}
	}
	current := len(ids)
	for _, id := range rm.pdrs {
		delete(ids, id)
	}
	for _, p := range adds {
		ids[p.id] = struct{}{}
	}
	return len(ids) > int(c.cfg.MaxPDRs) && len(ids) > current
}

type recordKind uint8

const (
	noRecord recordKind = iota
	pdrRecord
	farRecord
	barRecord
	qerRecord
	urrRecord
	marRecord
)

func (k recordKind) String() string {
	return [...]string{noRecord: "", pdrRecord: "PDR", farRecord: "FAR",
		barRecord: "BAR", qerRecord: "QER", urrRecord: "URR", marRecord: "MAR"}[k]
}

// recordCapRefuses tests the peer-controlled kinds before snapshot or merge.
// A removed QER or MAR still occupies a record until its erase settles.
// The caller holds c.mu when s is not nil.
func (c *Compiler) recordCapRefuses(s *Session, fars []farReq, bars []barReq, qers []qerReq,
	urrs []urrReq, mars []marReq, rm removals) recordKind {
	limit := int(c.cfg.MaxRecords)
	if limit == 0 {
		return noRecord
	}
	var nf, nb, nq, nu, nm int
	if s != nil {
		r := s.rare()
		nf, nb, nu = s.FARs().len(), len(r.BARs), s.URRs().len()
		nq = s.QERs().len() + len(r.removedQERs)
		nm = len(r.MARs) + len(s.pending.removedPolicies())
	}
	if recordGrowthRefused(limit, nf, fars, rm.fars, func(f farReq) uint32 { return f.id },
		func(id uint32) bool { return s != nil && s.FARs().at(id) != nil }) {
		return farRecord
	}
	if recordGrowthRefused(limit, nb, bars, rm.bars, func(b barReq) uint8 { return b.id },
		func(id uint8) bool { return s != nil && s.rare().BARs[id] != nil }) {
		return barRecord
	}
	if recordGrowthRefused(limit, nq, qers, nil, func(q qerReq) uint32 { return q.id },
		func(id uint32) bool { return s != nil && s.QERs().at(id) != nil }) {
		return qerRecord
	}
	if recordGrowthRefused(limit, nu, urrs, rm.urrs, func(u urrReq) uint32 { return u.id },
		func(id uint32) bool { return s != nil && s.URRs().at(id) != nil }) {
		return urrRecord
	}
	if recordGrowthRefused(limit, nm, mars, nil, func(m marReq) uint16 { return m.id },
		func(id uint16) bool { return s != nil && s.rare().MARs[id] != nil }) {
		return marRecord
	}
	return noRecord
}

// recordGrowthRefused counts the net change, allowing an oversized restored
// session to shrink. For kinds freed by merge, removals run after additions.
// For QERs and MARs the caller passes no removals: those records remain held.
func recordGrowthRefused[R any, K comparable](limit, current int, adds []R, removes []K,
	idOf func(R) K, held func(K) bool) bool {
	ceiling := max(limit, current)
	if len(adds) <= ceiling-current {
		return false
	}
	// scale: one map entry per distinct record id named in this PFCP message;
	// no scan of existing records, and no allocation on the in-limit path.
	changes := make(map[K]bool, len(adds)+len(removes))
	for _, record := range adds {
		changes[idOf(record)] = true
	}
	for _, id := range removes {
		changes[id] = false
	}
	for id, present := range changes {
		if existed := held(id); present && !existed {
			current++
		} else if !present && existed {
			current--
		}
	}
	return current > ceiling
}

// modelWrite keeps the native entry decision with the compiled resources.
// An empty delta must never be folded into an empty replacement session.
type modelWrite struct {
	resources   []bess.Change
	entry       sessionEntryWrite
	recoverable bool // only a new session can be published by a later receipt
}

// compile turns a session's model into the resource changes that program it,
// and the Created PDRs the answer carries. Every action and meter id the
// session needs is allocated here, once.

func (c *Compiler) compile(s *Session) (modelWrite, []*ie.IE, error) {
	return c.compileModel(s, nil, false)
}

// compileModel accepts a before-model only for a modification whose preceding
// write completed. A changed session-major entry is always restated whole;
// an unchanged one is preserved while independent resource changes still apply.
// wantCreated is only the establishment response's full Created PDR list.
func (c *Compiler) compileModel(s *Session, before *modelSnapshot, wantCreated bool) (modelWrite, []*ie.IE, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.released {
		return modelWrite{}, nil, errSessionGone
	}
	c.st.beginRefs(s)
	defer c.st.finishRefs()

	// The rule keys this compile is the first to claim, and whether it got as
	// far as writing them: a compile that returns an error wrote nothing (its
	// transaction never reached the dataplane), so those claims are given back
	// here rather than left refusing keys no session holds. Only the keys this
	// compile took from nobody are in the list: a key the session already held
	// has its rule in the dataplane, and giving that up would let another
	// session take a rule that is still selecting this one's packets. A
	// transaction the dataplane *refuses* is the caller's business, exactly as
	// an allocated id is: what may have committed stays claimed.
	claimed := c.st.claimBuf[:0]
	committed := false
	defer func() {
		if !committed {
			// Report-triggered compiles have no rollback snapshot. A failure
			// can leave resolved model fields changed without a corresponding
			// write.
			s.rewrite = true
			for _, h := range claimed {
				if i := c.st.claimOf(h); i >= 0 {
					c.st.unclaim(i)
				}
			}
		}
		c.st.claimBuf = claimed[:0]
	}()

	// What this transaction writes follows the model as it is now: a URR's
	// enforcement changes it without a message from the SMF (report.go).
	if err := c.resolve(s); err != nil {
		return modelWrite{}, nil, err
	}
	_, whole := c.target.(sessionTarget)
	if s.rewrite || s.inflight != 0 || (before != nil && before.writes != s.writes) {
		before = nil
	}
	s.writes++
	admissionUnchanged := c.sameAdmissions(before, s)
	keepSession := whole && before != nil && s.sessionLive && admissionUnchanged &&
		before.pdrs().len() == s.PDRs().len() && before.qers().len() == s.QERs().len() &&
		len(before.mars) == 0 && len(s.rare().MARs) == 0
	oldPDR := func(id uint16) *pdr {
		if before == nil {
			return nil
		}
		return before.pdrs().at(id)
	}

	var created []*ie.IE
	if wantCreated {
		created = make([]*ie.IE, 0, s.PDRs().len())
	}

	// Admission is keyed by the complete endpoint/family/local-address/TEID
	// tuple. PDRs in one session that share that F-TEID write one resource row;
	// direction is its only value.
	writtenFTEIDs := map[fteidKey]bool{}
	// Two PDRs whose filters compile to one rule key are one rule the dataplane
	// cannot tell apart -- precedence is part of the rule's value, not its key,
	// so differing precedence does not separate them. Writing both would be
	// rejected by the engine, and writing either would silently drop the other's
	// action. An SMF that programs several uplink PDRs onto one F-TEID with no
	// SDF tells them apart by their QFIs, and the uplink table carries the QFI
	// in its key: those are two rules, and the SMF's own precedences decide
	// which serves a packet both match (the priority written below is the
	// PDR's precedence, doctored by nothing). What reaches this is the rest of
	// that case -- two PDRs with the same filter *and* the same QFI, or a
	// deployment whose uplink table declares no qfi field, the PDI's QFI then
	// being no part of the key -- and the session is refused with a rule
	// failure rather than half-programmed.
	writtenRules := make(map[uint32]struct{}, s.PDRs().len())
	// The rule identities the session retains in the transaction's end state.
	// Only changed classifiers need their typed keys materialized; all
	// identities still participate in collision and ownership validation.
	type pdrRules struct {
		keys  []RuleKey
		ids   []uint32 // the PDR's rule key blobs (pdr.rules), read in place
		write bool
		err   error
	}
	rulesOf := make(map[*pdr]pdrRules, s.PDRs().len())
	live := c.st.liveBuf[:0]
	for _, p := range pdrsInOrder(s) {
		ids, keys, err := c.pdrRuleIDs(s, p)
		write := !samePDRRule(oldPDR(p.id), p)
		if !whole && write && keys == nil && err == nil {
			keys = c.materializeRuleKeys(p)
		}
		rulesOf[p] = pdrRules{keys: keys, ids: ids, write: write, err: err}
		live = append(live, ids...)
		if keepSession {
			old := oldPDR(p.id)
			keepSession = !write && !p.buffer && !p.hasMAR && samePDRCounter(old, p) &&
				old.tunnel == p.tunnel && (p.tunnel == noTunnel || samePDRTunnel(before, s, p))
		}
	}
	slices.Sort(live)
	live = slices.Compact(live)
	c.st.liveBuf = live[:0]
	isLive := func(h uint32) bool {
		_, found := slices.BinarySearch(live, h)
		return found
	}
	if keepSession {
		for id, q := range s.QERs().all() {
			old := before.qers().at(id)
			hasRate := c.policy(q).hasRate
			if old == nil || c.policy(old).hasRate != hasRate ||
				(hasRate && (!c.sameQERMeter(before, q, false) || !c.sameQERMeter(before, q, true))) {
				keepSession = false
				break
			}
		}
	}
	if whole && !keepSession {
		// Folding a delta would discard unchanged PDRs, meters and counters.
		// Resolve identities once above; materialize the complete entry only
		// after deciding that its dataplane dependencies actually changed.
		before, admissionUnchanged = nil, false
		for p, r := range rulesOf {
			r.write = true
			if r.keys == nil && r.err == nil {
				r.keys = c.materializeRuleKeys(p)
			}
			rulesOf[p] = r
		}
	}
	var changes []bess.Change
	if !keepSession {
		changes = make([]bess.Change, 0, 4*s.PDRs().len()+s.QERs().len())
	}
	// The ARP entries the session still holds: one per subscriber address its
	// subscriber-side PDRs name, where the interface declares a responder. A
	// replaced form whose address is in this set is not erased -- the entry is
	// the same entry, written again.
	liveARP := map[string]bool{}
	for _, p := range s.PDRs().all() {
		if e, ok := c.arpEntryOf(p); ok {
			liveARP[e.claim()] = true
		}
	}
	// Counter existence follows a measured PDR, including a dropping one.
	// A removed/replaced form must not erase an entry the end state retains,
	// whether it needs an upsert or already has the correct value.
	liveCounters := map[string]bool{}
	for _, p := range s.PDRs().all() {
		dir := c.direction(p)
		// A dropped rule keeps its entry: the entry's existence follows the
		// PDR (a URR still measures it, and the id is still its own), not the
		// rule's effect. Excluding the dropped ones here is what made a second
		// modification erase an entry that was already gone -- which the engine
		// refuses, and which then left the session neither modifiable nor
		// deletable (the drop branch below writes the entry for the same
		// reason).
		if dir.Counters != "" && p.urrIDs.len() > 0 && p.actionID != 0 {
			liveCounters[c.res(counterTable(p.downlink()))+"\x00"+strconv.FormatUint(uint64(p.actionID), 10)] = true
		}
	}
	// Removed PDRs are erased atomically with the modification's other
	// changes: their rules must stop selecting packets. Shared records remain
	// live, and the engine rejects a second operation on one
	// (resource, key) -- an erase of a key this transaction also writes, or a
	// second erase of the same key -- so:
	//
	//   - a rule key another PDR still selects is not erased;
	//   - a QER's meter is erased only when the QER went with the PDR, because
	//     every rate-bearing QER the session retains still holds its meters;
	//   - an F-TEID admission entry only when no PDR of the session still uses
	//     its full key;
	//   - the claim on an erased rule key goes in settle, not here: this is a
	//     transaction that may still be refused, and a claim dropped while it is
	//     being built would let another session write over the rule this one's
	//     retry then erases.
	//
	// The action record and the tunnel keyed by it are per-PDR: those always go.
	erased := map[changeKey]bool{}
	erase := func(ch bess.Change) {
		k := changeKeyOf(ch.Resource, ch.Key)
		if erased[k] {
			return
		}
		erased[k] = true
		changes = append(changes, ch)
	}
	// counterErase takes out the counter entry of a PDR that is going away or
	// that no URR measures any more: the module would go on counting a rule
	// nobody reports, and the rule's id is about to be free.
	counterErase := func(p *pdr) {
		dir := c.direction(p)
		if dir.Counters == "" || p.urrIDs.len() == 0 || p.actionID == 0 {
			return
		}
		if liveCounters[c.res(counterTable(p.downlink()))+"\x00"+strconv.FormatUint(uint64(p.actionID), 10)] {
			return
		}
		erase(bess.Change{Resource: c.res(counterTable(p.downlink())), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
	}
	// liveBuffering is the set of ActionIds a live PDR of this session buffers
	// under: the entries of both the BUFF branch's counter and the store's
	// "flows" table follow that PDR, and an entry a live flow still needs must
	// not be erased in the transaction that writes it.
	liveBuffering := map[uint32]bool{}
	if c.cfg.Buffering != nil {
		for _, p := range s.PDRs().all() {
			if p.buffer && p.actionID != 0 {
				liveBuffering[p.actionID] = true
			}
		}
	}
	// bufferCounterErase takes the BUFF branch's counter entry out for a PDR
	// that is going away or that no longer buffers: the entry is what makes the
	// rule's arrivals visible, and a rule that no longer holds packets has
	// nothing to report.
	bufferCounterErase := func(p *pdr) {
		if !p.buffer || p.actionID == 0 || c.cfg.Buffering == nil || c.cfg.Buffering.Counter == "" {
			return
		}
		if liveBuffering[p.actionID] {
			return
		}
		erase(bess.Change{Resource: c.res(BufferCounters),
			Key: bess.Fields(ActionKey{ActionID: p.actionID})})
	}
	// flowEntryErase is the same for the store's "flows" entry: it holds the
	// SMF's own numbers for the flow, and a flow that no longer buffers (or
	// goes) must not leave them behind for the next session that reuses the id.
	// It is configuration only -- the store's release and drop commands are what
	// free the packets a flow held (5.2.4.1).
	flowEntryErase := func(p *pdr) {
		if !p.buffer || p.actionID == 0 || c.cfg.Buffering == nil || c.cfg.Buffering.Store == "" {
			return
		}
		if liveBuffering[p.actionID] {
			return
		}
		erase(bess.Change{Resource: c.res(Flows),
			Key: bess.Fields(IDKey{ID: p.actionID})})
	}
	// ruleErase takes out the rule keys of a form going away that the end
	// state does not name: an erase of a key this transaction also writes
	// would be refused. Removed and replaced forms keep their immutable
	// selector identities.
	ruleErase := func(p *pdr) error {
		ids, keys, err := c.pdrRuleIDs(s, p)
		if err != nil {
			return err
		}
		for i, h := range ids {
			if isLive(h) {
				continue
			}
			var key RuleKey
			if keys != nil {
				key = keys[i]
			} else {
				key = c.ruleKeyOf(p, h)
			}
			erase(bess.Change{Resource: c.res(pdrTable(p.downlink())), Key: bess.Fields(key)})
		}
		return nil
	}
	for _, h := range s.pending.removedPDRs() {
		p := c.recs.pdrs.at(h)
		if err := ruleErase(p); err != nil {
			return modelWrite{}, nil, fmt.Errorf("removed PDR %d: %w", p.id, err)
		}
		if e, ok := c.arpEntryOf(p); ok && !liveARP[e.claim()] {
			// The subscriber address this PDR answered for is gone from the
			// session: the entry goes with it, or the segment would keep
			// resolving an address this UPF no longer carries.
			erase(e.erasure())
		}
		if p.tunnel != noTunnel {
			erase(bess.Change{Resource: c.tunnelRes(p.tunnel), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
		}
		if p.writtenTunnel != noTunnel {
			erase(bess.Change{Resource: c.tunnelRes(p.writtenTunnel), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
		}
		if p.teid != 0 {
			keys, n := c.fteidKeysOf(p)
			for _, key := range keys[:n] {
				if !c.fteidKeyNamed(s, key) {
					erase(bess.Change{Resource: c.teidRes(), Key: key.entry()})
				}
			}
		}
		// A removed PDR's meters go only when no QER of the session still holds
		// them. The PDR result carries both meter IDs; the chosen one may be the
		// own one (a PDR naming no shared QER), so a repeat is skipped rather than
		// erased twice.
		prev := uint32(0)
		for _, id := range []uint32{p.meterID, p.ownMeterID} {
			if id != 0 && id != prev && !qerHoldsMeter(s, id) {
				erase(bess.Change{Resource: c.res(meterTable(p.downlink())), Key: bess.Fields(IDKey{ID: id})})
			}
			prev = id
		}
		counterErase(p)
		bufferCounterErase(p)
		flowEntryErase(p)
	}
	// A QER a modification removed owned its meter and packet-rate quota
	// records; no PDR names them once it is gone, so the transaction that
	// removes it erases them. The list holds only the QERs this transaction
	// removes: settle frees them once it lands, so no later transaction
	// erases those keys again (the engine refuses erasing an absent key).
	for _, h := range s.rare().removedQERs {
		q := c.recs.qers.at(h)
		if q == nil {
			continue
		}
		if c.policy(q).hasRate {
			if q.meterUL != 0 {
				erase(bess.Change{Resource: c.res(MetersUplink), Key: bess.Fields(IDKey{ID: q.meterUL})})
			}
			if q.meterDL != 0 {
				erase(bess.Change{Resource: c.res(MetersDownlink), Key: bess.Fields(IDKey{ID: q.meterDL})})
			}
		}
	}
	// Defer quota erases until the PDR changes have stopped naming the ids.
	// Include quota records from a QER removed by this modification.
	eraseRate := func(down bool, id uint32) {
		erase(bess.Change{Resource: c.res(rateTable(down)), Key: bess.Fields(IDKey{ID: id})})
	}
	// A PDR a modification replaced keeps its action and its tunnel, but its
	// rule key can change under it (a new filter, a new address): the old key
	// would go on selecting that action for packets the PDR no longer describes.
	// It is erased unless the same transaction writes it, which is the update
	// that changed nothing about the key -- and the reason this cannot collide
	// with a write (the engine rejects two operations on one key).
	// The flows whose episode this model ended (resolve), which a FAR-only
	// modification leaves out of removed/stale entirely: their counter entry is
	// what said "arrivals are news", and a flow that no longer holds anything
	// must not go on being read. The store's "flows" entry goes with it: the
	// numbers are the instruction for an episode that is over.
	for _, id := range s.pending.endingFlows() {
		if liveBuffering[id] {
			continue
		}
		if c.BufferingConfigured() && id != 0 {
			erase(bess.Change{Resource: c.res(BufferCounters),
				Key: bess.Fields(ActionKey{ActionID: id})})
		}
		if c.cfg.Buffering != nil && c.cfg.Buffering.Store != "" && id != 0 {
			erase(bess.Change{Resource: c.res(Flows),
				Key: bess.Fields(IDKey{ID: id})})
		}
	}
	for _, h := range s.pending.stalePDRs() {
		old := c.recs.pdrs.at(h)
		if err := ruleErase(old); err != nil {
			return modelWrite{}, nil, fmt.Errorf("PDR %d: %w", old.id, err)
		}
		if e, ok := c.arpEntryOf(old); ok && !liveARP[e.claim()] {
			// A replaced form whose subscriber address moved: the entry it
			// answered for goes, the same guard as the removed form above.
			erase(e.erasure())
		}
		if old.teid != 0 {
			keys, n := c.fteidKeysOf(old)
			for _, key := range keys[:n] {
				if !c.fteidKeyNamed(s, key) {
					erase(bess.Change{Resource: c.teidRes(), Key: key.entry()})
				}
			}
		}
		counterErase(old)
		bufferCounterErase(old)
		flowEntryErase(old)
	}

	// Meters first: an action references the meter its QER resolved to. One
	// record per policed direction, each a two-rate three-colour meter with the
	// QER's own rate committed and peak (the same value twice: a QER's MBR
	// allows a rate, not an excess), and a tenth of a second of burst.
	for _, q := range qersInOrder(s) {
		pol := c.policy(q)
		if !pol.hasRate {
			continue
		}
		// One entry per policed direction, and only where the SMF capped
		// something: a zero rate is not a profile any meter holds (the
		// module refuses a zero committed rate), and a direction with no cap
		// is exactly that -- nothing to enforce.
		if q.meterUL != 0 && pol.mbUL != 0 && !c.sameQERMeter(before, q, false) {
			changes = append(changes, meterChange(c.res(MetersUplink), q.meterUL, pol.gbUL, pol.mbUL, pol.window))
		}
		if q.meterDL != 0 && pol.mbDL != 0 && !c.sameQERMeter(before, q, true) {
			changes = append(changes, meterChange(c.res(MetersDownlink), q.meterDL, pol.gbDL, pol.mbDL, pol.window))
		}
	}

	// Packet-rate quotas after the meters, before the rules whose results name
	// them: one entry per capped direction, carrying the QER's packet rate and
	// the seed the SMF last sent. The epoch is the QER's: it changes only when
	// the profile or the seed does, and the module resets its windows then.
	for _, q := range qersInOrder(s) {
		pol := c.policy(q)
		if !pol.hasPacketRate {
			continue
		}
		if q.rateUL != 0 && pol.pktULSet && !c.sameQERPacketRate(before, q, false) {
			changes = append(changes, packetRateChange(c.res(PacketRatesUplink), q.rateUL, pol, q, false))
		}
		if q.rateDL != 0 && pol.pktDLSet && !c.sameQERPacketRate(before, q, true) {
			changes = append(changes, packetRateChange(c.res(PacketRatesDownlink), q.rateDL, pol, q, true))
		}
	}

	for _, p := range pdrsInOrder(s) {
		// Admission remains live even while a PDR drops or buffers. It is
		// ingress ownership, not a forwarding action. The entry also names
		// the tunnels a received End Marker on it is relayed through (emrr.go),
		// so a change to the PDRs or FARs on the F-TEID rewrites it here.
		if p.teid != 0 {
			if !admissionUnchanged {
				direction := uint32(0)
				if p.down {
					direction = 1
				}
				keys, n := c.fteidKeysOf(p)
				for _, key := range keys[:n] {
					if writtenFTEIDs[key] {
						continue
					}
					writtenFTEIDs[key] = true
					value := FTEIDEntry{Direction: direction, ContextID: p.fteidContext}
					if relays := c.endMarkerRelays(s, p.endpointID, p.teid); relays != nil {
						value.EndMarkerRelays = relays
					}
					changes = append(changes, bess.Change{Resource: c.teidRes(), Key: key.entry(), Value: bess.Fields(value)})
				}
			}
		}
		ext := c.ext(p)
		if wantCreated && (p.teid != 0 || ext.chooseUE4 || ext.chooseUE6) {
			created = append(created, c.createdPDR(p))
		}
		r := rulesOf[p]
		if r.err != nil {
			return modelWrite{}, nil, fmt.Errorf("PDR %d: %w", p.id, r.err)
		}
		keys := r.keys
		for _, h := range r.ids {
			if _, twice := writtenRules[h]; twice {
				// The rule table knows PDR ids no better than the SMF's filters do:
				// one key is one rule, and the engine would reject the second
				// write. Saying so is better than handing the SMF a session whose
				// second PDR silently has no rule of its own -- and the message
				// names the two shapes that reach it, because the fix differs: an
				// SMF that sent two identical PDRs, or a deployment whose uplink
				// table carries no qfi field (see the note above).
				return modelWrite{}, nil, fmt.Errorf(
					"%w: two PDRs compile to one rule key (the same filter and the same QFI, or a graph whose uplink table declares no qfi field)",
					errNotExpressible)
			}
			writtenRules[h] = struct{}{}
			if i := c.st.claimOf(h); i >= 0 {
				if owner := c.st.claims[i].owner; owner != s.LocalSEID {
					// Another session holds this rule. Writing it would take that
					// session's packets -- and, when this one went, erase the rule the
					// other still holds -- so the SMF is told the rule failed rather
					// than served a session that quietly shares another's. A graph
					// whose key carries the tunnel or the domain does not collide here
					// for sessions that share a UE address; one that classifies by the
					// tuple alone does, and this is where it says so.
					return modelWrite{}, nil, fmt.Errorf("%w: the rule is session %d's", errNotExpressible, owner)
				}
				continue
			}
			// This compile is the first to claim the key for the session. A key
			// the session already holds stays this session's even if a later
			// step of this compile fails: its rule is in the dataplane.
			c.st.claim(h, s.LocalSEID)
			claimed = append(claimed, h)
		}
		if p.drop || p.buffer {
			// A drop needs no action record: the rule's gate is the whole
			// result, and the packet path pays for nothing else. The PDR may
			// hold an action id from the form being replaced (a modification
			// that closed a gate or stopped forwarding); the rule written here
			// names none, so that record is what the PDR no longer uses -- kept
			// in the model, and erased when the PDR is (a PDR that stops
			// forwarding and starts again keeps its identity, docs/design.md).
			gate, action := uint64(dropGate), uint32(0)
			if p.buffer {
				// A buffering rule does carry an ActionId: it is the flow's key
				// in the store and in the counter in front of it -- the store is
				// keyed by the same value the classifier wrote (BESS D-141), so
				// one id resolves the rule, its flow and, once the SMF has said
				// what to do with the packets, its action. The record is written
				// here even though this rule does not read it while it buffers:
				// the engine validates a rule's action_id as a *reference*
				// whatever gate the rule takes (D-021, transaction_engine.cc's
				// reference check, on the transaction's end state), so a rule
				// naming an id nothing upserts is refused and the session is
				// lost -- which is exactly what the live arm found. It is also
				// the record the release path reads: the store's gate 0
				// re-enters the action path, and the modification that stops
				// buffering updates this same key in place.
				gate = uint64(c.target.BufferGate())
				if p.actionID == 0 {
					id, err := c.actions.alloc()
					if err != nil {
						return modelWrite{}, nil, fmt.Errorf("allocating an action for PDR %d: %w", p.id, err)
					}
					p.actionID = id
				}
				action = p.actionID
			}
			var result []byte
			if r.write {
				owner, hasOwner := c.resultOwner(s, p)
				result = make([]byte, pdrResultSize(p.downlink(), c.direction(p).ResultOwnerAttr != ""))
				if action != 0 {
					result = pdrResult(p, owner, hasOwner)
				}
			}
			if r.write {
				for _, key := range keys {
					changes = append(changes, bess.Change{
						Resource: c.res(pdrTable(p.downlink())),
						Key:      bess.Fields(key),
						Value:    bess.Fields(RuleEntry{Priority: rulePriority(p.precedence), Gate: gate, Result: result}),
					})
				}
			}
			// A URR that measures this PDR still holds its counter entry: the
			// entry says the rule is measured (the reporting side reads it), and
			// its existence must follow the PDR rather than the rule's effect,
			// so that a later erase has something to erase. The counter counts
			// nothing while the rule drops: no packet reaches the action.
			if !samePDRCounter(oldPDR(p.id), p) {
				changes = append(changes, c.writeCounter(p)...)
			}
			if p.buffer {
				changes = append(changes, c.writeBufferCounter(p)...)
				changes = append(changes, c.writeFlowEntry(barOf(s, s.FARs().at(p.farID)), p)...)
			}
			continue
		}
		if p.actionID == 0 {
			id, err := c.actions.alloc()
			if err != nil {
				return modelWrite{}, nil, fmt.Errorf("allocating an action for PDR %d: %w", p.id, err)
			}
			p.actionID = id
		}

		// A PDR a URR measures carries one counter entry, keyed by the same
		// ActionId: the module counts what the chain forwards for that rule,
		// and the reporting side sums the entries of the URR's PDRs. The entry
		// is what keeps a session without a URR off the counting module's cost.
		if !samePDRCounter(oldPDR(p.id), p) {
			changes = append(changes, c.writeCounter(p)...)
		}

		// An outer GTP-U tunnel is routed by the post-encap Router. The
		// record carries only the local/peer IP endpoints and the transport
		// route domain; the Router resolves the neighbor and rewrites Ethernet.
		// A record the action held under its previous FAR and no longer needs
		// goes, or a later rebind to an encap path would find it stale.
		if p.writtenTunnel != noTunnel && p.writtenTunnel != p.tunnel {
			erase(bess.Change{Resource: c.tunnelRes(p.writtenTunnel), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
		}
		p.writtenTunnel = p.tunnel
		if p.tunnel != noTunnel && !samePDRTunnel(before, s, p) {
			resource := c.tunnelRes(p.tunnel)
			far := s.FARs().at(p.farID)
			value := TunnelEntry{TEID: far.teid, LocalAddress: c.tunnelLocalAddress(p).AsSlice(), PeerAddress: far.peer().AsSlice(), TransportRouteDomain: c.transportRouteDomain(p)}
			if p.hasEncapQFI {
				// QFI 0 is valid; qfi_present distinguishes it from no QFI.
				qfi := uint32(p.encapQFI)
				value.QFI = &qfi
				value.QFIPresent = true
				value.PduSessionUplink = p.uplinkPDU(far)
			}
			if far.hasMarking {
				// The FAR's Transport Level Marking (8.2.12): the ToS/Traffic
				// Class the SMF asked this session's outer IPv4 headers to
				// carry -- the DSCP in the high octet, the mask in the low one
				// -- which the encap applies over the inner packet's own class
				// (the mask keeps the bits it names, the ECN bits with the
				// spec's 0xFC). Written only where the SMF named one: without
				// the field the encap copies the inner TOS, the behaviour the
				// session had before this field existed.
				marking := uint32(far.marking)
				value.Marking = &marking
			}
			changes = append(changes, bess.Change{
				Resource: resource,
				Key:      bess.Fields(ActionKey{ActionID: p.actionID}),
				Value:    bess.Fields(value),
			})
		}

		// One rule per (SDF filter, QFI) the PDI names -- TS 29.244 7.5.2.2
		// NOTE 4: several of either match any -- all with this PDR's
		// Precedence and its one action.
		if r.write {
			owner, hasOwner := c.resultOwner(s, p)
			result := pdrResult(p, owner, hasOwner)
			for _, key := range keys {
				changes = append(changes, bess.Change{
					Resource: c.res(pdrTable(p.downlink())),
					Key:      bess.Fields(key),
					Value:    bess.Fields(RuleEntry{Priority: rulePriority(p.precedence), Gate: 0, Result: result}),
				})
			}
		}

	}
	// The MAR policies and the tunnel records their accesses name, before the
	// DL rules whose result carries the policy id: a rule's steering id is
	// read by AtsssSteer, whose policy must be live by the time the rule
	// selects a packet.
	marWrites, err := c.marChanges(s)
	if err != nil {
		return modelWrite{}, nil, err
	}
	changes = append(changes, marWrites...)
	// The subscriber's ARP entries, claimed the same way: one per address the
	// session's subscriber-side PDRs name, on the interface that declares a
	// responder. An address another session answers for is refused here rather
	// than written -- the second write would take the first session's traffic,
	// and by the time the mistake showed, the SMF would have been told both
	// sessions stand.
	entries, err := c.arpEntries(s)
	if err != nil {
		return modelWrite{}, nil, err
	}
	for _, e := range entries {
		claim := e.claim()
		if i := c.st.claimNamed(claim); i >= 0 {
			if owner := c.st.claims[i].owner; owner != s.LocalSEID {
				return modelWrite{}, nil, fmt.Errorf(
					"%w: the subscriber address %s on %s is session %d's", errNotExpressible, e.addr, e.resource, owner)
			}
		} else {
			// The claim holds the entry's name; nothing else does.
			h := c.st.blobs.acquire([]byte(claim))
			c.st.claim(h, s.LocalSEID)
			c.st.blobs.release(h)
			claimed = append(claimed, h)
		}
		changes = append(changes, e.change())
	}
	for _, h := range s.rare().removedQERs {
		if q := c.recs.qers.at(h); q != nil {
			if q.rateUL != 0 {
				eraseRate(false, q.rateUL)
			}
			if q.rateDL != 0 {
				eraseRate(true, q.rateDL)
			}
		}
	}
	for _, r := range s.pending.retiredQuotas() {
		eraseRate(r.down, r.id)
	}
	if s.inflight != 0 {
		s.overlap, s.rewrite = true, true
	}
	s.inflight++
	c.st.addClaims(s, claimed)
	committed = true
	entry := replaceSessionEntry
	if keepSession {
		entry = keepSessionEntry
	}
	return modelWrite{resources: changes, entry: entry}, created, nil
}

// marChanges writes the session's MAR policies and the tunnel records their
// accesses name. A MAR PDR is refused in resolve when steering is absent.
func (c *Compiler) marChanges(s *Session) ([]bess.Change, error) {
	if c.cfg.Atsss == "" || (len(s.rare().MARs) == 0 && len(s.pending.removedPolicies()) == 0) {
		return nil, nil
	}
	changes := make([]bess.Change, 0, 2*len(s.rare().MARs)+1)
	seen := map[changeKey]bool{}
	add := func(ch bess.Change) {
		key := changeKeyOf(ch.Resource, ch.Key)
		if seen[key] {
			return
		}
		seen[key] = true
		changes = append(changes, ch)
	}
	policyRes := c.res(Policies)
	for _, id := range idsOf(s.rare().MARs) {
		m := s.rare().MARs[id]
		accesses := make([]PolicyAccess, 0, 2)
		for which := 0; which < 2; which++ {
			access := m.accesses[which]
			healthID := uint32(0)
			nextHop, tunnelID := m.nextHops[which], m.tunnelIDs[which]
			if access.hasFarID && access.priority != ie.PriorityNoStandby {
				healthID = uint32(which + 1)
			} else {
				// A missing access and a "No Standby" access are both
				// ineligible; the packet path skips a zero health id.
				nextHop, tunnelID = 0, 0
			}
			accesses = append(accesses, PolicyAccess{
				NextHopID: nextHop, TunnelID: tunnelID, AccountingID: 0,
				// The deployment's two access health records. The compiler
				// does not write them: their availability is the controller's
				// or operator's observation, not the SMF's session.
				HealthID: healthID,
			})
			if m.tunnelIDs[which] == 0 {
				continue
			}
			far := s.FARs().at(access.farID)
			if far == nil {
				return nil, fmt.Errorf("MAR %d's %s access names FAR %d, which the session does not hold",
					m.id, []string{"3GPP", "non-3GPP"}[which], access.farID)
			}
			value := TunnelEntry{TEID: far.teid, LocalAddress: m.tunnelLocalAddresses[which].AsSlice(), PeerAddress: far.peer().AsSlice(), TransportRouteDomain: m.transportRouteDomains[which]}
			if far.hasMarking {
				marking := uint32(far.marking)
				value.Marking = &marking
			}
			add(bess.Change{
				Resource: c.res(TunnelsDownlink),
				Key:      bess.Fields(ActionKey{ActionID: m.tunnelIDs[which]}),
				Value:    bess.Fields(value),
			})
		}
		add(bess.Change{
			Resource: policyRes,
			Key:      bess.Fields(PolicyKey{PolicyID: m.policyID}),
			Value:    bess.Fields(PolicyEntry{Mode: 0, Preferred: m.preferred, Access: accesses}),
		})
	}
	for _, m := range s.pending.removedPolicies() {
		if m.policyID != 0 {
			add(bess.Change{Resource: policyRes, Key: bess.Fields(PolicyKey{PolicyID: m.policyID})})
		}
		for _, id := range m.tunnelIDs {
			if id != 0 {
				add(bess.Change{Resource: c.res(TunnelsDownlink), Key: bess.Fields(ActionKey{ActionID: id})})
			}
		}
	}
	for _, id := range s.pending.retiredIDs() {
		add(bess.Change{Resource: c.res(TunnelsDownlink), Key: bess.Fields(ActionKey{ActionID: id})})
	}
	return changes, nil
}

// rulePriority is the classifier's priority for a PDR's Precedence (TS 29.244
// 8.2.11): the two orderings are opposite. The spec has the *lower* Precedence
// value win -- "the lower precedence values indicate higher precedence of the
// PDR, and the higher precedence values indicate lower precedence of the PDR
// when matching a packet" -- while WildcardMatch applies the rule with the
// *higher* priority ("If a packet matches multiple rules, the rule with higher
// priority will be applied", module_msg.proto:347). The Precedence is therefore
// inverted into the classifier's space, and it is inverted here, in one place,
// The two PDR tables use this value; F-TEID admission entries are not classifier
// rules and carry no precedence.
func rulePriority(precedence uint32) int64 {
	return math.MaxUint32 - int64(precedence)
}

// ruleKey is the WildcardMatch rule key for a PDR: for every field of the
// table, the mask the PDI constrains it with, and the value the packet must
// carry. A field the PDI does not name is masked out, which is what lets one
// table hold PDRs of different shapes. A field the PDI constrains to a range
// (an SDF filter's ports) is masked out too and named in the key's ranges
// (BESS D-186: a ranged field's mask is zero, so the range costs no tuple).
//
// The value must be canonical (value & ^mask == 0), and the key is the
// concatenation of mask then value per field, then the ranges.
func (p *pdr) ruleKey(fields []Field, v ruleVariant) (RuleKey, error) {
	sd := v.sdf
	if sd != nil && sd.bare {
		return RuleKey{}, fmt.Errorf("%w: SDF Filter ID %d was never resolved to a flow description", errNotExpressible, sd.id)
	}
	// The table's key message is WildcardMatchRuleKey: one FieldData per
	// field, values and masks in two parallel lists, and the ranges by field
	// index. A FieldData here is its bytes field, value_bin, alone, so each
	// list is a [][]byte, an element per field (internal/bess's form for a
	// list of such messages): a map per field was most of what a key
	// allocated.
	lists := make([][]byte, 2*len(fields))
	values, masks := lists[:len(fields):len(fields)], lists[len(fields):]
	var ranges []RuleRange
	// Every field's mask and value in one allocation, each a capped piece of
	// it: the pieces live exactly as long as the key that holds them.
	total := 0
	for _, f := range fields {
		total += f.width()
	}
	mem := make([]byte, 2*total)
	for i, f := range fields {
		width := f.width()
		mask, value := mem[:width:width], mem[width:2*width:2*width]
		mem = mem[2*width:]
		if f >= SrcIPHi {
			p.packField(f, v, sd, value, mask)
		} else {
			m, ok, err := p.matchValue(f, v, sd, value, mask)
			if err != nil {
				return RuleKey{}, fmt.Errorf("the PDI's %s: %w", f, err)
			}
			if ok && m.ranged {
				ranges = append(ranges, RuleRange{Field: uint32(i), Low: m.low, High: m.high})
			}
		}
		values[i], masks[i] = value, mask
	}
	key := RuleKey{Values: values, Masks: masks, Ranges: ranges}
	return key, nil
}

// ruleVariant is the one SDF filter and QFI a rule key of a PDR matches: a PDI
// that names several of either is one rule per combination (ruleKeys).
type ruleVariant struct {
	sdf      *sdfFilter // oriented; nil for a PDI with no SDF filter
	hasQFI   bool
	qfi      uint8
	family   uint8
	src, dst netip.Prefix
}

// ruleKeys expands "match any" SDF/QFI combinations without allocating a
// whole PDR per variant. Repeated filters still make only one dataplane key.
func (p *pdr) ruleKeys(st *store, fields []Field) ([]RuleKey, error) {
	if slices.ContainsFunc(fields, func(f Field) bool { return f >= SrcIPHi }) {
		if !slices.Equal(fields, normalizedFields(p.downlink())) {
			return nil, fmt.Errorf("%w: invalid normalized PDR key field layout", errNotExpressible)
		}
		return p.packedRuleKeys(st, fields)
	}
	if p.ue6 != 0 {
		return nil, fmt.Errorf("%w: IPv6 UE address needs a normalized PDR classifier", errNotExpressible)
	}
	nsdf := max(p.sdfs.len(), 1)
	pqfis := st.exts.get(p.ext).qfis
	qfis := max(len(pqfis), 1)
	combinations := nsdf * qfis
	keys := make([]RuleKey, 0, combinations)
	var seen map[string]bool
	if combinations > 1 {
		seen = make(map[string]bool, combinations)
	}
	for j := range nsdf {
		var sd *sdfFilter
		if p.sdfs.len() != 0 {
			sd = p.oriented(st.sdfAt(&p.sdfs, j))
			if sd.protoFamily == 6 || sd.src.a.fam == 6 || sd.dst.a.fam == 6 {
				return nil, fmt.Errorf("%w: an IPv6 SDF needs a normalized PDR classifier", errNotExpressible)
			}
		}
		for i := range qfis {
			v := ruleVariant{sdf: sd, hasQFI: len(pqfis) > 0}
			if v.hasQFI {
				v.qfi = pqfis[i]
			}
			key, err := p.ruleKey(fields, v)
			if err != nil {
				return nil, err
			}
			if combinations > 1 {
				id := ruleID(key)
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// pdrRuleIDs is the PDR's rule key blobs (pdr.rules), read in place, derived
// and held by s if they were not. On the first derivation it returns the keys
// too, in the same order, so the caller can write them without decoding the
// identities it just made. It interns, so it runs under the lock.
//
// A blob is the rule's table (one byte, its Table) and then its ruleID: one
// table's keys share a width, so equal blobs are one rule. An ARP claim is
// its resource's name and address (arpEntry.claim), whose first byte is a
// name's, never a Table's, so the two kinds of claim never meet.
func (c *Compiler) pdrRuleIDs(s *Session, p *pdr) ([]uint32, []RuleKey, error) {
	if p.rules.n != 0 {
		return c.st.ids(&p.rules), nil, nil
	}
	keys, err := p.ruleKeys(&c.st, c.direction(p).PDRFields)
	if err != nil {
		return nil, nil, err
	}
	table := byte(pdrTable(p.downlink()))
	var buf [8]uint32
	hs := buf[:0]
	for _, key := range keys {
		id := appendRuleID(append(c.st.keyBuf[:0], table), key)
		c.st.keyBuf = id[:0]
		hs = append(hs, c.st.ownBlob(s, id))
	}
	p.rules = c.st.ownIDs(s, hs)
	return c.st.ids(&p.rules), keys, nil
}

// liveRuleKeys is the rule key blobs s's PDRs name, sorted, derived where
// they were not. The slice is the store's, reused by the next call.
func (c *Compiler) liveRuleKeys(s *Session) []uint32 {
	live := c.st.liveBuf[:0]
	for _, p := range s.PDRs().all() {
		if ids, _, err := c.pdrRuleIDs(s, p); err == nil {
			live = append(live, ids...)
		}
	}
	slices.Sort(live)
	live = slices.Compact(live)
	c.st.liveBuf = live[:0]
	return live
}

// ruleKeyOf decodes the PDR's rule key blob h, its own canonical identity.
// Field widths and resource are fixed by the compiler's immutable target, and
// each trailing range is (field:uint32, low:uint64, high:uint64), as in
// appendRuleID. The key is a copy: the blob's bytes are reused once it goes.
func (c *Compiler) ruleKeyOf(p *pdr, h uint32) RuleKey {
	fields := c.direction(p).PDRFields
	width := 0
	for _, f := range fields {
		width += f.width()
	}
	const prefix = 1 // the table (pdrRuleIDs)
	mem := slices.Clone(c.st.blobs.bytes(h)[prefix:])
	lists := make([][]byte, 2*len(fields))
	values, masks := lists[:len(fields):len(fields)], lists[len(fields):]
	at := 0
	for j, f := range fields {
		n := f.width()
		masks[j] = mem[at : at+n : at+n]
		values[j] = mem[width+at : width+at+n : width+at+n]
		at += n
	}
	key := RuleKey{Values: values, Masks: masks}
	if tail := mem[2*width:]; len(tail) != 0 {
		ranges := make([]RuleRange, len(tail)/20)
		for j := range ranges {
			r := tail[20*j:]
			ranges[j] = RuleRange{Field: binary.BigEndian.Uint32(r), Low: binary.BigEndian.Uint64(r[4:]), High: binary.BigEndian.Uint64(r[12:])}
		}
		key.Ranges = ranges
	}
	return key
}

// materializeRuleKeys decodes every rule key the PDR's derived identities
// name, in order. The caller holds c.mu.
func (c *Compiler) materializeRuleKeys(p *pdr) []RuleKey {
	ids := c.st.ids(&p.rules)
	keys := make([]RuleKey, 0, len(ids))
	for _, h := range ids {
		keys = append(keys, c.ruleKeyOf(p, h))
	}
	return keys
}

// pdrRuleKeys is the PDR's rule keys: decoded from its identities, or derived
// from its PDI where none were. The caller holds c.mu.
func (c *Compiler) pdrRuleKeys(p *pdr) ([]RuleKey, error) {
	if p.rules.n != 0 {
		return c.materializeRuleKeys(p), nil
	}
	return p.ruleKeys(&c.st, c.direction(p).PDRFields)
}

// ruleID is a rule key's identity: the masks, the values and then the
// ranges, as bytes. Every field of a table has the table's fixed width, so
// within one table (the caller prefixes the resource) two keys have one
// identity only if they are one key.
func ruleID(key RuleKey) string {
	b := appendRuleID(make([]byte, 0, ruleIDSize(key)), key) // the one allocation
	return unsafe.String(unsafe.SliceData(b), len(b))
}

func ruleIDSize(key RuleKey) int {
	n := 0
	for _, list := range [...][][]byte{key.Masks, key.Values} {
		for _, f := range list {
			n += len(f)
		}
	}
	ranges := key.Ranges
	return n + 20*len(ranges)
}

func appendRuleID(b []byte, key RuleKey) []byte {
	for _, list := range [...][][]byte{key.Masks, key.Values} {
		for _, f := range list {
			b = append(b, f...)
		}
	}
	for _, r := range key.Ranges {
		b = binary.BigEndian.AppendUint32(b, r.Field)
		b = binary.BigEndian.AppendUint64(b, r.Low)
		b = binary.BigEndian.AppendUint64(b, r.High)
	}
	return b
}

// match is a field's ranged constraint: an SDF filter's inclusive port bounds.
// A non-ranged constraint is written into the key's value and mask buffers by
// matchValue, so no per-field slice is allocated.
type match struct {
	ranged    bool
	low, high uint64
}

// maskOnes sets every byte of mask to 0xff.
func maskOnes(mask []byte) {
	for i := range mask {
		mask[i] = 0xff
	}
}

// portMatch is an SDF filter's port constraint (8.2.5's "port" or
// "port-port"): one port is a masked value, a range is a WildcardMatch range,
// and the whole domain constrains nothing -- the form BESS reads back, since it
// drops a range over a field's whole domain (D-186).
func portMatch(lo, hi uint16, value, mask []byte) (match, bool, error) {
	switch {
	case lo == hi:
		binary.BigEndian.PutUint16(value, lo)
		maskOnes(mask)
		return match{}, true, nil
	case lo == 0 && hi == math.MaxUint16:
		return match{}, false, nil
	default:
		return match{ranged: true, low: uint64(lo), high: uint64(hi)}, true, nil
	}
}

// subscriberSide reports whether the PDI's address identifies the subscriber.
// The Access-side destination form may instead name another node.
func (p *pdr) subscriberSide() bool {
	return p.srcIfc != ie.SrcInterfaceAccess || !p.hasUEIP || !p.ueIPDst
}

// ueIPIsDestination is the packet side constrained by the PDI's UE address.
// An inherited address follows the resolved packet direction.
func (p *pdr) ueIPIsDestination() bool {
	if p.hasUEIP {
		return p.ueIPDst
	}
	return p.downlink()
}

// hostKey is the PDR's own address field: host of its address, except that a
// relay PDR (resolve) with none leaves the field open -- its F-TEID's exact
// admission context is its key, so the rule matches only that tunnel's
// packets.
func (p *pdr) hostKey(value, mask []byte) (match, bool, error) {
	if p.relay && !p.ue.IsValid() {
		return match{}, false, nil
	}
	return host(p.ueIP(), value, mask)
}

// host is a field constrained to one IPv4 address: the UE's, where a PDI names
// it. Both ways of not having one are inexpressible. An address the table's
// four bytes cannot carry would otherwise be *unconstrained*, and a masked-out
// address matches every address -- another session's packets included. An
// invalid one means the session has no UE address anywhere: merge fills a PDI's
// address in from the session's when the PDI names none, so nothing is left to
// key the rule on, and an unconstrained uplink rule would match every session's
// decapsulated packets at its precedence.
func host(a netip.Addr, value, mask []byte) (match, bool, error) {
	if !a.IsValid() {
		// merge fills a PDR's address in from the session's when its own PDI
		// names none, so this is a session with no UE address anywhere: there
		// is nothing to key the rule on, and leaving the field open would let
		// the rule match every session's decapsulated packets.
		return match{}, false, fmt.Errorf("%w: no UE address for the rule's key", errNotExpressible)
	}
	a = a.Unmap()
	if !a.Is4() {
		return match{}, false, fmt.Errorf("%w: address %s is not IPv4", errNotExpressible, a)
	}
	b := a.As4()
	copy(value, b[:])
	maskOnes(mask)
	return match{}, true, nil
}

// pref is a field constrained to an IPv4 prefix: the value is its network
// address (the canonical form the classifier requires, value & ^mask == 0) and
// the mask its length, bit by bit so a /12 is as expressible as a /16. A
// filter whose address carries host bits ("10.10.1.5/16") means the network:
// the Flow Description's form is address/mask, and the mask is what the table
// carries.
func pref(ip ipPrefix, value, mask []byte) error {
	p := ip.prefix()
	a := p.Addr().Unmap()
	if !a.Is4() {
		return fmt.Errorf("%w: prefix %s is not IPv4", errNotExpressible, p)
	}
	bits := p.Bits()
	if bits < 0 || bits > 32 {
		return fmt.Errorf("%w: prefix %s has no IPv4 length", errNotExpressible, p)
	}
	b := a.As4()
	for i := 0; i < bits; i++ {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	for i := range b {
		value[i] = b[i] & mask[i]
	}
	return nil
}

// matchValue is the constraint a PDR puts on one field of its table, whether it
// constrains it at all, and whether the PDI names something the table cannot
// express. The three states are distinct on purpose: a field the PDI leaves
// open is masked out (an uplink PDR is chosen by its UE address, not its
// destination); a field the PDI names is constrained; and one it names in a
// form a 4-byte mask cannot carry is a session the SMF is told to fix, not one
// whose rule quietly matches everything. A constrained field is written
// directly into value and mask.
//
// sd is the SDF as the selected packets carry it (an Access PDR's filter is
// swapped, TS 29.244 §5.2.1A.2A).
func (p *pdr) matchValue(f Field, v ruleVariant, sd *sdfFilter, value, mask []byte) (match, bool, error) {
	switch f {
	case SrcIP:
		// The uplink's UE address is the source unless the (swapped) filter
		// names another. A downlink PDR's SDF may name either side; when it
		// names no source, the source stays unconstrained -- the peer on the
		// data network is not the UE, so constraining this field to the SDF's
		// *destination* would demand the UE's address on both sides and match
		// no packet at all.
		if p.srcIfc == ie.SrcInterfaceAccess {
			if sd != nil && sd.srcOK && !sd.srcAssigned {
				err := pref(sd.src, value, mask)
				return match{}, err == nil, err
			}
			if p.ueIPDst {
				// 8.2.62's bit 3: this PDI's address is a destination, so
				// this side is whatever the filter names or open -- the
				// address belongs in the other field.
				return match{}, false, nil
			}
			return p.hostKey(value, mask)
		}
		if sd != nil && sd.srcAssigned {
			if p.ueIPIsDestination() {
				return match{}, false, fmt.Errorf(
					"%w: the PDI's UE IP address %s is the destination and the SDF filter makes it the source",
					errNotExpressible, p.ueIP())
			}
			return host(p.ueIP(), value, mask)
		}
		if sd != nil && sd.srcOK {
			err := pref(sd.src, value, mask)
			return match{}, err == nil, err
		}
		if !p.ueIPIsDestination() {
			return p.hostKey(value, mask)
		}
		return match{}, false, nil
	case DstIP:
		if p.srcIfc == ie.SrcInterfaceAccess {
			// The address this PDI named as its destination (8.2.62 bit 3) is
			// this field's, and a filter naming another destination is a
			// contradiction one key cannot carry.
			if p.ueIPDst {
				// A filter that names a destination containing this address
				// says nothing the exact address does not (the tighter of the
				// two is the address); one naming a destination outside it
				// describes a packet the key has no room for.
				if sd != nil && sd.dstOK && !sd.dstAssigned && !sd.dst.prefix().Contains(p.ueIP()) {
					return match{}, false, fmt.Errorf(
						"%w: the PDI's UE IP address %s is the destination and the SDF filter names %s",
						errNotExpressible, p.ueIP(), sd.dst.prefix())
				}
				return host(p.ueIP(), value, mask)
			}
			// The uplink is chosen by its UE address (the source); its
			// destination is whatever the swapped filter names -- the peer on
			// the data network -- or open.
			if sd != nil && sd.dstAssigned {
				return host(p.ueIP(), value, mask)
			}
			if sd != nil && sd.dstOK {
				err := pref(sd.dst, value, mask)
				return match{}, err == nil, err
			}
			return match{}, false, nil
		}
		if sd != nil && sd.dstAssigned {
			if !p.ueIPIsDestination() {
				return match{}, false, fmt.Errorf(
					"%w: the PDI's UE IP address %s is the source and the SDF filter makes it the destination",
					errNotExpressible, p.ueIP())
			}
			return host(p.ueIP(), value, mask)
		}
		if sd != nil && sd.dstOK {
			err := pref(sd.dst, value, mask)
			return match{}, err == nil, err
		}
		if p.ueIPIsDestination() {
			return p.hostKey(value, mask)
		}
		return match{}, false, nil
	case Proto:
		if sd != nil && sd.protoOK {
			value[0] = sd.proto
			maskOnes(mask)
			return match{}, true, nil
		}
		return match{}, false, nil
	case SrcPort:
		if sd != nil && sd.sportOK {
			return portMatch(sd.sportLo, sd.sportHi, value, mask)
		}
		return match{}, false, nil
	case DstPort:
		if sd != nil && sd.dportOK {
			return portMatch(sd.dportLo, sd.dportHi, value, mask)
		}
		return match{}, false, nil
	case QFI:
		// The PDI's QFI (8.2.89), as the decap wrote it into the packet's
		// `qfi` attribute. A PDI that names none leaves the field open: the
		// rule selects the flow by its address and filter alone, and keeps
		// matching where a later PDR of the session names a QFI -- which is
		// what the masked-out byte says (its value is 0, the canonical form
		// under a zero mask).
		if v.hasQFI {
			value[0] = v.qfi
			maskOnes(mask)
			return match{}, true, nil
		}
		return match{}, false, nil
	case RouteDomain:
		// A tunneled packet has no inner route-domain tag before its PDR is
		// selected; the PDI's Network Instance is written as the result below.
		// Plain-interface ingress receives its route domain from the attachment
		// and uses it to keep overlapping instances apart.
		if p.hasFTEID {
			return match{}, false, nil
		}
		binary.BigEndian.PutUint32(value, p.domain)
		maskOnes(mask)
		return match{}, true, nil
	case FTEIDContext:
		// The decap's exact admission (endpoint, family, local address, TEID)
		// already ran; its entry's context id is the whole tunnel identity.
		if p.teid == 0 {
			return match{}, false, nil
		}
		binary.BigEndian.PutUint32(value, p.fteidContext)
		maskOnes(mask)
		return match{}, true, nil
	default:
		return match{}, false, nil
	}
}

// createdPDRsFor is the Created PDRs of a Modification Response: the tunnel of
// each PDR whose PDI asked the UP function to choose it in this request.
func (c *Compiler) createdPDRsFor(s *Session, asked map[uint16]bool) []*ie.IE {
	var out []*ie.IE
	for _, p := range pdrsInOrder(s) {
		ext := c.ext(p)
		if (p.teid != 0 || ext.chooseUE4 || ext.chooseUE6) && asked[p.id] {
			out = append(out, c.createdPDR(p))
		}
	}
	return out
}

// createdPDRs is what the response re-states on a retransmission.
func (c *Compiler) createdPDRs(s *Session) []*ie.IE {
	out := make([]*ie.IE, 0, s.PDRs().len())
	for _, p := range pdrsInOrder(s) {
		ext := c.ext(p)
		if p.teid != 0 || ext.chooseUE4 || ext.chooseUE6 {
			out = append(out, c.createdPDR(p))
		}
	}
	return out
}

// createdPDR builds one Created PDR (TS 29.244 7.5.2.1): the PDR ID, the
// UP-chosen F-TEID when one exists, and the UE IP address or prefix when the
// SMF asked the UP function to allocate it (CHV4/CHV6, 8.2.62).
func (c *Compiler) createdPDR(p *pdr) *ie.IE {
	children := make([]*ie.IE, 0, 4)
	children = append(children, ie.NewPDRID(p.id))
	if p.teid != 0 {
		children = append(children, c.createdFTEID(p))
	}
	ext := c.ext(p)
	if ext.chooseUE4 && p.ueIP().IsValid() {
		children = append(children, ie.NewUEIPAddress(0x02, p.ueIP().String(), "", 0, 0))
	}
	if ext.chooseUE6 {
		for prefix := range c.st.ue6Prefixes(p.ue6) {
			flags := uint8(0x01) // V6
			var delegation uint8
			if prefix.Bits() < 64 {
				// TS 29.244 8.2.62: IPv6D delegation bits, relative to /64.
				flags |= 0x08
				delegation = uint8(64 - prefix.Bits())
			}
			children = append(children, ie.NewUEIPAddress(flags, "", prefix.Addr().String(), delegation, 0))
			break
		}
	}
	return ie.NewCreatedPDR(children...)
}

// -- reading the request ------------------------------------------------------

// requestIEs is a message's IEs in one list. go-pfcp's constructors and its own
// parser put the IEs the header names into typed fields, so a handler never
// sees them in req.IEs: the typed fields *are* the request. Absent fields are
// nil, and a nil IE is not an IE.
func requestIEs(lists ...[]*ie.IE) []*ie.IE {
	var out []*ie.IE
	for _, list := range lists {
		for _, i := range list {
			if i != nil {
				out = append(out, i)
			}
		}
	}
	return out
}

// establishmentIEs is what an establishment request carries.
func establishmentIEs(req *message.SessionEstablishmentRequest) []*ie.IE {
	return requestIEs(
		[]*ie.IE{req.NodeID, req.CPFSEID, req.CreateBAR},
		req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR,
		req.CreateMAR,
	)
}

// modificationIEs is what a modification request carries: what it creates,
// what it updates, and what it removes.
func modificationIEs(req *message.SessionModificationRequest) []*ie.IE {
	return requestIEs(
		[]*ie.IE{req.NodeID, req.CPFSEID},
		req.CreatePDR, req.CreateFAR, req.CreateQER, req.CreateURR,
		req.UpdatePDR, req.UpdateFAR, req.UpdateQER, req.UpdateURR,
		[]*ie.IE{req.CreateBAR, req.UpdateBAR, req.RemoveBAR},
		req.RemovePDR, req.RemoveFAR, req.RemoveQER, req.RemoveURR,
		req.CreateMAR, req.UpdateMAR, req.RemoveMAR,
	)
}

// modificationFlags is where a Session Modification Request's per-message
// flags can sit: the message's own PFCPSMReq-Flags IE and the FARs the message
// carries, whose forwarding parameters may hold one instead (TS 29.244 5.3.2
// and 8.2.31 both appear in the field).
func modificationFlags(req *message.SessionModificationRequest) []*ie.IE {
	ies := make([]*ie.IE, 0, 1+len(req.CreateFAR)+len(req.UpdateFAR))
	ies = append(ies, req.PFCPSMReqFlags)
	ies = append(ies, req.CreateFAR...)
	ies = append(ies, req.UpdateFAR...)
	return ies
}

func cpFSEID(ies []*ie.IE) (uint64, error) {
	for _, i := range ies {
		if i.Type != ie.FSEID {
			continue
		}
		fields, err := i.FSEID()
		if err != nil {
			return 0, err
		}
		return fields.SEID, nil
	}
	return 0, errors.New("no CP F-SEID")
}

// createScratch holds the common rule counts in the caller's stack frame.
// Larger requests use the same append path and grow their slices as needed.
type createScratch struct {
	pdrs [2]pdrReq
	fars [2]farReq
	qers [1]qerReq
	urrs [1]urrReq
}

// parseCreate reads the Create/Update lists a session message carries.
func parseCreate(ies []*ie.IE, buf *createScratch) ([]pdrReq, []farReq, []barReq, []qerReq, []urrReq, []marReq, error) {
	pdrs, fars, qers, urrs := buf.pdrs[:0], buf.fars[:0], buf.qers[:0], buf.urrs[:0]
	var bars []barReq
	var mars []marReq
	for _, i := range ies {
		switch i.Type {
		case ie.CreatePDR, ie.UpdatePDR:
			p, err := parsePDR(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			pdrs = append(pdrs, p)
		case ie.CreateFAR, ie.UpdateFAR:
			f, err := parseFAR(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			fars = append(fars, f)
		case ie.CreateBAR, ie.UpdateBARWithinSessionModificationRequest,
			ie.UpdateBARWithinSessionReportResponse:
			b, err := parseBAR(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			bars = append(bars, b)
		case ie.CreateQER, ie.UpdateQER:
			q, err := parseQER(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			qers = append(qers, q)
		case ie.CreateURR, ie.UpdateURR:
			u, err := parseURR(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			urrs = append(urrs, u)
		case ie.CreateMAR, ie.UpdateMAR:
			m, err := parseMAR(i)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			mars = append(mars, m)
		}
	}
	return pdrs, fars, bars, qers, urrs, mars, nil
}

// queriedPacketRates reads a Session Modification Request's Query Packet Rate
// Status IEs into the QER ids it asks about. Each grouped IE names one QER the
// session holds; an unknown one is the SMF's error, refused before anything is
// applied.
func (c *Compiler) queriedPacketRates(req *message.SessionModificationRequest, s *Session) ([]uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []uint32
	for _, grouped := range req.QueryPacketRateStatus {
		children, err := grouped.QueryPacketRateStatus()
		if err != nil {
			return nil, fmt.Errorf("%w: Query Packet Rate Status: %v", errNotExpressible, err)
		}
		found := false
		for _, child := range children {
			if child.Type != ie.QERID {
				continue
			}
			id, err := child.QERID()
			if err != nil {
				return nil, fmt.Errorf("%w: Query Packet Rate Status: %v", errNotExpressible, err)
			}
			if s.QERs().at(id) == nil {
				return nil, fmt.Errorf(
					"%w: Query Packet Rate Status names QER %d, which the session does not hold",
					errNotExpressible, id)
			}
			ids = append(ids, id)
			found = true
		}
		if !found {
			return nil, fmt.Errorf("%w: Query Packet Rate Status without a QER ID", errNotExpressible)
		}
	}
	return ids, nil
}

// releaseReports is the QERs whose release report the SMF asked for (RCSR,
// 8.2.71; 5.4.15.2 rule 3), in id order.
func (c *Compiler) releaseReports(s *Session) []uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []uint32
	for _, q := range qersInOrder(s) {
		if c.policy(q).rcsr {
			ids = append(ids, q.id)
		}
	}
	return ids
}

// packetRateReports reads the named QERs' quotas and builds one grouped IE per
// QER, of the type group constructs (the Modification Response's 7.5.5.4 or
// the Deletion Response's 7.5.7.1-2). A QER with no Packet Rate has no status
// to report and is left out; a quota whose reading is missing is left out too
// rather than answered as a zero allowance. The caller holds no lock.
func (c *Compiler) packetRateReports(ctx context.Context, s *Session, qids []uint32,
	group func(...*ie.IE) *ie.IE) ([]*ie.IE, error) {
	if c.quotas == nil || len(qids) == 0 {
		return nil, nil
	}
	return c.packetRateReportsUsing(s, qids, group, func(module string, ids []uint32) ([]bess.PacketRateStatus, error) {
		return c.quotas.PacketRateStatuses(ctx, module, ids...)
	})
}

func (c *Compiler) packetRateReportsUsing(s *Session, qids []uint32, group func(...*ie.IE) *ie.IE,
	readStatuses func(string, []uint32) ([]bess.PacketRateStatus, error)) ([]*ie.IE, error) {
	type want struct {
		id     uint32
		ul, dl uint32
		add    bool
	}
	wants := make([]want, 0, len(qids))
	ulIDs := make([]uint32, 0, len(qids))
	dlIDs := make([]uint32, 0, len(qids))
	c.mu.Lock()
	for _, qid := range qids {
		q := s.QERs().at(qid)
		if q == nil {
			continue
		}
		pol := c.policy(q)
		if !pol.hasPacketRate {
			continue
		}
		w := want{id: qid, add: pol.pktAddSet}
		if pol.pktULSet && q.rateUL != 0 {
			w.ul = q.rateUL
			ulIDs = append(ulIDs, q.rateUL)
		}
		if pol.pktDLSet && q.rateDL != 0 {
			w.dl = q.rateDL
			dlIDs = append(dlIDs, q.rateDL)
		}
		if w.ul != 0 || w.dl != 0 {
			wants = append(wants, w)
		}
	}
	c.mu.Unlock()

	read := func(module string, ids []uint32) (map[uint32]bess.PacketRateStatus, error) {
		if len(ids) == 0 {
			return nil, nil
		}
		reading, err := readStatuses(module, ids)
		if err != nil {
			return nil, err
		}
		byID := make(map[uint32]bess.PacketRateStatus, len(reading))
		for _, status := range reading {
			if status.ValidityUnixNS != 0 {
				byID[status.ID] = status
			}
		}
		return byID, nil
	}
	var ul, dl map[uint32]bess.PacketRateStatus
	if c.cfg.NativePacketRateCapacity != 0 {
		var err error
		ul, err = read(c.cfg.Appliance, append(ulIDs, dlIDs...))
		if err != nil {
			return nil, err
		}
		dl = ul
	} else {
		var err error
		ul, err = read(c.cfg.Up.PacketRates, ulIDs)
		if err != nil {
			return nil, err
		}
		dl, err = read(c.cfg.Down.PacketRates, dlIDs)
		if err != nil {
			return nil, err
		}
	}

	out := make([]*ie.IE, 0, len(wants))
	for _, w := range wants {
		var flags uint8
		var ulN, ulAdd, dlN, dlAdd uint16
		var validity uint64
		if w.ul != 0 {
			if status, ok := ul[w.ul]; ok {
				flags |= 0x01
				ulN, ulAdd = count16(status.Remaining), count16(status.RemainingAdditional)
				validity = earlierValidity(validity, status.ValidityUnixNS)
			}
		}
		if w.dl != 0 {
			if status, ok := dl[w.dl]; ok {
				flags |= 0x02
				dlN, dlAdd = count16(status.Remaining), count16(status.RemainingAdditional)
				validity = earlierValidity(validity, status.ValidityUnixNS)
			}
		}
		if flags == 0 || validity == 0 {
			continue
		}
		if w.add {
			flags |= 0x04
		}
		out = append(out, group(ie.NewQERID(w.id),
			ie.NewPacketRateStatus(flags, ulN, ulAdd, dlN, dlAdd, time.Unix(0, int64(validity)))))
	}
	return out, nil
}

// count16 is an 8.2.139 count, which the IE carries in two octets.
func count16(v uint32) uint16 {
	if v > 0xffff {
		return 0xffff
	}
	return uint16(v)
}

// earlierValidity is the earlier of two absolute times, 0 when neither is set.
func earlierValidity(a, b uint64) uint64 {
	if a == 0 {
		return b
	}
	if b == 0 || a < b {
		return a
	}
	return b
}

// requestedWindows is the windows of the URRs a modification asks the usage of:
// the ones a Query URR IE names, or all of them for the QAURR flag, and the
// ones the request removes (a URR "removed" that the session never held is the
// merge's to refuse, not a report). A queried URR the session does not hold is
// refused: an SMF that asks for the usage of a URR this UP lacks has the
// wrong picture of the session. A URR both queried and removed is reported
// once, as removed.
func (c *Compiler) requestedWindows(ctx context.Context, req *message.SessionModificationRequest, s *Session,
	removeURRs []uint32, now time.Time) (queried, removed []urrWindow, err error) {
	c.mu.Lock()
	ask, held, err := c.requestedURRs(req, s, removeURRs)
	c.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if len(ask) > 0 {
		if queried, err = c.windowsOf(ctx, s, ask, now, sinceReport); err != nil {
			return nil, nil, err
		}
	}
	if len(held) > 0 {
		// The removal goes ahead whatever the counters say: the URR is going,
		// and an unreadable one leaves the response without its report.
		if removed, err = c.windowsOf(ctx, s, held, now, sinceReport); err != nil {
			c.log.Warn("session: no termination usage report for a removed URR", "seid", s.LocalSEID, "error", err)
			removed, err = nil, nil
		}
	}
	return queried, removed, nil
}

// requestedURRs is the URRs requestedWindows reports: the ones queried and
// not removed, and the removed ones the session holds. The caller holds the
// lock.
func (c *Compiler) requestedURRs(req *message.SessionModificationRequest, s *Session, removeURRs []uint32) (ask, held []uint32, err error) {
	for _, f := range modificationFlags(req) {
		if f != nil && f.HasQAURR() {
			ask = urrIDsInOrder(s)
			break
		}
	}
	if ask == nil {
		for _, q := range req.QueryURR {
			children, err := q.QueryURR()
			if err != nil {
				return nil, nil, fmt.Errorf("%w: Query URR: %v", errNotExpressible, err)
			}
			for _, child := range children {
				if child.Type != ie.URRID {
					continue
				}
				id, err := child.URRID()
				if err != nil {
					return nil, nil, fmt.Errorf("%w: Query URR: %v", errNotExpressible, err)
				}
				if s.URRs().at(id) == nil {
					return nil, nil, fmt.Errorf("%w: Query URR names URR %d, which the session does not hold", errNotExpressible, id)
				}
				ask = append(ask, id)
			}
		}
	}
	ask = slices.DeleteFunc(ask, func(id uint32) bool { return slices.Contains(removeURRs, id) })
	held = make([]uint32, 0, len(removeURRs))
	for _, id := range removeURRs {
		if s.URRs().at(id) != nil {
			held = append(held, id)
		}
	}
	return ask, held, nil
}

// removals is the objects a Session Modification Request removes: the four
// kinds of rule the session holds, each by its own id. A struct rather than a
// list of returns because a message may remove any mixture of them, and the
// order they are folded in is merge's business, not the parser's.
type removals struct {
	pdrs []uint16 // Remove PDR (7.5.4.1)
	fars []uint32 // Remove FAR (7.5.4.3)
	bars []uint8  // Remove BAR (7.5.4.5)
	qers []uint32 // Remove QER (7.5.4.6)
	urrs []uint32 // Remove URR (7.5.4.4)
	mars []uint16 // Remove MAR (7.5.4.7)
}

// parseRemovals reads the PDR, FAR, BAR and URR ids a modification removes.
func parseRemovals(ies []*ie.IE) removals {
	var rm removals
	for _, i := range ies {
		switch i.Type {
		case ie.RemovePDR:
			children, err := i.RemovePDR()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.PDRID {
					continue
				}
				if id, err := c.PDRID(); err == nil {
					rm.pdrs = append(rm.pdrs, id)
				}
			}
		case ie.RemoveFAR:
			children, err := i.RemoveFAR()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.FARID {
					continue
				}
				if id, err := c.FARID(); err == nil {
					rm.fars = append(rm.fars, id)
				}
			}
		case ie.RemoveBAR:
			children, err := i.RemoveBAR()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.BARID {
					continue
				}
				if id, err := c.BARID(); err == nil {
					rm.bars = append(rm.bars, id)
				}
			}
		case ie.RemoveQER:
			children, err := i.RemoveQER()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.QERID {
					continue
				}
				if id, err := c.QERID(); err == nil {
					rm.qers = append(rm.qers, id)
				}
			}
		case ie.RemoveURR:
			children, err := i.RemoveURR()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.URRID {
					continue
				}
				if id, err := c.URRID(); err == nil {
					rm.urrs = append(rm.urrs, id)
				}
			}
		case ie.RemoveMAR:
			children, err := i.RemoveMAR()
			if err != nil {
				continue
			}
			for _, c := range children {
				if c.Type != ie.MARID {
					continue
				}
				if id, err := c.MARID(); err == nil {
					rm.mars = append(rm.mars, id)
				}
			}
		}
	}
	return rm
}

// grouped returns the children of a grouped IE of type create or update. The
// message parse already split them (ChildIEs); go-pfcp's per-type accessors
// (i.CreatePDR() and so on) parse the payload again on every call.
func grouped(i *ie.IE, create, update ie.IEType) ([]*ie.IE, error) {
	if i.Type != create && i.Type != update {
		return nil, &ie.InvalidTypeError{Type: i.Type}
	}
	return i.ValueAsGrouped()
}

func parsePDR(i *ie.IE) (pdrReq, error) {
	children, err := grouped(i, ie.CreatePDR, ie.UpdatePDR)
	what := "Create PDR"
	if i.Type == ie.UpdatePDR {
		what = "Update PDR"
	}
	if err != nil {
		return pdrReq{}, fmt.Errorf("%s: %w", what, err)
	}
	p := pdrReq{create: i.Type == ie.CreatePDR}
	for _, c := range children {
		switch c.Type {
		case ie.PDRID:
			if id, err := c.PDRID(); err == nil {
				p.id, p.hasID = id, true
			}
		case ie.Precedence:
			if v, err := c.Precedence(); err == nil {
				p.precedence, p.hasPrecedence = v, true
			}
		case ie.FARID:
			if id, err := c.FARID(); err == nil {
				p.farID, p.hasFarID = id, true
			}
		case ie.MARID:
			// The MAR this PDR is steered by (8.2.34). The MAR's two access
			// actions replace the PDR's own FAR; a message that names both is
			// refused below rather than choosing one silently.
			if id, err := c.MARID(); err == nil {
				p.marID, p.hasMAR = id, true
			}
		case ie.QERID:
			if id, err := c.QERID(); err == nil {
				p.qerIDs = append(p.qerIDs, id)
			}
		case ie.URRID:
			// The URRs this PDR's traffic is measured by (7.5.2.2). An Update
			// PDR that names any replaces the list (Table 7.5.4.2-1).
			if id, err := c.URRID(); err == nil {
				p.urrIDs = append(p.urrIDs, id)
			}
		case ie.PDI:
			p.hasPDI = true
			pdiChildren, err := grouped(c, ie.PDI, ie.PDI)
			if err != nil {
				return pdrReq{}, fmt.Errorf("PDI: %w", err)
			}
			if err := parsePDI(&p, pdiChildren); err != nil {
				return pdrReq{}, err
			}
		}
	}
	if !p.hasID {
		return pdrReq{}, errors.New("PDR without a PDR ID")
	}
	if p.hasMAR {
		if p.marID == 0 {
			return pdrReq{}, fmt.Errorf(
				"%w: PDR %d names MAR 0, which is no policy", errNotExpressible, p.id)
		}
		if p.hasFarID {
			return pdrReq{}, fmt.Errorf(
				"%w: PDR %d names both a FAR and a MAR; the MAR's access actions are the egress (TS 29.244 7.5.2.8)",
				errNotExpressible, p.id)
		}
		return p, nil
	}
	if p.create && !p.hasFarID {
		// The PDR's FAR ID is mandatory (Table 7.5.2.2-1), and it is read as a
		// flag because FAR 0 is a legal FAR: a PDR that carried none would
		// otherwise resolve to the session's FAR 0 and forward, drop or buffer
		// by another rule's instruction.
		return pdrReq{}, fmt.Errorf(
			"%w: PDR %d names no FAR, and the FAR ID is mandatory (Table 7.5.2.2-1)",
			errMandatoryIE, p.id)
	}
	return p, nil
}

// parseMAR reads a Create MAR or Update MAR. Only the active/standby steering
// mode and ATSSS-LL are compiled: the other modes choose an access by a rule
// this datapath does not have, and accepting one would program a policy that
// steers differently from the SMF's instruction.
func parseMAR(i *ie.IE) (marReq, error) {
	m := marReq{create: i.Type == ie.CreateMAR}
	children, err := i.CreateMAR()
	what := "Create MAR"
	if i.Type == ie.UpdateMAR {
		children, err = i.UpdateMAR()
		what = "Update MAR"
	}
	if err != nil {
		return marReq{}, fmt.Errorf("%s: %w", what, err)
	}
	for _, c := range children {
		switch c.Type {
		case ie.MARID:
			if id, err := c.MARID(); err == nil {
				m.id, m.hasID = id, true
			}
		case ie.SteeringFunctionality:
			v, err := c.SteeringFunctionality()
			if err != nil {
				return marReq{}, fmt.Errorf("Steering Functionality: %w", err)
			}
			m.hasFunctionality, m.functionality = true, v
		case ie.SteeringMode:
			v, err := c.SteeringMode()
			if err != nil {
				return marReq{}, fmt.Errorf("Steering Mode: %w", err)
			}
			m.hasMode, m.mode = true, v
		case ie.TGPPAccessForwardingActionInformation,
			ie.UpdateTGPPAccessForwardingActionInformation:
			partial := !m.create && c.Type == ie.UpdateTGPPAccessForwardingActionInformation
			if err := parseMARAccess(&m, 0, c, partial); err != nil {
				return marReq{}, fmt.Errorf("3GPP access forwarding action information: %w", err)
			}
		case ie.NonTGPPAccessForwardingActionInformation,
			ie.UpdateNonTGPPAccessForwardingActionInformation:
			partial := !m.create && c.Type == ie.UpdateNonTGPPAccessForwardingActionInformation
			if err := parseMARAccess(&m, 1, c, partial); err != nil {
				return marReq{}, fmt.Errorf("non-3GPP access forwarding action information: %w", err)
			}
		case ie.AccessAvailabilityControlInformation:
			// The UPF has no access-availability measurement to apply it to,
			// and accepting the instruction while ignoring it would leave the
			// SMF believing the UP reports availability it never measures.
			// Health updates are a deployment/controller input in this tree;
			// cause 73 is the honest answer until that reporting exists.
			return marReq{}, fmt.Errorf(
				"%w: MAR access availability control is not implemented", errNotExpressible)
		}
	}
	if !m.hasID {
		return marReq{}, fmt.Errorf("%w: %s without a MAR ID", errMandatoryIE, what)
	}
	return m, nil
}

// parseMARAccess reads one access's forwarding action information: the FAR it
// forwards through, the weight the load-balancing modes use and the priority
// that makes it active or standby. The FAR ID and the priority are the fields
// active/standby needs; a message that leaves either out cannot say which
// access is the preferred one and is refused here.
func parseMARAccess(m *marReq, which int, i *ie.IE, partial bool) error {
	if m.haveAccess[which] {
		return fmt.Errorf("%w: the MAR names the access twice", errNotExpressible)
	}
	var children []*ie.IE
	var err error
	switch i.Type {
	case ie.TGPPAccessForwardingActionInformation:
		children, err = i.TGPPAccessForwardingActionInformation()
	case ie.UpdateTGPPAccessForwardingActionInformation:
		children, err = i.UpdateTGPPAccessForwardingActionInformation()
	case ie.NonTGPPAccessForwardingActionInformation:
		children, err = i.NonTGPPAccessForwardingActionInformation()
	case ie.UpdateNonTGPPAccessForwardingActionInformation:
		children, err = i.UpdateNonTGPPAccessForwardingActionInformation()
	}
	if err != nil {
		return err
	}
	if partial && len(children) == 0 {
		// A null-length Update access IE deregisters the access
		// (Table 7.5.4.16-1): the other access stays, and the active/standby
		// selection must still name an active one.
		m.removeAccess[which] = true
		m.haveAccess[which] = true
		return nil
	}
	var access marAccess
	for _, c := range children {
		switch c.Type {
		case ie.FARID:
			if id, err := c.FARID(); err == nil {
				access.farID, access.hasFarID = id, true
			}
		case ie.Priority:
			v, err := c.Priority()
			if err != nil {
				return fmt.Errorf("Priority: %w", err)
			}
			access.priority, access.hasPrior = v, true
		case ie.Weight:
			v, err := c.Weight()
			if err != nil {
				return fmt.Errorf("Weight: %w", err)
			}
			access.weight, access.hasWeight = v, true
		}
	}
	if !partial {
		if !access.hasFarID {
			return fmt.Errorf("%w: the access names no FAR ID", errMandatoryIE)
		}
		if !access.hasPrior {
			return fmt.Errorf("%w: the access names no Priority", errMandatoryIE)
		}
	}
	m.access[which], m.haveAccess[which] = access, true
	return nil
}

// qfiIE reads a QFI IE (TS 29.244 8.2.89): the six-bit QoS Flow Identifier a
// PDI or a QER names. The spec's value range is 0..63 (TS 38.415 5.5.3.3, to
// which 8.2.89 refers), and 0 is a flow a gNB can send, so it is taken like
// any other: the decap writes 255 into the `qfi` attribute for a packet whose
// G-PDU carries no PDU Session Container (datapath/pdu_session_qfi.h), which
// is above the range, so a rule keyed on 0 matches only a packet that really
// carried QFI 0. A byte above 63 is a flow no packet can carry: a rule keyed
// on one would match nothing, and the session would stand while its uplink
// blackholed. Both refusals carry the cause the SMF can fix.
func qfiIE(c *ie.IE, what string) (uint8, error) {
	v, err := c.QFI()
	if err != nil {
		return 0, fmt.Errorf("QFI: %w", err)
	}
	if v > 63 {
		return 0, fmt.Errorf("%w: %s QFI is %d; the spec's range is 0..63",
			errNotExpressible, what, v)
	}
	return v, nil
}

func parsePDI(p *pdrReq, children []*ie.IE) error {
	for _, c := range children {
		switch c.Type {
		case ie.SourceInterface:
			v, err := c.SourceInterface()
			if err != nil {
				return fmt.Errorf("Source Interface: %w", err)
			}
			// The value names the side the packet came from (TS 29.244
			// 8.2.2, Table 8.2.2-1): Access is the access side, and Core, the
			// service LAN's interface and the 5G VN's internal interface are
			// the sides toward the subscriber -- the last of them is where a
			// packet re-injected by a FAR comes back in. CP-function is the CP
			// function's own path, which is no user plane of this UP's, and
			// 5..15 are Spare. A rule on one of those would be a rule the SMF
			// asked for and nothing serves, so the value is refused rather
			// than carried into a chain (an unread value used to become
			// Access, which is what put CP-function traffic on the uplink).
			switch v {
			case ie.SrcInterfaceAccess, ie.SrcInterfaceCore,
				ie.SrcInterfaceSGiLANN6LAN, ie.SrcInterface5GVNInternal:
			default:
				return fmt.Errorf("%w: the PDI's Source Interface value %d is not one this UP serves",
					errNotExpressible, v)
			}
			p.srcIfc = v
		case ie.NetworkInstance:
			// The PDI's Network Instance (TS 29.244 8.2.4): the instance "to
			// match for the incoming packet", read here and resolved in
			// resolve. With -instances, the deployment maps the name to an
			// interface, its route domain and its pool, and a name it does
			// not configure is refused rather than served by the wrong
			// interface. Without -instances (the default, deploy/upf.yaml)
			// there is one instance: every name is accepted and ignored, so
			// the default deployment gives no isolation between instances.
			p.instance = networkInstanceName(c.Payload)
		case ie.QFI:
			// The PDI's QFI (TS 29.244 8.2.89): the QoS flow this rule
			// selects. It goes into the uplink table's key (matchValue), so
			// the SMF's several uplink PDRs for one F-TEID -- the session's
			// general rule and one per QoS flow -- are several rules.
			qfi, err := qfiIE(c, "the PDI's")
			if err != nil {
				return err
			}
			// Several QFI IEs are several QoS flows, any of which matches
			// (7.5.2.2-2 NOTE 4): all are kept, once each.
			if !slices.Contains(p.qfis, qfi) {
				p.qfis = append(p.qfis, qfi)
			}
		case ie.FTEID:
			fields, err := c.FTEID()
			if err != nil {
				return fmt.Errorf("F-TEID: %w", err)
			}
			p.hasFTEID = true
			p.teid = fields.TEID
			p.wantIPv4, p.wantIPv6 = fields.HasIPv4(), fields.HasIPv6()
			if fields.HasIPv4() && len(fields.IPv4Address) == net.IPv4len {
				v := fields.IPv4Address.To4()
				if v != nil && !net.IP(v).IsUnspecified() {
					p.fteidIPv4 = netip.AddrFrom4([4]byte(v))
				}
			}
			if fields.HasIPv6() && len(fields.IPv6Address) == net.IPv6len {
				v := fields.IPv6Address.To16()
				if v != nil && !net.IP(v).IsUnspecified() && !netip.AddrFrom16([16]byte(v)).Is4In6() {
					p.fteidIPv6 = netip.AddrFrom16([16]byte(v))
				}
			}
			// CH requests allocation. If CHID is present, every PDR carrying
			// that identifier shares this endpoint and its family set.
			p.hasChoose = fields.HasCh()
			if p.hasChoose && fields.HasChID() {
				p.hasCHID = true
				p.chid = fields.ChooseID
			}
		case ie.TGPPInterfaceType:
			// The Source Interface Type (Table 7.5.2.2-2): the interface the
			// packet arrives on. The Source Interface is the direction (Table
			// 8.2.2-1 NOTE 1), so an uplink arriving over N9 from an upstream
			// UPF -- an UL CL behind an I-UPF (TS 23.502 4.3.5.4 step 6) -- is
			// Access, and this is what puts its F-TEID on the N9 endpoint.
			v, err := c.TGPPInterfaceType()
			if err != nil {
				return fmt.Errorf("Source Interface Type: %w", err)
			}
			p.reference = interfaceTypeReference(v)
			p.sourceDataForwarding = dataForwardingInterface(v)
		case ie.UEIPAddress:
			if err := p.parseUEAddress(c); err != nil {
				return err
			}
		case ie.SDFFilter:
			fields, err := c.SDFFilter()
			if err != nil {
				return fmt.Errorf("SDF filter: %w", err)
			}
			if fields.HasTTC() || fields.HasSPI() || fields.HasFL() {
				// The ToS/Traffic Class, the SPI and the flow label are parts
				// of the filter the matchers carry no field for. Reading the
				// filter without them is a rule wider than the SMF asked.
				return fmt.Errorf("%w: the SDF filter carries a ToS/Traffic Class, SPI or flow label, which no matcher here constrains", errNotExpressible)
			}
			var filter sdfFilter
			switch {
			case fields.HasFD():
				if filter, err = parseFlowDescription(fields.FlowDescription); err != nil {
					return fmt.Errorf("SDF filter: %w", err)
				}
			case fields.HasBID():
				// A bidirectional SDF filter's later PDRs name the ID alone
				// (TS 29.244 5.2.1A.3); resolveSDFIDs fills the filter in once
				// the whole session is read.
				filter = sdfFilter{bare: true}
			default:
				return fmt.Errorf("%w: the SDF filter carries neither a flow description nor an SDF Filter ID", errNotExpressible)
			}
			if fields.HasBID() {
				filter.id, filter.hasID = fields.SDFFilterID, true
			}
			p.sdfs = append(p.sdfs, filter)
		case ie.ApplicationID, ie.TrafficEndpointID, ie.EthernetPacketFilter,
			ie.EthernetPDUSessionInformation, ie.FramedRoute, ie.FramedRouting,
			ie.FramedIPv6Route, ie.IPMulticastAddressingInfo:
			// A PDI match this UP does not implement. Dropping it would make
			// the rule match what the IE was there to exclude, so it is
			// refused; the IEs that merely inform (the PDI's other optional
			// parts) still pass.
			return fmt.Errorf("%w: the PDI carries IE type %d, which this UP does not match on", errNotExpressible, c.Type)
		}
	}
	if (p.chooseV4 || p.chooseV6) && p.instance == "" {
		return fmt.Errorf("%w: a PDI requesting UE IP allocation needs a Network Instance (8.2.62)", errMandatoryIE)
	}
	return nil
}

// networkInstanceName is the Network Instance IE's value (TS 29.244 8.2.4).
// The IE carries an OctetString, and an SMF may write the name in either of
// the clause's forms: its own bytes, or the DNS-label form where every label is
// a length octet followed by its bytes (open5gs writes its DNN APN-style, so
// "internet" arrives as 0x08 followed by the letters). Reading only the raw
// bytes would turn every session from such an SMF into a refusal naming an
// instance nobody configured, and the library's own heuristic would cut a plain
// name at whatever its first byte happens to be, so the label form is used only
// when its labels are exactly the payload: a plain name is read whole unless
// its bytes happen to parse as labels ("5gc" is a name -- its first byte would
// announce a 53-byte label and only two bytes follow -- so the parse fails and
// the bytes are taken as they are). A trailing zero octet is the root label,
// which some stacks write, and it is not part of the name.
func networkInstanceName(payload []byte) string {
	b := payload
	if n := len(b); n > 0 && b[n-1] == 0 {
		b = b[:n-1]
	}
	if name, ok := decodeDNSLabels(b); ok {
		return name
	}
	return string(b)
}

// decodeDNSLabels reads the length-prefixed labels of a DNS name and reports
// whether they are the given bytes exactly: a partial read is not a name, and
// this is what keeps the label form from being guessed at.
func decodeDNSLabels(b []byte) (string, bool) {
	var labels []string
	for i := 0; i < len(b); {
		n := int(b[i])
		if n == 0 || n > 63 || i+1+n > len(b) {
			return "", false
		}
		labels = append(labels, string(b[i+1:i+1+n]))
		i += 1 + n
	}
	if len(labels) == 0 {
		return "", false
	}
	return strings.Join(labels, "."), true
}

// parseBAR reads a Create BAR or an Update BAR (TS 29.244 7.5.2.6): the BAR ID
// and the two parameters this UP function can honour. The BAR is what a
// buffering FAR's packets live under, so a value that is not a duration and not
// a count is refused the way every other unplaceable value is -- the SMF is
// told the rule failed rather than getting buffering it did not ask for.
func parseBAR(i *ie.IE) (barReq, error) {
	children, err := i.CreateBAR()
	what := "Create BAR"
	if i.Type == ie.UpdateBARWithinSessionModificationRequest ||
		i.Type == ie.UpdateBARWithinSessionReportResponse {
		children, err = i.UpdateBAR()
		what = "Update BAR"
	}
	if err != nil {
		return barReq{}, fmt.Errorf("%s: %w", what, err)
	}
	b := barReq{}
	for _, c := range children {
		switch c.Type {
		case ie.BARID:
			if id, err := c.BARID(); err == nil {
				b.id, b.hasID = id, true
			}
		case ie.DLBufferingDuration:
			d, err := c.DLBufferingDuration()
			if err != nil {
				return barReq{}, fmt.Errorf("DL Buffering Duration: %w", err)
			}
			b.hasDuration = true
			switch {
			case d == 0:
				// The timer is stopped (8.2.29: unit and value both zero): no
				// duration is instructed, so this clears the session's override
				// instead of holding packets for zero seconds.
				b.deactivated = true
			case d == time.Duration(math.MaxInt64):
				b.infinite = true
			default:
				b.duration = d
			}
		case ie.DLBufferingSuggestedPacketCount:
			n, err := c.DLBufferingSuggestedPacketCount()
			if err != nil {
				return barReq{}, fmt.Errorf("DL Buffering Suggested Packet Count: %w", err)
			}
			b.hasCount, b.count = true, uint32(n)
		}
	}
	if !b.hasID {
		return barReq{}, errors.New("BAR without a BAR ID")
	}
	return b, nil
}

func parseFAR(i *ie.IE) (farReq, error) {
	children, err := grouped(i, ie.CreateFAR, ie.UpdateFAR)
	what := "Create FAR"
	if i.Type == ie.UpdateFAR {
		what = "Update FAR"
	}
	if err != nil {
		return farReq{}, fmt.Errorf("%s: %w", what, err)
	}
	f := farReq{}
	for _, c := range children {
		switch c.Type {
		case ie.FARID:
			if id, err := c.FARID(); err == nil {
				f.id, f.hasID = id, true
			}
		case ie.ApplyAction:
			flags, err := c.ApplyAction()
			if err != nil {
				return farReq{}, fmt.Errorf("Apply Action: %w", err)
			}
			f.hasApply = true
			if len(flags) > 0 {
				f.apply = flags[0]
			}
			if f.apply&applyDUPL != 0 {
				return farReq{}, fmt.Errorf(
					"%w: the Apply Action asks for DUPL, and this UP forwards to one action per packet",
					errNotExpressible)
			}
		case ie.ForwardingParameters:
			fwd, err := grouped(c, ie.ForwardingParameters, ie.ForwardingParameters)
			if err != nil {
				return farReq{}, fmt.Errorf("Forwarding Parameters: %w", err)
			}
			f.hasFwd = true
			if err := parseForwardingParameters(&f, fwd); err != nil {
				return farReq{}, err
			}
		case ie.BARID:
			// The FAR's BAR ID (8.2.55): what this FAR's buffered packets are
			// held under. resolve refuses a reference the session cannot
			// resolve, the way it refuses a PDR naming an unprovisioned URR.
			if id, err := c.BARID(); err == nil {
				f.hasBAR, f.barID = true, id
			}
		case ie.UpdateForwardingParameters:
			// An Update FAR carries the same fields in the update form (7.5.4.3
			// and 7.5.4.4): without this case the message's destination
			// interface and network instance would be read as absent, and a
			// merge that overwrote them with the zero values would move the
			// forward -- 0 is the access side.
			fwd, err := grouped(c, ie.UpdateForwardingParameters, ie.UpdateForwardingParameters)
			if err != nil {
				return farReq{}, fmt.Errorf("Update Forwarding Parameters: %w", err)
			}
			f.hasFwd = true
			if err := parseForwardingParameters(&f, fwd); err != nil {
				return farReq{}, err
			}
		}
	}
	if !f.hasID {
		return farReq{}, errors.New("FAR without a FAR ID")
	}
	return f, nil
}

// parseForwardingParameters reads the forwarding parameters of a Create FAR or
// an Update FAR: where the forward goes, the instance it goes by, the outer
// header creation of the tunnel it leaves through, and the Transport Level
// Marking the outer headers of that tunnel carry.
func parseForwardingParameters(f *farReq, fwd []*ie.IE) error {
	for _, fp := range fwd {
		switch fp.Type {
		case ie.DestinationInterface:
			if v, err := fp.DestinationInterface(); err == nil {
				f.destIfc, f.hasDestIfc = v, true
			}
		case ie.ForwardingPolicy:
			// The Forwarding Policy IE (TS 29.244 8.2.23, IE type 41, inside the
			// Forwarding Parameters): the identifier of the policy the service
			// fabric applies to this flow. It is mandatory for a forward
			// toward SGi-LAN/N6-LAN (Table 7.5.2.3-2) and may be present
			// otherwise; a graph carries no service-fabric classifier for it,
			// so what this UP does with it is hold it -- the presence is the
			// contract, and a message that omits it where it is mandatory is
			// refused (merge) rather than forwarded into a fabric that would
			// apply nothing.
			id, err := fp.ForwardingPolicyIdentifier()
			if err != nil {
				return fmt.Errorf("Forwarding Policy: %w", err)
			}
			f.policy, f.hasPolicy = id, true
		case ie.HeaderEnrichment, ie.RedirectInformation, ie.Proxying:
			// Header Enrichment (8.2.67), Redirect Information (8.2.20) and
			// Proxying (8.2.97) all instruct the UP to *write* something into
			// the subscriber's traffic -- an HTTP header, a redirect, a proxy
			// address. Nothing in this datapath reads or rewrites L7, so a
			// FAR carrying one is refused rather than forwarded as if it were
			// absent: the SMF would have no way to learn the instruction was
			// not applied.
			return fmt.Errorf(
				"%w: the Forwarding Parameters carry an IE this UP does not apply (type %d: Header Enrichment, Redirect Information or Proxying)",
				errNotExpressible, fp.Type)
		case ie.NetworkInstance:
			// The forward's own Network Instance (TS 29.244 8.2.4 inside the
			// Forwarding Parameters): the instance the traffic leaves by, which
			// is what N9's peer UPF is named with. A PDI's instance says where
			// the flow came from; this one says where it goes, and an SMF may
			// name either or both.
			f.instance, f.hasInstance = networkInstanceName(fp.Payload), true
		case ie.OuterHeaderCreation:
			fields, err := fp.OuterHeaderCreation()
			if err != nil {
				return fmt.Errorf("Outer Header Creation: %w", err)
			}
			// The peer is the IPv4 address when the IE carries one (the
			// description's 0x0100), else the IPv6 address (0x0200): the
			// tunnel's local endpoint is chosen by the peer's family
			// (tunnelEndpoint), so either family is carried as is.
			peer, ok := netip.AddrFromSlice(fields.IPv4Address)
			if !ok {
				peer, ok = netip.AddrFromSlice(fields.IPv6Address)
				if ok && peer.Is4In6() {
					return fmt.Errorf("Outer Header Creation names the IPv4-mapped IPv6 address %s", peer)
				}
			}
			if fields.TEID == 0 {
				if ok && peer.Unmap().IsUnspecified() {
					// A zero TEID with the unspecified address is no tunnel:
					// the SMF has not learned the gNB's yet (OMEC's pfcpsim
					// creates a dropping downlink FAR this way, and a
					// modification names the real one). It reads as a FAR
					// with no Outer Header Creation, which is what the
					// compile already carries as "no tunnel known" -- and
					// an Update FAR's placeholder leaves the tunnel it had.
					continue
				}
				return errors.New("Outer Header Creation without a TEID")
			}
			if !ok {
				return errors.New("Outer Header Creation without an IPv4 or IPv6 address")
			}
			f.hasOuter, f.teid, f.peer = true, fields.TEID, peer.Unmap()
		case ie.TransportLevelMarking:
			// The FAR's Transport Level Marking (8.2.12): the SMF asking this
			// FAR's outer headers to bear a ToS/Traffic Class of its choosing
			// rather than the inner packet's. The IE is the two octets as an
			// OctetString -- the DSCP in the first, the mask in the second --
			// which is the uint16 the library reads, and whose mask says which
			// bits of the inner packet's own class survive the marking.
			marking, err := fp.TransportLevelMarking()
			if err != nil {
				return fmt.Errorf("Transport Level Marking: %w", err)
			}
			f.hasMarking, f.marking = true, marking
		case ie.TGPPInterfaceType:
			// The Destination Interface Type (Table 7.5.2.3-2): a downlink
			// toward an upstream UPF is Destination Interface Access and
			// leaves over N9 (TS 23.502 4.3.5.7 NOTE 2).
			v, err := fp.TGPPInterfaceType()
			if err != nil {
				return fmt.Errorf("Destination Interface Type: %w", err)
			}
			f.reference = interfaceTypeReference(v)
			f.hasInterfaceType, f.destDataForwarding = true, dataForwardingInterface(v)
		}
	}
	return nil
}

// parseURR reads a Create URR or an Update URR (TS 29.244 7.5.2.4): what the
// rule measures, when it reports, and its thresholds and quota. Anything this UP
// does not implement is refused here -- see urrUnsupported for why a silently
// ignored URR field is not an option.
func parseURR(i *ie.IE) (urrReq, error) {
	children, err := grouped(i, ie.CreateURR, ie.UpdateURR)
	what := "Create URR"
	u := urrReq{create: true}
	if i.Type == ie.UpdateURR {
		what, u.create = "Update URR", false
	}
	if err != nil {
		return urrReq{}, fmt.Errorf("%s: %w", what, err)
	}
	for _, c := range children {
		if c.Type == ie.MeasurementInformation {
			// 8.2.68, octet 5: MBQE 0x01, INAM 0x02, RADI 0x04, ISTM 0x08,
			// MNOP 0x10. A report always carries the packet counts (MNOP) and
			// a duration that starts when the URR is created (ISTM), so those
			// ask for what is already done, and 0 asks for nothing. MBQE asks
			// to count before QoS enforcement, which no graph can: the
			// counter sits after the meter and the packet rate, so a
			// throttled flow's usage is the forwarded part (5.2.2.3.1: "the
			// UP function shall report the traffic usage after any QoS
			// enforcement"; docs/claims.md).
			// Real SMFs set it on every URR (free5GC does), so refusing it
			// refuses every real session.
			// INAM (a paused URR) and RADI (application detection) are not
			// built and are refused.
			if len(c.Payload) == 0 {
				return urrReq{}, fmt.Errorf("%w: the URR's Measurement Information is empty", errNotExpressible)
			}
			if c.Payload[0]&^(0x01|0x08|0x10) != 0 || len(c.Payload) > 1 && c.Payload[1] != 0 {
				return urrReq{}, fmt.Errorf("%w: the URR's Measurement Information %#x asks for INAM, RADI or a later flag, which this UP does not implement",
					errNotExpressible, c.Payload)
			}
			continue
		}
		if name, ok := urrUnsupported[c.Type]; ok {
			return urrReq{}, fmt.Errorf("%w: the URR names %s, and this UP does not implement it",
				errNotExpressible, name)
		}
		switch c.Type {
		case ie.URRID:
			if id, err := c.URRID(); err == nil {
				u.id, u.hasID = id, true
			}
		case ie.MeasurementMethod:
			flags, err := c.MeasurementMethod()
			if err != nil {
				return urrReq{}, fmt.Errorf("Measurement Method: %w", err)
			}
			if flags&methodEvent != 0 {
				// An event is preconfigured detection logic in the UPF
				// (5.2.2.2.1, note 7); this UP has none, and a report whose
				// event count never moves is worse than the refusal.
				return urrReq{}, fmt.Errorf("%w: the URR asks for event measurement, and this UP detects no events",
					errNotExpressible)
			}
			if flags&(methodVolume|methodDuration) == 0 {
				return urrReq{}, fmt.Errorf("%w: the Measurement Method names no measurement", errNotExpressible)
			}
			u.hasMethod = true
			u.volume = flags&methodVolume != 0
			u.duration = flags&methodDuration != 0
		case ie.ReportingTriggers:
			// The IE's own payload, not the library's ReportingTriggers():
			// that accessor wants two octets, while 8.2.19's octets 6 and 7 are
			// present only when the SMF sets a bit in them -- a periodic-only
			// URR is one octet, which the accessor reads as a malformed IE.
			flags := c.Payload
			if len(flags) == 0 {
				return urrReq{}, fmt.Errorf("%w: the Reporting Triggers IE is empty", errNotExpressible)
			}
			// 8.2.19: "At least one bit shall be set to 1", and the octets are
			// coded in order -- the first is octet 5, the next octet 6.
			any := false
			for n, octet := range flags {
				for bit := uint8(1); bit != 0; bit <<= 1 {
					if octet&bit == 0 {
						continue
					}
					any = true
					if n < len(triggersImplemented) && triggersImplemented[n]&bit != 0 {
						continue
					}
					name := triggerName(byte(5+n), bit)
					if name == "" {
						name = fmt.Sprintf("the spare bit %#x of octet %d", bit, 5+n)
					}
					return urrReq{}, fmt.Errorf(
						"%w: the URR asks for the %s reporting trigger, and this UP does not implement it",
						errNotExpressible, name)
				}
			}
			if !any {
				return urrReq{}, fmt.Errorf("%w: the Reporting Triggers IE names no trigger", errNotExpressible)
			}
			u.hasTriggers = true
			u.periodic = flags[0]&trigPeriodic != 0
			u.onVolumeTh = flags[0]&trigVolumeTh != 0
			u.onTimeTh = flags[0]&trigTimeTh != 0
			u.linkedReporting = flags[0]&trigLiusa != 0
			if len(flags) > 1 {
				u.onVolQuota = flags[1]&trigVolQuota != 0
				u.onTimeQuota = flags[1]&trigTimeQuota != 0
			}
			if len(flags) > 2 {
				u.onEndMarker = flags[2]&trigEndMarker != 0
			}
		case ie.MeasurementPeriod:
			v, err := c.MeasurementPeriod()
			if err != nil {
				return urrReq{}, fmt.Errorf("Measurement Period: %w", err)
			}
			u.hasPeriod = true
			u.period = v
		case ie.VolumeThreshold:
			fields, err := c.VolumeThreshold()
			if err != nil {
				return urrReq{}, fmt.Errorf("Volume Threshold: %w", err)
			}
			u.hasVolThreshold = true
			u.volThreshold = volumeLimit{
				hasTotal: fields.Flags&0x01 != 0, total: fields.TotalVolume,
				hasUL: fields.Flags&0x02 != 0, ul: fields.UplinkVolume,
				hasDL: fields.Flags&0x04 != 0, dl: fields.DownlinkVolume,
			}
		case ie.TimeThreshold:
			v, err := c.TimeThreshold()
			if err != nil {
				return urrReq{}, fmt.Errorf("Time Threshold: %w", err)
			}
			u.hasTimeTh, u.timeThreshold = true, v
		case ie.VolumeQuota:
			fields, err := c.VolumeQuota()
			if err != nil {
				return urrReq{}, fmt.Errorf("Volume Quota: %w", err)
			}
			u.hasVolQuota = true
			u.volQuota = volumeLimit{
				hasTotal: fields.Flags&0x01 != 0, total: fields.TotalVolume,
				hasUL: fields.Flags&0x02 != 0, ul: fields.UplinkVolume,
				hasDL: fields.Flags&0x04 != 0, dl: fields.DownlinkVolume,
			}
		case ie.TimeQuota:
			v, err := c.TimeQuota()
			if err != nil {
				return urrReq{}, fmt.Errorf("Time Quota: %w", err)
			}
			u.hasTimeQuota, u.timeQuota = true, v
		case ie.LinkedURRID:
			// The URR this one reports with (8.2.55). The IE may repeat: a URR
			// may link to more than one other. Whether the link names a URR the
			// session holds is checked once the whole message is folded in
			// (resolve), because the target may be created in the same message.
			id, err := c.LinkedURRID()
			if err != nil {
				return urrReq{}, fmt.Errorf("Linked URR ID: %w", err)
			}
			u.hasLinked = true
			u.linked = append(u.linked, id)
		}
	}
	if !u.hasID {
		return urrReq{}, errors.New("URR without a URR ID")
	}
	if u.create && (!u.hasMethod || !u.hasTriggers) {
		// Both are mandatory in a Create URR (7.5.2.4's table). Accepting a URR
		// with neither would leave a rule nobody can report from.
		return urrReq{}, fmt.Errorf("%w: a Create URR needs a Measurement Method and Reporting Triggers",
			errNotExpressible)
	}
	// A Measurement Period with no periodic trigger is accepted and never acted
	// on: 7.5.2.4 makes the period conditional on PERIO, and says nothing
	// against one without it (OMEC's pfcpsim sends a period on a volume-
	// threshold URR). The report only fires on u.periodic.
	return u, nil
}

func parseQER(i *ie.IE) (qerReq, error) {
	children, err := grouped(i, ie.CreateQER, ie.UpdateQER)
	what := "Create QER"
	if i.Type == ie.UpdateQER {
		what = "Update QER"
	}
	if err != nil {
		return qerReq{}, fmt.Errorf("%s: %w", what, err)
	}
	q := qerReq{gateUL: ie.GateStatusOpen, gateDL: ie.GateStatusOpen}
	// QER ID 0 is a value like any other (8.2.75 reserves none; OMEC's pfcpsim
	// numbers its session-level QER 0), so absence is tracked, not inferred
	// from a zero.
	seenID := false
	for _, c := range children {
		switch c.Type {
		case ie.QERID:
			if id, err := c.QERID(); err == nil {
				q.id, seenID = id, true
			}
		case ie.GateStatus:
			if ul, err := c.GateStatusUL(); err == nil {
				q.gateUL = ul
			}
			if dl, err := c.GateStatusDL(); err == nil {
				q.gateDL = dl
			}
		case ie.QFI:
			// The QER's QFI (TS 29.244 8.2.89): the QoS flow this QER
			// polices, and the one an encapsulated packet's PDU Session
			// Container names, in either direction. resolve carries it into
			// the tunnel record the PDR's FAR writes. QFI 0 is in the spec's
			// range (TS 38.415 5.5.3.3):
			// the record's qfi_present keeps it distinct from a QER with no
			// QFI IE, so the encap writes a container carrying 0.
			qfi, err := qfiIE(c, "the QER's")
			if err != nil {
				return qerReq{}, err
			}
			q.hasQFI, q.qfi = true, qfi
		case ie.MBR:
			payload, err := c.MBR()
			if err != nil || len(payload) < 10 {
				return qerReq{}, errors.New("MBR: malformed")
			}
			q.mbUL = uint40(payload[0:5])
			q.mbDL = uint40(payload[5:10])
			q.hasRate = true
		case ie.GBR:
			// 8.2.7: two octet-aligned five-octet fields, uplink then
			// downlink, in the same unit the MBR carries.
			payload, err := c.GBR()
			if err != nil || len(payload) < 10 {
				return qerReq{}, errors.New("GBR: malformed")
			}
			q.gbUL = uint40(payload[0:5])
			q.gbDL = uint40(payload[5:10])
			q.hasGBR = true
		case ie.AveragingWindow:
			// 8.2.115: the duration in milliseconds the rates are calculated
			// over. Zero is no window at all, and the meter's own burst stands.
			if v, err := c.AveragingWindow(); err == nil && v > 0 {
				q.window, q.hasWindow = time.Duration(v)*time.Millisecond, true
			}
		case ie.PacketRate:
			if err := parsePacketRate(c, &q); err != nil {
				return qerReq{}, err
			}
		case ie.PacketRateStatus:
			f, err := c.PacketRateStatus()
			if err != nil {
				return qerReq{}, fmt.Errorf("Packet Rate Status: %w", err)
			}
			q.hasSeed = true
			if f.HasUL() {
				q.seedUL = uint32(f.NumberOfRemainingUplinkPacketsAllowed)
			}
			if f.HasDL() {
				q.seedDL = uint32(f.NumberOfRemainingDownlinkPacketsAllowed)
			}
			if f.HasAPR() {
				if f.HasUL() {
					q.seedAddUL = uint32(f.NumberOfRemainingAdditionalUplinkPacketsAllowed)
				}
				if f.HasDL() {
					q.seedAddDL = uint32(f.NumberOfRemainingAdditionalDownlinkPacketsAllowed)
				}
			}
			if v := f.RateControlStatusValidityTime; !v.IsZero() {
				q.seedValidity = v.UnixNano()
			}
			if q.seedValidity == 0 &&
				(q.seedUL > 0 || q.seedDL > 0 || q.seedAddUL > 0 || q.seedAddDL > 0) {
				return qerReq{}, errors.New("Packet Rate Status: remaining counts without a validity time")
			}
		case ie.QERControlIndications:
			q.hasRCSR = true
			q.rcsr = c.HasRCSR()
		}
	}
	if !seenID {
		return qerReq{}, errors.New("QER without a QER ID")
	}
	return q, nil
}

// parsePacketRate reads 8.2.63's Packet Rate IE: the ULPR/DLPR/APRC flags and
// the octets each gates. go-pfcp's PacketRateFields parses the two primary
// rates only (its UnmarshalBinary stops after them), so the payload is read
// here to keep the additional rates 8.2.63 gives their own time units.
func parsePacketRate(i *ie.IE, q *qerReq) error {
	b := i.Payload
	if len(b) < 1 {
		return errors.New("Packet Rate: malformed")
	}
	flags := b[0]
	if flags&^0x07 != 0 {
		return errors.New("Packet Rate: spare flags set")
	}
	off := 1
	read := func(what string) (uint8, uint32, error) {
		if len(b) < off+3 {
			return 0, 0, fmt.Errorf("Packet Rate: %s is truncated", what)
		}
		unit := b[off]
		value := uint32(binary.BigEndian.Uint16(b[off+1 : off+3]))
		off += 3
		return unit, value, nil
	}
	if flags&0x01 != 0 {
		unit, value, err := read("the uplink rate")
		if err != nil {
			return err
		}
		q.pktULSet = true
		q.pktUL, q.pktUnitUL = value, packetRateUnit(unit)
	}
	if flags&0x02 != 0 {
		unit, value, err := read("the downlink rate")
		if err != nil {
			return err
		}
		q.pktDLSet = true
		q.pktDL, q.pktUnitDL = value, packetRateUnit(unit)
	}
	if flags&0x04 != 0 {
		q.pktAddSet = true
		if flags&0x01 != 0 {
			unit, value, err := read("the additional uplink rate")
			if err != nil {
				return err
			}
			q.pktAddUL, q.pktAddUnitUL = value, packetRateUnit(unit)
		}
		if flags&0x02 != 0 {
			unit, value, err := read("the additional downlink rate")
			if err != nil {
				return err
			}
			q.pktAddDL, q.pktAddUnitDL = value, packetRateUnit(unit)
		}
	}
	if flags == 0 {
		return errors.New("Packet Rate: no rate flag set")
	}
	q.hasPacketRate = true
	return nil
}

// packetRateUnit is Table 8.2.63.1's time unit in seconds. Codes above the
// four defined values are read as minute, as the table says.
func packetRateUnit(code uint8) uint32 {
	switch code & 0x07 {
	case 1:
		return 360 // 6 minutes
	case 2:
		return 3600
	case 3:
		return 86400
	case 4:
		return 604800
	default:
		return 60
	}
}

// meterChange is the resource for one policed direction: a two-rate
// three-colour meter whose peak is the QER's MBR (8.2.8, the ceiling) and
// whose committed rate is its GBR (8.2.7, the guarantee) -- the band between
// the two is yellow, which is what a QER with both rates means. A QER with no
// GBR, or a GBR not below the MBR, gets the flat meter this tree always wrote:
// committed rate = peak, so nothing is yellow and the ceiling is the only
// policy. The burst is the rate over the QER's Averaging Window (8.2.115) when
// the SMF named one, and a tenth of a second when it named none.
func meterChange(resource string, id uint32, committed, peak uint64, window time.Duration) bess.Change {
	if committed == 0 || committed > peak {
		committed = peak
	}
	burst := func(rate uint64) uint64 {
		if window > 0 {
			if b := rate * uint64(window/time.Millisecond) / 1000; b > 0 {
				return b
			}
			return 1
		}
		if b := rate / 10; b > 0 {
			return b
		}
		return 1
	}
	return bess.Change{
		Resource: resource,
		Key:      bess.Fields(IDKey{ID: id}),
		Value:    bess.Fields(MeterEntry{TrTCM: MeterProfile{CommittedRate: committed, CommittedBurst: burst(committed), PeakRate: peak, PeakBurst: burst(peak)}}),
	}
}

// packetRateChange is one direction's packet-rate quota. The seed's validity
// is Unix ns, 0 when the SMF named none; the epoch changes only with the
// profile or the seed, which is the module's cue to restart its windows, and
// the seed epoch only with a new Packet Rate Status, its cue to restart the
// seed.
func packetRateChange(resource string, id uint32, pol *qerPolicy, q *qer, down bool) bess.Change {
	e := PacketRateEntry{Epoch: q.rateEpoch, SeedEpoch: q.seedEpoch}
	if down {
		e.Allowed, e.PeriodSeconds = pol.pktDL, pol.pktUnitDL
		e.Additional, e.AdditionalPeriodSeconds = pol.pktAddDL, pol.pktAddUnitDL
		e.SeedRemaining, e.SeedRemainingAdditional = pol.seedDL, pol.seedAddDL
	} else {
		e.Allowed, e.PeriodSeconds = pol.pktUL, pol.pktUnitUL
		e.Additional, e.AdditionalPeriodSeconds = pol.pktAddUL, pol.pktAddUnitUL
		e.SeedRemaining, e.SeedRemainingAdditional = pol.seedUL, pol.seedAddUL
	}
	if pol.hasSeed && pol.seedValidity > 0 {
		e.SeedValidityUnixNS = uint64(pol.seedValidity)
	}
	return bess.Change{
		Resource: resource,
		Key:      bess.Fields(IDKey{ID: id}),
		Value:    bess.Fields(e),
	}
}

// uint40 reads the 5-octet, octet-aligned integer the MBR IE carries. Its unit
// is kb/s (TS 29.244 8.2.8); the meter's rates are bytes per second.
func uint40(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v * 1000 / 8
}

// ----------------------------------------------------------------------------

// sdfFilter is a parsed IPFilterRule: what the PDR's rule must match, and what
// it leaves to the PDI's own fields.
type sdfFilter struct {
	proto   uint8
	protoOK bool
	src     ipPrefix
	srcOK   bool
	dst     ipPrefix
	dstOK   bool
	// "assigned" is the session's UE address rather than a value the filter
	// carries, and a PDI's IEs are a set: the SDF filter may be read before the
	// UE IP address is known. So the word is kept, and the key builder -- which
	// runs once the whole session is read -- is where the address is filled in.
	srcAssigned bool
	dstAssigned bool
	// sportLo/sportHi and dportLo/dportHi are the SDF filter's port *ranges*,
	// inclusive, with sportOK/dportOK saying the filter named one at all
	// (TS 29.244 8.2.5's IPFilterRule carries "port" or "port-port"). The key
	// builder writes one port as a masked value and a range as a WildcardMatch
	// range (portMatch).
	sportLo, sportHi uint16
	sportOK          bool
	dportLo, dportHi uint16
	dportOK          bool

	// id and hasID are the SDF Filter ID of a bidirectional filter (TS 29.244
	// 5.2.1A.3, 8.2.5): one PDR carries the flow description and the ID, the
	// other PDRs of the flow name the ID alone. bare is such a reference, until
	// resolveSDFIDs has copied the definition into it; via marks the copy, so
	// that only a PDR's own flow description is a definition.
	id          uint32
	hasID       bool
	bare        bool
	via         bool
	protoFamily uint8 // a named ICMP or ICMPv6 protocol also constrains IP family
}

// resolveSDFIDs fills in the PDRs that name a bidirectional SDF filter by its
// ID alone (TS 29.244 5.2.1A.3: "the SDF Filter ID ... shall be provided in
// the PDI of the PDR(s) that use the same filter"). Open5GS provisions every
// bidirectional flow this way: the downlink PDR carries the flow description
// and the ID, the uplink PDR carries the ID. The copy is the filter as
// written; the PDR's own orientation (oriented) then reads it the way it
// reads any other. Every request's merge re-resolves the references, so a definition
// that changed in another PDR reaches the PDRs that use it (5.2.1A.3: the ID
// "shall be provided in the PDI of the PDR(s) that use the same filter"); a
// reference whose copy changed also leaves its previous form in stale, so the
// rule it no longer describes is erased with the rewrite.
func (c *Compiler) resolveSDFIDs(s *Session) error {
	defs := map[uint32]*sdfFilter{}
	for _, p := range pdrsInOrder(s) {
		for _, h := range c.st.ids(&p.sdfs) {
			f := c.st.sdfs.get(h)
			if !f.hasID || f.bare || f.via {
				continue
			}
			if d, ok := defs[f.id]; ok && *d != *f {
				return fmt.Errorf("%w: SDF Filter ID %d is defined by two different flow descriptions",
					errNotExpressible, f.id)
			}
			defs[f.id] = f
		}
	}
	for _, p := range pdrsInOrder(s) {
		var resolved []sdfFilter
		for i, h := range c.st.ids(&p.sdfs) {
			f := c.st.sdfs.get(h)
			// A reference is a bare filter or the copy a previous compile
			// resolved it to (via): the copy is re-resolved every compile, so
			// a definition that changed in another PDR reaches the PDRs that
			// use it (5.2.1A.3's "the PDR(s) that use the same filter").
			if !f.bare && !f.via {
				continue
			}
			d, ok := defs[f.id]
			if !ok {
				return fmt.Errorf("%w: PDR %d names SDF Filter ID %d, which no PDR of the session defines",
					errNotExpressible, p.id, f.id)
			}
			copied := *d
			copied.via = true
			if f.via && *f == copied {
				continue
			}
			if resolved == nil {
				// Resolved filters are immutable: the PDR gets a new list,
				// and snapshots and stale forms keep the one they name.
				if p.rules.n != 0 {
					if err := c.keepStale(s, *p); err != nil {
						return err
					}
				}
				resolved = make([]sdfFilter, 0, p.sdfs.len())
				for _, h := range c.st.ids(&p.sdfs) {
					resolved = append(resolved, *c.st.sdfs.get(h))
				}
				p.rules = idList{}
			}
			resolved[i] = copied
		}
		if resolved != nil {
			p.sdfs = c.st.ownSDFs(s, resolved)
		}
	}
	return nil
}

// oriented is one of the PDR's SDF filters, sdf, as the packets it selects
// carry it. The CP function provisions the PCF's Flow Description -- always
// the downlink form, "from the remote side to the UE" -- in the PDI of the
// uplink and the downlink PDR alike, and the UP function applies it as is for
// a CORE PDR and with the source and destination, address and port, swapped
// for an ACCESS one (TS 29.244 5.2.1A.2A: "shall swap the source and
// destination address/port in the Flow Description"). Open5GS's UPF does the
// same (lib/pfcp/handler.c, ogs_ipfw_rule_swap, for a PDR whose source
// interface is ACCESS).
func (p *pdr) oriented(sdf *sdfFilter) *sdfFilter {
	if sdf == nil || p.srcIfc != ie.SrcInterfaceAccess {
		return sdf
	}
	f := *sdf
	f.src, f.srcOK, f.srcAssigned = sdf.dst, sdf.dstOK, sdf.dstAssigned
	f.dst, f.dstOK, f.dstAssigned = sdf.src, sdf.srcOK, sdf.srcAssigned
	f.sportLo, f.sportHi, f.sportOK = sdf.dportLo, sdf.dportHi, sdf.dportOK
	f.dportLo, f.dportHi, f.dportOK = sdf.sportLo, sdf.sportHi, sdf.sportOK
	return &f
}

// parseFlowDescription reads the IPFilterRule form the SDF Filter IE carries
// (TS 29.244 8.2.5): "permit <dir> <proto> from <src> [<port>] to <dst>
// [<port>]". "assigned" is the PDI's UE address, "any" leaves the field
// unconstrained.
//
// A port the filter names is kept as a range here, whether it is one value or
// two: which shapes the deployment's table can carry is a question about the
// table, and the WildcardMatch key answers it where the key is built.
func parseFlowDescription(fd string) (sdfFilter, error) {
	var fieldBuf [12]string
	fields := fieldBuf[:0]
	for word := range strings.FieldsSeq(fd) {
		fields = append(fields, word)
	}
	if len(fields) < 4 {
		return sdfFilter{}, fmt.Errorf("flow description %q is too short", fd)
	}
	if fields[0] != "permit" {
		return sdfFilter{}, fmt.Errorf("flow description %q: only 'permit' rules can be a PDR", fd)
	}
	// permit [in|out] <proto> from <src> [port] to <dst> [port]
	i := 1
	if fields[i] == "in" || fields[i] == "out" {
		i++
	}
	if len(fields) < i+4 {
		return sdfFilter{}, fmt.Errorf("flow description %q is too short", fd)
	}

	var f sdfFilter
	switch strings.ToLower(fields[i]) {
	case "ip", "any":
		// nothing to constrain
	case "tcp":
		f.proto, f.protoOK = 6, true
	case "udp":
		f.proto, f.protoOK = 17, true
	case "icmp":
		f.proto, f.protoFamily, f.protoOK = 1, 4, true
	case "icmpv6", "ipv6-icmp":
		f.proto, f.protoFamily, f.protoOK = 58, 6, true
	default:
		n, err := strconv.ParseUint(fields[i], 10, 8)
		if err != nil {
			return sdfFilter{}, fmt.Errorf("flow description %q: unknown protocol %q", fd, fields[i])
		}
		f.proto, f.protoOK = uint8(n), true
	}
	i++
	if fields[i] != "from" {
		return sdfFilter{}, fmt.Errorf("flow description %q: expected 'from'", fd)
	}
	i++
	addr, assigned, next, err := parseFilterAddr(fields[i])
	if err != nil {
		return sdfFilter{}, fmt.Errorf("flow description %q: %w", fd, err)
	}
	f.src, f.srcOK, f.srcAssigned = prefixOf(addr), addr.IsValid(), assigned
	i += next
	if i < len(fields) && fields[i] != "to" {
		port, err := parseFilterPort(fields[i])
		if err != nil {
			return sdfFilter{}, fmt.Errorf("flow description %q: %w", fd, err)
		}
		f.sportLo, f.sportHi, f.sportOK = port.lo, port.hi, true
		i++
	}
	if i >= len(fields) || fields[i] != "to" {
		return sdfFilter{}, fmt.Errorf("flow description %q: expected 'to'", fd)
	}
	i++
	if i >= len(fields) {
		return sdfFilter{}, fmt.Errorf("flow description %q: no destination", fd)
	}
	addr, assigned, next, err = parseFilterAddr(fields[i])
	if err != nil {
		return sdfFilter{}, fmt.Errorf("flow description %q: %w", fd, err)
	}
	f.dst, f.dstOK, f.dstAssigned = prefixOf(addr), addr.IsValid(), assigned
	i += next
	if i < len(fields) {
		port, err := parseFilterPort(fields[i])
		if err != nil {
			return sdfFilter{}, fmt.Errorf("flow description %q: %w", fd, err)
		}
		f.dportLo, f.dportHi, f.dportOK = port.lo, port.hi, true
		i++
	}
	if i != len(fields) {
		return sdfFilter{}, fmt.Errorf("flow description %q: trailing %q", fd, strings.Join(fields[i:], " "))
	}
	return f, nil
}

// parseFilterAddr reads one address of a flow description: "any", "assigned",
// an address, or a prefix. It returns the prefix (invalid for "any", which
// leaves the field unconstrained, and for "assigned", which is the session's UE
// address and is filled in later), whether the word was "assigned", and how
// many words it consumed.
func parseFilterAddr(word string) (netip.Prefix, bool, int, error) {
	switch strings.ToLower(word) {
	case "any":
		return netip.Prefix{}, false, 1, nil
	case "assigned":
		return netip.Prefix{}, true, 1, nil
	}
	if strings.Contains(word, "/") {
		p, err := netip.ParsePrefix(word)
		if err != nil {
			return netip.Prefix{}, false, 0, fmt.Errorf("invalid address %q", word)
		}
		// A Flow Description is address/mask (TS 29.244 8.2.2, by way of TS
		// 29.212 5.4.2): host bits in the address are not a different filter,
		// they are bits the mask ignores. The rule the table gets carries the
		// network address and the mask (compile.go, pref).
		return p, false, 1, nil
	}
	a, err := netip.ParseAddr(word)
	if err != nil {
		return netip.Prefix{}, false, 0, fmt.Errorf("invalid address %q", word)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), false, 1, nil
}

// portRange is one port of a flow description: an inclusive range whose two
// ends are equal for the single-port form.
type portRange struct {
	lo, hi uint16
}

// parseFilterPort reads one port of a flow description: a number, or the
// inclusive range "low-high". The range is kept whole; the key builder
// decides its form (portMatch).
func parseFilterPort(word string) (portRange, error) {
	if lo, hi, ok := strings.Cut(word, "-"); ok {
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port %q", word)
		}
		b, err := strconv.ParseUint(hi, 10, 16)
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port %q", word)
		}
		if a > b {
			return portRange{}, fmt.Errorf("invalid port range %q: %d is above %d", word, a, b)
		}
		return portRange{lo: uint16(a), hi: uint16(b)}, nil
	}
	v, err := strconv.ParseUint(word, 10, 16)
	if err != nil {
		return portRange{}, fmt.Errorf("invalid port %q", word)
	}
	return portRange{lo: uint16(v), hi: uint16(v)}, nil
}

// -- answers ------------------------------------------------------------------

// The three answers below carry the SEID the *SMF* knows the session by in the
// message header, and ours only in the F-SEID IE the establishment answer
// returns (TS 29.244 7.2.2.4.2: the header's SEID is the one the receiving node
// allocated -- for a message to the CP function that is its own F-SEID, which
// it sent in the request's F-SEID IE). An SMF looks a session up by that value,
// so answering under our own F-SEID is an answer to a session it does not have.
func (c *Compiler) establishResponse(req *message.SessionEstablishmentRequest, cpSEID, local uint64,
	cause uint8, created []*ie.IE) message.Message {
	// The Node ID is mandatory in the response (TS 29.244 Table 7.5.3.1-1) and
	// the UP F-SEID carries this UP's address (8.2.37): an SMF that finds
	// either missing refuses the response, and the session it describes stays
	// programmed here with nobody to delete it.
	var ies []*ie.IE
	if c.cfg.NodeID != "" {
		ies = append(ies, ie.NewNodeIDHeuristic(c.cfg.NodeID))
	}
	ies = append(ies, ie.NewCause(cause))
	if cause == ie.CauseRequestAccepted {
		if c.cfg.N4Addr.Is4() {
			ies = append(ies, ie.NewFSEID(local, net.IP(c.cfg.N4Addr.AsSlice()), nil))
		} else {
			ies = append(ies, ie.NewFSEID(local, nil, nil))
		}
		ies = append(ies, created...)
	}
	return message.NewSessionEstablishmentResponse(0, 0, cpSEID, req.Sequence(), 0, ies...)
}

// modifyResponse answers a modification; cpSEID is the session's CP F-SEID, or
// the SEID the request itself carried when there is no session any more (a
// Session Context Not Found has nowhere else to read it from).
func modifyResponse(req *message.SessionModificationRequest, cpSEID uint64,
	cause uint8, created []*ie.IE, usage ...*ie.IE) message.Message {
	ies := []*ie.IE{ie.NewCause(cause)}
	if cause == ie.CauseRequestAccepted {
		ies = append(ies, created...)
		ies = append(ies, usage...)
	}
	return message.NewSessionModificationResponse(0, 0, cpSEID, req.Sequence(), 0, ies...)
}

// deleteResponse answers a deletion, with the same rule for its SEID.
//
// The Usage Reports are the session's last window, one per URR (TS 29.244
// 7.5.7.2): an answer that refuses the deletion carries none.
func deleteResponse(req *message.SessionDeletionRequest, cpSEID uint64, cause uint8, usage ...*ie.IE) message.Message {
	ies := make([]*ie.IE, 0, 1+len(usage))
	ies = append(ies, ie.NewCause(cause))
	ies = append(ies, usage...)
	return message.NewSessionDeletionResponse(0, 0, cpSEID, req.Sequence(), 0, ies...)
}

// parseCause maps a request-reading failure to the cause the SMF sees: a
// well-formed rule the dataplane cannot carry is a rule failure (what a
// retransmission of it would hit again), while an unreadable message is a
// rejection.
func parseCause(err error) uint8 {
	if errors.Is(err, errMandatoryIE) {
		return ie.CauseMandatoryIEMissing
	}
	if errors.Is(err, errNotExpressible) {
		return ie.CauseRuleCreationModificationFailure
	}
	return ie.CauseRequestRejected
}

// compileCause maps a compile failure to the cause the SMF sees. A rule the
// mask cannot express is a rule failure; a resource the UPF has none of is
// cause 75 ("no resources available"), which is what an SMF retries or
// reconciles against.
func compileCause(err error) uint8 {
	if errors.Is(err, errMandatoryIE) {
		return ie.CauseMandatoryIEMissing
	}
	if errors.Is(err, errSessionGone) {
		return ie.CauseSessionContextNotFound
	}
	if errors.Is(err, errNoResources) {
		return ie.CauseNoResourcesAvailable
	}
	return ie.CauseRuleCreationModificationFailure
}

// causeOf maps a refusal or an unanswered dataplane transaction to the
// existing PFCP causes. Rejection does not itself establish that no write
// took place; the caller must resolve an unanswered transaction separately.
func causeOf(err error) uint8 {
	var invalid *bess.InvalidRequestError
	var busy *bess.BusyError
	switch {
	case errors.As(err, &invalid) && invalid.Code == codes.ResourceExhausted,
		errors.Is(err, errNoResources):
		// The daemon refused for lack of memory or capacity (BESS D-198): a
		// definite refusal, nothing was applied, and TS 29.244 has a cause
		// for it.
		return ie.CauseNoResourcesAvailable
	case errors.As(err, &busy):
		return ie.CauseRequestRejected // known no-apply, but still retryable
	case definiteRefusal(err):
		return ie.CauseRuleCreationModificationFailure
	default:
		// A conflict, a daemon restart or an unanswered request cannot be
		// acknowledged as an applied session change.
		return ie.CauseRequestRejected
	}
}

// definiteRefusal reports whether the SDK's error says the daemon refused the
// transaction outright, or the session-major fold refused it before it was
// sent (errNotExpressible, errNoResources: sessionmajor.go). The alternative
// is an outcome that is unknown (no answer, a transport error): the
// transaction may have committed, so a caller must not treat the session's
// ids or records as its own to undo.
func definiteRefusal(err error) bool {
	var invalid *bess.InvalidRequestError
	var rejected *bess.RejectedError
	var busy *bess.BusyError
	return errors.As(err, &invalid) || errors.As(err, &rejected) || errors.As(err, &busy) ||
		errors.Is(err, errNotExpressible) || errors.Is(err, errNoResources)
}

// createdFTEID is the F-TEID of a Created PDR: our own TEID and the N3
// address, with the flags telling the SMF which address family the field
// carries (an F-TEID's IPv4 flag is bit 1; the zero flags of a field built by
// hand would drop the address).
func createdFTEID(teid uint32, addr netip.Addr) *ie.IE {
	var ipv4, ipv6 net.IP
	if addr.Is4() {
		v := addr.As4()
		ipv4 = v[:]
	} else if addr.Is6() {
		v := addr.As16()
		ipv6 = v[:]
	}
	fields := ie.NewFTEIDFields(0, teid, ipv4, ipv6, 0)
	if ipv4 != nil {
		fields.SetIPv4Flag()
	}
	if ipv6 != nil {
		fields.SetIPv6Flag()
	}
	return ie.NewFTEID(fields.Flags, teid, ipv4, ipv6, 0)
}
func (c *Compiler) createdFTEID(p *pdr) *ie.IE {
	var ipv4, ipv6 net.IP
	for _, endpoint := range c.cfg.FTEIDEndpoints {
		if endpoint.ID != p.endpointID {
			continue
		}
		if p.wantIPv4 && endpoint.IPv4.Is4() {
			v := endpoint.IPv4.As4()
			ipv4 = v[:]
		}
		if p.wantIPv6 && endpoint.IPv6.Is6() {
			v := endpoint.IPv6.As16()
			ipv6 = v[:]
		}
	}
	if ipv4 == nil && ipv6 == nil {
		return createdFTEID(p.teid, c.fteidAddr(p))
	}
	fields := ie.NewFTEIDFields(0, p.teid, ipv4, ipv6, 0)
	if ipv4 != nil {
		fields.SetIPv4Flag()
	}
	if ipv6 != nil {
		fields.SetIPv6Flag()
	}
	return ie.NewFTEID(fields.Flags, p.teid, ipv4, ipv6, 0)
}
