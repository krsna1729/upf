// SPDX-License-Identifier: BSD-3-Clause

// Package session compiles PFCP sessions into BESS state (docs/design.md):
// changed dataplane state becomes one atomic control_v2 transaction, and the
// packet path never chases a control-plane relation.
//
// The compiler resolves a PDR's relations once, at programming time:
//
//	PDR     -> one graph rule; one lookup writes its ActionId, meter IDs, and
//	           next-hop/domain result fields into packet metadata
//	FAR     -> a next hop (forwarding) or a drop; a downlink forward also has
//	           a tunnel record keyed by the same ActionId
//	QER     -> a meter record per QER, named by meter IDs in the PDR result
//	F-TEID  -> one admission key per configured local address family:
//	           endpoint ID, address family/address and TEID
//
// State here is a cache of what the SMF asked for, not a source of truth --
// and only for as long as the process lives, unless the run was given a
// checkpoint (journal.go): the journal holds the applied session messages and
// the Recovery Time Stamp, so a restart that restores it advertises that stamp
// and keeps the sessions the SMF believes in (docs/design.md's restart wall).
package session

import (
	"container/list"
	"context"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/steer"
)

// Applier writes a session's changes to the dataplane, all or nothing.
// *bess.Client implements it; a test substitutes a recorder.
type Applier interface {
	Apply(ctx context.Context, changes ...bess.Change) error
}

// recoverableApplier can distinguish the original receipt from a fresh write.
// Test or alternate appliers without receipts still retain unresolved claims.
type recoverableApplier interface {
	ApplyRecoverable(context.Context, ...bess.Change) error
	RecoverApply(context.Context, error) (bool, error)
}

func (c *Compiler) applyRecoverable(ctx context.Context, changes []bess.Change) error {
	if ap, ok := c.ap.(recoverableApplier); ok {
		return ap.ApplyRecoverable(ctx, changes...)
	}
	return c.ap.Apply(ctx, changes...)
}

func (c *Compiler) recoverApply(ctx context.Context, applyErr error) (bool, error) {
	if ap, ok := c.ap.(recoverableApplier); ok {
		return ap.RecoverApply(ctx, applyErr)
	}
	return false, nil
}

// pendingEstablishment owns the entire model but is not a PFCP session yet.
// The compiler mutex protects the index; the session write lock protects
// recovery and the switch from awaiting establishment to awaiting erasure.
type pendingEstablishment struct {
	session  *Session
	request  []byte
	err      error // the outstanding establishment or erase
	queue    *list.Element
	sequence uint32
	rejected [4]uint32 // additional rejected exchanges eligible for retransmission
	nRejects int
	retiring bool // only cleanup can settle this candidate now
	applied  bool // the establishment landed; cleanup must erase it
	erased   bool // resource erase is confirmed; buffered drops may still be pending
	settled  bool // a caller may still hold a pointer after removal from the index
}

// CounterReader is the half of a dataplane a URR's measurement needs: the
// counting module's own reading of the rules named, by ActionId (report.go).
// It is a capability of its own rather than another method of Applier because a
// dataplane without counters (a graph that charges nothing, or a stand-in in a
// test) is a plain fact about that graph, and only a session that has a URR
// ever asks. counters is where the target says the table is read
// (Target.Counts): a module, or "<module>/<table>".
type CounterReader interface {
	// AppendRuleCounts appends the reading to dst and returns it (dst as it
	// was on an error), so a reader every tick reuses one slice.
	AppendRuleCounts(ctx context.Context, dst []bess.RuleCount, counters string,
		actionIDs ...uint32) ([]bess.RuleCount, error)
	// AppendRuleChanges returns replayable traffic notifications. The caller
	// acknowledges only after all pages have entered its pending work set.
	AppendRuleChanges(ctx context.Context, dst []uint32, counters string,
		acknowledge, sequence, after uint64) (bess.RuleChangePage, error)
}

// WindowReader is CounterReader without opening the next window: the same
// reading, leaving each rule's first-packet stamp where it is (report.go). The
// Downlink Data Report path needs it -- a report the SMF never took has to be
// offered again, and a reading that cleared the stamp would read the next tick
// as "nothing arrived" -- and a dataplane that cannot do it falls back to the
// ordinary reading, which loses at most the retry of one report.
type WindowReader interface {
	PeekRuleCounts(ctx context.Context, counters string, actionIDs ...uint32) ([]bess.RuleCount, error)
}

// PacketRateReader is the dataplane's packet-rate quota reading: the remaining
// primary and additional counts, the validity time, and what each window has
// charged so far, for the quotas the ids name in one PacketRate module. It is
// a capability of its own for the same reason CounterReader is -- a graph with
// no PacketRate module never asks, and only a Query Packet Rate Status or a
// release that asked for the status (RCSR) does.
type PacketRateReader interface {
	PacketRateStatuses(ctx context.Context, module string, ids ...uint32) ([]bess.PacketRateStatus, error)
}

// ErrorReader is the GTP-U responder's Error Indication log as a dataplane
// capability: the indications the peer sent this UPF since the previous drain,
// by the TEID each named, each returned once (TS 29.244 5.10), and the running
// count lost to full rings. It is a capability of its own for the same reason
// the counter reader is -- a graph whose responder does not track them never
// asks, and one whose responder is a different module from its counters still
// answers. A drain consumes what it returns, so only the report loop calls it.
type ErrorReader interface {
	DrainErrors(ctx context.Context, module string) ([]uint32, uint64, error)
}

// EndMarkerReader is the GTP-U responder's End Marker log as a dataplane
// capability: the End Markers that arrived since the previous drain, each
// returned once, by the endpoint and local TEID it came in on (TS 29.281
// 7.3.2). A drain consumes what it returns, so only the report loop calls it.
type EndMarkerReader interface {
	DrainEndMarkers(ctx context.Context, module string) ([]bess.EndMarker, uint64, error)
}

// StoreCommands is the dataplane as a command sender for the packet store: the
// release and drop of what one flow holds (TS 29.244 5.2.4.1). It is a
// capability of its own for the same reason CounterReader is -- a graph with no
// store never asks -- and the commands carry the flow id, never configuration:
// the numbers the SMF sent are resource values (8.2.29, 8.2.30).
type StoreCommands interface {
	ReleaseFlow(ctx context.Context, module string, id uint32) error
	DropFlow(ctx context.Context, module string, id uint32) error
	// ClearStore waits for the owner to discard held and queued-for-release
	// packets. The restart sweep must finish this before IDs can be reused.
	ClearStore(ctx context.Context, module string) error
}

// Field is one entry of the PDR table's key, in the order the deployed graph
// declared it. The compiler sets a mask per field: a rule matches what its PDI
// names and masks the rest out, so one table holds every PDR shape.
type Field uint8

const (
	SrcIP Field = iota
	DstIP
	Proto
	SrcPort
	DstPort
	// RouteDomain is not in the packet: it is the metadata attribute the
	// deployment's interface writes for the interface a packet arrived on
	// (BESS's `route_domain`). It is what keeps two network instances'
	// overlapping prefixes apart -- the same filter in two instances is two
	// rules, because their domains differ (internal/routing).
	RouteDomain
	// FTEIDContext is the metadata attribute GtpuDecap writes from the exact
	// F-TEID admission entry a G-PDU matched (`fteid_context`): a compiler
	// allocated id standing for one session's (endpoint, TEID) in one
	// direction. The admission lookup already compared endpoint, family, local
	// address and TEID, so the PDR key needs only this 4-byte id; a TEID
	// repeated on another endpoint or by another session has a different one.
	FTEIDContext
	QFI
	// Normalized packet fields. The four address halves plus two ports,
	// FlowKey and the DL domain fit WildcardMatch's 8-field, 8-byte ABI.
	SrcIPHi
	SrcIPLo
	DstIPHi
	DstIPLo
	FlowKey
)

// width is the field's width in bytes, as the packet carries it.
func (f Field) width() int {
	switch f {
	case SrcIP, DstIP:
		return 4
	case SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, FlowKey:
		return 8
	case Proto, QFI:
		return 1
	case SrcPort, DstPort:
		return 2
	case RouteDomain, FTEIDContext:
		return 4
	default:
		return 0
	}
}

// String is the field's name as the graph's manifest spells the offset.
func (f Field) String() string {
	switch f {
	case SrcIP:
		return "source address"
	case DstIP:
		return "destination address"
	case Proto:
		return "protocol"
	case SrcPort:
		return "source port"
	case DstPort:
		return "destination port"
	case RouteDomain:
		return "route domain"
	case FTEIDContext:
		return "F-TEID context"
	case QFI:
		return "QFI"
	case SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, FlowKey:
		return f.FlagName()
	default:
		return "field " + strconv.Itoa(int(f))
	}
}

// FlagName is the field as module flags spell it.
func (f Field) FlagName() string {
	switch f {
	case SrcIP:
		return "src"
	case DstIP:
		return "dst"
	case Proto:
		return "proto"
	case SrcPort:
		return "sport"
	case DstPort:
		return "dport"
	case RouteDomain:
		return "domain"
	case FTEIDContext:
		return "fteid"
	case QFI:
		return "qfi"
	case SrcIPHi:
		return "src-hi"
	case SrcIPLo:
		return "src-lo"
	case DstIPHi:
		return "dst-hi"
	case DstIPLo:
		return "dst-lo"
	case FlowKey:
		return "flow"
	default:
		return "field" + strconv.Itoa(int(f))
	}
}

// Direction is one half of the deployed graph: where a PDR of this direction
// sends its matches, and what a forward means there.

// Direction is one half of the deployed graph: where a PDR of this direction
// sends its matches, and what a forward means there.
//
// RouteMode is how the deployment's Router decides where a forward leaves.
type RouteMode uint8

const (
	// RouteByHop is the policy mode: a FAR's egress is resolved when the
	// session is installed to the next-hop id its action names, and the Router
	// resolves that id -- one gate per egress, whatever the destination.
	RouteByHop RouteMode = iota

	// RouteByDestination is the routed mode: the action names no next hop (0),
	// and the Router looks the packet's own IP destination up in the route
	// domain it carries. The deployment's routes are the decisions, so one
	// egress can reach many destinations (a transit N6, an N9 peer by address,
	// ECMP, per-packet ULCL branching).
	RouteByDestination
)

// ParseRouteMode reads -route-mode: "hop" (the default) or "destination".
func ParseRouteMode(s string) (RouteMode, error) {
	switch s {
	case "hop":
		return RouteByHop, nil
	case "destination":
		return RouteByDestination, nil
	}
	return 0, fmt.Errorf("route mode %q is hop or destination", s)
}

// The two directions are two chains of modules, because a BESS module has one
// output gate per path: the uplink's Meter feeds the Router that leaves toward
// N6, the downlink's feeds the GtpuEncap that leaves toward N3. The PDR table
// is shared; the rule's own gate picks the chain (docs/design.md).
type Direction struct {
	// PDRTable is the `WildcardMatch` module holding this direction's rules
	// (`pdr_ul` or `pdr_dl`). Its `result_fields` define the PDR result; a hit
	// writes ActionId, meter IDs, next hop and route domain directly to metadata.
	// The output chain is direction-specific.
	PDRTable string
	// PDRFields is that table's key, in the graph's order.
	PDRFields []Field
	// Meters is the Meter module its QER meters live in. The module is
	// built with `levels: 2`: the classifier's result writes the PDR's own
	// rate-bearing QER first and the session's shared one second, so a packet
	// the flow's bucket drops is not charged to the session's.
	Meters string
	// PacketRates is the PacketRate module its QERs' packet-rate quotas live
	// in ("pr_ul", "pr_dl"; empty for a deployment without one, which refuses
	// a Session Modification whose QER names a Packet Rate). One entry per
	// policed direction, keyed by the id the QER holds; the PDR result names
	// it, so the chain reads one id for the rule.
	PacketRates string
	// NextHop is the Router next hop a forward leaves by, for either
	// direction: the uplink's is the N6 route, the downlink's the N3 one. The
	// classifier's result writes it into the packet's `next_hop_id` attribute,
	// and the Router downstream reads it; an id the Router does not know is a
	// drop.
	NextHop uint32
	// Tunnels is the GtpuEncap module whose per-session records the direction
	// writes: the downlink's GTP-U tunnel toward the gNB, and an uplink forward
	// that adds an outer header of its own (indirect data forwarding, or the
	// uplink of an N9 tunnel). One deployment usually has one encap module and
	// names it in both directions -- the action ids are the session's, so one
	// module holds both directions' records. A direction with no module refuses
	// such a forward rather than compiling a rule the encap would drop.
	Tunnels string
	// Counters is the UrrCount module this direction's per-rule counters live
	// in ("cnt_ul", "cnt_dl"; empty for a graph with no usage reporting). A
	// session's PDRs that a URR measures get one entry there, keyed by the
	// ActionId the rule names, and the module counts what the chain forwards.
	Counters string
	// ResultOwnerAttr names the PDR result field that carries the session's
	// owner RETA index to UpfOwnerDispatch. Empty means the graph has no
	// datapath owner field; the result keeps its base width.
	ResultOwnerAttr string
}

// FTEIDEndpoint is a configured local GTP-U endpoint. Slice order is the
// deterministic CHOOSE preference order.
type FTEIDEndpoint struct {
	ID                   uint32
	ReferencePoint       string
	TransportRouteDomain uint32
	SourceInterface      uint8
	Instance             string
	IPv4                 netip.Addr
	IPv6                 netip.Addr
}

// FTEIDKey is the exact GTP-U admission identity.
type FTEIDKey struct {
	EndpointID    uint32 `json:"endpoint_id"`
	AddressFamily uint32 `json:"address_family"`
	LocalAddress  []byte `json:"local_address"`
	TEID          uint32 `json:"teid"`
}

// Direction: where a PDR of this direction sends its matches, and what a
// forward means there.
// Config is the deployed graph's shape and the constants a session's resources
// point at.
type Config struct {
	// GTPUDecap is the GtpuDecap module owning the /fteids resource.
	GTPUDecap string

	// GTPUErrors is the GTP-U responder module whose error table the report
	// loop reads; it is reached from GtpuDecap's unknown/control gate.
	// Empty means the graph's responder does not track them and the SMF is
	// told of no tunnel loss; a session whose FAR sends with a TEID the peer
	// reported is reported as an Error Indication Report (TS 29.244 5.10).
	GTPUErrors string

	// GTPUEndMarkers is the GTP-U responder module whose End Marker log the
	// report loop drains (track_end_markers). A URR that asks for REEMR
	// (TS 29.244 8.2.19) is refused when it is empty: the End Marker it asks
	// to hear about would never be seen. With it set, an End Marker on a PDR's
	// local F-TEID is reported as a Usage Report with the EMRRE trigger
	// (8.2.41) for every REEMR URR the PDR names.
	GTPUEndMarkers string

	// RouteMode is how the graph's Router decides a forward's egress. It must
	// agree with the Router module's own `mode` argument: a graph in
	// ROUTE_MODE_DESTINATION ignores the next hop an action names, and a graph
	// in the default mode drops a packet whose action names 0.
	RouteMode RouteMode

	// Up and Down are the two chains.
	Up, Down Direction

	// Instances is the deployment's network instances (internal/routing): the
	// names a PDI's Network Instance (TS 29.244 8.2.4) may use, the route
	// domain each is classified in, the addresses each serves, and the next
	// hop a forward out of it takes. Nil is the one-instance deployment: no
	// PDI's instance is resolved, every rule is domain 0, and each direction's
	// next hop is the deployment's own (the -n6-next-hop and -n3-next-hop
	// flags), which is what the rows in docs/claims.md describe until a
	// deployment configures more than one.
	Instances *routing.Domains

	// Atsss is the AtsssSteer module a MAR-steered PDR's packets go through
	// (its "<module>/policies" and "<module>/health" resources). Empty means
	// this deployment does not steer, and a MAR PDR is refused rather than
	// compiled into a rule that would drop.
	Atsss string

	// AccessNextHop is the Router next hop a forward whose FAR names
	// Destination Interface Access (TS 29.244 8.2.24, value 0) leaves by,
	// whichever direction the PDR is on: the encap on a downlink forward, and
	// the indirect-forwarding tunnel an uplink forward leaves through (8.2.2
	// NOTE 2). 0 leaves every such forward to the downlink direction's own
	// Down.NextHop, which is what a deployment without uplink forwarding wants.
	AccessNextHop uint32

	// NodeID is this UP function's Node ID as the association advertised it
	// (IP address or FQDN), and N4Addr its N4 IPv4 address: the Session
	// Establishment Response names the one and the UP F-SEID carries the other.
	NodeID string
	N4Addr netip.Addr

	// FTEIDEndpoints are ordered; that order resolves CHOOSE requests and
	// selects the configured local endpoint for each routed GTP-U reference
	// point. TransportRouteDomain is independent of the inner route_domain.
	FTEIDEndpoints []FTEIDEndpoint

	// EndMarker is the base graph unix_port path. A marker uses the old
	// tunnel's transport route domain as a suffix: <path>.<domain>.
	EndMarker string

	// Buffering is the graph's buffering branch (TS 29.244 7.5.2.6, 5.2.4):
	// where the packets of a FAR whose Apply Action is BUFF and not FORW are
	// held. Nil means the deployment buffers nothing -- such a FAR's rule drops,
	// which is what docs/claims.md records for a graph without a store.
	Buffering *Buffering

	// MaxActions, MaxMeters and MaxTEIDs bound the id spaces: the dataplane's
	// tables are sized at construction.
	MaxActions uint32
	MaxMeters  uint32
	MaxTEIDs   uint32
	// MaxPolicies bounds the ATSSS steering policy id space. Zero uses
	// MaxActions.
	MaxPolicies uint32

	// NativePacketRateCapacity enables the appliance's shared directional ID
	// space. Zero means the native appliance has no packet-rate resource.
	NativePacketRateCapacity uint32

	// MaxPDRs bounds the PDRs one session may hold (UG-R10). A drop PDR takes
	// no action id, so the action space does not bound it; a peer could
	// otherwise make each session's compile and snapshot copy linear in a
	// number it chooses. Zero uses 64. A session already over the cap (one
	// restored from a checkpoint written before the cap) may change as long as
	// the change does not grow it.
	MaxPDRs uint32

	// MaxRecords bounds the FARs, QERs, URRs, BARs and MARs one session may
	// hold, each kind on its own (UG-R10): the SMF chooses every one of those
	// counts, and the merge adds a record slot, a store blob and a copied
	// snapshot entry for each. A removed QER sits in the session's removed
	// list until the transaction that erases its meter lands, so the QER cap
	// bounds that list too. Zero leaves those kinds uncapped; upfd's
	// -max-records defaults to 64. As with the PDRs, a session already over a
	// cap may change as long as the change does not grow that kind.
	MaxRecords uint32

	// MaxSessions bounds established sessions plus in-flight or uncertain
	// establishments. Zero uses Sessions.MaxSessions for session-major,
	// otherwise MaxActions, falling back to 65536 when neither is set.
	MaxSessions uint32

	// IDReuseDelay is how long a released id waits before the pool may hand it
	// out again. A transaction that removes a record leaves its slot retiring
	// for a grace period (core/dataplane/slot_table.h), and creating a record
	// at an id that is still retiring is refused -- so a session established
	// right after another one was deleted must not be given its ids back. The
	// engine's retirement is asynchronous, so this is a generous margin rather
	// than a synchronisation; the pool hands out fresh ids while it has them.
	IDReuseDelay time.Duration

	// Appliance is the one module that runs the whole user plane
	// (UpfAppliance or UpfSessionAppliance): its resources belong to that
	// module (target.go); the module fields above say which roles this
	// deployment uses. Empty is the module graph, whose tables are
	// "<module>/<table>" of the modules those fields name.
	Appliance string

	// Sessions describes the layout bound from UpfSessionAppliance, with
	// Appliance naming the module. Each session is one "<module>/sessions"
	// entry (sessionmajor.go). Nil is the masked appliance layout or the graph.
	Sessions *SessionLayout

	// Steer enables the RETA-index allocator: identifiers this UPF allocates
	// (CH F-TEID, CHV4/CHV6 UE addresses) are chosen so their N3/N6 RSS hash
	// reaches the owner index, and sessions are counted per steering tier,
	// index and (when configured) worker. Nil leaves allocation and
	// identifiers as they were. The hash and offsets are the deployment's
	// per-port NIC configuration (internal/steer).
	Steer *Steer

	// Admit, when set, is asked before a new session is established: false
	// refuses it with cause 75 before model state or resource ids are reserved.
	// A repeated establishment and a checkpoint replay are not new
	// sessions and are not asked. Modifications and deletions never are: a
	// deletion is how the SMF gives memory back. upfd's is its heap check
	// (cmd/upfd/admission.go).
	Admit func() bool

	// TransportPaths receives each committed membership delta under the
	// compiler lock. It must not block on I/O or retain the borrowed slices.
	TransportPaths func(removed, added []TransportPath)
}

// downlink is whether this PDR's packets travel toward the UE. Source
// Interface identifies the logical ingress side; it does not select a
// direction for every procedure. merge derives this from the PDI's UE-address
// side when present, then from an "assigned" SDF side, with the ordinary
// Source Interface behavior as the fallback.
func (p *pdr) downlink() bool { return p.down }

// direction is the PDR's packet direction, not its Source Interface.
func (c *Compiler) direction(p *pdr) Direction {
	if p.downlink() {
		return c.cfg.Down
	}
	return c.cfg.Up
}

func (c Config) withDefaults() Config {
	if c.MaxActions == 0 {
		c.MaxActions = 1 << 16
	}
	if c.MaxPolicies == 0 {
		c.MaxPolicies = c.MaxActions
	}
	if c.MaxMeters == 0 {
		c.MaxMeters = 1 << 16
	}
	if c.MaxTEIDs == 0 {
		c.MaxTEIDs = 1 << 16
	}
	if c.MaxPDRs == 0 {
		c.MaxPDRs = 64
	}
	if c.IDReuseDelay == 0 {
		// A second is orders of magnitude more than the cascade of grace
		// periods a removal needs; it costs nothing while the pool has fresh
		// ids to hand out.
		c.IDReuseDelay = time.Second
	}
	if c.Appliance != "" {
		// Both appliance layouts have a fixed key ABI.
		c.Up.PDRFields = normalizedFields(false)
		c.Down.PDRFields = normalizedFields(true)
	}
	if len(c.Up.PDRFields) == 0 {
		c.Up.PDRFields = []Field{SrcIP, DstIP, Proto, SrcPort, DstPort,
			FTEIDContext, QFI}
	}
	if len(c.Down.PDRFields) == 0 {
		c.Down.PDRFields = []Field{SrcIP, DstIP, Proto, SrcPort, DstPort,
			RouteDomain, FTEIDContext, QFI}
	}
	return c
}

// Compiler turns PFCP sessions into BESS state. It implements the N4 server's
// session handler (internal/n4.SessionHandler).
type Compiler struct {
	cfg      Config
	pathUses map[uint64][]TransportPath // opt-in committed references, not health state
	// target names every table and command module the compilation uses
	// (target.go): the graph's, or the appliance's.
	target Target
	ap     Applier
	// contents is the same dataplane as a reader, when it can be read back at
	// all: a restarted controller sweeps an earlier run's sessions out of it
	// (sweep.go), and a test's applier may not offer the reading.
	contents ContentReader
	// counters is the same dataplane as a counter reader, when it has that
	// capability: the Applier interface stays what every applier must answer,
	// and a graph without counting modules is a graph a URR cannot report from
	// (Evaluate says so rather than reporting zero forever).
	counters CounterReader
	// reads coalesces windowsOf's concurrent single-session readings
	// (readbatch.go).
	reads readBatch

	// markersDropped and errorsDropped are the End Marker and Error
	// Indication logs' lost counts the report loop last logged: each drain
	// answers a running total, and only an increase is news. Only EvaluateAll
	// touches them, from the one report loop.
	markersDropped, errorsDropped uint64
	// usage holds the report loop's dirty work, owner index, bounded read
	// buffers and clock deadlines. Session-related mutations hold mu.
	usage usageWork
	// peek is the same counter reader without the window restart, when the
	// dataplane offers it (WindowReader): the DDN path's reading.
	peek WindowReader
	// quotas is the dataplane's packet-rate reading, when it offers one: a
	// Query Packet Rate Status and a release the QER asked to report (5.4.15.2
	// rule 3). A graph with no PacketRate module leaves it nil.
	quotas PacketRateReader
	// store is the same dataplane as a command sender, when it can be one: the
	// release and drop of a buffering flow's held packets (5.2.4.1). A graph
	// with no store never asks, and a dataplane that cannot send commands
	// leaves it nil -- a buffering instruction is then applied without the
	// release that follows it, which upfd's log and metrics say.
	store StoreCommands
	log   *slog.Logger

	// Serialize connects so bessd sees at most one client per injection port.
	// A connect can wait for confirmation without holding the session lock.
	transportMu    sync.Mutex
	endMarkerConns map[string]*net.UnixConn

	// journal is the checkpoint this run writes (journal.go), when there is
	// one. It is set once, before the PFCP socket opens, and never changes: no
	// session message can be in flight while the caller is still setting it.
	// restoring is true while a journal is being replayed into this compiler,
	// which is what keeps a replay from journalling itself.
	journal   *Journal
	restoring bool

	mu               sync.Mutex
	sessions         map[uint64]*Session
	byCP             []map[uint64]uint64             // local SEIDs by CP F-SEID, one map per association (0 is the first): an establishment's retransmission, found without a walk (noscan)
	reservedSessions uint32                          // preparing or unanswered establishments; protected by mu
	establishing     map[cpKey]*pendingEstablishment // unresolved establishments, by association and CP F-SEID
	peerIDs          map[string]uint64               // CP association key (Node ID, else endpoint) to numeric id
	peerNames        map[uint64]string               // numeric id back to the association key
	nextPeer         uint64

	establishmentQueue list.List // pending only, rotated under mu to avoid starving later receipts
	// measured tracks URR membership for activity polling and rare End Marker
	// events, not an ordinary per-tick walk. buffering is the BUFF+NOCP set
	// EvaluateDownlinks walks and prunes. Both are bitsets over the sessions'
	// slots (slots).
	measured  sessionSet
	buffering sessionSet
	slots     sessionSlots
	nextSEID  uint64
	// byFTEID is the owner of every claimed exact F-TEID admission key, and
	// the admission context the key writes. It is also the TEIDs' and the
	// contexts' reference count: a TEID is released when no key of any
	// endpoint names it, a context when no key of its (session, direction,
	// endpoint, TEID) is left (teidClaimed, contextOf). The keys a TEID can
	// have are few -- an endpoint's address per family -- so those are probes
	// rather than two more maps with an entry per session. It is a flat noscan
	// index naming the owner by local SEID (fteidIndex), not a map holding a
	// *Session the collector would follow for every key.
	byFTEID fteidIndex
	// ueAllocs maps an allocated UE address or prefix in a network instance to
	// the local SEID holding it. It is created only when the CP function asks
	// the UP function to allocate, and is protected by mu. ue6Trie indexes
	// IPv6 allocations by prefix so prefixes of different lengths cannot
	// overlap across sessions. restoreUEAllocs is set by Restore before one
	// replayed establishment so allocation returns the checkpoint's address.
	ueAllocs        map[ueAllocKey]uint64
	ue6Trie         map[string]*ue6TrieNode
	restoreUEAllocs []ueAllocKey
	actions         *idPool
	policies        *idPool
	meters          *idPool
	rates           *idPool
	teids           *teidPool
	contexts        *idPool
	// rateEpochs numbers each packet-rate configuration under mu, so a QER
	// whose Packet Rate or seed changes restarts its quota's windows.
	rateEpochs uint64
	// sessionIDs are the "<module>/sessions" keys (cfg.Sessions), aged like
	// the action ids: an erased session's id retires for a grace period.
	sessionIDs *idPool
	// MAR policy and tunnel records are allocated from the same pools as
	// action records: a tunnel key shares the GtpuEncap table with an ordinary
	// PDR's action key, and a policy key must be unique across sessions. The
	// pools are separate only where their resources are; the action pool
	// supplies both action and tunnel keys.

	// stats counts what this compiler's three entry points answered: what a
	// management endpoint reports (Stats).
	stats counters

	// st holds what the session records name by handle (store.go). Written
	// under mu.
	st store
	// recs holds the session records themselves (slab.go), read and written
	// under mu.
	recs records

	// steerSpaces caches the GF(2) pool maps (internal/steer) per instance,
	// pool and allocation length, and steerPoolSets the mapped pools for one
	// instance and allocation; both are built once under mu.
	steerSpaces   map[steerSpaceKey]*steer.Space
	steerPoolSets map[steerPoolsKey]*steerPoolSet
	// steerCounts counts established and in-flight sessions by owner RETA
	// index, steerTiers committed sessions by steering tier (1..3). The
	// min-heap over (count, index) keeps least-loaded placement O(log 2^N)
	// when every index is reachable.
	steerCounts []uint32
	steerTiers  [3]uint32
	steerHeap   []uint32
	steerPos    []int
	// When Steer names a RETA-to-worker layout, steerWorkerCounts sums the
	// index counts by worker, each worker keeps a min-heap of its RETA
	// indexes, and steerWorkerHeap orders workers by weighted load.
	steerWorkerCounts   []uint32
	steerWorkerIndexes  [][]uint32
	steerWorkerIndexPos []int
	steerWorkerHeap     []uint32
	steerWorkerHeapPos  []int
	// steerSlots packs each session's steering state by its slot:
	// bits 0..16 owner+1 (0 = no owner), bits 17..18 tier, bits 19..20
	// counted tier, bit 21 owner counted in steerCounts. A session with no
	// steer configuration keeps no state and needs no slot for it.
	steerSlots []uint32
}

// fteidOwner is who holds a claimed F-TEID key: the session, by its local
// SEID (unique while the session lives: SEIDs are never reissued).
type fteidOwner struct {
	seid uint64
	// ctx is the admission context each (session, direction, endpoint, TEID)
	// holds while one of its exact F-TEID keys is claimed: the id GtpuDecap
	// writes as `fteid_context` and the PDR key matches. Like the TEID it
	// replaced in that key, a context is reusable once released: its
	// admission entries leave in the same transaction as its rules. A pinned
	// TEID outside MaxTEIDs still takes a context, so the pool is not bounded
	// by it: the decap's max_fteids is what bounds live contexts.
	ctx  uint32
	down bool
}

// fteidSlot is one claimed key in byFTEID, 40 bytes and no pointer: the key,
// the context shifted left with the direction in its low bit (contexts are
// below 2^31, the pool's size), and the owner's SEID, 0 only in an empty slot
// (SEIDs start at 1).
type fteidSlot struct {
	key   fteidKey
	ctx   uint32
	owner uint64
}

var fteidSeed = maphash.MakeSeed()

func fteidHash(k fteidKey) uint32 { return uint32(maphash.Comparable(fteidSeed, k)) }

func (s fteidSlot) home() uint32 { return fteidHash(s.key) }

// fteidIndex is byFTEID: an open-addressing index whose slots hold the whole
// key, compared whole on a probe, so no two keys alias.
type fteidIndex struct {
	slots []fteidSlot
	live  int
}

func (x *fteidIndex) find(k fteidKey) int {
	if len(x.slots) == 0 {
		return -1
	}
	mask := uint32(len(x.slots) - 1)
	for i := fteidHash(k) & mask; x.slots[i].owner != 0; i = (i + 1) & mask {
		if x.slots[i].key == k {
			return int(i)
		}
	}
	return -1
}

// get is the owner of k, if it is claimed.
func (x *fteidIndex) get(k fteidKey) (fteidOwner, bool) {
	i := x.find(k)
	if i < 0 {
		return fteidOwner{}, false
	}
	s := &x.slots[i]
	return fteidOwner{seid: s.owner, ctx: s.ctx >> 1, down: s.ctx&1 != 0}, true
}

// put claims k, which nobody claims, for o.
func (x *fteidIndex) put(k fteidKey, o fteidOwner) {
	if o.seid == 0 || o.ctx >= 1<<31 {
		panic(fmt.Sprintf("session: F-TEID owner %d with context %d", o.seid, o.ctx))
	}
	ctx := o.ctx << 1
	if o.down {
		ctx |= 1
	}
	x.live++
	x.slots = openInsert(x.slots, x.live, fteidSlot{key: k, ctx: ctx, owner: o.seid})
}

// remove ends the claim on k, if there is one.
func (x *fteidIndex) remove(k fteidKey) {
	if i := x.find(k); i >= 0 {
		x.live--
		x.slots = openDelete(x.slots, x.live, uint32(i))
	}
}

// teidReuseDelay is how long a released F-TEID waits before the pool may hand
// it out again: G-PDUs the peer sent before it learnt of the deletion are
// still arriving, and a TEID reissued at once would admit them to another
// session. It is a floor, not the whole wait: the pool hands out fresh TEIDs
// while it has them.
const teidReuseDelay = 5 * time.Second

// New returns a compiler writing through ap.
func New(cfg Config, ap Applier, log *slog.Logger) *Compiler {
	if log == nil {
		log = slog.Default()
	}
	cfg = cfg.withDefaults()
	if cfg.MaxSessions == 0 {
		switch {
		case cfg.Sessions != nil:
			cfg.MaxSessions = cfg.Sessions.MaxSessions
		case cfg.MaxActions != 0:
			cfg.MaxSessions = cfg.MaxActions
		default:
			cfg.MaxSessions = 1 << 16
		}
	}
	rateLimit := cfg.MaxMeters // the graph's existing ID bound
	if cfg.Appliance != "" {
		rateLimit = cfg.NativePacketRateCapacity + 1
	}
	steerBits := 0
	var steerHash *steer.Hash
	if cfg.Steer != nil {
		if err := cfg.Steer.validate(); err != nil {
			if log != nil {
				log.Warn("session: steering disabled: invalid configuration", "error", err)
			}
			cfg.Steer = nil
		} else {
			steerBits = cfg.Steer.Hash.IndexBits
			steerHash = &cfg.Steer.Hash
		}
	}
	c := &Compiler{
		cfg:       cfg,
		target:    newTarget(cfg),
		ap:        ap,
		log:       log,
		sessions:  map[uint64]*Session{},
		byCP:      []map[uint64]uint64{{}},
		peerIDs:   map[string]uint64{},
		peerNames: map[uint64]string{},
		nextSEID:  1,
		actions:   newIDPool(cfg.MaxActions, cfg.IDReuseDelay),
		policies:  newIDPool(cfg.MaxPolicies, cfg.IDReuseDelay),
		meters:    newIDPool(cfg.MaxMeters, cfg.IDReuseDelay),
		rates:     newIDPool(rateLimit, cfg.IDReuseDelay),
		teids:     newTEIDPool(cfg.MaxTEIDs, teidReuseDelay, steerHash),
		// A context never reaches the wire (GtpuDecap writes it, the PDR key
		// matches it), so it may be reused at once -- and over a 2^31 space a
		// grace would hold every release until a walk that never ends.
		contexts: newIDPool(1<<31, 0),
	}
	if steerBits > 0 {
		n := 1 << uint(steerBits)
		c.steerCounts = make([]uint32, n)
		if c.steerHasWorkerLayout() {
			workers := len(c.cfg.Steer.Workers)
			c.steerWorkerCounts = make([]uint32, workers)
			c.steerWorkerIndexes = make([][]uint32, workers)
			c.steerWorkerIndexPos = make([]int, n)
			for idx := 0; idx < n; idx++ {
				w := int(c.cfg.Steer.WorkerOf[idx])
				c.steerWorkerIndexPos[idx] = len(c.steerWorkerIndexes[w])
				c.steerWorkerIndexes[w] = append(c.steerWorkerIndexes[w], uint32(idx))
			}
			c.steerWorkerHeap = make([]uint32, workers)
			c.steerWorkerHeapPos = make([]int, workers)
			for w := 0; w < workers; w++ {
				c.steerWorkerHeap[w] = uint32(w)
				c.steerWorkerHeapPos[w] = w
			}
			for i := workers/2 - 1; i >= 0; i-- {
				c.steerWorkerHeapDown(i)
			}
		} else {
			c.steerHeap = make([]uint32, n)
			c.steerPos = make([]int, n)
			for i := range c.steerHeap {
				c.steerHeap[i] = uint32(i)
				c.steerPos[i] = i
			}
		}
	}
	if cfg.Sessions != nil {
		c.sessionIDs = newIDPool(cfg.Sessions.MaxSessions+1, cfg.IDReuseDelay)
	}
	if reader, ok := ap.(CounterReader); ok {
		c.counters = reader
	}
	if reader, ok := ap.(ContentReader); ok {
		c.contents = reader
	}
	if cmds, ok := ap.(StoreCommands); ok {
		c.store = cmds
	}
	if peek, ok := ap.(WindowReader); ok {
		c.peek = peek
	}
	if reader, ok := ap.(PacketRateReader); ok {
		c.quotas = reader
	}
	c.recs.attach(&c.mu)
	return c
}

// cpKey is one CP function's identity for a session: the association's
// numeric id (the CP Node ID, or endpoint when none was sent) and the SMF's
// CP F-SEID. Two SMFs of one set may allocate the same SEID only in different
// SMFs, so both parts are needed. Numeric peer ids keep the map noscan.
type cpKey struct {
	peer, seid uint64
}

func (s *Session) peerID() uint64 {
	if s.ext != nil {
		return s.ext.peer
	}
	return 0
}

func (c *Compiler) keyOf(s *Session) cpKey { return cpKey{s.peerID(), s.CPSEID} }

// findByCP is the session the SMF's F-SEID names; the caller holds the lock.
func (c *Compiler) findByCP(cpSEID uint64) *Session {
	return c.findByCPPeer(0, cpSEID)
}

func (c *Compiler) findByCPPeer(peer, cpSEID uint64) *Session {
	if peer >= uint64(len(c.byCP)) || c.byCP[peer] == nil {
		return nil
	}
	if seid, ok := c.byCP[peer][cpSEID]; ok {
		return c.sessions[seid]
	}
	return nil
}

// byCPForLocked returns the association's CP F-SEID index, allocating it on
// first use. The caller holds c.mu.
func (c *Compiler) byCPForLocked(peer uint64) map[uint64]uint64 {
	for uint64(len(c.byCP)) <= peer {
		c.byCP = append(c.byCP, nil)
	}
	if c.byCP[peer] == nil {
		c.byCP[peer] = make(map[uint64]uint64)
	}
	return c.byCP[peer]
}

// peerIDFor returns the numeric id of an association key, assigning one on
// first use. The first association gets 0 so a single-SMF session needs no
// extension; further SMFs of the set get 1, 2, ... . The caller must not hold
// c.mu.
func (c *Compiler) peerIDFor(peer string) uint64 {
	if peer == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if id, ok := c.peerIDs[peer]; ok {
		return id
	}
	var id uint64
	if len(c.peerIDs) != 0 {
		if c.nextPeer == 0 {
			c.nextPeer = 1
		}
		id = c.nextPeer
		c.nextPeer++
	}
	if c.peerIDs == nil {
		c.peerIDs = make(map[string]uint64)
		c.peerNames = make(map[uint64]string)
	}
	c.peerIDs[peer] = id
	c.peerNames[id] = peer
	return id
}

// ReportPeer implements n4.ReportPeerResolver: the association key that owns
// the session named by cpSEID. SMFs of one set allocate unique CP F-SEIDs, so
// one lookup over the (few) associations finds it without a per-session map.
func (c *Compiler) ReportPeer(cpSEID uint64) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found string
	for id, m := range c.byCP {
		if m == nil {
			continue
		}
		if _, ok := m[cpSEID]; !ok {
			continue
		}
		name, ok := c.peerNames[uint64(id)]
		if !ok {
			continue
		}
		if found != "" {
			// Two associations reused this CP F-SEID. A lookup without the
			// session's association key cannot pick either one.
			return "", false
		}
		found = name
	}
	return found, found != ""
}

// ResponseSEID reads the peer's header identity from metadata without doing I/O.
// The CP SEID is immutable for the session's lifetime.
func (c *Compiler) ResponseSEID(localSEID uint64) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[localSEID]; s != nil {
		return s.CPSEID
	}
	return localSEID
}

type chosenFTEID struct {
	TEID            uint32
	EndpointID      uint32
	Families        []uint8
	SourceInterface uint8
	Instance        string
}

// Session is what the SMF asked for, as compiled. Its pointer fields come
// first and its index's slice last among them: the collector scans a
// session only up to its last pointer word, and a million sessions make
// every word of that prefix count (TestASessionIsFewObjectsTheCollectorBarelyScans).
type Session struct {
	UEIP netip.Addr // its pointer word is the struct's third

	rs *records
	// ext holds the parts of a session a usual one leaves empty; nil until
	// one is set. Read them through rare, write them through rareMut.
	ext *sessionExt

	// pending exists only while a transaction has records to erase or flows
	// to release. Refused transactions keep it for their retry; settle drops
	// it only after the dataplane has accepted the change.
	pending *sessionChanges

	// The session's records by kind and id: handles into the compiler's
	// slabs (rs), listed in one noscan slice (slab.go). Read them through
	// PDRs, FARs, QERs and URRs, under the compiler's lock.
	ix recIndex

	// The fields below are packed by alignment -- 8-byte, then 4-byte with
	// the bools filling the gap before slot, copies last -- so the struct is
	// 144 B, a malloc size class: 152 B, which the order the fields were
	// added in gave it, rounds up to 160 and cost every session 16 B
	// (TestASessionHoldsAtMostItsBytes).
	LocalSEID uint64
	CPSEID    uint64 // the CP function's F-SEID, for events and reports

	// Each compile invalidates snapshots taken before it, including a usage
	// enforcement interleaved between a modification's snapshot and merge.
	// Never rolled back: a refused later request cannot unwrite that history.
	writes uint64

	// refs is the blob listing the store handles this session holds, one
	// reference each, sorted (store.go: refsOf). Its tail lists the rule keys
	// and ARP entries the session claims in the compiler's index of owners
	// (store.claimsOf), kept here so a release touches only them: a deletion
	// at the million-session target would otherwise walk every claim under
	// the lock. compile adds the keys it is the first to claim, settle removes
	// the ones a transaction gave up, and releaseSession frees what is left.
	refs uint32

	// sessionID is the session's "<module>/sessions" key for UpfSessionAppliance
	// (sessionmajor.go), 0 before its first write. sessionLive says that entry
	// may be in the dataplane, so deletion erases it.
	sessionID   uint32
	sessionLive bool

	// A failed or overlapping write can leave the dataplane at another model.
	// The next isolated write must restate all records before deltas are safe.
	rewrite bool
	overlap bool
	// released says releaseSession freed the session's records and ids: a
	// modification's snapshot is then freed rather than restored.
	released bool

	// slot is the session's place in the compiler's session sets (slotOf),
	// 0 before it joins one.
	slot uint32

	// Successful compiles awaiting apply's result, including zero-change ones.
	inflight uint32

	// writeMu owns this session from a model change through its dataplane
	// outcome and settlement. Acquire it without Compiler.mu.
	writeMu sync.Mutex

	// copies counts the snapshots of the session's model a modification
	// holds, during which trim gives nothing back.
	copies uint16
}

// sessionExt is what a session holds only once the SMF uses buffering, ATSSS
// or CHOOSE IDs, or removes a QER: four fields a usual session would carry
// empty in every one of a million records.
type sessionExt struct {
	// BARs are what the SMF asks a buffering FAR to hold (TS 29.244 7.5.2.6):
	// the DL Buffering Duration and the DL Buffering Suggested Packet Count,
	// referenced by the FARs' BAR ID (8.2.55). They are a map rather than a
	// field of the FAR because an Update BAR arrives on its own -- including in
	// a Session Report Response, which is how the SMF answers a Downlink Data
	// Report -- and the flows that reference it must be reprogrammed without a
	// FAR in the message.
	BARs map[uint8]*bar

	// MARs are the session's Multi-Access Rules (TS 29.244 7.5.2.8), by MAR
	// ID. A PDR names one instead of a FAR; the two access actions it holds
	// are what AtsssSteer applies.
	MARs map[uint16]*mar

	// ueAllocs are the pool addresses or prefixes allocated for this session,
	// so a release or rollback touches only this session's allocations.
	ueAllocs []ueAllocKey

	// chids stores the allocated endpoint, complete address-family set and TEID
	// per CHOOSE ID (TS 29.244 8.2.3). All PDIs sharing an ID reuse precisely
	// that selection, which remains reserved for a retry until no PDR names it.
	chids map[uint8]chosenFTEID

	// removedQERs holds the QERs a modification took out of the model, by
	// handle (the session's model owns them), until the transaction that
	// erases their meter and quota records lands: settle then frees them and
	// releases their ids. Releasing the ids at the removal would be wrong: a
	// refused modification puts the QER back, and a meter already returned
	// to the pool would be one another session may police with while this
	// one still names it.
	removedQERs []uint32

	// usageShifts maps a URR id to the cumulative change a modification made
	// to its measured cells' cumulative reading (report.go, usageDelta). Only
	// a URR whose PDR set changed after establishment has an entry; the map
	// translates reports decided before the change into the current reading's
	// coordinate, and a URR created or removed starts without one.
	usageShifts map[uint32]usageDelta

	// peer is the numeric association id of the SMF that established the
	// session, when it is not the first association (zero). It stays in the
	// rare extension so an ordinary session's struct keeps its 144-byte size
	// class.
	peer uint64
}

// noSessionExt is what rare reads for a session without an extension. Its maps
// are nil, so reading, ranging, deleting and clearing are no-ops and a write
// panics rather than reaching another session.
var noSessionExt = &sessionExt{}

// rare returns the session's extension for reading.
func (s *Session) rare() *sessionExt {
	if s.ext == nil {
		return noSessionExt
	}
	return s.ext
}

// rareMut returns the session's extension for writing, making it first.
func (s *Session) rareMut() *sessionExt {
	if s.ext == nil {
		s.ext = &sessionExt{}
	}
	return s.ext
}

// PDRs, FARs, QERs and URRs are the session's records of each kind, by rule
// id. The caller holds the compiler's lock, and a record they return is
// valid until it lets go of it.
func (s *Session) PDRs() recs[uint16, pdr] { return recs[uint16, pdr]{&s.ix, &s.rs.pdrs, pdrRecs} }
func (s *Session) FARs() recs[uint32, far] { return recs[uint32, far]{&s.ix, &s.rs.fars, farRecs} }
func (s *Session) QERs() recs[uint32, qer] { return recs[uint32, qer]{&s.ix, &s.rs.qers, qerRecs} }
func (s *Session) URRs() recs[uint32, urr] { return recs[uint32, urr]{&s.ix, &s.rs.urrs, urrRecs} }

// removedQERList is the QERs a modification took out of the model.
func (s *Session) removedQERList(out []*qer) []*qer {
	return s.rs.qers.resolve(out, s.rare().removedQERs)
}

// freeModel frees every record a model names -- its index, its pending
// removals and replaced forms, its removed QERs -- and empties the lists:
// the model's owner gives them up (slab.go).
func (rs *records) freeModel(ix *recIndex, pending *sessionChanges, removedQERs []uint32) {
	ix.releaseInto(rs)
	if pending != nil {
		rs.pdrs.releaseAll(pending.removed)
		rs.pdrs.releaseAll(pending.stale)
		pending.removed, pending.stale = nil, nil
	}
	rs.qers.releaseAll(removedQERs)
}

// modelSnapshot is a session's model as it stood before a modification was
// merged: a copy of every record (merge updates a FAR, a QER, a URR or a BAR
// in place), each in a slab slot the snapshot owns, and the lists the merge
// appends to. It is what a merge that fails validation goes back to, so that
// a refused modification leaves the session as the SMF last saw it rather
// than half-changed -- a half-changed model fails every later message the
// same way, the SMF's retry included. rollback hands its records to the
// model; release frees them when the modification stands.
type modelSnapshot struct {
	ueIP        netip.Addr
	ueAllocsLen int
	steerState  uint32
	writes      uint64
	ix          recIndex
	rs          *records
	bars        map[uint8]*bar
	mars        map[uint16]*mar

	pending     *sessionChanges
	removedQERs []uint32
	usageShifts map[uint32]usageDelta
}

func (m *modelSnapshot) pdrs() recs[uint16, pdr] {
	return recs[uint16, pdr]{&m.ix, &m.rs.pdrs, pdrRecs}
}
func (m *modelSnapshot) fars() recs[uint32, far] {
	return recs[uint32, far]{&m.ix, &m.rs.fars, farRecs}
}
func (m *modelSnapshot) qers() recs[uint32, qer] {
	return recs[uint32, qer]{&m.ix, &m.rs.qers, qerRecs}
}

// release frees the snapshot's records: the modification stands, or the
// session went while it was in flight. The caller holds the lock.
func (m *modelSnapshot) release() {
	m.rs.freeModel(&m.ix, m.pending, m.removedQERs)
	m.removedQERs = nil
}

// cloneEntries copies m and each entry it points at; an empty m stays nil, as
// a session's maps are until something is written to them.
func cloneEntries[K comparable, V any](m map[K]*V) map[K]*V {
	if len(m) == 0 {
		return nil
	}
	out := make(map[K]*V, len(m))
	if len(m) > recIndexSmall {
		// Snapshots may become the model after rollback. Bound shared backing
		// so shrinking a large rule set can release the removed values.
		for k, v := range m {
			cp := *v
			out[k] = &cp
		}
		return out
	}
	entries := make([]V, len(m))
	i := 0
	for k, v := range m {
		entries[i] = *v
		out[k] = &entries[i]
		i++
	}
	return out
}

// snapshot copies the model, every record into a slot of its own. The caller
// holds the lock. A slab with no slot left refuses it (errRecordsExhausted),
// having freed what it copied.
func (s *Session) snapshot() (modelSnapshot, error) {
	r := s.rare()
	snap := modelSnapshot{
		ueIP: s.UEIP, ueAllocsLen: len(r.ueAllocs), writes: s.writes, rs: s.rs,
		bars: cloneEntries(r.BARs), mars: cloneEntries(r.MARs),
	}
	if shifts := s.rare().usageShifts; len(shifts) != 0 {
		snap.usageShifts = make(map[uint32]usageDelta, len(shifts))
		for uid, shift := range shifts {
			snap.usageShifts[uid] = shift
		}
	}
	var err error
	if snap.ix, err = s.ix.copyInto(s.rs); err != nil {
		return modelSnapshot{}, err
	}
	if p := s.pending; p != nil {
		snap.pending = &sessionChanges{
			removedMARs:    slices.Clone(p.removedMARs),
			retiredTunnels: slices.Clone(p.retiredTunnels), ending: slices.Clone(p.ending),
			retiredRates: slices.Clone(p.retiredRates),
		}
		if snap.pending.removed, err = s.rs.pdrs.copyAll(p.removed); err == nil {
			snap.pending.stale, err = s.rs.pdrs.copyAll(p.stale)
		}
	}
	if err == nil {
		snap.removedQERs, err = s.rs.qers.copyAll(s.rare().removedQERs)
	}
	if err != nil {
		snap.release()
		return modelSnapshot{}, err
	}
	return snap, nil
}

// rollback puts the model back and gives back the ids the failed merge took:
// the F-TEIDs of PDRs that exist only in the failed state, and the meters of
// QERs that do. An F-TEID the session allocated per CHOOSE ID stays (the map
// is not restored): it is what a retry of the same request is handed again,
// and settle drops it once no PDR names it. The failed model's records are
// freed and the snapshot's become the model's. The caller holds the lock.
func (c *Compiler) rollback(s *Session, snap modelSnapshot) {
	s.copies--
	if s.released {
		// The session went while the modification was in flight: its ids
		// and records are given back, and so are the snapshot's.
		snap.release()
		return
	}
	c.dropUEAllocsAfter(s, snap.ueAllocsLen)
	// The failed model's records stay readable until the end, where they
	// are freed: the ids below are released from them against the restored
	// model.
	failedIx, failedPending, failedRemovedQERs := s.ix, s.pending, s.rare().removedQERs
	failedPDRs := pdrList(s)
	failedPDRs = s.rs.pdrs.resolve(failedPDRs, s.pending.removedPDRs())
	failedPDRs = s.rs.pdrs.resolve(failedPDRs, s.pending.stalePDRs())
	failedQERs := qerList(s)
	failedMARs := append(marsInOrder(s), s.pending.removedPolicies()...)
	failedRetired := slices.Clone(s.pending.retiredIDs())

	s.UEIP = snap.ueIP
	s.ix = snap.ix
	s.pending = snap.pending
	if s.ext != nil || snap.bars != nil || snap.mars != nil || snap.removedQERs != nil || snap.usageShifts != nil {
		r := s.rareMut()
		r.BARs, r.MARs, r.removedQERs, r.usageShifts = snap.bars, snap.mars, snap.removedQERs, snap.usageShifts
	}
	c.restoreSteerState(s, snap.steerState)

	// MAR policy and tunnel ids allocated by the failed merge are not in the
	// restored model (or its removal list); return them. An id the snapshot
	// still holds is the same reservation, not a new one.
	livePolicies := map[uint32]bool{}
	liveTunnels := map[uint32]bool{}
	for _, m := range append(marsInOrder(s), s.pending.removedPolicies()...) {
		if m.policyID != 0 {
			livePolicies[m.policyID] = true
		}
		for _, id := range m.tunnelIDs {
			if id != 0 {
				liveTunnels[id] = true
			}
		}
	}
	for _, id := range s.pending.retiredIDs() {
		if id != 0 {
			liveTunnels[id] = true
		}
	}
	policies := map[uint32]bool{}
	tunnels := map[uint32]bool{}
	for _, m := range failedMARs {
		if m.policyID != 0 && !livePolicies[m.policyID] && !policies[m.policyID] {
			policies[m.policyID] = true
			c.policies.release(m.policyID)
		}
		for _, id := range m.tunnelIDs {
			if id != 0 && !liveTunnels[id] && !tunnels[id] {
				tunnels[id] = true
				c.actions.release(id)
			}
		}
	}
	for _, id := range failedRetired {
		if id != 0 && !liveTunnels[id] && !tunnels[id] {
			tunnels[id] = true
			c.actions.release(id)
		}
	}
	for _, p := range failedPDRs {
		c.releaseFTEIDClaim(s, p, false)
	}
	meters := map[uint32]bool{}
	rates := map[uint32]bool{}
	for _, q := range qersInOrder(s) {
		meters[q.meterUL], meters[q.meterDL] = true, true
		rates[q.rateUL], rates[q.rateDL] = true, true
	}
	for _, q := range failedQERs {
		for _, m := range []uint32{q.meterUL, q.meterDL} {
			if m != 0 && !meters[m] {
				meters[m] = true
				c.meters.release(m)
			}
		}
		for _, r := range []uint32{q.rateUL, q.rateDL} {
			if r != 0 && !rates[r] {
				rates[r] = true
				c.rates.release(r)
			}
		}
	}
	s.rs.freeModel(&failedIx, failedPending, failedRemovedQERs)
	// The modification's snapshot is the model again; what only the failed
	// merge named goes back to the store.
	c.st.trim(s)
}

// forgetRemoval marks a PDR id as live again: a request may remove a PDR and
// create it in the same message, and the removal is folded in first. The
// removed record is freed: nothing names it any more.
func (s *Session) forgetRemoval(id uint16) {
	for i, h := range s.pending.removedPDRs() {
		if s.rs.pdrs.at(h).id == id {
			s.pending.removed = append(s.pending.removed[:i], s.pending.removed[i+1:]...)
			s.rs.pdrs.release(h)
			return
		}
	}
}

// pdr is one compiled PDR: its rule in the PDR table and what it resolved to.
type pdr struct {
	// rules is the PDR's rule keys as the engine sees them (its table's
	// resource, then the WildcardMatch key), each a blob in the store: an
	// identity two sessions' PDRs share only when they are one rule, which is
	// how the compiler's index of owners refuses the second (store.claims).
	// Empty until compile derives them; rebuilt PDIs and changed SDF
	// definitions discard it, and resolve invalidates inherited selector
	// changes. The target's table layout is immutable.
	rules idList

	// ue is the IPv4 selector. These three selector fields fill its alignment
	// gap before the handles. An address-less PDI inherits both IP families.
	ue     ipAddr
	srcIfc uint8
	// hasUEIP distinguishes an explicit S/D bit from an inherited address.
	hasUEIP bool
	// ueIPDst is the PDI's S/D bit (TS 29.244 §8.2.62): destination when set.
	ueIPDst bool
	// ue6 is the shared blob of canonical IPv6 prefixes, 0 when absent.
	ue6 uint32

	// The rest is handles into the compiler's store (store.go): no pointer.
	// ext is the PDI fields a PDR usually lacks (pdrExt); 0 for none.
	ext uint32
	// tunnelEnd is the local end of the tunnel record a downlink PDR's FAR
	// writes, 0 for none.
	tunnelEnd uint32
	// sdfs is the SDF filters the PDI named (the SDF Filter IE), any of which
	// matches.
	sdfs idList
	// qerIDs and urrIDs are the QERs and URRs the PDR names, in order.
	qerIDs idList
	urrIDs idList

	precedence uint32
	farID      uint32
	policyID   uint32 // the shared AtsssSteer policy this PDR's MAR compiled to
	domain     uint32
	// resultDomain is the route domain the rule's result writes: domain,
	// or a 5G VN forward's own instance's (resolve).
	resultDomain uint32
	// nextHop is the Router next hop this PDR's forward leaves by: the
	// deployment's for the direction, or the network instance's when the FAR
	// forwards toward the data network (resolve).
	nextHop uint32

	teid         uint32 // local ingress TEID, in either direction (0 for plain N6)
	endpointID   uint32
	fteidContext uint32 // the admission context the decap writes for this PDR's F-TEID
	actionID     uint32 // the ActionId carried in this PDR rule's result
	meterID      uint32 // the meter record a QER resolved to, in this chain's Meter
	// ownMeterID and sharedMeterID are that choice's halves: the PDR's own
	// last rate-bearing QER, and the session's shared QER (0 when the PDR
	// names none). The PDR result writes the own meter ID first and the shared
	// session meter ID second, as the direction's `Meter(levels: 2)` consumes them.
	ownMeterID    uint32
	sharedMeterID uint32
	// packetRateID is the packet-rate quota record the rule's chain reads
	// after the meters: the session's shared packet-rate QER when the PDR
	// names it, else the PDR's own last one. 0 when no QER caps packets.
	packetRateID uint32

	id    uint16
	marID uint16

	// down says the PDR's packets come from the side toward the subscriber:
	// the Source Interface value is not Access (downSide). It is set where the
	// value is parsed -- an Update PDR that changes it carries the whole PDI,
	// and one without a PDI keeps the stored one -- and read wherever a PDR
	// is put in a chain (the direction), keyed for a look-up (the downlink
	// selector) or proxied for (the subscriber ARP answer).
	down bool
	// hasMAR and marID are the MAR this PDR's packets are steered by (TS
	// 29.244 8.2.34). A MAR PDR has no FAR of its own: the MAR's two access
	// actions are its egress.
	hasMAR bool
	// encapQFI is the QFI the QER requests the tunnel to insert (resolve).
	// hasEncapQFI distinguishes an absent QFI from valid QFI 0 (TS 38.415 5.5.3.3).
	encapQFI             uint8
	hasEncapQFI          bool
	sourceDataForwarding bool // the PDI's 3GPP Interface Type names a data-forwarding leg

	hasFTEID, hasChoose, hasCHID bool
	chid                         uint8
	wantIPv4, wantIPv6           bool
	endpointFamily               uint8
	// relay says the PDR carries another node's packets on through this UP:
	// it names a local F-TEID and no UE address, and its FAR forwards into
	// another tunnel or back into classification (resolve). Its F-TEID
	// alone identifies it, and the IP fields of its key stay open.
	relay bool
	// tunnel is the per-session tunnel record this PDR's action writes (its
	// FAR creates an outer header), by the direction's table; writtenTunnel is
	// the one the dataplane holds now: a rebind to a FAR without Outer Header
	// Creation erases it, and a change of direction moves it.
	tunnel, writtenTunnel tunnelSide
	drop                  bool // the FAR drops, or the QER's gate is closed this way
	// buffer says the FAR asks for the packets to be held (Apply Action BUFF
	// without FORW) and the deployment has a store: the rule delivers on the
	// buffering branch instead, and the flow's key is the ActionId the rule
	// carries. A PDR that buffers is never a PDR that drops -- a closed QER
	// gate is an instruction to stop, not to hold (resolve).
	buffer bool
	// ddnSent says the SMF has been told about this buffering episode's first
	// packet: the report is owed once per episode ("the first buffered DL
	// packet", 5.2.4.1), and resolve clears the flag when the PDR stops
	// buffering -- the instruction that ends the episode.
	ddnSent bool
	// notify says the FAR's Apply Action carried NOCP (8.2.26): the CP
	// function asked to be told when the first downlink packet is buffered.
	// BUFF without NOCP is an instruction to hold the packets and report
	// nothing, and a Downlink Data Report sent anyway is a message the SMF did
	// not ask for (its own NOCP field says so).
	notify bool
}

// localEnd is the local end of a downlink tunnel record: the endpoint address
// and its transport route domain, one of a handful a deployment has.
type localEnd struct {
	address ipAddr
	domain  uint32
}

// setTunnelEnd points p at the shared local end for address and domain, none
// for neither. The caller holds the lock.
func (c *Compiler) setTunnelEnd(s *Session, p *pdr, address netip.Addr, domain uint32) {
	want := localEnd{address: ipOf(address), domain: domain}
	if *c.st.ends.get(p.tunnelEnd) != want {
		p.tunnelEnd = c.st.ownEnd(s, want)
	}
}

// tunnelLocalAddress is the local end's address, none without one.
func (c *Compiler) tunnelLocalAddress(p *pdr) netip.Addr {
	return c.st.ends.get(p.tunnelEnd).address.addr()
}

// transportRouteDomain is the local end's transport route domain, 0 without
// one.
func (c *Compiler) transportRouteDomain(p *pdr) uint32 {
	return c.st.ends.get(p.tunnelEnd).domain
}

// ueIP is the PDR's UE address.
func (p *pdr) ueIP() netip.Addr { return p.ue.addr() }

// pdrExt is the part of a PDI that a usual session's PDRs do not name. A PDR
// names none (handle 0) until its PDI names one of them, which keeps these
// fields out of every PDR of a million sessions. An extension is immutable
// and shared: merge makes another rather than writing a field. Its values
// come from the deployment (its endpoints' addresses, its instances and
// reference points) and the QFI sets the SMF uses, not one per session, so
// the table may hold strings: what it costs the collector follows the
// deployment, not the session count.
type pdrExt struct {
	// fteidIPv4 and fteidIPv6 are the F-TEID addresses the SMF named; none
	// when it asked this UP to choose (CHOOSE), as a 5G SMF usually does.
	fteidIPv4, fteidIPv6 netip.Addr
	// instance is the Network Instance IE the PDI carried (TS 29.244 8.2.4),
	// empty when the SMF named none: resolve turns it into the deployment's
	// interface, whose route domain goes into the rule's key and whose next hop
	// sends the forward out.
	instance string
	// reference is the GTP-U reference point the PDI's Source Interface Type
	// named for the F-TEID ("" for the Source Interface's own: n3 for Access,
	// n9 for Core); see pdrReferencePoint.
	reference string
	// qfis are the QoS flows the PDI named (TS 29.244 8.2.89), one byte each,
	// any of which matches. A PDI that names no QFI leaves the uplink table's
	// qfi field open -- the session's general rule for the flow -- and the
	// rule then matches every QFI of it.
	qfis string
	// chooseUE4 and chooseUE6 say the SMF asked the UP function to allocate
	// the address or prefix (CHV4/CHV6, 5.21.3), so the Created PDR reports
	// it. They live off the ordinary PDR record in this rare extension.
	chooseUE4, chooseUE6 bool
}

// ext is p's PDI extension; the zero one when it names none.
func (c *Compiler) ext(p *pdr) *pdrExt { return c.st.exts.get(p.ext) }

// far is one compiled FAR.
type far struct {
	// The peer's address bytes and family, read through peer: a netip.Addr's
	// zone pointer would keep this record out of the 48 B class.
	peerAddr [16]byte
	// ext holds the forwarding parameters' strings, which a usual FAR does
	// not name (farExt); 0 for none. Read it through Compiler.farExt.
	ext uint32

	id   uint32
	teid uint32
	// hasMarking and marking are the FAR's Transport Level Marking
	// (TS 29.244 8.2.12, inside the Forwarding Parameters): the two octets the
	// SMF asks this FAR's outer headers to be marked with, the DSCP in the
	// high octet and the mask in the low one. It reaches the tunnel record a
	// downlink PDR's FAR writes, where the encap applies it over the inner
	// packet's own class (the TunnelEntry's "marking" field).
	marking uint16

	apply    uint8
	destIfc  uint8
	hasOuter bool
	// hasFwd, hasDestIfc, hasPolicy and policy are what the FAR's forwarding
	// parameters named, as they stand after every message that touched this
	// FAR: the IE itself (mandatory for a FAR that forwards, Table
	// 7.5.2.3-1), the Destination Interface inside it (mandatory, Table
	// 7.5.2.3-2), and the Forwarding Policy (mandatory for a forward toward
	// SGi-LAN/N6-LAN, Table 7.5.2.3-2). An Update FAR that names none of them
	// leaves them as the session has them, which is why the checks read the
	// record and not the message.
	hasFwd     bool
	hasDestIfc bool
	hasPolicy  bool
	// hasBAR and barID are the FAR's BAR ID (8.2.55): the buffering instruction
	// this FAR's buffered packets live under. resolve refuses a reference to a
	// BAR the session does not hold, the way it refuses a PDR naming a URR the
	// session does not have -- compiling a buffer against a rule the SMF never
	// provisioned would hold packets under numbers nobody sent.
	hasBAR             bool
	barID              uint8
	hasMarking         bool
	destDataForwarding bool  // the FAR's 3GPP Interface Type names a data-forwarding leg
	peerFamily         uint8 // 4, 6, or 0 for no peer
}

// peer is the Outer Header Creation's peer address, none without one.
func (f *far) peer() netip.Addr {
	switch f.peerFamily {
	case 4:
		return netip.AddrFrom4([4]byte(f.peerAddr[:4]))
	case 6:
		return netip.AddrFrom16(f.peerAddr)
	}
	return netip.Addr{}
}

// setPeer stores the peer address; one with a zone, which an Outer Header
// Creation cannot carry, keeps only its bytes.
func (f *far) setPeer(a netip.Addr) {
	f.peerAddr, f.peerFamily = [16]byte{}, 0
	switch {
	case a.Is4():
		v := a.As4()
		copy(f.peerAddr[:], v[:])
		f.peerFamily = 4
	case a.Is6():
		f.peerAddr, f.peerFamily = a.As16(), 6
	}
}

// farExt is the part of a FAR's forwarding parameters a usual session does not
// name. Like pdrExt, its values come from the deployment and its policies,
// not one per session, and it is shared and never written once made.
type farExt struct {
	// instance is the Forwarding Parameters' Network Instance (8.2.4), empty
	// when the SMF named none: the interface a forward out of this FAR leaves
	// by (resolve).
	instance string
	// policy is the Forwarding Policy (hasPolicy says it was named; it is
	// mandatory for a forward toward SGi-LAN/N6-LAN, Table 7.5.2.3-2).
	policy string
	// reference is the GTP-U reference point the Destination Interface Type
	// named for the outer header's local end ("" for the Destination
	// Interface's own); see tunnelEndpoint.
	reference string
}

// farExt is f's forwarding-parameter strings; the zero ones when it names
// none.
func (c *Compiler) farExt(f *far) *farExt { return c.st.farExts.get(f.ext) }

// mar is one compiled Multi-Access Rule (TS 29.244 7.5.2.8): the steering
// mode and the two access actions an ATSSS PDR's packets choose between.
type mar struct {
	id uint16
	// mode is the MAR's Steering Mode (8.2.83); only active/standby (0) is
	// compiled, because that is the one AtsssSteer applies.
	mode uint8
	// accesses are the 3GPP and the non-3GPP access, in that order. The slice
	// is length 2 and is replaced whole by an Update MAR.
	accesses [2]marAccess
	// preferred is the active access's index, 0 or 1.
	preferred uint32
	// nextHops are the Router next hops the two accesses leave by, resolved
	// at compile time from their FARs.
	nextHops [2]uint32
	// policyID is the AtsssSteer policy key, unique across sessions (a PFCP
	// MAR ID is only session-local) and allocated once per MAR.
	policyID uint32
	// tunnelIDs are the GtpuEncap records the two accesses name, allocated
	// when an access adds an outer header and kept for the session's life.
	tunnelIDs             [2]uint32
	tunnelLocalAddresses  [2]netip.Addr
	transportRouteDomains [2]uint32
}

// marAccess is one access of a MAR: the FAR it forwards through (TS 29.244
// 8.2.34) and the priority that makes it active or standby. A nil/missing
// access is a MAR that has not been provisioned yet; resolve refuses it rather
// than steering into a zero.
type marAccess struct {
	farID uint32
	// hasFarID distinguishes FAR 0 (a legal FAR) from an access the message
	// did not name.
	hasFarID  bool
	priority  uint8
	hasPrior  bool
	weight    uint8
	hasWeight bool
}

// Buffering is the deployment's buffering branch: the store a BUFF FAR's
// packets are held in, the counting module in front of it, and the rule gate
// that delivers them there.
//
// The store is BESS's own packet store (core/modules/packet_store.h), keyed by
// the ActionId the classifier writes -- the same id the rule's action and
// tunnel records are keyed by, so one value resolves the whole session. Its
// "<module>/flows" resource carries what the SMF asked for that flow: the DL
// Buffering Duration (8.2.29) as a timeout and the DL Buffering Suggested
// Packet Count (8.2.30) as the flow's cap, both optional, both falling back to
// the module's own arguments when the SMF named neither. Release and drop stay
// commands (they act on the packets held, not on configuration).
type Buffering struct {
	// Store is the packet store module whose "flows" resource each buffering
	// rule writes an entry to. Empty means the graph has no store.
	Store string
	// Counter is the UrrCount module on the BUFF branch, in front of the store:
	// the count is what makes "the first buffered DL packet for this PDR"
	// visible to the reporting side, which polls it. The module the direction's
	// URR counters live in is a different instance: a buffered packet leaves
	// the chain at the rule's gate and would never reach that one.
	Counter string
	// Gate is the PDR table gate that delivers on that branch.
	Gate uint32
}

type bar struct {
	id uint8

	// hasDuration says the DL Buffering Duration IE (8.2.29) was there. The
	// IE's one octet is a timer: a unit (bits 8-6) and a value (bits 5-1).
	// All-zero is the deactivated code -- the timer is stopped, which is no
	// instruction -- and is what hasDuration false means; the "infinite" unit
	// is hold-without-expiry, and that is the one case that reaches the store
	// as a timeout of zero.
	hasDuration bool
	duration    time.Duration
	infinite    bool

	// hasCount says the DL Buffering Suggested Packet Count IE (8.2.30) was
	// there, in packets. Zero is no instruction (the module's own cap), since
	// "buffer no packets" is not something an SMF asks for.
	hasCount bool
	count    uint32
}

// empty reports whether the BAR carries no buffering instruction at all: the
// spec allows a BAR to be provisioned empty and filled in later (5.2.4.1's note
// about a Session Report Response), so this is a state the compiler writes a
// flow entry for without any override.
func (b *bar) empty() bool { return !b.hasDuration && !b.hasCount }

// timeoutNS is the flow's DL Buffering Duration as the store wants it, and
// whether it has one at all: no override (the module's own timeout), or zero
// for the infinite unit, which means the packets are held until the SMF says
// what to do with them.
func (b *bar) timeoutNS() (uint64, bool) {
	if b == nil || !b.hasDuration {
		return 0, false
	}
	if b.infinite {
		return 0, true
	}
	return uint64(b.duration), true
}

type qer struct {
	// policy is what the SMF provisioned (qerPolicy), a handle into the
	// compiler's store read through Compiler.policy. QERs provisioned alike
	// share one; merge changes it by making another, never by writing it.
	policy uint32

	id uint32
	// One meter record per policed direction, allocated with the session and
	// released with it. Each lives in that direction's chain.
	meterUL uint32
	meterDL uint32
	// One packet-rate quota per direction, allocated with the QER and released
	// with it. rateEpoch changes when the Packet Rate profile or its seed
	// changes, which restarts the quota's windows; seedEpoch changes each time
	// the SMF sends a Packet Rate Status, which restarts the seed -- and only
	// then, so a profile change does not grant a spent seed again (5.4.15.2
	// rule 4).
	rateUL    uint32
	rateDL    uint32
	rateEpoch uint64
	seedEpoch uint64
}

// policy is q's provisioning.
func (c *Compiler) policy(q *qer) *qerPolicy { return c.st.policies.get(q.policy) }

// qerPolicy is a QER's provisioning. A plan provisions the same rates to every
// subscriber, so QERs share it; it is never written once shared.
type qerPolicy struct {
	mbUL uint64 // bytes per second, as the dataplane's meter wants it
	mbDL uint64

	// gbUL and gbDL are the QER's GBR (8.2.7), the guaranteed rate, in the same
	// unit as the MBR. A meter that polices the MBR alone -- which is what this
	// one did -- drops everything above the ceiling and says nothing about the
	// band between the two: with both named, the meter's committed rate is the
	// GBR and that band is yellow, so the deployment can treat it as the
	// guarantee 8.2.7 means rather than policing it flat. A GBR above the MBR
	// is refused (merge): no two-rate meter holds it.
	gbUL, gbDL uint64

	// window is the QER's Averaging Window (8.2.115): the duration the rates
	// are measured over, which the meter takes as its burst. Zero means the SMF
	// named none, and this UP's own tenth of a second applies.
	window time.Duration

	gateUL    uint8
	gateDL    uint8
	hasRate   bool
	hasGBR    bool
	hasWindow bool
	// hasQFI and qfi are the QER's QFI (TS 29.244 8.2.89): the QoS flow this
	// QER polices, which is also the one the downlink encap must write into the
	// PDU Session Container of the packets it tunnels (resolve takes it into
	// the tunnel record the PDR's FAR names). The IE is optional -- a QER
	// without one polices the session's flows and marks none of them.
	hasQFI bool
	qfi    uint8

	// hasPacketRate, pktUL/pktDL and their units are 8.2.63's Packet Rate:
	// packets per Table 8.2.63.1's period, in seconds. The additional maximum
	// carries its own period (the IE's q/r octets). pktULSet/pktDLSet say the
	// direction's flag was present: a maximum of zero still is a quota that
	// passes nothing. The seed is 8.2.139's Packet Rate Status, enforced first
	// (5.4.15.2 rule 4); rcsr asks for it on release (rule 3).
	hasPacketRate bool
	pktULSet      bool
	pktDLSet      bool
	pktAddSet     bool
	pktUL         uint32
	pktUnitUL     uint32
	pktDL         uint32
	pktUnitDL     uint32
	pktAddUL      uint32
	pktAddUnitUL  uint32
	pktAddDL      uint32
	pktAddUnitDL  uint32
	hasSeed       bool
	seedUL        uint32
	seedDL        uint32
	seedAddUL     uint32
	seedAddDL     uint32
	seedValidity  int64
	rcsr          bool
}

// volumeLimit is one volume-valued IE of a URR: the Volume Threshold (8.2.13)
// or the Volume Quota (8.2.50). The three fields are separate limits -- the
// spec's TOVOL/ULVOL/DLVOL are three flags, not a sum -- and the flags matter
// because a limit the SMF did not provision must not fire.
type volumeLimit struct {
	total, ul, dl          uint64 // octets
	hasTotal, hasUL, hasDL bool
}

// empty reports whether the SMF provisioned no limit at all.
func (v volumeLimit) empty() bool { return !v.hasTotal && !v.hasUL && !v.hasDL }

// reached reports whether the measured volumes have reached the limit: any
// field the SMF provisioned is a limit of its own, per 5.2.2.2.1 ("the measured
// traffic reaches the quota"), and the total is what both directions together
// came to.
func (v volumeLimit) reached(ul, dl uint64) bool {
	return (v.hasTotal && ul+dl >= v.total) ||
		(v.hasUL && ul >= v.ul) ||
		(v.hasDL && dl >= v.dl)
}

// urr is one Usage Reporting Rule as the SMF provisioned it (TS 29.244 8.2.54
// and the IEs 7.5.2.4 allows): what it measures, when it reports, and the
// thresholds and quotas that make it report or stop the traffic.
//
// Everything here is control-side state, read by the reporting task
// (docs/design.md, the mapping table's URR row): the packet path counts per rule and knows nothing
// of thresholds. The reporting bookkeeping lives here too, under the compiler's
// lock -- the session model is the one place that knows a URR's lifetime, and a
// map of its own would have to chase session deletion, modification and the
// refusal rollback to stay in step with it.
type urr struct {
	id   uint32
	seqn uint32 // UR-SEQN of the next report (5.2.2.3), initially 0

	// The window-state flags.
	enforcing bool // a reached quota compiles its PDRs to drop
	stamped   bool // the current window has packet timestamps
	baselined bool // a base has been set: at provisioning, or by the first reading if provisioning could not read

	// limits is what the SMF provisioned (urrLimits): method, triggers,
	// period, thresholds, quotas and links, a handle into the compiler's store
	// read through Compiler.limits. Every URR provisioned alike shares one;
	// merge changes it by making another, never by writing it.
	limits uint32

	// reported is where the last report ended, so the next periodic report
	// has a period to measure. A stamp keeps the monotonic reading:
	// wall-clock changes must not change the duration of a quota.
	reported stamp

	// windowFirst and windowLast are the *current* reporting window's own first
	// and last counted packet. The dataplane stamps a tick's own first packet (a
	// reading clears it) and a window spans however many ticks its period is, so
	// which packets opened and closed the window are remembered here; a report
	// opens the next one. stamped says whether any reading carried a stamp at
	// all: a graph whose counters carry none falls back to the window's length.
	windowFirst stamp
	windowLast  stamp

	// lastUp and lastDown are the counters these PDRs had counted when the last
	// report was made, so that report's successor covers the usage after it
	// rather than the session's lifetime (report.go, "the window"). Establishment
	// takes that base from a reading before the rules go in, and a modification
	// provisions or rebases URRs the same way (baselineUsage, rebaseUsage); a
	// URR that cannot take a baseline reading falls back to its first reading,
	// because the cells of a reused ActionId are another rule's totals.
	// baselined says whether that base exists yet.
	lastUp, lastDown Usage

	// deliveredUp, deliveredDown and deliveredAt are the reading the SMF was
	// last *told* up to, and when that window opened. lastUp/lastDown move as
	// soon as a report is decided, because the queue holds that report and the
	// next tick must not report the same usage twice; this trio moves only when
	// the message carrying it is accepted (Compiler.ConfirmReport,
	// Compiler.advanceAfter). A session that ends while a report is still in
	// the queue is reported from this trio, so the usage that report held
	// reaches the SMF in the termination report instead of going with it
	// (docs/claims.md, finding 20).
	deliveredUp, deliveredDown Usage
	deliveredAt                stamp
}

// urrLimits is a URR's provisioning: what reports it and what stops its
// traffic. A plan provisions the same to every subscriber, so URRs share it;
// it is never written once shared.
type urrLimits struct {
	urrConfig

	// linked are the URR's Linked URR IDs (TS 29.244 8.2.55): the URRs this one
	// reports with. A session's URRs joined by these edges are one linked group
	// and share one UR-SEQN (report.go, "the group").
	linked idList
}

// limits is u's provisioning.
func (c *Compiler) limits(u *urr) *urrLimits { return c.st.limits.get(u.limits) }

// linked is u's Linked URR IDs, read in place (store.ids).
func (c *Compiler) linked(u *urr) []uint32 {
	return c.st.ids(&c.limits(u).linked)
}

// urrConfig is the comparable part of a URR's provisioning.
type urrConfig struct {
	// The Measurement Method (8.2.40): VOLUM, DURAT or both. EVENT is refused
	// when the URR is read (this UP detects no events), so at least one of
	// these is set.
	volume   bool
	duration bool

	// The Reporting Triggers (8.2.19) this UP implements: the ones a report is
	// generated from. A trigger the SMF sets and this UP does not implement is
	// refused when the URR is read -- a URR that reports less often than asked
	// is a session the SMF mis-bills.
	periodic    bool
	onVolumeTh  bool
	onTimeTh    bool
	onVolQuota  bool
	onTimeQuota bool
	// onEndMarker is REEMR (8.2.19 octet 7): report when an End Marker arrives
	// on the local F-TEID of a PDR this URR measures (Usage Report Trigger
	// EMRRE, 8.2.41).
	onEndMarker bool

	// linkedReporting is LIUSA (8.2.19): the URR is reported through its link,
	// not on its own triggers -- the group's report is owed when a URR it is
	// linked to is due, and this URR is carried in it. Its own limits still
	// stop the traffic (quotaReached), and its window still moves with the
	// group's report. A LIUSA URR with nothing linked to it is refused when
	// the session is resolved (compile.go, `resolve`).
	linkedReporting bool

	hasTimeTh, hasTimeQuota bool

	// period is the Measurement Period (8.2.42) in seconds, with periodic set.
	period time.Duration

	// The thresholds (8.2.13, 8.2.14) and quotas (8.2.50, 8.2.51). A quota is
	// what stops the traffic (5.2.2.2.1): when it is reached the PDRs that name
	// this URR compile to a drop (enforcing).
	volThreshold  volumeLimit
	timeThreshold time.Duration
	volQuota      volumeLimit
	timeQuota     time.Duration
}

const establishmentReapBatch = 16

// RunEstablishmentRecovery reconciles rejected establishments independently
// of PFCP retries, association teardown and report polling. The caller owns
// its lifetime and cancels ctx before closing the dataplane client.
func (c *Compiler) RunEstablishmentRecovery(ctx context.Context) {
	if _, ok := c.ap.(recoverableApplier); !ok {
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.reapEstablishments(ctx)
		}
	}
}

func (c *Compiler) reapEstablishments(ctx context.Context) {
	c.mu.Lock()
	n := min(c.establishmentQueue.Len(), establishmentReapBatch)
	c.mu.Unlock()
	if n == 0 || ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	// scale: up to establishmentReapBatch pending sessions and one shared RPC
	// deadline; a slow lookup cannot keep the queue's head on the next tick.
	for range n {
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		entry := c.establishmentQueue.Front()
		if entry == nil {
			c.mu.Unlock()
			return
		}
		c.establishmentQueue.MoveToBack(entry)
		p := entry.Value.(*pendingEstablishment)
		c.mu.Unlock()
		if !p.session.writeMu.TryLock() {
			continue
		}
		c.reapEstablishment(ctx, p, "unanswered establishment was rejected")
		p.session.writeMu.Unlock()
	}
}

// AssociationEnded implements n4.SessionHandler: no session of the association
// is valid any more, so the dataplane's session state goes with it. It clears
// every session, the legacy single-association entry point.
func (c *Compiler) AssociationEnded(reason string) {
	c.mu.Lock()
	sessions := make([]*Session, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	// scale: at most MaxSessions reservations; only unresolved establishments
	// enter this index, never the live session set.
	pending := make([]*pendingEstablishment, 0, len(c.establishing))
	for _, p := range c.establishing {
		pending = append(pending, p)
	}
	c.mu.Unlock()
	c.endSessions(sessions, pending, reason)
}

// AssociationEndedFrom implements n4.PeerSessionHandler: the sessions of one
// CP function end with its association; sessions controlled by another SMF of
// the same set remain (TS 29.244 5.22.3).
func (c *Compiler) AssociationEndedFrom(peer, reason string) {
	if peer == "" {
		c.AssociationEnded(reason)
		return
	}
	c.mu.Lock()
	id, ok := c.peerIDs[peer]
	if !ok {
		c.mu.Unlock()
		return
	}
	sessions := make([]*Session, 0, len(c.sessions))
	if id < uint64(len(c.byCP)) && c.byCP[id] != nil {
		for _, seid := range c.byCP[id] {
			if s := c.sessions[seid]; s != nil {
				sessions = append(sessions, s)
			}
		}
	}
	// scale: at most MaxSessions reservations; only unresolved establishments
	// enter this index, never the live session set.
	pending := make([]*pendingEstablishment, 0, len(c.establishing))
	for key, p := range c.establishing {
		if key.peer == id {
			pending = append(pending, p)
		}
	}
	c.mu.Unlock()
	c.endSessions(sessions, pending, reason)
}

func (c *Compiler) endSessions(sessions []*Session, pending []*pendingEstablishment, reason string) {
	// The sessions leave in transactions of up to sweepBatch changes rather
	// than one each: the end runs in the N4 read loop, and a million sessions
	// at one round trip each held it -- the SMF's heartbeats unanswered -- for
	// as long as a million round trips take. A batch the daemon refuses is
	// taken again one session at a time, so a session that cannot go costs
	// only itself, as it did.
	ctx := context.Background()
	for next := 0; next < len(sessions); {
		var batch []*Session
		var changes []bess.Change
		for ; next < len(sessions); next++ {
			s := sessions[next]
			if len(batch) == 0 {
				s.writeMu.Lock()
			} else if !s.writeMu.TryLock() {
				// Drain our current batch rather than wait with other
				// sessions locked.
				break
			}
			if s.released {
				s.writeMu.Unlock()
				continue
			}
			ch, err := c.removal(s)
			if err != nil {
				s.writeMu.Unlock()
				c.endedWith(s, reason, err)
				continue
			}
			if len(batch) > 0 && len(changes)+len(ch) > sweepBatch {
				s.writeMu.Unlock()
				break
			}
			batch, changes = append(batch, s), append(changes, ch...)
		}
		if len(changes) != 0 {
			if err := c.ap.Apply(ctx, changes...); err != nil {
				for _, s := range batch {
					c.endedWith(s, reason, c.remove(ctx, s))
					s.writeMu.Unlock()
				}
				continue
			}
		}
		for _, s := range batch {
			c.forget(s)
			if c.journal != nil && !c.restoring {
				// The checkpoint still holds this session's establishment. A
				// delete record removes it from the fold, so a restart while
				// another SMF of the set still has sessions does not replay
				// this one. When this leaves nothing standing, Reset below
				// clears the whole file.
				c.checkpoint(kindDelete, s.LocalSEID,
					message.NewSessionDeletionRequest(0, 0, 0, 0, 0), nil)
			}
			s.writeMu.Unlock()
			c.endedWith(s, reason, nil)
		}
	}
	// Give pending recovery one lookup-timeout budget for the whole teardown,
	// not one network timeout per reservation when BESS is unreachable.
	if len(pending) != 0 {
		recoveryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		// scale: pending is bounded by MaxSessions; no global lock across I/O.
		for _, p := range pending {
			p.session.writeMu.Lock()
			p.retiring, p.request = true, nil
			if recoveryCtx.Err() == nil {
				c.reapEstablishment(recoveryCtx, p, reason)
			}
			p.session.writeMu.Unlock()
		}
		cancel()
	}
	if c.journal != nil {
		// The sessions the journal describes went with the association: a later
		// restart must not replay them for a CP function that considers them
		// void. When another SMF of the set still holds sessions, keep the
		// journal; resetting it would discard theirs too.
		c.mu.Lock()
		remaining := len(c.sessions) + len(c.establishing)
		c.mu.Unlock()
		if remaining == 0 {
			if err := c.journal.Reset(); err != nil {
				c.log.Warn("session: could not clear the checkpoint", "reason", reason, "error", err)
			}
		}
	}
}

// reapEstablishment releases a rejected establishment's reservation only
// after proof of no apply or proof of erase. A failed or unanswered erase
// stays queued and cannot be published by a new request.
// The caller holds the session's write lock.
func (c *Compiler) reapEstablishment(ctx context.Context, pending *pendingEstablishment, reason string) {
	if pending.settled {
		return
	}
	s := pending.session
	if pending.erased {
		c.finishEstablishmentErase(ctx, pending, reason)
		return
	}
	if pending.err != nil {
		known, refusal := c.recoverApply(ctx, pending.err)
		if !known {
			return
		}
		pending.err = nil
		if pending.applied && refusal == nil {
			// This was the receipt of an erase, not an establishment.
			c.finishEstablishmentErase(ctx, pending, reason)
			return
		}
		if !pending.applied && refusal != nil {
			c.discardEstablishment(pending)
			c.log.Info("session: pending establishment refused",
				"seid", s.LocalSEID, "reason", reason)
			return
		}
		pending.applied = true
		pending.retiring, pending.request = true, nil
	}
	changes, err := c.removal(s)
	if err == nil && len(changes) != 0 {
		err = c.applyRecoverable(ctx, changes)
		if err != nil && !definiteRefusal(err) {
			pending.err = err
		}
	}
	if err != nil {
		c.log.Warn("session: could not erase rejected establishment",
			"seid", s.LocalSEID, "reason", reason, "error", err)
		return
	}
	c.finishEstablishmentErase(ctx, pending, reason)
}

func (c *Compiler) finishEstablishmentErase(ctx context.Context, pending *pendingEstablishment, reason string) {
	pending.erased = true
	s := pending.session
	c.mu.Lock()
	held := heldFlows(s)
	c.mu.Unlock()
	if !c.dropFlows(ctx, s.LocalSEID, held) {
		return
	}
	c.discardEstablishment(pending)
	c.log.Info("session: rejected establishment erased", "seid", s.LocalSEID, "reason", reason)
}

func (c *Compiler) discardEstablishment(pending *pendingEstablishment) {
	s := pending.session
	c.mu.Lock()
	c.unreserveEstablishment(s)
	c.releaseSession(s)
	c.mu.Unlock()
}

// unreserveEstablishment releases the pending index entry and admission
// slot after a refusal, confirmed erase, or promotion. The caller holds mu
// and the session's write lock.
func (c *Compiler) unreserveEstablishment(s *Session) {
	key := c.keyOf(s)
	c.reservedSessions--
	if p := c.establishing[key]; p != nil {
		p.settled = true
		c.establishmentQueue.Remove(p.queue)
		p.queue = nil
		delete(c.establishing, key)
		if len(c.establishing) == 0 {
			c.establishing = nil
		}
	}
}

// endedWith logs what became of one session when its association ended.
func (c *Compiler) endedWith(s *Session, reason string, err error) {
	if err != nil {
		c.mu.Lock()
		c.clearTransportPaths(s)
		c.mu.Unlock()
		c.log.Warn("session: dropping a session after the association ended",
			"seid", s.LocalSEID, "reason", reason, "error", err)
		return
	}
	c.log.Info("session: removed after the association ended",
		"seid", s.LocalSEID, "reason", reason)
}

// Checkpoint gives the session layer its journal (docs/design.md's restart
// wall), and the journal the layer's logger for what it does on its own (a
// compaction that failed). The caller sets it before the PFCP socket opens, so
// no session message is in flight while the pointer is written, and it never
// changes after.
func (c *Compiler) Checkpoint(j *Journal) {
	c.journal = j
	j.mu.Lock()
	j.log = c.log
	j.mu.Unlock()
}

// checkpoint appends an applied message to the journal, when there is one. The
// callers answer the SMF after this returns: that ordering is what makes a
// restart a reapply rather than a guess -- every change the SMF was told about
// is in the file, and a record that was cut short belongs to a message nobody
// was answered for, which the SMF retransmits.
func (c *Compiler) checkpointAllocs(s *Session) []journalAllocation {
	c.mu.Lock()
	keys := slices.Clone(s.rare().ueAllocs)
	c.mu.Unlock()
	return journalAllocationsFromKeys(keys)
}

func (c *Compiler) checkpoint(kind string, seid uint64, msg message.Message, allocs []journalAllocation) {
	if c.journal == nil || c.restoring {
		return
	}
	if err := c.journal.record(kind, seid, msg, allocs); err != nil {
		// The change is in the dataplane; the journal no longer describes it,
		// so the next restart advertises a new Recovery Time Stamp and the SMF
		// re-establishes. There is nothing else to undo here.
		c.log.Error("session: the checkpoint did not take the change", "kind", kind, "seid", seid, "error", err)
	}
}

// res is the resource table t is, as the compiler's target names it.
func (c *Compiler) res(t Table) string { return c.target.Resource(t) }

func (c *Compiler) teidRes() string { return c.res(FTEIDs) }

// fteidKey is one exact F-TEID admission key: the endpoint, the address family
// and local address, and the TEID. It is comparable, so it is its own identity
// in the ownership maps; entry is the key as the decap's resource spells it.
type fteidKey struct {
	endpointID, family, teid uint32
	address                  [16]byte // the first 4 bytes for family 4
}

func (k fteidKey) entry() bess.Payload {
	n := 4
	if k.family == 6 {
		n = 16
	}
	return bess.Fields(FTEIDKey{EndpointID: k.endpointID, AddressFamily: k.family, LocalAddress: slices.Clone(k.address[:n]), TEID: k.teid})
}

// The classifier's result record, as every deployed graph declares it:
// action_id (4), meter_id for the meter stack (8: the PDR's own QER, then the
// session's, big-endian), next_hop_id (4), route_domain (4), the packet-rate
// quota id (4), and -- on the downlink -- steering_policy_id (4, 0 without a
// MAR). A graph with owner dispatch adds steer_owner (4, the session's RETA
// index) after the base record. BESS writes the record into metadata
// (`result_fields`); no action table is in the chain.
const (
	resultActionID    = 0
	resultMeterID     = 4
	resultNextHopID   = 12
	resultRouteDomain = 16
	resultPacketRate  = 20
	resultSteeringID  = 24
	resultSize        = 24
)

// pdrResult is one PDR rule's result record. The meter stack has two levels in
// every deployment: the second is 0 when the PDR names no shared QER, which
// the Meter skips. The selected PDI Network Instance is written to
// route_domain after the classifier; on a downlink MAR PDR, AtsssSteer reads
// the final policy id and selects the access. The packet-rate quota id is 0
// when the PDR's QERs name no rate.
func pdrResult(p *pdr, owner uint32, hasOwner bool) []byte {
	b := make([]byte, pdrResultSize(p.downlink(), hasOwner))
	binary.BigEndian.PutUint32(b[resultActionID:], p.actionID)
	own, shared := meterSlots(p)
	binary.BigEndian.PutUint32(b[resultMeterID:], own)
	binary.BigEndian.PutUint32(b[resultMeterID+4:], shared)
	binary.BigEndian.PutUint32(b[resultNextHopID:], p.nextHop)
	binary.BigEndian.PutUint32(b[resultRouteDomain:], p.resultDomain)
	binary.BigEndian.PutUint32(b[resultPacketRate:], p.packetRateID)
	if p.downlink() {
		steering := uint32(0)
		if p.hasMAR && !p.drop && !p.buffer {
			steering = p.policyID
		}
		binary.BigEndian.PutUint32(b[resultSteeringID:], steering)
	}
	if hasOwner {
		binary.BigEndian.PutUint32(b[len(b)-4:], owner)
	}
	return b
}

// pdrResultSize is the base record width (action, meters, next hop, domain and
// packet rate), plus the downlink's optional steering-policy id, plus the
// optional owner field when the graph's PDR result declares it.
func pdrResultSize(down, hasOwner bool) int {
	size := resultSize
	if down {
		size += 4
	}
	if hasOwner {
		size += 4
	}
	return size
}

// resultOwner returns the session's steering owner when this direction's PDR
// result declares steer_owner. The owner index is fixed at establishment; its
// worker_of mapping can move live. The result layout comes from the applied
// graph.
func (c *Compiler) resultOwner(s *Session, p *pdr) (uint32, bool) {
	if c.direction(p).ResultOwnerAttr == "" {
		return 0, false
	}
	if !c.steerEnabled() {
		return 0, true
	}
	return c.steerOwner(s), true
}

// meterSlots is the two-level meter stack a PDR carries: its own rate-bearing
// QER first, the session's shared one second. A PDR that names only the shared
// QER puts it in the first slot -- there is no flow bucket to police before
// it, and a meter id in level 1 is what every graph read before the stack.
func meterSlots(p *pdr) (uint32, uint32) {
	if p.ownMeterID == 0 {
		return p.sharedMeterID, 0
	}
	return p.ownMeterID, p.sharedMeterID
}

// tunnelSide names a PDR's per-session tunnel record by its table (resolve
// writes the direction's): a byte where the resource name list cost a slice
// header and an allocation per PDR.
type tunnelSide uint8

const (
	noTunnel tunnelSide = iota
	uplinkTunnel
	downlinkTunnel
)

func tunnelSideOf(down bool) tunnelSide {
	if down {
		return downlinkTunnel
	}
	return uplinkTunnel
}

// tunnelRes is t's resource, "" for noTunnel.
func (c *Compiler) tunnelRes(t tunnelSide) string {
	if t == noTunnel {
		return ""
	}
	return c.res(tunnelTable(t == downlinkTunnel))
}

// The F-TEID family sets a PDR can hold, shared and never written: what
// fteidFamilies hands out instead of a copy per PDR.
var (
	familiesIPv4     = []uint8{4}
	familiesIPv6     = []uint8{6}
	familiesIPv4IPv6 = []uint8{4, 6}
	familiesNone     = []uint8{0}
)

// fteidFamilies is the address families of this PDR's F-TEID, 4 before 6:
// what compile (merge) chose them from, wantIPv4 and wantIPv6, which it sets
// from that set. A PDR with neither has its endpointFamily alone. The slice
// is shared: a caller must not write it.
func (p *pdr) fteidFamilies() []uint8 {
	switch {
	case p.wantIPv4 && p.wantIPv6:
		return familiesIPv4IPv6
	case p.wantIPv4:
		return familiesIPv4
	case p.wantIPv6:
		return familiesIPv6
	case p.endpointFamily == 4:
		return familiesIPv4
	case p.endpointFamily == 6:
		return familiesIPv6
	}
	return familiesNone
}

// endpointAddrs is the configured endpoint id's addresses: a PDR names its
// endpoint by id, and the configuration does not change after New.
func (c *Compiler) endpointAddrs(id uint32) (ipv4, ipv6 netip.Addr) {
	for i := range c.cfg.FTEIDEndpoints {
		if e := &c.cfg.FTEIDEndpoints[i]; e.ID == id {
			return e.IPv4, e.IPv6
		}
	}
	return netip.Addr{}, netip.Addr{}
}

// fteidKeysOf returns the admission keys a PDR's F-TEID has, in the slab's
// order. The families are a fixed set of one or two, so the keys stay in the
// caller's frame rather than costing one allocation per PDR compile.
func (c *Compiler) fteidKeysOf(p *pdr) ([2]fteidKey, int) {
	families := p.fteidFamilies()
	ipv4, ipv6 := c.endpointAddrs(p.endpointID)
	var keys [2]fteidKey
	n := 0
	for _, family := range families {
		keys[n] = fteidKeyOf(p.endpointID, family, p.teid, ipv4, ipv6)
		n++
	}
	return keys, n
}

// fteidKeyOf is the admission key of one family of an endpoint's F-TEID.
func fteidKeyOf(endpointID uint32, family uint8, teid uint32, ipv4, ipv6 netip.Addr) fteidKey {
	k := fteidKey{endpointID: endpointID, family: uint32(family), teid: teid}
	if family == 6 {
		k.address = ipv6.As16()
	} else {
		v := ipv4.As4()
		copy(k.address[:], v[:])
	}
	return k
}

// endpointFTEIDKeys calls yield, until it returns false, with every key a TEID
// can have at one endpoint: one per family a PDR's keys are made in
// (fteidFamilies: 0, 4 or 6). Families 0 and 4 take the endpoint's IPv4
// address, without which no key of theirs was ever made.
func endpointFTEIDKeys(endpointID, teid uint32, ipv4, ipv6 netip.Addr, yield func(fteidKey) bool) {
	if ipv4.Is4() || ipv4.Is4In6() {
		if !yield(fteidKeyOf(endpointID, 0, teid, ipv4, ipv6)) || !yield(fteidKeyOf(endpointID, 4, teid, ipv4, ipv6)) {
			return
		}
	}
	yield(fteidKeyOf(endpointID, 6, teid, ipv4, ipv6))
}

// teidClaimed reports whether a claimed key of any endpoint names teid.
func (c *Compiler) teidClaimed(teid uint32) bool {
	claimed := false
	for i := range c.cfg.FTEIDEndpoints {
		e := &c.cfg.FTEIDEndpoints[i]
		endpointFTEIDKeys(e.ID, teid, e.IPv4, e.IPv6, func(k fteidKey) bool {
			_, claimed = c.byFTEID.get(k)
			return !claimed
		})
		if claimed {
			return true
		}
	}
	return false
}

// contextOf is the admission context a claimed key of this session, direction,
// endpoint and TEID writes, if one is claimed.
func (c *Compiler) contextOf(s *Session, down bool, endpointID, teid uint32) (ctx uint32, held bool) {
	ipv4, ipv6 := c.endpointAddrs(endpointID)
	endpointFTEIDKeys(endpointID, teid, ipv4, ipv6, func(k fteidKey) bool {
		if o, ok := c.byFTEID.get(k); ok && o.seid == s.LocalSEID && o.down == down {
			ctx, held = o.ctx, true
		}
		return !held
	})
	return ctx, held
}

// remove takes a session's state out of the dataplane and frees its ids. The
// order is the reverse of installation: the rule that can select an action
// goes before the action and the tunnel it names, so a worker never reads a
// record whose resources are gone (the engine's own reference checks are the
// backstop, docs/design.md).
func (c *Compiler) remove(ctx context.Context, s *Session) error {
	_, _, err := c.removeWithReports(ctx, s, nil, false, nil)
	return err
}

// removeWithReports is remove; a non-nil observer applies the erase through
// ApplyObserved, and the reports it asked for (usage, the rateQERs' release
// statuses) are built from the receipt while the model still owns the URR
// windows and the QER IDs.
func (c *Compiler) removeWithReports(ctx context.Context, s *Session, observer bess.ObservedApplier,
	usageReport bool, rateQERs []uint32) (usage, rates []*ie.IE, err error) {
	changes, err := c.removal(s)
	if err != nil {
		return nil, nil, err
	}
	if len(changes) != 0 {
		var observed []bess.Observed
		if observer != nil {
			observed, err = observer.ApplyObserved(ctx, changes...)
		} else {
			err = c.ap.Apply(ctx, changes...)
		}
		if err != nil {
			return nil, nil, err
		}
		if usageReport {
			// The session is still in the model: the same windows a reading
			// before the erase would have produced (BESS D-210).
			usage = c.terminationReportsFrom(s, time.Now(), observed,
				c.cfg.Appliance+"/sessions")
		}
		if len(rateQERs) != 0 {
			var statuses []bess.PacketRateStatus
			for _, o := range observed {
				if o.Resource != c.res(PacketRatesUplink) {
					continue
				}
				decoded, err := bess.AppendPacketRateStatuses(statuses, o.Bytes)
				if err != nil {
					c.log.Warn("session: invalid packet-rate erase status", "seid", s.LocalSEID, "error", err)
					continue
				}
				statuses = decoded
			}
			rates, _ = c.packetRateReportsUsing(s, rateQERs, ie.NewPacketRateStatusReport,
				func(string, []uint32) ([]bess.PacketRateStatus, error) { return statuses, nil })
		}
	}
	c.forget(s)
	return usage, rates, nil
}

// observedErase returns the applier when the connected daemon reports what
// each operation returned; nil sends reads before the erase instead.
func (c *Compiler) observedErase() bess.ObservedApplier {
	if ap, ok := c.ap.(bess.ObservedApplier); ok && ap.SupportsCountedErase() {
		return ap
	}
	return nil
}

// forget drops a session whose records the dataplane no longer holds, and
// frees its ids.
func (c *Compiler) forget(s *Session) {
	c.mu.Lock()
	delete(c.sessions, s.LocalSEID)
	c.usage.timers.set(s.LocalSEID, time.Time{})
	peer := s.peerID()
	if peer < uint64(len(c.byCP)) && c.byCP[peer] != nil && c.byCP[peer][s.CPSEID] == s.LocalSEID {
		delete(c.byCP[peer], s.CPSEID)
	}
	c.releaseSession(s)
	c.mu.Unlock()
}

// track registers the session's reporting work and buffering membership.
// The caller holds the lock. DDN actions are indexed before the first read.
func (c *Compiler) track(s *Session) {
	if s.URRs().len() > 0 {
		c.measured.add(c.slotOf(s))
		c.queueUsage(s)
	} else if s.slot != 0 {
		c.measured.remove(s.slot)
		c.usage.pending.remove(s.slot)
	}
	c.scheduleUsage(s)
	for _, p := range s.PDRs().all() {
		if p.buffer && p.notify && p.actionID != 0 {
			c.ownReportAction(p.actionID, s.LocalSEID)
			c.buffering.add(c.slotOf(s))
		}
	}
}

// removal builds the transaction that erases a session's records. It costs
// the session's own records. Callers own the session's write order.
func (c *Compiler) removal(s *Session) ([]bess.Change, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, native := c.target.(sessionTarget)
	capacity := 1
	if !native {
		capacity = 4*s.PDRs().len() + 2
	}
	changes := make([]bess.Change, 0, capacity)
	// One erase per (resource, key): a session's PDRs name the same records --
	// the meter of a QER in each direction, and one F-TEID when two uplink PDRs
	// carry it -- so erasing per PDR would name the same record several times
	// in one transaction.
	seen := map[changeKey]bool{}
	add := func(ch bess.Change) {
		k := changeKeyOf(ch.Resource, ch.Key)
		if seen[k] {
			return
		}
		seen[k] = true
		changes = append(changes, ch)
	}
	// The records of a PDR a modification removed are still in the dataplane
	// when the session goes: they are out of the model, so a deletion that
	// walked only the model would leave them programmed for good. A replaced
	// PDR's old form is here for the same reason: an update that was refused
	// left the model holding the new key while the old one is still programmed.
	// The dedupe above is what lets both lists name the same records as the
	// PDRs that stayed.
	var buf [8]*pdr // the usual session's PDRs, on the stack
	all := s.PDRs().appendTo(buf[:0])
	all = s.gonePDRs(all)
	// The native entry owns these records. Build individual erases only for
	// the other targets; the work is bounded by this session's rules.
	if !native {
		for _, p := range all {
			keys, err := c.pdrRuleKeys(p)
			if err != nil {
				// A rule written with a key we cannot reconstruct must not be
				// left behind by a successful deletion.
				return nil, fmt.Errorf("PDR %d: %w", p.id, err)
			}
			for _, key := range keys {
				add(bess.Change{Resource: c.res(pdrTable(p.downlink())), Key: bess.Fields(key)})
			}
		}
	}
	// And the ARP entries the session's subscriber addresses hold: the address
	// is the session's, so a deletion that left the entry behind would keep
	// answering for a UE this UPF no longer carries. `all` holds a moved
	// address's old form too, and the dedupe above is what keeps one entry from
	// being named twice.
	for _, p := range all {
		if e, ok := c.arpEntryOf(p); ok {
			add(e.erasure())
		}
	}
	for _, p := range all {
		if !native {
			if p.tunnel != noTunnel {
				add(bess.Change{Resource: c.tunnelRes(p.tunnel), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
			}
			if p.teid != 0 {
				keys, n := c.fteidKeysOf(p)
				for _, key := range keys[:n] {
					add(bess.Change{Resource: c.teidRes(), Key: key.entry()})
				}
			}
			if c.direction(p).Counters != "" && p.urrIDs.len() > 0 && p.actionID != 0 {
				add(bess.Change{Resource: c.res(counterTable(p.downlink())), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
			}
		}
		// A PDR that buffers is counted by a *second* module, in front of the
		// store, and compile writes its entry too (writeBufferCounter). The
		// deletion erased only the direction's counter, so the buffering
		// module's entry outlived the session: it is what says "arrivals are
		// news" for the DDN path, and nothing else would ever take it out. The
		// next session to use the daemon then read a table that was not empty
		// (ci/buffer-path.sh's second test, "cnt_buf already measures 1 rules
		// before any session exists").
		if p.buffer && p.actionID != 0 && c.cfg.Buffering != nil && c.cfg.Buffering.Counter != "" {
			add(bess.Change{Resource: c.res(BufferCounters), Key: bess.Fields(ActionKey{ActionID: p.actionID})})
		}
		// The store's per-flow "flows" entry is the session's too: compile
		// writes the SMF's own numbers there (writeFlowEntry), and it is
		// configuration, not the packets -- the drop command below frees those.
		// A deletion that left the entry would hand a later session that reuses
		// the ActionId a timeout and a cap the SMF never sent it.
		if p.buffer && p.actionID != 0 && c.cfg.Buffering != nil && c.cfg.Buffering.Store != "" {
			add(bess.Change{Resource: c.res(Flows), Key: bess.Fields(IDKey{ID: p.actionID})})
		}
	}
	// A MAR's policy and the two tunnel records its accesses name are the
	// session's records too. A MAR a modification removed is on the list for
	// the same reason a removed PDR's records are: it is out of the model but
	// still in the dataplane until this transaction erases it.
	if c.cfg.Atsss != "" {
		for _, m := range append(marsInOrder(s), s.pending.removedPolicies()...) {
			if m.policyID != 0 {
				add(bess.Change{Resource: c.res(Policies),
					Key: bess.Fields(PolicyKey{PolicyID: m.policyID})})
			}
			if !native {
				for _, id := range m.tunnelIDs {
					if id != 0 {
						add(bess.Change{Resource: c.res(TunnelsDownlink),
							Key: bess.Fields(ActionKey{ActionID: id})})
					}
				}
			}
		}
		if !native {
			for _, id := range s.pending.retiredIDs() {
				add(bess.Change{Resource: c.res(TunnelsDownlink),
					Key: bess.Fields(ActionKey{ActionID: id})})
			}
		}
	}
	if native {
		// Erase the entry after the independent records that can reference it.
		if s.sessionLive {
			changes = append(changes, bess.Change{Resource: c.cfg.Appliance + "/sessions",
				Key: bess.Fields(SessionKey{SessionID: s.sessionID})})
		}
	}
	// Quotas are independent of the folded session. Meters are independent
	// only in the other targets. Include records pending a refused removal.
	var qbuf [4]*qer
	for _, q := range s.removedQERList(s.QERs().appendTo(qbuf[:0])) {
		if !native && c.policy(q).hasRate {
			if q.meterUL != 0 {
				add(bess.Change{Resource: c.res(MetersUplink), Key: bess.Fields(IDKey{ID: q.meterUL})})
			}
			if q.meterDL != 0 {
				add(bess.Change{Resource: c.res(MetersDownlink), Key: bess.Fields(IDKey{ID: q.meterDL})})
			}
		}
		if q.rateUL != 0 {
			add(bess.Change{Resource: c.res(PacketRatesUplink), Key: bess.Fields(IDKey{ID: q.rateUL})})
		}
		if q.rateDL != 0 {
			add(bess.Change{Resource: c.res(PacketRatesDownlink), Key: bess.Fields(IDKey{ID: q.rateDL})})
		}
	}
	for _, r := range s.pending.retiredQuotas() {
		add(bess.Change{Resource: c.res(rateTable(r.down)), Key: bess.Fields(IDKey{ID: r.id})})
	}
	return changes, nil
}

// settle forgets the removals a transaction carried out, once the dataplane has
// taken it, and gives up the rule keys that transaction erased. Until then they
// stay listed and claimed, so a refused modification's retry erases the same
// records rather than leaving them behind. A TEID that no PDR of the session
// names any more also loses its mapping and its reservation here: nothing else
// would clear them before the session ends, and every later pin of that value
// would be refused as this session's. snap is the snapshot of s the caller
// (a modification) holds, if any (s.copies): the modification stands, so it
// is freed here. The removed and replaced forms are freed too: the
// transaction that erased them has landed.
func (c *Compiler) settle(s *Session, snap *modelSnapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.released {
		// The session went while the transaction was in flight: releaseSession
		// gave back its ids and records, pending ones included. Settling now
		// would release the removed MARs' policies and the retired tunnels and
		// quotas a second time, and track a dead session.
		if snap != nil {
			snap.release()
			s.copies--
		}
		return
	}
	gones := s.gonePDRs(nil)
	for _, p := range gones {
		c.releaseFTEIDClaim(s, p, false)
	}
	// A CHID's F-TEID remains owned while a PDR names it. Keeping a released
	// CHID would hand a recycled TEID to a later PDR and let sessions claim the
	// same complete admission key.
	for chid, chosen := range s.rare().chids {
		if !c.chosenNamed(s, chosen) {
			delete(s.rare().chids, chid)
			if !c.teidClaimed(chosen.TEID) {
				c.teids.release(chosen.TEID)
			}
		}
	}
	// The rule keys this transaction erased are given up now that it has landed.
	// Until then they stay the session's: a refused transaction leaves the rule
	// programmed (and the retry erases it again), so a claim dropped while the
	// transaction is in the air would let another session write over that rule
	// -- and be erased by this session's retry. A key a PDR of the session
	// still names remains live in the end state (compile skips its erase),
	// and stays claimed even when its value needed no upsert.
	live := c.liveRuleKeys(s)
	// The ARP claims of the session's own subscriber addresses, held with the
	// entries they write (arpEntry.claim).
	var liveARP map[string]bool
	for _, p := range s.PDRs().all() {
		if e, ok := c.arpEntryOf(p); ok {
			if liveARP == nil {
				liveARP = map[string]bool{}
			}
			liveARP[e.claim()] = true
		}
	}
	// Every gone form's keys are derived before a claim goes: a blob interned
	// after one went could take the freed handle a given-up key is listed by.
	for _, p := range gones {
		c.pdrRuleIDs(s, p)
	}
	gone := c.st.claimBuf[:0]
	for _, p := range gones {
		for _, h := range c.st.ids(&p.rules) {
			if _, held := slices.BinarySearch(live, h); held {
				continue
			}
			if i := c.st.claimOf(h); i >= 0 && c.st.claims[i].owner == s.LocalSEID {
				c.st.unclaim(i)
				gone = append(gone, h)
			}
		}
	}
	// And an ARP claim the same way: the entry a PDR of the session still names
	// is live, and one that moved or went is not.
	for _, p := range gones {
		e, ok := c.arpEntryOf(p)
		if !ok {
			continue
		}
		if claim := e.claim(); !liveARP[claim] {
			if i := c.st.claimNamed(claim); i >= 0 && c.st.claims[i].owner == s.LocalSEID {
				gone = append(gone, c.st.claims[i].key)
				c.st.unclaim(i)
			}
		}
	}
	c.st.forgetClaims(s, gone)
	c.st.claimBuf = gone[:0]
	// A MAR the transaction removed, and a tunnel record an update retired,
	// are gone from the dataplane now; return their ids after the commit.
	// Keeping them until session deletion would exhaust the pools on repeated
	// create/remove or tunneled-to-plain updates.
	policies := map[uint32]bool{}
	tunnels := map[uint32]bool{}
	for _, m := range s.pending.removedPolicies() {
		if m.policyID != 0 && !policies[m.policyID] {
			policies[m.policyID] = true
			c.policies.release(m.policyID)
		}
		for _, id := range m.tunnelIDs {
			if id != 0 && !tunnels[id] {
				tunnels[id] = true
				c.actions.release(id)
			}
		}
	}
	for _, id := range s.pending.retiredIDs() {
		if id != 0 && !tunnels[id] {
			tunnels[id] = true
			c.actions.release(id)
		}
	}
	// A quota id a direction stopped using, and a removed QER's meters and
	// quotas: this transaction erased their records, so the ids go back (aged
	// by the pools' grace) and the removed QERs are freed. Keeping them until
	// the session ends grew every later snapshot with the session's history
	// and held its ids for good.
	for _, r := range s.pending.retiredQuotas() {
		c.rates.release(r.id)
	}
	if removed := s.rare().removedQERs; len(removed) > 0 {
		var qbuf [4]*qer
		for _, q := range s.rs.qers.resolve(qbuf[:0], removed) {
			c.meters.release(q.meterUL)
			c.meters.release(q.meterDL)
			c.rates.release(q.rateUL)
			c.rates.release(q.rateDL)
		}
		s.rs.qers.releaseAll(removed)
		s.ext.removedQERs = nil
	}
	if p := s.pending; p != nil {
		c.recs.pdrs.releaseAll(p.removed)
		c.recs.pdrs.releaseAll(p.stale)
		s.pending = nil
	}
	c.rebuildUEAllocs(s)
	c.track(s)
	c.updateTransportPaths(s)
	if snap != nil {
		snap.release()
		s.copies--
	}
	c.st.trim(s)
}

// releaseSession frees the ids a session's records hold, each exactly once: one
// F-TEID, and one QER's meter, usually appear in several of a session's PDRs,
// and freeing an id twice would queue it in the free list twice and hand it to
// two sessions. The caller holds the lock. A reserved id (an F-TEID the SMF
// pinned) is not queued for allocation -- the pool never handed it out -- so
// only its reservation ends.
func (c *Compiler) releaseSession(s *Session) {
	c.clearTransportPaths(s)
	c.uncountSteering(s)
	c.releaseUEAllocs(s)
	// The rule keys this session holds go with it: the deletion that called
	// this erased them, and a claim kept past that would refuse another session
	// the key for good. The keys are the session's own list, so a release costs
	// the session's own rules rather than a walk of every live key under the
	// lock -- which is what a million sessions make unaffordable.
	c.st.dropClaims(s)
	// It leaves every session set, and its slot is free for the next session.
	// A tick that took its work set before this keeps the bit; the slot then
	// selects at most one unnecessary evaluation of whoever holds it next.
	if s.slot != 0 {
		c.measured.remove(s.slot)
		c.buffering.remove(s.slot)
		c.usage.pending.remove(s.slot)
		c.usage.enforce.remove(s.slot)
		if int(s.slot) < len(c.steerSlots) {
			c.steerSlots[s.slot] = 0
		}
		c.slots.release(s.slot)
		s.slot = 0
	}
	// Each id once per pool: a session says its ids once per PDR, and two
	// uplink PDRs sharing a pinned F-TEID would otherwise release it twice --
	// the second release finds the reservation gone and queues an SMF's value
	// for allocation.
	actions := map[uint32]bool{}
	policies := map[uint32]bool{}
	meters := map[uint32]bool{}
	rates := map[uint32]bool{}
	var buf [8]*pdr // the usual session's PDRs, on the stack
	all := s.PDRs().appendTo(buf[:0])
	// A PDR a modification removed still holds ids, and a replaced PDR's old
	// form holds the TEID it used to have: the records are erased by the
	// deletion above, and the ids are freed here with the rest.
	all = s.gonePDRs(all)
	for _, p := range all {
		c.releaseFTEIDClaim(s, p, true)
		if p.actionID != 0 && !actions[p.actionID] {
			actions[p.actionID] = true
			c.actions.release(p.actionID)
		}
	}
	for _, chosen := range s.rare().chids {
		if !c.teidClaimed(chosen.TEID) {
			c.teids.release(chosen.TEID)
		}
	}
	clear(s.rare().chids)
	if s.sessionID != 0 && c.sessionIDs != nil {
		c.sessionIDs.release(s.sessionID)
		s.sessionID, s.sessionLive = 0, false
	}
	// The meters are the QERs': one per policed direction, allocated with the
	// QER and not with the PDRs that happen to name it. A QER a modification
	// removed is one of them: the removal took it out of the model, so this is
	// where its ids come back.
	for _, m := range append(marsInOrder(s), s.pending.removedPolicies()...) {
		if m.policyID != 0 && !policies[m.policyID] {
			policies[m.policyID] = true
			c.policies.release(m.policyID)
		}
		for _, id := range m.tunnelIDs {
			if id != 0 && !actions[id] {
				actions[id] = true
				c.actions.release(id)
			}
		}
	}
	for _, id := range s.pending.retiredIDs() {
		if id != 0 && !actions[id] {
			actions[id] = true
			c.actions.release(id)
		}
	}
	for _, r := range s.pending.retiredQuotas() {
		if !rates[r.id] {
			rates[r.id] = true
			c.rates.release(r.id)
		}
	}
	var qbuf [4]*qer // the usual session's QERs, on the stack
	for _, q := range s.removedQERList(s.QERs().appendTo(qbuf[:0])) {
		if q.meterUL != 0 && !meters[q.meterUL] {
			meters[q.meterUL] = true
			c.meters.release(q.meterUL)
		}
		if q.meterDL != 0 && !meters[q.meterDL] {
			meters[q.meterDL] = true
			c.meters.release(q.meterDL)
		}
		if q.rateUL != 0 && !rates[q.rateUL] {
			rates[q.rateUL] = true
			c.rates.release(q.rateUL)
		}
		if q.rateDL != 0 && !rates[q.rateDL] {
			rates[q.rateDL] = true
			c.rates.release(q.rateDL)
		}
	}
	// And the store handles its records name, and the records themselves:
	// the session is gone. Its index is emptied, so a compile that took the
	// session before this (a tick's enforcement) finds no record to read.
	c.st.drop(s)
	c.recs.freeModel(&s.ix, s.pending, s.rare().removedQERs)
	if s.ext != nil {
		s.ext.removedQERs = nil
	}
	s.released = true
}
