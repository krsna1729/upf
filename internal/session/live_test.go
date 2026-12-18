// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	sdk "github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/upf/internal/bess"
)

// liveConfig is the session-live lane's graph fixture with the module names
// the graph spells; the appliance layouts map those roles onto their module.
func liveConfig() Config {
	cfg := testConfig()
	if liveAppliance() {
		cfg.Appliance = "upf"
	}
	if os.Getenv("UPF_TARGET") == "session-major" {
		// deploy/session-path-session-major.yaml's session arguments.
		cfg.Sessions = &SessionLayout{MaxSessions: 1024, Actions: 4, QERs: 4}
	}
	cfg.GTPUDecap = "decap0"
	cfg.Up = Direction{
		PDRTable: "pdr_ul",
		// The tunnel the packet arrived on joins the key (`fteid_context`, the
		// decap's own attribute): the graph's table reads it, and a second
		// session whose UE address and flows coincide with the first's cannot
		// take the first's rules.
		PDRFields: []Field{SrcIP, DstIP, Proto, SrcPort, DstPort, FTEIDContext, QFI},
		Meters:    "mt_ul",
		Counters:  "cnt_ul",
		// deploy/session-live.yaml carries the quota modules, as
		// deploy/session-path.yaml does; a session with no Packet Rate never
		// writes to them.
		PacketRates: "pr_ul",
		NextHop:     1,
		// The deployed daemon names the encap module for both directions
		// (upfd -tunnels/-tunnels-ul default to one module): an uplink forward
		// that adds an outer header writes its record there too.
		Tunnels: "enc",
	}
	cfg.Down = Direction{
		PDRTable: "pdr_dl",
		PDRFields: []Field{SrcIP, DstIP, Proto, SrcPort, DstPort, RouteDomain,
			FTEIDContext, QFI},
		Meters:      "mt_dl",
		Counters:    "cnt_dl",
		PacketRates: "pr_dl",
		NextHop:     2,
		Tunnels:     "enc",
	}
	// UPF_ROUTE_MODE=destination is the routed lab (deploy/route-path.yaml):
	// the Router's own FIB decides each packet's egress, so the compiler names
	// no hop id, and the graph's routes and TTL handling are its own.
	if os.Getenv("UPF_ROUTE_MODE") == "destination" {
		cfg.RouteMode = RouteByDestination
	}
	// MaxActions, MaxMeters and MaxTEIDs keep their defaults. The live graphs
	// set matching capacities on Meter, UrrCount and GtpuEncap; compiler ID
	// spaces must fit those resource limits or the session is refused.
	return cfg
}

// liveAppliance is whether the lane deployed an appliance module ("upf"),
// in either layout (UPF_TARGET=appliance or session-major).
func liveAppliance() bool {
	t := os.Getenv("UPF_TARGET")
	return t == "appliance" || t == "session-major"
}

// The appliance exposes the deployment-owned ATSSS and inner-router tables
// on its one module; the graph has separate modules.
func liveAtsssModule() string {
	if liveAppliance() {
		return "upf"
	}
	return "atsss"
}

func liveNextHopsResource() string {
	if liveAppliance() {
		return "upf/next_hops"
	}
	return "rt/next_hops"
}

// TestLiveSessionProgramsTheDaemon runs the whole control path against a real
// bessd with the plugin loaded: the compiler's transaction is built from the
// daemon's own schema (every message named as the descriptor says, protobuf
// JSON under it), the daemon validates the references between the resources it
// writes, and it commits all of it or none of it. Nothing here is recorded:
// a message the daemon does not accept fails the test with what it said.
//
// ci/session-live.sh starts the daemon, applies the selected target fixture
// and runs this test with UPF_BESS_TARGET set.
func TestLiveSessionProgramsTheDaemon(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-live.sh does) to run against a live bessd")
	}

	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatalf("dialing %s: %v", target, err)
	}
	defer client.Close()
	applied, err := client.AppliedGraph(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := ConfigFromGraph(applied)
	if err != nil {
		t.Fatalf("binding the applied graph: %v", err)
	}
	cfg.FTEIDEndpoints = testConfig().FTEIDEndpoints
	cfg.Up.NextHop, cfg.Down.NextHop = 1, 2

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := New(cfg, client, log)

	// Establish: eleven records across six resources, in one transaction.
	resp := c.Establish(establishment(0x1111, "10.45.0.2")).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the daemon refused the establishment with cause %d", got)
	}
	var teid uint32
	if len(resp.CreatedPDR) == 0 {
		t.Fatal("the answer carries no Created PDR")
	}
	children, err := resp.CreatedPDR[0].CreatedPDR()
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range children {
		if ch.Type == ie.FTEID {
			f, err := ch.FTEID()
			if err != nil {
				t.Fatal(err)
			}
			teid = f.TEID
		}
	}
	if teid == 0 {
		t.Fatal("the Created PDR carries no F-TEID")
	}
	t.Logf("established SEID %d, TEID %#x", upFSEID(t, resp), teid)

	// A retransmission must not write again: the daemon would refuse a second
	// key or, worse, a second session's records would sit in the tables.
	again := c.Establish(establishment(0x1111, "10.45.0.2")).(*message.SessionEstablishmentResponse)
	if got := cause(t, again); got != ie.CauseRequestAccepted {
		t.Fatalf("the retransmission answered cause %d", got)
	}
	if upFSEID(t, again) != upFSEID(t, resp) {
		t.Errorf("the retransmission got SEID %d, the first answered %d",
			upFSEID(t, again), upFSEID(t, resp))
	}

	// Modify: the downlink tunnel moves to another gNB endpoint, and the whole
	// session is rewritten (same keys, new contents) in one transaction.
	mod := message.NewSessionModificationRequest(0, 0, upFSEID(t, resp), 2, 0,
		ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(
				ie.NewDestinationInterface(ie.DstInterfaceAccess),
				ie.NewOuterHeaderCreation(0x0100, 0x55667788, "10.20.30.9", "", 0, 0, 0),
			)),
	)
	if got := cause(t, c.Modify(mod)); got != ie.CauseRequestAccepted {
		t.Fatalf("the daemon refused the modification with cause %d", got)
	}

	// Delete: every record the session wrote is erased. The daemon refuses an
	// erase of a key that is not there, so a clean answer means the compiler
	// named exactly what it had written.
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, upFSEID(t, resp), 3, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("the daemon refused the deletion with cause %d", got)
	}

	// And once more: a retransmitted deletion is answered, not applied (the
	// session is gone from the compiler, and the daemon from the ledger).
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, upFSEID(t, resp), 4, 0))); got != ie.CauseSessionContextNotFound {
		t.Errorf("a retransmitted deletion answered cause %d, want session-not-found", got)
	}
}

// TestLiveStartupSweepErasesStaleSessions is the restart wall (docs/design.md):
// a controller that comes up against a daemon still holding an earlier run's
// session takes it out before it serves PFCP, in one transaction. The stale
// entries are written the way a previous run wrote them -- through the
// compiler's own transaction -- so the sweep's readback and its erase keys are
// exercised against the daemon's schema, and the daemon is the one that says
// whether the erase was valid.
func TestLiveStartupSweepErasesStaleSessions(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-live.sh does) to run against a live bessd")
	}
	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatalf("dialing %s: %v", target, err)
	}
	defer client.Close()
	if err := client.Refresh(ctx); err != nil {
		t.Fatalf("reading the daemon's schema: %v", err)
	}
	c := client
	cfg := liveConfig()
	atsss := liveAtsssModule()
	cfg.Atsss = atsss
	health := atsss + "/health"
	policies := atsss + "/policies"
	hops := liveNextHopsResource()
	health1 := bess.JSON(`{"health_id":1}`)
	health2 := bess.JSON(`{"health_id":2}`)
	if err := c.Apply(ctx,
		bess.Change{Resource: health, Key: health1, Value: bess.JSON(`{"available":true}`)},
		bess.Change{Resource: health, Key: health2, Value: bess.JSON(`{"available":true}`)},
		bess.Change{Resource: policies, Key: bess.JSON(`{"policy_id":1}`),
			Value: bess.JSON(`{"access":[{"next_hop_id":1,"health_id":1},{"next_hop_id":2,"health_id":2}]}`)},
	); err != nil {
		t.Fatalf("seeding a stale ATSSS policy: %v", err)
	}

	// What an earlier controller left behind: a session programmed into the
	// daemon before the process died.
	stale := New(cfg, c, quietLogger())
	resp := stale.Establish(establishment(0x6201, "10.45.0.2")).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the stale establishment answered cause %d", got)
	}

	// The tables the sweep must cover, from the compiler's own list: one it
	// stops reading is a stale session it cannot take out.
	before, err := c.Contents(ctx, stale.resources()...)
	if err != nil {
		t.Fatalf("reading the tables the stale session wrote: %v", err)
	}
	entries := 0
	for _, e := range before {
		entries += len(e)
	}
	if entries == 0 {
		t.Fatal("the stale session left nothing behind: the sweep would have nothing to take out")
	}

	// The restart: a fresh process sweeps before its PFCP socket opens.
	fresh := New(cfg, c, quietLogger())
	if err := fresh.Sweep(ctx); err != nil {
		t.Fatalf("the startup sweep: %v", err)
	}
	after, err := c.Contents(ctx, fresh.resources()...)
	if err != nil {
		t.Fatalf("reading the tables after the sweep: %v", err)
	}
	for _, name := range fresh.resources() {
		if n := len(after[name]); n != 0 {
			t.Errorf("%s holds %d entries after the sweep, want none", name, n)
		}
	}
	state, err := c.Contents(ctx, policies, health)
	if err != nil {
		t.Fatal(err)
	}
	if len(state[policies]) != 0 || len(state[health]) != 2 {
		t.Fatalf("after sweep: policies %v, deployment health %v", state[policies], state[health])
	}
	if err := c.Apply(ctx,
		bess.Change{Resource: health, Key: health1},
		bess.Change{Resource: health, Key: health2},
	); err != nil {
		t.Fatalf("removing fixture health entries: %v", err)
	}

	// The sweep takes out sessions, not the deployment: the deployment's own
	// next hops are not a session's resource and survive.
	next, err := c.Contents(ctx, hops)
	if err != nil {
		t.Fatalf("reading the deployment's next hops: %v", err)
	}
	if len(next[hops]) == 0 {
		t.Errorf("the sweep erased the deployment's own next hops")
	}
}

// TestLiveSessionSharesOneFTEIDPerCHOOSEID programs a session whose two uplink
// PDIs carry one CHOOSE ID (TS 29.244 8.2.3) into a real daemon. The unit test
// beside it checks what the compiler builds; this one checks that the daemon
// accepts one composite admission entry for their shared F-TEID and that the
// Created PDRs report the same chosen TEID.
func TestLiveSessionSharesOneFTEIDPerCHOOSEID(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-live.sh does) to run against a live bessd")
	}

	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatalf("dialing %s: %v", target, err)
	}
	defer client.Close()
	if err := client.Refresh(ctx); err != nil {
		t.Fatalf("reading the daemon's schema: %v", err)
	}

	c := New(liveConfig(), client, quietLogger())
	resp := c.Establish(chidEstablishment(0x2222, "10.45.0.4", 3, 3)).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the daemon refused the establishment with cause %d", got)
	}
	defer func() {
		del := message.NewSessionDeletionRequest(0, 0, upFSEID(t, resp), 9, 0)
		if got := cause(t, c.Delete(del)); got != ie.CauseRequestAccepted {
			t.Errorf("the daemon refused the deletion with cause %d", got)
		}
	}()
	one, two := createdTEID(t, resp.CreatedPDR, 1), createdTEID(t, resp.CreatedPDR, 2)
	if one == 0 || two == 0 {
		t.Fatalf("the answer carries no F-TEID for one of the two PDIs (%#x, %#x)", one, two)
	}
	if one != two {
		t.Errorf("two PDIs with CHOOSE ID 3 got TEIDs %#x and %#x: they asked for one tunnel", one, two)
	}
	t.Logf("established SEID %d: two PDIs, one F-TEID %#x", upFSEID(t, resp), one)
}

// The native engine rejects erasing a key that never existed. Exercise the
// complete lifecycle, including rates becoming zero after a meter was installed,
// rather than accepting an establishment in a recorder that cannot reject it.
func TestLiveQERDirectionalMetersRemainDeletable(t *testing.T) {
	for i, tc := range []struct {
		name        string
		ul, dl      uint64
		transitions bool
	}{
		{"uplink-only", 1000, 0, false},
		{"downlink-only", 0, 2000, false},
		{"unpoliced", 0, 0, false},
		{"rate-transitions-and-compiler-refusal", 1000, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			target := os.Getenv("UPF_BESS_TARGET")
			if target == "" {
				t.Skip("set UPF_BESS_TARGET to exercise native meter lifecycle")
			}
			client, err := bess.Dial(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			c := New(liveConfig(), client, quietLogger())
			req := establishment(uint64(0x209000+i), fmt.Sprintf("10.252.0.%d", i+1))
			req.CreateQER = []*ie.IE{ie.NewCreateQER(ie.NewQERID(1),
				ie.NewGateStatus(ie.GateStatusOpen, ie.GateStatusOpen), ie.NewMBR(tc.ul, tc.dl))}
			resp := c.Establish(req)
			if got := cause(t, resp); got != ie.CauseRequestAccepted {
				t.Fatalf("establishment cause %d", got)
			}
			seid := upFSEID(t, resp.(*message.SessionEstablishmentResponse))
			deleted := false
			defer func() {
				if !deleted {
					if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 11, 0))); got != ie.CauseRequestAccepted {
						t.Errorf("cleanup deletion cause %d", got)
					}
				}
			}()
			if tc.transitions {
				// Allocation precedes compiler model validation. This refusal
				// happens before any native transaction, and must restore the
				// old model and release only the new ids.
				bad := message.NewSessionModificationRequest(0, 0, seid, 2, 0,
					ie.NewUpdateQER(ie.NewQERID(1), ie.NewMBR(1000, 2000)),
					ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewURRID(0xffff)))
				if got := cause(t, c.Modify(bad)); got != ie.CauseRuleCreationModificationFailure {
					t.Fatalf("invalid rule reference cause %d", got)
				}
				for n, rates := range [][2]uint64{{0, 2000}, {1000, 2000}, {0, 0}, {1000, 2000}, {0, 0}} {
					mod := message.NewSessionModificationRequest(0, 0, seid, uint32(3+n), 0,
						ie.NewUpdateQER(ie.NewQERID(1), ie.NewMBR(rates[0], rates[1])))
					if got := cause(t, c.Modify(mod)); got != ie.CauseRequestAccepted {
						t.Fatalf("rate transition %v cause %d", rates, got)
					}
				}
			}
			if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 10, 0))); got != ie.CauseRequestAccepted {
				t.Fatalf("native deletion cause %d", got)
			}
			deleted = true
			snapshot, err := client.SDK().Pipeline(ctx, sdk.WithResources(c.target.SweepResources()...))
			if err != nil {
				t.Fatal(err)
			}
			for _, resource := range snapshot.Pipeline.GetResources() {
				if len(resource.GetEntries()) != 0 {
					t.Errorf("deletion left session-owned entries in %s", resource.GetName())
				}
			}
		})
	}
}
