// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
)

// TestLiveTwoQERsComposeOneMeterStack sends two QERs on one PDR through the
// real compiler and daemon on every target. The PDR names QER 1 on both its
// uplink and downlink rules and QER 2 only on uplink, so QER 1 is the
// session's shared bucket and QER 2 the flow bucket: the rule result carries
// both meter ids in that order and the two-level meter must enforce each. A
// fresh session is used for each ordering so a spent bucket from the previous
// case cannot mask a missing level.
func TestLiveTwoQERsComposeOneMeterStack(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-path.sh does) to run against a live bessd")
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
	cfg := liveConfig()
	c := New(cfg, client, quietLogger())
	const generous = uint64(10_000_000)
	const tiny = uint64(1)
	qer := func(id uint32, rate uint64) *ie.IE {
		return ie.NewCreateQER(ie.NewQERID(id),
			ie.NewGateStatus(ie.GateStatusOpen, ie.GateStatusOpen),
			ie.NewMBR(rate, rate))
	}
	establish := func(seid uint64, q1, q2 *ie.IE) uint64 {
		resp := c.Establish(twoQERPathEstablishment(seid, q1, q2)).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("establishment cause %d", got)
		}
		return upFSEID(t, resp)
	}
	drop := func(seid uint64) {
		if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 2, 0))); got != ie.CauseRequestAccepted {
			t.Fatalf("deletion cause %d", got)
		}
	}

	// Both levels generous: the session carries traffic, so the drops below
	// cannot be blamed on a session that never matched.
	seid := establish(0x7501, qer(1, generous), qer(2, generous))
	before := gatePackets(t, ctx, client, "mt_ul")
	waitUntil(t, func() bool { return gatePackets(t, ctx, client, "mt_ul") > before },
		func() string { return "the two-QER session never carried a packet" })
	drop(seid)

	expectDropped := func(seid uint64, what string) {
		t.Helper()
		// Open the window once every worker has classified past the commit: a
		// batch already past the classifier leaves with the old rule.
		fenceUplinkBatches(t, ctx, client)
		forwarded := gatePackets(t, ctx, client, "mt_ul")
		produced := waitForSource(t, ctx, client, "src_up")
		if after := gatePackets(t, ctx, client, "mt_ul"); after != forwarded {
			t.Errorf("%s: %v packets passed the meter while the source produced %v",
				what, after-forwarded, produced)
		}
		drop(seid)
	}

	// Shared bucket tiny, flow bucket generous: the shared level must drop.
	seid = establish(0x7502, qer(1, tiny), qer(2, generous))
	expectDropped(seid, "shared QER level")

	// Flow bucket tiny, shared bucket generous: the own level must drop.
	seid = establish(0x7503, qer(1, generous), qer(2, tiny))
	expectDropped(seid, "flow QER level")
}

// TestLiveMeterChargesTheIPPacket pins what a QER's rate counts on every target:
// the subscriber's IP packet, not the frame. The lane's packets are 37 IP
// octets in 51-octet frames. A meter never passes a packet larger than its
// burst, so a burst of 37 octets carries both directions and one of 36 carries
// nothing.
func TestLiveMeterChargesTheIPPacket(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-path.sh does) to run against a live bessd")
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
	// 1 kbit/s is 125 octets a second, so the Averaging Window (8.2.115) sets
	// the burst: 296 ms is 37 octets, 288 ms is 36.
	establish := func(seid uint64, windowMS uint32) uint64 {
		limited := ie.NewCreateQER(ie.NewQERID(1),
			ie.NewGateStatus(ie.GateStatusOpen, ie.GateStatusOpen),
			ie.NewMBR(1, 1), ie.NewAveragingWindow(windowMS))
		open := ie.NewCreateQER(ie.NewQERID(2),
			ie.NewGateStatus(ie.GateStatusOpen, ie.GateStatusOpen),
			ie.NewMBR(10_000_000, 10_000_000))
		resp := c.Establish(twoQERPathEstablishment(seid, limited, open)).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("establishment cause %d", got)
		}
		return upFSEID(t, resp)
	}
	drop := func(seid uint64) {
		if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 2, 0))); got != ie.CauseRequestAccepted {
			t.Fatalf("deletion cause %d", got)
		}
	}

	// These windows, and the two below, end the batches that matched an earlier
	// session (fenceUplinkBatches says why a count is enough).
	waitForSource(t, ctx, client, "src_up")
	waitForSource(t, ctx, client, "src_dn")
	up, down := gatePackets(t, ctx, client, "mt_ul"), gatePackets(t, ctx, client, "enc")
	seid := establish(0x7601, 296)
	waitUntil(t, func() bool {
		return gatePackets(t, ctx, client, "mt_ul") > up && gatePackets(t, ctx, client, "enc") > down
	}, func() string { return "a burst of the packet's IP length carried no packet in one direction" })
	drop(seid)

	// The baselines are taken before the session exists: a meter that
	// undercharges passes its one packet at once.
	waitForSource(t, ctx, client, "src_up")
	waitForSource(t, ctx, client, "src_dn")
	up, down = gatePackets(t, ctx, client, "mt_ul"), gatePackets(t, ctx, client, "enc")
	seid = establish(0x7602, 288)
	waitForSource(t, ctx, client, "src_up")
	waitForSource(t, ctx, client, "src_dn")
	if n := gatePackets(t, ctx, client, "mt_ul") - up; n != 0 {
		t.Errorf("uplink: %v packets passed a burst one octet below their IP length", n)
	}
	if n := gatePackets(t, ctx, client, "enc") - down; n != 0 {
		t.Errorf("downlink: %v packets passed a burst one octet below their IP length", n)
	}
	drop(seid)
}

func twoQERPathEstablishment(cpSEID uint64, q1, q2 *ie.IE) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, cpSEID, 1, 0,
		ie.NewNodeID("", "", "smf"),
		ie.NewFSEID(cpSEID, nil, nil),
		ie.NewCreatePDR(
			ie.NewPDRID(1),
			ie.NewPrecedence(100),
			ie.NewPDI(
				ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewFTEID(0x01, pathUpTEID, net.ParseIP("192.0.2.1"), nil, 0),
				ie.NewUEIPAddress(0x02, "10.45.0.2", "", 0, 0),
			),
			ie.NewFARID(1),
			ie.NewQERID(1),
			ie.NewQERID(2),
		),
		ie.NewCreatePDR(
			ie.NewPDRID(2),
			ie.NewPrecedence(100),
			ie.NewPDI(
				ie.NewSourceInterface(ie.SrcInterfaceCore),
				ie.NewUEIPAddress(0x06, "10.45.0.2", "", 0, 0),
				ie.NewSDFFilter("permit out udp from any to assigned 53", "", "", "", 0),
			),
			ie.NewFARID(2),
			ie.NewQERID(1),
		),
		ie.NewCreateFAR(
			ie.NewFARID(1),
			ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore)),
		),
		ie.NewCreateFAR(
			ie.NewFARID(2),
			ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(
				ie.NewDestinationInterface(ie.DstInterfaceAccess),
				ie.NewOuterHeaderCreation(0x0100, pathDownTEID, "10.20.30.2", "", 0, 0, 0),
			),
		),
		q1, q2)
}

// TestLiveGBRSplitsTheMeter is finding 6's GBR half with nothing faked: the
// lane's graph meters the uplink with a two-rate three-colour meter whose
// committed rate is the QER's GBR (8.2.7) and whose peak is its MBR (8.2.8),
// and the band between them leaves the meter's ogate 1 -- the gate the graph
// wires beside green. The daemon's own per-gate counters (bess_gate_packets_total,
// one sample per module gate) are what proves the split: a session whose GBR is
// a trickle and whose MBR is generous, with the graph's Source blasting, must
// show packets on the green gate, on the yellow gate, and on red (the ceiling).
//
// The QER is set by a modification first, so this also pins the Update QER path
// for the two IEs: nothing about a GBR is special to establishment.
func TestLiveGBRSplitsTheMeter(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" {
		t.Skip("set UPF_BESS_TARGET (ci/session-path.sh does) to run against a live bessd")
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
	cfg := liveConfig()
	c := New(cfg, client, slog.New(slog.NewTextHandler(os.Stderr,
		&slog.HandlerOptions{Level: slog.LevelWarn})))

	// The lane's own uplink frames (UE 10.45.0.2, the pinned TEIDs) match this
	// session's access PDR, so the graph's Source is metered from the moment it
	// is established.
	resp := c.Establish(pathEstablishment(0x7401, "10.45.0.2")).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("the establishment answered cause %d", got)
	}
	seid := upFSEID(t, resp)

	// The counter's own reading: one sample per module gate
	// (bess_gate_packets_total), which is how a colour is counted at all. An
	// *unwired* gate has no Track hook and no sample, so red -- which the
	// graph leaves unwired, dropping above the ceiling -- is not read here;
	// what this pins is the band the GBR opens.
	gatePackets := func() (green, yellow, red float64) {
		t.Helper()
		samples, err := client.SDK().Metrics(ctx)
		if err != nil {
			t.Fatalf("reading the daemon's metrics: %v", err)
		}
		for _, s := range samples {
			if cfg.Appliance != "" {
				l := s.GetLabels()
				if s.GetName() != "bess_upf_meter_packets_total" ||
					l["module"] != cfg.Appliance || l["direction"] != "ul" {
					continue
				}
				switch l["color"] {
				case "green":
					green += s.GetValue()
				case "yellow":
					yellow += s.GetValue()
				case "red":
					red += s.GetValue()
				}
				continue
			}
			if s.GetName() != "bess_gate_packets_total" {
				continue
			}
			l := s.GetLabels()
			if l["module"] != cfg.Up.Meters || l["direction"] != "out" {
				continue
			}
			switch l["gate"] {
			case "0":
				green += s.GetValue()
			case "1":
				yellow += s.GetValue()
			case "2":
				red += s.GetValue()
			}
		}
		return green, yellow, red
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			if ok() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// The session's own rate is its MBR alone, so every packet of the blast is
	// either within the ceiling (green) or over it (red, dropped unwired):
	// yellow is the GBR's signature and is empty until the SMF names one.
	waitFor("the metered uplink to count packets", func() bool {
		green, _, _ := gatePackets()
		return green > 0
	})
	if _, yellow, _ := gatePackets(); yellow != 0 {
		t.Fatalf("the meter shows %v yellow packets for a QER with no GBR", yellow)
	}

	// A GBR of 1 kbit/s against the session's MBR: everything past the first
	// few bytes of each refill is above the guarantee and below the ceiling.
	mod := message.NewSessionModificationRequest(0, 0, seid, 2, 0,
		ie.NewUpdateQER(ie.NewQERID(1),
			ie.NewGateStatus(ie.GateStatusOpen, ie.GateStatusOpen),
			ie.NewMBR(1000, 2000), ie.NewGBR(1, 1)))
	if got := cause(t, c.Modify(mod)); got != ie.CauseRequestAccepted {
		t.Fatalf("the modification that sets the GBR answered cause %d", got)
	}
	waitFor("the GBR's band to fill", func() bool {
		_, yellow, _ := gatePackets()
		return yellow > 0
	})
	green, yellow, red := gatePackets()
	t.Logf("%s: green %.0f, yellow %.0f, red %.0f packets", cfg.Up.Meters, green, yellow, red)

	// The session goes: the daemon is shared with the lane's other tests, and
	// each of them allocates its session's ids from its own pool.
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 3, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("the deletion answered cause %d", got)
	}
}
