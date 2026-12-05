// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"log/slog"
	"net"
	"os"
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
)

// The fixture sends 2001:db8:45::2 in both directions. The SMF deliberately
// provisions a different interface identifier within that /64.
func TestLiveDualStackSubscriberCarriesIPv6(t *testing.T) {
	target := os.Getenv("UPF_BESS_TARGET")
	if target == "" || os.Getenv("UPF_SUBSCRIBER_IPV6") != "1" {
		t.Skip("run UPF_SUBSCRIBER_IPV6=1 ci/session-path.sh")
	}
	ctx := context.Background()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cfg := liveConfig()
	if liveAppliance() {
		cfg.Up.PDRFields, cfg.Down.PDRFields = nil, nil
	} else {
		cfg.Up.PDRFields = []Field{SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, SrcPort, DstPort, FlowKey}
		cfg.Down.PDRFields = append(append([]Field(nil), cfg.Up.PDRFields...), RouteDomain)
	}
	c := New(cfg, client, slog.Default())

	up := func(prefix string) *ie.IE {
		return ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
			ie.NewFTEID(0x01, pathUpTEID, net.ParseIP("192.0.2.1"), nil, 0),
			ie.NewUEIPAddress(0x03, "10.45.0.2", prefix, 0, 0))
	}
	down := func(prefix string) *ie.IE {
		return ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore),
			ie.NewUEIPAddress(0x07, "10.45.0.2", prefix, 0, 0))
	}
	accept := func(phase string, resp message.Message) {
		t.Helper()
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("%s: cause %d", phase, got)
		}
	}
	counts := func() [2]float64 {
		return [2]float64{gatePackets(t, ctx, client, "rt"), gatePackets(t, ctx, client, "enc")}
	}
	stopped := func(phase string) {
		t.Helper()
		waitForSource(t, ctx, client, "src_up") // drain packets admitted before the publication
		before := counts()
		waitForSource(t, ctx, client, "src_up")
		waitForSource(t, ctx, client, "src_dn")
		if after := counts(); after != before {
			t.Fatalf("%s forwarded outside the installed IPv6 prefix: %v → %v", phase, before, after)
		}
	}
	forwarding := func(before [2]float64) {
		t.Helper()
		waitUntil(t, func() bool {
			got := counts()
			return got[0] > before[0] && got[1] > before[1]
		}, func() string { return "IPv6 packets did not leave both directions" })
	}

	stopped("before establishment")
	before := counts()
	req := pathEstablishment(0x4466, "10.45.0.2")
	req.CreatePDR[0] = ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		up("2001:db8:45::dead"), ie.NewFARID(1), ie.NewQERID(1))
	req.CreatePDR[1] = ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(100),
		down("2001:db8:45::dead"), ie.NewFARID(2))
	resp := c.Establish(req).(*message.SessionEstablishmentResponse)
	accept("establish", resp)
	seid := upFSEID(t, resp)
	forwarding(before)
	accept("move prefixes", c.Modify(message.NewSessionModificationRequest(0, 0, seid, 2, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1), up("2001:db8:46::dead")),
		ie.NewUpdatePDR(ie.NewPDRID(2), down("2001:db8:46::dead")))))
	stopped("after moving the prefixes")
	before = counts()
	accept("restore prefixes", c.Modify(message.NewSessionModificationRequest(0, 0, seid, 3, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1), up("2001:db8:45::dead")),
		ie.NewUpdatePDR(ie.NewPDRID(2), down("2001:db8:45::dead")))))
	forwarding(before)
	accept("delete", c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 4, 0)))
	stopped("after deletion")
}
