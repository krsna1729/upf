// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
)

// TestLiveScenarioRoutingOnAppliances drives the appliance layouts' egress
// classes that the graph's iface-path lane exercises: UL CL (S8) branch to N6
// and an N9 tunnel, Mode 4 (S11) N9 transit, and 5G VN (S4/S5) re-injection
// into the downlink chain. The frames arrive on the appliance's existing
// relay tap as N3/N9 G-PDUs; what leaves for the peer is read from the same
// tap, or counted at upf's N6 output gate.
func TestLiveScenarioRoutingOnAppliances(t *testing.T) {
	target, tap := os.Getenv("UPF_BESS_TARGET"), os.Getenv("UPF_RELAY_SOCK")
	if target == "" || tap == "" || !liveAppliance() || os.Getenv("UPF_SCENARIO_ROUTING") != "1" {
		t.Skip("set UPF_BESS_TARGET, UPF_RELAY_SOCK, UPF_SCENARIO_ROUTING=1 and UPF_TARGET=appliance|session-major (ci/session-path.sh does)")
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
	cfg, err := scenarioLiveConfig()
	if err != nil {
		t.Fatal(err)
	}
	c := New(cfg, client, quietLogger())
	const peer = "10.20.30.77"

	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: tap, Net: "unixpacket"})
	if err != nil {
		t.Fatalf("connecting to relay tap %s: %v", tap, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	if n, err := conn.Read(buf[:]); err != nil || string(buf[:n]) != "yes\x00" {
		t.Fatalf("relay tap did not confirm the connection: %q, %v", buf[:n], err)
	}
	readTEID := func(want uint32) []byte {
		t.Helper()
		for {
			n, err := conn.Read(buf[:])
			if err != nil {
				t.Fatalf("reading a frame with TEID %#x from relay tap: %v", want, err)
			}
			f := buf[:n]
			if len(f) < 50 || binary.BigEndian.Uint16(f[12:14]) != 0x0800 ||
				binary.BigEndian.Uint16(f[36:38]) != gtpuPort {
				continue
			}
			if binary.BigEndian.Uint32(f[46:50]) == want {
				return append([]byte(nil), f...)
			}
		}
	}
	var seids []uint64
	defer func() {
		for _, seid := range seids {
			if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 3, 0))); got != ie.CauseRequestAccepted {
				t.Errorf("deletion cause %d", got)
			}
		}
	}()
	establish := func(req *message.SessionEstablishmentRequest) uint64 {
		t.Helper()
		resp := c.Establish(req).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("establishment cause %d", got)
		}
		seid := upFSEID(t, resp)
		seids = append(seids, seid)
		return seid
	}
	send := func(f []byte) {
		t.Helper()
		if _, err := conn.Write(f); err != nil {
			t.Fatalf("writing frame: %v", err)
		}
	}

	// S8: one UL CL session, two uplink PDRs. The general port-53 packet
	// leaves the N6 output gate; the branch packet leaves an N9 tunnel to the
	// remote PSA (TEID DLTEID8).
	establish(s8Session(0x4108))
	before := gatePacketsAt(t, ctx, client, "upf", "0")
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x02}, "10.20.30.2", "192.0.2.1",
		scUpTEID8, "10.45.0.8", "8.8.8.8", 5000, 53))
	waitUntil(t, func() bool { return gatePacketsAt(t, ctx, client, "upf", "0") > before },
		func() string { return "the UL CL general branch never reached the N6 output gate" })
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x02}, "10.20.30.2", "192.0.2.1",
		scUpTEID8, "10.45.0.8", "10.46.0.2", 5000, 53))
	got := readTEID(scDLTEID8)
	if src := netip.AddrFrom4([4]byte(got[26:30])); src != netip.MustParseAddr("192.0.2.9") {
		t.Errorf("UL CL N9 branch outer source is %s, want 192.0.2.9", src)
	}
	if dst := netip.AddrFrom4([4]byte(got[30:34])); dst != netip.MustParseAddr(peer) {
		t.Errorf("UL CL N9 branch outer destination is %s, want %s", dst, peer)
	}

	// S11: Mode 4, N9 to N9. The packet arrives on the N9 endpoint's F-TEID
	// and leaves an N9 tunnel to the PSA (TEID PSATEID11).
	establish(s11Session(0x410b))
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x09}, "10.20.30.2", "192.0.2.9",
		scUpTEID11, "10.45.0.11", "8.8.8.8", 5000, 53))
	got = readTEID(scPSATEID11)
	if src := netip.AddrFrom4([4]byte(got[26:30])); src != netip.MustParseAddr("192.0.2.9") {
		t.Errorf("Mode 4 N9 transit outer source is %s, want 192.0.2.9", src)
	}

	// S4 -> S5: 5G VN local switching. S4's uplink FAR names 5G VN Internal
	// and takes REINJECT_DL; S5's PDR matches the re-injected downlink packet
	// and tunnels it to S5's gNB (TEID DLTEID5).
	establish(s4Session(0x4104))
	establish(s5Session(0x4105))
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x02}, "10.20.30.2", "192.0.2.1",
		scUpTEID4, "10.45.0.5", "10.45.0.6", 5000, 5000))
	got = readTEID(scDLTEID5)
	if src := netip.AddrFrom4([4]byte(got[26:30])); src != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("5G VN re-injected downlink outer source is %s, want 192.0.2.1", src)
	}

	// S12 (N19): a member packet arrives over N19, re-injects into vn, and S5
	// tunnels it to UE5; a member packet from S4 re-injects into S12's downlink
	// PDR and leaves toward the other PSA over N19 (TEID N19PeerTEID).
	establish(s12Session(0x410c))
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x09}, "10.20.30.2", "192.0.2.9",
		scN19TEID, "10.45.9.2", "10.45.0.6", 5000, 5000))
	readTEID(scDLTEID5)
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x02}, "10.20.30.2", "192.0.2.1",
		scUpTEID4, "10.45.0.5", "10.45.9.2", 5000, 5000))
	got = readTEID(scN19PeerTEID)
	if dst := netip.AddrFrom4([4]byte(got[30:34])); dst != netip.MustParseAddr(peer) {
		t.Errorf("N19 egress outer destination is %s, want %s", dst, peer)
	}

	// Mode 6: S10 creates an indirect forwarding F-TEID on N4 and forwards
	// what arrives on it to the target UPF; S13's downlink is switched from
	// drop to the target RAN.
	seid10 := establish(s10Session(0x410a))
	mod := message.NewSessionModificationRequest(0, 0, seid10, 2, 0,
		ie.NewCreatePDR(ie.NewPDRID(scForwardingID), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"),
				ie.NewFTEID(0x05, 0, nil, nil, 0),
				ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN3ForDataForwarding)),
			ie.NewOuterHeaderRemoval(0, 0), ie.NewFARID(scForwardingID)),
		ie.NewCreateFAR(append([]*ie.IE{ie.NewFARID(scForwardingID)},
			scForward(ie.DstInterfaceAccess, scTunnel(scForwardTEID))...)...))
	modResp, ok := c.Modify(mod).(*message.SessionModificationResponse)
	if !ok {
		t.Fatal("Mode 6 forwarding modification answered no session-level response")
	}
	if got := cause(t, modResp); got != ie.CauseRequestAccepted {
		t.Fatalf("Mode 6 forwarding modification cause %d", got)
	}
	chosen := forwardingTEID(t, modResp, scForwardingID)
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x02}, "10.20.30.2", "192.0.2.1",
		chosen, "10.45.0.10", "8.8.8.8", 5000, 53))
	got = readTEID(scForwardTEID)
	if dst := netip.AddrFrom4([4]byte(got[30:34])); dst != netip.MustParseAddr(peer) {
		t.Errorf("Mode 6 forwarding outer destination is %s, want %s", dst, peer)
	}

	seid13 := establish(s13Session(0x410d))
	mod = message.NewSessionModificationRequest(0, 0, seid13, 3, 0,
		ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02),
			ie.NewUpdateForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceAccess),
				scTunnel(scDLTEID13))))
	if got := cause(t, c.Modify(mod).(*message.SessionModificationResponse)); got != ie.CauseRequestAccepted {
		t.Fatalf("Mode 6 target downlink switch cause %d", got)
	}
	send(scenarioFrame([]byte{0x02, 0, 0, 0, 0, 0x09}, "10.20.30.2", "192.0.2.9",
		scCoreTEID13, "8.8.8.8", "10.45.0.13", 5000, 53))
	readTEID(scDLTEID13)
	t.Logf("appliance routing: UL CL N9, Mode 4 N9-to-N9, 5G VN re-injection, N19 and Mode 6 delivered to %s", peer)
}

// scenarioLiveConfig is the appliance fixture's session view: the egress table
// ci/ifacepath builds for the graph, with the appliance's n3 and n9 endpoints.
func scenarioLiveConfig() (Config, error) {
	cfg := liveConfig()
	instances, err := routing.New([]routing.Interface{
		{
			Instance: "internet", Domain: 1, NextHop: 1,
			Pool: []netip.Prefix{netip.MustParsePrefix("10.44.0.0/14")},
			Hops: map[routing.Egress]uint32{
				{DestIfc: ie.DstInterfaceCore}:               1,
				{DestIfc: ie.DstInterfaceCore, Tunnel: true}: 3,
			},
		},
		{
			Instance: "vn", Domain: 2,
			Pool: []netip.Prefix{netip.MustParsePrefix("10.44.0.0/14")},
			Hops: map[routing.Egress]uint32{
				{DestIfc: ie.DstInterface5GVNInternal}: 4,
			},
		},
	}, 3)
	if err != nil {
		return Config{}, err
	}
	cfg.Instances = instances
	cfg.Up.NextHop, cfg.Down.NextHop, cfg.AccessNextHop = 1, 2, 2
	cfg.FTEIDEndpoints = []FTEIDEndpoint{
		{ID: 1, ReferencePoint: "n3", TransportRouteDomain: 1,
			SourceInterface: ie.SrcInterfaceAccess, IPv4: netip.MustParseAddr("192.0.2.1")},
		{ID: 2, ReferencePoint: "n9", TransportRouteDomain: 1,
			SourceInterface: ie.SrcInterfaceCore, Instance: "internet", IPv4: netip.MustParseAddr("192.0.2.9")},
	}
	return cfg, nil
}

const (
	scUpTEID4      = 0x11223347
	scUpTEID5      = 0x11223348
	scUpTEID8      = 0x1122334b
	scUpTEID11     = 0x1122334e
	scCoreTEID8    = 0x1122334c
	scCoreTEID11   = 0x1122334f
	scDLTEID4      = 0x55667784
	scDLTEID5      = 0x55667789
	scDLTEID8      = 0x55667788
	scDLTEID11     = 0x5566778d
	scPSATEID11    = 0x5566778c
	scN19TEID      = 0x11223350
	scN19PeerTEID  = 0x5566778e
	scUpTEID10     = 0x1122334d
	scCoreTEID10   = 0x11223351
	scDLTEID10     = 0x5566778b
	scPSATEID10    = 0x5566778f
	scUpTEID13     = 0x11223352
	scCoreTEID13   = 0x11223353
	scDLTEID13     = 0x55667791
	scPSATEID13    = 0x55667790
	scForwardingID = 5
	scForwardTEID  = 0x55aa55aa
	scPeer         = "10.20.30.77"
)

func scForward(dst uint8, extra ...*ie.IE) []*ie.IE {
	return []*ie.IE{
		ie.NewApplyAction(0x02),
		ie.NewForwardingParameters(append([]*ie.IE{ie.NewDestinationInterface(dst)}, extra...)...),
	}
}

func scTunnel(teid uint32) *ie.IE {
	return ie.NewOuterHeaderCreation(0x0100, teid, scPeer, "", 0, 0, 0)
}

func scPDR(id uint16, prec uint32, srcIfc uint8, instance, ue string, ueDst bool,
	sdf string, teid uint32, localIPv4 string, ifaceType uint8, far ...*ie.IE) []*ie.IE {
	flags := uint8(0x02)
	if ueDst {
		flags = 0x06
	}
	pdi := []*ie.IE{ie.NewSourceInterface(srcIfc), ie.NewNetworkInstance(instance)}
	var decap []*ie.IE
	if teid != 0 {
		pdi = append(pdi, ie.NewFTEID(0x01, teid, net.ParseIP(localIPv4), nil, 0))
		decap = append(decap, ie.NewOuterHeaderRemoval(0, 0))
	}
	if ue != "" {
		pdi = append(pdi, ie.NewUEIPAddress(flags, ue, "", 0, 0))
	}
	if sdf != "" {
		pdi = append(pdi, ie.NewSDFFilter(sdf, "", "", "", 0))
	}
	if ifaceType != 0 {
		pdi = append(pdi, ie.NewTGPPInterfaceType(ifaceType))
	}
	pdr := append([]*ie.IE{ie.NewPDRID(id), ie.NewPrecedence(prec), ie.NewPDI(pdi...)}, decap...)
	return []*ie.IE{
		ie.NewCreatePDR(append(pdr, ie.NewFARID(uint32(id)))...),
		ie.NewCreateFAR(append([]*ie.IE{ie.NewFARID(uint32(id))}, far...)...),
	}
}

func scSession(seid uint64, ies ...*ie.IE) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, seid, 1, 0,
		append([]*ie.IE{ie.NewNodeID("", "", "smf"), ie.NewFSEID(seid, nil, nil)}, ies...)...)
}

func s8Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 20, ie.SrcInterfaceAccess, "internet", "10.45.0.8", false,
		"permit out udp from any 53 to assigned", scUpTEID8, "192.0.2.1", 0,
		scForward(ie.DstInterfaceCore)...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterfaceCore, "internet", "10.45.0.8", true,
		"permit out udp from any to assigned 53", 0, "", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID8))...)...)
	ies = append(ies, scPDR(3, 100, ie.SrcInterfaceCore, "internet", "10.45.0.8", true,
		"permit out udp from 10.46.0.2 53 to assigned", scCoreTEID8, "192.0.2.9", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID8))...)...)
	ies = append(ies, scPDR(4, 10, ie.SrcInterfaceAccess, "internet", "10.45.0.8", false,
		"permit out udp from 10.46.0.2 53 to assigned", scUpTEID8, "192.0.2.1", 0,
		scForward(ie.DstInterfaceCore, scTunnel(scDLTEID8))...)...)
	return scSession(seid, ies...)
}

func s11Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceAccess, "internet", "", false, "",
		scUpTEID11, "192.0.2.9", ie.TGPPInterfaceTypeN9,
		scForward(ie.DstInterfaceCore, scTunnel(scPSATEID11))...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterfaceCore, "internet", "", false, "",
		scCoreTEID11, "192.0.2.9", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID11),
			ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN9))...)...)
	return scSession(seid, ies...)
}

func s4Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceAccess, "vn", "10.45.0.5", false,
		"permit out udp from any 5000 to assigned", scUpTEID4, "192.0.2.1", 0,
		scForward(ie.DstInterface5GVNInternal)...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterfaceCore, "vn", "10.45.0.5", true,
		"permit out udp from any to assigned 53", 0, "", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID4))...)...)
	return scSession(seid, ies...)
}

func s10Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceAccess, "internet", "10.45.0.10", false,
		"permit out udp from any 53 to assigned", scUpTEID10, "192.0.2.1", 0,
		scForward(ie.DstInterfaceCore, scTunnel(scPSATEID10))...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterfaceCore, "internet", "10.45.0.10", true,
		"permit out udp from any to assigned 53", scCoreTEID10, "192.0.2.9", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID10))...)...)
	return scSession(seid, ies...)
}

func s13Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceAccess, "internet", "10.45.0.13", false,
		"permit out udp from any 53 to assigned", scUpTEID13, "192.0.2.1", 0,
		scForward(ie.DstInterfaceCore, scTunnel(scPSATEID13))...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterfaceCore, "internet", "10.45.0.13", true,
		"permit out udp from any to assigned 53", scCoreTEID13, "192.0.2.9", 0,
		ie.NewApplyAction(0x01))...)
	return scSession(seid, ies...)
}

func forwardingTEID(t *testing.T, resp *message.SessionModificationResponse, wantID uint16) uint32 {
	t.Helper()
	for _, c := range resp.CreatedPDR {
		children, err := c.CreatedPDR()
		if err != nil {
			t.Fatal(err)
		}
		var id uint16
		var teid uint32
		for _, ch := range children {
			switch ch.Type {
			case ie.PDRID:
				id, _ = ch.PDRID()
			case ie.FTEID:
				if f, err := ch.FTEID(); err == nil {
					teid = f.TEID
				}
			}
		}
		if id == wantID && teid != 0 {
			return teid
		}
	}
	t.Fatalf("the modification answer names no Created PDR %d with a chosen TEID", wantID)
	return 0
}

func s12Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceCore, "internet", "", false, "",
		scN19TEID, "192.0.2.9", ie.TGPPInterfaceTypeN19,
		scForward(ie.DstInterface5GVNInternal, ie.NewNetworkInstance("vn"))...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterface5GVNInternal, "vn", "10.45.9.2", true, "",
		0, "", 0,
		scForward(ie.DstInterfaceCore, scTunnel(scN19PeerTEID),
			ie.NewNetworkInstance("internet"), ie.NewTGPPInterfaceType(ie.TGPPInterfaceTypeN19))...)...)
	return scSession(seid, ies...)
}

func s5Session(seid uint64) *message.SessionEstablishmentRequest {
	ies := scPDR(1, 100, ie.SrcInterfaceAccess, "vn", "10.45.0.6", false,
		"permit out udp from any 6000 to assigned", scUpTEID5, "192.0.2.1", 0,
		scForward(ie.DstInterface5GVNInternal)...)
	ies = append(ies, scPDR(2, 100, ie.SrcInterface5GVNInternal, "vn", "10.45.0.6", true,
		"permit out udp from any to assigned 5000", 0, "", 0,
		scForward(ie.DstInterfaceAccess, scTunnel(scDLTEID5))...)...)
	return scSession(seid, ies...)
}

func scenarioFrame(dstMAC []byte, outerSrc, outerDst string, teid uint32,
	innerSrc, innerDst string, srcPort, dstPort uint16) []byte {
	inner := make([]byte, 20+8+4)
	inner[0] = 0x45
	binary.BigEndian.PutUint16(inner[2:4], uint16(len(inner)))
	inner[8], inner[9] = 64, 17
	copy(inner[12:16], netip.MustParseAddr(innerSrc).AsSlice())
	copy(inner[16:20], netip.MustParseAddr(innerDst).AsSlice())
	binary.BigEndian.PutUint16(inner[10:12], ipv4Checksum(inner[:20]))
	binary.BigEndian.PutUint16(inner[20:22], srcPort)
	binary.BigEndian.PutUint16(inner[22:24], dstPort)
	binary.BigEndian.PutUint16(inner[24:26], 12)
	copy(inner[28:], "ping")

	frame := make([]byte, 14+20+8+8+len(inner))
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(frame)-14))
	ip[8], ip[9] = 64, 17
	copy(ip[12:16], netip.MustParseAddr(outerSrc).AsSlice())
	copy(ip[16:20], netip.MustParseAddr(outerDst).AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))
	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[0:2], gtpuPort)
	binary.BigEndian.PutUint16(udp[2:4], gtpuPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+8+len(inner)))
	gtp := frame[42:50]
	gtp[0], gtp[1] = 0x30, 0xff
	binary.BigEndian.PutUint16(gtp[2:4], uint16(len(inner)))
	binary.BigEndian.PutUint32(gtp[4:8], teid)
	copy(frame[50:], inner)
	return frame
}
