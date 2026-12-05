// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
)

func TestGTPUPathMembershipFollowsCommittedTunnels(t *testing.T) {
	cfg := testConfig()
	type delta struct{ removed, added []TransportPath }
	var events []delta
	cfg.TransportPaths = func(removed, added []TransportPath) {
		events = append(events, delta{slices.Clone(removed), slices.Clone(added)})
	}
	a := TransportPath{Domain: 1, Local: cfg.FTEIDEndpoints[0].IPv4, Remote: netip.MustParseAddr("10.20.30.2")}
	b := a
	b.Remote = netip.MustParseAddr("10.20.30.9")
	wantDelta := func(remove, add []TransportPath) {
		t.Helper()
		if len(events) != 1 || !slices.Equal(events[0].removed, remove) || !slices.Equal(events[0].added, add) {
			t.Fatalf("path changes = %+v, want removed=%+v added=%+v", events, remove, add)
		}
		events = events[:0]
	}
	rec := &recorder{}
	c := New(cfg, rec, quietLogger())
	r := c.Establish(establishment(0x6002, "10.45.0.10")).(*message.SessionEstablishmentResponse)
	seid := upFSEID(t, r)
	wantDelta(nil, []TransportPath{a})
	modify := func(seq, teid uint32, remote netip.Addr) uint8 {
		t.Helper()
		return cause(t, c.Modify(message.NewSessionModificationRequest(0, 0, seid, seq, 0,
			ie.NewUpdateFAR(ie.NewFARID(2), ie.NewUpdateForwardingParameters(
				ie.NewOuterHeaderCreation(0x0100, teid, remote.String(), "", 0, 0, 0))))))
	}
	if modify(2, 0x99887766, a.Remote) != ie.CauseRequestAccepted || len(events) != 0 {
		t.Fatalf("a TEID-only update changed the path: %+v", events)
	}
	rec.fail = &bess.RejectedError{}
	if modify(3, 0x99887766, b.Remote) == ie.CauseRequestAccepted || len(events) != 0 {
		t.Fatalf("a refused modification changed the path: %+v", events)
	}
	rec.fail = nil
	if modify(4, 0x99887766, b.Remote) != ie.CauseRequestAccepted {
		t.Fatal("failed to replace the session's peer")
	}
	wantDelta([]TransportPath{a}, []TransportPath{b})
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 5, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("deletion returned cause %d", got)
	}
	wantDelta([]TransportPath{b}, nil)
}

func TestGTPUPathEchoUsesRoutedDomainSocketAndWireHeader(t *testing.T) {
	cfg := testConfig()
	cfg.EndMarker = endMarkerBase()
	a := TransportPath{Domain: 1, Local: cfg.FTEIDEndpoints[0].IPv4, Remote: netip.MustParseAddr("192.0.2.2")}
	b := TransportPath{Domain: 2, Local: netip.MustParseAddr("2001:db8:2::1"), Remote: netip.MustParseAddr("2001:db8:2::2")}
	cfg.FTEIDEndpoints = append(cfg.FTEIDEndpoints, FTEIDEndpoint{ID: 2, ReferencePoint: "n9",
		TransportRouteDomain: 2, SourceInterface: ie.SrcInterfaceCore, IPv6: b.Local})
	c := New(cfg, &recorder{}, quietLogger())
	for _, path := range []TransportPath{a, b} {
		injection := c.target.EndMarkerSocket(path.Domain)
		frames := endMarkerListener(t, injection)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := c.SendPathEcho(ctx, path, 0xaced); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.forgetTransportSocket(injection, c.endMarkerConns[injection]) })
		var frame []byte
		select {
		case frame = <-frames:
		case <-ctx.Done():
			t.Fatalf("no Echo Request on domain %d", path.Domain)
		}
		udp, src, dst := 34, 26, 30
		if path.Local.Is6() {
			udp, src, dst = 54, 22, 38
		}
		n := path.Local.BitLen() / 8
		if len(frame) < udp+20 || !bytes.Equal(frame[src:src+n], path.Local.AsSlice()) ||
			!bytes.Equal(frame[dst:dst+n], path.Remote.AsSlice()) {
			t.Fatalf("wrong outer addresses on domain %d: %x", path.Domain, frame)
		}
		dgram := frame[udp : udp+20]
		if !bytes.Equal(dgram[:6], []byte{0x08, 0x68, 0x08, 0x68, 0, 20}) ||
			!bytes.Equal(dgram[8:], []byte{0x32, 1, 0, 4, 0, 0, 0, 0, 0xac, 0xed, 0, 0}) {
			t.Fatalf("malformed Echo Request: %x", dgram)
		}
		if path.Local.Is6() {
			checksum := binary.BigEndian.Uint16(dgram[6:8])
			clear(dgram[6:8])
			if checksum == 0 || ipv6UDPChecksum(path.Local, path.Remote, dgram) != checksum {
				t.Fatalf("invalid IPv6 UDP checksum: %#04x", checksum)
			}
		}
	}
}
