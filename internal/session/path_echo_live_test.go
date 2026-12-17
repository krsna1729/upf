// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/krsna1729/upf/internal/bess"
)

func TestLivePathEchoUsesTheTransportRouter(t *testing.T) {
	target, tap := os.Getenv("UPF_BESS_TARGET"), os.Getenv("UPF_ECHO_PEER_SOCK")
	if target == "" || tap == "" {
		t.Skip("run UPF_GTPU_ECHO=1 ci/session-path.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := bess.Dial(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cfg := liveConfig()
	cfg.EndMarker = os.Getenv("UPF_END_MARKER_SOCK")
	c := New(cfg, client, slog.Default())
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: tap, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var buf [128]byte
	if n, err := conn.Read(buf[:]); err != nil || string(buf[:n]) != "yes\x00" {
		t.Fatalf("the GTP-U peer tap did not connect: %q, %v", buf[:n], err)
	}
	local, remote := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.20.30.2")
	path := TransportPath{Domain: 1, Local: local, Remote: remote}
	const seq = 0x1234
	before := time.Now()
	if err := c.SendPathEcho(ctx, path, seq); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	// IPv4 TTL 63 proves it crossed the transport Router. The exact UDP
	// endpoints and GTP header prove it is an Echo, not a G-PDU or End Marker.
	if n < 54 || buf[22] != 63 || !bytes.Equal(buf[26:34], []byte{192, 0, 2, 1, 10, 20, 30, 2}) ||
		!bytes.Equal(buf[34:38], []byte{0x08, 0x68, 0x08, 0x68}) ||
		!bytes.Equal(buf[42:54], []byte{0x32, 1, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0}) {
		t.Fatalf("unexpected routed Echo Request: %x", buf[:n])
	}
	response, err := routedGTPFrame(local, remote, []byte{0x32, 2, 0, 6, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 14, 0})
	if err != nil {
		t.Fatal(err)
	}
	if liveAppliance() {
		// The appliance matches N3 ingress by destination MAC; the graph's
		// decap path ignores the Ethernet header.
		copy(response[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
		copy(response[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	}
	if _, err := conn.Write(response); err != nil {
		t.Fatal(err)
	}
	drainModule := "echo_err"
	if liveAppliance() {
		drainModule = "upf"
	}
	for {
		got, dropped, err := client.DrainEchoResponses(ctx, drainModule)
		if err != nil || dropped != 0 {
			t.Fatalf("draining Echo responses: dropped %d, %v", dropped, err)
		}
		if len(got) == 0 {
			continue
		}
		if len(got) != 1 || got[0].EndpointID != 1 || got[0].Sequence != seq ||
			got[0].Local != local || got[0].Remote != remote || got[0].Received.Before(before) {
			t.Fatalf("unexpected Echo Response event: %+v", got)
		}
		break
	}
}
