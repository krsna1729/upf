package n4

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

type nodeReportPacket struct {
	wire []byte
	to   net.Addr
}

type nodeReportSocket struct {
	net.PacketConn
	writes chan nodeReportPacket
}

func (s *nodeReportSocket) WriteTo(b []byte, to net.Addr) (int, error) {
	s.writes <- nodeReportPacket{bytes.Clone(b), to}
	return len(b), nil
}

func (s *nodeReportSocket) next(t *testing.T) (nodeReportPacket, message.Message) {
	t.Helper()
	select {
	case p := <-s.writes:
		m, err := message.Parse(p.wire)
		if err != nil {
			t.Fatal(err)
		}
		return p, m
	case <-time.After(time.Second):
		t.Fatal("no PFCP datagram sent")
		return nodeReportPacket{}, nil
	}
}

func handleNodeReportTestMessage(t *testing.T, s *Server, msg message.Message, from net.Addr) {
	t.Helper()
	wire := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(wire); err != nil {
		t.Fatal(err)
	}
	s.handle(wire, from)
}

func TestNodePathReportsUseAssociatedSMFAndCorrelateResponses(t *testing.T) {
	const upfID, smfID = "192.0.2.1", "smf.example"
	s, err := New(Config{NodeID: upfID, Listen: "127.0.0.1:0", ReportTimeout: 100 * time.Millisecond,
		ReportRetries: 4, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	socket := &nodeReportSocket{writes: make(chan nodeReportPacket, 16)}
	s.conn = socket
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	setupFrom := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 40123}
	reportTo := &net.UDPAddr{IP: setupFrom.IP, Port: 8805}
	identity := ie.NewNodeID("", "", smfID)
	stamp := time.Now().Truncate(time.Second)
	associate := func(seq uint32) uint64 {
		t.Helper()
		handleNodeReportTestMessage(t, s, message.NewAssociationSetupRequest(seq, identity, ie.NewRecoveryTimeStamp(stamp)), setupFrom)
		p, msg := socket.next(t)
		if !sameAddr(p.to, setupFrom) || msg.MessageType() != message.MsgTypeAssociationSetupResponse {
			t.Fatalf("bad setup response: %v to %v", msg, p.to)
		}
		return s.Association()
	}
	association := associate(1)
	type answer struct {
		cause uint8
		err   error
	}
	start := func(generation uint64, remote netip.Addr, network string, recovery bool) <-chan answer {
		ch := make(chan answer, 1)
		go func() {
			cause, err := s.ReportPath(ctx, generation, remote, network, recovery)
			ch <- answer{cause, err}
		}()
		return ch
	}
	await := func(ch <-chan answer) answer {
		t.Helper()
		select {
		case got := <-ch:
			return got
		case <-ctx.Done():
			t.Fatal("node report result timed out")
			return answer{}
		}
	}
	readReport := func() (nodeReportPacket, *message.NodeReportRequest) {
		t.Helper()
		p, msg := socket.next(t)
		r, ok := msg.(*message.NodeReportRequest)
		if !ok || !sameAddr(reportTo, p.to) || r.HasSEID() || r.HasFO() || r.NodeID == nil || r.NodeReportType == nil {
			t.Fatalf("not a node report to the associated SMF's UDP 8805: %v to %v", msg, p.to)
		}
		if id, err := r.NodeID.NodeID(); err != nil || id != upfID {
			t.Fatalf("report Node ID = %q, err=%v", id, err)
		}
		return p, r
	}
	respond := func(seq uint32, id *ie.IE, cause uint8, from net.Addr) {
		t.Helper()
		handleNodeReportTestMessage(t, s, message.NewNodeReportResponse(seq, id, ie.NewCause(cause), nil), from)
	}
	remote4 := netip.MustParseAddr("203.0.113.41")
	pending := start(association, remote4, "transport-a", false)
	original, report := readReport()
	if !bytes.Equal(report.NodeReportType.Payload, []byte{0x01}) || report.UserPlanePathFailureReport == nil || report.UserPlanePathRecoveryReport != nil {
		t.Fatalf("not a UPFR: %+v", report)
	}
	peerIE, err := report.UserPlanePathFailureReport.RemoteGTPUPeer()
	if err != nil || !peerIE.IPv4Address.Equal(remote4.AsSlice()) || peerIE.NetworkInstance != "transport-a" {
		t.Fatalf("UPFR peer = %+v, err=%v", peerIE, err)
	}
	seq := report.Sequence()
	respond(seq, identity, ie.CauseRequestRejected, setupFrom) // right IP, wrong UDP source
	respond(seq, identity, ie.CauseRequestRejected, &net.UDPAddr{IP: net.ParseIP("192.0.2.21"), Port: 8805})
	respond(seq+1, identity, ie.CauseRequestRejected, reportTo) // unsolicited sequence
	respond(seq, ie.NewNodeID("", "", "alien.example"), ie.CauseRequestRejected, reportTo)
	respond(seq, nil, ie.CauseRequestRejected, reportTo)
	retry, _ := readReport()
	if !bytes.Equal(original.wire, retry.wire) {
		t.Fatalf("retransmission changed bytes: %x != %x", retry.wire, original.wire)
	}
	respond(seq, identity, ie.CauseRequestAccepted, reportTo)
	if got := await(pending); got.err != nil || got.cause != ie.CauseRequestAccepted {
		t.Fatalf("valid response not accepted: %+v", got)
	}

	remote6 := netip.MustParseAddr("2001:db8::41")
	pending = start(association, remote6, "", true)
	_, report = readReport()
	if !bytes.Equal(report.NodeReportType.Payload, []byte{0x02}) || report.UserPlanePathRecoveryReport == nil || report.UserPlanePathFailureReport != nil {
		t.Fatalf("not a UPRR: %+v", report)
	}
	peerIE, err = report.UserPlanePathRecoveryReport.RemoteGTPUPeer()
	if err != nil || !peerIE.IPv6Address.Equal(remote6.AsSlice()) {
		t.Fatalf("UPRR peer = %+v, err=%v", peerIE, err)
	}
	respond(seq, identity, ie.CauseRequestAccepted, reportTo) // previous transaction
	respond(report.Sequence(), identity, ie.CauseRequestRejected, reportTo)
	if got := await(pending); got.err != nil || got.cause != ie.CauseRequestRejected {
		t.Fatalf("explicit refusal was not the report outcome: %+v", got)
	}

	pending = start(association, remote4, "", false)
	_, old := readReport()
	stamp = stamp.Add(time.Second)
	newAssociation := associate(2) // same UDP endpoint, different SMF recovery stamp
	if newAssociation == association || await(pending).err == nil {
		t.Fatal("SMF restart left the previous association's report in flight")
	}
	if got := await(start(association, remote4, "", false)); got.err == nil {
		t.Fatal("an old path transition leaked to the replacement association")
	}
	pending = start(newAssociation, remote4, "", false)
	_, report = readReport()
	respond(old.Sequence(), identity, ie.CauseRequestRejected, reportTo)
	respond(report.Sequence(), identity, ie.CauseRequestAccepted, reportTo)
	if got := await(pending); got.err != nil || got.cause != ie.CauseRequestAccepted {
		t.Fatalf("old association response interfered with a new report: %+v", got)
	}
}

func TestFSEIDAddressesUseTheFailedPeersFamily(t *testing.T) {
	for _, tc := range []struct {
		name   string
		addr   *net.UDPAddr
		wantV4 string
		wantV6 string
	}{
		{name: "IPv4", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 8805}, wantV4: "192.0.2.10"},
		{name: "IPv6", addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: 8805}, wantV6: "2001:db8::10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := fseidAddresses(tc.addr)
			if tc.wantV4 == "" {
				if v4 != nil {
					t.Errorf("IPv4 address = %v, want none", v4)
				}
			} else if !v4.Equal(net.ParseIP(tc.wantV4)) {
				t.Errorf("IPv4 address = %v, want %s", v4, tc.wantV4)
			}
			if tc.wantV6 == "" {
				if v6 != nil {
					t.Errorf("IPv6 address = %v, want none", v6)
				}
			} else if !v6.Equal(net.ParseIP(tc.wantV6)) {
				t.Errorf("IPv6 address = %v, want %s", v6, tc.wantV6)
			}
		})
	}
}

func TestNodePathReportStopsAtItsRetryLimit(t *testing.T) {
	s, err := New(Config{NodeID: "192.0.2.1", Listen: "127.0.0.1:0", ReportTimeout: 2 * time.Millisecond, ReportRetries: 2,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	socket := &nodeReportSocket{writes: make(chan nodeReportPacket, 16)}
	s.conn = socket
	from := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 8805}
	handleNodeReportTestMessage(t, s, message.NewAssociationSetupRequest(1, ie.NewNodeID("192.0.2.20", "", "")), from)
	socket.next(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := s.ReportPath(ctx, s.Association(), netip.MustParseAddr("203.0.113.41"), "", false); err == nil {
		t.Fatal("an unanswered report was declared delivered")
	}
	if got := len(socket.writes); got != 2 {
		t.Fatalf("report sent %d attempts, want 2", got)
	}
}
