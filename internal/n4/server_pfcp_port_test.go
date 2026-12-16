// SPDX-License-Identifier: BSD-3-Clause

package n4

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestUpfInitiatedRequestsUseThePeersPFCPPort covers the peer shape whose
// Requests come from a locally allocated port while its PFCP endpoint is 8805
// (TS 29.244 4.2.2-4.2.3): heartbeats and reports go to 8805, and their
// answers, which come from 8805, match the pending exchange.
func TestUpfInitiatedRequestsUseThePeersPFCPPort(t *testing.T) {
	s, err := New(Config{
		NodeID:         "192.0.2.1",
		Listen:         "127.0.0.1:0",
		ReportTimeout:  100 * time.Millisecond,
		ReportRetries:  1,
		HeartbeatEvery: time.Hour,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	socket := &nodeReportSocket{writes: make(chan nodeReportPacket, 16)}
	s.conn = socket

	peerSource := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 40123}
	peerPFCP := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: pfcpRequestPort}
	handleNodeReportTestMessage(t, s, message.NewAssociationSetupRequest(1,
		ie.NewNodeID("192.0.2.20", "", ""), ie.NewRecoveryTimeStamp(time.Now())), peerSource)
	pkt, msg := socket.next(t)
	if msg.MessageType() != message.MsgTypeAssociationSetupResponse || !sameAddr(pkt.to, peerSource) {
		t.Fatalf("setup response sent to %v (%s), want the request's source %v",
			pkt.to, msg.MessageTypeName(), peerSource)
	}

	s.mu.Lock()
	p := s.peers["192.0.2.20"]
	s.mu.Unlock()
	if p == nil {
		t.Fatal("association not recorded")
	}

	s.fire(p, actionHeartbeat)
	pkt, msg = socket.next(t)
	req, ok := msg.(*message.HeartbeatRequest)
	if !ok {
		t.Fatalf("got %s, want a Heartbeat Request", msg.MessageTypeName())
	}
	if !sameAddr(pkt.to, peerPFCP) {
		t.Fatalf("heartbeat request sent to %v, want the peer's PFCP port %v", pkt.to, peerPFCP)
	}
	handleNodeReportTestMessage(t, s, message.NewHeartbeatResponse(req.Sequence(),
		ie.NewRecoveryTimeStamp(time.Now())), peerPFCP)
	s.mu.Lock()
	pending := p.pending
	s.mu.Unlock()
	if pending != nil {
		t.Fatalf("heartbeat answer from %v left request %d pending", peerPFCP, pending.seq)
	}

	type reportResult struct {
		answer ReportAnswer
		err    error
	}
	done := make(chan reportResult, 1)
	go func() {
		answer, err := s.Report(context.Background(), 0x1122, ie.NewReportType(0, 0, 1, 0))
		done <- reportResult{answer, err}
	}()
	pkt, msg = socket.next(t)
	report, ok := msg.(*message.SessionReportRequest)
	if !ok {
		t.Fatalf("got %s, want a Session Report Request", msg.MessageTypeName())
	}
	if !sameAddr(pkt.to, peerPFCP) {
		t.Fatalf("session report sent to %v, want the peer's PFCP port %v", pkt.to, peerPFCP)
	}
	handleNodeReportTestMessage(t, s, message.NewSessionReportResponse(0, 0, report.SEID(), report.Sequence(), 0,
		ie.NewCause(ie.CauseRequestAccepted)), peerPFCP)
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Report: %v", got.err)
		}
		if got.answer.Cause != ie.CauseRequestAccepted {
			t.Fatalf("report answer cause = %d, want accepted", got.answer.Cause)
		}
	case <-time.After(time.Second):
		t.Fatal("Report did not finish after the answer from the PFCP port")
	}
}
