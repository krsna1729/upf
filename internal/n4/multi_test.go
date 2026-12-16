package n4_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/n4"
)

type peerRecorder struct {
	mu      sync.Mutex
	peer    []string
	calls   []string
	ended   []string
	reports map[uint64]string
}

func newPeerRecorder() *peerRecorder {
	return &peerRecorder{reports: map[uint64]string{}}
}

func (r *peerRecorder) record(call string) {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
}

func (r *peerRecorder) Establish(*message.SessionEstablishmentRequest) message.Message {
	r.record("legacy-establish")
	return message.NewSessionEstablishmentResponse(0, 0, 0x1122, 0, 0,
		ie.NewNodeID(upfID, "", ""), ie.NewCause(ie.CauseRequestAccepted))
}

func (r *peerRecorder) Modify(*message.SessionModificationRequest) message.Message {
	r.record("legacy-modify")
	return message.NewSessionModificationResponse(0, 0, 0x1122, 0, 0, ie.NewCause(ie.CauseRequestAccepted))
}

func (r *peerRecorder) Delete(*message.SessionDeletionRequest) message.Message {
	r.record("legacy-delete")
	return message.NewSessionDeletionResponse(0, 0, 0x1122, 0, 0, ie.NewCause(ie.CauseRequestAccepted))
}

func (*peerRecorder) ResponseSEID(localSEID uint64) uint64 { return localSEID }

func (r *peerRecorder) AssociationEnded(reason string) {
	r.mu.Lock()
	r.ended = append(r.ended, "legacy:"+reason)
	r.mu.Unlock()
}

func (r *peerRecorder) EstablishFrom(peer string, _ *message.SessionEstablishmentRequest) message.Message {
	r.mu.Lock()
	r.peer = append(r.peer, "establish:"+peer)
	r.calls = append(r.calls, "establish:"+peer)
	r.mu.Unlock()
	return message.NewSessionEstablishmentResponse(0, 0, 0x1122, 0, 0,
		ie.NewNodeID(upfID, "", ""), ie.NewCause(ie.CauseRequestAccepted))
}

func (r *peerRecorder) ModifyFrom(peer string, _ *message.SessionModificationRequest) message.Message {
	r.record("modify:" + peer)
	return message.NewSessionModificationResponse(0, 0, 0x1122, 0, 0, ie.NewCause(ie.CauseRequestAccepted))
}

func (r *peerRecorder) DeleteFrom(peer string, _ *message.SessionDeletionRequest) message.Message {
	r.record("delete:" + peer)
	return message.NewSessionDeletionResponse(0, 0, 0x1122, 0, 0, ie.NewCause(ie.CauseRequestAccepted))
}

func (r *peerRecorder) AssociationEndedFrom(peer, reason string) {
	r.mu.Lock()
	r.ended = append(r.ended, peer+":"+reason)
	r.mu.Unlock()
}

func (r *peerRecorder) ReportPeer(cpSEID uint64) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	peer, ok := r.reports[cpSEID]
	return peer, ok
}

func (r *peerRecorder) callsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func (r *peerRecorder) endedSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ended...)
}

func associatePeer(t *testing.T, conn *net.UDPConn, seq uint32, nodeID, smfSet string) *message.AssociationSetupResponse {
	t.Helper()
	ies := []*ie.IE{ie.NewNodeID(nodeID, "", ""), ie.NewRecoveryTimeStamp(time.Now())}
	if smfSet != "" {
		ies = append(ies, ie.NewSMFSetID(smfSet))
	}
	sendMsg(t, conn, message.NewAssociationSetupRequest(seq, ies...))
	resp, ok := recvMsg(t, conn, waitFor).(*message.AssociationSetupResponse)
	if !ok {
		t.Fatalf("no Association Setup Response")
	}
	return resp
}

func associationCause(t *testing.T, resp *message.AssociationSetupResponse) uint8 {
	t.Helper()
	if resp.Cause == nil {
		t.Fatalf("Association Setup Response has no Cause")
	}
	cause, err := resp.Cause.Cause()
	if err != nil {
		t.Fatalf("cause: %v", err)
	}
	return cause
}

func TestMultiSMFAssociationsShareOneSetAndEndSeparately(t *testing.T) {
	h := newPeerRecorder()
	srv, addr := startServer(t, n4.Config{
		Sessions:           h,
		UPFunctionFeatures: [4]uint8{0, 0, 0, n4.MPAS},
	})
	first := connect(t, addr)
	second := connect(t, addr)
	third := connect(t, addr)

	response := associatePeer(t, first, 1, "192.0.2.10", "smf-set.example")
	if got := associationCause(t, response); got != ie.CauseRequestAccepted {
		t.Fatalf("first association cause = %d, want accepted", got)
	}
	if response.UPFunctionFeatures == nil || !response.UPFunctionFeatures.HasMPAS() {
		t.Fatal("Association Setup Response does not advertise MPAS")
	}
	response = associatePeer(t, second, 2, "192.0.2.11", "smf-set.example")
	if got := associationCause(t, response); got != ie.CauseRequestAccepted {
		t.Fatalf("second association in the same SMF set cause = %d, want accepted", got)
	}
	// A different SMF set, or no set, cannot join the first association's set.
	response = associatePeer(t, third, 3, "192.0.2.12", "other-set.example")
	if got := associationCause(t, response); got != ie.CauseRequestRejected {
		t.Fatalf("different SMF set cause = %d, want rejected", got)
	}
	response = associatePeer(t, third, 4, "192.0.2.12", "")
	if got := associationCause(t, response); got != ie.CauseRequestRejected {
		t.Fatalf("second association without SMF Set ID cause = %d, want rejected", got)
	}

	// The session layer receives the association that sent each request.
	newEstablishment := func() *message.SessionEstablishmentRequest {
		return message.NewSessionEstablishmentRequest(0, 0, 0x7001, 9, 0,
			ie.NewNodeID("192.0.2.10", "", ""), ie.NewFSEID(0x7001, nil, nil))
	}
	sendMsg(t, first, newEstablishment())
	if _, ok := recvMsg(t, first, waitFor).(*message.SessionEstablishmentResponse); !ok {
		t.Fatal("no session response for the first association")
	}
	sendMsg(t, second, newEstablishment())
	if _, ok := recvMsg(t, second, waitFor).(*message.SessionEstablishmentResponse); !ok {
		t.Fatal("no session response for the second association")
	}
	calls := h.callsSnapshot()
	if len(calls) != 2 || calls[0] != "establish:192.0.2.10" || calls[1] != "establish:192.0.2.11" {
		t.Fatalf("session handler calls = %v", calls)
	}

	// Releasing one SMF ends only that association's sessions.
	sendMsg(t, second, message.NewAssociationReleaseRequest(5, ie.NewNodeID("192.0.2.11", "", "")))
	if _, ok := recvMsg(t, second, waitFor).(*message.AssociationReleaseResponse); !ok {
		t.Fatal("no Association Release Response")
	}
	var ended []string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ended = h.endedSnapshot()
		if len(ended) != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(ended) != 1 || ended[0] != "192.0.2.11:association released by the CP function" {
		t.Fatalf("ended associations = %v", ended)
	}
	// The first association still serves its sessions.
	sendMsg(t, first, newEstablishment())
	if _, ok := recvMsg(t, first, waitFor).(*message.SessionEstablishmentResponse); !ok {
		t.Fatal("first association stopped serving after the second was released")
	}
	_, _, ok := srv.Peer()
	if !ok {
		t.Fatal("no association remains after releasing the second")
	}
}

func TestSecondAssociationWithoutSMFSetIDIsRejected(t *testing.T) {
	h := newPeerRecorder()
	_, addr := startServer(t, n4.Config{Sessions: h})
	first := connect(t, addr)
	second := connect(t, addr)
	if got := associationCause(t, associatePeer(t, first, 1, "192.0.2.10", "")); got != ie.CauseRequestAccepted {
		t.Fatalf("first association cause = %d, want accepted", got)
	}
	if got := associationCause(t, associatePeer(t, second, 2, "192.0.2.11", "")); got != ie.CauseRequestRejected {
		t.Fatalf("second association without SMF Set ID cause = %d, want rejected", got)
	}
}

func TestReportToUsesOwningAssociationAndRedirectsAfterHeartbeatFailure(t *testing.T) {
	h := newPeerRecorder()
	srv, addr := startServer(t, n4.Config{
		Sessions:           h,
		UPFunctionFeatures: [4]uint8{0, 0, 0, n4.MPAS},
		HeartbeatEvery:     30 * time.Millisecond,
		HeartbeatTimeout:   30 * time.Millisecond,
		HeartbeatRetries:   1,
		ReportTimeout:      200 * time.Millisecond,
		ReportRetries:      1,
	})
	first := connectOn(t, addr, "127.0.0.2:8805")
	second := connectOn(t, addr, "127.0.0.3:8805")
	if got := associationCause(t, associatePeer(t, first, 1, "192.0.2.10", "set-a")); got != ie.CauseRequestAccepted {
		t.Fatalf("first association cause = %d", got)
	}
	if got := associationCause(t, associatePeer(t, second, 2, "192.0.2.11", "set-a")); got != ie.CauseRequestAccepted {
		t.Fatalf("second association cause = %d", got)
	}

	// Keep the second SMF answering heartbeats while the first goes silent.
	reportSeen := make(chan *message.SessionReportRequest, 1)
	stop := make(chan struct{})
	respDone := make(chan struct{})
	go func() {
		defer close(respDone)
		reply := func(m message.Message) {
			b := make([]byte, m.MarshalLen())
			if err := m.MarshalTo(b); err == nil {
				_, _ = second.Write(b)
			}
		}
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = second.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			b := make([]byte, 8192)
			n, err := second.Read(b)
			if err != nil {
				continue
			}
			m, err := message.Parse(b[:n])
			if err != nil {
				continue
			}
			switch req := m.(type) {
			case *message.HeartbeatRequest:
				reply(message.NewHeartbeatResponse(req.Sequence(), ie.NewRecoveryTimeStamp(time.Now())))
			case *message.SessionReportRequest:
				reportSeen <- req
			}
		}
	}()
	defer func() {
		close(stop)
		<-respDone
	}()

	// Wait for the first SMF's heartbeat failure (30 ms + 30 ms) to be
	// processed. Its sessions must remain because the second SMF is alive.
	time.Sleep(400 * time.Millisecond)
	if ended := h.endedSnapshot(); len(ended) != 0 {
		t.Fatalf("heartbeat failure of one SMF ended sessions while another SMF of the set remained: %v", ended)
	}

	answerCh := make(chan error, 1)
	go func() {
		_, err := srv.ReportTo(context.Background(), "192.0.2.10", 0x7333,
			ie.NewReportType(0, 0, 0, 1))
		answerCh <- err
	}()
	var report *message.SessionReportRequest
	select {
	case report = <-reportSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("redirected session report did not reach the other SMF")
	}
	if report.Header.SEID != 0 {
		t.Fatalf("redirected report header SEID = %#x, want 0", report.Header.SEID)
	}
	if report.OldCPFSEID == nil {
		t.Fatal("redirected report omitted the previous CP F-SEID")
	}
	if got, err := report.OldCPFSEID.FSEID(); err != nil || got.SEID != 0x7333 ||
		!got.HasIPv4() || !got.IPv4Address.Equal(net.ParseIP("127.0.0.2")) {
		t.Fatalf("redirected report CP F-SEID = %+v, err %v, want SEID 0x7333 and IPv4 127.0.0.2", got, err)
	}
	if err := func() error {
		resp := message.NewSessionReportResponse(0, 0, report.SEID(), report.Sequence(), 0,
			ie.NewCause(ie.CauseRequestAccepted))
		b, err := resp.Marshal()
		if err != nil {
			return err
		}
		_, err = second.Write(b)
		return err
	}(); err != nil {
		t.Fatalf("answering the redirected report: %v", err)
	}
	select {
	case err := <-answerCh:
		if err != nil {
			t.Fatalf("ReportTo after redirection: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReportTo did not finish after the second SMF answered")
	}
}

func TestTheMultipleAssociationFeatureIsAdvertisedAtItsBit(t *testing.T) {
	_, addr := startServer(t, n4.Config{UPFunctionFeatures: [4]uint8{0, 0, 0, n4.MPAS}})
	conn := connect(t, addr)
	resp := associate(t, conn, 1)
	if resp.UPFunctionFeatures == nil || !resp.UPFunctionFeatures.HasMPAS() {
		t.Fatal("a node configured with MPAS does not advertise it")
	}
	if resp.UPFunctionFeatures.HasFTUP() || resp.UPFunctionFeatures.HasUEIP() || resp.UPFunctionFeatures.HasSSET() {
		t.Fatal("a neighbouring feature bit is advertised alongside MPAS")
	}
}

func TestReportGoesToTheAssociationThatOwnsTheSession(t *testing.T) {
	h := newPeerRecorder()
	h.reports[0x7123] = "192.0.2.11"
	srv, addr := startServer(t, n4.Config{Sessions: h})
	first := connectOn(t, addr, "127.0.0.2:8805")
	second := connectOn(t, addr, "127.0.0.3:8805")
	if got := associationCause(t, associatePeer(t, first, 1, "192.0.2.10", "smf-set.example")); got != ie.CauseRequestAccepted {
		t.Fatalf("first association cause = %d", got)
	}
	if got := associationCause(t, associatePeer(t, second, 2, "192.0.2.11", "smf-set.example")); got != ie.CauseRequestAccepted {
		t.Fatalf("second association cause = %d", got)
	}
	got := make(chan error, 1)
	go func() {
		req, ok := recvMsg(t, second, waitFor).(*message.SessionReportRequest)
		if !ok {
			got <- errors.New("the second SMF received no Session Report Request")
			return
		}
		sendMsg(t, second, message.NewSessionReportResponse(0, 0, req.SEID(), req.Sequence(), 0,
			ie.NewCause(ie.CauseRequestAccepted)))
		got <- nil
	}()
	answer, err := srv.Report(context.Background(), 0x7123, ie.NewReportType(0, 0, 1, 0))
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if answer.Cause != ie.CauseRequestAccepted {
		t.Fatalf("report answer cause = %d, want accepted", answer.Cause)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}
