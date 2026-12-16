package n4

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const pfcpRequestPort = 8805 // TS 29.244 4.2.2

type nodeReportWait struct {
	peer              *peer
	to                net.UDPAddr
	got               chan uint8
	started, answered bool
	expires           time.Time // final T1 deadline
}

// Association identifies an SMF association that owns node reports. Zero
// means there is no ready association; a restart or a release invalidates the
// old generation even when the SMF reuses the same endpoint. With several
// SMFs of one set, this is one of the ready associations; a path report's
// association names the one to which it is sent.
func (s *Server) Association() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.peers {
		if p.ready {
			return p.generation
		}
	}
	return 0
}

// ReportPath sends a UPFR or UPRR to the SMF that owned the path transition
// (TS 29.244 6.2.9, 6.4, 7.4.5). A refusal is an answer, not a timeout.
func (s *Server) ReportPath(ctx context.Context, association uint64, remote netip.Addr,
	instance string, recovered bool) (uint8, error) {
	if s.conn == nil {
		return 0, errors.New("n4: the socket is not bound")
	}
	var flags uint8
	var v4, v6 string
	switch {
	case remote.Is4():
		flags |= 0x02
		v4 = remote.String()
	case remote.Is6() && !remote.Is4In6() && remote.Zone() == "":
		flags |= 0x01
		v6 = remote.String()
	default:
		return 0, fmt.Errorf("n4: invalid remote GTP-U peer %v", remote)
	}
	if instance != "" {
		flags |= 0x08
	}
	remoteIE := ie.NewRemoteGTPUPeer(flags, v4, v6, 0, instance)
	typ := uint8(0x01) // UPFR, 8.2.69
	var group *ie.IE
	if recovered {
		typ = 0x02 // UPRR, 8.2.69
		group = ie.NewUserPlanePathRecoveryReport(remoteIE)
	} else {
		group = ie.NewUserPlanePathFailureReport(remoteIE)
	}

	s.mu.Lock()
	var p *peer
	for _, candidate := range s.peers {
		if candidate.ready && candidate.generation == association {
			p = candidate
			break
		}
	}
	if p == nil {
		s.mu.Unlock()
		return 0, errors.New("n4: path report association is no longer active")
	}
	seq := s.nextSequence()
	to := *p.addr.(*net.UDPAddr)
	to.Port = pfcpRequestPort
	wait := &nodeReportWait{peer: p, to: to, got: make(chan uint8, 1)}
	if s.nodeReports == nil {
		s.nodeReports = make(map[uint32]*nodeReportWait)
	}
	s.nodeReports[seq] = wait
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.nodeReports, seq)
		s.mu.Unlock()
	}()

	wire, err := message.NewNodeReportRequest(seq, s.nodeID, ie.NewNodeReportType(typ), group).Marshal()
	if err != nil {
		return 0, fmt.Errorf("n4: marshal node report: %w", err)
	}
	timer := time.NewTimer(s.cfg.ReportTimeout)
	defer timer.Stop()
	for try := 1; ; try++ {
		select {
		case cause := <-wait.got:
			return cause, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-s.done:
			return 0, errors.New("n4: server closed")
		case <-p.ended:
			return 0, errors.New("n4: path report association ended")
		default:
		}
		s.mu.Lock()
		if wait.answered {
			s.mu.Unlock()
			return <-wait.got, nil
		}
		if s.peers[p.key] != p {
			s.mu.Unlock()
			return 0, errors.New("n4: path report association ended")
		}
		wait.started = true
		_, writeErr := s.conn.WriteTo(wire, &wait.to)
		if try == s.cfg.ReportRetries {
			wait.expires = time.Now().Add(s.cfg.ReportTimeout)
		}
		s.mu.Unlock()
		timer.Reset(s.cfg.ReportTimeout)
		select {
		case cause := <-wait.got:
			return cause, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-s.done:
			return 0, errors.New("n4: server closed")
		case <-p.ended:
			return 0, errors.New("n4: path report association ended")
		case <-timer.C:
			if try == s.cfg.ReportRetries {
				if writeErr != nil {
					return 0, fmt.Errorf("n4: sending node report: %w", writeErr)
				}
				return 0, fmt.Errorf("n4: no answer to node report %d after %d attempts", seq, try)
			}
		}
	}
}

func (s *Server) onNodeReportResponse(resp *message.NodeReportResponse, from net.Addr) {
	if resp.HasSEID() || resp.HasFO() || resp.NodeID == nil || resp.Cause == nil {
		return
	}
	id, idErr := resp.NodeID.NodeID()
	cause, causeErr := resp.Cause.Cause()
	if idErr != nil || id == "" || causeErr != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	wait := s.nodeReports[resp.Sequence()]
	now := time.Now()
	if wait == nil || !wait.started || wait.answered || s.peers[wait.peer.key] != wait.peer ||
		!sameAddr(&wait.to, from) || (!wait.expires.IsZero() && !now.Before(wait.expires)) ||
		(wait.peer.nodeID != "" && id != wait.peer.nodeID) {
		return
	}
	wait.answered = true
	wait.got <- cause
	wait.peer.lastSeen, wait.peer.pending = now, nil
	s.signal()
}
