// Package n4 terminates PFCP (3GPP TS 29.244) on the N4 interface.
//
// It owns the UDP socket, the associations with CP functions, and the
// liveness of those associations. The wire format itself is the pinned
// github.com/wmnsk/go-pfcp library's; this package adds what that library
// deliberately leaves to its users: the node-level state machine and the
// dispatch to a session layer.
//
// An SMF set may hold one association per SMF with the UP function
// (TS 29.244 5.22.3, the MPAS feature). Node-level messages (Association
// Setup, Association Release, Heartbeat) are handled here; session-level
// messages go to the SessionHandler. A single association without an SMF Set
// ID keeps the pre-MPAS behaviour: a second CP function is rejected.
package n4

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/txtrace"
)

// Version is the PFCP version this node implements.
const Version = 1

// maxDatagram is the largest possible PFCP message: the 4-octet header plus
// the maximum of its 16-bit length field.
const maxDatagram = 4 + 65535

// maxSequence is the largest PFCP sequence number: it is 3 octets long.
const maxSequence = 0xffffff

// The UP Function Features bits of TS 29.244 8.2.25, octet 5, that this tree
// implements. A milestone turns its bit on in cmd/upfd as it lands: an optional
// feature is advertised only where the code behind it exists, and the answer
// otherwise declares the mandatory behaviour alone.
const (
	// FTUP is F-TEID allocation in the UP function: a PDI whose F-TEID IE
	// carries the CH flag is given an F-TEID, reported in the Created PDR --
	// one per PDI, and one for all the PDIs of a PFCP session that carry the
	// same CHOOSE ID (8.2.3; internal/session).
	FTUP = 0x10
	// EMPU is End Marker packet construction in the UP function (TS 29.244
	// 5.3.2 and 8.2.25: octet 6, bit 1 of the UP Function Features), set only
	// where the graph carries one out (upfd -end-marker).
	EMPU = 0x01
	// MNOP is measurement of the number of packets (TS 29.244 8.2.25: octet 7,
	// bit 5), advertised where the session layer runs: every usage report
	// carries the packet counts, and a URR's Measurement Information MNOP flag
	// asks for what the counters already hold.
	MNOP = 0x10
	// MPAS is multiple PFCP associations to the SMFs in an SMF set (TS 29.244
	// 8.2.25: octet 8, bit 1; 5.22.3). The session layer keys its sessions by
	// CP function and CP F-SEID, so several SMFs of one set may associate and
	// transfer a session between them.
	MPAS = 0x01
	// UEIP is UE IP address/prefix allocation in the UP function (TS 29.244
	// 8.2.25: octet 7, bit 3). MPAS requires it (5.22.3 point 9); the session
	// layer allocates from the configured network-instance pools when a PDI
	// carries CHV4 or CHV6 (8.2.62).
	UEIP = 0x04
)

// Liveness parameters, as in common PFCP practice: ask after 10 s of silence,
// wait 5 s for an answer, retry three times, then consider the peer gone.
const (
	DefaultHeartbeatEvery   = 10 * time.Second
	DefaultHeartbeatTimeout = 5 * time.Second
	DefaultHeartbeatRetries = 3

	// DefaultReportTimeout and DefaultReportRetries bound the Session Report
	// Request exchange. A local SMF answers in microseconds; two seconds is the
	// same order as the heartbeat's timeout, and three attempts is what a
	// lost-datagram retry needs without holding the reporting loop for long.
	DefaultReportTimeout = 2 * time.Second
	DefaultReportRetries = 3
)

// SessionHandler handles the session-level messages of the associated CP
// function. Session methods return the response to send back; the server echoes
// the request's sequence number into it. A nil return means no response is
// sent, and the exchange is logged.
//
// The request, and the bytes behind it, belong to the socket's read loop: the
// handler must copy anything it keeps. With Config.SessionWorkers above one,
// the methods are called concurrently for different sessions -- the messages
// of one session are handled one at a time, in the order they arrived -- and
// AssociationEnded only once every message read before the end was answered.
// Otherwise the read loop serves one message at a time, heartbeats included,
// and a handler must not block it for long.
type SessionHandler interface {
	Establish(req *message.SessionEstablishmentRequest) message.Message
	Modify(req *message.SessionModificationRequest) message.Message
	Delete(req *message.SessionDeletionRequest) message.Message

	// ResponseSEID resolves a local UP SEID to the peer's CP SEID for a
	// queue-full refusal; an unknown session returns the input unchanged.
	// This is a metadata lookup, never a dataplane call or other I/O.
	ResponseSEID(localSEID uint64) uint64

	// AssociationEnded reports that no session of the associated CP function
	// is valid any more: the association was released or timed out, or the CP
	// function restarted (its recovery time stamp moved).
	AssociationEnded(reason string)
}

// PeerSessionHandler is the association-aware form of SessionHandler. peer is
// the association's key: the CP function's Node ID when it sent one, otherwise
// the UDP endpoint it came from. A server uses these methods when its session
// layer implements them, so each association's messages carry the CP function
// that sent them and AssociationEndedFrom ends only that association's
// sessions (TS 29.244 5.22.3).
type PeerSessionHandler interface {
	EstablishFrom(peer string, req *message.SessionEstablishmentRequest) message.Message
	ModifyFrom(peer string, req *message.SessionModificationRequest) message.Message
	DeleteFrom(peer string, req *message.SessionDeletionRequest) message.Message
	AssociationEndedFrom(peer, reason string)
}

// ReportPeerResolver lets a session layer name the association a session's CP
// F-SEID belongs to, so a Session Report Request reaches that SMF when several
// SMFs of one set are associated.
type ReportPeerResolver interface {
	ReportPeer(cpSEID uint64) (peer string, ok bool)
}

// Config configures a Server.
type Config struct {
	// NodeID is the identity this UP function advertises (TS 29.244 8.2.2):
	// an IPv4 address, an IPv6 address, or an FQDN.
	NodeID string

	// Listen is the UDP address to bind, in host:port form.
	Listen string

	// UPFunctionFeatures are the four feature octets (TS 29.244 8.2.25) the
	// Association Setup Response advertises. The zero value advertises no
	// optional feature, which is what a UP function that implements only the
	// mandatory behaviour must say; each milestone that implements a feature
	// turns its bit on here.
	UPFunctionFeatures [4]uint8

	// Sessions receives the session-level messages. It may be nil, in which
	// case session requests are answered with Cause "Request rejected".
	Sessions SessionHandler

	// SessionWorkers is how many session messages are handled at once. A
	// session's messages go to one worker, by the SEID that names the session
	// (the CP F-SEID of an establishment), so each session's are handled in
	// order. Zero or one handles them in the read loop itself. More than one
	// is what lets the dataplane's transactions overlap: a session message is
	// mostly the wait for its transaction, and the read loop's heartbeats and
	// association messages no longer wait behind it.
	SessionWorkers int

	// ReceiveBuffer is the socket receive buffer, in bytes, Listen asks the
	// kernel for; zero keeps the system default (net.core.rmem_default, often
	// 208 KiB). It holds bursts before the read loop can parse them; a full
	// session queue is answered with cause 75 rather than pausing all socket
	// reads, including heartbeats and report answers. Linux grants at most
	// net.core.rmem_max; Listen logs what it got.
	ReceiveBuffer int

	// HeartbeatEvery is the silence after which the UP function asks the CP
	// function to prove it is there; HeartbeatTimeout is how long it waits for
	// an answer, and it gives up after HeartbeatRetries unanswered requests.
	// Zero values mean the defaults above.
	HeartbeatEvery   time.Duration
	HeartbeatTimeout time.Duration
	HeartbeatRetries int

	// ReportTimeout is PFCP T1 for Session and Node Report Requests.
	// ReportRetries caps the total number of attempts, including the first.
	// Zero values mean the defaults above.
	ReportTimeout time.Duration
	ReportRetries int

	// RecoveryTimeStamp is the Recovery Time Stamp (TS 29.244 8.2.53) this UP
	// function advertises, in wall-clock seconds. Zero means now, which is what
	// a start that holds no previous sessions must say: the stamp moving is how
	// an SMF learns its sessions are gone (7.4.1), so it re-establishes them.
	// A start that *restored* the sessions from a checkpoint passes the stamp
	// they were created under instead -- nothing was lost, so telling the SMF
	// that something was would make it re-establish sessions this node is
	// holding, and every one of those establishments would be refused for a rule
	// the restored session still owns (session.compile).
	RecoveryTimeStamp time.Time

	// Logger receives the operational log; nil means slog.Default().
	Logger *slog.Logger
}

// peer is one associated CP function: one SMF of an SMF set, or the sole CP
// function in the pre-MPAS single-association mode.
type peer struct {
	key         string // association key: Node ID, else endpoint
	addr        net.Addr
	nodeID      string
	smfSet      string // SMF Set ID (TS 29.244 8.2.2A), empty before MPAS
	recovery    time.Time
	hasRecovery bool
	generation  uint64
	ready       bool
	ended       chan struct{}
	lastSeen    time.Time
	pending     *pending
}

// failedSMF is one SMF whose association was lost by heartbeat timeout while
// another SMF of its set remained. Reports for its sessions redirect to the
// survivor and carry the failed SMF's address in the CP F-SEID IE.
type failedSMF struct {
	smfSet string
	addr   net.Addr
}

// pending is a heartbeat request this node sent and has no answer to yet.
type pending struct {
	seq    uint32
	sentAt time.Time
	tries  int
}

// ReportAnswer is what the CP function answered a Session Report Request with
// (TS 29.244 7.5.8.3): the Cause that says whether it took the report, and the
// Update BAR it may carry. 5.2.4.1 gives one meaning to the Update BAR here --
// when the CP function answers a Downlink Data Report it may extend the flow's
// buffering -- and its numbers are the ones the session must hold afterwards.
type ReportAnswer struct {
	Cause uint8
	// UpdateBAR is the Update BAR IE (7.5.2.6, 8.2.29-8.2.30) the response
	// carried, or nil when it carried none: a response without one changes
	// nothing.
	UpdateBAR *ie.IE
}

// reportWait is a Session Report Request this node sent and has no answer to
// yet. The UP function initiates that exchange (TS 29.244 7.5.8), so unlike
// every other message here it is this node's own transaction, and the answer is
// handed to the Report call that is waiting for it rather than to a handler.
type reportWait struct {
	got  chan ReportAnswer // the CP function's answer, buffered once
	to   net.Addr          // the association's address when the report was sent
	peer *peer
}

// Server is a PFCP node on the N4 interface.
type Server struct {
	cfg      Config
	log      *slog.Logger
	conn     net.PacketConn
	nodeID   *ie.IE
	features *ie.IE
	recovery *ie.IE

	mu          sync.Mutex
	peers       map[string]*peer
	failedSets  map[string]failedSMF // association key -> failed SMF when another remains
	ending      bool
	seq         uint32
	generation  uint64
	nodeReports map[uint32]*nodeReportWait

	// reports are the Session Report Requests in flight, by sequence number:
	// the caller decides how many it keeps outstanding (upfd's report loop
	// sends a window of them), and each answer goes to the Report call that
	// sent its sequence.
	reports map[uint32]*reportWait

	wake chan struct{}
	done chan struct{}
	once sync.Once

	// work is one bounded queue per session worker, nil without workers.
	// queued counts the messages read and not yet answered, under queuedMu;
	// drained is signalled when it reaches zero.
	work     []chan sessionWork
	queuedMu sync.Mutex
	queued   int
	drained  *sync.Cond
}

// sessionWork is one session message a worker answers.
type sessionWork struct {
	msg  message.Message
	from net.Addr
	peer string // association key
}

// sessionQueue bounds each worker's backlog. A full queue refuses the request
// explicitly; it must not stop the socket loop from serving control messages.
const sessionQueue = 64

// MaxSessionWorkers bounds worker goroutines and their combined queue storage.
const MaxSessionWorkers = 64

// New returns a Server that will listen on cfg.Listen.
func New(cfg Config) (*Server, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("n4: NodeID is required")
	}
	if cfg.Listen == "" {
		return nil, errors.New("n4: Listen is required")
	}
	if cfg.SessionWorkers < 0 || cfg.SessionWorkers > MaxSessionWorkers {
		return nil, fmt.Errorf("n4: SessionWorkers must be between 0 and %d", MaxSessionWorkers)
	}
	if cfg.HeartbeatEvery <= 0 {
		cfg.HeartbeatEvery = DefaultHeartbeatEvery
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = DefaultHeartbeatTimeout
	}
	if cfg.HeartbeatRetries <= 0 {
		cfg.HeartbeatRetries = DefaultHeartbeatRetries
	}
	if cfg.ReportTimeout <= 0 {
		cfg.ReportTimeout = DefaultReportTimeout
	}
	if cfg.ReportRetries <= 0 {
		cfg.ReportRetries = DefaultReportRetries
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	// The recovery time stamp (TS 29.244 8.2.53) is the start wall clock, in
	// NTP seconds. It must be larger after a restart than before it, which this
	// is unless the clock goes backwards -- unless the caller restored its
	// sessions from a checkpoint, in which case it passes the stamp those
	// sessions were created under: the sessions did not go, so the SMF must not
	// be told that they did (Config.RecoveryTimeStamp).
	stamp := cfg.RecoveryTimeStamp
	if stamp.IsZero() {
		stamp = time.Now()
	}
	s := &Server{
		cfg:        cfg,
		log:        cfg.Logger,
		nodeID:     nodeID(cfg.NodeID),
		features:   ie.NewUPFunctionFeatures(cfg.UPFunctionFeatures[0], cfg.UPFunctionFeatures[1], cfg.UPFunctionFeatures[2], cfg.UPFunctionFeatures[3]),
		recovery:   ie.NewRecoveryTimeStamp(stamp),
		peers:      map[string]*peer{},
		failedSets: map[string]failedSMF{},
		reports:    map[uint32]*reportWait{},
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}),
	}
	s.drained = sync.NewCond(&s.queuedMu)
	if cfg.SessionWorkers > 1 {
		s.work = make([]chan sessionWork, cfg.SessionWorkers)
		for i := range s.work {
			s.work[i] = make(chan sessionWork, sessionQueue)
		}
	}
	return s, nil
}

// nodeID encodes id one way: an IPv4 address, an IPv6 address, or an FQDN.
func nodeID(id string) *ie.IE {
	if ip := net.ParseIP(id); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return ie.NewNodeID(v4.String(), "", "")
		}
		return ie.NewNodeID("", ip.String(), "")
	}
	return ie.NewNodeID("", "", id)
}

// Listen binds the N4 socket.
func (s *Server) Listen() error {
	if s.conn != nil {
		return errors.New("n4: already listening")
	}
	conn, err := net.ListenPacket("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("n4: listen %s: %w", s.cfg.Listen, err)
	}
	s.conn = conn
	if s.cfg.ReceiveBuffer > 0 {
		s.setReceiveBuffer(conn.(*net.UDPConn), s.cfg.ReceiveBuffer)
	}
	return nil
}

// setReceiveBuffer asks for want bytes of receive buffer and logs what the
// kernel granted, which net.core.rmem_max caps without an error.
func (s *Server) setReceiveBuffer(conn *net.UDPConn, want int) {
	if err := conn.SetReadBuffer(want); err != nil {
		s.log.Warn("n4: socket receive buffer not set", "want", want, "error", err)
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	got := 0
	_ = raw.Control(func(fd uintptr) {
		// Linux reports twice the size asked for: half is its bookkeeping.
		if v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF); err == nil {
			got = v / 2
		}
	})
	if got < want {
		s.log.Warn("n4: socket receive buffer smaller than asked: raise net.core.rmem_max",
			"want", want, "got", got)
		return
	}
	s.log.Info("n4: socket receive buffer", "bytes", got)
}

// Addr returns the bound address, or nil before Listen.
func (s *Server) Addr() net.Addr {
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

// Peer reports an associated CP function: its Node ID as it reported it, its
// address, and whether an association exists.
func (s *Server) Peer() (nodeID string, addr net.Addr, associated bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.peers {
		if p.ready {
			return p.nodeID, p.addr, true
		}
	}
	for _, p := range s.peers {
		return p.nodeID, p.addr, true
	}
	return "", nil, false
}

// Serve handles messages until Close. Listen must have been called.
func (s *Server) Serve() error {
	if s.conn == nil {
		return errors.New("n4: Serve before Listen")
	}
	go s.liveness()
	for _, q := range s.work {
		go s.sessionWorker(q)
	}

	buf := make([]byte, maxDatagram)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			return err
		}
		if n == 0 {
			continue
		}
		s.handle(buf[:n], from)
	}
}

// sessionWorker answers the session messages queued to it, in order.
func (s *Server) sessionWorker(q <-chan sessionWork) {
	for {
		select {
		case w := <-q:
			s.answerSession(w.msg, w.from, w.peer)
			s.sessionAnswered()
		case <-s.done:
			return
		}
	}
}

// Close stops Serve and releases the socket.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		close(s.done)
		// Workers may leave queued work behind on shutdown. Wake an
		// association drain so it does not wait for answers that cannot be sent.
		s.queuedMu.Lock()
		s.drained.Broadcast()
		s.queuedMu.Unlock()
		if s.conn != nil {
			err = s.conn.Close()
		}
	})
	return err
}

// handle processes one datagram.
func (s *Server) handle(b []byte, from net.Addr) {
	if len(b) < 4 {
		s.log.Debug("n4: datagram too short", "from", from, "len", len(b))
		return
	}
	if v := int(b[0] >> 5); v != Version {
		// TS 29.244 7.2.1: another version gets a Version Not Supported
		// Response, and the message is not parsed any further.
		s.log.Info("n4: unsupported PFCP version", "from", from, "version", v)
		s.reply(from, message.NewVersionNotSupportedResponse(sequenceNumber(b)))
		return
	}
	// Parsed IEs borrow b, and Serve reads the next datagram into the same
	// buffer. A session worker answers its message later, and a Session Report
	// Response's Update BAR goes to the Report call waiting on another
	// goroutine (onReportResponse): both need their own copy. Every other
	// message is answered before handle returns.
	if b[1] == message.MsgTypeSessionReportResponse || (s.work != nil && isSessionRequestType(b[1])) {
		b = bytes.Clone(b)
	}
	msg, err := message.Parse(b)
	if err != nil {
		s.log.Warn("n4: malformed PFCP message", "from", from, "len", len(b), "err", err)
		return
	}
	// A Heartbeat Response must reach onHeartbeatResponse while its request
	// is still pending: noteActivity would clear pending first. Session
	// requests record activity inside onSession, under the association lock
	// that already finds the peer. Every other message from the peer proves
	// the association alive on its own.
	if t := msg.MessageType(); t != message.MsgTypeNodeReportResponse &&
		t != message.MsgTypeHeartbeatResponse && !isSessionRequestType(t) {
		s.noteActivity(from)
	}

	switch msg.MessageType() {
	case message.MsgTypeHeartbeatRequest:
		s.onHeartbeat(msg.(*message.HeartbeatRequest), from)
	case message.MsgTypeHeartbeatResponse:
		s.onHeartbeatResponse(msg, from)
	case message.MsgTypeAssociationSetupRequest:
		s.onAssociationSetup(msg.(*message.AssociationSetupRequest), from)
	case message.MsgTypeAssociationReleaseRequest:
		s.onAssociationRelease(msg.(*message.AssociationReleaseRequest), from)
	case message.MsgTypeSessionReportResponse:
		s.onReportResponse(msg.(*message.SessionReportResponse), from)
	case message.MsgTypeNodeReportResponse:
		s.onNodeReportResponse(msg.(*message.NodeReportResponse), from)
	case message.MsgTypeSessionEstablishmentRequest,
		message.MsgTypeSessionModificationRequest,
		message.MsgTypeSessionDeletionRequest:
		txtrace.MarkSequence(context.Background(), "bess.pfcp_arrival",
			msg.Sequence(), uint32(msg.MessageType()))
		s.onSession(msg, from)
	default:
		// TS 29.244 7.2: a message type this node does not implement is
		// ignored. Association Update, PFD Management and Session Set Deletion
		// arrive here until they are implemented.
		s.log.Info("n4: message ignored (not implemented)",
			"from", from, "type", msg.MessageTypeName(), "seq", msg.Sequence())
	}
}

// sequenceNumber reads the 3-octet sequence number of a message that has not
// been parsed: it follows the 4-octet header, and the 8-octet SEID when the S
// flag is set (TS 29.244 figure 7.2.2-1).
func sequenceNumber(b []byte) uint32 {
	off := 4
	if b[0]&0x01 != 0 {
		off += 8
	}
	if len(b) < off+3 {
		return 0
	}
	return uint32(b[off])<<16 | uint32(b[off+1])<<8 | uint32(b[off+2])
}

// Report sends a Session Report Request for one session and waits for the CP
// function's answer (TS 29.244 7.5.8.2-7.5.8.3): the UP function initiates this
// exchange, and the answer's Cause is what says the SMF took the report. An
// unanswered request is sent again ReportRetries times -- the usage it carries
// is what the SMF bills, so silence is not an outcome to forget quietly.
//
// seid is the F-SEID the CP function knows this session by (the CP F-SEID it
// put in the F-SEID IE): a report is addressed *to* the SMF, and the header's
// SEID is the identity the receiving node looks the session up with, so our own
// F-SEID would be a session the SMF cannot find.
//
// The Cause and the error are different things: a report the SMF *refused* is an
// answer (it arrived, and the caller decides what to do with the cause), while
// an error means no answer came at all. Calls may overlap: each request is its
// own sequence number, and its answer is matched to it by that number.
//
// The answer carries the Update BAR the response did, if any (5.2.4.1): the
// session layer applies it to the session the report came from, so this call
// returns it rather than reading it and dropping it.
func (s *Server) reportPeer(peerKey string, seid uint64) (*peer, bool, net.Addr, error) {
	var key string
	var resolved bool
	if peerKey != "" {
		key, resolved = peerKey, true
	} else if r, ok := s.cfg.Sessions.(ReportPeerResolver); ok {
		key, resolved = r.ReportPeer(seid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	find := func(key string) (*peer, bool, net.Addr) {
		if p := s.peers[key]; p != nil && p.addr != nil {
			return p, false, nil
		}
		if failed := s.failedSets[key]; failed.smfSet != "" {
			for _, p := range s.peers {
				if p.addr != nil && p.smfSet == failed.smfSet {
					return p, true, failed.addr
				}
			}
		}
		return nil, false, nil
	}
	if resolved {
		if p, redirected, failedAddr := find(key); p != nil {
			return p, redirected, failedAddr, nil
		}
	}
	// One association is the pre-MPAS case; a report without an owning peer
	// still has the only CP function to go to.
	if !resolved && len(s.peers) == 1 {
		for _, p := range s.peers {
			if p.addr != nil {
				return p, false, nil, nil
			}
		}
	}
	if len(s.peers) == 0 {
		// 7.5.8.2: a report exists on an association. Sending one to nobody
		// would be a report the SMF never hears.
		return nil, false, nil, errors.New("n4: no CP function is associated")
	}
	return nil, false, nil, fmt.Errorf("n4: no association owns CP F-SEID %#x", seid)
}

// Report sends a Session Report Request for the sole association, or for the
// association that a legacy single-SEID resolver names. Callers that know the
// session's owning association use ReportTo.
func (s *Server) Report(ctx context.Context, seid uint64, ies ...*ie.IE) (ReportAnswer, error) {
	return s.ReportTo(ctx, "", seid, ies...)
}

// ReportTo sends a Session Report Request through the association named by
// peer. If that association failed its heartbeat while another SMF of the same
// set remains, the report is redirected to that SMF with a zero header SEID and
// the session's CP F-SEID in the request (TS 29.244 5.22.3 point 6).
func (s *Server) ReportTo(ctx context.Context, peer string, seid uint64, ies ...*ie.IE) (ReportAnswer, error) {
	if s.conn == nil {
		return ReportAnswer{}, errors.New("n4: the socket is not bound")
	}
	target, redirect, failedAddr, err := s.reportPeer(peer, seid)
	if err != nil {
		return ReportAnswer{}, err
	}
	var redirectIE *ie.IE
	if redirect {
		v4, v6 := fseidAddresses(failedAddr)
		if v4 == nil && v6 == nil {
			return ReportAnswer{}, errors.New("n4: redirected CP F-SEID has no IP address")
		}
		redirectIE = ie.NewFSEID(seid, v4, v6)
	}
	s.mu.Lock()
	if s.peers[target.key] != target || target.addr == nil {
		s.mu.Unlock()
		return ReportAnswer{}, errors.New("n4: the CP function's association ended")
	}
	to := requestAddr(target.addr)
	seq := s.nextSequence()
	wait := &reportWait{got: make(chan ReportAnswer, 1), to: to, peer: target}
	s.reports[seq] = wait
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.reports, seq)
		s.mu.Unlock()
	}()

	headerSEID := seid
	reqIEs := ies
	if redirect {
		headerSEID = 0
		reqIEs = append([]*ie.IE{redirectIE}, ies...)
	}
	req := message.NewSessionReportRequest(0, 0, headerSEID, seq, 0, reqIEs...)
	for try := 1; ; try++ {
		s.reply(to, req)
		select {
		case answer := <-wait.got:
			return answer, nil
		case <-ctx.Done():
			return ReportAnswer{}, fmt.Errorf("n4: session report for SEID %d: %w", seid, ctx.Err())
		case <-s.done:
			return ReportAnswer{}, errors.New("n4: server closed")
		case <-target.ended:
			return ReportAnswer{}, errors.New("n4: the CP function's association ended")
		case <-time.After(s.cfg.ReportTimeout):
			if try >= s.cfg.ReportRetries {
				return ReportAnswer{}, fmt.Errorf("n4: no answer to the session report for SEID %d after %d requests",
					seid, try)
			}
			s.log.Warn("n4: the session report is unanswered; sending it again",
				"seid", seid, "try", try, "to", to)
		}
	}
}

// fseidAddresses gives the IPv4 or IPv6 address a CP F-SEID IE must carry
// (TS 29.244 8.2.37). The failed SMF's UDP endpoint is the address it used
// for PFCP and where the UP function sent its requests before the failure.
func fseidAddresses(addr net.Addr) (v4, v6 net.IP) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp == nil || udp.IP == nil {
		return nil, nil
	}
	if ip4 := udp.IP.To4(); ip4 != nil {
		return ip4, nil
	}
	if ip6 := udp.IP.To16(); ip6 != nil {
		return nil, ip6
	}
	return nil, nil
}

// onReportResponse hands the CP function's answer to the Report call waiting
// for it: the sequence number is the transaction, and a response to a report
// that already timed out is logged and dropped rather than delivered to the
// next one. The Update BAR the response may carry (5.2.4.1) goes with the
// answer: it is an instruction that belongs to the session the report named,
// and dropping it here would leave the numbers a Session Modification set.
func (s *Server) onReportResponse(resp *message.SessionReportResponse, from net.Addr) {
	cause := uint8(ie.CauseRequestRejected)
	if resp.Cause != nil {
		if v, err := resp.Cause.Cause(); err == nil {
			cause = v
		}
	}
	s.mu.Lock()
	wait := s.reports[resp.Sequence()]
	s.mu.Unlock()
	if wait == nil || (wait.to != nil && !sameAddr(wait.to, from)) {
		s.log.Info("n4: a session report response arrived with no report waiting for it",
			"from", from, "seq", resp.Sequence(), "cause", causeName(cause))
		return
	}
	select {
	case wait.got <- ReportAnswer{Cause: cause, UpdateBAR: resp.UpdateBAR}:
	default:
		// The request was answered twice (this node's own retransmission
		// answered after the first answer arrived): the first one is the
		// report's outcome.
	}
}

// onHeartbeat handles a Heartbeat Request: the CP function's recovery time
// stamp, and its own liveness.
func (s *Server) onHeartbeat(req *message.HeartbeatRequest, from net.Addr) {
	if req.RecoveryTimeStamp != nil {
		if ts, err := req.RecoveryTimeStamp.RecoveryTimeStamp(); err == nil {
			s.checkRestart(from, ts)
		}
	}
	s.reply(from, message.NewHeartbeatResponse(req.Sequence(), s.recovery))
}

func (s *Server) onHeartbeatResponse(msg message.Message, from net.Addr) {
	s.mu.Lock()
	p := s.peerByAddrLocked(from)
	matched := p != nil && p.pending != nil && p.pending.seq == msg.Sequence()
	if p != nil {
		// Any answer from the peer proves the association alive, including a
		// late answer to a request this node has already retried.
		p.pending = nil
		p.lastSeen = time.Now()
	}
	s.mu.Unlock()
	if p != nil {
		s.signal()
	}
	if !matched {
		s.log.Debug("n4: unmatched heartbeat response", "from", from, "seq", msg.Sequence())
	}
}

func (s *Server) onAssociationSetup(req *message.AssociationSetupRequest, from net.Addr) {
	id, recovery, hasRecovery := "", time.Time{}, false
	if req.NodeID != nil {
		if got, err := req.NodeID.NodeID(); err == nil {
			id = got
		}
	}
	if req.RecoveryTimeStamp != nil {
		if ts, err := req.RecoveryTimeStamp.RecoveryTimeStamp(); err == nil {
			recovery, hasRecovery = ts, true
		}
	}
	smfSet := ""
	if req.SMFSetID != nil {
		if got, err := req.SMFSetID.SMFSetID(); err == nil {
			smfSet = got
		}
	}
	key := peerKey(id, from)
	reject := func(why string, args ...any) {
		s.mu.Unlock()
		s.log.Warn(why, append(args, "from", from, "node_id", id, "smf_set", smfSet)...)
		s.reply(from, message.NewAssociationSetupResponse(req.Sequence(),
			s.nodeID, ie.NewCause(ie.CauseRequestRejected)))
	}

	s.mu.Lock()
	if s.ending {
		reject("n4: association setup while an association is ending: rejected")
		return
	}
	if other := s.peerByAddrLocked(from); other != nil && other.key != key {
		reject("n4: association setup from an already-associated endpoint with another Node ID: rejected",
			"associated_node_id", other.nodeID)
		return
	}
	p := s.peers[key]
	restarted := p != nil && p.hasRecovery && hasRecovery && recovery.After(p.recovery)
	if p != nil && p.smfSet != smfSet {
		reject("n4: association setup changed the SMF Set ID: rejected")
		return
	}
	// A second association must be an SMF of the same SMF set (TS 29.244
	// 5.22.3): without an SMF Set ID there is no set to share, which keeps the
	// single-association behaviour this node had before MPAS.
	if p == nil {
		for _, other := range s.peers {
			if smfSet == "" || other.smfSet != smfSet {
				reject("n4: association setup from a second CP function without the same SMF Set ID: rejected",
					"associated_node_id", other.nodeID, "associated_smf_set", other.smfSet)
				return
			}
		}
	}
	oldKey := ""
	if p != nil && restarted {
		oldKey = p.key
		s.removePeerLocked(p)
		p = nil
	}
	if p == nil {
		s.generation++
		p = &peer{key: key, generation: s.generation, ended: make(chan struct{})}
		s.peers[key] = p
	}
	p.addr, p.nodeID, p.smfSet = from, id, smfSet
	p.recovery, p.hasRecovery = recovery, hasRecovery
	p.lastSeen = time.Now()
	p.pending = nil
	delete(s.failedSets, key)
	if oldKey != "" {
		delete(s.failedSets, oldKey)
	}
	s.mu.Unlock()
	s.signal()

	if restarted {
		s.log.Warn("n4: CP function restarted: recovery time stamp moved", "node_id", id, "from", from)
		s.endedFor(oldKey, "CP function restarted (recovery time stamp moved)")
	}
	// The mandatory IEs of the response (TS 29.244 7.4.4.2): Node ID, Cause,
	// Recovery Time Stamp, and the UP function's features.
	s.reply(from, message.NewAssociationSetupResponse(req.Sequence(),
		s.nodeID, ie.NewCause(ie.CauseRequestAccepted), s.recovery, s.features))
	s.mu.Lock()
	if s.peers[key] == p {
		p.ready = true
	}
	s.mu.Unlock()
	s.signal()
	s.log.Info("n4: association established", "node_id", id, "from", from,
		"smf_set", smfSet, "has_recovery_time_stamp", hasRecovery, "associations", len(s.peers))
}

func (s *Server) onAssociationRelease(req *message.AssociationReleaseRequest, from net.Addr) {
	s.mu.Lock()
	p := s.peerByAddrLocked(from)
	if p == nil {
		s.mu.Unlock()
		s.log.Warn("n4: association release from an unassociated peer: rejected", "from", from)
		s.reply(from, message.NewAssociationReleaseResponse(req.Sequence(),
			s.nodeID, ie.NewCause(ie.CauseRequestRejected)))
		return
	}
	id := p.nodeID
	key := p.key
	set := p.smfSet
	s.removePeerLocked(p)
	var failed []string
	if set != "" {
		still := false
		for _, q := range s.peers {
			if q.smfSet == set {
				still = true
				break
			}
		}
		if !still {
			for k, entry := range s.failedSets {
				if entry.smfSet == set {
					failed = append(failed, k)
					delete(s.failedSets, k)
				}
			}
		}
	}
	s.mu.Unlock()
	s.signal()

	s.reply(from, message.NewAssociationReleaseResponse(req.Sequence(),
		s.nodeID, ie.NewCause(ie.CauseRequestAccepted)))
	s.log.Info("n4: association released by the CP function", "node_id", id, "from", from)
	s.endedFor(key, "association released by the CP function")
	for _, k := range failed {
		s.endedFor(k, "association released by the last SMF of its set")
	}
}

// isSessionRequestType reports whether t is one of the session messages
// handled by onSession.
func isSessionRequestType(t uint8) bool {
	switch t {
	case message.MsgTypeSessionEstablishmentRequest,
		message.MsgTypeSessionModificationRequest,
		message.MsgTypeSessionDeletionRequest:
		return true
	}
	return false
}

func (s *Server) onSession(msg message.Message, from net.Addr) {
	s.mu.Lock()
	p := s.peerByAddrLocked(from)
	associated := p != nil
	peerKey := ""
	hadPending := false
	if associated {
		peerKey = p.key
		hadPending = p.pending != nil
		p.lastSeen = time.Now()
		p.pending = nil
	}
	if associated && s.cfg.Sessions != nil {
		// Admit under the association lock so liveness cannot end the
		// association between accepting the message and counting it.
		s.queuedMu.Lock()
		s.queued++
		s.queuedMu.Unlock()
	}
	s.mu.Unlock()
	if hadPending {
		s.signal()
	}

	switch {
	case !associated:
		s.rejectSession(msg, from, msg.SEID(), ie.CauseNoEstablishedPFCPAssociation, "no established association")
	case s.cfg.Sessions == nil:
		s.rejectSession(msg, from, msg.SEID(), ie.CauseRequestRejected, "no session layer")
	case s.work != nil:
		select {
		case s.work[sessionKey(msg)%uint64(len(s.work))] <- sessionWork{msg: msg, from: from, peer: peerKey}:
			return
		case <-s.done:
		default:
			headerSEID := msg.SEID()
			if _, establishing := msg.(*message.SessionEstablishmentRequest); !establishing {
				headerSEID = s.cfg.Sessions.ResponseSEID(headerSEID)
			}
			s.rejectSession(msg, from, headerSEID, ie.CauseNoResourcesAvailable, "session worker queue full")
		}
		s.sessionAnswered()
	default:
		s.answerSession(msg, from, peerKey)
		s.sessionAnswered()
	}
}

func (s *Server) sessionAnswered() {
	s.queuedMu.Lock()
	if s.queued--; s.queued == 0 {
		s.drained.Broadcast()
	}
	s.queuedMu.Unlock()
}

// answerSession hands a session message to the session layer and sends its
// answer.
func (s *Server) answerSession(msg message.Message, from net.Addr, peer string) {
	sequence, kind := msg.Sequence(), uint32(msg.MessageType())
	txtrace.MarkSequence(context.Background(), "bess.pfcp_enter", sequence, kind)
	resp := s.dispatchSession(peer, msg)
	txtrace.MarkSequence(context.Background(), "bess.pfcp_leave", sequence, kind)
	if resp == nil {
		s.log.Warn("n4: session message produced no response",
			"from", from, "type", msg.MessageTypeName(), "seq", msg.Sequence())
		return
	}
	resp.SetSequenceNumber(msg.Sequence())
	s.reply(from, resp)
}

// sessionKey is the identity a session's messages share: the CP F-SEID an
// establishment names, which is the SEID its retransmission names too, and the
// UP SEID in the header of every later message. A session's establishment and
// its later messages may go to different workers: the SMF learns the UP SEID
// from the establishment's answer, so nothing of the session follows it until
// it has been answered.
func sessionKey(msg message.Message) uint64 {
	if r, ok := msg.(*message.SessionEstablishmentRequest); ok {
		return cpSEIDOf(r)
	}
	return msg.SEID()
}

func (s *Server) dispatchSession(peer string, msg message.Message) message.Message {
	h := s.cfg.Sessions
	if ph, ok := h.(PeerSessionHandler); ok {
		switch req := msg.(type) {
		case *message.SessionEstablishmentRequest:
			return ph.EstablishFrom(peer, req)
		case *message.SessionModificationRequest:
			return ph.ModifyFrom(peer, req)
		case *message.SessionDeletionRequest:
			return ph.DeleteFrom(peer, req)
		}
		return nil
	}
	switch req := msg.(type) {
	case *message.SessionEstablishmentRequest:
		return h.Establish(req)
	case *message.SessionModificationRequest:
		return h.Modify(req)
	case *message.SessionDeletionRequest:
		return h.Delete(req)
	}
	return nil
}

// cpSEIDOf is the CP F-SEID an establishment request names, or 0 when it names
// none: the header of an answer carries the identity of the peer's session
// (TS 29.244 7.2.2.4.2), which is the F-SEID the request sent.
func cpSEIDOf(r *message.SessionEstablishmentRequest) uint64 {
	if r.CPFSEID == nil {
		return 0
	}
	fields, err := r.CPFSEID.FSEID()
	if err != nil {
		return 0
	}
	return fields.SEID
}

// rejectSession answers a session-level request with a Cause, echoing its
// sequence and naming the peer session when the caller knows that identity.
func (s *Server) rejectSession(req message.Message, from net.Addr, headerSEID uint64, cause uint8, why string) {
	c := ie.NewCause(cause)
	var resp message.Message
	switch r := req.(type) {
	case *message.SessionEstablishmentRequest:
		// The answer is addressed by the CP F-SEID the request named -- the
		// SMF's own identity for the session -- and by 0 when it named none.
		// The Node ID is mandatory in every Establishment Response, a
		// rejection included (TS 29.244 Table 7.5.3.1-1).
		resp = message.NewSessionEstablishmentResponse(0, 0, cpSEIDOf(r), r.Sequence(), 0, s.nodeID, c)
	case *message.SessionModificationRequest:
		// A queue-full refusal names the CP session, not the incoming UP SEID.
		// Without a session context the caller preserves the request's name.
		resp = message.NewSessionModificationResponse(0, 0, headerSEID, r.Sequence(), 0, c)
	case *message.SessionDeletionRequest:
		resp = message.NewSessionDeletionResponse(0, 0, headerSEID, r.Sequence(), 0, c)
	default:
		s.log.Warn("n4: no response type for a session message", "type", req.MessageTypeName())
		return
	}
	s.log.Warn("n4: session request rejected",
		"from", from, "type", req.MessageTypeName(), "seq", req.Sequence(), "cause", causeName(cause), "why", why)
	s.reply(from, resp)
}

// checkRestart reports a CP function that restarted without re-associating: a
// heartbeat carrying a recovery time stamp later than the one from the
// association means its sessions are void (TS 29.244 7.4.1), and its next
// Association Setup Request rebuilds the association.
func (s *Server) checkRestart(from net.Addr, ts time.Time) {
	s.mu.Lock()
	p := s.peerByAddrLocked(from)
	if p == nil || !p.hasRecovery || !ts.After(p.recovery) {
		s.mu.Unlock()
		return
	}
	id, key := p.nodeID, p.key
	s.removePeerLocked(p)
	s.mu.Unlock()
	s.signal()

	s.log.Warn("n4: CP function restarted: recovery time stamp moved", "node_id", id, "from", from)
	s.endedFor(key, "CP function restarted (recovery time stamp moved)")
}

// noteActivity records a message from an associated peer: the association is
// alive, so an outstanding heartbeat needs no answer. It wakes liveness only
// when it clears a pending heartbeat; otherwise liveness's existing timer
// fires and recomputes the next deadline from the new lastSeen time, so a
// stream of messages would only churn its timer.
func (s *Server) noteActivity(from net.Addr) {
	s.mu.Lock()
	hadPending := false
	if p := s.peerByAddrLocked(from); p != nil {
		hadPending = p.pending != nil
		p.lastSeen = time.Now()
		p.pending = nil
	}
	s.mu.Unlock()
	if hadPending {
		s.signal()
	}
}

// peerKey is the association key: the CP function's Node ID when it sent one,
// otherwise the UDP endpoint it came from.
func peerKey(nodeID string, from net.Addr) string {
	if nodeID != "" {
		return nodeID
	}
	if from == nil {
		return ""
	}
	return from.String()
}

// requestAddr is the UDP endpoint a UPF-initiated Request goes to: the
// peer's address at the registered PFCP port (TS 29.244 4.2.2). The source
// port of the peer's own Requests is locally allocated (4.2.2), so it is not
// necessarily that port; a response to our Request comes from this one
// (4.2.3).
func requestAddr(a net.Addr) net.Addr {
	ua, ok := a.(*net.UDPAddr)
	if !ok || ua == nil {
		return a
	}
	return &net.UDPAddr{IP: ua.IP, Port: pfcpRequestPort, Zone: ua.Zone}
}

// peerByAddrLocked is the association whose UDP endpoint is from: the
// source of the peer's Requests (p.addr), or the PFCP port its Answers to
// our Requests come from (requestAddr(p.addr)).
func (s *Server) peerByAddrLocked(from net.Addr) *peer {
	for _, p := range s.peers {
		if sameAddr(p.addr, from) {
			return p
		}
	}
	var match *peer
	for _, p := range s.peers {
		if sameAddr(requestAddr(p.addr), from) {
			// Two peers at one IP share its registered PFCP port, so an
			// answer from that port cannot identify either of them.
			if match != nil {
				return nil
			}
			match = p
		}
	}
	return match
}

// removePeerLocked ends p's association and signals the waiters of its reports.
// The caller holds s.mu.
func (s *Server) removePeerLocked(p *peer) {
	if s.peers[p.key] == p {
		delete(s.peers, p.key)
	}
	close(p.ended)
}

func (s *Server) waitDrained() bool {
	// Every session message read before the end is answered first, as the
	// read loop alone would have: the ones it reads after are refused, the
	// peer being gone.
	s.queuedMu.Lock()
	defer s.queuedMu.Unlock()
	for s.queued > 0 {
		select {
		case <-s.done:
			return false
		default:
		}
		s.drained.Wait()
	}
	return true
}

func (s *Server) endedFor(key, reason string) {
	if s.cfg.Sessions == nil || !s.waitDrained() {
		return
	}
	if ph, ok := s.cfg.Sessions.(PeerSessionHandler); ok {
		ph.AssociationEndedFrom(key, reason)
		return
	}
	s.cfg.Sessions.AssociationEnded(reason)
}

func (s *Server) ended(reason string) {
	if s.cfg.Sessions == nil || !s.waitDrained() {
		return
	}
	s.cfg.Sessions.AssociationEnded(reason)
}

// signal wakes the liveness loop to recompute its next step.
func (s *Server) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Server) reply(to net.Addr, m message.Message) {
	b := make([]byte, m.MarshalLen())
	if err := m.MarshalTo(b); err != nil {
		s.log.Error("n4: marshal", "type", m.MessageTypeName(), "err", err)
		return
	}
	if _, err := s.conn.WriteTo(b, to); err != nil {
		s.log.Error("n4: send", "type", m.MessageTypeName(), "to", to, "err", err)
	}
}

// sameAddr reports whether a and b are the same UDP endpoint. The IP parts are
// compared as addresses, so an IPv4 address and its IPv4-mapped IPv6 form
// match.
func sameAddr(a, b net.Addr) bool {
	ua, okA := a.(*net.UDPAddr)
	ub, okB := b.(*net.UDPAddr)
	if !okA || !okB {
		return a.String() == b.String()
	}
	return ua.Port == ub.Port && ua.Zone == ub.Zone && ua.IP.Equal(ub.IP)
}

func causeName(cause uint8) string {
	switch cause {
	case ie.CauseRequestAccepted:
		return "Request accepted"
	case ie.CauseRequestRejected:
		return "Request rejected"
	case ie.CauseNoEstablishedPFCPAssociation:
		return "No established PFCP association"
	}
	return fmt.Sprintf("cause %d", cause)
}

// action is what the liveness loop does next.
type action int

const (
	actionNone action = iota
	actionHeartbeat
	actionDead
)

// liveness asks an idle peer to prove it is there, and gives up on it after
// HeartbeatRetries unanswered requests (TS 29.244 7.4.1).
func (s *Server) liveness() {
	for {
		p, act, wait := s.plan(time.Now())
		if act != actionNone {
			s.fire(p, act)
			continue
		}
		var timer *time.Timer
		var tick <-chan time.Time
		if wait >= 0 {
			if wait <= 0 {
				wait = time.Millisecond
			}
			timer = time.NewTimer(wait)
			tick = timer.C
		}
		select {
		case <-s.done:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.wake:
			if timer != nil {
				timer.Stop()
			}
		case <-tick:
		}
	}
}

// plan returns the association and next liveness step, and how long to wait
// for it. A negative wait means there is nothing to wait for.
func (s *Server) plan(now time.Time) (*peer, action, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var soon *peer
	var soonWait time.Duration
	for _, p := range s.peers {
		if p == nil || !p.ready {
			continue
		}
		var act action
		var wait time.Duration
		if hb := p.pending; hb != nil {
			elapsed := now.Sub(hb.sentAt)
			if elapsed < s.cfg.HeartbeatTimeout {
				act, wait = actionNone, s.cfg.HeartbeatTimeout-elapsed
			} else if hb.tries >= s.cfg.HeartbeatRetries {
				act = actionDead
			} else {
				act = actionHeartbeat
			}
		} else if silent := now.Sub(p.lastSeen); silent < s.cfg.HeartbeatEvery {
			act, wait = actionNone, s.cfg.HeartbeatEvery-silent
		} else {
			act = actionHeartbeat
		}
		if act != actionNone {
			return p, act, 0
		}
		if soon == nil || wait < soonWait {
			soon, soonWait = p, wait
		}
	}
	if soon == nil {
		return nil, actionNone, -1
	}
	return soon, actionNone, soonWait
}

func (s *Server) fire(peer *peer, act action) {
	switch act {
	case actionHeartbeat:
		s.mu.Lock()
		if s.peers[peer.key] != peer || !peer.ready {
			s.mu.Unlock()
			return
		}
		to := requestAddr(peer.addr)
		tries := 1
		if peer.pending != nil {
			tries = peer.pending.tries + 1
		}
		seq := s.nextSequence()
		peer.pending = &pending{seq: seq, sentAt: time.Now(), tries: tries}
		s.mu.Unlock()

		s.log.Debug("n4: heartbeat request", "to", to, "seq", seq, "try", tries)
		s.reply(to, message.NewHeartbeatRequest(seq, s.recovery, nil))

	case actionDead:
		s.mu.Lock()
		// Activity (including a valid Node Report Response) can arrive
		// after plan selected actionDead.
		if s.peers[peer.key] != peer || peer.pending == nil || peer.pending.tries < s.cfg.HeartbeatRetries ||
			time.Since(peer.pending.sentAt) < s.cfg.HeartbeatTimeout {
			s.mu.Unlock()
			return
		}
		to := requestAddr(peer.addr)
		tries := peer.pending.tries
		key := peer.key
		set := peer.smfSet
		otherOfSet := false
		if set != "" {
			for _, q := range s.peers {
				if q != peer && q.smfSet == set {
					otherOfSet = true
					break
				}
			}
		}
		s.removePeerLocked(peer)
		if otherOfSet {
			s.failedSets[key] = failedSMF{smfSet: set, addr: peer.addr}
			s.mu.Unlock()
			s.signal()
			s.log.Warn("n4: PFCP peer gone; another SMF of its set remains",
				"peer", to, "requests", tries, "smf_set", set)
			return
		}
		ended := []string{key}
		if set != "" {
			for k, failed := range s.failedSets {
				if failed.smfSet == set {
					ended = append(ended, k)
					delete(s.failedSets, k)
				}
			}
		}
		s.ending = true
		s.mu.Unlock()
		s.signal()

		reason := "heartbeat timeout: no answer to " + fmt.Sprint(tries) + " heartbeat requests"
		s.log.Warn("n4: PFCP peer gone: no answer to heartbeats", "peer", to, "requests", tries)
		for _, k := range ended {
			s.endedFor(k, reason)
		}
		s.mu.Lock()
		s.ending = false
		s.mu.Unlock()
	}
}

// nextSequence returns the next sequence number for a request this node
// sends. Must be called with the lock held.
func (s *Server) nextSequence() uint32 {
	for {
		s.seq++
		if s.seq > maxSequence {
			s.seq = 1
		}
		busy := s.reports[s.seq] != nil || s.nodeReports[s.seq] != nil
		if !busy {
			for _, p := range s.peers {
				if p.pending != nil && p.pending.seq == s.seq {
					busy = true
					break
				}
			}
		}
		if !busy {
			return s.seq
		}
	}
}
