// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/n4"
	"github.com/krsna1729/upf/internal/session"
)

const (
	minEchoInterval  = 60 * time.Second // TS 29.281 7.2.1
	maxEchoBurst     = 128              // at most half a datapath worker's event ring per poll
	pathReportWindow = 16
)

type pathEndpointKey struct {
	domain uint32
	local  netip.Addr
}

type pathEndpoint struct {
	id       uint32
	instance string
}

type pathMonitor struct {
	active                 int
	interval, t3, recovery time.Duration
	n3                     int
	endpoints              map[pathEndpointKey]pathEndpoint
	log                    *slog.Logger

	mu          sync.Mutex
	paths       map[session.TransportPath]*pathState
	sequences   map[uint16]session.TransportPath
	seq         uint16
	association uint64
	episode     uint64
}

type pathState struct {
	refs                  int
	fresh, sent, deadline time.Time
	seq                   uint16
	attempts, misses      int
	failed, recovered     time.Time
	phase                 pathReportPhase
	episode               uint64
}

type pathReportPhase uint8

const (
	pathNoReport pathReportPhase = iota
	pathFailureDue
	pathFailureInFlight
	pathFailureAccepted
	pathRecoveryDue
	pathRecoveryInFlight
)

type pathProbe struct {
	path session.TransportPath
	seq  uint16
}

type pathReport struct {
	path                 session.TransportPath
	episode, association uint64
	recovered            bool
}

type pathReportResult struct {
	report pathReport
	cause  uint8
	err    error
}

// pathMonitorModule resolves -gtpu-path-monitor to the responder module to
// read, or "" for none. Echo-based detection is a mandatory capability (TS
// 23.007 20.3.1), so it runs wherever there is a datapath to probe. It owns
// only the transport it needs: Echo Requests leave through the routed
// -end-marker sockets, and Node Reports reuse the N4 socket like every other
// UPF-initiated request, so the N4 bind address is not its concern.
func pathMonitorModule(module, target, appliance, bessAddr, endMarker string) (string, error) {
	switch {
	case module == "off":
		return "", nil
	case bessAddr == "" && module == "auto":
		return "", nil // no datapath, no sessions, no paths
	case bessAddr == "":
		return "", errors.New("-gtpu-path-monitor needs -bess")
	case endMarker == "":
		return "", errors.New("GTP-U path monitoring sends Echo Requests through the routed End Marker sockets: set -end-marker, or -gtpu-path-monitor=off")
	case module != "auto":
		return module, nil
	case target == "graph":
		return "echo0", nil // deploy/upf.yaml's GtpuResponder
	default:
		return appliance, nil
	}
}

func newPathMonitor(interval, t3 time.Duration, n3 int, recovery time.Duration,
	endpoints []session.FTEIDEndpoint, log *slog.Logger) (*pathMonitor, error) {
	if interval < minEchoInterval || t3 <= 0 || n3 < 1 || recovery < 0 {
		return nil, fmt.Errorf("GTP-U path monitoring requires an interval of at least %v, positive T3 and N3, and a nonnegative recovery window", minEchoInterval)
	}
	m := &pathMonitor{interval: interval, t3: t3, n3: n3, recovery: recovery,
		endpoints: make(map[pathEndpointKey]pathEndpoint), log: log}
	for _, ep := range endpoints {
		for _, local := range [...]netip.Addr{ep.IPv4, ep.IPv6} {
			if !local.IsValid() {
				continue
			}
			key := pathEndpointKey{ep.TransportRouteDomain, local}
			if old, ok := m.endpoints[key]; ok && old.id != ep.ID {
				return nil, fmt.Errorf("ambiguous GTP-U Echo ingress: endpoints %d and %d share domain %d and address %s", old.id, ep.ID, key.domain, local)
			}
			m.endpoints[key] = pathEndpoint{ep.ID, ep.Instance}
		}
	}
	return m, nil
}

// change folds one session's committed path-set delta. Only paths own a
// health state; any number of sessions may refer to the same state.
func (m *pathMonitor) change(removed, added []session.TransportPath) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(added) != 0 && m.paths == nil {
		m.paths = make(map[session.TransportPath]*pathState)
		m.sequences = make(map[uint16]session.TransportPath)
	}
	for _, path := range added {
		p := m.paths[path]
		if p == nil {
			p = &pathState{}
			m.paths[path] = p
		}
		if p.refs == 0 {
			m.active++
		}
		p.refs++
	}
	for _, path := range removed {
		p := m.paths[path]
		p.refs--
		if p.refs == 0 {
			m.active--
			m.clearAttempt(p)
			p.misses, p.phase = 0, pathNoReport
			p.failed, p.recovered = time.Time{}, time.Time{}
			// Keep the fresh-Echo rate limit across detach/reattach. The poll
			// reclaims this entry as soon as the 60-second wire limit permits.
			if p.fresh.IsZero() {
				delete(m.paths, path)
			}
		}
	}
	if len(m.paths) == 0 {
		m.paths, m.sequences = nil, nil
	}
}

func (m *pathMonitor) clearAttempt(p *pathState) {
	if p.attempts != 0 {
		delete(m.sequences, p.seq)
		p.attempts = 0
		p.sent, p.deadline = time.Time{}, time.Time{}
	}
}

// observe gives each reply exactly one opportunity to satisfy a sent Echo.
// An endpoint tag plus the two IPs identify the scoped path; the responder
// already checked the GTP header, Recovery IE and both UDP ports.
func (m *pathMonitor) observe(r bess.EchoResponse) {
	path, ok := m.sequences[r.Sequence]
	if !ok || path.Local != r.Local || path.Remote != r.Remote ||
		m.endpoints[pathEndpointKey{path.Domain, path.Local}].id != r.EndpointID {
		return
	}
	p := m.paths[path]
	if p.sent.IsZero() || r.Received.Before(p.sent) || !r.Received.Before(p.deadline) {
		return
	}
	m.clearAttempt(p)
	p.misses = 0
	if p.failed.IsZero() {
		return
	}
	downAt := p.failed
	p.failed = time.Time{}
	if m.recovery > 0 && r.Received.Sub(downAt) <= m.recovery {
		p.recovered = r.Received
		if p.phase == pathFailureAccepted {
			p.phase = pathRecoveryDue
		}
	} else if p.phase == pathFailureAccepted {
		p.phase = pathNoReport
	}
}

// plan first consumes responses observed before their actual T3 deadlines.
// cutoff is taken before draining, so a timer cannot expire using a drain
// that may have happened before its deadline. A broken observation channel
// invalidates pending measurements rather than manufacturing peer failures.
func (m *pathMonitor) plan(cutoff time.Time, association uint64, replies []bess.EchoResponse, observable bool,
	probes []pathProbe, jobs []pathReport) ([]pathProbe, []pathReport) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.association != association
	m.association = association
	if !changed && observable {
		for _, r := range replies {
			m.observe(r)
		}
	}
	// scale: one entry per live routed path, plus at most one minute of
	// maxEchoBurst-per-poll cooldown entries; never a walk over sessions.
	for key, p := range m.paths {
		if p.refs == 0 {
			if !cutoff.Before(p.fresh.Add(minEchoInterval)) {
				delete(m.paths, key)
			}
			continue
		}
		if changed || !observable {
			m.clearAttempt(p)
			p.misses = 0
			if changed {
				p.failed, p.recovered, p.phase = time.Time{}, time.Time{}, pathNoReport
			}
		}
		if association == 0 {
			continue
		}
		if observable && p.attempts != 0 && !p.sent.IsZero() && !cutoff.Before(p.deadline) {
			// TS 23.007 20.3.1: a path is down only once consecutive
			// expirations exceed N3, not when the first request exhausts N3.
			if p.misses == m.n3 {
				if p.failed.IsZero() {
					p.failed, p.recovered = p.deadline, time.Time{}
					p.phase = pathFailureDue
					m.episode++
					p.episode = m.episode
				}
			} else {
				p.misses++
			}
			p.sent, p.deadline = time.Time{}, time.Time{}
			if p.attempts == m.n3 {
				m.clearAttempt(p)
			}
		}
		// A retry uses the same sequence; a fresh request has its own
		// sequence and obeys the 60-second floor independently per path.
		if observable && len(probes) < cap(probes) && (p.attempts != 0 && p.sent.IsZero() ||
			p.attempts == 0 && !cutoff.Before(p.fresh.Add(m.interval)) && len(m.sequences) < 1<<16-1) {
			if p.attempts == 0 {
				// Advance this path's sequence independently, while keeping
				// outstanding requests globally distinct even if local IPs overlap.
				seq := p.seq + 1
				if p.fresh.IsZero() {
					m.seq++
					seq = m.seq
				}
				for {
					if _, busy := m.sequences[seq]; !busy && seq != p.seq {
						break
					}
					seq++
				}
				p.seq = seq
				m.sequences[seq] = key
			}
			p.attempts++
			probes = append(probes, pathProbe{key, p.seq})
		}
		if len(jobs) < cap(jobs) {
			switch p.phase {
			case pathFailureDue:
				p.phase = pathFailureInFlight
				jobs = append(jobs, pathReport{key, p.episode, association, false})
			case pathRecoveryDue:
				p.phase = pathRecoveryInFlight
				jobs = append(jobs, pathReport{key, p.episode, association, true})
			}
		}
	}
	if len(m.paths) == 0 {
		m.paths, m.sequences = nil, nil
	}
	return probes, jobs
}

func (m *pathMonitor) sending(q pathProbe, at time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key, ok := m.sequences[q.seq]; !ok || key != q.path {
		return false
	}
	p := m.paths[q.path]
	if p.attempts == 1 {
		p.fresh = at // preserve cooldown even if the last reference goes during send
	}
	return true
}

func (m *pathMonitor) sent(q pathProbe, started, completed time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key, ok := m.sequences[q.seq]; !ok || key != q.path {
		if p := m.paths[q.path]; p != nil && p.fresh == started {
			p.fresh = completed
		}
		return
	}
	p := m.paths[q.path]
	if p.attempts == 1 {
		p.fresh = completed
	}
	if err != nil {
		m.clearAttempt(p)
		p.misses = 0
		return
	}
	p.sent, p.deadline = started, completed.Add(m.t3)
}

func (m *pathMonitor) reported(r pathReportResult) {
	if r.err != nil || r.cause != ie.CauseRequestAccepted {
		m.log.Warn("GTP-U path report not accepted", "peer", r.report.path.Remote,
			"domain", r.report.path.Domain, "recovery", r.report.recovered, "cause", r.cause, "error", r.err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.paths[r.report.path]
	if p == nil || p.refs == 0 || r.report.association != m.association || p.episode != r.report.episode {
		return
	}
	if r.report.recovered && p.phase != pathRecoveryInFlight || !r.report.recovered && p.phase != pathFailureInFlight {
		return
	}
	p.phase = pathNoReport
	if r.err != nil || r.cause != ie.CauseRequestAccepted {
		return
	}
	if !r.report.recovered {
		if !p.recovered.IsZero() {
			p.phase = pathRecoveryDue
		} else if !p.failed.IsZero() {
			p.phase = pathFailureAccepted
		}
	}
}

func (m *pathMonitor) run(ctx context.Context, compiler *session.Compiler, client *bess.Client, responder string, sender *n4.Server) {
	poll := max(10*time.Millisecond, min(m.t3/4, 250*time.Millisecond))
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	answers := make(chan pathReportResult, pathReportWindow)
	var probes [maxEchoBurst]pathProbe
	var jobs [pathReportWindow]pathReport
	inFlight := 0
	var dropped uint64
	var hadDrainErr, hadSendErr bool
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-answers:
			inFlight--
			m.reported(r)
		case <-ticker.C:
			cutoff := time.Now()
			var replies []bess.EchoResponse
			observable := false
			m.mu.Lock()
			active := m.active != 0
			m.mu.Unlock()
			if active {
				drainCtx, cancel := context.WithTimeout(ctx, poll)
				events, lost, err := client.DrainEchoResponses(drainCtx, responder)
				cancel()
				if err != nil && !hadDrainErr {
					m.log.Warn("GTP-U Echo observation unavailable", "error", err)
				}
				hadDrainErr = err != nil
				if err == nil && lost != dropped {
					m.log.Warn("GTP-U Echo responses lost in the datapath", "previous", dropped, "current", lost)
				}
				replies, observable = events, err == nil && lost == dropped
				if err == nil {
					dropped = lost
				}
			}
			ps, rs := m.plan(cutoff, sender.Association(), replies, observable,
				probes[:0], jobs[:0:pathReportWindow-inFlight])
			for _, r := range rs {
				inFlight++
				if r.recovered {
					m.log.Info("GTP-U path recovered within the reporting window", "domain", r.path.Domain, "local", r.path.Local, "peer", r.path.Remote)
				} else {
					m.log.Warn("GTP-U path failed", "domain", r.path.Domain, "local", r.path.Local, "peer", r.path.Remote)
				}
				instance := m.endpoints[pathEndpointKey{r.path.Domain, r.path.Local}].instance
				go func() {
					cause, err := sender.ReportPath(ctx, r.association, r.path.Remote, instance, r.recovered)
					answers <- pathReportResult{r, cause, err}
				}()
			}
			var sendErr error
			sendCtx, cancel := context.WithTimeout(ctx, poll)
			for _, p := range ps {
				sendAt := time.Now()
				if !m.sending(p, sendAt) {
					continue
				}
				err := compiler.SendPathEcho(sendCtx, p.path, p.seq)
				m.sent(p, sendAt, time.Now(), err)
				if err != nil && sendErr == nil {
					sendErr = err
				}
			}
			cancel()
			if len(ps) != 0 {
				if sendErr != nil && !hadSendErr {
					m.log.Warn("GTP-U Echo injection unavailable", "error", sendErr)
				}
				hadSendErr = sendErr != nil
			}
		}
	}
}
