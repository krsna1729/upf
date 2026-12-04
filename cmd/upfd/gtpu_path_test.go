// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/session"
)

// The monitor is on wherever there is a datapath, and refuses a datapath it
// cannot probe rather than running silently without detection.
func TestGTPUPathMonitorIsOnWheneverThereIsADatapath(t *testing.T) {
	for _, c := range []struct {
		module, target, bess, marker string
		want                         string
		fails                        bool
	}{
		{"auto", "graph", "127.0.0.1:10514", "/run/em.sock", "echo0", false},
		{"auto", "session-major", "127.0.0.1:10514", "/run/em.sock", "upf", false},
		{"auto", "graph", "", "", "", false},
		{"auto", "graph", "127.0.0.1:10514", "", "", true},
		{"off", "graph", "127.0.0.1:10514", "", "", false},
		{"echo_err", "graph", "", "/run/em.sock", "", true},
	} {
		got, err := pathMonitorModule(c.module, c.target, "upf", c.bess, c.marker)
		if got != c.want || (err != nil) != c.fails {
			t.Errorf("%+v: got %q, %v", c, got, err)
		}
	}
}

var echoTestStart = time.Unix(1000, 0)

func echoTestMonitor(t *testing.T, n3 int, window time.Duration) (*pathMonitor, session.TransportPath, session.TransportPath) {
	t.Helper()
	local := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("192.0.2.2")
	m, err := newPathMonitor(time.Minute, time.Second, n3, window, []session.FTEIDEndpoint{
		{ID: 11, TransportRouteDomain: 1, IPv4: local},
		{ID: 12, TransportRouteDomain: 2, IPv4: local},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return m, session.TransportPath{Domain: 1, Local: local, Remote: remote},
		session.TransportPath{Domain: 2, Local: local, Remote: remote}
}

func echoStep(t *testing.T, m *pathMonitor, at time.Duration, replies ...bess.EchoResponse) ([]pathProbe, []pathReport) {
	t.Helper()
	now := echoTestStart.Add(at)
	ps, jobs := m.plan(now, 7, replies, true, make([]pathProbe, 0, 4), make([]pathReport, 0, 4))
	for _, p := range ps {
		if !m.sending(p, now) {
			t.Fatalf("lost planned probe: %+v", p)
		}
		m.sent(p, now, now, nil)
	}
	return ps, jobs
}

func findEchoProbe(t *testing.T, ps []pathProbe, path session.TransportPath) pathProbe {
	t.Helper()
	for _, p := range ps {
		if p.path == path {
			return p
		}
	}
	t.Fatalf("no probe for %+v in %+v", path, ps)
	return pathProbe{}
}

func echoReply(probe pathProbe, endpoint uint32, at time.Duration) bess.EchoResponse {
	return bess.EchoResponse{EndpointID: endpoint, Sequence: probe.seq, Local: probe.path.Local,
		Remote: probe.path.Remote, Received: echoTestStart.Add(at)}
}

func TestGTPUPathFailureAndRecoveryAreScoped(t *testing.T) {
	m, a, b := echoTestMonitor(t, 2, 3*time.Minute)
	m.change(nil, []session.TransportPath{a, b})
	initial, _ := echoStep(t, m, 0, echoReply(pathProbe{a, 1}, 11, 0)) // unsolicited before send
	pa, pb := findEchoProbe(t, initial, a), findEchoProbe(t, initial, b)
	if pa.seq == pb.seq {
		t.Fatal("two outstanding requests from the same IP/port share a sequence")
	}
	wrongPeer := echoReply(pa, 11, 100*time.Millisecond)
	wrongPeer.Remote = netip.MustParseAddr("192.0.2.99")
	_, jobs := echoStep(t, m, 100*time.Millisecond, echoReply(pa, 12, 100*time.Millisecond),
		echoReply(pa, 11, -time.Millisecond), wrongPeer, echoReply(pb, 12, 100*time.Millisecond))
	if len(jobs) != 0 {
		t.Fatalf("premature reports: %+v", jobs)
	}
	retry, jobs := echoStep(t, m, time.Second)
	if len(retry) != 1 || retry[0] != pa || len(jobs) != 0 {
		t.Fatalf("retry=%+v reports=%+v; only domain 1 should retry with its original sequence", retry, jobs)
	}
	// Both attempts expired, but 23.007 requires that the count exceed N3.
	for _, at := range []time.Duration{2 * time.Second, time.Minute - time.Nanosecond} {
		if more, reports := echoStep(t, m, at); len(more)+len(reports) != 0 {
			t.Fatalf("early new request or report at %v: %+v %+v", at, more, reports)
		}
	}
	newCycle, _ := echoStep(t, m, time.Minute)
	freshA, freshB := findEchoProbe(t, newCycle, a), findEchoProbe(t, newCycle, b)
	if freshA.seq == pa.seq {
		t.Fatal("a new request reused the previous request's sequence")
	}
	// A late reply to the old transaction cannot heal the new one; a valid
	// reply on domain 2 cannot heal domain 1 even with identical IP addresses.
	now := time.Minute + 200*time.Millisecond
	echoStep(t, m, now, echoReply(pa, 11, now), echoReply(freshB, 12, now))
	retry, jobs = echoStep(t, m, time.Minute+time.Second)
	if len(retry) != 1 || retry[0] != freshA || len(jobs) != 1 ||
		jobs[0].path != a || jobs[0].recovered || jobs[0].association != 7 {
		t.Fatalf("failed path transition: retry=%+v reports=%+v", retry, jobs)
	}
	failure := jobs[0]
	now = time.Minute + 1200*time.Millisecond
	if _, jobs = echoStep(t, m, now, echoReply(freshA, 11, now)); len(jobs) != 0 {
		t.Fatal("recovery overtook its unacknowledged failure")
	}
	m.reported(pathReportResult{report: failure, cause: ie.CauseRequestAccepted})
	if _, jobs = echoStep(t, m, now); len(jobs) != 1 || jobs[0].path != a || !jobs[0].recovered {
		t.Fatalf("eligible recovery was not queued: %+v", jobs)
	}
	m.reported(pathReportResult{report: jobs[0], cause: ie.CauseRequestAccepted})
	if _, jobs = echoStep(t, m, now+time.Millisecond, echoReply(freshA, 11, now)); len(jobs) != 0 {
		t.Fatalf("duplicate response caused another report: %+v", jobs)
	}
}

func TestGTPUPathRecoveryIsWindowAndAcceptanceBound(t *testing.T) {
	for _, tc := range []struct {
		name   string
		window time.Duration
		cause  uint8
	}{
		{"disabled recovery", 0, ie.CauseRequestAccepted},
		{"past window", time.Second, ie.CauseRequestAccepted},
		{"failure rejected", 3 * time.Minute, ie.CauseRequestRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, a, _ := echoTestMonitor(t, 1, tc.window)
			m.change(nil, []session.TransportPath{a})
			echoStep(t, m, 0)
			echoStep(t, m, time.Second)
			echoStep(t, m, time.Minute)
			_, jobs := echoStep(t, m, time.Minute+time.Second)
			if len(jobs) != 1 || jobs[0].recovered {
				t.Fatalf("want failure after two expiries: %+v", jobs)
			}
			m.reported(pathReportResult{report: jobs[0], cause: tc.cause})
			ps, _ := echoStep(t, m, 2*time.Minute)
			now := 2*time.Minute + time.Millisecond
			if _, jobs := echoStep(t, m, now, echoReply(findEchoProbe(t, ps, a), 11, now)); len(jobs) != 0 {
				t.Fatalf("ineligible recovery: %+v", jobs)
			}
		})
	}
}

func TestGTPUPathObservationLossIsNotPeerLoss(t *testing.T) {
	m, a, _ := echoTestMonitor(t, 1, time.Minute)
	m.change(nil, []session.TransportPath{a})
	echoStep(t, m, 0)
	echoStep(t, m, time.Second)
	// An attempted local write that cannot enter the transport is not a T3 miss.
	now := echoTestStart.Add(time.Minute)
	ps, _ := m.plan(now, 7, nil, true, make([]pathProbe, 0, 1), nil)
	p := findEchoProbe(t, ps, a)
	m.sent(p, now, now, errors.New("inject unavailable"))
	if _, jobs := echoStep(t, m, time.Minute+time.Second); len(jobs) != 0 {
		t.Fatalf("local injection failure reported as peer loss: %+v", jobs)
	}
	echoStep(t, m, 2*time.Minute)
	now = echoTestStart.Add(2*time.Minute + time.Second)
	if _, jobs := m.plan(now, 7, nil, false, nil, make([]pathReport, 0, 1)); len(jobs) != 0 {
		t.Fatalf("observation outage reported as peer loss: %+v", jobs)
	}
}

func TestGTPUPathProbeCountFollowsPathsNotSessions(t *testing.T) {
	for _, count := range []int{64, 8000} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			m, a, _ := echoTestMonitor(t, 2, time.Minute)
			uses := []session.TransportPath{a}
			for range count {
				m.change(nil, uses)
			}
			ps, _ := echoStep(t, m, 0)
			if len(ps) != 1 || len(m.paths) != 1 {
				t.Fatalf("%d sessions triggered %d probes and %d states for one path", count, len(ps), len(m.paths))
			}
			for range count {
				m.change(uses, nil)
			}
			m.change(nil, uses)
			if ps, _ := echoStep(t, m, time.Second); len(ps) != 0 {
				t.Fatalf("path reattach bypassed fresh Echo rate limit: %+v", ps)
			}
			m.change(uses, nil)
			if ps, _ := echoStep(t, m, time.Minute); len(ps) != 0 || len(m.paths) != 0 {
				t.Fatalf("unreferenced cooled-down path retained or probed: %+v", ps)
			}
		})
	}
}
