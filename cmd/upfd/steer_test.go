// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/session"
)

const msKeyHex = "6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa"

func TestParseSteer(t *testing.T) {
	h, err := parseSteer("key=6d:5a:56:da:25:5b:0e:c2:41:67:25:3d:43:a3:8f:b0:d0:ca:2b:cb:ae:7b:30:b4:77:cb:2d:a3:80:30:f2:0c:6a:42:b7:3b:be:ac:01:fa," +
		"index-bits=9,v4-offset=4,v6-offset=16,v6-prefix=64,teid-offset=8")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Key) != 40 || h.IndexBits != 9 || h.V4Offset != 4 || h.V6Offset != 16 || h.V6PrefixBits != 64 || h.TEIDOffset != 8 {
		t.Fatalf("parsed %+v", h)
	}
	for _, tc := range []struct{ spec, want string }{
		{"key=" + msKeyHex + ",index-bits=9,v4-offset=4,v6-offset=16", "v6-prefix is required"},
		{"key=" + msKeyHex + ",index-bits=9,v4-offset=4,v6-offset=16,v6-prefix=64,queues=4", "unknown key"},
		{"key=" + msKeyHex + ",index-bits=9,index-bits=8,v4-offset=4,v6-offset=16,v6-prefix=64", "given twice"},
		{"key=zz,index-bits=9,v4-offset=4,v6-offset=16,v6-prefix=64", "key:"},
		{"key=" + msKeyHex + ",index-bits=9,v4-offset=4,v6-offset=24,v6-prefix=64", "too short"},
		{"key=" + msKeyHex + ",index-bits=9,v4-offset=4,v6-offset=16,v6-prefix=64,teid-offset=-1", "negative"},
	} {
		if _, err := parseSteer(tc.spec); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.spec, err, tc.want)
		}
	}
}

func TestParseSteerWorkers(t *testing.T) {
	h, err := parseSteer("key=" + msKeyHex + ",index-bits=2,v4-offset=4,v6-offset=16,v6-prefix=64")
	if err != nil {
		t.Fatal(err)
	}
	workers, workerOf, err := parseSteerWorkers("worker=4,weight=3,indices=0,indices=3;worker=9,indices=1-2", h)
	if err != nil {
		t.Fatal(err)
	}
	if len(workers) != 2 || workers[0] != (session.SteerWorker{ID: 4, Weight: 3}) ||
		workers[1] != (session.SteerWorker{ID: 9, Weight: 1}) {
		t.Fatalf("workers = %+v", workers)
	}
	if len(workerOf) != 4 || workerOf[0] != 0 || workerOf[1] != 1 || workerOf[2] != 1 || workerOf[3] != 0 {
		t.Fatalf("worker map = %v", workerOf)
	}
	for _, tc := range []struct{ spec, want string }{
		{"worker=0,indices=0-1", "RETA index 2 has no worker"},
		{"worker=0,indices=0-2;worker=1,indices=2-3", "assigned twice"},
		{"worker=0,indices=0-4", "outside 0..3"},
		{"indices=0-3", "worker is required"},
		{"worker=0,weight=0,indices=0-3", "weight must be positive"},
		{"worker=0,indices=0-3;worker=0,indices=2", "named twice"},
		{"worker=0,indices=3-2", "reversed"},
		{"worker=0,indices=0-3,queues=2", "unknown field"},
		{"", "no workers"},
	} {
		if _, _, err := parseSteerWorkers(tc.spec, h); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: err %v, want %q", tc.spec, err, tc.want)
		}
	}
}

// The report warns about the pools that leave RETA indexes without sessions
// and about an IPv6 pool the port's prefix hash cannot steer, and reports the
// others' spread.
func TestReportSteeringWarnsAboutPoolsThatCannotSteer(t *testing.T) {
	h, err := parseSteer("key=" + msKeyHex + ",index-bits=8,v4-offset=4,v6-offset=16,v6-prefix=96")
	if err != nil {
		t.Fatal(err)
	}
	d, err := routing.New([]routing.Interface{{Instance: "internet", Domain: 0, Pool: []netip.Prefix{
		netip.MustParsePrefix("10.45.0.0/16"),    // full rank
		netip.MustParsePrefix("10.46.0.16/28"),   // 4 varying bits for 8 index bits
		netip.MustParsePrefix("2001:db8:7::/48"), // /64s, but the port hashes /96
	}}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	reportSteering(slog.New(slog.NewTextHandler(&out, nil)), h, d)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), out.String())
	}
	for i, want := range []string{
		`level=INFO msg="steering pool" instance=internet pool=10.45.0.0/16 allocation=32 rank=8 reachable_indexes=256 indexes=256`,
		`level=WARN msg="steering pool leaves RETA entries without an address`,
		`level=WARN msg="steering pool" instance=internet pool=2001:db8:7::/48 error="pool 2001:db8:7::/48: a /64 is shorter than the /96`,
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d: %s\nwant it to contain %s", i, lines[i], want)
		}
	}
}

// A full-rank pool with one address per index still leaves the entries that
// only its network and broadcast addresses land on without a session.
func TestReportSteeringCountsOnlyAllocatableAddresses(t *testing.T) {
	h, err := parseSteer("key=" + msKeyHex + ",index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64")
	if err != nil {
		t.Fatal(err)
	}
	d, err := routing.New([]routing.Interface{{Instance: "internet", Domain: 0,
		Pool: []netip.Prefix{netip.MustParsePrefix("10.45.7.0/25")}}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	reportSteering(slog.New(slog.NewTextHandler(&out, nil)), h, d)
	want := `level=WARN msg="steering pool leaves RETA entries without an address; put every worker's queue at an entry the pool reaches" ` +
		`instance=internet pool=10.45.7.0/25 allocation=32 rank=7 reachable_indexes=126 indexes=128 min_per_index=1 max_per_index=1`
	if !strings.Contains(out.String(), want) {
		t.Fatalf("report:\n%s\nwant it to contain %s", out.String(), want)
	}
}

func TestSteerMetricsExportsPerWorkerSessionsAndSkew(t *testing.T) {
	h, err := parseSteer("key=" + msKeyHex + ",index-bits=8,v4-offset=4,v6-offset=16,v6-prefix=64,teid-offset=0")
	if err != nil {
		t.Fatal(err)
	}
	workerOf := make([]uint16, 1<<h.IndexBits)
	for i := range workerOf {
		if i != 0 {
			workerOf[i] = 1
		}
	}
	cfg := reportConfig()
	cfg.Steer = &session.Steer{
		Hash:     h,
		Workers:  []session.SteerWorker{{ID: 0, Weight: 2}, {ID: 1, Weight: 1}},
		WorkerOf: workerOf,
	}
	compiler := session.New(cfg, &fakeDataplane{}, discardLogger())
	resp, ok := compiler.Establish(reportLoopEstablishment(1, 0x9101)).(*message.SessionEstablishmentResponse)
	if !ok || resp.Cause == nil {
		t.Fatalf("establishment was not answered: %v", resp)
	}
	stats := compiler.Stats()
	if stats.Steer == nil || len(stats.Steer.Workers) != 2 ||
		stats.Steer.Workers[0].Sessions != 1 || stats.Steer.Workers[1].Sessions != 0 {
		t.Fatalf("steer stats = %+v, want one session on worker 0", stats.Steer)
	}
	rec := httptest.NewRecorder()
	metricsHandler(compiler, fakePeer{}, &reportStats{}, newHeapGauge(), nil, nil).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`upf_steer_worker_sessions{worker="0"} 1`,
		`upf_steer_worker_sessions{worker="1"} 0`,
		`upf_steer_worker_weight{worker="0"} 2`,
		`upf_steer_worker_weight{worker="1"} 1`,
		"upf_steer_worker_skew 1\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics do not report %q:\n%s", want, body)
		}
	}
}

func TestSteerMetricsEndpointExportsTiersAndSkew(t *testing.T) {
	h, err := parseSteer("key=" + msKeyHex + ",index-bits=8,v4-offset=4,v6-offset=16,v6-prefix=64,teid-offset=0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := reportConfig()
	cfg.Steer = &session.Steer{Hash: h}
	compiler := session.New(cfg, &fakeDataplane{}, discardLogger())
	resp, ok := compiler.Establish(reportLoopEstablishment(1, 0x9101)).(*message.SessionEstablishmentResponse)
	if !ok || resp.Cause == nil {
		t.Fatalf("establishment was not answered: %v", resp)
	}
	stats := compiler.Stats()
	if stats.Steer == nil || stats.Steer.Tiers[1] != 1 {
		t.Fatalf("steer stats = %+v, want one Tier 2 session", stats.Steer)
	}
	rec := httptest.NewRecorder()
	metricsHandler(compiler, fakePeer{}, &reportStats{}, newHeapGauge(), nil, nil).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`upf_steer_sessions{tier="1"} 0`,
		`upf_steer_sessions{tier="2"} 1`,
		`upf_steer_session_share{tier="2"} 1`,
		"upf_steer_indexes_used 1\n",
		"upf_steer_index_skew 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics do not report %q:\n%s", want, body)
		}
	}
}
