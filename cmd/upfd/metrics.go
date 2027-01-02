// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"net"
	"net/http"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/krsna1729/bess/sdk/go/routebridge"
	"github.com/krsna1729/upf/internal/session"
)

// reportStats is what the reporting loop counts: the reports it sent and what
// became of them. A report the SMF answers is sent; one it refuses is refused
// (a decision, so the loop does not try it again); one it leaves unanswered is
// held for a later attempt; one the queue has no room for is dropped; and one
// whose session ended while it waited is cancelled (its usage went in the
// session's termination report instead).
type reportStats struct {
	sent      atomic.Uint64
	refused   atomic.Uint64
	held      atomic.Uint64
	dropped   atomic.Uint64
	cancelled atomic.Uint64
	// The downlink half: the reports that told the SMF about packets being
	// held, and the ones it would not take (offered again on the next tick).
	ddnSent   atomic.Uint64
	ddnFailed atomic.Uint64
}

// peerState is the part of the PFCP node the endpoint reports: whether a CP
// function is associated, and which.
type peerState interface {
	Peer() (nodeID string, addr net.Addr, associated bool)
}

// metricsHandler serves this node's own numbers in the Prometheus text format
// (one sample per line, name and labels then value), so an operator's scraper
// reads them from the node that measured them:
//
//	upf_sessions                       the sessions the session layer holds now
//	upf_sessions_{established,modified,deleted}_total
//	upf_sessions_refused_total         requests answered with a cause but accepted
//	upf_sessions_unadmitted_total      establishments refused before dataplane work (capacity or heap room; also refused)
//	upf_heap_admission_closed          1 while -heap-admission refuses new sessions, else 0
//	upf_heap_admission_refused_total   establishments refused for heap room alone
//	upf_go_heap_live_bytes             the heap the last collection kept live
//	upf_go_memory_limit_bytes          the Go memory limit the heap is held under, when there is one
//	upf_end_markers_total{outcome}     End Markers sent, or failed (the graph's port took none)
//	upf_buffer_flows_total{outcome}    release/drop commands accepted, or refused (accepted, not completed)
//	upf_usage_reports_total{outcome}   sent, refused, held (no answer yet), dropped, cancelled (the session ended first)
//	upf_pfcp_associated                a CP function is associated (1) or not (0)
//	upf_pfcp_peer_info{node_id,address}  the associated CP function, if any
//	upf_route_bridge_{synced,linux_routes,installed,routes,neighbors,groups,collisions,starved,quarantined}
//	                                   each -route-bridge mirror, by module, router and domain
//
// A session is a cache of what the SMF asked for, so these are the SMF's own
// view of this node rather than the dataplane's; the usage a report carries is
// the graph's, and `ci/bench-n4.sh` measures the wire.
func metricsHandler(sessions *session.Compiler, pfcp peerState, reports *reportStats, heap *heapGauge, admission *heapAdmissionRecovery, routes []*routeBridge) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		stats := sessions.Stats()

		fmt.Fprintf(&b, "# HELP upf_sessions The PFCP sessions this node holds now.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions gauge\n")
		fmt.Fprintf(&b, "upf_sessions %d\n", stats.Sessions)
		fmt.Fprintf(&b, "# HELP upf_sessions_established_total Establishments that became a session.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_established_total counter\n")
		fmt.Fprintf(&b, "upf_sessions_established_total %d\n", stats.Established)
		fmt.Fprintf(&b, "# HELP upf_sessions_modified_total Modifications applied.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_modified_total counter\n")
		fmt.Fprintf(&b, "upf_sessions_modified_total %d\n", stats.Modified)
		fmt.Fprintf(&b, "# HELP upf_sessions_deleted_total Deletions applied.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_deleted_total counter\n")
		fmt.Fprintf(&b, "upf_sessions_deleted_total %d\n", stats.Deleted)
		fmt.Fprintf(&b, "# HELP upf_sessions_refused_total Session requests answered with a cause other than accepted.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_refused_total counter\n")
		fmt.Fprintf(&b, "upf_sessions_refused_total %d\n", stats.Refused)
		fmt.Fprintf(&b, "# HELP upf_sessions_unadmitted_total Establishments refused before dataplane work by hard session capacity or -heap-admission; also counted in upf_sessions_refused_total.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_unadmitted_total counter\n")
		fmt.Fprintf(&b, "upf_sessions_unadmitted_total %d\n", stats.Unadmitted)
		fmt.Fprintf(&b, "# HELP upf_session_capacity Hard bound on established plus reserved sessions.\n")
		fmt.Fprintf(&b, "# TYPE upf_session_capacity gauge\n")
		fmt.Fprintf(&b, "upf_session_capacity %d\n", stats.SessionCapacity)
		fmt.Fprintf(&b, "# HELP upf_sessions_reserved In-flight or uncertain establishments not included in upf_sessions.\n")
		fmt.Fprintf(&b, "# TYPE upf_sessions_reserved gauge\n")
		fmt.Fprintf(&b, "upf_sessions_reserved %d\n", stats.ReservedSessions)
		if admission != nil {
			closed := 0
			if admission.closedGauge.Load() {
				closed = 1
			}
			fmt.Fprintf(&b, "# HELP upf_heap_admission_closed 1 while -heap-admission refuses new sessions (estimated live heap past its share), else 0.\n")
			fmt.Fprintf(&b, "# TYPE upf_heap_admission_closed gauge\n")
			fmt.Fprintf(&b, "upf_heap_admission_closed %d\n", closed)
			fmt.Fprintf(&b, "# HELP upf_heap_admission_refused_total Establishments refused for heap room alone; also counted in upf_sessions_unadmitted_total.\n")
			fmt.Fprintf(&b, "# TYPE upf_heap_admission_refused_total counter\n")
			fmt.Fprintf(&b, "upf_heap_admission_refused_total %d\n", admission.refusals.Load())
		}
		hr := heap.read()
		live, limit := hr.live, hr.limit
		fmt.Fprintf(&b, "# HELP upf_go_heap_live_bytes The heap the last garbage collection kept live.\n")
		fmt.Fprintf(&b, "# TYPE upf_go_heap_live_bytes gauge\n")
		fmt.Fprintf(&b, "upf_go_heap_live_bytes %d\n", live)
		fmt.Fprintf(&b, "# HELP upf_go_memory_limit_bytes Soft Go runtime memory target; not an RSS or cgroup ceiling.\n")
		fmt.Fprintf(&b, "# TYPE upf_go_memory_limit_bytes gauge\n")
		if limit > 0 {
			fmt.Fprintf(&b, "upf_go_memory_limit_bytes %d\n", limit)
		}
		// Cumulative CPU includes concurrent collection and allocating-goroutine
		// assists; short stop-the-world pauses alone do not measure this cost.
		gc := [...]metrics.Sample{
			{Name: "/cpu/classes/gc/mark/assist:cpu-seconds"},
			{Name: "/cpu/classes/gc/total:cpu-seconds"},
			{Name: "/gc/heap/allocs:bytes"},
		}
		metrics.Read(gc[:])
		fmt.Fprintf(&b, "# HELP upf_go_gc_assist_cpu_seconds_total CPU seconds spent by allocating goroutines assisting GC.\n")
		fmt.Fprintf(&b, "# TYPE upf_go_gc_assist_cpu_seconds_total counter\n")
		fmt.Fprintf(&b, "upf_go_gc_assist_cpu_seconds_total %g\n", gc[0].Value.Float64())
		fmt.Fprintf(&b, "# HELP upf_go_gc_cpu_seconds_total CPU seconds spent on all GC work, not only pauses.\n")
		fmt.Fprintf(&b, "# TYPE upf_go_gc_cpu_seconds_total counter\n")
		fmt.Fprintf(&b, "upf_go_gc_cpu_seconds_total %g\n", gc[1].Value.Float64())
		fmt.Fprintf(&b, "# HELP upf_go_heap_allocated_bytes_total Cumulative Go heap allocation bytes.\n")
		fmt.Fprintf(&b, "# TYPE upf_go_heap_allocated_bytes_total counter\n")
		fmt.Fprintf(&b, "upf_go_heap_allocated_bytes_total %d\n", gc[2].Value.Uint64())
		fmt.Fprintf(&b, "# HELP upf_end_markers_total End Marker packets by outcome: sent, or refused by the graph's port.\n")
		fmt.Fprintf(&b, "# TYPE upf_end_markers_total counter\n")
		fmt.Fprintf(&b, "upf_end_markers_total{outcome=\"sent\"} %d\n", stats.Markers)
		fmt.Fprintf(&b, "upf_end_markers_total{outcome=\"failed\"} %d\n", stats.MarkerFailures)
		fmt.Fprintf(&b, "# HELP upf_buffer_flows_total Release and drop commands for buffering flows: accepted releases, accepted drops, and refusals. A command is counted when the daemon accepted it, not when the store applied it.\n")
		fmt.Fprintf(&b, "# TYPE upf_buffer_flows_total counter\n")
		fmt.Fprintf(&b, "upf_buffer_flows_total{outcome=\"released\"} %d\n", stats.BuffersReleased)
		fmt.Fprintf(&b, "upf_buffer_flows_total{outcome=\"dropped\"} %d\n", stats.BuffersDropped)
		fmt.Fprintf(&b, "upf_buffer_flows_total{outcome=\"failed\"} %d\n", stats.BufferFailures)

		fmt.Fprintf(&b, "# HELP upf_usage_reports_total PFCP Session Report Requests by outcome.\n")
		fmt.Fprintf(&b, "# TYPE upf_usage_reports_total counter\n")
		fmt.Fprintf(&b, "upf_usage_reports_total{outcome=\"sent\"} %d\n", reports.sent.Load())
		fmt.Fprintf(&b, "upf_usage_reports_total{outcome=\"refused\"} %d\n", reports.refused.Load())
		fmt.Fprintf(&b, "upf_usage_reports_total{outcome=\"held\"} %d\n", reports.held.Load())
		fmt.Fprintf(&b, "upf_usage_reports_total{outcome=\"dropped\"} %d\n", reports.dropped.Load())
		fmt.Fprintf(&b, "upf_usage_reports_total{outcome=\"cancelled\"} %d\n", reports.cancelled.Load())
		fmt.Fprintf(&b, "# HELP upf_downlink_reports_total Downlink Data Reports by outcome: delivered, or not taken (retried next tick).\n")
		fmt.Fprintf(&b, "# TYPE upf_downlink_reports_total counter\n")
		fmt.Fprintf(&b, "upf_downlink_reports_total{outcome=\"sent\"} %d\n", reports.ddnSent.Load())
		fmt.Fprintf(&b, "upf_downlink_reports_total{outcome=\"failed\"} %d\n", reports.ddnFailed.Load())

		node, addr, associated := pfcp.Peer()
		fmt.Fprintf(&b, "# HELP upf_pfcp_associated A CP function is associated with this node.\n")
		fmt.Fprintf(&b, "# TYPE upf_pfcp_associated gauge\n")
		if associated {
			fmt.Fprintf(&b, "upf_pfcp_associated 1\n")
		} else {
			fmt.Fprintf(&b, "upf_pfcp_associated 0\n")
		}
		// An info metric: the identity is a label, and the value is always 1
		// (a peer that is not associated has none to report).
		fmt.Fprintf(&b, "# HELP upf_pfcp_peer_info The associated CP function.\n")
		fmt.Fprintf(&b, "# TYPE upf_pfcp_peer_info gauge\n")
		if associated {
			fmt.Fprintf(&b, "upf_pfcp_peer_info{node_id=%q,address=%q} 1\n", node, addr.String())
		}
		if stats.Steer != nil {
			steer := stats.Steer
			fmt.Fprintf(&b, "# HELP upf_steer_sessions Live sessions by steering tier: 1 identifier-steered, 2 needs an exact per-session rule, 3 no steerable identifier.\n")
			fmt.Fprintf(&b, "# TYPE upf_steer_sessions gauge\n")
			for i, tier := range []string{"1", "2", "3"} {
				count := steer.Tiers[i]
				fmt.Fprintf(&b, "upf_steer_sessions{tier=%q} %d\n", tier, count)
			}
			fmt.Fprintf(&b, "# HELP upf_steer_session_share Share of live sessions in each steering tier.\n")
			fmt.Fprintf(&b, "# TYPE upf_steer_session_share gauge\n")
			for i, tier := range []string{"1", "2", "3"} {
				share := 0.0
				if stats.Sessions != 0 {
					share = float64(steer.Tiers[i]) / float64(stats.Sessions)
				}
				fmt.Fprintf(&b, "upf_steer_session_share{tier=%q} %g\n", tier, share)
			}
			fmt.Fprintf(&b, "# HELP upf_steer_index_sessions Live sessions by owner RETA index.\n")
			fmt.Fprintf(&b, "# TYPE upf_steer_index_sessions gauge\n")
			used, minCount, maxCount := 0, ^uint32(0), uint32(0)
			for idx, count := range steer.IndexSessions {
				if count == 0 {
					continue
				}
				fmt.Fprintf(&b, "upf_steer_index_sessions{index=%q} %d\n", strconv.Itoa(idx), count)
				used++
				if count < minCount {
					minCount = count
				}
				if count > maxCount {
					maxCount = count
				}
			}
			if used == 0 {
				minCount = 0
			}
			fmt.Fprintf(&b, "# HELP upf_steer_indexes_used Owner RETA indexes holding at least one session.\n")
			fmt.Fprintf(&b, "# TYPE upf_steer_indexes_used gauge\n")
			fmt.Fprintf(&b, "upf_steer_indexes_used %d\n", used)
			fmt.Fprintf(&b, "# HELP upf_steer_index_skew Difference between the busiest and least-busy used owner RETA indexes.\n")
			fmt.Fprintf(&b, "# TYPE upf_steer_index_skew gauge\n")
			fmt.Fprintf(&b, "upf_steer_index_skew %d\n", maxCount-minCount)
			if len(steer.Workers) != 0 {
				fmt.Fprintf(&b, "# HELP upf_steer_worker_sessions Live sessions by owner worker.\n")
				fmt.Fprintf(&b, "# TYPE upf_steer_worker_sessions gauge\n")
				minWorker, maxWorker := ^uint32(0), uint32(0)
				for _, worker := range steer.Workers {
					fmt.Fprintf(&b, "upf_steer_worker_sessions{worker=%q} %d\n",
						strconv.FormatUint(uint64(worker.ID), 10), worker.Sessions)
					if worker.Sessions < minWorker {
						minWorker = worker.Sessions
					}
					if worker.Sessions > maxWorker {
						maxWorker = worker.Sessions
					}
				}
				if minWorker == ^uint32(0) {
					minWorker = 0
				}
				fmt.Fprintf(&b, "# HELP upf_steer_worker_weight Configured capacity weight of an owner worker.\n")
				fmt.Fprintf(&b, "# TYPE upf_steer_worker_weight gauge\n")
				for _, worker := range steer.Workers {
					fmt.Fprintf(&b, "upf_steer_worker_weight{worker=%q} %d\n",
						strconv.FormatUint(uint64(worker.ID), 10), worker.Weight)
				}
				fmt.Fprintf(&b, "# HELP upf_steer_worker_skew Difference between the busiest and least-busy worker's owner sessions (raw counts, not weight-normalized).\n")
				fmt.Fprintf(&b, "# TYPE upf_steer_worker_skew gauge\n")
				fmt.Fprintf(&b, "upf_steer_worker_skew %d\n", maxWorker-minWorker)
			}
		}

		writeRouteBridges(&b, routes)

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if _, err := w.Write([]byte(b.String())); err != nil {
			// The client went away mid-answer: nothing to do about it here,
			// and nothing the endpoint's own numbers should count.
			_ = err
		}
	})
}

// metricsServer binds the endpoint on addr and returns it with its listener: a
// port that is already in use is a startup failure rather than a log line after
// "listening" has been printed, and the listener's own address is what the log
// reports, so `:0` (any free port) is a real answer.
func metricsServer(addr string, handler http.Handler) (*http.Server, net.Listener, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, nil, fmt.Errorf("-metrics %q: %w", addr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("-metrics: %w", err)
	}
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}, ln, nil
}

// writeRouteBridges is every bridge's state, one series per bridge.
func writeRouteBridges(b *strings.Builder, routes []*routeBridge) {
	type state struct {
		labels string
		synced int
		routebridge.Status
	}
	states := make([]state, 0, len(routes))
	for _, r := range routes {
		s, ready := r.status()
		st := state{Status: s, labels: fmt.Sprintf("module=%q,router=%q,domain=\"%d\"",
			r.spec.module, string(r.spec.side), r.spec.cfg.Domain)}
		if ready && s.LastError == "" {
			st.synced = 1
		}
		states = append(states, st)
	}
	if len(states) == 0 {
		return
	}
	for _, m := range []struct {
		name, help string
		value      func(state) int
	}{
		{"synced", "1 once the first Linux table is installed and the last update succeeded, else 0.", func(s state) int { return s.synced }},
		{"linux_routes", "Routes held from the mirrored Linux table.", func(s state) int { return s.LinuxRoutes }},
		{"installed", "Prefixes the bridge asks the router for.", func(s state) int { return s.Installed }},
		{"routes", "Owned routes the router confirmed.", func(s state) int { return s.Router.Routes }},
		{"neighbors", "Owned neighbor bindings the router confirmed.", func(s state) int { return s.Router.Neighbors }},
		{"groups", "Owned next-hop groups the router confirmed.", func(s state) int { return s.Router.Groups }},
		{"starved", "Routes left as they were: no free next-hop id, group id, resolver entry or room in the route table.", func(s state) int { return s.Router.Starved }},
		{"collisions", "Linux routes withheld: a route the bridge does not own holds the key.", func(s state) int { return len(s.Router.Collisions) }},
		{"quarantined", "Next-hop and group ids of an unresolved transaction, never reused.", func(s state) int { return s.Router.Quarantined }},
	} {
		fmt.Fprintf(b, "# HELP upf_route_bridge_%s %s\n# TYPE upf_route_bridge_%s gauge\n", m.name, m.help, m.name)
		for _, s := range states {
			fmt.Fprintf(b, "upf_route_bridge_%s{%s} %d\n", m.name, s.labels, m.value(s))
		}
	}
}
