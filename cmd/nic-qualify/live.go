// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"

	sdk "github.com/krsna1729/bess/sdk/go/bess"
	pb "github.com/krsna1729/bess/sdk/go/controlv2"
	upfbess "github.com/krsna1729/upf/internal/bess"
)

type runner struct {
	cfg    Config
	client *upfbess.Client
	sdk    *sdk.Client
}

func qualify(cfg Config) (Report, error) {
	flows, err := buildFlows(cfg)
	if err != nil {
		return Report{}, err
	}
	budget := 2*time.Minute + time.Duration(cfg.Flows)*(cfg.Drain+cfg.Settle+500*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	client, err := upfbess.Dial(ctx, cfg.BESS)
	if err != nil {
		return Report{}, fmt.Errorf("dial %s: %w", cfg.BESS, err)
	}
	defer client.Close()
	return runLive(ctx, cfg, client, flows)
}

func runLive(ctx context.Context, cfg Config, client *upfbess.Client, flows []Flow) (Report, error) {
	report := baseReport(cfg)
	report.DaemonVersion = client.Version()
	txName, rxName := "tx", "rx"
	if cfg.TXPort.equal(cfg.RXPort) {
		txName, rxName = "port0", "port0"
	}
	r := &runner{cfg: cfg, client: client, sdk: client.SDK()}
	// The runner replaces the daemon's pipeline; leave its workers paused
	// even when a timeout or a failed apply ends the run early.
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = r.sdk.PauseWorkers(cleanupCtx)
	}()
	base, err := r.pipeline(ctx, false, txName, rxName, nil)
	if err != nil {
		return report, err
	}
	fail := func(err error) (Report, error) {
		report.Error = err.Error()
		return report, err
	}
	if err := r.sdk.PauseWorkers(ctx); err != nil {
		return fail(fmt.Errorf("pause workers: %w", err))
	}
	if _, err := r.sdk.ApplyPipeline(ctx, base); err != nil {
		return fail(fmt.Errorf("apply qualification pipeline: %w", err))
	}
	if err := client.Refresh(ctx); err != nil {
		return fail(fmt.Errorf("refresh resources: %w", err))
	}
	if err := r.reportApplied(ctx, &report, rxName); err != nil {
		return fail(err)
	}
	baseline, err := r.drainAndRead(ctx)
	if err != nil {
		return fail(err)
	}
	for _, f := range flows {
		flowPipeline, err := r.pipeline(ctx, true, txName, rxName, &f)
		if err != nil {
			return fail(err)
		}
		if err := r.sdk.PauseWorkers(ctx); err != nil {
			return fail(fmt.Errorf("pause before flow %s: %w", f.Name, err))
		}
		if _, err := r.sdk.ApplyPipeline(ctx, flowPipeline); err != nil {
			// BESS rejects an unsupported rss_key/rss_hf/rss_reta here; keep
			// the daemon's message in the report as the capability answer.
			return fail(fmt.Errorf("flow %s: apply flow pipeline: %w", f.Name, err))
		}
		if err := r.sdk.ResumeWorkers(ctx); err != nil {
			return fail(fmt.Errorf("flow %s: resume: %w", f.Name, err))
		}
		if err := r.waitForFirst(ctx, baseline); err != nil {
			return fail(fmt.Errorf("flow %s: %w", f.Name, err))
		}
		time.Sleep(cfg.Settle)
		if err := r.sdk.PauseWorkers(ctx); err != nil {
			return fail(fmt.Errorf("flow %s: pause: %w", f.Name, err))
		}
		now, err := r.readCounts(ctx)
		if err != nil {
			return fail(fmt.Errorf("flow %s: read metrics: %w", f.Name, err))
		}
		packets := make(map[string]int64)
		for i := 0; i < cfg.Queues; i++ {
			d := int64(now[i] - baseline[i])
			if d < 0 {
				d = 0
			}
			packets[fmt.Sprintf("q%d", i)] = d
		}
		pass := packets[fmt.Sprintf("q%d", f.Queue)] > 0
		for i := 0; i < cfg.Queues; i++ {
			if i != f.Queue && packets[fmt.Sprintf("q%d", i)] != 0 {
				pass = false
			}
		}
		report.Flows = append(report.Flows, FlowResult{
			Name: f.Name, Key: f.Key, PredictedIndex: f.Index, PredictedQueue: f.Queue,
			Packets: packets, Pass: pass,
		})
		if _, err := r.sdk.ApplyPipeline(ctx, base); err != nil {
			return fail(fmt.Errorf("flow %s: remove flow pipeline: %w", f.Name, err))
		}
		baseline, err = r.drainAndRead(ctx)
		if err != nil {
			return fail(fmt.Errorf("flow %s: drain: %w", f.Name, err))
		}
	}
	return report, nil
}

func (r *runner) drainAndRead(ctx context.Context) ([]float64, error) {
	// The base pipeline has no Source. Run it long enough to drain packets
	// already in the NIC's RX rings, then read the per-queue baseline.
	if err := r.sdk.ResumeWorkers(ctx); err != nil {
		return nil, fmt.Errorf("resume drain: %w", err)
	}
	time.Sleep(r.cfg.Drain)
	if err := r.sdk.PauseWorkers(ctx); err != nil {
		return nil, fmt.Errorf("pause after drain: %w", err)
	}
	return r.readCounts(ctx)
}

func (r *runner) readCounts(ctx context.Context) ([]float64, error) {
	samples, err := r.sdk.Metrics(ctx)
	if err != nil {
		return nil, err
	}
	counts := make([]float64, r.cfg.Queues)
	want := make(map[string]int, r.cfg.Queues)
	for i := 0; i < r.cfg.Queues; i++ {
		want[fmt.Sprintf("q%d", i)] = i
	}
	for _, s := range samples {
		if s.GetName() != "bess_gate_packets_total" {
			continue
		}
		labels := s.GetLabels()
		i, ok := want[labels["module"]]
		if !ok || labels["direction"] != "out" || labels["gate"] != "0" {
			continue
		}
		counts[i] += s.GetValue()
	}
	return counts, nil
}

func (r *runner) waitForFirst(ctx context.Context, baseline []float64) error {
	deadline := time.Now().Add(r.cfg.Timeout)
	for {
		now, err := r.readCounts(ctx)
		if err != nil {
			return fmt.Errorf("read metrics: %w", err)
		}
		for i := range now {
			if now[i] > baseline[i] {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no receive queue saw a packet within %s (is the TX-to-RX loopback connected?)", r.cfg.Timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *runner) reportApplied(ctx context.Context, report *Report, rxName string) error {
	g, err := r.client.AppliedGraph(ctx)
	if err != nil {
		return fmt.Errorf("applied graph: %w", err)
	}
	for _, port := range g.Ports {
		if port.Name != rxName {
			continue
		}
		hf := port.RSSHF
		report.ReportedRSSKey = hex.EncodeToString(port.RSSKey)
		report.ReportedRSSHF = &hf
		report.ReportedRSSRETA = append([]uint32(nil), port.RSSRETA...)
		wantHF := hashFieldsFor(r.cfg)
		wantRETA := retaFor(r.cfg.Hash.IndexBits, r.cfg.Queues)
		if string(port.RSSKey) != string(r.cfg.Hash.Key) {
			return fmt.Errorf("BESS-reported rss_key differs from requested: got %d bytes, want %d", len(port.RSSKey), len(r.cfg.Hash.Key))
		}
		if port.RSSHF != wantHF {
			return fmt.Errorf("BESS-reported rss_hf 0x%x differs from requested 0x%x", port.RSSHF, wantHF)
		}
		if len(port.RSSRETA) != len(wantRETA) {
			return fmt.Errorf("BESS-reported rss_reta has %d entries, want %d", len(port.RSSRETA), len(wantRETA))
		}
		for i := range wantRETA {
			if port.RSSRETA[i] != wantRETA[i] {
				return fmt.Errorf("BESS-reported rss_reta[%d]=%d, want %d", i, port.RSSRETA[i], wantRETA[i])
			}
		}
		return nil
	}
	return fmt.Errorf("applied graph has no port %q", rxName)
}

// --- pipeline construction --------------------------------------------------

type manifest struct {
	Ports       []manifestPort       `json:"ports"`
	Modules     []manifestModule     `json:"modules"`
	Connections []manifestConnection `json:"connections"`
}

type manifestPort struct {
	Name        string         `json:"name"`
	Driver      string         `json:"driver"`
	NumRxQueues uint32         `json:"num_rx_queues,omitempty"`
	NumTxQueues uint32         `json:"num_tx_queues,omitempty"`
	Arg         map[string]any `json:"arg,omitempty"`
}

type manifestModule struct {
	Name   string         `json:"name"`
	Mclass string         `json:"mclass"`
	Arg    map[string]any `json:"arg,omitempty"`
}

type manifestConnection struct {
	Upstream   string `json:"upstream"`
	Downstream string `json:"downstream"`
	Ogate      uint32 `json:"ogate,omitempty"`
	Igate      uint32 `json:"igate,omitempty"`
}

func (r *runner) pipeline(ctx context.Context, withFlow bool, txName, rxName string, flow *Flow) (*pb.Pipeline, error) {
	cfg := r.cfg
	single := cfg.TXPort.equal(cfg.RXPort)
	m := manifest{}
	pmd := func(p PortArg, rss bool) map[string]any {
		arg := p.arg()
		if rss {
			arg["rss_key"] = base64.StdEncoding.EncodeToString(cfg.Hash.Key)
			arg["rss_hf"] = hashFieldsFor(cfg)
			arg["rss_reta"] = retaFor(cfg.Hash.IndexBits, cfg.Queues)
		}
		if rss && cfg.Loopback {
			arg["loopback"] = true
		}
		return arg
	}
	if single {
		m.Ports = append(m.Ports, manifestPort{
			Name: rxName, Driver: "PMDPort", NumRxQueues: uint32(cfg.Queues), NumTxQueues: 1,
			Arg: pmd(cfg.RXPort, true),
		})
	} else {
		m.Ports = append(m.Ports,
			manifestPort{Name: txName, Driver: "PMDPort", NumRxQueues: 1, NumTxQueues: 1, Arg: pmd(cfg.TXPort, false)},
			manifestPort{Name: rxName, Driver: "PMDPort", NumRxQueues: uint32(cfg.Queues), NumTxQueues: 1, Arg: pmd(cfg.RXPort, true)},
		)
	}
	for i := 0; i < cfg.Queues; i++ {
		name := fmt.Sprintf("q%d", i)
		m.Modules = append(m.Modules, manifestModule{
			Name: name, Mclass: "QueueInc", Arg: map[string]any{"port": rxName, "qid": i},
		})
		m.Connections = append(m.Connections, manifestConnection{Upstream: name, Downstream: "sink"})
	}
	m.Modules = append(m.Modules, manifestModule{Name: "sink", Mclass: "Sink", Arg: map[string]any{}})
	if withFlow {
		m.Modules = append(m.Modules,
			manifestModule{Name: "src", Mclass: "Source", Arg: map[string]any{"pkt_size": len(flow.Packet), "burst": 1}},
			manifestModule{Name: "tmpl", Mclass: "Rewrite", Arg: map[string]any{"templates": []string{base64.StdEncoding.EncodeToString(flow.Packet)}}},
			manifestModule{Name: "out", Mclass: "PortOut", Arg: map[string]any{"port": txName}},
		)
		m.Connections = append(m.Connections,
			manifestConnection{Upstream: "src", Downstream: "tmpl"},
			manifestConnection{Upstream: "tmpl", Downstream: "out"},
		)
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	g, err := r.client.GraphFromJSON(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("parse generated manifest: %w", err)
	}
	p := &pb.Pipeline{
		Workers: []*pb.Worker{{Wid: 0}},
	}
	for _, port := range g.Ports {
		arg, err := anyFrom(port.Arg)
		if err != nil {
			return nil, fmt.Errorf("port %s argument: %w", port.Name, err)
		}
		p.Ports = append(p.Ports, &pb.Port{
			Name: port.Name, Driver: port.Driver,
			NumRxQueues: port.NumRxQueues, NumTxQueues: port.NumTxQueues, Arg: arg,
		})
	}
	for _, mod := range g.Modules {
		arg, err := anyFrom(mod.Arg)
		if err != nil {
			return nil, fmt.Errorf("module %s argument: %w", mod.Name, err)
		}
		p.Modules = append(p.Modules, &pb.Module{Name: mod.Name, Mclass: mod.Class, Arg: arg})
	}
	for _, c := range g.Connections {
		p.Connections = append(p.Connections, &pb.Connection{
			Upstream: c.Upstream, Ogate: c.OGate, Downstream: c.Downstream, Igate: c.IGate,
		})
	}
	zero := int32(0)
	for i := 0; i < cfg.Queues; i++ {
		p.Tasks = append(p.Tasks, &pb.TaskPlacement{
			Module: fmt.Sprintf("q%d", i), Task: 0, Wid: &zero,
		})
	}
	if withFlow {
		p.TrafficClasses = append(p.TrafficClasses, &pb.TrafficClass{
			Name: "rl_src", Policy: "rate_limit", Resource: "packet", Wid: 0,
			Limit: map[string]int64{"packet": cfg.Rate},
		})
		p.Tasks = append(p.Tasks, &pb.TaskPlacement{Module: "src", Task: 0, Parent: "rl_src"})
	}
	return p, nil
}

func anyFrom(m protoreflect.Message) (*anypb.Any, error) {
	if m == nil || !m.IsValid() {
		return nil, nil
	}
	p, ok := m.Interface().(proto.Message)
	if !ok {
		return nil, fmt.Errorf("message %s is not a proto.Message", m.Descriptor().FullName())
	}
	return anypb.New(p)
}
