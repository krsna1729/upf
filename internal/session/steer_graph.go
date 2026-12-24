// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"bytes"
	"fmt"

	"github.com/krsna1729/upf/internal/bess"
)

// ValidateSteerGraph refuses a deployment whose applied graph does not carry
// the RSS key, redirection table and queue-to-worker placement that -steer and
// -steer-workers use to predict and allocate owners. upfd never creates or
// changes ports; the manifest owns them, so a mismatch is a startup error
// rather than a silent split between the allocator and the NIC.
func ValidateSteerGraph(g bess.Graph, s *Steer) error {
	if s == nil {
		return nil
	}
	if err := s.validate(); err != nil {
		return err
	}
	ports := make(map[string]bess.GraphPort, 2)
	for _, p := range g.Ports {
		if p.Driver == "PMDPort" {
			ports[p.Name] = p
		}
	}
	ingress := []string{"n3", "n6"}
	for _, name := range ingress {
		p, ok := ports[name]
		if !ok {
			return fmt.Errorf("steer: graph needs a PMDPort named %q", name)
		}
		if p.NumRxQueues <= 1 {
			return fmt.Errorf("steer: port %q has %d receive queue(s); RSS steering needs at least two", name, p.NumRxQueues)
		}
		if !bytes.Equal(p.RSSKey, s.Hash.Key) {
			return fmt.Errorf("steer: port %q rss_key does not match the -steer key", name)
		}
		if err := validateSteerRSSHF(name, p.RSSHF, s); err != nil {
			return err
		}
		if len(p.RSSRETA) != 1<<uint(s.Hash.IndexBits) {
			return fmt.Errorf("steer: port %q rss_reta has %d entries; want %d for -steer index-bits=%d",
				name, len(p.RSSRETA), 1<<uint(s.Hash.IndexBits), s.Hash.IndexBits)
		}
	}

	readers := map[string]map[uint32]string{}
	for _, m := range g.Modules {
		var port string
		var qid uint32
		switch m.Class {
		case "QueueInc":
			port = argString(m.Arg, "port")
			qid = uint32(argUint(m.Arg, "qid"))
		case "PortInc":
			port = argString(m.Arg, "port")
		default:
			continue
		}
		if port == "" {
			continue
		}
		if _, ok := ports[port]; !ok {
			continue
		}
		if m.Class == "PortInc" && ports[port].NumRxQueues > 1 {
			return fmt.Errorf("steer: module %s uses PortInc on multi-queue port %q; use one QueueInc per queue", m.Name, port)
		}
		if readers[port] == nil {
			readers[port] = map[uint32]string{}
		}
		if other, exists := readers[port][qid]; exists {
			return fmt.Errorf("steer: port %q queue %d has two readers (%s and %s)", port, qid, other, m.Name)
		}
		readers[port][qid] = m.Name
	}

	classes := make(map[string]bess.GraphTrafficClass, len(g.TrafficClasses))
	for _, tc := range g.TrafficClasses {
		classes[tc.Name] = tc
	}
	taskWorker := func(module string) (int32, bool) {
		for _, t := range g.Tasks {
			if t.Module != module || t.Task != 0 {
				continue
			}
			if t.WID != nil {
				if *t.WID >= 0 {
					return *t.WID, true
				}
				return 0, false
			}
			parent := t.Parent
			seen := map[string]bool{}
			for parent != "" && !seen[parent] {
				seen[parent] = true
				class, ok := classes[parent]
				if !ok {
					return 0, false
				}
				if class.Parent == "" {
					if class.WID >= 0 {
						return class.WID, true
					}
					return 0, false
				}
				parent = class.Parent
			}
			return 0, false
		}
		return 0, false
	}

	indexWorker := map[string][]int32{}
	for _, name := range ingress {
		p := ports[name]
		n := p.NumRxQueues
		queueWorker := make(map[uint32]int32, n)
		for q := uint32(0); q < n; q++ {
			mod, ok := readers[name][q]
			if !ok {
				return fmt.Errorf("steer: port %q queue %d has no QueueInc reader", name, q)
			}
			worker, ok := taskWorker(mod)
			if !ok {
				return fmt.Errorf("steer: reader %s of port %q queue %d has no explicit worker task placement", mod, name, q)
			}
			queueWorker[q] = worker
		}
		indexWorker[name] = make([]int32, len(p.RSSRETA))
		for idx, q := range p.RSSRETA {
			if q >= n {
				return fmt.Errorf("steer: port %q rss_reta[%d] names queue %d; only %d receive queues exist", name, idx, q, n)
			}
			got := queueWorker[q]
			indexWorker[name][idx] = got
			if len(s.Workers) == 0 {
				continue
			}
			slot := int(s.WorkerOf[idx])
			want := int64(s.Workers[slot].ID)
			if int64(got) != want {
				return fmt.Errorf("steer: port %q rss_reta[%d] reaches queue %d on worker %d; -steer-workers puts index %d on worker %d",
					name, idx, q, got, idx, want)
			}
		}
	}
	if len(s.Workers) == 0 {
		for idx := range indexWorker["n3"] {
			if got, want := indexWorker["n3"][idx], indexWorker["n6"][idx]; got != want {
				return fmt.Errorf("steer: n3 rss_reta[%d] reaches worker %d but n6 reaches worker %d", idx, got, want)
			}
		}
	}
	return validateOwnerDispatch(g, s, indexWorker, taskWorker)
}

const (
	rssIPv4      uint64 = 1 << 2
	rssIPv6      uint64 = 1 << 8
	rssGTPU      uint64 = 1 << 23
	rssL3DstOnly uint64 = 1 << 62
)

// validateSteerRSSHF enforces the per-direction affinity contract that the
// steering predictor implements: N3 hashes the GTP-U TEID, and N6 hashes only
// the destination L3 address, masking IPv6 to the configured prefix.
func validateSteerRSSHF(name string, hf uint64, s *Steer) error {
	switch name {
	case "n3":
		if hf != rssGTPU {
			return fmt.Errorf("steer: port n3 rss_hf %#x must be RTE_ETH_RSS_GTPU (%#x) for TEID affinity; an outer-tuple hash gives no UPF affinity",
				hf, rssGTPU)
		}
	case "n6":
		want := rssIPv4 | rssIPv6 | rssL3DstOnly
		if bit, ok := rssPrefixBit(s.Hash.V6PrefixBits); ok {
			want |= bit
		}
		if hf != want {
			return fmt.Errorf("steer: port n6 rss_hf %#x must be destination-only IPv4/IPv6 with L3_PRE%d (%#x); an outer-tuple or source hash gives no UPF affinity",
				hf, s.Hash.V6PrefixBits, want)
		}
	}
	return nil
}

func rssPrefixBit(bits int) (uint64, bool) {
	switch bits {
	case 32:
		return 1 << 57, true
	case 40:
		return 1 << 56, true
	case 48:
		return 1 << 55, true
	case 56:
		return 1 << 54, true
	case 64:
		return 1 << 53, true
	case 96:
		return 1 << 52, true
	case 128:
		return 0, false
	}
	return 0, false
}

// validateOwnerDispatch checks the graph's UpfOwnerDispatch wiring when the
// graph carries owner dispatch, and refuses worker-exclusive meters without
// it. Without a worker-exclusive meter, owner dispatch is optional but its
// table must still agree with the RETA layout.
func validateOwnerDispatch(g bess.Graph, s *Steer, indexWorker map[string][]int32,
	taskWorker func(string) (int32, bool)) error {
	modules := make(map[string]bess.GraphModule, len(g.Modules))
	var owners []bess.GraphModule
	var exclusive []string
	for _, m := range g.Modules {
		modules[m.Name] = m
		switch m.Class {
		case "UpfOwnerDispatch":
			owners = append(owners, m)
		case "Meter":
			if argBool(m.Arg, "worker_exclusive") {
				exclusive = append(exclusive, m.Name)
			}
		}
	}
	n := 1 << uint(s.Hash.IndexBits)
	for _, m := range owners {
		if attr := argString(m.Arg, "owner_attr"); attr != "" && attr != "steer_owner" {
			return fmt.Errorf("steer: %s owner_attr %q must be steer_owner", m.Name, attr)
		}
		workers, err := ownerWorkerOf(m, n)
		if err != nil {
			return err
		}
		for idx, worker := range workers {
			if got := indexWorker["n3"][idx]; int64(worker) != int64(got) {
				return fmt.Errorf("steer: %s worker_of[%d] = worker %d but the RETA puts index %d on worker %d",
					m.Name, idx, worker, idx, got)
			}
		}
	}
	if len(exclusive) == 0 {
		return nil
	}
	if len(owners) == 0 {
		return fmt.Errorf("steer: meter %s is worker_exclusive but the graph has no UpfOwnerDispatch module", exclusive[0])
	}

	type direction struct {
		name, pdr, meter string
		down             bool
	}
	for _, d := range []direction{
		{name: "uplink", pdr: rolePDRUp, meter: roleMetersUp},
		{name: "downlink", pdr: rolePDRDown, meter: roleMetersDown, down: true},
	} {
		meter, ok := modules[d.meter]
		if !ok || !argBool(meter.Arg, "worker_exclusive") {
			continue
		}
		pdr, ok := modules[d.pdr]
		if !ok {
			return fmt.Errorf("steer: %s meter is worker_exclusive but graph has no %s table", d.name, d.pdr)
		}
		base := resultSize
		if d.down {
			base += 4
		}
		attr, _, err := pdrResultOwner(pdr, base)
		if err != nil {
			return err
		}
		if attr == "" {
			return fmt.Errorf("steer: %s is worker_exclusive but %s has no steer_owner result field", d.meter, d.pdr)
		}
		ownerName, ok := downstreamAt(g, d.pdr, 0)
		if !ok {
			return fmt.Errorf("steer: %s gate 0 does not feed an UpfOwnerDispatch module", d.pdr)
		}
		owner, ok := modules[ownerName]
		if !ok || owner.Class != "UpfOwnerDispatch" {
			return fmt.Errorf("steer: %s gate 0 feeds %q; want UpfOwnerDispatch", d.pdr, ownerName)
		}
		if to, ok := downstreamAt(g, ownerName, 0); !ok {
			return fmt.Errorf("steer: %s has no local output gate 0", ownerName)
		} else if to != d.meter {
			return fmt.Errorf("steer: %s gate 0 leads to %q; want %s", ownerName, to, d.meter)
		}
		workers, err := ownerWorkerOf(owner, n)
		if err != nil {
			return err
		}
		seen := map[uint32]bool{}
		type binding struct {
			gate uint32
			kind string
		}
		queues := map[string]binding{}
		bindQueue := func(worker uint32, gate uint32, kind string) error {
			queue, ok := downstreamAt(g, ownerName, gate)
			if !ok {
				return fmt.Errorf("steer: %s has no %s gate %d for worker %d", ownerName, kind, gate, worker)
			}
			q, ok := modules[queue]
			if !ok || q.Class != "Queue" {
				return fmt.Errorf("steer: %s gate %d leads to %q; want a %s Queue for worker %d",
					ownerName, gate, queue, kind, worker)
			}
			gotWorker, ok := taskWorker(queue)
			if !ok {
				return fmt.Errorf("steer: %s Queue %s has no explicit worker task placement", kind, queue)
			}
			if int64(gotWorker) != int64(worker) {
				return fmt.Errorf("steer: %s Queue %s runs on worker %d; want worker %d",
					kind, queue, gotWorker, worker)
			}
			if _, dup := queues[queue]; dup {
				return fmt.Errorf("steer: Queue %s is wired to more than one owner gate", queue)
			}
			var out *bess.GraphConnection
			for i := range g.Connections {
				e := &g.Connections[i]
				if e.Upstream == queue && e.OGate == 0 {
					out = e
					break
				}
			}
			if out == nil || out.Downstream != ownerName || out.IGate != 1 {
				got := "nothing"
				if out != nil {
					got = fmt.Sprintf("%s igate %d", out.Downstream, out.IGate)
				}
				return fmt.Errorf("steer: %s Queue %s leads to %s; want %s igate 1",
					kind, queue, got, ownerName)
			}
			queues[queue] = binding{gate: gate, kind: kind}
			return nil
		}
		for _, worker := range workers {
			if seen[worker] {
				continue
			}
			seen[worker] = true
			handoff := uint32(worker + 1)
			if err := bindQueue(worker, handoff, "handoff"); err != nil {
				return err
			}
			localHold := uint32(64 + worker + 1)
			if err := bindQueue(worker, localHold, "local hold"); err != nil {
				return err
			}
		}
		for _, e := range g.Connections {
			if b, ok := queues[e.Downstream]; ok {
				if e.Upstream != ownerName || e.OGate != b.gate || e.IGate != 0 {
					return fmt.Errorf("steer: %s Queue %s has input from %s gate %d igate %d; want only %s gate %d",
						b.kind, e.Downstream, e.Upstream, e.OGate, e.IGate, ownerName, b.gate)
				}
			}
			if e.Downstream == ownerName && e.IGate == 1 {
				if _, ok := queues[e.Upstream]; !ok || e.OGate != 0 {
					return fmt.Errorf("steer: %s igate 1 has input from %s gate %d; want only its handoff and local hold Queues",
						ownerName, e.Upstream, e.OGate)
				}
			}
			if e.Downstream != d.meter {
				continue
			}
			if e.Upstream != ownerName || e.OGate != 0 {
				return fmt.Errorf("steer: %s has input from %s gate %d; an exclusive meter may only receive from %s gate 0",
					d.meter, e.Upstream, e.OGate, ownerName)
			}
		}
	}
	return nil
}

func ownerWorkerOf(m bess.GraphModule, n int) ([]uint32, error) {
	list := argList(m.Arg, "worker_of")
	if list == nil || list.Len() == 0 {
		return nil, fmt.Errorf("steer: %s needs a non-empty worker_of table", m.Name)
	}
	if list.Len() != n {
		return nil, fmt.Errorf("steer: %s worker_of has %d entries; want %d", m.Name, list.Len(), n)
	}
	workers := make([]uint32, list.Len())
	for i := range list.Len() {
		workers[i] = uint32(list.Get(i).Uint())
		if workers[i] >= 64 {
			return nil, fmt.Errorf("steer: %s worker_of[%d] = worker %d; worker ids must be below 64", m.Name, i, workers[i])
		}
	}
	return workers, nil
}

func downstreamAt(g bess.Graph, upstream string, gate uint32) (string, bool) {
	for _, e := range g.Connections {
		if e.Upstream == upstream && e.OGate == gate {
			return e.Downstream, true
		}
	}
	return "", false
}
