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
		if p.RSSHF == 0 {
			return fmt.Errorf("steer: port %q needs a non-zero rss_hf in the manifest", name)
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
	return nil
}
