// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/session"
	"github.com/krsna1729/upf/internal/steer"
)

// parseSteer reads -steer, the N6/N3 port's RSS configuration:
// "key=<hex>,index-bits=<n>,v4-offset=<bytes>,v6-offset=<bytes>,v6-prefix=<bits>"
// and the optional teid-offset (default 0), where the N3 port's hash input
// carries the 4-byte TEID. Every required key is the NIC's choice, and a
// guessed one predicts the wrong index without any error.
func parseSteer(spec string) (steer.Hash, error) {
	var h steer.Hash
	seen := map[string]bool{}
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return h, fmt.Errorf("%q is not key=value", kv)
		}
		if seen[k] {
			return h, fmt.Errorf("%s is given twice", k)
		}
		seen[k] = true
		var err error
		switch k {
		case "key":
			h.Key, err = hex.DecodeString(strings.ReplaceAll(v, ":", ""))
		case "index-bits":
			h.IndexBits, err = strconv.Atoi(v)
		case "v4-offset":
			h.V4Offset, err = strconv.Atoi(v)
		case "v6-offset":
			h.V6Offset, err = strconv.Atoi(v)
		case "v6-prefix":
			h.V6PrefixBits, err = strconv.Atoi(v)
		case "teid-offset":
			h.TEIDOffset, err = strconv.Atoi(v)
		default:
			return h, fmt.Errorf("unknown key %q", k)
		}
		if err != nil {
			return h, fmt.Errorf("%s: %w", k, err)
		}
	}
	for _, k := range []string{"key", "index-bits", "v4-offset", "v6-offset", "v6-prefix"} {
		if !seen[k] {
			return h, fmt.Errorf("%s is required", k)
		}
	}
	if _, err := steer.NewTEIDCodec(h); err != nil {
		return h, err
	}
	return h, nil
}

// parseSteerWorkers reads -steer-workers: the RETA's index-to-worker layout,
// "worker=<id>,weight=<n>,indices=<a-b>[,indices=<a-b>...]" entries separated
// by ';'. Every RETA index must appear exactly once. Weight defaults to 1;
// placement balances the configured workers by sessions/weight.
func parseSteerWorkers(spec string, h steer.Hash) ([]session.SteerWorker, []uint16, error) {
	n := 1 << uint(h.IndexBits)
	workerOf := make([]uint16, n)
	assigned := make([]bool, n)
	var workers []session.SteerWorker
	seenIDs := make(map[uint32]bool)
	for _, entry := range strings.Split(spec, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		w := session.SteerWorker{Weight: 1}
		var (
			hasWorker bool
			ranges    []string
		)
		seenFields := make(map[string]bool)
		for _, field := range strings.Split(entry, ",") {
			field = strings.TrimSpace(field)
			key, value, ok := strings.Cut(field, "=")
			if !ok {
				return nil, nil, fmt.Errorf("%q: %q is not key=value", entry, field)
			}
			if seenFields[key] && key != "indices" {
				return nil, nil, fmt.Errorf("%q: %s is given twice", entry, key)
			}
			seenFields[key] = true
			switch key {
			case "worker":
				id, err := strconv.ParseUint(value, 10, 32)
				if err != nil {
					return nil, nil, fmt.Errorf("%q: worker %q: %w", entry, value, err)
				}
				w.ID, hasWorker = uint32(id), true
			case "weight":
				weight, err := strconv.ParseUint(value, 10, 32)
				if err != nil {
					return nil, nil, fmt.Errorf("%q: weight %q: %w", entry, value, err)
				}
				if weight == 0 {
					return nil, nil, fmt.Errorf("%q: weight must be positive", entry)
				}
				w.Weight = uint32(weight)
			case "indices":
				ranges = append(ranges, value)
			default:
				return nil, nil, fmt.Errorf("%q: unknown field %q", entry, key)
			}
		}
		if !hasWorker {
			return nil, nil, fmt.Errorf("%q: worker is required", entry)
		}
		if len(ranges) == 0 {
			return nil, nil, fmt.Errorf("%q: at least one indices range is required", entry)
		}
		if seenIDs[w.ID] {
			return nil, nil, fmt.Errorf("worker %d is named twice", w.ID)
		}
		if len(workers) >= 1<<16 {
			return nil, nil, fmt.Errorf("%q: too many workers", entry)
		}
		slot := uint16(len(workers))
		for _, rangeSpec := range ranges {
			lo, hi, err := parseSteerIndexRange(rangeSpec, n)
			if err != nil {
				return nil, nil, fmt.Errorf("%q: indices %q: %w", entry, rangeSpec, err)
			}
			for idx := lo; idx <= hi; idx++ {
				if assigned[idx] {
					return nil, nil, fmt.Errorf("RETA index %d is assigned twice", idx)
				}
				workerOf[idx] = slot
				assigned[idx] = true
			}
		}
		seenIDs[w.ID] = true
		workers = append(workers, w)
	}
	if len(workers) == 0 {
		return nil, nil, fmt.Errorf("no workers")
	}
	for idx, ok := range assigned {
		if !ok {
			return nil, nil, fmt.Errorf("RETA index %d has no worker", idx)
		}
	}
	return workers, workerOf, nil
}

func parseSteerIndexRange(spec string, n int) (uint32, uint32, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, fmt.Errorf("empty range")
	}
	loText, hiText, hasHi := strings.Cut(spec, "-")
	lo, err := strconv.ParseUint(loText, 10, 32)
	if err != nil {
		return 0, 0, err
	}
	hi := lo
	if hasHi {
		hi, err = strconv.ParseUint(hiText, 10, 32)
		if err != nil {
			return 0, 0, err
		}
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("range %s is reversed", spec)
	}
	if uint64(hi) >= uint64(n) {
		return 0, 0, fmt.Errorf("index %d is outside 0..%d", hi, n-1)
	}
	return uint32(lo), uint32(hi), nil
}

// reportSteering logs, per UE pool, how the pool's addresses spread over the
// RETA: its rank and the addresses each index gets. A pool that leaves an
// index without an address is a warning: the RETA entry at that index gets no
// session from the pool, so every worker's queue must sit at an entry the pool
// reaches.
func reportSteering(log *slog.Logger, h steer.Hash, instances *routing.Domains) {
	if instances == nil {
		log.Warn("-steer: no -instances pool to report on")
		return
	}
	indexes := uint32(1) << h.IndexBits
	// scale: pools x 2^IndexBits (at most 65536) once at startup.
	for _, ifc := range instances.Interfaces() {
		for _, pool := range ifc.Pool {
			length := 64 // the default IPv6 allocation
			if pool.Addr().Is4() {
				length = 32
			}
			s, err := steer.NewSpace(h, pool, length)
			if err != nil {
				log.Warn("steering pool", "instance", ifc.Instance, "pool", pool.String(), "error", err)
				continue
			}
			minCount, maxCount, reachable := ^uint64(0), uint64(0), uint32(0)
			for i := uint32(0); i < indexes; i++ {
				if c := s.Count(i); c != 0 {
					minCount, maxCount = min(minCount, c), max(maxCount, c)
					reachable++
				}
			}
			attrs := []any{"instance", ifc.Instance, "pool", pool.String(), "allocation", length,
				"rank", s.Rank(), "reachable_indexes", reachable, "indexes", indexes,
				"min_per_index", minCount, "max_per_index", maxCount}
			if reachable < indexes {
				log.Warn("steering pool leaves RETA entries without an address; put every worker's queue at an entry the pool reaches", attrs...)
				continue
			}
			log.Info("steering pool", attrs...)
		}
	}
}
