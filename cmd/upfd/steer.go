// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/krsna1729/upf/internal/routing"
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
