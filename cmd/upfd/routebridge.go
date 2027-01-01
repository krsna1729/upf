// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/bess/sdk/go/routebridge"
	"github.com/krsna1729/bess/sdk/go/router"

	"github.com/krsna1729/upf/internal/routetarget"
)

// routeBridgeSpec is one -route-bridge: one Linux table mirrored into one domain
// of one router the graph holds (docs/route-bridge.md).
type routeBridgeSpec struct {
	module string
	side   routetarget.Side
	own    router.Ownership
	cfg    routebridge.Config
}

func parseRouteBridge(spec string) (routeBridgeSpec, error) {
	s := routeBridgeSpec{cfg: routebridge.Config{Table: 254, Interfaces: map[string]uint32{}, Resync: 30 * time.Second}}
	seen := map[string]bool{}
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			return s, fmt.Errorf("%q is not key=value", kv)
		}
		if seen[k] && k != "iface" {
			return s, fmt.Errorf("%s is given twice", k)
		}
		seen[k] = true
		var err error
		switch k {
		case "module":
			s.module = v
		case "router":
			s.side = routetarget.Side(v)
			if s.side != routetarget.Inner && s.side != routetarget.Transport {
				err = errors.New("inner or transport")
			}
		case "table":
			s.cfg.Table, err = parseUint32(v)
		case "domain":
			s.cfg.Domain, err = parseUint32(v)
			s.own.Domains = []uint32{s.cfg.Domain}
		case "ids":
			s.own.FirstID, s.own.LastID, err = parseIDRange(v)
		case "groups":
			s.own.FirstGroup, s.own.LastGroup, err = parseIDRange(v)
		case "iface":
			name, id, found := strings.Cut(v, ":")
			if !found || name == "" {
				err = errors.New("want linux-name:router-interface-id")
				break
			}
			if _, dup := s.cfg.Interfaces[name]; dup {
				err = fmt.Errorf("%s is mapped twice", name)
				break
			}
			s.cfg.Interfaces[name], err = parseUint32(id)
		case "resync":
			s.cfg.Resync, err = time.ParseDuration(v)
		default:
			return s, fmt.Errorf("unknown key %q", k)
		}
		if err != nil {
			return s, fmt.Errorf("%s: %w", k, err)
		}
	}
	for _, k := range []string{"module", "domain", "ids", "iface"} {
		if !seen[k] {
			return s, fmt.Errorf("%s is required", k)
		}
	}
	if s.cfg.Table == 0 || s.cfg.Resync < 0 {
		return s, errors.New("table must be nonzero, resync not negative")
	}
	return s, nil
}

// parseRouteBridges is every -route-bridge. Bridges on one router share its
// next-hop and group ids, and BESS's controllers trust that no one else uses
// theirs, so an overlap is refused here.
func parseRouteBridges(entries entryList) ([]routeBridgeSpec, error) {
	var specs []routeBridgeSpec
	for _, entry := range entries {
		s, err := parseRouteBridge(entry)
		if err != nil {
			return nil, fmt.Errorf("-route-bridge %q: %w", entry, err)
		}
		for _, o := range specs {
			if o.module != s.module || o.side != s.side {
				continue
			}
			switch {
			case o.cfg.Domain == s.cfg.Domain:
				err = fmt.Errorf("domain %d has a bridge already", s.cfg.Domain)
			case o.own.FirstID <= s.own.LastID && s.own.FirstID <= o.own.LastID:
				err = fmt.Errorf("ids %d-%d are also domain %d's", s.own.FirstID, s.own.LastID, o.cfg.Domain)
			case o.own.FirstGroup != 0 && s.own.FirstGroup != 0 &&
				o.own.FirstGroup <= s.own.LastGroup && s.own.FirstGroup <= o.own.LastGroup:
				err = fmt.Errorf("groups %d-%d are also domain %d's", s.own.FirstGroup, s.own.LastGroup, o.cfg.Domain)
			}
			if err != nil {
				return nil, fmt.Errorf("-route-bridge %q: %w", entry, err)
			}
		}
		specs = append(specs, s)
	}
	return specs, nil
}

func parseIDRange(v string) (first, last uint32, err error) {
	a, b, found := strings.Cut(v, "-")
	if !found {
		return 0, 0, errors.New("want first-last")
	}
	if first, err = parseUint32(a); err != nil {
		return 0, 0, err
	}
	if last, err = parseUint32(b); err != nil {
		return 0, 0, err
	}
	if first == 0 || first > last {
		return 0, 0, errors.New("want 1 <= first <= last")
	}
	return first, last, nil
}

func parseUint32(v string) (uint32, error) {
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), err
}

// routeBridge runs the bridge beside the session layer on upfd's own BESS
// client. Routing is not on the session path: a bridge that fails is logged
// and started again from fresh discovery; sessions continue.
type routeBridge struct {
	spec   routeBridgeSpec
	client *bess.Client
	log    *slog.Logger

	cancel context.CancelFunc
	done   chan struct{}

	mu      sync.Mutex
	current *routebridge.Bridge
}

// attachRouteBridge discovers and attaches once, writing nothing, so a wrong
// module, side, interface or ownership refuses the start; start runs it once
// the rest of startup has passed, and later failures are retried.
func attachRouteBridge(ctx context.Context, client *bess.Client, spec routeBridgeSpec, log *slog.Logger) (*routeBridge, error) {
	b, err := spec.attach(ctx, client, log)
	if err != nil {
		return nil, fmt.Errorf("-route-bridge, domain %d: %w", spec.cfg.Domain, err)
	}
	return &routeBridge{spec: spec, client: client, log: log, done: make(chan struct{}), current: b}, nil
}

// start runs the attached bridge until stop.
func (r *routeBridge) start(ctx context.Context) {
	ctx, r.cancel = context.WithCancel(ctx)
	go r.run(ctx, r.current)
}

func (s routeBridgeSpec) attach(ctx context.Context, client *bess.Client, log *slog.Logger) (*routebridge.Bridge, error) {
	t, err := routetarget.Discover(ctx, client, s.module, s.side)
	if err != nil {
		return nil, err
	}
	ctl, err := router.Attach(ctx, client, t, s.own)
	if err != nil {
		return nil, err
	}
	cfg := s.cfg
	cfg.Logger = log
	return routebridge.New(ctl, cfg)
}

func (r *routeBridge) run(ctx context.Context, b *routebridge.Bridge) {
	defer close(r.done)
	for backoff := time.Second; ; {
		r.log.Info("route bridge running", "module", r.spec.module, "router", string(r.spec.side),
			"table", r.spec.cfg.Table, "domain", r.spec.cfg.Domain)
		started := time.Now()
		err := b.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		// A bridge that attaches and fails at once keeps backing off; one
		// that ran for a while starts the next attempt promptly.
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		r.mu.Lock()
		r.current = nil // not synced until a replacement has synced
		r.mu.Unlock()
		r.log.Error("route bridge stopped; starting again", "domain", r.spec.cfg.Domain, "error", err, "after", backoff)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, time.Minute)
			next, err := r.spec.attach(ctx, r.client, r.log)
			if err == nil {
				r.mu.Lock()
				r.current, b = next, next
				r.mu.Unlock()
				break
			}
			r.log.Error("route bridge attach failed", "domain", r.spec.cfg.Domain, "error", err, "retry_after", backoff)
		}
	}
}

// stop cancels the bridge and waits for it, before the client closes.
func (r *routeBridge) stop() {
	if r.cancel == nil {
		return // never started: startup failed after the attach
	}
	r.cancel()
	<-r.done
}

// status is the running bridge's; ready only once it has synced.
func (r *routeBridge) status() (routebridge.Status, bool) {
	r.mu.Lock()
	b := r.current
	r.mu.Unlock()
	if b == nil {
		return routebridge.Status{}, false
	}
	select {
	case <-b.Ready():
		return b.Status(), true
	default:
		return b.Status(), false
	}
}
