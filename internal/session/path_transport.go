// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
)

// TransportPath is a routed GTP-U path, not a tunnel: its identity has no TEID.
// The transport domain selects the outgoing router table and ingress scope.
type TransportPath struct {
	Domain        uint32
	Local, Remote netip.Addr
}

// updateTransportPaths only runs after a successful dataplane publication.
// The old list remains authoritative across refusals and unknown outcomes.
// scale: visits only the changed session's capped PDRs and MAR accesses.
func (c *Compiler) updateTransportPaths(s *Session) {
	if c.cfg.TransportPaths == nil {
		return
	}
	var nextBuf, addBuf, removeBuf [4]TransportPath
	next, added, removed := nextBuf[:0], addBuf[:0], removeBuf[:0]
	add := func(p *pdr, f *far, domain uint32, local netip.Addr) {
		// TS 29.281 7.1 and 7.2.1 exclude multicast and indirect-only
		// forwarding. A normal tunnel on the same path owns its own reference.
		peer := f.peer()
		if peer.IsMulticast() || (p.srcIfc == ie.SrcInterfaceAccess && f.destIfc == ie.DstInterfaceAccess) {
			return
		}
		key := TransportPath{domain, local, peer}
		if !slices.Contains(next, key) {
			next = append(next, key)
		}
	}
	for _, p := range s.PDRs().all() {
		if p.drop || p.buffer {
			continue
		}
		if p.tunnel != noTunnel {
			add(p, s.FARs().at(p.farID), c.transportRouteDomain(p), c.tunnelLocalAddress(p))
		} else if p.hasMAR {
			m := s.rare().MARs[p.marID]
			for i, id := range m.tunnelIDs {
				if id != 0 {
					add(p, s.FARs().at(m.accesses[i].farID), m.transportRouteDomains[i], m.tunnelLocalAddresses[i])
				}
			}
		}
	}
	old := c.pathUses[s.LocalSEID]
	for _, path := range old {
		if !slices.Contains(next, path) {
			removed = append(removed, path)
		}
	}
	for _, path := range next {
		if !slices.Contains(old, path) {
			added = append(added, path)
		}
	}
	if len(removed)+len(added) == 0 {
		return
	}
	if len(next) == 0 {
		delete(c.pathUses, s.LocalSEID)
		if len(c.pathUses) == 0 {
			c.pathUses = nil
		}
	} else {
		if c.pathUses == nil {
			c.pathUses = make(map[uint64][]TransportPath)
		}
		c.pathUses[s.LocalSEID] = append(old[:0], next...)
	}
	c.cfg.TransportPaths(removed, added)
}

func (c *Compiler) clearTransportPaths(s *Session) {
	if paths := c.pathUses[s.LocalSEID]; len(paths) != 0 {
		delete(c.pathUses, s.LocalSEID)
		c.cfg.TransportPaths(paths, nil)
		if len(c.pathUses) == 0 {
			c.pathUses = nil
		}
	}
}

// PrepareTransportSockets connects to the routed packet-injection ports, the
// UnixSocketPorts End Markers and Echo Requests leave by, one per F-TEID
// endpoint's transport route domain, before N4 accepts sessions. A port
// another client still holds -- the previous run, until bessd sees it hang up
// -- is retried until ctx ends.
func (c *Compiler) PrepareTransportSockets(ctx context.Context) error {
	for _, ep := range c.cfg.FTEIDEndpoints {
		path := c.target.EndMarkerSocket(ep.TransportRouteDomain)
		for {
			_, err := c.transportSocket(ctx, path)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return err
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}

func echoRequestFrame(path TransportPath, seq uint16) ([]byte, error) {
	var gtp [12]byte
	gtp[0], gtp[1], gtp[3] = 0x32, 1, 4 // GTPv1-U, S=1, Echo Request, length after fixed header
	binary.BigEndian.PutUint16(gtp[8:10], seq)
	// TEID is zero (TS 29.281 5.1); UDP 2152 in both directions routes
	// the response to the same control parser as inbound Echo Requests.
	return routedGTPFrame(path.Remote, path.Local, gtp[:])
}

// SendPathEcho injects one Echo Request into the same transport Router as the
// session's G-PDUs. A local injection failure is not a peer timeout.
func (c *Compiler) SendPathEcho(ctx context.Context, path TransportPath, seq uint16) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	frame, err := echoRequestFrame(path, seq)
	if err != nil {
		return err
	}
	socket := c.target.EndMarkerSocket(path.Domain)
	conn, err := c.transportSocket(ctx, socket)
	if err != nil {
		return err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var writeErr error
	if err := raw.Control(func(fd uintptr) {
		writeErr = syscall.Sendto(int(fd), frame, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL, nil)
	}); err != nil {
		return err
	}
	if writeErr != nil {
		if !errors.Is(writeErr, syscall.EAGAIN) && !errors.Is(writeErr, syscall.EINTR) {
			c.forgetTransportSocket(socket, conn)
		}
		return fmt.Errorf("writing GTP-U Echo to %s: %w", socket, writeErr)
	}
	return nil
}
