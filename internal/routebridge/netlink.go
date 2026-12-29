// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Route is one unicast route learned from Linux. Prefix is the destination,
// Gateway is empty for an on-link host route, Table is the Linux routing
// table (254 is main), OIF is the Linux interface index and Type is the
// rtnetlink route type.
type Route struct {
	Family  uint8
	Prefix  netip.Prefix
	Gateway netip.Addr
	Table   uint32
	OIF     int
	Type    uint8
}

// Event is one route change from netlink.
type Event struct {
	Delete bool
	Route  Route
}

const (
	nlmsgHeaderLen = 16
	rtmsgLen       = 12
	nlmsgDone      = 3
	nlmsgError     = 2
	rtmNewRoute    = 24
	rtmDelRoute    = 25
	rtnUnicast     = 1
)

func align4(n int) int { return (n + 3) &^ 3 }

// ParseMessages decodes the rtnetlink messages in one datagram. It returns
// route updates and whether a dump ended with NLMSG_DONE. Non-route messages
// and non-unicast/non-IP routes are ignored; malformed messages are errors.
func ParseMessages(b []byte) ([]Event, bool, error) {
	return parseMessages(b, 0)
}

type wireEvent struct {
	seq uint32
	ev  Event
}

func parseRawMessages(b []byte) ([]wireEvent, bool, error) {
	return parseDumpMessages(b, 0)
}

func parseDumpMessages(b []byte, dumpSeq uint32) ([]wireEvent, bool, error) {
	var events []wireEvent
	var done bool
	for off := 0; off < len(b); {
		if len(b)-off < nlmsgHeaderLen {
			return nil, false, errors.New("routebridge: short netlink header")
		}
		nlen := int(binary.NativeEndian.Uint32(b[off:]))
		typ := binary.NativeEndian.Uint16(b[off+4:])
		seq := binary.NativeEndian.Uint32(b[off+8:])
		if binary.NativeEndian.Uint16(b[off+6:])&unix.NLM_F_DUMP_INTR != 0 || typ == unix.NLMSG_OVERRUN {
			return nil, false, errors.New("routebridge: incomplete netlink dump")
		}
		if nlen < nlmsgHeaderLen || nlen > len(b)-off {
			return nil, false, fmt.Errorf("routebridge: netlink length %d at %d", nlen, off)
		}
		payload := b[off+nlmsgHeaderLen : off+nlen]
		off += align4(nlen)
		if typ == nlmsgDone {
			if (dumpSeq != 0 && seq != dumpSeq) || (len(payload) != 0 && (len(payload) < 4 || binary.NativeEndian.Uint32(payload) != 0)) {
				return nil, false, errors.New("routebridge: unexpected or failed dump completion")
			}
			done = true
			continue
		}
		if typ == nlmsgError {
			if len(payload) < 4 {
				return nil, false, errors.New("routebridge: short netlink error")
			}
			errno := int32(binary.NativeEndian.Uint32(payload[:4]))
			if errno < 0 {
				return nil, false, fmt.Errorf("routebridge: netlink: %w", unix.Errno(-errno))
			}
			continue
		}
		if typ != rtmNewRoute && typ != rtmDelRoute {
			continue
		}
		route, ok, err := parseRoute(payload)
		if err != nil {
			return nil, false, err
		}
		if ok {
			events = append(events, wireEvent{seq: seq, ev: Event{Delete: typ == rtmDelRoute, Route: route}})
		}
	}
	return events, done, nil
}

func parseMessages(b []byte, wantSeq uint32) ([]Event, bool, error) {
	raw, done, err := parseRawMessages(b)
	if err != nil {
		return nil, false, err
	}
	var events []Event
	for _, we := range raw {
		if wantSeq == 0 || we.seq == wantSeq {
			events = append(events, we.ev)
		}
	}
	return events, done, nil
}

func parseRoute(b []byte) (Route, bool, error) {
	if len(b) < rtmsgLen {
		return Route{}, false, errors.New("routebridge: short rtmsg")
	}
	family := b[0]
	dstLen := int(b[1])
	table := uint32(b[4])
	typ := b[7]
	if family != unix.AF_INET && family != unix.AF_INET6 {
		return Route{}, false, nil
	}
	if typ != rtnUnicast {
		return Route{}, false, nil
	}
	var dst, gateway []byte
	oif := 0
	for off := rtmsgLen; off+4 <= len(b); {
		alen := int(binary.NativeEndian.Uint16(b[off:]))
		atype := binary.NativeEndian.Uint16(b[off+2:]) & 0x3fff
		if alen < 4 || off+alen > len(b) {
			return Route{}, false, errors.New("routebridge: malformed route attribute")
		}
		value := b[off+4 : off+alen]
		switch atype {
		case unix.RTA_DST:
			dst = append([]byte(nil), value...)
		case unix.RTA_GATEWAY:
			gateway = append([]byte(nil), value...)
		case unix.RTA_OIF:
			if len(value) >= 4 {
				oif = int(int32(binary.NativeEndian.Uint32(value)))
			}
		case unix.RTA_TABLE:
			if len(value) >= 4 {
				table = binary.NativeEndian.Uint32(value)
			}
		case unix.RTA_MULTIPATH:
			// ECMP needs a Router group, which this bridge does not create.
			return Route{}, false, nil
		}
		off += align4(alen)
	}
	if family == unix.AF_INET {
		if dstLen > 32 {
			return Route{}, false, errors.New("routebridge: IPv4 prefix length out of range")
		}
		if len(dst) == 0 {
			dst = make([]byte, 4)
		}
		if len(dst) != 4 {
			return Route{}, false, errors.New("routebridge: IPv4 destination length")
		}
		var a [4]byte
		copy(a[:], dst)
		prefix := netip.PrefixFrom(netip.AddrFrom4(a), dstLen).Masked()
		gw, err := gatewayAddr(gateway, false)
		if err != nil {
			return Route{}, false, err
		}
		return Route{Family: 4, Prefix: prefix, Gateway: gw, Table: defaultTable(table), OIF: oif, Type: typ}, true, nil
	}
	if dstLen > 128 {
		return Route{}, false, errors.New("routebridge: IPv6 prefix length out of range")
	}
	if len(dst) == 0 {
		dst = make([]byte, 16)
	}
	if len(dst) != 16 {
		return Route{}, false, errors.New("routebridge: IPv6 destination length")
	}
	var a [16]byte
	copy(a[:], dst)
	prefix := netip.PrefixFrom(netip.AddrFrom16(a), dstLen).Masked()
	gw, err := gatewayAddr(gateway, true)
	if err != nil {
		return Route{}, false, err
	}
	return Route{Family: 6, Prefix: prefix, Gateway: gw, Table: defaultTable(table), OIF: oif, Type: typ}, true, nil
}

func defaultTable(table uint32) uint32 {
	if table == 0 {
		return 254 // main
	}
	return table
}

func gatewayAddr(raw []byte, v6 bool) (netip.Addr, error) {
	if len(raw) == 0 {
		return netip.Addr{}, nil
	}
	if v6 {
		if len(raw) != 16 {
			return netip.Addr{}, errors.New("routebridge: IPv6 gateway length")
		}
		var a [16]byte
		copy(a[:], raw)
		return netip.AddrFrom16(a), nil
	}
	if len(raw) != 4 {
		return netip.Addr{}, errors.New("routebridge: IPv4 gateway length")
	}
	var a [4]byte
	copy(a[:], raw)
	return netip.AddrFrom4(a), nil
}

// Netlink is an rtnetlink socket subscribed to IPv4 and IPv6 route changes.
type Netlink struct {
	fd  int
	seq uint32
}

// OpenNetlink opens and binds an rtnetlink socket for route notifications.
func OpenNetlink() (*Netlink, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("routebridge: netlink socket: %w", err)
	}
	groups := uint32(unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("routebridge: netlink bind: %w", err)
	}
	return &Netlink{fd: fd}, nil
}

func (n *Netlink) Close() error { return unix.Close(n.fd) }

func (n *Netlink) sendDump() (uint32, error) {
	n.seq++
	seq := n.seq
	body := make([]byte, nlmsgHeaderLen+rtmsgLen)
	binary.NativeEndian.PutUint32(body[0:], uint32(len(body)))
	binary.NativeEndian.PutUint16(body[4:], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(body[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(body[8:], seq)
	// rtmsg: family AF_UNSPEC asks for both address families.
	body[nlmsgHeaderLen] = unix.AF_UNSPEC
	if err := unix.Sendto(n.fd, body, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("routebridge: netlink dump request: %w", err)
	}
	return seq, nil
}

// Dump reads the current IPv4 and IPv6 route tables.
func (n *Netlink) Dump() ([]Route, error) {
	routes, _, err := n.dump()
	return routes, err
}

func (n *Netlink) dump() ([]Route, []Event, error) {
	seq, err := n.sendDump()
	if err != nil {
		return nil, nil, err
	}
	var routes []Route
	var pending []Event
	buf := make([]byte, 64*1024)
	for {
		nread, _, flags, _, err := unix.Recvmsg(n.fd, buf, nil, 0)
		if flags&unix.MSG_TRUNC != 0 {
			err = unix.EMSGSIZE
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return nil, nil, fmt.Errorf("routebridge: netlink dump read: %w", err)
		}
		raw, done, err := parseDumpMessages(buf[:nread], seq)
		if err != nil {
			return nil, nil, err
		}
		for _, we := range raw {
			if we.seq == seq {
				if !we.ev.Delete {
					routes = append(routes, we.ev.Route)
				}
				continue
			}
			// A subscribed notification raced the dump. Keep it so Run can
			// apply it after the snapshot instead of losing it.
			pending = append(pending, we.ev)
		}
		if done {
			return routes, pending, nil
		}
	}
}

// Run dumps the current routes, passes them to replace, then delivers each
// route change to apply until ctx is canceled.
func (n *Netlink) Run(ctx context.Context, replace func(context.Context, []Route) error,
	apply func(context.Context, Event) error) error {
	routes, pending, err := n.dump()
	if err != nil {
		return err
	}
	if err := replace(ctx, routes); err != nil {
		return err
	}
	for _, ev := range pending {
		if err := apply(ctx, ev); err != nil {
			return err
		}
	}
	buf := make([]byte, 64*1024)
	fds := []unix.PollFd{{Fd: int32(n.fd), Events: unix.POLLIN}}
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		ready, err := unix.Poll(fds, 500)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return fmt.Errorf("routebridge: netlink poll: %w", err)
		}
		if ready == 0 {
			continue
		}
		nread, _, flags, _, err := unix.Recvmsg(n.fd, buf, nil, 0)
		if flags&unix.MSG_TRUNC != 0 {
			err = unix.EMSGSIZE
		}
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			if err == unix.EBADF && ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("routebridge: netlink read: %w", err)
		}
		events, _, err := ParseMessages(buf[:nread])
		if err != nil {
			return err
		}
		for _, ev := range events {
			if err := apply(ctx, ev); err != nil {
				return err
			}
		}
	}
}
