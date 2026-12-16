package routebridge

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/krsna1729/upf/internal/bess"
)

func nlmsg(typ uint16, seq uint32, payload []byte) []byte {
	b := make([]byte, 16+len(payload))
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint32(b[8:], seq)
	copy(b[16:], payload)
	return b
}

func attr(typ uint16, val []byte) []byte {
	b := make([]byte, align4(4+len(val)))
	binary.NativeEndian.PutUint16(b[0:], uint16(4+len(val)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], val)
	return b
}

func rtmsg(family, dstLen, table, typ byte, attrs ...[]byte) []byte {
	b := make([]byte, rtmsgLen)
	b[0] = family
	b[1] = dstLen
	b[4] = table
	b[7] = typ
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func u32(v uint32) []byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b[:]
}

func TestParseMessagesIPv4IPv6AndDelete(t *testing.T) {
	v4 := nlmsg(rtmNewRoute, 1, rtmsg(unix.AF_INET, 24, 254, rtnUnicast,
		attr(unix.RTA_DST, []byte{192, 0, 2, 0}),
		attr(unix.RTA_GATEWAY, []byte{192, 0, 2, 1}),
		attr(unix.RTA_OIF, u32(5))))
	v6addr := netip.MustParseAddr("2001:db8::").As16()
	gw6 := netip.MustParseAddr("2001:db8::1").As16()
	v6 := nlmsg(rtmDelRoute, 1, rtmsg(unix.AF_INET6, 32, 0, rtnUnicast,
		attr(unix.RTA_DST, v6addr[:]),
		attr(unix.RTA_GATEWAY, gw6[:]),
		attr(unix.RTA_OIF, u32(6)),
		attr(unix.RTA_TABLE, u32(100))))

	events, _, err := ParseMessages(append(v4, v6...))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	r4 := events[0].Route
	if events[0].Delete || r4.Family != 4 || r4.Table != 254 || r4.OIF != 5 ||
		r4.Prefix != netip.MustParsePrefix("192.0.2.0/24") ||
		r4.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("v4 route = %+v", r4)
	}
	r6 := events[1].Route
	if !events[1].Delete || r6.Family != 6 || r6.Table != 100 || r6.OIF != 6 ||
		r6.Prefix != netip.MustParsePrefix("2001:db8::/32") ||
		r6.Gateway != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("v6 route = %+v", r6)
	}
}

func TestParseMessagesSkipsNonUnicastMultipathAndDone(t *testing.T) {
	local := nlmsg(rtmNewRoute, 1, rtmsg(unix.AF_INET, 32, 254, 2, attr(unix.RTA_DST, []byte{127, 0, 0, 1})))
	mp := nlmsg(rtmNewRoute, 1, rtmsg(unix.AF_INET, 24, 254, rtnUnicast, attr(unix.RTA_MULTIPATH, []byte{1, 2, 3, 4})))
	done := nlmsg(nlmsgDone, 1, nil)
	events, isDone, err := ParseMessages(append(local, append(mp, done...)...))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 || !isDone {
		t.Fatalf("events=%v done=%v", events, isDone)
	}
	bad := nlmsg(rtmNewRoute, 1, []byte{1, 2})
	if _, _, err := ParseMessages(bad); err == nil {
		t.Fatal("short rtmsg parsed without error")
	}
	// netlink errors carry a signed errno in the first word.
	neg := make([]byte, 4)
	binary.NativeEndian.PutUint32(neg, ^uint32(1)) // -2
	errno := nlmsg(nlmsgError, 1, neg)
	if _, _, err := ParseMessages(errno); err == nil {
		t.Fatal("NLMSG_ERROR parsed without error")
	}
}

type recordingApplier struct {
	batches [][]bess.Change
}

func (f *recordingApplier) Apply(_ context.Context, changes ...bess.Change) error {
	cp := append([]bess.Change(nil), changes...)
	f.batches = append(f.batches, cp)
	return nil
}

func TestBridgePublishesAndWithdrawsRoutes(t *testing.T) {
	ap := &recordingApplier{}
	br, err := New(Config{
		Router:        "rt_transport",
		Domain:        7,
		Table:         254,
		Interfaces:    map[string]uint32{"eth0": 3},
		NextHopBase:   100,
		InterfaceName: func(i int) (string, error) { return "eth0", nil },
	}, ap)
	if err != nil {
		t.Fatal(err)
	}
	r4 := Route{Family: 4, Prefix: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("192.0.2.1"), Table: 254, OIF: 5, Type: 1}
	r6 := Route{Family: 6, Prefix: netip.MustParsePrefix("2001:db8::1/128"), Table: 254, OIF: 5, Type: 1}
	connected := Route{Family: 4, Prefix: netip.MustParsePrefix("10.0.0.0/24"), Table: 254, OIF: 5, Type: 1}
	if err := br.Replace(context.Background(), []Route{r4, r6, connected}); err != nil {
		t.Fatal(err)
	}
	if len(ap.batches) != 1 {
		t.Fatalf("got %d apply calls, want 1", len(ap.batches))
	}
	if len(ap.batches[0]) != 4 {
		t.Fatalf("got %d changes, want 4: %+v", len(ap.batches[0]), ap.batches[0])
	}
	for i := 0; i < 2; i++ {
		if ap.batches[0][i].Resource != "rt_transport/neighbors" {
			t.Fatalf("change %d is %q, want a neighbor upsert", i, ap.batches[0][i].Resource)
		}
	}
	nh, ok := bess.Get[NextHopKey](ap.batches[0][0].Key)
	if !ok || nh.ID != 100 {
		t.Fatalf("first next hop key = %+v ok=%v", nh, ok)
	}
	bind, ok := bess.Get[NeighborBinding](ap.batches[0][0].Value)
	if !ok || bind.InterfaceID != 3 || bind.IPv4 != "192.0.2.1" {
		t.Fatalf("first neighbor binding = %+v ok=%v", bind, ok)
	}
	for i := 2; i < 4; i++ {
		if ap.batches[0][i].Resource != "rt_transport/routes" {
			t.Fatalf("change %d is %q, want a route upsert", i, ap.batches[0][i].Resource)
		}
	}
	var found4, found6 bool
	for i := 2; i < 4; i++ {
		rk, ok := bess.Get[RouteKey](ap.batches[0][i].Key)
		if !ok {
			t.Fatalf("route key type = %T", ap.batches[0][i].Key)
		}
		rv, ok := bess.Get[RouteValue](ap.batches[0][i].Value)
		if !ok {
			t.Fatalf("route value type = %T", ap.batches[0][i].Value)
		}
		switch rk.IPv4 {
		case "192.0.2.0":
			found4 = rk.PrefixLength == 24 && rk.Domain == 7 && rv.NextHopID == 100
		case "":
			if rk.IPv6 == "2001:db8::1" && rk.PrefixLength == 128 && rv.NextHopID == 101 {
				found6 = true
			}
		}
	}
	if !found4 || !found6 {
		t.Fatalf("routes published: v4=%v v6=%v batches=%+v", found4, found6, ap.batches)
	}

	if err := br.ApplyEvent(context.Background(), Event{Delete: true, Route: r4}); err != nil {
		t.Fatal(err)
	}
	if len(ap.batches) != 3 {
		t.Fatalf("got %d apply calls after delete, want 3", len(ap.batches))
	}
	if len(ap.batches[1]) != 1 || ap.batches[1][0].Resource != "rt_transport/routes" || ap.batches[1][0].Value != nil {
		t.Fatalf("route erase batch = %+v", ap.batches[1])
	}
	if len(ap.batches[2]) != 1 || ap.batches[2][0].Resource != "rt_transport/neighbors" || ap.batches[2][0].Value != nil {
		t.Fatalf("unbind batch = %+v", ap.batches[2])
	}
	erased, _ := bess.Get[RouteKey](ap.batches[1][0].Key)
	if erased.IPv4 != "192.0.2.0" || erased.PrefixLength != 24 || erased.Domain != 7 {
		t.Fatalf("erased key = %+v", erased)
	}
	unbound, _ := bess.Get[NextHopKey](ap.batches[2][0].Key)
	if unbound.ID != 100 {
		t.Fatalf("unbound id = %d, want 100", unbound.ID)
	}
}

func TestBridgeSkipsUnmappedInterface(t *testing.T) {
	ap := &recordingApplier{}
	br, err := New(Config{
		Router:        "rt_transport",
		Domain:        1,
		Table:         254,
		Interfaces:    map[string]uint32{"eth0": 3},
		InterfaceName: func(int) (string, error) { return "eth1", nil },
	}, ap)
	if err != nil {
		t.Fatal(err)
	}
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("192.0.2.1"), Table: 254, OIF: 5, Type: 1}
	if err := br.Replace(context.Background(), []Route{r}); err != nil {
		t.Fatal(err)
	}
	if len(ap.batches) != 0 {
		t.Fatalf("unmapped interface produced changes: %+v", ap.batches)
	}
}

func TestParseRawMessagesKeepsNotificationSeqForDump(t *testing.T) {
	dump := nlmsg(rtmNewRoute, 7, rtmsg(unix.AF_INET, 24, 254, rtnUnicast,
		attr(unix.RTA_DST, []byte{192, 0, 2, 0})))
	note := nlmsg(rtmDelRoute, 0, rtmsg(unix.AF_INET, 24, 254, rtnUnicast,
		attr(unix.RTA_DST, []byte{192, 0, 2, 0})))
	raw, _, err := parseRawMessages(append(dump, note...))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 || raw[0].seq != 7 || raw[0].ev.Delete || raw[1].seq != 0 || !raw[1].ev.Delete {
		t.Fatalf("raw events = %+v", raw)
	}
}
