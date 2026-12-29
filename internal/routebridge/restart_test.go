// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/krsna1729/upf/internal/bess"
)

func smallBridge(t *testing.T) (*Bridge, *recordingApplier) {
	t.Helper()
	ap := &recordingApplier{}
	br, err := New(Config{Router: "rt", Domain: 1, Table: 254, Interfaces: map[string]uint32{"eth0": 3},
		NextHopBase: 7, NextHopLast: 9, InterfaceName: func(int) (string, error) { return "eth0", nil }}, ap)
	if err != nil {
		t.Fatal(err)
	}
	return br, ap
}

func TestGatewayChurnReusesOnlyUnboundIDs(t *testing.T) {
	br, ap := smallBridge(t)
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Table: 254, OIF: 1}
	var previous uint32
	for i := range 100 {
		r.Gateway = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		ap.batches = nil
		if err := br.ApplyEvent(t.Context(), Event{Route: r}); err != nil {
			t.Fatal(err)
		}
		key, ok := bess.Get[NextHopKey](ap.batches[0][0].Key)
		if !ok || key.ID < 7 || key.ID > 9 || previous == key.ID {
			t.Fatalf("gateway %d: allocated %d after %d", i, key.ID, previous)
		}
		previous = key.ID
	}
}

func TestRestartPreservesDefaultAndWithdrawsStaleRoute(t *testing.T) {
	br, ap := smallBridge(t)
	old := map[string][]bess.Entry{
		"rt/neighbors": {{Key: map[string]any{"id": json.Number("8")}, Value: map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2.5"}}},
		"rt/routes": {
			{Key: map[string]any{"ipv4": "0.0.0.0", "domain": json.Number("1")}, Value: map[string]any{"nextHopId": json.Number("1")}},
			{Key: map[string]any{"ipv4": "198.51.100.0", "prefixLength": json.Number("24"), "domain": json.Number("1")}, Value: map[string]any{"nextHopId": json.Number("8")}},
		},
	}
	if err := br.restore(old); err != nil {
		t.Fatal(err)
	}
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: netip.MustParseAddr("192.0.2.5"), Table: 254, OIF: 1}
	if err := br.Replace(t.Context(), []Route{r}); err != nil || len(ap.batches) != 0 {
		t.Fatalf("matching snapshot changed: %+v %v", ap.batches, err)
	}
	r.Prefix = netip.MustParsePrefix("0.0.0.0/0")
	if err := br.Replace(t.Context(), []Route{r}); err == nil || len(ap.batches) != 0 {
		t.Fatalf("default not protected: %+v %v", ap.batches, err)
	}
	if err := br.Replace(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if len(ap.batches) != 2 || len(ap.batches[0]) != 1 || len(ap.batches[1]) != 1 {
		t.Fatalf("stale entries: %+v", ap.batches)
	}
	k, _ := bess.Get[RouteKey](ap.batches[0][0].Key)
	h, _ := bess.Get[NextHopKey](ap.batches[1][0].Key)
	if k.IPv4 != "198.51.100.0" || k.PrefixLength != 24 || h.ID != 8 || ap.batches[0][0].Value != nil || ap.batches[1][0].Value != nil {
		t.Fatalf("withdrawal deleted wrong entries: %+v", ap.batches)
	}
}

func TestLookupFailurePreservesLastPublication(t *testing.T) {
	br, ap := smallBridge(t)
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: netip.MustParseAddr("192.0.2.4"), Table: 254, OIF: 1}
	if err := br.Replace(t.Context(), []Route{r}); err != nil {
		t.Fatal(err)
	}
	ap.batches = nil
	br.cfg.InterfaceName = func(int) (string, error) { return "", errors.New("lookup interrupted") }
	if err := br.Replace(t.Context(), []Route{r}); err == nil || len(ap.batches) != 0 {
		t.Fatalf("a failed lookup became a withdrawal: %v %+v", err, ap.batches)
	}
}

func TestRestartReclaimsFullReservationInBoundedBatches(t *testing.T) {
	br, ap := smallBridge(t)
	br.cfg.NextHopLast = 2055
	var entries []bess.Entry
	for id := 7; id <= 2055; id++ {
		addr := netip.AddrFrom4([4]byte{10, 0, byte(id >> 8), byte(id)})
		entries = append(entries, bess.Entry{
			Key:   map[string]any{"id": json.Number(strconv.Itoa(id))},
			Value: map[string]any{"interfaceId": json.Number("3"), "ipv4": addr.String()},
		})
	}
	if err := br.restore(map[string][]bess.Entry{"rt/neighbors": entries}); err != nil {
		t.Fatal(err)
	}
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: netip.MustParseAddr("192.0.2.4"), Table: 254, OIF: 1}
	if err := br.Replace(t.Context(), []Route{r}); err != nil {
		t.Fatal(err)
	}
	erased := 0
	for _, batch := range ap.batches {
		if len(batch) > 256 {
			t.Fatalf("unbounded batch: %d", len(batch))
		}
		for _, ch := range batch {
			if ch.Value == nil {
				erased++
			}
		}
	}
	if erased != len(entries) || len(br.appliedRoutes) != 1 || len(br.occupied) != 1 {
		t.Fatalf("erased %d, published %v, occupied %v", erased, br.appliedRoutes, br.occupied)
	}
}

func TestIncompleteDumpCannotTriggerWithdrawal(t *testing.T) {
	interrupted := nlmsg(nlmsgDone, 7, nil)
	binary.NativeEndian.PutUint16(interrupted[6:], unix.NLM_F_DUMP_INTR)
	for _, msg := range [][]byte{interrupted, nlmsg(nlmsgDone, 8, nil), nlmsg(nlmsgDone, 7, u32(1)), nlmsg(unix.NLMSG_OVERRUN, 7, nil)} {
		if _, _, err := parseDumpMessages(msg, 7); err == nil {
			t.Fatalf("accepted %x as a complete dump", msg)
		}
	}
}

// A restart whose reservation is full of bindings that stale routes still
// name: the stale routes are withdrawn and their bindings released before
// anything is allocated.
func TestRestartWithdrawsStaleRoutesBeforeAllocating(t *testing.T) {
	br, ap := smallBridge(t)
	old := map[string][]bess.Entry{}
	for id := 7; id <= 9; id++ {
		old["rt/neighbors"] = append(old["rt/neighbors"], bess.Entry{
			Key:   map[string]any{"id": json.Number(strconv.Itoa(id))},
			Value: map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2." + strconv.Itoa(id)},
		})
		old["rt/routes"] = append(old["rt/routes"], bess.Entry{
			Key:   map[string]any{"ipv4": "10.0." + strconv.Itoa(id) + ".0", "prefixLength": json.Number("24"), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(strconv.Itoa(id))},
		})
	}
	if err := br.restore(old); err != nil {
		t.Fatal(err)
	}
	r := Route{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: netip.MustParseAddr("192.0.2.44"), Table: 254, OIF: 1}
	if err := br.Replace(t.Context(), []Route{r}); err != nil {
		t.Fatal(err)
	}
	// Erases, then unbinds, then the new bind and its route.
	if len(ap.batches) != 3 || len(ap.batches[0]) != 3 || len(ap.batches[1]) != 3 || len(ap.batches[2]) != 2 ||
		len(br.appliedRoutes) != 1 || len(br.occupied) != 1 {
		t.Fatalf("batches %+v, published %v, occupied %v", ap.batches, br.appliedRoutes, br.occupied)
	}
}

// The bridge before this fix could bind one gateway at two ids. Recovery
// keeps one, moves the routes on the other to it, and releases the other.
func TestRestartMergesDuplicateBindings(t *testing.T) {
	br, ap := smallBridge(t)
	binding := map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2.5"}
	route := func(prefix string, id string) bess.Entry {
		return bess.Entry{Key: map[string]any{"ipv4": prefix, "prefixLength": json.Number("24"), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(id)}}
	}
	if err := br.restore(map[string][]bess.Entry{
		"rt/neighbors": {{Key: map[string]any{"id": json.Number("7")}, Value: binding}, {Key: map[string]any{"id": json.Number("8")}, Value: binding}},
		"rt/routes":    {route("198.51.100.0", "7"), route("203.0.113.0", "8")},
	}); err != nil {
		t.Fatal(err)
	}
	gw := netip.MustParseAddr("192.0.2.5")
	if err := br.Replace(t.Context(), []Route{
		{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: gw, Table: 254, OIF: 1},
		{Family: 4, Prefix: netip.MustParsePrefix("203.0.113.0/24"), Gateway: gw, Table: 254, OIF: 1},
	}); err != nil {
		t.Fatal(err)
	}
	ids := map[uint32]bool{}
	for _, r := range br.appliedRoutes {
		ids[r.value.NextHopID] = true
	}
	if len(ids) != 1 || len(br.strays) != 0 || len(br.occupied) != 1 || len(ap.batches) != 2 {
		t.Fatalf("routes on %v, strays %v, occupied %v, batches %+v", ids, br.strays, br.occupied, ap.batches)
	}
}

// A connected prefix is never published, so its interface is never looked
// up: a vanished interface there does not stop the mirror.
func TestConnectedPrefixesNeedNoLookup(t *testing.T) {
	br, _ := smallBridge(t)
	br.cfg.InterfaceName = func(ifindex int) (string, error) {
		if ifindex == 2 {
			return "", errors.New("gone")
		}
		return "eth0", nil
	}
	if err := br.Replace(t.Context(), []Route{
		{Family: 4, Prefix: netip.MustParsePrefix("192.0.2.0/24"), Table: 254, OIF: 2},
		{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: netip.MustParseAddr("192.0.2.4"), Table: 254, OIF: 1},
	}); err != nil || len(br.appliedRoutes) != 1 {
		t.Fatalf("%v, published %v", err, br.appliedRoutes)
	}
}

// A large table publishes in bounded transactions, binds before the routes
// naming them.
func TestPublicationIsBounded(t *testing.T) {
	br, ap := smallBridge(t)
	br.cfg.NextHopLast = 1000
	var routes []Route
	for i := range 1000 {
		routes = append(routes, Route{Family: 4, Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24),
			Gateway: netip.AddrFrom4([4]byte{192, 0, 2, byte(2 + i%200)}), Table: 254, OIF: 1})
	}
	if err := br.Replace(t.Context(), routes); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, batch := range ap.batches {
		if len(batch) > maxChanges {
			t.Fatalf("a batch of %d changes", len(batch))
		}
		total += len(batch)
	}
	if total != 1200 || len(br.appliedRoutes) != 1000 || len(br.appliedHops) != 200 {
		t.Fatalf("%d changes, %d routes, %d hops", total, len(br.appliedRoutes), len(br.appliedHops))
	}
}

// A merged duplicate frees its id before anything is allocated: with ids 7
// and 8 both bound to one gateway, a new gateway still fits.
func TestAMergedDuplicateMakesRoomForANewGateway(t *testing.T) {
	br, _ := smallBridge(t)
	br.cfg.NextHopLast = 8
	binding := map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2.5"}
	route := func(prefix string, id string) bess.Entry {
		return bess.Entry{Key: map[string]any{"ipv4": prefix, "prefixLength": json.Number("24"), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(id)}}
	}
	if err := br.restore(map[string][]bess.Entry{
		"rt/neighbors": {{Key: map[string]any{"id": json.Number("7")}, Value: binding}, {Key: map[string]any{"id": json.Number("8")}, Value: binding}},
		"rt/routes":    {route("198.51.100.0", "7"), route("203.0.113.0", "8")},
	}); err != nil {
		t.Fatal(err)
	}
	a, b := netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("192.0.2.6")
	if err := br.Replace(t.Context(), []Route{
		{Family: 4, Prefix: netip.MustParsePrefix("198.51.100.0/24"), Gateway: a, Table: 254, OIF: 1},
		{Family: 4, Prefix: netip.MustParsePrefix("203.0.113.0/24"), Gateway: a, Table: 254, OIF: 1},
		{Family: 4, Prefix: netip.MustParsePrefix("192.0.2.128/25"), Gateway: b, Table: 254, OIF: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if len(br.appliedRoutes) != 3 || len(br.appliedHops) != 2 || len(br.strays) != 0 || len(br.occupied) != 2 {
		t.Fatalf("routes %v hops %v strays %v", br.appliedRoutes, br.appliedHops, br.strays)
	}
}

// A route moving to a bound gateway changes before a more specific route
// over that gateway is withdrawn, so its traffic never takes the old one.
func TestMovesPrecedeWithdrawals(t *testing.T) {
	br, ap := smallBridge(t)
	route := func(prefix, length, id string) bess.Entry {
		return bess.Entry{Key: map[string]any{"ipv4": prefix, "prefixLength": json.Number(length), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(id)}}
	}
	if err := br.restore(map[string][]bess.Entry{
		"rt/neighbors": {
			{Key: map[string]any{"id": json.Number("7")}, Value: map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2.5"}},
			{Key: map[string]any{"id": json.Number("8")}, Value: map[string]any{"interfaceId": json.Number("3"), "ipv4": "192.0.2.6"}},
		},
		"rt/routes": {route("10.0.0.0", "16", "8"), route("10.0.1.0", "24", "7")},
	}); err != nil {
		t.Fatal(err)
	}
	if err := br.Replace(t.Context(), []Route{
		{Family: 4, Prefix: netip.MustParsePrefix("10.0.0.0/16"), Gateway: netip.MustParseAddr("192.0.2.5"), Table: 254, OIF: 1},
	}); err != nil {
		t.Fatal(err)
	}
	first := ap.batches[0]
	rk, _ := bess.Get[RouteKey](first[0].Key)
	if len(first) != 1 || first[0].Value == nil || rk.PrefixLength != 16 {
		t.Fatalf("first transaction %+v", first)
	}
}

// Withdrawals spanning transactions go shortest prefix first: a destination
// under a withdrawn /48 (via B) and /64 (via A) never takes the /48 alone.
func TestWithdrawalsGoShortestFirst(t *testing.T) {
	br, ap := smallBridge(t)
	br.cfg.NextHopLast = 9
	route := func(prefix, length, id string) bess.Entry {
		return bess.Entry{Key: map[string]any{"ipv6": prefix, "prefixLength": json.Number(length), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(id)}}
	}
	routes := []bess.Entry{route("2001:db8::", "32", "7"), route("2001:db8:1234::", "48", "8"), route("2001:db8:1234:1::", "64", "7")}
	for i := range maxChanges - 1 { // the /64 sorts last in the first transaction by address
		routes = append(routes, route(fmt.Sprintf("2001:db8:%x::", 0x1000+i), "48", "7"))
	}
	if err := br.restore(map[string][]bess.Entry{
		"rt/neighbors": {
			{Key: map[string]any{"id": json.Number("7")}, Value: map[string]any{"interfaceId": json.Number("3"), "ipv6": "2001:db8:ff::5"}},
			{Key: map[string]any{"id": json.Number("8")}, Value: map[string]any{"interfaceId": json.Number("3"), "ipv6": "2001:db8:ff::6"}},
		},
		"rt/routes": routes,
	}); err != nil {
		t.Fatal(err)
	}
	if err := br.Replace(t.Context(), []Route{
		{Family: 6, Prefix: netip.MustParsePrefix("2001:db8::/32"), Gateway: netip.MustParseAddr("2001:db8:ff::5"), Table: 254, OIF: 1},
	}); err != nil {
		t.Fatal(err)
	}
	for i, batch := range ap.batches {
		for _, c := range batch {
			if rk, ok := bess.Get[RouteKey](c.Key); ok && rk.PrefixLength == 64 {
				if i == 0 {
					t.Fatal("the /64 was withdrawn before the /48 over it")
				}
				return
			}
		}
	}
	t.Fatal("the /64 was not withdrawn")
}

// A foreign prefix no Linux route maps to (an IPv4-mapped IPv6 static
// route) is not the bridge's concern; one at a reserved id still fails.
func TestAForeignMappedPrefixIsIgnored(t *testing.T) {
	mapped := func(id string) map[string][]bess.Entry {
		return map[string][]bess.Entry{"rt/routes": {{
			Key:   map[string]any{"ipv6": "::ffff:0.0.0.0", "prefixLength": json.Number("96"), "domain": json.Number("1")},
			Value: map[string]any{"nextHopId": json.Number(id)}}}}
	}
	br, _ := smallBridge(t)
	if err := br.restore(mapped("1")); err != nil {
		t.Fatal(err)
	}
	br, _ = smallBridge(t)
	br.occupied[7] = true
	if err := br.restore(mapped("7")); err == nil {
		t.Fatal("an owned mapped prefix was accepted")
	}
}
