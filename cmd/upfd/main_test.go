// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/n4"
	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/session"
)

// validArgs is the flag set a deployment passes: every field withFlags reads
// has a value, so a test can change one at a time.
func validArgs() graphArgs {
	return graphArgs{
		fteidAddresses: entryList{
			"endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.9",
		},
		maxPDRs:   64,
		n6NextHop: 1,
		n3NextHop: 2,
	}
}

// bound is a graph target's binding with no marker ports, as
// session.ConfigFromGraph gives it for a hop-mode graph.
func bound() (session.Config, session.Binding) {
	return session.Config{GTPUDecap: "decap0"},
		session.Binding{Target: session.TargetGraph, MaxDomains: routing.MaxDomains}
}

// TestWithFlagsAddsWhatTheGraphCannotKnow: the endpoints, next hops, limits
// and instances reach the compiler; the transport domain with the endpoint.
func TestWithFlagsAddsWhatTheGraphCannotKnow(t *testing.T) {
	cfg, b := bound()
	got, err := withFlags(cfg, b, validArgs())
	if err != nil {
		t.Fatalf("withFlags: %v", err)
	}
	if got.Up.NextHop != 1 || got.Down.NextHop != 2 || got.AccessNextHop != 0 || got.MaxPDRs != 64 {
		t.Errorf("next hops up %d down %d access %d, max PDRs %d", got.Up.NextHop, got.Down.NextHop,
			got.AccessNextHop, got.MaxPDRs)
	}
	if got.GTPUDecap != "decap0" {
		t.Errorf("the binding's decap %q did not survive", got.GTPUDecap)
	}
	if len(got.FTEIDEndpoints) != 1 || got.FTEIDEndpoints[0].TransportRouteDomain != 1 ||
		got.FTEIDEndpoints[0].IPv4.String() != "192.0.2.9" {
		t.Errorf("F-TEID endpoint mapping: %+v", got.FTEIDEndpoints)
	}
	// A hop-mode graph bounds domains only by the PDR key: an instance in
	// domain 3 is accepted though the Router has a single domain.
	args := validArgs()
	args.accessNextHop = 3
	args.instances = "name=internet,domain=3,next-hop=1,tunnel-next-hop=3,sgi-lan-next-hop=4,arp=arp_n6,arp-mac=02:00:00:00:06:01"
	args.fteidAddresses = entryList{
		"endpoint=1,reference=n3,transport-domain=1,source=access,instance=internet,ipv4=192.0.2.9",
	}
	if got, err = withFlags(cfg, b, args); err != nil {
		t.Fatalf("withFlags with -access-next-hop and -instances: %v", err)
	}
	if got.AccessNextHop != 3 {
		t.Errorf("the access next hop is %d, want the flag's 3", got.AccessNextHop)
	}
	if ifc, ok := got.Instances.Lookup("internet"); !ok || ifc.ARP != "arp_n6" {
		t.Errorf("the instance's ARP identity did not reach the compiler: %+v (found %v)", ifc, ok)
	}
	// A destination-mode graph's Router has as many domains as it says.
	cfg.RouteMode, b.MaxDomains = session.RouteByDestination, 2
	if _, err := withFlags(cfg, b, args); err == nil || !strings.Contains(err.Error(), "-instances") {
		t.Errorf("domain 3 on a two-domain destination-mode Router gave %v", err)
	}
}

// TestWithFlagsRefusesBadInput: what cannot be a deployment is refused with
// the flag that caused it, because the alternative is a daemon that comes up
// and then rejects every session.
func TestWithFlagsRefusesBadInput(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*graphArgs)
		want   string
	}{
		{"no F-TEID endpoint", func(a *graphArgs) { a.fteidAddresses = nil }, "-fteid-address"},
		{"only N9 endpoint", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=2,reference=n9,transport-domain=2,source=core,ipv4=192.0.2.10"}
		}, "N3 endpoint"},
		{"zero transport domain", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=0,source=access,ipv4=192.0.2.9"}
		}, "-fteid-address"},
		{"N3 endpoint on Core source", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=1,source=core,ipv4=192.0.2.9"}
		}, "-fteid-address"},
		{"IPv6 supplied as IPv4", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=2001:db8::9"}
		}, "-fteid-address"},
		{"no transport domain", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,source=access,ipv4=192.0.2.1"}
		}, "-fteid-address"},
		{"N9 on access", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n9,transport-domain=2,source=access,ipv4=192.0.2.1"}
		}, "-fteid-address"},
		{"loopback IPv4", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=127.0.0.1"}
		}, "-fteid-address"},
		{"loopback IPv6", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=1,source=access,ipv6=::1"}
		}, "-fteid-address"},
		{"instance without -instances", func(a *graphArgs) {
			a.fteidAddresses = entryList{"endpoint=1,reference=n3,transport-domain=1,source=access,instance=internet,ipv4=192.0.2.1"}
		}, "-fteid-address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, b := bound()
			args := validArgs()
			tc.mutate(&args)
			_, err := withFlags(cfg, b, args)
			if err == nil {
				t.Fatalf("withFlags accepted %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

// TestEveryEndpointNeedsAMarkerPort: once the graph has routed End Marker
// ports, an endpoint in a transport domain none serves is refused -- its
// markers and Echo Requests would have no way out -- and EMPU follows the
// ports.
func TestSessionFeaturesRequirePoolsForUEIPAndMPAS(t *testing.T) {
	cfg, b := bound()
	plain, err := withFlags(cfg, b, validArgs())
	if err != nil {
		t.Fatal(err)
	}
	f := sessionUPFunctionFeatures(plain)
	if f[0] != n4.FTUP || f[1]&n4.EMPU != 0 || f[2]&n4.MNOP == 0 || f[2]&n4.UEIP != 0 || f[3]&n4.MPAS != 0 {
		t.Fatalf("features without a pool = %v, want FTUP+MNOP only", f)
	}
	args := validArgs()
	args.instances = "name=internet,domain=0,next-hop=1,pool=10.45.0.0/24"
	args.fteidAddresses = entryList{
		"endpoint=1,reference=n3,transport-domain=1,source=access,instance=internet,ipv4=192.0.2.9",
	}
	withPool, err := withFlags(cfg, b, args)
	if err != nil {
		t.Fatal(err)
	}
	f = sessionUPFunctionFeatures(withPool)
	if f[2]&n4.UEIP == 0 || f[3]&n4.MPAS == 0 {
		t.Fatalf("features with a pool = %v, want UEIP and MPAS", f)
	}
}

func TestEveryEndpointNeedsAMarkerPort(t *testing.T) {
	cfg, b := bound()
	cfg.EndMarker, b.MarkerDomains = "/run/upf-end-marker.sock", []uint32{1}
	args := validArgs()
	got, err := withFlags(cfg, b, args)
	if err != nil || !hasEndMarker(got) {
		t.Fatalf("an endpoint in the served domain: %v (EMPU %v)", err, hasEndMarker(got))
	}
	args.fteidAddresses = append(args.fteidAddresses,
		"endpoint=2,reference=n9,transport-domain=2,source=core,ipv4=192.0.2.19")
	if _, err := withFlags(cfg, b, args); err == nil || !strings.Contains(err.Error(), "transport route domain 2") {
		t.Fatalf("an endpoint in an unserved domain gave %v", err)
	}
	cfg.EndMarker, b.MarkerDomains = "", nil
	if got, err := withFlags(cfg, b, args); err != nil || hasEndMarker(got) {
		t.Fatalf("a graph without marker ports: %v (EMPU %v)", err, hasEndMarker(got))
	}
}

// TestParseMAC: net.ParseMAC also accepts 8-byte (EUI-64) addresses and
// dash-separated ones; the graph's ports are 6-byte Ethernet addresses, so the
// parser is what decides, not the caller.
func TestParseMAC(t *testing.T) {
	ok := []struct {
		in   string
		want [6]byte
	}{
		{"02:00:00:00:00:01", [6]byte{0x02, 0, 0, 0, 0, 0x01}},
		{"02-00-00-00-00-01", [6]byte{0x02, 0, 0, 0, 0, 0x01}},
		{"02:00:00:00:00:01", [6]byte{0x02, 0, 0, 0, 0, 0x01}},
		{"ff:ff:ff:ff:ff:ff", [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range ok {
		got, err := parseMAC(tc.in)
		if err != nil {
			t.Errorf("parseMAC(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseMAC(%q) = %x, want %x", tc.in, got, tc.want)
		}
	}
	bad := []string{"", "02:00:00:00:00", "02:00:00:00:00:01:02", "not:a:mac"}
	for _, in := range bad {
		if got, err := parseMAC(in); err == nil {
			t.Errorf("parseMAC(%q) accepted it as %x", in, got)
		}
	}
}
