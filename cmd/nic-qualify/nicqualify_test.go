// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/netip"
	"strings"
	"testing"

	"github.com/krsna1729/upf/internal/steer"
)

func testHash(t *testing.T) steer.Hash {
	t.Helper()
	key, err := hex.DecodeString("6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa")
	if err != nil {
		t.Fatal(err)
	}
	h := steer.Hash{Key: key, IndexBits: 7, V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, TEIDOffset: 8}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	return h
}

func testConfig(t *testing.T, direction, family string) Config {
	t.Helper()
	port := PortArg{Vdev: "net_ring0"}
	return Config{
		BESS: "127.0.0.1:10514", Direction: direction, Family: family,
		Flows: 8, Queues: 2, Hash: testHash(t), TXPort: port, RXPort: port,
		Rate: 1000, Drain: 1, Settle: 1, Timeout: 1, NoBESS: true,
	}
}

func TestCorpusPredictsItsQueues(t *testing.T) {
	for _, tc := range []struct{ direction, family string }{
		{"n6", "v4"}, {"n6", "v6"}, {"n3", "v4"},
	} {
		t.Run(tc.direction+"/"+tc.family, func(t *testing.T) {
			cfg := testConfig(t, tc.direction, tc.family)
			flows, err := buildFlows(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(flows) != cfg.Flows {
				t.Fatalf("got %d flows, want %d", len(flows), cfg.Flows)
			}
			for i, f := range flows {
				if f.Queue != int(f.Index)%cfg.Queues {
					t.Fatalf("flow %d: queue %d, want %d", i, f.Queue, int(f.Index)%cfg.Queues)
				}
				if len(f.Packet) == 0 {
					t.Fatalf("flow %d: empty packet", i)
				}
				switch tc.direction {
				case "n3":
					if f.Index != cfg.Hash.TEIDIndex(f.TEID) {
						t.Fatalf("flow %d: index %d, want TEID index %d", i, f.Index, cfg.Hash.TEIDIndex(f.TEID))
					}
					if len(f.Packet) < 50 {
						t.Fatalf("flow %d: short N3 packet %d", i, len(f.Packet))
					}
					if got := binary.BigEndian.Uint32(f.Packet[46:50]); got != f.TEID {
						t.Fatalf("flow %d: GTP-U TEID %#x, want %#x", i, got, f.TEID)
					}
				case "n6":
					if f.Index != cfg.Hash.Index(f.Addr) {
						t.Fatalf("flow %d: index %d, want destination index %d", i, f.Index, cfg.Hash.Index(f.Addr))
					}
				}
			}
		})
	}
}

func TestN3CorpusIncludesSameTEIDFlows(t *testing.T) {
	cfg := testConfig(t, "n3", "v4")
	cfg.Flows = 4
	flows, err := buildFlows(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if flows[0].TEID != flows[1].TEID {
		t.Fatalf("first two N3 flows use TEIDs %#x and %#x, want one repeated TEID", flows[0].TEID, flows[1].TEID)
	}
	if bytes.Equal(flows[0].Packet, flows[1].Packet) {
		t.Fatal("same-TEID flows carry identical inner packets")
	}
	if flows[0].Queue != flows[1].Queue {
		t.Fatalf("same-TEID flows predict queues %d and %d, want one queue", flows[0].Queue, flows[1].Queue)
	}
}

func TestParseSteerRejectsKeyWithoutFullTEIDRank(t *testing.T) {
	// A zero key passes Hash.Validate (all offsets and lengths are valid) but
	// cannot reach every index from a TEID; upfd -steer rejects it through
	// NewTEIDCodec, and the qualification runner must use the same rule.
	key := strings.Repeat("00", 128)
	spec := "key=" + key + ",index-bits=2,v4-offset=4,v6-offset=16,v6-prefix=64"
	if _, err := parseSteer(spec); err == nil {
		t.Fatal("parseSteer accepted a key whose TEID hash cannot reach every index")
	}
}

func TestIPv6FlowsVaryOnlyInsideHashedPrefix(t *testing.T) {
	cfg := testConfig(t, "n6", "v6")
	cfg.Hash.V6PrefixBits = 64
	flows, err := buildFlows(cfg)
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.PrefixFrom(flows[0].Addr, 64).Masked()
	seen := map[netip.Addr]bool{}
	for i, f := range flows {
		if i > 0 && netip.PrefixFrom(f.Addr, 64).Masked() == prefix {
			t.Fatalf("flow %s kept the first /64", f.Addr)
		}
		if f.Addr.BitLen() != 128 {
			t.Fatalf("flow address %s is not IPv6", f.Addr)
		}
		seen[f.Addr] = true
	}
	if len(seen) != len(flows) {
		t.Fatalf("got %d distinct addresses, want %d", len(seen), len(flows))
	}
}

func TestPacketsHaveExpectedHeaders(t *testing.T) {
	cfg := testConfig(t, "n6", "v4")
	flows, err := buildFlows(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pkt := flows[0].Packet
	if got := binary.BigEndian.Uint16(pkt[12:14]); got != 0x0800 {
		t.Fatalf("ethertype %#x, want IPv4", got)
	}
	var dst4 [4]byte
	copy(dst4[:], pkt[30:34])
	if got := netip.AddrFrom4(dst4); got != flows[0].Addr {
		t.Fatalf("IPv4 destination %s, want %s", got, flows[0].Addr)
	}
	if got := binary.BigEndian.Uint16(pkt[36:38]); got != 53 {
		t.Fatalf("UDP destination port %d, want 53", got)
	}

	cfg = testConfig(t, "n6", "v6")
	flows, err = buildFlows(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pkt = flows[0].Packet
	if got := binary.BigEndian.Uint16(pkt[12:14]); got != 0x86dd {
		t.Fatalf("ethertype %#x, want IPv6", got)
	}
	var dst [16]byte
	copy(dst[:], pkt[38:54])
	if got := netip.AddrFrom16(dst); got != flows[0].Addr {
		t.Fatalf("IPv6 destination %s, want %s", got, flows[0].Addr)
	}
	if binary.BigEndian.Uint16(pkt[60:62]) == 0 {
		t.Fatal("IPv6 UDP checksum is zero")
	}

	cfg = testConfig(t, "n3", "v4")
	flows, err = buildFlows(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pkt = flows[0].Packet
	if got := binary.BigEndian.Uint16(pkt[36:38]); got != 2152 {
		t.Fatalf("outer UDP destination port %d, want 2152", got)
	}
	if pkt[42] != 0x30 || pkt[43] != 0xff {
		t.Fatalf("GTP-U header %#x %#x, want 0x30 0xff", pkt[42], pkt[43])
	}
	if got := binary.BigEndian.Uint32(pkt[46:50]); got != flows[0].TEID {
		t.Fatalf("GTP-U TEID %#x, want %#x", got, flows[0].TEID)
	}
}

func TestHashFieldsFollowDirectionAndPrefix(t *testing.T) {
	cfg := testConfig(t, "n3", "v4")
	if got, want := hashFieldsFor(cfg), rssGTPU; got != want {
		t.Fatalf("N3 rss_hf %#x, want %#x", got, want)
	}
	cfg = testConfig(t, "n6", "v6")
	cfg.Hash.V6PrefixBits = 64
	got := hashFieldsFor(cfg)
	for _, bit := range []uint64{rssIPv4, rssIPv6, rssL3DstOnly, rssPre64} {
		if got&bit == 0 {
			t.Fatalf("N6 rss_hf %#x is missing bit %#x", got, bit)
		}
	}
	cfg.HashFieldsSet = true
	cfg.HashFields = 0x1234
	if got := hashFieldsFor(cfg); got != 0x1234 {
		t.Fatalf("override rss_hf %#x, want 0x1234", got)
	}
}

func TestRetaRoundRobin(t *testing.T) {
	reta := retaFor(3, 2)
	if len(reta) != 8 {
		t.Fatalf("RETA has %d entries, want 8", len(reta))
	}
	want := []uint32{0, 1, 0, 1, 0, 1, 0, 1}
	for i := range want {
		if reta[i] != want[i] {
			t.Fatalf("reta[%d]=%d, want %d", i, reta[i], want[i])
		}
	}
}

func TestPortSelectorsCompareByValue(t *testing.T) {
	a, err := parsePort("port=3")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parsePort("port=3")
	if err != nil {
		t.Fatal(err)
	}
	if !a.equal(b) {
		t.Fatal("equal port selectors compare unequal")
	}
	c, err := parsePort("port=4")
	if err != nil {
		t.Fatal(err)
	}
	if a.equal(c) || a.equal(PortArg{}) {
		t.Fatal("different port selectors compare equal")
	}
	if !(PortArg{}).equal(PortArg{}) {
		t.Fatal("empty port selectors compare unequal")
	}
}

func TestIPv4FlowCorpusRefusesWrap(t *testing.T) {
	h, err := parseSteer("key=6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa,index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flowAddresses(h, "v4", 65025); err == nil {
		t.Fatal("IPv4 corpus accepted more addresses than the 10.45.0.0/16 range holds")
	}
}

func TestLoopbackRequiresOnePort(t *testing.T) {
	spec := "key=6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa,index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64"
	parse := func(extra ...string) (Config, error) {
		args := []string{"-dry-run", "-steer", spec, "-loopback"}
		args = append(args, extra...)
		return parseFlags(flag.NewFlagSet("test", flag.ContinueOnError), args)
	}
	if _, err := parse("-tx", "pci=0000:03:00.0", "-rx", "pci=0000:04:00.0"); err == nil {
		t.Fatal("loopback accepted two different ports")
	}
	cfg, err := parse("-tx", "pci=0000:03:00.0", "-rx", "pci=0000:03:00.0")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Loopback {
		t.Fatal("loopback flag was not recorded")
	}
}

func TestDryRunWritesReport(t *testing.T) {
	var buf bytes.Buffer
	args := []string{
		"-dry-run", "-direction", "n6", "-family", "v4", "-flows", "4", "-queues", "2",
		"-steer", "key=6d5a56da255b0ec24167253d43a38fb0d0ca2bcbae7b30b477cb2da38030f20c6a42b73bbeac01fa,index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64",
	}
	if err := run(args, &buf); err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.DryRun || len(report.Flows) != 4 {
		t.Fatalf("dry run report: %+v", report)
	}
	for _, f := range report.Flows {
		if !f.Pass || f.PredictedQueue != int(f.PredictedIndex)%2 {
			t.Fatalf("dry run flow: %+v", f)
		}
	}
	if !strings.Contains(buf.String(), `"predicted_queue"`) {
		t.Fatalf("report missing predicted queue: %s", buf.String())
	}
}
