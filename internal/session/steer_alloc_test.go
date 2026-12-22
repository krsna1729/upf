// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"net/netip"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/steer"
)

var steerTestKey = []byte{
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
	0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
	0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
}

func steerTestHash() steer.Hash {
	return steer.Hash{
		Key:          append([]byte(nil), steerTestKey...),
		V4Offset:     4,
		V6Offset:     16,
		TEIDOffset:   0,
		V6PrefixBits: 64,
		IndexBits:    8,
	}
}

func steerTestConfig(t *testing.T) Config {
	t.Helper()
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{
			netip.MustParsePrefix("10.45.0.0/16"),
			netip.MustParsePrefix("2001:db8:100::/48"),
		},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	cfg.Steer = &Steer{Hash: steerTestHash()}
	return cfg
}

func steerCPTEIDRequest(seid uint64, teid uint32, ue *ie.IE) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, seid, 1, 0,
		ie.NewNodeID("", "", "smf"),
		ie.NewFSEID(seid, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"),
				testFTEID(teid), ue),
			ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore),
				ie.NewNetworkInstance("internet"))))
}

func steerTestEstablish(t *testing.T, c *Compiler, req *message.SessionEstablishmentRequest) (uint64, *Session) {
	t.Helper()
	resp, ok := c.Establish(req).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp) != ie.CauseRequestAccepted {
		t.Fatalf("establishment was not accepted: %v", resp)
	}
	seid := upFSEID(t, resp)
	return seid, sessionOf(t, c, seid)
}

func steerTestState(t *testing.T, c *Compiler) *SteerStats {
	t.Helper()
	stats := c.Stats()
	if stats.Steer == nil {
		t.Fatal("steering statistics are absent")
	}
	return stats.Steer
}

type steerOwnerTierState struct {
	owner uint32
	tier  uint8
}

func steerTestOwnerTier(c *Compiler, s *Session) (uint32, uint8) {
	v := locked(c, func() steerOwnerTierState {
		return steerOwnerTierState{owner: c.steerOwner(s), tier: c.steerTier(s)}
	})
	return v.owner, v.tier
}

func steerTestPDRTeid(c *Compiler, s *Session) uint32 {
	return locked(c, func() uint32 { return s.PDRs().at(1).teid })
}

type steerPDRUEState struct {
	addr netip.Addr
	v6   []netip.Prefix
}

func steerTestPDRUE(c *Compiler, s *Session) (netip.Addr, []netip.Prefix) {
	v := locked(c, func() steerPDRUEState {
		p := s.PDRs().at(1)
		out := steerPDRUEState{addr: p.ueIP()}
		for prefix := range c.st.ue6Prefixes(p.ue6) {
			out.v6 = append(out.v6, prefix)
		}
		return out
	})
	return v.addr, v.v6
}

func TestSteerAllocatorRows(t *testing.T) {
	h := steerTestHash()

	t.Run("both ours: least-loaded index, TEID and UE IP agree", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		const n = 24
		seids := make([]uint64, 0, n)
		for i := range n {
			seid := uint64(0x9100 + i)
			req := upAllocRequest(seid, ie.NewUEIPAddress(0x10, "", "", 0, 0))
			resp := c.Establish(req).(*message.SessionEstablishmentResponse)
			if got := cause(t, resp); got != ie.CauseRequestAccepted {
				t.Fatalf("session %d answered cause %d", i, got)
			}
			seids = append(seids, upFSEID(t, resp))
			s := sessionOf(t, c, seids[i])
			owner, tier := steerTestOwnerTier(c, s)
			if tier != steerTierDirect {
				t.Errorf("session %d tier = %d, want %d", i, tier, steerTierDirect)
			}
			teid := steerTestPDRTeid(c, s)
			if got := h.TEIDIndex(teid); got != owner {
				t.Errorf("session %d TEID %#x hashes to %d, want %d", i, teid, got, owner)
			}
			addr, _ := steerTestPDRUE(c, s)
			if got := h.Index(addr); got != owner {
				t.Errorf("session %d UE %s hashes to %d, want %d", i, addr, got, owner)
			}
		}
		stats := steerTestState(t, c)
		if stats.Tiers[steerTierDirect-1] != uint32(n) || stats.Tiers[steerTierRule-1] != 0 {
			t.Errorf("tiers = %v, want %d direct", stats.Tiers, n)
		}
		used, min, max := 0, uint32(n), uint32(0)
		total := uint32(0)
		for _, count := range stats.IndexSessions {
			if count == 0 {
				continue
			}
			used++
			total += count
			min = minU32(min, count)
			max = maxU32(max, count)
		}
		if used != n || total != n || max-min > 1 {
			t.Errorf("index spread used=%d total=%d min=%d max=%d, want %d spread", used, total, min, max, n)
		}
		// Deleting one session gives its index and tier count back.
		owner, _ := steerTestOwnerTier(c, sessionOf(t, c, seids[0]))
		del := c.Delete(message.NewSessionDeletionRequest(0, 0, seids[0], 2, 0)).(*message.SessionDeletionResponse)
		if got := cause(t, del); got != ie.CauseRequestAccepted {
			t.Fatalf("deletion answered cause %d", got)
		}
		stats = steerTestState(t, c)
		if stats.Tiers[steerTierDirect-1] != uint32(n-1) || stats.IndexSessions[owner] != 0 {
			t.Errorf("after deletion tier=%v owner %d count=%d", stats.Tiers, owner, stats.IndexSessions[owner])
		}
	})

	t.Run("CP UE IP and our TEID: TEID hashes to the UE IP's index", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		const ue = "10.45.7.2"
		req := upAllocRequest(0x9201, ie.NewUEIPAddress(0x02, ue, "", 0, 0))
		resp := c.Establish(req).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("cause %d", got)
		}
		s := sessionOf(t, c, upFSEID(t, resp))
		owner, tier := steerTestOwnerTier(c, s)
		want := h.Index(netip.MustParseAddr(ue))
		if owner != want || tier != steerTierDirect {
			t.Errorf("owner %d tier %d, want %d direct", owner, tier, want)
		}
		if got := h.TEIDIndex(steerTestPDRTeid(c, s)); got != want {
			t.Errorf("TEID hash %d, want %d", got, want)
		}
		stats := steerTestState(t, c)
		if stats.IndexSessions[want] != 1 || stats.Tiers[steerTierDirect-1] != 1 {
			t.Errorf("stats %+v", stats)
		}
	})

	t.Run("our UE IP and CP TEID: pool address matches the TEID's index", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		const cpTEID = uint32(0x12345678)
		req := steerCPTEIDRequest(0x9301, cpTEID, ie.NewUEIPAddress(0x10, "", "", 0, 0))
		_, s := steerTestEstablish(t, c, req)
		owner, tier := steerTestOwnerTier(c, s)
		want := h.TEIDIndex(cpTEID)
		if owner != want || tier != steerTierDirect {
			t.Errorf("owner %d tier %d, want %d direct", owner, tier, want)
		}
		addr, _ := steerTestPDRUE(c, s)
		if got := h.Index(addr); got != want {
			t.Errorf("allocated UE %s hashes to %d, want %d", addr, got, want)
		}
		if got := steerTestPDRTeid(c, s); got != cpTEID {
			t.Errorf("CP TEID changed to %#x", got)
		}
	})

	t.Run("CP UE IP and CP TEID: Tier 2 and unchanged identifiers", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		const cpTEID = uint32(0x22334455)
		req := steerCPTEIDRequest(0x9401, cpTEID, ie.NewUEIPAddress(0x02, "10.45.7.3", "", 0, 0))
		_, s := steerTestEstablish(t, c, req)
		_, tier := steerTestOwnerTier(c, s)
		if tier != steerTierRule {
			t.Errorf("tier %d, want Tier 2", tier)
		}
		if got := steerTestPDRTeid(c, s); got != cpTEID {
			t.Errorf("CP TEID changed to %#x", got)
		}
		stats := steerTestState(t, c)
		if stats.Tiers[steerTierRule-1] != 1 || stats.Tiers[steerTierDirect-1] != 0 {
			t.Errorf("tiers %v", stats.Tiers)
		}
	})

	t.Run("dual-stack both ours share one index", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		req := upAllocRequest(0x9501, ie.NewUEIPAddress(0x30, "", "", 0, 0))
		resp := c.Establish(req).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("cause %d", got)
		}
		s := sessionOf(t, c, upFSEID(t, resp))
		owner, tier := steerTestOwnerTier(c, s)
		if tier != steerTierDirect {
			t.Errorf("tier %d, want direct", tier)
		}
		addr, prefixes := steerTestPDRUE(c, s)
		if got := h.Index(addr); got != owner {
			t.Errorf("v4 %s hash %d, want %d", addr, got, owner)
		}
		if len(prefixes) != 1 || prefixes[0].Bits() != 64 || h.Index(prefixes[0].Addr()) != owner {
			t.Errorf("v6 %v hash does not match owner %d", prefixes, owner)
		}
		if got := h.TEIDIndex(steerTestPDRTeid(c, s)); got != owner {
			t.Errorf("TEID hash %d, want %d", got, owner)
		}
	})

	t.Run("CP IPv6 prefix shorter than the hash prefix takes Tier 2", func(t *testing.T) {
		rec := &recorder{}
		c := New(steerTestConfig(t), rec, quietLogger())
		// The CP supplies a /56 while the port hashes /64: the UE's own
		// remaining bits would spread it over several indexes.
		req := upAllocRequest(0x9601, ie.NewUEIPAddress(0x41, "", "2001:db8:100::", 0, 56))
		resp := c.Establish(req).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("CP prefix request cause %d", got)
		}
		s := sessionOf(t, c, upFSEID(t, resp))
		if _, tier := steerTestOwnerTier(c, s); tier != steerTierRule {
			t.Errorf("CP short prefix tier %d, want Tier 2", tier)
		}
	})

	t.Run("exhaustion refuses and deletion releases", func(t *testing.T) {
		cfg := steerTestConfig(t)
		d, err := routing.New([]routing.Interface{{
			Instance: "internet", Domain: 0, NextHop: 1,
			Pool: []netip.Prefix{netip.MustParsePrefix("10.45.7.9/32")},
		}}, 4)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Instances = d
		rec := &recorder{}
		c := New(cfg, rec, quietLogger())
		resp := c.Establish(upAllocRequest(0x9551, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("first establishment cause %d", got)
		}
		seid := upFSEID(t, resp)
		second := c.Establish(upAllocRequest(0x9552, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if got := cause(t, second); got != ie.CauseNoResourcesAvailable {
			t.Fatalf("exhausted pool answered cause %d, want no resources", got)
		}
		if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 2, 0))); got != ie.CauseRequestAccepted {
			t.Fatalf("deletion cause %d", got)
		}
		third := c.Establish(upAllocRequest(0x9553, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if got := cause(t, third); got != ie.CauseRequestAccepted {
			t.Fatalf("released address not reusable, cause %d", got)
		}
	})

	t.Run("IPv6 PREn pool allocation matches the hashed prefix", func(t *testing.T) {
		cfg := steerTestConfig(t)
		h := steerTestHash()
		h.V6PrefixBits = 56
		cfg.Steer = &Steer{Hash: h}
		rec := &recorder{}
		c := New(cfg, rec, quietLogger())
		// CHV6 with 8 delegation bits asks for a /56; the port hashes /56.
		req := upAllocRequest(0x9561, ie.NewUEIPAddress(0x28, "", "", 8, 0))
		resp := c.Establish(req).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("IPv6 /56 establishment cause %d", got)
		}
		s := sessionOf(t, c, upFSEID(t, resp))
		owner, tier := steerTestOwnerTier(c, s)
		if tier != steerTierDirect {
			t.Errorf("tier %d, want direct", tier)
		}
		_, prefixes := steerTestPDRUE(c, s)
		if len(prefixes) != 1 || prefixes[0].Bits() != 56 || h.Index(prefixes[0].Addr()) != owner {
			t.Errorf("allocated IPv6 %v does not hash to owner %d under /56", prefixes, owner)
		}
	})
}

func TestSteerFailedEstablishmentReleasesOwnerCount(t *testing.T) {
	rec := &recorder{}
	c := New(steerTestConfig(t), rec, quietLogger())
	const cpTEID = uint32(0x33445566)
	first := steerCPTEIDRequest(0x9751, cpTEID, ie.NewUEIPAddress(0x02, "10.45.7.4", "", 0, 0))
	if got := cause(t, c.Establish(first)); got != ie.CauseRequestAccepted {
		t.Fatalf("first establishment cause %d", got)
	}
	before := *steerTestState(t, c)
	dup := steerCPTEIDRequest(0x9752, cpTEID, ie.NewUEIPAddress(0x02, "10.45.7.5", "", 0, 0))
	if got := cause(t, c.Establish(dup)); got != ie.CauseNoResourcesAvailable {
		t.Fatalf("duplicate F-TEID answered cause %d, want no resources", got)
	}
	after := *steerTestState(t, c)
	if after.Tiers != before.Tiers {
		t.Errorf("refused establishment changed tiers from %v to %v", before.Tiers, after.Tiers)
	}
	for i := range before.IndexSessions {
		if before.IndexSessions[i] != after.IndexSessions[i] {
			t.Errorf("refused establishment changed index %d from %d to %d",
				i, before.IndexSessions[i], after.IndexSessions[i])
		}
	}
}

func TestSteerTierUpdatesOnModificationAndRollsBack(t *testing.T) {
	rec := &recorder{}
	c := New(steerTestConfig(t), rec, quietLogger())
	req := upAllocRequest(0x9701, ie.NewUEIPAddress(0x10, "", "", 0, 0))
	resp := c.Establish(req).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	seid := upFSEID(t, resp)
	owner, tier := steerTestOwnerTier(c, sessionOf(t, c, seid))
	if tier != steerTierDirect {
		t.Fatalf("establishment tier %d, want direct", tier)
	}
	// Pick a CP address whose hash does not match the session's owner.
	h := steerTestHash()
	var cpAddr netip.Addr
	for i := 1; i < 250; i++ {
		a := netip.AddrFrom4([4]byte{10, 45, 7, byte(i)})
		if h.Index(a) != owner {
			cpAddr = a
			break
		}
	}
	if !cpAddr.IsValid() {
		t.Fatal("found no CP address away from the owner index")
	}
	mod := message.NewSessionModificationRequest(0, 0, seid, 2, 0,
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(200),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore),
				ie.NewUEIPAddress(0x06, cpAddr.String(), "", 0, 0),
				ie.NewSDFFilter("permit out udp from any to assigned 53", "", "", "", 0)),
			ie.NewFARID(2)),
		ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceAccess))))
	mresp := c.Modify(mod).(*message.SessionModificationResponse)
	if got := cause(t, mresp); got != ie.CauseRequestAccepted {
		t.Fatalf("modification cause %d", got)
	}
	stats := steerTestState(t, c)
	if stats.Tiers[steerTierRule-1] != 1 || stats.Tiers[steerTierDirect-1] != 0 {
		t.Errorf("after modification tiers %v, want one Tier 2", stats.Tiers)
	}
	if stats.IndexSessions[owner] != 1 {
		t.Errorf("owner index count %d, want 1", stats.IndexSessions[owner])
	}

	// A modification refused by the dataplane restores the prior tier and
	// does not double-count the session.
	rec.fail = &bess.RejectedError{}
	mod2 := message.NewSessionModificationRequest(0, 0, seid, 3, 0,
		ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore))))
	if got := cause(t, c.Modify(mod2)); got == ie.CauseRequestAccepted {
		t.Fatal("a refused modification was accepted")
	}
	rec.fail = nil
	stats = steerTestState(t, c)
	if stats.Tiers[steerTierRule-1] != 1 || stats.Tiers[steerTierDirect-1] != 0 || stats.IndexSessions[owner] != 1 {
		t.Errorf("after refused modification tiers %v owner %d", stats.Tiers, stats.IndexSessions[owner])
	}
}

func TestSteerTEIDPoolIndexAndGrace(t *testing.T) {
	now := time.Unix(1000, 0)
	h := steerTestHash()
	p := newTEIDPool(2, 5*time.Second, &h) // one low id
	p.now = func() time.Time { return now }
	const owner = 0x3c
	full, err := p.allocIndex(owner)
	if err != nil {
		t.Fatal(err)
	}
	if h.TEIDIndex(full) != owner || p.codec.Payload(full) != 1 {
		t.Fatalf("allocIndex = %#x, hash %d payload %d; want index %d payload 1",
			full, h.TEIDIndex(full), p.codec.Payload(full), owner)
	}
	if _, err := p.allocIndex(owner); err == nil {
		t.Fatal("the single low id was issued twice")
	}
	p.release(full)
	if _, err := p.allocIndex(owner); err == nil {
		t.Fatal("the released TEID was reissued inside the grace period")
	}
	now = now.Add(6 * time.Second)
	again, err := p.allocIndex(owner)
	if err != nil {
		t.Fatal(err)
	}
	if again != full {
		t.Fatalf("after grace got %#x, want %#x", again, full)
	}
}

func minU32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func maxU32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// steerTwoPDRRequest puts a CHOOSE F-TEID PDR before the PDR that asks the
// UPF to choose a UE IPv4 address: the order that used to let the TEID take
// an owner the UE pool could not reach.
func steerTwoPDRRequest(seid uint64) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, seid, 1, 0,
		ie.NewNodeID("", "", "smf"),
		ie.NewFSEID(seid, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"), testFTEID(0)),
			ie.NewFARID(1)),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(200),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"), testFTEID(0),
				ie.NewUEIPAddress(0x10, "", "", 0, 0)),
			ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore),
				ie.NewNetworkInstance("internet"))),
	)
}

func steerTestPDR2UE(c *Compiler, s *Session) netip.Addr {
	return locked(c, func() netip.Addr { return s.PDRs().at(2).ueIP() })
}

// A TEID allocated before the UE PDR must take the UE pool's reachable owner,
// not the global least-loaded index the pool may not reach.
func TestSteerTEIDFirstPDRUsesTheUEPoolOwner(t *testing.T) {
	h := steerTestHash()
	var chosen netip.Addr
	for i := 1; i < 250; i++ {
		a := netip.AddrFrom4([4]byte{10, 45, 7, byte(i)})
		if h.Index(a) != 0 {
			chosen = a
			break
		}
	}
	if !chosen.IsValid() {
		t.Fatal("found no pool address away from index 0")
	}
	cfg := steerTestConfig(t)
	d, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.PrefixFrom(chosen, 32)},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Instances = d
	c := New(cfg, &recorder{}, quietLogger())
	resp := c.Establish(steerTwoPDRRequest(0x9801)).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	s := sessionOf(t, c, upFSEID(t, resp))
	owner, tier := steerTestOwnerTier(c, s)
	want := h.Index(chosen)
	if owner != want || tier != steerTierDirect {
		t.Errorf("owner %d tier %d, want owner %d direct", owner, tier, want)
	}
	if got := h.TEIDIndex(steerTestPDRTeid(c, s)); got != want {
		t.Errorf("TEID hash %d, want %d", got, want)
	}
	addr := steerTestPDR2UE(c, s)
	if addr != chosen || h.Index(addr) != want {
		t.Errorf("UE %s (hash %d), want %s on %d", addr, h.Index(addr), chosen, want)
	}
}

// Replaying an establishment whose checkpoint carries a UE address must keep
// the owner that address hashes to even when the TEID PDR comes first.
func TestSteerCheckpointReplayKeepsTheRestoredUEIndex(t *testing.T) {
	cfg := steerTestConfig(t)
	c1 := New(cfg, &recorder{}, quietLogger())
	// Occupy index 0 so the session restored below lives on another index;
	// otherwise a fresh replay compiler's least-loaded index would also be 0
	// and the test could not tell the restored owner was preserved.
	first := c1.Establish(upAllocRequest(0x9810, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
	if got := cause(t, first); got != ie.CauseRequestAccepted {
		t.Fatalf("index-0 establishment cause %d", got)
	}
	resp1 := c1.Establish(steerTwoPDRRequest(0x9811)).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp1); got != ie.CauseRequestAccepted {
		t.Fatalf("first establishment cause %d", got)
	}
	addr := steerTestPDR2UE(c1, sessionOf(t, c1, upFSEID(t, resp1)))
	h := steerTestHash()
	want := h.Index(addr)
	if want == 0 {
		t.Fatalf("restored address %s hashes to index 0, want a non-zero index", addr)
	}

	c2 := New(cfg, &recorder{}, quietLogger())
	c2.mu.Lock()
	c2.restoreUEAllocs = []ueAllocKey{ue4Key("internet", addr)}
	c2.mu.Unlock()
	resp2 := c2.Establish(steerTwoPDRRequest(0x9812)).(*message.SessionEstablishmentResponse)
	c2.mu.Lock()
	c2.restoreUEAllocs = nil
	c2.mu.Unlock()
	if got := cause(t, resp2); got != ie.CauseRequestAccepted {
		t.Fatalf("replay establishment cause %d", got)
	}
	s := sessionOf(t, c2, upFSEID(t, resp2))
	owner, tier := steerTestOwnerTier(c2, s)
	if owner != want || tier != steerTierDirect {
		t.Errorf("replay owner %d tier %d, want owner %d direct", owner, tier, want)
	}
	if got := h.TEIDIndex(steerTestPDRTeid(c2, s)); got != want {
		t.Errorf("replay TEID hash %d, want %d", got, want)
	}
	if got := steerTestPDR2UE(c2, s); got != addr || h.Index(got) != want {
		t.Errorf("replay UE %s (hash %d), want %s on %d", got, h.Index(got), addr, want)
	}
}

// Steering state lives in the compiler's slot array, not in a per-session
// extension: a session with a CP UE address and an UPF-chosen TEID must keep
// s.ext nil, and deleting it must clear its packed state.
func TestSteeringKeepsNoSessionExtension(t *testing.T) {
	c := New(steerTestConfig(t), &recorder{}, quietLogger())
	const ue = "10.45.7.2"
	req := upAllocRequest(0x9821, ie.NewUEIPAddress(0x02, ue, "", 0, 0))
	resp := c.Establish(req).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	seid := upFSEID(t, resp)
	s := sessionOf(t, c, seid)
	h := steerTestHash()
	owner, tier := steerTestOwnerTier(c, s)
	if owner != h.Index(netip.MustParseAddr(ue)) || tier != steerTierDirect {
		t.Errorf("owner %d tier %d, want %d direct", owner, tier, h.Index(netip.MustParseAddr(ue)))
	}
	if got := h.TEIDIndex(steerTestPDRTeid(c, s)); got != owner {
		t.Errorf("TEID hash %d, want %d", got, owner)
	}
	var slot uint32
	locked(c, func() struct{} {
		slot = s.slot
		if s.ext != nil {
			t.Error("steering allocated a per-session extension")
		}
		if slot == 0 || int(slot) >= len(c.steerSlots) || c.steerSlots[slot] == 0 {
			t.Errorf("steering owner is not in slot %d", slot)
		}
		return struct{}{}
	})
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 2, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("deletion cause %d", got)
	}
	cleared := locked(c, func() bool {
		return int(slot) < len(c.steerSlots) && c.steerSlots[slot] == 0
	})
	if !cleared {
		t.Errorf("deletion left steering state in slot %d", slot)
	}
}

func TestSteerWorkerLayoutValidation(t *testing.T) {
	h := steerTestHash()
	h.IndexBits = 2
	valid := Steer{
		Hash:     h,
		Workers:  []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}},
		WorkerOf: []uint16{0, 0, 1, 1},
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid layout refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		s    Steer
	}{
		{"missing indexes", Steer{Hash: h, Workers: valid.Workers}},
		{"short map", Steer{Hash: h, Workers: valid.Workers, WorkerOf: []uint16{0, 1}}},
		{"bad slot", Steer{Hash: h, Workers: valid.Workers, WorkerOf: []uint16{0, 2, 1, 1}}},
		{"zero weight", Steer{Hash: h, Workers: []SteerWorker{{ID: 0, Weight: 0}, {ID: 1, Weight: 1}}, WorkerOf: valid.WorkerOf}},
		{"duplicate id", Steer{Hash: h, Workers: []SteerWorker{{ID: 0, Weight: 1}, {ID: 0, Weight: 1}}, WorkerOf: valid.WorkerOf}},
		{"unused worker", Steer{Hash: h, Workers: []SteerWorker{{ID: 0, Weight: 1}, {ID: 1, Weight: 1}, {ID: 2, Weight: 1}}, WorkerOf: valid.WorkerOf}},
	} {
		if err := tc.s.validate(); err == nil {
			t.Errorf("%s: invalid layout accepted", tc.name)
		}
	}
}

func TestSteerWeightedWorkerPlacementAndSkew(t *testing.T) {
	h := steerTestHash()
	h.IndexBits = 2
	cfg := steerTestConfig(t)
	cfg.Steer = &Steer{
		Hash:     h,
		Workers:  []SteerWorker{{ID: 0, Weight: 2}, {ID: 1, Weight: 1}},
		WorkerOf: []uint16{0, 0, 1, 1},
	}
	c := New(cfg, &recorder{}, quietLogger())
	const n = 6
	seids := make([]uint64, 0, n)
	owners := make([]uint32, 0, n)
	for i := range n {
		seid := uint64(0x9900 + i)
		resp := c.Establish(upAllocRequest(seid, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("session %d answered cause %d", i, got)
		}
		seids = append(seids, upFSEID(t, resp))
		owner, _ := steerTestOwnerTier(c, sessionOf(t, c, seids[i]))
		owners = append(owners, owner)
	}
	stats := steerTestState(t, c)
	if len(stats.Workers) != 2 {
		t.Fatalf("worker stats = %+v, want two workers", stats.Workers)
	}
	if got := stats.Workers[0].Sessions; got != 4 {
		t.Errorf("worker 0 sessions = %d, want 4 (weight 2)", got)
	}
	if got := stats.Workers[1].Sessions; got != 2 {
		t.Errorf("worker 1 sessions = %d, want 2 (weight 1)", got)
	}
	for i, owner := range owners {
		if slot := cfg.Steer.WorkerOf[owner]; slot != 0 && slot != 1 {
			t.Errorf("session %d owner %d has worker slot %d", i, owner, slot)
		}
	}
	// Deleting a session returns its count to its worker.
	owner := owners[0]
	worker := cfg.Steer.WorkerOf[owner]
	before := stats.Workers[worker].Sessions
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seids[0], 2, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("deletion cause %d", got)
	}
	stats = steerTestState(t, c)
	if got := stats.Workers[worker].Sessions; got != before-1 {
		t.Errorf("worker %d sessions after deletion = %d, want %d", worker, got, before-1)
	}
}

func TestSteerWeightedPlacementRespectsUnreachableWorkers(t *testing.T) {
	h := steerTestHash()
	h.IndexBits = 2
	workers := []SteerWorker{{ID: 0, Weight: 100}, {ID: 1, Weight: 1}}
	workerOf := []uint16{0, 0, 1, 1}
	var chosen netip.Addr
	var chosenIndex uint32
	for i := 1; i < 250; i++ {
		a := netip.AddrFrom4([4]byte{10, 45, 7, byte(i)})
		idx := h.Index(a)
		if workerOf[idx] == 1 {
			chosen, chosenIndex = a, idx
			break
		}
	}
	if !chosen.IsValid() {
		t.Fatal("found no address on worker 1")
	}
	cfg := steerTestConfig(t)
	cfg.Steer = &Steer{Hash: h, Workers: workers, WorkerOf: workerOf}
	pool, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.PrefixFrom(chosen, 32)},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Instances = pool
	c := New(cfg, &recorder{}, quietLogger())
	resp := c.Establish(upAllocRequest(0x9910, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	seid := upFSEID(t, resp)
	owner, tier := steerTestOwnerTier(c, sessionOf(t, c, seid))
	if owner != chosenIndex || tier != steerTierDirect {
		t.Errorf("owner %d tier %d, want owner %d direct", owner, tier, chosenIndex)
	}
	if got := h.TEIDIndex(steerTestPDRTeid(c, sessionOf(t, c, seid))); got != chosenIndex {
		t.Errorf("TEID hash %d, want %d", got, chosenIndex)
	}
	stats := steerTestState(t, c)
	if stats.Workers[1].Sessions != 1 || stats.Workers[0].Sessions != 0 {
		t.Errorf("worker sessions = %+v, want one session on worker 1", stats.Workers)
	}
}

// A pool that reaches both workers, but only some of their indexes, still
// ranks the reachable candidates by weighted worker load and leaves the
// unreachable indexes untouched.
func TestSteerWeightedPlacementPartialWorkerCandidates(t *testing.T) {
	h := steerTestHash()
	h.IndexBits = 3
	var (
		pool      netip.Prefix
		space     *steer.Space
		reachable []uint32
	)
search:
	for _, bits := range []int{29} {
		step := 1 << (32 - bits)
		for base := 0; base < 256; base += step {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 45, 0, byte(base)}), bits)
			sp, err := steer.NewSpace(h, p, 32)
			if err != nil {
				continue
			}
			reachable = reachable[:0]
			for idx := uint32(0); idx < 8; idx++ {
				if sp.Count(idx) != 0 {
					reachable = append(reachable, idx)
				}
			}
			if len(reachable) >= 2 && len(reachable) < 8 {
				pool, space = p, sp
				break search
			}
		}
	}
	if !pool.IsValid() {
		t.Fatal("found no partial pool")
	}
	workerOf := make([]uint16, 8)
	for i, idx := range reachable {
		if i == 1 {
			workerOf[idx] = 1
		}
	}
	cfg := steerTestConfig(t)
	cfg.Steer = &Steer{
		Hash:     h,
		Workers:  []SteerWorker{{ID: 0, Weight: 4}, {ID: 1, Weight: 1}},
		WorkerOf: workerOf,
	}
	instances, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{pool},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Instances = instances
	c := New(cfg, &recorder{}, quietLogger())
	for i := 0; i < 3; i++ {
		resp := c.Establish(upAllocRequest(uint64(0x9920+i), ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if got := cause(t, resp); got != ie.CauseRequestAccepted {
			t.Fatalf("session %d establishment cause %d", i, got)
		}
		owner, _ := steerTestOwnerTier(c, sessionOf(t, c, upFSEID(t, resp)))
		if space.Count(owner) == 0 {
			t.Errorf("session %d owner %d is outside pool %s", i, owner, pool)
		}
	}
	stats := steerTestState(t, c)
	if stats.Workers[0].Sessions != 2 || stats.Workers[1].Sessions != 1 {
		t.Errorf("worker sessions = %+v, want 2 on weight-4 worker and 1 on weight-1 worker", stats.Workers)
	}
}
