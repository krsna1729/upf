// SPDX-License-Identifier: BSD-3-Clause

package steer

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// msKey is the Microsoft RSS verification key, also DPDK's default.
var msKey = []byte{
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
	0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
	0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
}

// The expected hashes are rte_softrss's output (DPDK as vendored by
// ci/vendor-bess.sh) over the same input; the four "ms" ones are also the
// Microsoft RSS verification vectors, and the 36-byte one reads the key's
// last byte.
func TestToeplitzMatchesDPDK(t *testing.T) {
	v4 := func(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }
	v6 := func(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	for _, tc := range []struct {
		name  string
		input []byte
		want  uint32
	}{
		{"ms v4 src dst", cat(v4("66.9.149.187"), v4("161.142.100.80")), 0x323e8fc2},
		{"ms v4 src dst ports", cat(v4("66.9.149.187"), v4("161.142.100.80"), []byte{0x0a, 0xea, 0x06, 0xe6}), 0x51ccc178},
		{"ms v6 src dst", cat(v6("3ffe:2501:200:1fff::7"), v6("3ffe:2501:200:3::1")), 0x2cc18cd5},
		{"ms v6 src dst ports (36 bytes)", cat(v6("3ffe:2501:200:1fff::7"), v6("3ffe:2501:200:3::1"), []byte{0x0a, 0xea, 0x06, 0xe6}), 0x40207d3d},
		{"dst only", v4("10.45.0.2"), 0xa7e6845d},
		{"zero src then dst", cat(make([]byte, 4), v4("10.45.0.2")), 0xa944d077},
		{"v6 /64 prefix", v6("2001:db8:1:2::"), 0x9307acc0},
		{"zero src then v6 /64 prefix", cat(make([]byte, 16), v6("2001:db8:1:2::")), 0xf1fe60af},
	} {
		if got := toeplitzAt(msKey, 0, tc.input); got != tc.want {
			t.Errorf("%s: Toeplitz = %08x, want %08x", tc.name, got, tc.want)
		}
	}
}

// Where the destination sits in the NIC's hash input is configuration: the
// same address at another offset lands on another index.
func TestIndexFollowsTheConfiguredLayout(t *testing.T) {
	ue := netip.MustParseAddr("10.45.0.2")
	at0 := Hash{Key: msKey, V6PrefixBits: 64, IndexBits: 16}
	at4 := at0
	at4.V4Offset = 4
	if got, want := at0.Index(ue), uint32(0xa7e6845d&0xffff); got != want {
		t.Fatalf("offset 0: index %#x, want %#x", got, want)
	}
	if got, want := at4.Index(ue), uint32(0xa944d077&0xffff); got != want {
		t.Fatalf("offset 4: index %#x, want %#x", got, want)
	}
	narrow := at4
	narrow.IndexBits = 7
	if got, want := narrow.Index(ue), uint32(0xa944d077&0x7f); got != want {
		t.Fatalf("7 index bits: index %#x, want %#x", got, want)
	}
	// A UE's own interface identifier must not move its index.
	v6 := Hash{Key: msKey, V6Offset: 16, V6PrefixBits: 64, IndexBits: 9}
	a, b := netip.MustParseAddr("2001:db8:1:2::1"), netip.MustParseAddr("2001:db8:1:2:abcd:ef01:2345:6789")
	if v6.Index(a) != v6.Index(b) {
		t.Fatalf("two addresses of one /64 land on %d and %d", v6.Index(a), v6.Index(b))
	}
}

// The RSS input is destination-only: the destination at V6Offset and every
// other byte zero. For an IPv6 port configured with RTE_ETH_RSS_L3_DST_ONLY
// and L3_PREn, the NIC hash input is the address with bits past n zeroed, so
// Index must equal DPDK rte_softrss over that masked input. The expected
// values below are rte_softrss's output over the 32-byte input for
// 2001:db8:1234:5678:9abc:def0:1234:5678 at offset 16.
func TestIPv6PrefixHashMatchesMaskedSoftRSS(t *testing.T) {
	addr := netip.MustParseAddr("2001:db8:1234:5678:9abc:def0:1234:5678")
	for _, tc := range []struct {
		bits int
		want uint32
	}{
		{32, 0x74569022},
		{40, 0x9943389c},
		{48, 0xca12c404},
		{56, 0x154a9e65},
		{64, 0x48b8cf3f},
		{96, 0x0d1ad969},
		{128, 0x60dffab0},
	} {
		h := Hash{Key: msKey, V6Offset: 16, V6PrefixBits: tc.bits, IndexBits: 16}
		if err := h.Validate(); err != nil {
			t.Errorf("/%d: %v", tc.bits, err)
			continue
		}
		if got := h.Index(addr); got != tc.want&h.mask() {
			t.Errorf("/%d: Index = %08x, want DPDK softrss %08x", tc.bits, got, tc.want&h.mask())
		}
		// Bits after the prefix are not part of the masked input.
		if tc.bits < 128 {
			b := netip.PrefixFrom(addr, tc.bits).Masked().Addr().As16()
			b[15] ^= 0x01
			if h.Index(netip.AddrFrom16(b)) != h.Index(addr) {
				t.Errorf("/%d: suffix bits changed the index", tc.bits)
			}
		}
	}
}

// An allocation wholly inside the hashed prefix varies only bits past n:
// the port cannot distinguish its members, so the pool reaches one index.
func TestPoolAfterPrefixHashesToOneIndex(t *testing.T) {
	h := Hash{Key: msKey, V6Offset: 16, V6PrefixBits: 64, IndexBits: 8}
	pool := netip.MustParsePrefix("2001:db8:1234:5678::/64")
	s, err := NewSpace(h, pool, 96)
	if err != nil {
		t.Fatal(err)
	}
	if s.Rank() != 0 {
		t.Fatalf("rank %d, want 0", s.Rank())
	}
	base := h.Index(pool.Addr())
	if got, want := s.Count(base), uint64(1)<<32; got != want {
		t.Fatalf("count %d, want %d", got, want)
	}
	for i := uint32(0); i < 256; i++ {
		if i != base && s.Count(i) != 0 {
			t.Fatalf("unreachable index %d reports %d members", i, s.Count(i))
		}
	}
	first, ok := s.Nth(base, 0)
	second, ok2 := s.Nth(base, 7)
	if !ok || !ok2 || first == second || !pool.Contains(first.Addr()) || !pool.Contains(second.Addr()) {
		t.Fatalf("Nth(%d): %v %v, %v %v", base, first, ok, second, ok2)
	}
	if h.Index(first.Addr()) != base || h.Index(second.Addr()) != base {
		t.Fatalf("members %v %v do not hash to %d", first, second, base)
	}
}

// members lists every /length member of pool the allocator may hand out, by
// plain arithmetic, for the brute-force oracle.
func members(pool netip.Prefix, length int) []netip.Prefix {
	n := length - pool.Bits()
	var out []netip.Prefix
	for v := uint64(0); v < uint64(1)<<n; v++ {
		if pool.Addr().Is4() {
			if pool.Bits() < 31 && (v == 0 || v == uint64(1)<<n-1) {
				continue // network and broadcast
			}
			b := pool.Addr().As4()
			binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])+uint32(v))
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32))
			continue
		}
		b := pool.Addr().As16()
		high := binary.BigEndian.Uint64(b[:8]) | v<<(64-length)
		binary.BigEndian.PutUint64(b[:8], high)
		out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), length))
	}
	return out
}

// checkAgainstBruteForce hashes every member and holds Space to the result:
// the count per index, that the indexes the members span are 2^rank, and
// that Nth lists exactly the members of an index.
func checkAgainstBruteForce(t *testing.T, h Hash, pool netip.Prefix, length int) *Space {
	t.Helper()
	s, err := NewSpace(h, netip.MustParsePrefix(pool.String()), length)
	if err != nil {
		t.Fatal(err)
	}
	byIndex := map[uint32]map[netip.Prefix]bool{}
	for _, m := range members(pool, length) {
		i := h.Index(m.Addr())
		if byIndex[i] == nil {
			byIndex[i] = map[netip.Prefix]bool{}
		}
		byIndex[i][m] = true
	}
	spanned := 0
	for i := uint32(0); i < 1<<h.IndexBits; i++ {
		want := uint64(len(byIndex[i]))
		if got := s.Count(i); got != want {
			t.Fatalf("index %d: Count %d, brute force %d", i, got, want)
		}
		if _, ok := s.solve(i); ok {
			spanned++
		}
		seen := map[netip.Prefix]bool{}
		for k := uint64(0); k < s.Candidates(); k++ {
			m, ok := s.Nth(i, k)
			if !ok {
				continue
			}
			if !byIndex[i][m] {
				t.Fatalf("index %d: Nth(%d) = %s, not a member landing there", i, k, m)
			}
			if seen[m] {
				t.Fatalf("index %d: Nth(%d) repeats %s", i, k, m)
			}
			seen[m] = true
		}
		if len(seen) != len(byIndex[i]) {
			t.Fatalf("index %d: Nth lists %d members, brute force %d", i, len(seen), len(byIndex[i]))
		}
	}
	if spanned != 1<<s.Rank() {
		t.Fatalf("the members span %d indexes, want 2^rank = %d", spanned, 1<<s.Rank())
	}
	return s
}

func TestSpaceMatchesBruteForce(t *testing.T) {
	v4 := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, IndexBits: 8}
	t.Run("ipv4 /16, full rank", func(t *testing.T) {
		if s := checkAgainstBruteForce(t, v4, netip.MustParsePrefix("10.45.0.0/16"), 32); s.Rank() != 8 {
			t.Fatalf("rank %d, want 8", s.Rank())
		}
	})
	t.Run("ipv4 /24, at most one address per index", func(t *testing.T) {
		checkAgainstBruteForce(t, v4, netip.MustParsePrefix("10.45.7.0/24"), 32)
	})
	// A /31 or /32 has no network or broadcast address: the allocator hands
	// out both addresses of a /31 and the one of a /32.
	t.Run("ipv4 /31", func(t *testing.T) {
		checkAgainstBruteForce(t, v4, netip.MustParsePrefix("10.45.7.4/31"), 32)
	})
	t.Run("ipv4 /32", func(t *testing.T) {
		checkAgainstBruteForce(t, v4, netip.MustParsePrefix("10.45.7.9/32"), 32)
	})
	t.Run("ipv4 /28 cannot reach every index", func(t *testing.T) {
		s := checkAgainstBruteForce(t, v4, netip.MustParsePrefix("10.45.7.16/28"), 32)
		if s.Rank() > 4 {
			t.Fatalf("rank %d from 4 varying bits", s.Rank())
		}
	})
	v6 := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, IndexBits: 9}
	t.Run("ipv6 /48 of /64s, hashed to /64", func(t *testing.T) {
		if s := checkAgainstBruteForce(t, v6, netip.MustParsePrefix("2001:db8:7::/48"), 64); s.Rank() != 9 {
			t.Fatalf("rank %d, want 9", s.Rank())
		}
	})
	pre56 := v6
	pre56.V6PrefixBits = 56
	t.Run("ipv6 /48 of /64s, hashed to /56", func(t *testing.T) {
		s := checkAgainstBruteForce(t, pre56, netip.MustParsePrefix("2001:db8:7::/48"), 64)
		// The 8 unhashed bits multiply every index's share by 256.
		if s.Rank() > 8 || s.Candidates() < 256 {
			t.Fatalf("rank %d, candidates %d", s.Rank(), s.Candidates())
		}
	})
}

// A key whose windows are all equal makes every column of the pool the same:
// rank 1, so all but two indexes are unreachable and those two get the
// whole pool, which the counts show.
func TestLowRankPoolReportsItsShortfall(t *testing.T) {
	key := make([]byte, 40)
	for i := range key {
		key[i] = 0xff
	}
	h := Hash{Key: key, V4Offset: 0, V6PrefixBits: 64, IndexBits: 8}
	s := checkAgainstBruteForce(t, h, netip.MustParsePrefix("10.45.0.0/16"), 32)
	if s.Rank() != 1 {
		t.Fatalf("rank %d, want 1", s.Rank())
	}
	unreachable := uint32(0)
	for i := uint32(0); i < 256; i++ {
		if s.Count(i) == 0 {
			unreachable = i
			break
		}
	}
	if _, ok := s.Nth(unreachable, 0); ok {
		t.Fatalf("Nth found a member on unreachable index %d", unreachable)
	}
}

func TestRefusals(t *testing.T) {
	h := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, V6PrefixBits: 64, IndexBits: 9}
	for _, tc := range []struct {
		name   string
		h      Hash
		pool   string
		length int
		want   string
	}{
		{"prefix shorter than the hashed one", h, "2001:db8:7::/48", 56, "shorter than the /64"},
		{"ipv4 allocates /32", h, "10.45.0.0/16", 24, "IPv4 allocates /32"},
		{"key too short", Hash{Key: msKey[:20], V6Offset: 16, V6PrefixBits: 64, IndexBits: 9}, "10.45.0.0/16", 32, "too short"},
		{"index width", Hash{Key: msKey, V6PrefixBits: 64, IndexBits: 17}, "10.45.0.0/16", 32, "index bits"},
		{"prefix bits", Hash{Key: msKey, V6PrefixBits: 60, IndexBits: 9}, "10.45.0.0/16", 32, "prefix bits"},
	} {
		_, err := NewSpace(tc.h, netip.MustParsePrefix(tc.pool), tc.length)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestTEIDIndexFollowsOffsetAndNetworkOrder(t *testing.T) {
	h := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, TEIDOffset: 8, V6PrefixBits: 64, IndexBits: 16}
	const teid = uint32(0x01020304)
	want := toeplitzAt(msKey, 8, []byte{0x01, 0x02, 0x03, 0x04}) & 0xffff
	if got := h.TEIDIndex(teid); got != want {
		t.Fatalf("TEIDIndex = %#x, want %#x", got, want)
	}
	h.TEIDOffset = 0
	if got := h.TEIDIndex(teid); got == want {
		t.Fatalf("moving the TEID field did not change the index: %#x", got)
	}
}
