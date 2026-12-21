// SPDX-License-Identifier: BSD-3-Clause

// Package steer predicts which RSS redirection-table (RETA) index a NIC
// gives a UE address, and finds the pool addresses that land on a chosen
// index. A session whose downlink lands on its owner's index reaches the
// owner's worker with no flow rule and no software handoff.
//
// The NIC computes a Toeplitz hash over its hash input and takes the
// hash's low IndexBits as the RETA index. The Toeplitz hash is linear over
// GF(2): hash(a xor b) = hash(a) xor hash(b), and a zero input bit adds
// nothing. Inside a pool only the host bits vary, so a pool address's
// index is the base address's index xor a linear map of its host bits.
// Space solves that map once per pool: its rank says how many indexes the
// pool can reach at all, and every reachable index gets the same number of
// addresses. Nothing is stored per address.
package steer

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
)

// Hash is one port's RSS configuration as far as a destination address
// decides it: the Toeplitz key, where the destination sits in the hash
// input, and the RETA width. Where the destination sits is the NIC's
// choice (for example after a zeroed source field), so it is
// configuration, checked against the NIC, never assumed.
type Hash struct {
	Key []byte
	// V4Offset and V6Offset are the destination field's byte offset in
	// the hash input for IPv4 and IPv6.
	V4Offset, V6Offset int
	// TEIDOffset is where the 4-byte GTP-U TEID sits in the N3 hash input.
	// The TEID bytes are hashed in network order.
	TEIDOffset int
	// V6PrefixBits is how much of an IPv6 destination the port hashes
	// (DPDK RTE_ETH_RSS_L3_PRE32..PRE96, or 128 for the whole address).
	// Index masks the address to this prefix before hashing, matching a
	// destination-only L3_PREn hash input. A UE picks its own interface
	// identifier inside its prefix, so a port that hashes past the delegated
	// prefix spreads one session over several indexes.
	V6PrefixBits int
	// IndexBits is log2 of the RETA size: the index is the hash's low
	// IndexBits bits.
	IndexBits int
}

// Validate refuses a configuration whose hash input does not fit the key or
// whose widths no NIC uses.
func (h Hash) Validate() error {
	if h.IndexBits < 1 || h.IndexBits > 16 {
		return fmt.Errorf("index bits %d: want 1..16 (a RETA of 2..65536 entries)", h.IndexBits)
	}
	switch h.V6PrefixBits {
	case 32, 40, 48, 56, 64, 96, 128:
	default:
		return fmt.Errorf("IPv6 prefix bits %d: want 32, 40, 48, 56, 64, 96 or 128", h.V6PrefixBits)
	}
	if h.V4Offset < 0 || h.V6Offset < 0 || h.TEIDOffset < 0 {
		return fmt.Errorf("negative field offset")
	}
	// The hash of input bit i reads key bits i..i+31.
	if need := max(h.V4Offset+4, h.V6Offset+16, h.TEIDOffset+4) + 4; len(h.Key) < need {
		return fmt.Errorf("a %d-byte key is too short for the configured offsets: need %d bytes", len(h.Key), need)
	}
	return nil
}

// toeplitzAt is the RSS hash, under key, of an input that is zero except for
// f at byte offset off: bit for bit what DPDK's rte_softrss computes over the
// same bytes. The key must be at least off+len(f)+4 bytes.
func toeplitzAt(key []byte, off int, f []byte) uint32 {
	var hash uint32
	for i, b := range f {
		for bit := 0; bit < 8; bit++ {
			if b&(0x80>>bit) != 0 {
				hash ^= window(key, 8*(off+i)+bit)
			}
		}
	}
	return hash
}

// window is key bits pos..pos+31, the hash contribution of input bit pos.
func window(key []byte, pos int) uint32 {
	byteAt, shift := pos/8, uint(pos%8)
	w := uint64(binary.BigEndian.Uint32(key[byteAt:])) << 8
	if byteAt+4 < len(key) {
		w |= uint64(key[byteAt+4])
	}
	return uint32(w >> (8 - shift))
}

func (h Hash) mask() uint32 { return uint32(1)<<h.IndexBits - 1 }

// field returns the destination's offset and its hashed bytes: an IPv6
// address cut to V6PrefixBits.
func (h Hash) field(a netip.Addr) (int, []byte) {
	if a.Is4() {
		b := a.As4()
		return h.V4Offset, b[:]
	}
	b := netip.PrefixFrom(a, h.V6PrefixBits).Masked().Addr().As16()
	return h.V6Offset, b[:]
}

// Index is the RETA index the port gives destination a.
func (h Hash) Index(a netip.Addr) uint32 {
	off, f := h.field(a.Unmap())
	return toeplitzAt(h.Key, off, f) & h.mask()
}

// TEIDIndex is the RETA index an N3 port gives the 4-byte GTP-U TEID.
func (h Hash) TEIDIndex(teid uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], teid)
	return toeplitzAt(h.Key, h.TEIDOffset, b[:]) & h.mask()
}

// Space is the set of addresses (IPv4) or prefixes (IPv6) of one length in
// one pool, mapped onto RETA indexes.
type Space struct {
	hash  Hash
	pool  netip.Prefix
	bits  int    // the length allocated: 32 for IPv4, the prefix length for IPv6
	n     int    // varying bits: pool.Bits() .. bits-1
	base  uint32 // the pool base's index
	rank  int
	pivot [16]struct {
		vec   uint32 // reduced column combination, leading bit = slot
		combo uint64 // which varying bits sum to vec
	}
	kernel []uint64 // varying-bit combinations that do not move the index
	// excluded are the IPv4 network and broadcast addresses, never handed out.
	excluded []uint64
}

// NewSpace maps the /length members of pool (length 32 for an IPv4 pool)
// onto the port's RETA indexes. An IPv6 allocation shorter than the port's
// V6PrefixBits is refused: the UE chooses the bits between, so its packets
// would hash to several indexes.
func NewSpace(h Hash, pool netip.Prefix, length int) (*Space, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	pool = pool.Masked()
	if !pool.IsValid() {
		return nil, fmt.Errorf("invalid pool")
	}
	width := pool.Addr().BitLen()
	if pool.Addr().Is4() && length != 32 {
		return nil, fmt.Errorf("pool %s: IPv4 allocates /32", pool)
	}
	if length < pool.Bits() || length > width || length-pool.Bits() > 64 {
		return nil, fmt.Errorf("pool %s: cannot allocate /%d", pool, length)
	}
	if pool.Addr().Is6() && length < h.V6PrefixBits {
		return nil, fmt.Errorf("pool %s: a /%d is shorter than the /%d the port hashes; the UE's own bits would spread it over several indexes",
			pool, length, h.V6PrefixBits)
	}
	s := &Space{hash: h, pool: pool, bits: length, n: length - pool.Bits(), base: h.Index(pool.Addr())}
	off, _ := h.field(pool.Addr())
	for j := 0; j < s.n; j++ {
		var col uint32
		// Bits past the hashed prefix are not in the hash input.
		if pos := pool.Bits() + j; pool.Addr().Is4() || pos < h.V6PrefixBits {
			col = window(h.Key, 8*off+pos) & h.mask()
		}
		vec, combo := col, uint64(1)<<j
		for vec != 0 {
			lead := bits.Len32(vec) - 1
			p := &s.pivot[lead]
			if p.vec == 0 {
				p.vec, p.combo = vec, combo
				s.rank++
				break
			}
			vec ^= p.vec
			combo ^= p.combo
		}
		if vec == 0 {
			s.kernel = append(s.kernel, combo)
		}
	}
	if pool.Addr().Is4() && s.n >= 2 {
		s.excluded = []uint64{0, uint64(1)<<s.n - 1}
	}
	return s, nil
}

// Rank is the dimension of the indexes the pool's members span: they land on
// 2^Rank of the 2^IndexBits indexes. Excluding the IPv4 network and broadcast
// addresses can leave one of those with no allocatable member (Count).
func (s *Space) Rank() int { return s.rank }

// solve returns a varying-bit combination landing on index i.
func (s *Space) solve(i uint32) (uint64, bool) {
	t := (i ^ s.base) & s.hash.mask()
	var combo uint64
	for t != 0 {
		p := s.pivot[bits.Len32(t)-1]
		if p.vec == 0 {
			return 0, false
		}
		t ^= p.vec
		combo ^= p.combo
	}
	return combo, true
}

// Count is the number of allocatable members of the pool that land on index
// i, saturating at math.MaxUint64. Every index the members span has the same
// count, less the IPv4 network and broadcast addresses that land on it.
func (s *Space) Count(i uint32) uint64 {
	if _, ok := s.solve(i); !ok {
		return 0
	}
	free := len(s.kernel)
	if free >= 64 {
		return math.MaxUint64
	}
	c := uint64(1) << free
	for _, v := range s.excluded {
		if s.indexOf(v) == i&s.hash.mask() {
			c--
		}
	}
	return c
}

// Candidates is the number of distinct k Nth accepts for an index,
// saturating at math.MaxUint64.
func (s *Space) Candidates() uint64 {
	if len(s.kernel) >= 64 {
		return math.MaxUint64
	}
	return uint64(1) << len(s.kernel)
}

// Nth is the k-th member of the pool that lands on index i, for k below
// Candidates(); distinct k give distinct members. ok is false when no member
// lands on i or the member is the IPv4 network or broadcast address. The
// allocator walks k from a session's starting point, as it walks the pool
// today, to give the session an address on its owner's index.
func (s *Space) Nth(i uint32, k uint64) (netip.Prefix, bool) {
	v, ok := s.solve(i)
	if !ok {
		return netip.Prefix{}, false
	}
	for b := 0; k != 0 && b < len(s.kernel); b++ {
		if k&1 != 0 {
			v ^= s.kernel[b]
		}
		k >>= 1
	}
	for _, e := range s.excluded {
		if v == e {
			return netip.Prefix{}, false
		}
	}
	return s.member(v), true
}

// indexOf is the index of the member with varying bits v.
func (s *Space) indexOf(v uint64) uint32 {
	return s.hash.Index(s.member(v).Addr())
}

// member places varying bit j at address bit pool.Bits()+j (MSB first).
func (s *Space) member(v uint64) netip.Prefix {
	a := s.pool.Addr().AsSlice()
	for j := 0; v != 0; j++ {
		if v&1 != 0 {
			pos := s.pool.Bits() + j
			a[pos/8] |= 0x80 >> (pos % 8)
		}
		v >>= 1
	}
	addr, _ := netip.AddrFromSlice(a)
	return netip.PrefixFrom(addr, s.bits)
}
