// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/binary"
	"fmt"
	"iter"
	"math"
	"net/netip"
	"slices"

	"github.com/krsna1729/upf/internal/routing"
	"github.com/wmnsk/go-pfcp/ie"
)

// Bound the list and the cross-product of UE prefixes, SDFs and QFIs in a
// normalized classifier, independent of the installed session population.
const (
	maxUEIPv6Prefixes = 8
	maxPackedPDRRules = 64
	ue6PrefixBytes    = 17
)

var normalizedUp = [...]Field{SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, SrcPort, DstPort, FlowKey}
var normalizedDown = [...]Field{SrcIPHi, SrcIPLo, DstIPHi, DstIPLo, SrcPort, DstPort, FlowKey, RouteDomain}

func normalizedFields(dl bool) []Field {
	if dl {
		return normalizedDown[:]
	}
	return normalizedUp[:]
}

func (p *pdrReq) parseUEAddress(i *ie.IE) error {
	f, err := i.UEIPAddress()
	if err != nil {
		return fmt.Errorf("UE IP address: %w", err)
	}
	chv4, chv6 := i.HasCHV4(), i.HasCHV6()
	if f.Flags&0x80 != 0 {
		return fmt.Errorf("%w: UE IP address IE sets the spare flag", errNotExpressible)
	}
	// TS 29.244 8.2.62: the address field and its CHOOSE bit are exclusive,
	// and IPv6D/IP6PL only qualify an IPv6 address or CHOOSE IPV6 request.
	if chv4 && f.Flags&0x02 != 0 {
		return fmt.Errorf("%w: CHV4 is set with the V4 bit", errNotExpressible)
	}
	if chv6 && f.Flags&0x01 != 0 {
		return fmt.Errorf("%w: CHV6 is set with the V6 bit", errNotExpressible)
	}
	if (i.HasIPv6D() || i.HasIP6PL()) && f.Flags&0x01 == 0 && !chv6 {
		return fmt.Errorf("%w: IPv6D or IP6PL is set without V6 or CHV6", errNotExpressible)
	}
	wantLen := 1
	if f.Flags&0x02 != 0 {
		wantLen += 4
	}
	if f.Flags&0x01 != 0 {
		wantLen += 16
	}
	if i.HasIPv6D() {
		wantLen++
	}
	if i.HasIP6PL() {
		wantLen++
	}
	if len(i.Payload) != wantLen {
		return fmt.Errorf("%w: UE IP address IE has %d trailing octets", errNotExpressible, len(i.Payload)-wantLen)
	}
	if p.hasUEIP && p.ueIPDst != i.HasSD() {
		return fmt.Errorf("%w: UE IP address IEs in one PDI name different packet sides", errNotExpressible)
	}
	p.ueIPDst, p.hasUEIP = i.HasSD(), true
	if chv4 {
		if len(f.IPv4Address) != 0 {
			return fmt.Errorf("%w: CHV4 is set with an IPv4 address", errNotExpressible)
		}
		if p.ueIP.IsValid() {
			return fmt.Errorf("%w: CHV4 is set with a provisioned IPv4 address", errNotExpressible)
		}
		p.chooseV4 = true
	}
	if chv6 {
		if len(f.IPv6Address) != 0 || len(p.ue6) != 0 {
			return fmt.Errorf("%w: CHV6 is set with a provisioned IPv6 prefix", errNotExpressible)
		}
		bits := 64
		if i.HasIPv6D() && i.HasIP6PL() {
			return fmt.Errorf("%w: inconsistent UE IPv6 prefix flags", errNotExpressible)
		}
		if i.HasIP6PL() {
			return fmt.Errorf("%w: CHV6 with IP6PL needs the IP6PL feature", errNotExpressible)
		}
		if i.HasIPv6D() {
			d := f.IPv6PrefixDelegationBits
			if d >= 64 {
				return fmt.Errorf("%w: invalid IPv6 delegation length %d", errNotExpressible, d)
			}
			bits = 64 - int(d)
		}
		if p.chooseV6 && p.chooseV6Bits != bits {
			return fmt.Errorf("%w: a PDI asks for two IPv6 prefix lengths", errNotExpressible)
		}
		p.chooseV6, p.chooseV6Bits = true, bits
	}
	if len(f.IPv4Address) != 0 {
		if p.chooseV4 {
			return fmt.Errorf("%w: CHV4 is set with an IPv4 address", errNotExpressible)
		}
		a, ok := netip.AddrFromSlice(f.IPv4Address)
		if !ok || !a.Is4() || a.IsUnspecified() {
			return fmt.Errorf("%w: invalid IPv4 UE address %s", errNotExpressible, f.IPv4Address)
		}
		if p.ueIP.IsValid() && p.ueIP != a {
			return fmt.Errorf("%w: a PDI names two IPv4 UE addresses", errNotExpressible)
		}
		p.ueIP = a
	}
	if len(f.IPv4Address) == 0 && len(f.IPv6Address) == 0 && !chv4 && !chv6 {
		return fmt.Errorf("%w: the UE IP address IE carries no address", errNotExpressible)
	}
	if len(f.IPv6Address) == 0 {
		if !chv6 && (i.HasIPv6D() || i.HasIP6PL()) {
			return fmt.Errorf("%w: inconsistent UE IPv6 prefix flags", errNotExpressible)
		}
		return nil
	}
	if p.chooseV6 {
		return fmt.Errorf("%w: CHV6 is set with a provisioned IPv6 prefix", errNotExpressible)
	}
	a, ok := netip.AddrFromSlice(f.IPv6Address)
	if !ok || !a.Is6() || a.Is4In6() || a.IsUnspecified() {
		return fmt.Errorf("%w: invalid IPv6 UE address %s", errNotExpressible, f.IPv6Address)
	}
	// TS 29.244 §8.2.62: IPv6D is the number of delegated bits relative
	// to /64, IP6PL is the length itself. Zero asks for a local choice;
	// this deployment does not configure such a policy.
	bits := 64
	switch {
	case i.HasIPv6D():
		if f.IPv6PrefixDelegationBits == 0 || f.IPv6PrefixDelegationBits >= 64 {
			return fmt.Errorf("%w: invalid or locally chosen IPv6 delegation length %d", errNotExpressible, f.IPv6PrefixDelegationBits)
		}
		bits -= int(f.IPv6PrefixDelegationBits)
	case i.HasIP6PL():
		if f.IPv6PrefixLength == 0 || f.IPv6PrefixLength > 128 {
			return fmt.Errorf("%w: invalid or locally chosen UE IPv6 prefix length %d", errNotExpressible, f.IPv6PrefixLength)
		}
		bits = int(f.IPv6PrefixLength)
	}
	if i.HasIPv6D() && i.HasIP6PL() {
		return fmt.Errorf("%w: inconsistent UE IPv6 prefix flags", errNotExpressible)
	}
	prefix := netip.PrefixFrom(a, bits).Masked()
	if !slices.Contains(p.ue6, prefix) {
		if len(p.ue6) == maxUEIPv6Prefixes {
			return fmt.Errorf("%w: a PDI can name at most %d IPv6 prefixes", errNotExpressible, maxUEIPv6Prefixes)
		}
		p.ue6 = append(p.ue6, prefix)
	}
	return nil
}

func (c *Compiler) ueInterface(instance string) (routing.Interface, error) {
	if c.cfg.Instances == nil {
		return routing.Interface{}, fmt.Errorf("%w: no network instance pool is configured for UE IP allocation", errNoResources)
	}
	ifc := c.cfg.Instances.Default()
	if instance != "" {
		found, ok := c.cfg.Instances.Lookup(instance)
		if !ok {
			return routing.Interface{}, fmt.Errorf("%w: the PDI names network instance %q, which is not configured", errNotExpressible, instance)
		}
		ifc = found
	}
	if len(ifc.Pool) == 0 {
		return routing.Interface{}, fmt.Errorf("%w: network instance %q has no UE address pool", errNoResources, ifc.Instance)
	}
	return ifc, nil
}

// ueAllocKey identifies an address or prefix assigned from an instance's pool.
// The owner is kept until the session releases it, so two sessions cannot be
// handed the same one; it is a flat comparable key for O(1) probes under mu.
type ueAllocKey struct {
	instance string
	family   uint8
	addr     [16]byte
	bits     uint8
}

func ue4Key(instance string, a netip.Addr) ueAllocKey {
	var k ueAllocKey
	k.instance, k.family, k.bits = instance, 4, 32
	a4 := a.Unmap().As4()
	copy(k.addr[:], a4[:])
	return k
}

func ue6Key(instance string, prefix netip.Prefix) ueAllocKey {
	var k ueAllocKey
	k.instance, k.family, k.bits = instance, 6, uint8(prefix.Bits())
	a16 := prefix.Addr().As16()
	copy(k.addr[:], a16[:])
	return k
}

// ue6TrieNode is one node of a per-instance binary trie of allocated IPv6
// prefixes. count is the number of allocations below the node, including one
// ending at it; owner is the local SEID when a prefix ends at the node, zero
// otherwise. Inserting and removing a /64 takes at most 64 steps and overlap
// checks take the same path, independent of the number of sessions.
type ue6TrieNode struct {
	child [2]*ue6TrieNode
	owner uint64
	count int
}

func ue6Bit(addr [16]byte, depth int) byte {
	return (addr[depth/8] >> (7 - uint(depth%8))) & 1
}

func (n *ue6TrieNode) insert(addr [16]byte, bits, depth int, owner uint64) {
	n.count++
	if depth == bits {
		n.owner = owner
		return
	}
	b := ue6Bit(addr, depth)
	if n.child[b] == nil {
		n.child[b] = &ue6TrieNode{}
	}
	n.child[b].insert(addr, bits, depth+1, owner)
}

func (n *ue6TrieNode) remove(addr [16]byte, bits, depth int) bool {
	if n == nil || n.count == 0 {
		return false
	}
	if depth == bits {
		if n.owner == 0 {
			return false
		}
		n.owner = 0
		n.count--
		return true
	}
	b := ue6Bit(addr, depth)
	if !n.child[b].remove(addr, bits, depth+1) {
		return false
	}
	if n.child[b].count == 0 {
		n.child[b] = nil
	}
	n.count--
	return true
}

// overlapBlockSize reports the number of candidate prefixes of length bits
// that share the first allocated prefix overlapping the candidate. An
// allocated ancestor of length d covers 2^(bits-d) candidates; an allocated
// descendant leaves the candidate itself covered.
func (n *ue6TrieNode) overlapBlockSize(addr [16]byte, bits int) (uint64, bool) {
	if n == nil || n.count == 0 {
		return 0, false
	}
	for depth := 0; ; depth++ {
		if n.owner != 0 {
			return uint64(1) << uint(bits-depth), true
		}
		if depth == bits {
			if n.count > 0 {
				return 1, true
			}
			return 0, false
		}
		n = n.child[ue6Bit(addr, depth)]
		if n == nil || n.count == 0 {
			return 0, false
		}
	}
}

func (c *Compiler) ue6Insert(key ueAllocKey, owner uint64) {
	root := c.ue6Trie[key.instance]
	if root == nil {
		if c.ue6Trie == nil {
			c.ue6Trie = make(map[string]*ue6TrieNode)
		}
		root = &ue6TrieNode{}
		c.ue6Trie[key.instance] = root
	}
	root.insert(key.addr, int(key.bits), 0, owner)
}

func (c *Compiler) ue6Remove(key ueAllocKey) {
	root := c.ue6Trie[key.instance]
	if root == nil {
		return
	}
	root.remove(key.addr, int(key.bits), 0)
	if root.count == 0 {
		delete(c.ue6Trie, key.instance)
		if len(c.ue6Trie) == 0 {
			c.ue6Trie = nil
		}
	}
}

func (c *Compiler) ueAllocFree(s *Session, key ueAllocKey) bool {
	if owner, used := c.ueAllocs[key]; used {
		return owner == s.LocalSEID
	}
	if key.family == 6 {
		if _, overlap := c.ue6Trie[key.instance].overlapBlockSize(key.addr, int(key.bits)); overlap {
			return false
		}
	}
	return true
}

func (c *Compiler) takeUEAlloc(s *Session, key ueAllocKey) {
	if c.ueAllocs == nil {
		c.ueAllocs = make(map[ueAllocKey]uint64)
	}
	if _, exists := c.ueAllocs[key]; !exists && key.family == 6 {
		c.ue6Insert(key, s.LocalSEID)
	}
	c.ueAllocs[key] = s.LocalSEID
	if !slices.Contains(s.rare().ueAllocs, key) {
		s.rareMut().ueAllocs = append(s.rareMut().ueAllocs, key)
	}
}

func (c *Compiler) releaseUEAlloc(s *Session, key ueAllocKey) {
	if c.ueAllocs[key] != s.LocalSEID {
		return
	}
	delete(c.ueAllocs, key)
	if key.family == 6 {
		c.ue6Remove(key)
	}
}

// allocatedInstance names the network instance a PDR names, resolving the
// default for one that names none. c.cfg.Instances is non-nil on allocation.
func (c *Compiler) allocatedInstance(p *pdr) string {
	if c.cfg.Instances == nil {
		return ""
	}
	if inst := c.ext(p).instance; inst != "" {
		return inst
	}
	return c.cfg.Instances.Default().Instance
}

// existingAllocatedUE4 is a UE address this session already holds for the
// interface: several PDRs that ask the UP function to choose one address name
// the same address (TS 29.244 5.21.3.1).
func (c *Compiler) existingAllocatedUE4(s *Session, ifc routing.Interface) (netip.Addr, bool) {
	if c.cfg.Instances == nil {
		return netip.Addr{}, false
	}
	for _, p := range pdrsInOrder(s) {
		if !c.ext(p).chooseUE4 || !p.ueIP().IsValid() || !p.ueIP().Is4() {
			continue
		}
		if c.allocatedInstance(p) == ifc.Instance {
			return p.ueIP().Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func (c *Compiler) existingAllocatedUE6(s *Session, ifc routing.Interface, bits int) (netip.Prefix, bool) {
	if c.cfg.Instances == nil {
		return netip.Prefix{}, false
	}
	for _, p := range pdrsInOrder(s) {
		if !c.ext(p).chooseUE6 || c.allocatedInstance(p) != ifc.Instance {
			continue
		}
		for prefix := range c.st.ue6Prefixes(p.ue6) {
			if prefix.Bits() == bits && prefix.Addr().Is6() {
				return prefix, true
			}
		}
	}
	return netip.Prefix{}, false
}

// restoredUE4For finds a checkpoint's recorded IPv4 allocation for instance.
func (c *Compiler) restoredUE4For(instance string) (ueAllocKey, netip.Addr, bool) {
	for _, key := range c.restoreUEAllocs {
		if key.family == 4 && key.instance == instance {
			a, _ := netip.AddrFromSlice(key.addr[:4])
			return key, a, true
		}
	}
	return ueAllocKey{}, netip.Addr{}, false
}

// restoredUE6For finds a checkpoint's recorded IPv6 allocation for instance
// and prefix length. The folded establishment names no address the SMF was
// given before the restart, so the checkpoint supplies it.
func (c *Compiler) restoredUE6For(instance string, bits int) (ueAllocKey, netip.Prefix, bool) {
	for _, key := range c.restoreUEAllocs {
		if key.family == 6 && key.instance == instance && int(key.bits) == bits {
			prefix := netip.PrefixFrom(netip.AddrFrom16(key.addr), bits).Masked()
			return key, prefix, true
		}
	}
	return ueAllocKey{}, netip.Prefix{}, false
}

func (c *Compiler) takeRestoredUEAlloc(s *Session, key ueAllocKey) error {
	if !c.ueAllocFree(s, key) {
		return fmt.Errorf("%w: checkpoint UE allocation conflicts with another session", errNoResources)
	}
	c.takeUEAlloc(s, key)
	return nil
}

// claimRestoredUEAllocs restores ownership of every allocation the checkpoint
// recorded for the session. A PDR with CHV4/CHV6 consumed its matching key
// during replay; an allocation a PDR still names explicitly after a
// modification was folded into the checkpoint did not, and is taken here so a
// later session cannot be assigned the same address.
func (c *Compiler) claimRestoredUEAllocs(seid uint64, keys []ueAllocKey) error {
	if len(keys) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[seid]
	if s == nil {
		return fmt.Errorf("%w: checkpoint session %d missing after replay", errNoResources, seid)
	}
	for _, key := range keys {
		if !c.ueAllocFree(s, key) {
			return fmt.Errorf("%w: checkpoint UE allocation conflicts with another session", errNoResources)
		}
		c.takeUEAlloc(s, key)
	}
	return nil
}

// allocateUE4 chooses the IPv4 address a CHV4 PDI asks this UPF to assign from
// the interface pool. The starting slot is derived from the local SEID and
// probes past any address already assigned; a retransmission returns the
// session's existing choice before probing, so it keeps the same address.
func (c *Compiler) allocateUE4(s *Session, instance string) (netip.Addr, error) {
	ifc, err := c.ueInterface(instance)
	if err != nil {
		return netip.Addr{}, err
	}
	if a, ok := c.existingAllocatedUE4(s, ifc); ok {
		key := ue4Key(ifc.Instance, a)
		if c.ueAllocFree(s, key) {
			c.takeUEAlloc(s, key)
		}
		c.adoptRestoredSteeringOwner(s, a)
		return a, nil
	}
	if key, a, ok := c.restoredUE4For(ifc.Instance); ok {
		if !ifc.Serves(a) {
			return netip.Addr{}, fmt.Errorf("%w: checkpoint UE IPv4 address %s is outside network instance %q", errNoResources, a, ifc.Instance)
		}
		if err := c.takeRestoredUEAlloc(s, key); err != nil {
			return netip.Addr{}, err
		}
		c.adoptRestoredSteeringOwner(s, a)
		return a, nil
	}
	if c.steerEnabled() {
		if a, ok := c.allocateSteerUE4(s, ifc); ok {
			return a, nil
		}
	}
	for _, pool := range ifc.Pool {
		if !pool.IsValid() || !pool.Addr().Is4() || pool.Addr().Is4In6() {
			continue
		}
		bits := pool.Bits()
		var size, first, usable uint64
		if bits == 0 {
			size = uint64(1) << 32
		} else {
			size = uint64(1) << (32 - bits)
		}
		if bits < 31 {
			first, usable = 1, size-2
		} else {
			first, usable = 0, size
		}
		if usable == 0 {
			continue
		}
		start := s.LocalSEID % usable
		limit := usable
		if n := uint64(len(c.ueAllocs)) + 1; n < limit {
			limit = n
		}
		base := pool.Masked().Addr().As4()
		baseValue := binary.BigEndian.Uint32(base[:])
		cur := start
		for attempt := uint64(0); attempt < limit; attempt++ {
			host := cur
			if first != 0 {
				host += first
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], baseValue+uint32(host))
			addr := netip.AddrFrom4(b)
			if pool.Contains(addr) {
				key := ue4Key(ifc.Instance, addr)
				if c.ueAllocFree(s, key) {
					c.takeUEAlloc(s, key)
					if c.steerEnabled() && !c.steerOwnerSet(s) {
						c.ensureSteeringOwner(s)
					}
					return addr, nil
				}
			}
			cur++
			if cur == usable {
				cur = 0
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: no IPv4 UE address is available in network instance %q", errNoResources, ifc.Instance)
}

// allocateUE6 chooses an IPv6 prefix of bits length (default /64) for a CHV6
// PDI from a pool no longer than bits. The local SEID picks the starting
// sub-prefix; an already assigned sub-prefix is skipped, and the session's
// own existing choice is reused on a retransmission or modification.
func (c *Compiler) allocateUE6(s *Session, instance string, bits int) (netip.Prefix, error) {
	if bits == 0 {
		bits = 64
	}
	if bits < 1 || bits > 64 {
		return netip.Prefix{}, fmt.Errorf("%w: UE IPv6 allocation of /%d is not supported", errNotExpressible, bits)
	}
	ifc, err := c.ueInterface(instance)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix, ok := c.existingAllocatedUE6(s, ifc, bits); ok {
		key := ue6Key(ifc.Instance, prefix)
		if c.ueAllocFree(s, key) {
			c.takeUEAlloc(s, key)
		}
		c.adoptRestoredPrefixOwner(s, prefix)
		return prefix, nil
	}
	if key, prefix, ok := c.restoredUE6For(ifc.Instance, bits); ok {
		allowed := false
		for _, pool := range ifc.Pool {
			if pool.Addr().Is6() && pool.Bits() <= bits && pool.Contains(prefix.Addr()) {
				allowed = true
				break
			}
		}
		if !allowed {
			return netip.Prefix{}, fmt.Errorf("%w: checkpoint UE IPv6 prefix %s is outside network instance %q", errNoResources, prefix, ifc.Instance)
		}
		if err := c.takeRestoredUEAlloc(s, key); err != nil {
			return netip.Prefix{}, err
		}
		c.adoptRestoredPrefixOwner(s, prefix)
		return prefix, nil
	}
	if c.steerEnabled() {
		if prefix, ok := c.allocateSteerUE6(s, ifc, bits); ok {
			return prefix, nil
		}
	}
	for _, pool := range ifc.Pool {
		if !pool.IsValid() || !pool.Addr().Is6() || pool.Addr().Is4In6() || pool.Bits() > bits {
			continue
		}
		spacing := bits - pool.Bits()
		bounded := spacing < 64
		var capacity uint64
		if bounded {
			capacity = uint64(1) << uint(spacing)
		}
		if bounded && capacity == 0 {
			continue
		}
		start := uint64(0)
		if bounded {
			start = s.LocalSEID % capacity
		}
		limit := uint64(len(c.ueAllocs)) + 1
		if bounded && limit > capacity {
			limit = capacity
		}
		base := pool.Masked().Addr().As16()
		baseHigh := binary.BigEndian.Uint64(base[:8])
		cur := start
		for attempt := uint64(0); attempt < limit; attempt++ {
			high := baseHigh
			if bits < 64 {
				high |= cur << uint(64-bits)
			} else {
				high |= cur
			}
			a := base
			binary.BigEndian.PutUint64(a[:8], high)
			prefix := netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()
			if pool.Contains(prefix.Addr()) && c.ueAllocFree(s, ue6Key(ifc.Instance, prefix)) {
				c.takeUEAlloc(s, ue6Key(ifc.Instance, prefix))
				if c.steerEnabled() && !c.steerOwnerSet(s) {
					c.ensureSteeringOwner(s)
				}
				return prefix, nil
			}
			block := uint64(1)
			if pool.Contains(prefix.Addr()) {
				if n, overlap := c.ue6Trie[ifc.Instance].overlapBlockSize(prefix.Addr().As16(), bits); overlap {
					block = n
				}
			}
			if bounded && block >= capacity {
				break
			}
			advance := block - cur%block
			if bounded {
				cur = (cur + advance) % capacity
			} else {
				cur += advance
			}
		}
	}
	return netip.Prefix{}, fmt.Errorf("%w: no IPv6 /%d UE prefix is available in network instance %q", errNoResources, bits, ifc.Instance)
}

// releaseUEAllocs returns every UE address or prefix this session holds to
// its interface pool. The caller holds c.mu.
func (c *Compiler) releaseUEAllocs(s *Session) {
	ext := s.ext
	if ext == nil {
		return
	}
	for _, key := range ext.ueAllocs {
		c.releaseUEAlloc(s, key)
	}
	ext.ueAllocs = nil
	if len(c.ueAllocs) == 0 {
		c.ueAllocs = nil
	}
}

// dropUEAllocsAfter reverts allocations a refused modification appended to s
// without touching the addresses the session already held. The caller holds
// c.mu.
func (c *Compiler) dropUEAllocsAfter(s *Session, n int) {
	ext := s.ext
	if ext == nil || len(ext.ueAllocs) <= n {
		return
	}
	for _, key := range ext.ueAllocs[n:] {
		c.releaseUEAlloc(s, key)
	}
	ext.ueAllocs = ext.ueAllocs[:n]
	if len(c.ueAllocs) == 0 {
		c.ueAllocs = nil
	}
}

// ueAllocStillUsed reports whether p's compiled selector names the address or
// prefix key owns. A PDR with no UE IP Address IE of its own inherits the
// session's selector (compile), so it still uses an allocation requested by
// another PDR of the same session.
func (c *Compiler) ueAllocStillUsed(key ueAllocKey, p *pdr) bool {
	switch key.family {
	case 4:
		a := p.ueIP()
		return a.IsValid() && a.Is4() && key == ue4Key(key.instance, a.Unmap())
	case 6:
		for prefix := range c.st.ue6Prefixes(p.ue6) {
			if prefix.Addr().Is6() && key == ue6Key(key.instance, prefix) {
				return true
			}
		}
	}
	return false
}

// rebuildUEAllocs reconciles the pool ownership after a modification landed:
// an address no PDR of the session names any more goes back to the pool. A
// PDR that inherits the session selector keeps the allocation it uses. The
// caller holds c.mu.
func (c *Compiler) rebuildUEAllocs(s *Session) {
	old := slices.Clone(s.rare().ueAllocs)
	c.releaseUEAllocs(s)
	if c.cfg.Instances == nil {
		return
	}
	for _, p := range s.PDRs().all() {
		instance := c.allocatedInstance(p)
		ext := c.ext(p)
		if ext.chooseUE4 && p.ueIP().IsValid() && p.ueIP().Is4() {
			c.takeUEAlloc(s, ue4Key(instance, p.ueIP().Unmap()))
		}
		if ext.chooseUE6 {
			for prefix := range c.st.ue6Prefixes(p.ue6) {
				if prefix.Addr().Is6() {
					c.takeUEAlloc(s, ue6Key(instance, prefix))
				}
			}
		}
		for _, key := range old {
			if c.ueAllocStillUsed(key, p) {
				c.takeUEAlloc(s, key)
			}
		}
	}
}

// IPv4-only sessions use no blob; list identity is independent of IE order.
func (st *store) ownUE6(s *Session, prefixes []netip.Prefix) uint32 {
	if len(prefixes) == 0 {
		return 0
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	var b [maxUEIPv6Prefixes * ue6PrefixBytes]byte
	for i, p := range prefixes {
		at := i * ue6PrefixBytes
		a := p.Addr().As16()
		copy(b[at:], a[:])
		b[at+16] = byte(p.Bits())
	}
	return st.ownBlob(s, b[:len(prefixes)*ue6PrefixBytes])
}

func (st *store) ue6Prefixes(h uint32) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		if h == 0 {
			return
		}
		for b := st.blobs.bytes(h); len(b) != 0; b = b[ue6PrefixBytes:] {
			if !yield(netip.PrefixFrom(netip.AddrFrom16([16]byte(b[:16])), int(b[16]))) {
				return
			}
		}
	}
}

func addrFamily(a netip.Addr) uint8 {
	if a.Is4() {
		return 4
	}
	if a.Is6() {
		return 6
	}
	return 0
}

func (p *pdr) packedRuleKeys(st *store, fields []Field) ([]RuleKey, error) {
	var addresses [1 + maxUEIPv6Prefixes]netip.Prefix
	n := 0
	if p.ue.IsValid() {
		addresses[n] = netip.PrefixFrom(p.ueIP(), 32)
		n++
	}
	for prefix := range st.ue6Prefixes(p.ue6) {
		addresses[n] = prefix
		n++
	}
	qfis := st.exts.get(p.ext).qfis
	nqfi, nsdf := max(len(qfis), 1), max(p.sdfs.len(), 1)
	combinations := nqfi * nsdf * max(n, 1)
	if combinations > maxPackedPDRRules {
		return nil, fmt.Errorf("%w: a PDR can expand to at most %d address, SDF and QFI combinations", errNotExpressible, maxPackedPDRRules)
	}
	keys := make([]RuleKey, 0, combinations)
	var seen map[string]struct{}
	if combinations > 1 {
		seen = make(map[string]struct{}, combinations)
	}
	ueCount := max(n, 1)
	// scale: at most maxPackedPDRRules combinations for this changed PDR.
	for j := range nsdf {
		var raw *sdfFilter
		if p.sdfs.len() != 0 {
			raw = st.sdfAt(&p.sdfs, j)
		}
		sd := p.oriented(raw)
		var sf, df netip.Prefix
		var sa, da bool
		if sd != nil {
			sf, df, sa, da = sd.src.prefix(), sd.dst.prefix(), sd.srcAssigned, sd.dstAssigned
			if sd.protoOK && sd.proto != 6 && sd.proto != 17 && hasPortMatch(sd) {
				return nil, fmt.Errorf("%w: SDF port matching requires TCP or UDP", errNotExpressible)
			}
		}
		family := max(addrFamily(sf.Addr()), addrFamily(df.Addr()))
		if sf.IsValid() && df.IsValid() && addrFamily(sf.Addr()) != addrFamily(df.Addr()) {
			return nil, fmt.Errorf("%w: an SDF filter mixes IPv4 and IPv6 addresses", errNotExpressible)
		}
		if sd != nil && sd.protoFamily != 0 {
			if family != 0 && sd.protoFamily != family {
				return nil, fmt.Errorf("%w: SDF protocol and address families disagree", errNotExpressible)
			}
			family = sd.protoFamily
		}
		for _, ue := range addresses[:ueCount] {
			ueFamily := addrFamily(ue.Addr())
			if ueFamily != 0 && family != 0 && ueFamily != family {
				continue // this alternative only applies to the other family
			}
			src, srcOK := p.packedAddress(ue, sf, sa, false)
			dst, dstOK := p.packedAddress(ue, df, da, true)
			if !srcOK || !dstOK {
				continue
			}
			v := ruleVariant{sdf: sd, family: max(ueFamily, family), src: src, dst: dst, hasQFI: len(qfis) != 0}
			for k := range nqfi {
				if v.hasQFI {
					v.qfi = qfis[k]
				}
				key, err := p.ruleKey(fields, v)
				if err != nil {
					return nil, err
				}
				if seen != nil {
					id := ruleID(key)
					if _, ok := seen[id]; ok {
						continue
					}
					seen[id] = struct{}{}
				}
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: the PDI and SDF do not select any UE address or prefix", errNotExpressible)
	}
	return keys, nil
}

func (p *pdr) packedAddress(ue, sdf netip.Prefix, assigned, dst bool) (netip.Prefix, bool) {
	ueSide := dst == p.ueIPIsDestination()
	if assigned {
		return ue, ue.IsValid() && (ueSide || p.srcIfc == ie.SrcInterfaceAccess)
	}
	if !sdf.IsValid() {
		if ueSide {
			return ue, ue.IsValid() || p.relay
		}
		return netip.Prefix{}, true
	}
	if !ueSide || !ue.IsValid() {
		return sdf, true
	}
	// Preserve existing IPv4 SDF-based selectors, including those that
	// deliberately name a network other than the UE. An Access destination
	// PDI has always been an explicit intersection. IPv6 subscriber prefixes
	// are also real constraints: an SDF can narrow, not widen them.
	if ue.Addr().Is4() && !(p.srcIfc == ie.SrcInterfaceAccess && dst) {
		return sdf, true
	}
	sdf = sdf.Masked()
	if ue.Bits() <= sdf.Bits() {
		return sdf, ue.Contains(sdf.Addr())
	}
	return ue, sdf.Contains(ue.Addr())
}

func hasPortMatch(sd *sdfFilter) bool {
	return (sd.sportOK && (sd.sportLo != 0 || sd.sportHi != math.MaxUint16)) ||
		(sd.dportOK && (sd.dportLo != 0 || sd.dportHi != math.MaxUint16))
}

// Each packed field is byte-for-byte what UpfPdrParse and both appliances
// emit: two address halves per side, two individually rangeable ports, and a
// composite discriminator. The family is masked out only on an F-TEID relay
// without a subscriber address or an address-constrained filter.
func (p *pdr) packField(f Field, v ruleVariant, sd *sdfFilter, value, mask []byte) {
	if f == FlowKey {
		if v.family != 0 {
			value[0], mask[0] = v.family, 0xff
		}
		if sd != nil {
			if sd.protoOK {
				value[1], mask[1] = sd.proto, 0xff
			}
			if hasPortMatch(sd) {
				value[2], mask[2] = 1, 0xff // ports unavailable on noninitial fragments
			}
		}
		if v.hasQFI {
			value[3], mask[3] = v.qfi, 0xff
		}
		binary.BigEndian.PutUint32(value[4:], p.fteidContext)
		binary.BigEndian.PutUint32(mask[4:], math.MaxUint32)
		return
	}
	prefix := v.src
	if f == DstIPHi || f == DstIPLo {
		prefix = v.dst
	}
	if !prefix.IsValid() {
		return
	}
	offset := 0
	if f == SrcIPLo || f == DstIPLo {
		offset = 8
	}
	bits := min(prefix.Bits()-offset*8, 64)
	if bits <= 0 {
		return
	}
	var addr [16]byte
	if a := prefix.Addr(); a.Is4() {
		v4 := a.As4()
		copy(addr[:], v4[:])
	} else {
		addr = a.As16()
	}
	for i, b := range addr[offset : offset+8] {
		width := min(max(bits-i*8, 0), 8)
		mask[i] = ^uint8(0xff >> width)
		value[i] = b & mask[i]
	}
}
