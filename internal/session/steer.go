// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"fmt"
	"net/netip"

	"github.com/krsna1729/upf/internal/routing"
	"github.com/krsna1729/upf/internal/steer"
)

// Steer is the deployment's steering configuration: the per-port RSS hash
// that decides which RETA index an identifier maps to. The same hash serves
// N6 destination RSS and the N3 TEID RSS; upfd chooses the F-TEIDs and UE
// addresses it allocates so their hashes reach the chosen index.
//
// Workers and WorkerOf optionally name the deployment's RETA-to-worker
// layout. WorkerOf has one entry per RETA index and names a slot in Workers;
// each worker has a positive capacity weight. Without the layout, placement
// balances RETA indexes only.
type Steer struct {
	Hash     steer.Hash
	Workers  []SteerWorker
	WorkerOf []uint16
}

// SteerWorker is one packet worker in a steering layout. Weight is its share
// of sessions relative to the other workers.
type SteerWorker struct {
	ID     uint32
	Weight uint32
}

// validate checks the hash and, when present, the RETA-to-worker layout.
func (s *Steer) validate() error {
	if s == nil {
		return nil
	}
	if err := s.Hash.Validate(); err != nil {
		return err
	}
	if _, err := steer.NewTEIDCodec(s.Hash); err != nil {
		return err
	}
	if len(s.WorkerOf) == 0 && len(s.Workers) == 0 {
		return nil
	}
	if len(s.Workers) == 0 {
		return fmt.Errorf("steer: worker layout has indexes but no workers")
	}
	n := 1 << uint(s.Hash.IndexBits)
	if len(s.WorkerOf) != n {
		return fmt.Errorf("steer: worker layout has %d entries for %d RETA indexes; want one per index", len(s.WorkerOf), n)
	}
	ids := make(map[uint32]bool, len(s.Workers))
	used := make([]bool, len(s.Workers))
	for _, w := range s.Workers {
		if w.Weight == 0 {
			return fmt.Errorf("steer: worker %d has weight 0; weights must be positive", w.ID)
		}
		if ids[w.ID] {
			return fmt.Errorf("steer: worker %d is named twice", w.ID)
		}
		ids[w.ID] = true
	}
	for idx, slot := range s.WorkerOf {
		if int(slot) >= len(s.Workers) {
			return fmt.Errorf("steer: RETA index %d names worker slot %d of %d", idx, slot, len(s.Workers))
		}
		used[slot] = true
	}
	for slot, ok := range used {
		if !ok {
			return fmt.Errorf("steer: worker %d has no RETA index", s.Workers[slot].ID)
		}
	}
	return nil
}

// Steering tiers, as reported per session:
//
//   - Tier 1: an upfd-allocated identifier (chosen to hash to the owner) or
//     a CP identifier whose hash agrees with the owner steers the session
//     without a per-session rule.
//   - Tier 2: the owner needs an exact per-session rule (neither identifier is
//     ours, or the identifiers disagree).
//   - Tier 3: no identifier this session carries can be steered.
const (
	steerTierDirect  uint8 = 1
	steerTierRule    uint8 = 2
	steerTierMissing uint8 = 3
)

// The packed steering state in Compiler.steerSlots. The owner fits 16 bits
// because index-bits is at most 16; owner+1 makes 0 mean no owner yet.
const (
	steerOwnerMask        uint32 = (1 << 17) - 1
	steerTierShift               = 17
	steerTierField        uint32 = 3 << steerTierShift
	steerCountedTierShift        = 19
	steerCountedTierMask  uint32 = 3 << steerCountedTierShift
	steerOwnerCountedBit  uint32 = 1 << 21
)

func steerHasOwner(state uint32) bool { return state&steerOwnerMask != 0 }

func steerOwnerIndex(state uint32) uint32 { return (state & steerOwnerMask) - 1 }

// ensureSteerSlot returns s's slot, growing the packed state array for it.
// The caller holds c.mu and steering is enabled.
func (c *Compiler) ensureSteerSlot(s *Session) uint32 {
	slot := c.slotOf(s)
	if int(slot) >= len(c.steerSlots) {
		c.steerSlots = append(c.steerSlots, make([]uint32, int(slot)+1-len(c.steerSlots))...)
	}
	return slot
}

func (c *Compiler) steerStateOf(s *Session) uint32 {
	if s == nil || s.slot == 0 || int(s.slot) >= len(c.steerSlots) {
		return 0
	}
	return c.steerSlots[s.slot]
}

func (c *Compiler) steerOwnerSet(s *Session) bool {
	return steerHasOwner(c.steerStateOf(s))
}

func (c *Compiler) steerOwner(s *Session) uint32 {
	state := c.steerStateOf(s)
	if !steerHasOwner(state) {
		return 0
	}
	return steerOwnerIndex(state)
}

func (c *Compiler) steerTier(s *Session) uint8 {
	return uint8((c.steerStateOf(s) >> steerTierShift) & 3)
}

// restoreSteerState puts back the steering state a modification snapshot
// captured. Only the tier changes during a modification; the owner is fixed
// at establishment.
func (c *Compiler) restoreSteerState(s *Session, state uint32) {
	if !c.steerEnabled() || s.slot == 0 || int(s.slot) >= len(c.steerSlots) {
		return
	}
	c.steerSlots[s.slot] = state
}

type steerSpaceKey struct {
	instance string
	pool     netip.Prefix
	length   int
}

type steerPoolsKey struct {
	instance string
	ipv6     bool
	length   int
}

type steerPoolSpace struct {
	pool  netip.Prefix
	space *steer.Space
}

// steerPoolSet is the mapped pools one allocation can draw from, and the
// indexes at least one of them reaches. Both are built once per instance and
// allocation shape; an allocation then chooses among eligible indexes without
// recomputing pool reachability.
type steerPoolSet struct {
	spaces   []steerPoolSpace
	eligible []uint32
}

func (c *Compiler) steerEnabled() bool {
	return c != nil && c.cfg.Steer != nil && len(c.steerCounts) != 0
}

// steerSpace returns the cached GF(2) map for one pool and allocation length.
// The caller holds c.mu. A pool that cannot be mapped (too wide or shorter
// than the port's IPv6 prefix hash) returns nil; allocation then falls back to
// the unsteered walk and the session is classified Tier 2 if it cannot match.
func (c *Compiler) steerSpace(instance string, pool netip.Prefix, length int) *steer.Space {
	key := steerSpaceKey{instance: instance, pool: pool.Masked(), length: length}
	if c.steerSpaces == nil {
		c.steerSpaces = map[steerSpaceKey]*steer.Space{}
	}
	if s, ok := c.steerSpaces[key]; ok {
		return s
	}
	s, err := steer.NewSpace(c.cfg.Steer.Hash, pool, length)
	if err != nil {
		return nil
	}
	c.steerSpaces[key] = s
	return s
}

func (c *Compiler) steerSpacesFor(ifc routing.Interface, ipv6 bool, length int) *steerPoolSet {
	key := steerPoolsKey{instance: ifc.Instance, ipv6: ipv6, length: length}
	if c.steerPoolSets == nil {
		c.steerPoolSets = map[steerPoolsKey]*steerPoolSet{}
	}
	if out, ok := c.steerPoolSets[key]; ok {
		return out
	}
	out := &steerPoolSet{spaces: make([]steerPoolSpace, 0, len(ifc.Pool))}
	for _, pool := range ifc.Pool {
		if !pool.IsValid() || pool.Addr().Is4In6() {
			continue
		}
		if ipv6 != pool.Addr().Is6() {
			continue
		}
		space := c.steerSpace(ifc.Instance, pool, length)
		if space == nil {
			continue
		}
		out.spaces = append(out.spaces, steerPoolSpace{pool: pool.Masked(), space: space})
	}
	// scale: 2^IndexBits <= 65536 once per (instance, family, length).
	for idx := uint32(0); idx < uint32(len(c.steerCounts)); idx++ {
		for _, sp := range out.spaces {
			if sp.space.Count(idx) != 0 {
				out.eligible = append(out.eligible, idx)
				break
			}
		}
	}
	c.steerPoolSets[key] = out
	return out
}

// pickOwnerIndex chooses the least-loaded owner RETA index from the min-heap
// in O(1); the heap is restored in O(log 2^IndexBits) when a count changes.
// The caller holds c.mu.
func (c *Compiler) pickOwnerIndex() uint32 {
	return c.pickOwnerIndexEligible(nil)
}

func (c *Compiler) steerHasWorkerLayout() bool {
	return c.cfg.Steer != nil && len(c.cfg.Steer.WorkerOf) != 0
}

// steerIndexIsGlobalRoot reports whether idx is the least-loaded index of the
// least-loaded worker, the first owner weighted placement could choose.
func (c *Compiler) steerIndexIsGlobalRoot(idx uint32) bool {
	w := uint32(c.cfg.Steer.WorkerOf[idx])
	return w == c.steerWorkerHeap[0] && idx == c.steerWorkerIndexes[w][0]
}

func (c *Compiler) pickOwnerIndexEligible(eligible []uint32) uint32 {
	n := len(c.steerCounts)
	if n == 0 {
		return 0
	}
	if c.steerHasWorkerLayout() {
		if eligible == nil || len(eligible) == n {
			w := c.steerWorkerHeap[0]
			return c.steerWorkerIndexes[w][0]
		}
		if len(eligible) == 0 {
			return 0
		}
		best := eligible[0]
		if c.steerIndexIsGlobalRoot(best) {
			return best
		}
		for _, idx := range eligible[1:] {
			if c.steerIndexBetter(idx, best) {
				best = idx
				if c.steerIndexIsGlobalRoot(best) {
					break
				}
			}
		}
		return best
	}
	if eligible == nil {
		return c.steerHeap[0]
	}
	if len(eligible) == 0 {
		return 0
	}
	if len(eligible) == n {
		return c.steerHeap[0]
	}
	globalMin := c.steerCounts[c.steerHeap[0]]
	best := eligible[0]
	bestCount := c.steerCounts[best]
	if bestCount == globalMin {
		return best
	}
	for _, idx := range eligible[1:] {
		if count := c.steerCounts[idx]; count < bestCount {
			best, bestCount = idx, count
			if bestCount == globalMin {
				break
			}
		}
	}
	return best
}

// steerCountAdd changes one index's session count and restores the heap.
func (c *Compiler) steerCountAdd(idx uint32, delta int64) {
	if int(idx) >= len(c.steerCounts) {
		return
	}
	n := int64(c.steerCounts[idx]) + delta
	if n < 0 {
		return
	}
	c.steerCounts[idx] = uint32(n)
	if c.steerHasWorkerLayout() {
		w := int(c.cfg.Steer.WorkerOf[idx])
		pos := c.steerWorkerIndexPos[idx]
		// A count only moves one way for one update; both directions are cheap.
		c.steerWorkerIndexUp(w, pos)
		c.steerWorkerIndexDown(w, c.steerWorkerIndexPos[idx])
		c.steerWorkerCounts[w] = uint32(int64(c.steerWorkerCounts[w]) + delta)
		wp := c.steerWorkerHeapPos[w]
		c.steerWorkerHeapUp(wp)
		c.steerWorkerHeapDown(c.steerWorkerHeapPos[w])
		return
	}
	if len(c.steerHeap) == 0 {
		return
	}
	pos := c.steerPos[idx]
	// A count only moves one way for one update; both directions are cheap.
	c.steerHeapUp(pos)
	c.steerHeapDown(c.steerPos[idx])
}

// steerIndexBetter orders two owner candidates by weighted worker load, then
// worker ID, the index's own count and index order. The caller holds c.mu.
func (c *Compiler) steerIndexBetter(a, b uint32) bool {
	wa, wb := c.cfg.Steer.WorkerOf[a], c.cfg.Steer.WorkerOf[b]
	ca, cb := uint64(c.steerWorkerCounts[wa]), uint64(c.steerWorkerCounts[wb])
	waWeight := uint64(c.cfg.Steer.Workers[wa].Weight)
	wbWeight := uint64(c.cfg.Steer.Workers[wb].Weight)
	lhs, rhs := ca*wbWeight, cb*waWeight
	if lhs != rhs {
		return lhs < rhs
	}
	ida, idb := c.cfg.Steer.Workers[wa].ID, c.cfg.Steer.Workers[wb].ID
	if ida != idb {
		return ida < idb
	}
	if c.steerCounts[a] != c.steerCounts[b] {
		return c.steerCounts[a] < c.steerCounts[b]
	}
	return a < b
}

func (c *Compiler) steerLess(a, b int) bool {
	ia, ib := c.steerHeap[a], c.steerHeap[b]
	if c.steerCounts[ia] != c.steerCounts[ib] {
		return c.steerCounts[ia] < c.steerCounts[ib]
	}
	return ia < ib
}

func (c *Compiler) steerSwap(a, b int) {
	c.steerHeap[a], c.steerHeap[b] = c.steerHeap[b], c.steerHeap[a]
	c.steerPos[c.steerHeap[a]] = a
	c.steerPos[c.steerHeap[b]] = b
}

func (c *Compiler) steerHeapUp(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !c.steerLess(i, p) {
			break
		}
		c.steerSwap(i, p)
		i = p
	}
}

func (c *Compiler) steerHeapDown(i int) {
	n := len(c.steerHeap)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		child := l
		if r := l + 1; r < n && c.steerLess(r, l) {
			child = r
		}
		if !c.steerLess(child, i) {
			return
		}
		c.steerSwap(i, child)
		i = child
	}
}

func (c *Compiler) steerWorkerIndexLess(w, a, b int) bool {
	ia, ib := c.steerWorkerIndexes[w][a], c.steerWorkerIndexes[w][b]
	if c.steerCounts[ia] != c.steerCounts[ib] {
		return c.steerCounts[ia] < c.steerCounts[ib]
	}
	return ia < ib
}

func (c *Compiler) steerWorkerIndexSwap(w, a, b int) {
	h := c.steerWorkerIndexes[w]
	h[a], h[b] = h[b], h[a]
	c.steerWorkerIndexPos[h[a]] = a
	c.steerWorkerIndexPos[h[b]] = b
}

func (c *Compiler) steerWorkerIndexUp(w, i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !c.steerWorkerIndexLess(w, i, p) {
			break
		}
		c.steerWorkerIndexSwap(w, i, p)
		i = p
	}
}

func (c *Compiler) steerWorkerIndexDown(w, i int) {
	n := len(c.steerWorkerIndexes[w])
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		child := l
		if r := l + 1; r < n && c.steerWorkerIndexLess(w, r, l) {
			child = r
		}
		if !c.steerWorkerIndexLess(w, child, i) {
			return
		}
		c.steerWorkerIndexSwap(w, i, child)
		i = child
	}
}

func (c *Compiler) steerWorkerLess(a, b int) bool {
	wa, wb := c.steerWorkerHeap[a], c.steerWorkerHeap[b]
	ca, cb := uint64(c.steerWorkerCounts[wa]), uint64(c.steerWorkerCounts[wb])
	waWeight := uint64(c.cfg.Steer.Workers[wa].Weight)
	wbWeight := uint64(c.cfg.Steer.Workers[wb].Weight)
	lhs, rhs := ca*wbWeight, cb*waWeight
	if lhs != rhs {
		return lhs < rhs
	}
	ida, idb := c.cfg.Steer.Workers[wa].ID, c.cfg.Steer.Workers[wb].ID
	if ida != idb {
		return ida < idb
	}
	return wa < wb
}

func (c *Compiler) steerWorkerHeapSwap(a, b int) {
	c.steerWorkerHeap[a], c.steerWorkerHeap[b] = c.steerWorkerHeap[b], c.steerWorkerHeap[a]
	c.steerWorkerHeapPos[c.steerWorkerHeap[a]] = a
	c.steerWorkerHeapPos[c.steerWorkerHeap[b]] = b
}

func (c *Compiler) steerWorkerHeapUp(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !c.steerWorkerLess(i, p) {
			break
		}
		c.steerWorkerHeapSwap(i, p)
		i = p
	}
}

func (c *Compiler) steerWorkerHeapDown(i int) {
	n := len(c.steerWorkerHeap)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		child := l
		if r := l + 1; r < n && c.steerWorkerLess(r, l) {
			child = r
		}
		if !c.steerWorkerLess(child, i) {
			return
		}
		c.steerWorkerHeapSwap(i, child)
		i = child
	}
}

func (c *Compiler) setSteeringOwner(s *Session, owner uint32, tier uint8) {
	if !c.steerEnabled() {
		return
	}
	slot := c.ensureSteerSlot(s)
	state := c.steerSlots[slot]
	if steerHasOwner(state) {
		return
	}
	state = (state &^ steerTierField) | ((owner + 1) & steerOwnerMask) | uint32(tier&3)<<steerTierShift
	if int(owner) < len(c.steerCounts) {
		// Count ownership as soon as it is chosen, before the dataplane
		// transaction, so concurrent establishments see the in-flight
		// placement. A refused or abandoned establishment gives it back
		// in uncountSteering; the tier count waits for publication.
		state |= steerOwnerCountedBit
		c.steerCountAdd(owner, 1)
	}
	c.steerSlots[slot] = state
}

func (c *Compiler) ensureSteeringOwner(s *Session) uint32 {
	if c.steerOwnerSet(s) {
		return c.steerOwner(s)
	}
	owner := c.pickOwnerIndex()
	c.setSteeringOwner(s, owner, steerTierMissing)
	return owner
}

func (c *Compiler) setSteeringTier(s *Session, tier uint8) {
	if !c.steerEnabled() {
		return
	}
	slot := c.ensureSteerSlot(s)
	state := c.steerSlots[slot]
	c.steerSlots[slot] = (state &^ steerTierField) | uint32(tier&3)<<steerTierShift
}

// restoredSteeringOwner finds a checkpoint's restored UE allocation that the
// replay is asking the UPF to choose again, and returns its N6 hash index. A
// TEID allocated earlier in the replay must use that index too, or the
// restored address would come back Tier 2 against a new owner.
func (c *Compiler) restoredSteeringOwner(pdrs []pdrReq, h steer.Hash) (uint32, bool) {
	if len(c.restoreUEAllocs) == 0 {
		return 0, false
	}
	for _, p := range pdrs {
		if !p.chooseV4 && !p.chooseV6 {
			continue
		}
		ifc, err := c.ueInterface(p.instance)
		if err != nil {
			continue
		}
		for _, key := range c.restoreUEAllocs {
			if key.instance != ifc.Instance {
				continue
			}
			if p.chooseV4 && key.family == 4 {
				a := netip.AddrFrom4([4]byte(key.addr[:4]))
				return h.Index(a), true
			}
			if p.chooseV6 && key.family == 6 {
				bits := p.chooseV6Bits
				if bits == 0 {
					bits = 64
				}
				if int(key.bits) == bits && bits >= h.V6PrefixBits {
					a := netip.AddrFrom16(key.addr)
					prefix := netip.PrefixFrom(a, bits).Masked()
					return h.Index(prefix.Addr()), true
				}
			}
		}
	}
	return 0, false
}

// poolSteeringOwner chooses the least-loaded RETA index reachable by every
// UE allocation the request asks the UPF to choose, so a TEID allocated
// before that UE allocation still lands on an index whose pool can supply
// the address. It reports false when a requested family cannot be mapped or
// the pools have no common reachable index (the later allocation then falls
// back to unsteered placement and Tier 2).
func (c *Compiler) poolSteeringOwner(pdrs []pdrReq, h steer.Hash) (uint32, bool) {
	// scale: full pool sets use the heap O(1); partial sets scan the
	// smallest reachable set once per establishment, with early exit at the
	// global minimum count.
	var sets []*steerPoolSet
	addSet := func(set *steerPoolSet) {
		for _, old := range sets {
			if old == set {
				return
			}
		}
		sets = append(sets, set)
	}
	for _, p := range pdrs {
		if !p.chooseV4 && !p.chooseV6 {
			continue
		}
		ifc, err := c.ueInterface(p.instance)
		if err != nil {
			return 0, false
		}
		if p.chooseV4 {
			set := c.steerSpacesFor(ifc, false, 32)
			if len(set.eligible) == 0 {
				return 0, false
			}
			addSet(set)
		}
		if p.chooseV6 {
			bits := p.chooseV6Bits
			if bits == 0 {
				bits = 64
			}
			if bits < h.V6PrefixBits {
				return 0, false
			}
			set := c.steerSpacesFor(ifc, true, bits)
			if len(set.eligible) == 0 {
				return 0, false
			}
			addSet(set)
		}
	}
	if len(sets) == 0 {
		return 0, false
	}
	n := len(c.steerCounts)
	allFull := true
	for _, set := range sets {
		if len(set.eligible) != n {
			allFull = false
			break
		}
	}
	if allFull {
		return c.pickOwnerIndex(), true
	}
	cand := sets[0]
	for _, set := range sets[1:] {
		if len(set.eligible) < len(cand.eligible) {
			cand = set
		}
	}
	if c.steerHasWorkerLayout() {
		found := false
		var best uint32
		for _, idx := range cand.eligible {
			ok := true
			for _, set := range sets {
				if set != cand && !sortedIndexHas(set.eligible, idx) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			if !found || c.steerIndexBetter(idx, best) {
				best, found = idx, true
				if c.steerIndexIsGlobalRoot(best) {
					return best, true
				}
			}
		}
		return best, found
	}
	globalMin := c.steerCounts[c.steerHeap[0]]
	found := false
	var best, bestCount uint32
	for _, idx := range cand.eligible {
		ok := true
		for _, set := range sets {
			if set != cand && !sortedIndexHas(set.eligible, idx) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		count := c.steerCounts[idx]
		if !found || count < bestCount {
			best, bestCount, found = idx, count, true
			if count == globalMin {
				return idx, true
			}
		}
	}
	return best, found
}

func sortedIndexHas(xs []uint32, v uint32) bool {
	lo, hi := 0, len(xs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if xs[mid] < v {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(xs) && xs[lo] == v
}

// prepareSteering fixes a new session's owner from the identifiers the SMF
// supplies before merge allocates anything. A session with no CP-supplied
// identifier waits for its first UPF allocation (or finishSteering) to choose
// the least-loaded index. The caller holds c.mu.
func (c *Compiler) prepareSteering(s *Session, pdrs []pdrReq) {
	if !c.steerEnabled() || c.steerOwnerSet(s) {
		return
	}
	h := c.cfg.Steer.Hash
	var (
		cpTEID    uint32
		hasCPTEID bool
		ourTEID   bool
		ourUE     bool
		hasCPUE   bool
		cpIdx     uint32
		cpIdxSet  bool
		cpTier    = steerTierDirect
	)
	observeCPIndex := func(idx uint32, known bool) {
		hasCPUE = true
		if !known {
			cpTier = steerTierRule
			return
		}
		if !cpIdxSet {
			cpIdx, cpIdxSet = idx, true
		} else if cpIdx != idx {
			cpTier = steerTierRule
		}
	}
	for _, p := range pdrs {
		if p.hasFTEID {
			if p.teid != 0 {
				if !hasCPTEID {
					cpTEID, hasCPTEID = p.teid, true
				}
			} else if p.hasChoose {
				ourTEID = true
			}
		}
		if p.chooseV4 || p.chooseV6 {
			ourUE = true
		}
		if p.ueIP.IsValid() {
			addr := p.ueIP.Unmap()
			known := true
			if addr.Is6() && h.V6PrefixBits < 128 {
				// A bare address here has no prefix length; hashing masks it
				// to the port's prefix, which is only exact for a full prefix.
				known = false
			}
			observeCPIndex(h.Index(addr), known)
		}
		for _, prefix := range p.ue6 {
			known := prefix.Bits() >= h.V6PrefixBits
			observeCPIndex(h.Index(prefix.Addr()), known)
		}
	}
	switch {
	case hasCPTEID && hasCPUE && !ourTEID && !ourUE:
		// Neither identifier is ours: the least-loaded placement is the only
		// choice, and both directions need exact rules.
		c.setSteeringOwner(s, c.pickOwnerIndex(), steerTierRule)
	case hasCPTEID:
		// Keep the CP TEID's RSS index; our allocated UE addresses and TEIDs
		// are chosen to match it.
		c.setSteeringOwner(s, h.TEIDIndex(cpTEID), steerTierDirect)
	case hasCPUE:
		if cpIdxSet {
			c.setSteeringOwner(s, cpIdx, cpTier)
		} else {
			c.setSteeringOwner(s, c.pickOwnerIndex(), steerTierRule)
		}
	default:
		// All identifiers are ours (or none yet). When the request asks for a
		// UE allocation, fix the owner before a TEID allocation can take one
		// the UE pool cannot reach or that disagrees with a restored address.
		if ourUE {
			if owner, ok := c.restoredSteeringOwner(pdrs, h); ok {
				c.setSteeringOwner(s, owner, steerTierDirect)
				return
			}
			if owner, ok := c.poolSteeringOwner(pdrs, h); ok {
				c.setSteeringOwner(s, owner, steerTierDirect)
			}
		}
	}
}

// finishSteering ensures the session has an owner and recalculates its tier
// from the merged model. The caller holds c.mu.
func (c *Compiler) finishSteering(s *Session) {
	if !c.steerEnabled() {
		return
	}
	if !c.steerOwnerSet(s) {
		c.setSteeringOwner(s, c.pickOwnerIndex(), steerTierMissing)
	}
	c.setSteeringTier(s, c.classifySteering(s))
}

// classifySteering reports how the merged model can be steered from the
// session's owner index. The caller holds c.mu.
func (c *Compiler) classifySteering(s *Session) uint8 {
	h := c.cfg.Steer.Hash
	owner := c.steerOwner(s)
	var hasOurs, hasAny, cpUE, cpTEID, mismatch bool
	for _, p := range pdrsInOrder(s) {
		e := c.ext(p)
		if p.hasChoose {
			hasOurs, hasAny = true, true
		}
		if p.teid != 0 {
			hasAny = true
			if !p.hasChoose && p.hasFTEID {
				cpTEID = true
			}
			if h.TEIDIndex(p.teid) != owner {
				mismatch = true
			}
		}
		if addr := p.ueIP(); addr.IsValid() {
			hasAny = true
			if e.chooseUE4 {
				hasOurs = true
			} else {
				cpUE = true
			}
			if h.Index(addr) != owner {
				mismatch = true
			}
		}
		for prefix := range c.st.ue6Prefixes(p.ue6) {
			hasAny = true
			if e.chooseUE6 {
				hasOurs = true
			} else {
				cpUE = true
			}
			if prefix.Bits() < h.V6PrefixBits || h.Index(prefix.Addr()) != owner {
				mismatch = true
			}
		}
	}
	switch {
	case !hasAny:
		return steerTierMissing
	case mismatch:
		return steerTierRule
	case !hasOurs && cpUE && cpTEID:
		return steerTierRule
	default:
		return steerTierDirect
	}
}

// adoptRestoredSteeringOwner keeps a checkpoint's allocated UE identifier on
// the owner its hash names when no earlier identifier fixed the owner.
func (c *Compiler) adoptRestoredSteeringOwner(s *Session, addr netip.Addr) {
	if !c.steerEnabled() || c.steerOwnerSet(s) {
		return
	}
	h := c.cfg.Steer.Hash
	if addr.Is6() {
		// The caller passes a prefix-free address only for IPv4; IPv6 callers
		// use the prefix check below.
		return
	}
	c.setSteeringOwner(s, h.Index(addr), steerTierDirect)
}

func (c *Compiler) adoptRestoredPrefixOwner(s *Session, prefix netip.Prefix) {
	if !c.steerEnabled() || c.steerOwnerSet(s) {
		return
	}
	h := c.cfg.Steer.Hash
	if prefix.Bits() < h.V6PrefixBits {
		c.setSteeringOwner(s, c.pickOwnerIndex(), steerTierRule)
		return
	}
	c.setSteeringOwner(s, h.Index(prefix.Addr()), steerTierDirect)
}

// commitSteeringLocked moves the session's steering fields into the live
// metrics after a dataplane transaction has landed. The caller holds c.mu.
func (c *Compiler) commitSteeringLocked(s *Session) {
	if !c.steerEnabled() {
		return
	}
	if !c.steerOwnerSet(s) {
		c.setSteeringOwner(s, c.pickOwnerIndex(), steerTierMissing)
	}
	slot := c.ensureSteerSlot(s)
	state := c.steerSlots[slot]
	owner := steerOwnerIndex(state)
	tier := uint8((state >> steerTierShift) & 3)
	if tier < steerTierDirect || tier > steerTierMissing {
		tier = steerTierMissing
		state = (state &^ steerTierField) | uint32(tier)<<steerTierShift
	}
	if state&steerOwnerCountedBit == 0 {
		c.steerCountAdd(owner, 1)
		state |= steerOwnerCountedBit
	}
	if counted := uint8((state >> steerCountedTierShift) & 3); counted != tier {
		if counted >= steerTierDirect && counted <= steerTierMissing {
			c.steerTiers[counted-1]--
		}
		c.steerTiers[tier-1]++
		state = (state &^ steerCountedTierMask) | uint32(tier)<<steerCountedTierShift
	}
	c.steerSlots[slot] = state
}

// uncountSteering removes a session's ownership and tier from the steering
// metrics. The caller holds c.mu.
func (c *Compiler) uncountSteering(s *Session) {
	if !c.steerEnabled() || s.slot == 0 || int(s.slot) >= len(c.steerSlots) {
		return
	}
	state := c.steerSlots[s.slot]
	if state == 0 {
		return
	}
	if state&steerOwnerCountedBit != 0 {
		c.steerCountAdd(steerOwnerIndex(state), -1)
		state &^= steerOwnerCountedBit
	}
	if counted := uint8((state >> steerCountedTierShift) & 3); counted >= steerTierDirect && counted <= steerTierMissing {
		c.steerTiers[counted-1]--
		state &^= steerCountedTierMask
	}
	c.steerSlots[s.slot] = state
}

// allocateSteerUE4 allocates a pool address whose N6 RSS index is a chosen
// owner index. It reports false when no mapped pool can supply one at the
// fixed owner (the caller falls back to the unsteered walk and Tier 2).
func (c *Compiler) allocateSteerUE4(s *Session, ifc routing.Interface) (netip.Addr, bool) {
	set := c.steerSpacesFor(ifc, false, 32)
	if len(set.eligible) == 0 {
		return netip.Addr{}, false
	}
	spaces := set.spaces
	tryAt := func(idx uint32) (netip.Addr, bool) {
		for _, sp := range spaces {
			if sp.space.Count(idx) == 0 {
				continue
			}
			cands := sp.space.Candidates()
			if cands == 0 {
				continue
			}
			start := s.LocalSEID % cands
			limit := cands
			if n := uint64(len(c.ueAllocs)) + 1; n < limit {
				limit = n
			}
			// A small IPv4 pool can exclude its network and broadcast
			// addresses from the first k values; probe a couple past the
			// occupied count before giving up on this index.
			if cands-limit > 2 {
				limit += 2
			} else {
				limit = cands
			}
			for attempt := uint64(0); attempt < limit; attempt++ {
				k := (start + attempt) % cands
				prefix, ok := sp.space.Nth(idx, k)
				if !ok {
					continue
				}
				addr := prefix.Addr()
				if !addr.Is4() || addr.Is4In6() || !sp.pool.Contains(addr) {
					continue
				}
				key := ue4Key(ifc.Instance, addr)
				if c.ueAllocFree(s, key) {
					c.takeUEAlloc(s, key)
					return addr, true
				}
			}
		}
		return netip.Addr{}, false
	}
	fixed := c.steerOwnerSet(s)
	owner := c.steerOwner(s)
	if fixed {
		if addr, ok := tryAt(owner); ok {
			return addr, true
		}
		return netip.Addr{}, false
	}
	owner = c.pickOwnerIndexEligible(set.eligible)
	if addr, ok := tryAt(owner); ok {
		c.setSteeringOwner(s, owner, steerTierDirect)
		return addr, true
	}
	for _, idx := range set.eligible {
		if idx == owner {
			continue
		}
		if addr, ok := tryAt(idx); ok {
			c.setSteeringOwner(s, idx, steerTierDirect)
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// allocateSteerUE6 is allocateSteerUE4 for an IPv6 prefix of bits length. A
// prefix shorter than the port's hash prefix cannot be steered and is left to
// the unsteered walk (Tier 2).
func (c *Compiler) allocateSteerUE6(s *Session, ifc routing.Interface, bits int) (netip.Prefix, bool) {
	h := c.cfg.Steer.Hash
	if bits < h.V6PrefixBits {
		return netip.Prefix{}, false
	}
	set := c.steerSpacesFor(ifc, true, bits)
	if len(set.eligible) == 0 {
		return netip.Prefix{}, false
	}
	spaces := set.spaces
	tryAt := func(idx uint32) (netip.Prefix, bool) {
		for _, sp := range spaces {
			if sp.space.Count(idx) == 0 {
				continue
			}
			cands := sp.space.Candidates()
			if cands == 0 {
				continue
			}
			start := s.LocalSEID % cands
			limit := cands
			if n := uint64(len(c.ueAllocs)) + 1; n < limit {
				limit = n
			}
			// A small IPv4 pool can exclude its network and broadcast
			// addresses from the first k values; probe a couple past the
			// occupied count before giving up on this index.
			if cands-limit > 2 {
				limit += 2
			} else {
				limit = cands
			}
			for attempt := uint64(0); attempt < limit; attempt++ {
				k := (start + attempt) % cands
				prefix, ok := sp.space.Nth(idx, k)
				if !ok {
					continue
				}
				prefix = prefix.Masked()
				if !prefix.Addr().Is6() || !sp.pool.Contains(prefix.Addr()) {
					continue
				}
				key := ue6Key(ifc.Instance, prefix)
				if c.ueAllocFree(s, key) {
					c.takeUEAlloc(s, key)
					return prefix, true
				}
			}
		}
		return netip.Prefix{}, false
	}
	fixed := c.steerOwnerSet(s)
	owner := c.steerOwner(s)
	if fixed {
		if prefix, ok := tryAt(owner); ok {
			return prefix, true
		}
		return netip.Prefix{}, false
	}
	owner = c.pickOwnerIndexEligible(set.eligible)
	if prefix, ok := tryAt(owner); ok {
		c.setSteeringOwner(s, owner, steerTierDirect)
		return prefix, true
	}
	for _, idx := range set.eligible {
		if idx == owner {
			continue
		}
		if prefix, ok := tryAt(idx); ok {
			c.setSteeringOwner(s, idx, steerTierDirect)
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

// allocSteeringTEID allocates a TEID whose N3 RSS hash names the session's
// owner, choosing the least-loaded owner first when none is fixed yet.
func (c *Compiler) allocSteeringTEID(s *Session) (uint32, error) {
	if !c.steerEnabled() {
		return c.teids.alloc()
	}
	owner := c.ensureSteeringOwner(s)
	teid, err := c.teids.allocIndex(owner)
	if err != nil {
		return 0, err
	}
	return teid, nil
}
