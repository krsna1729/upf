// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/binary"
	"fmt"
	"iter"
	"math"
	"net/netip"
	"slices"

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
	if i.HasCHV4() || i.HasCHV6() {
		return fmt.Errorf("%w: the UE IP address IE asks the UP function to allocate an address", errNotExpressible)
	}
	if p.hasUEIP && p.ueIPDst != i.HasSD() {
		return fmt.Errorf("%w: UE IP address IEs in one PDI name different packet sides", errNotExpressible)
	}
	p.ueIPDst, p.hasUEIP = i.HasSD(), true
	if len(f.IPv4Address) == 0 && len(f.IPv6Address) == 0 {
		return fmt.Errorf("%w: the UE IP address IE carries no address", errNotExpressible)
	}
	if len(f.IPv4Address) != 0 {
		a, ok := netip.AddrFromSlice(f.IPv4Address)
		if !ok || !a.Is4() || a.IsUnspecified() {
			return fmt.Errorf("%w: invalid IPv4 UE address %s", errNotExpressible, f.IPv4Address)
		}
		if p.ueIP.IsValid() && p.ueIP != a {
			return fmt.Errorf("%w: a PDI names two IPv4 UE addresses", errNotExpressible)
		}
		p.ueIP = a
	}
	if (i.HasIPv6D() || i.HasIP6PL()) && (len(f.IPv6Address) == 0 || (i.HasIPv6D() && i.HasIP6PL())) {
		return fmt.Errorf("%w: inconsistent UE IPv6 prefix flags", errNotExpressible)
	}
	if len(f.IPv6Address) == 0 {
		return nil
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
	prefix := netip.PrefixFrom(a, bits).Masked()
	if !slices.Contains(p.ue6, prefix) {
		if len(p.ue6) == maxUEIPv6Prefixes {
			return fmt.Errorf("%w: a PDI can name at most %d IPv6 prefixes", errNotExpressible, maxUEIPv6Prefixes)
		}
		p.ue6 = append(p.ue6, prefix)
	}
	return nil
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
