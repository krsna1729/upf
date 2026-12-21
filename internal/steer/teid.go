// SPDX-License-Identifier: BSD-3-Clause

package steer

import (
	"fmt"
	"math/bits"
)

// TEIDCodec maps an owner RETA index and a pool payload (the TEID pool's low
// id) to a 32-bit GTP-U TEID whose N3 Toeplitz hash is that owner index. The
// N3 RSS hash is linear over the TEID's 32 bits, so a basis of index-bits TEID
// bits is solved for the hash index while the remaining 32-index-bits bits
// carry the payload. When the high index-bits bits form a basis (the common
// case for a real RSS key) those are the solved bits; another key may need a
// different basis, and every index remains reachable as long as the TEID hash
// spans all index-bits outputs.
type TEIDCodec struct {
	hash    Hash
	mask    uint32
	cols    [32]uint32 // output contribution of TEID bit b (integer bit 0 is LSB)
	bucket  []int      // TEID bit positions forming the solved basis
	payload []int      // TEID bit positions carrying the pool low id
	basis   [32]teidPivot
}

type teidPivot struct {
	vec  uint32 // output vector with leading bit p
	mask uint32 // which bucket bits produce vec
}

// NewTEIDCodec builds the TEID encoder for h. It fails when h is invalid or
// its TEID hash reaches fewer than 2^IndexBits indexes, because then some
// owner index cannot be encoded in a TEID.
func NewTEIDCodec(h Hash) (*TEIDCodec, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	c := &TEIDCodec{hash: h, mask: h.mask()}
	for b := 0; b < 32; b++ {
		c.cols[b] = h.TEIDIndex(uint32(1) << uint(b))
	}
	// Prefer high TEID bits as the solved basis; fall back to lower bits when
	// the key's high-bit columns are dependent.
	var rank [32]uint32
	for b := 31; b >= 0 && len(c.bucket) < h.IndexBits; b-- {
		v := c.cols[b]
		for v != 0 {
			p := bits.Len32(v) - 1
			if rank[p] != 0 {
				v ^= rank[p]
				continue
			}
			rank[p] = v
			c.bucket = append(c.bucket, b)
			break
		}
	}
	if len(c.bucket) < h.IndexBits {
		return nil, fmt.Errorf("TEID hash reaches %d of %d indexes: the RSS key cannot place every owner index in a TEID",
			1<<uint(len(c.bucket)), 1<<uint(h.IndexBits))
	}
	var bucketBits uint32
	for j, pos := range c.bucket {
		bucketBits |= uint32(1) << uint(pos)
		v, m := c.cols[pos], uint32(1)<<uint(j)
		for v != 0 {
			p := bits.Len32(v) - 1
			if c.basis[p].vec == 0 {
				c.basis[p] = teidPivot{vec: v, mask: m}
				break
			}
			v ^= c.basis[p].vec
			m ^= c.basis[p].mask
		}
	}
	for b := 0; b < 32; b++ {
		if bucketBits&(uint32(1)<<uint(b)) == 0 {
			c.payload = append(c.payload, b)
		}
	}
	return c, nil
}

// Encode returns the TEID for owner and payload. ok is false when either is
// outside the codec's range.
func (c *TEIDCodec) Encode(owner, payload uint32) (teid uint32, ok bool) {
	if owner >= uint32(1)<<uint(c.hash.IndexBits) {
		return 0, false
	}
	if len(c.payload) < 32 && uint64(payload) >= uint64(1)<<uint(len(c.payload)) {
		return 0, false
	}
	var contribution uint32
	for j, pos := range c.payload {
		if payload&(uint32(1)<<uint(j)) != 0 {
			teid |= uint32(1) << uint(pos)
			contribution ^= c.cols[pos]
		}
	}
	need := (owner ^ contribution) & c.mask
	var choice uint32
	for need != 0 {
		p := bits.Len32(need) - 1
		b := c.basis[p]
		if b.vec == 0 {
			return 0, false
		}
		choice ^= b.mask
		need ^= b.vec
	}
	for j, pos := range c.bucket {
		if choice&(uint32(1)<<uint(j)) != 0 {
			teid |= uint32(1) << uint(pos)
		}
	}
	return teid, true
}

// Payload returns the pool low id encoded in teid's payload bits.
func (c *TEIDCodec) Payload(teid uint32) uint32 {
	var payload uint32
	for j, pos := range c.payload {
		if teid&(uint32(1)<<uint(pos)) != 0 {
			payload |= uint32(1) << uint(j)
		}
	}
	return payload
}
