// SPDX-License-Identifier: BSD-3-Clause

package steer

import (
	"strings"
	"testing"
)

// Every owner index and every payload the pool may issue must land on its
// owner index under the same Toeplitz hash the N3 port uses. The codec's
// chosen basis need not be the high TEID bits; the hash equality is the
// contract.
func TestTEIDCodecReachesEveryOwnerIndex(t *testing.T) {
	h := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, TEIDOffset: 8, V6PrefixBits: 64, IndexBits: 9}
	c, err := NewTEIDCodec(h)
	if err != nil {
		t.Fatal(err)
	}
	payloads := []uint32{1, 2, 0x5a5a, (uint32(1) << 23) - 1}
	for owner := uint32(0); owner < 512; owner++ {
		for _, payload := range payloads {
			teid, ok := c.Encode(owner, payload)
			if !ok || teid == 0 {
				t.Fatalf("encode(%d, %d) = %#x, %v", owner, payload, teid, ok)
			}
			if got := h.TEIDIndex(teid); got != owner {
				t.Fatalf("encode(%d, %d) = %#x hashes to %d", owner, payload, teid, got)
			}
			if got := c.Payload(teid); got != payload {
				t.Fatalf("payload(%#x) = %d, want %d", teid, got, payload)
			}
		}
	}
	if _, ok := c.Encode(512, 1); ok {
		t.Fatal("an owner index past the RETA width was accepted")
	}
	if _, ok := c.Encode(0, uint32(1)<<23); ok {
		t.Fatal("a payload past the free TEID bits was accepted")
	}
}

// Moving the TEID field in the hash input changes the encoding but not its
// invariant: the decoded hash index is still the owner.
func TestTEIDCodecFollowsTheConfiguredOffset(t *testing.T) {
	h := Hash{Key: msKey, V4Offset: 4, V6Offset: 16, TEIDOffset: 8, V6PrefixBits: 64, IndexBits: 8}
	c, err := NewTEIDCodec(h)
	if err != nil {
		t.Fatal(err)
	}
	teid, ok := c.Encode(0x5b, 7)
	if !ok || h.TEIDIndex(teid) != 0x5b {
		t.Fatalf("encode = %#x, %v; hash %d", teid, ok, h.TEIDIndex(teid))
	}
	h.TEIDOffset = 0
	other, err := NewTEIDCodec(h)
	if err != nil {
		t.Fatal(err)
	}
	teid2, ok := other.Encode(0x5b, 7)
	if !ok || h.TEIDIndex(teid2) != 0x5b {
		t.Fatalf("offset-0 encode = %#x, %v; hash %d", teid2, ok, h.TEIDIndex(teid2))
	}
	if teid == teid2 {
		t.Fatal("moving the TEID offset did not change the encoding")
	}
}

func TestTEIDCodecRefusesAKeyThatCannotReachEveryIndex(t *testing.T) {
	// All-0xff windows have rank 1: only two TEID hash indexes are reachable.
	key := make([]byte, 40)
	for i := range key {
		key[i] = 0xff
	}
	h := Hash{Key: key, V4Offset: 0, V6Offset: 0, V6PrefixBits: 64, IndexBits: 8}
	if _, err := NewTEIDCodec(h); err == nil || !strings.Contains(err.Error(), "TEID hash reaches 2 of 256") {
		t.Fatalf("err = %v, want rank shortfall", err)
	}
}
