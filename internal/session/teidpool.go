// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"errors"
	"time"

	"github.com/krsna1729/upf/internal/steer"
)

// teidPool is the compiler's F-TEID allocator. Without steering it is the
// small-id pool the compiler has always used. With steering, each TEID is
// produced by steer.TEIDCodec from the session's owner RETA index and one low
// id, so the N3 TEID RSS hash reaches the same index as the N6 destination
// hash. The low id comes from the same walk and grace bookkeeping as before;
// the codec solves the TEID's index-bits hash basis around it.
//
// The low bits are unique across indexes: one low id is issued at a time, so a
// TEID's (index, payload) pair cannot repeat while it is live. Pinned TEIDs are
// reserved by their full value in taken, as before.
type teidPool struct {
	*idPool
	codec *steer.TEIDCodec
	// issued maps a low id to the full TEID allocated for it, while live;
	// 0 means no generated TEID holds the low id.
	issued []uint32
}

func newTEIDPool(limit uint32, grace time.Duration, hash *steer.Hash) *teidPool {
	if hash == nil {
		return &teidPool{idPool: newIDPool(limit, grace)}
	}
	codec, err := steer.NewTEIDCodec(*hash)
	if err != nil {
		// The caller validates the configured Hash; keep a working unsteered
		// allocator if a direct caller hands over an unencodable key.
		return &teidPool{idPool: newIDPool(limit, grace)}
	}
	shift := 32 - hash.IndexBits
	maxLow := uint64(1) << uint(shift)
	if uint64(limit) > maxLow {
		limit = uint32(maxLow)
	}
	return &teidPool{
		idPool: newIDPool(limit, grace),
		codec:  codec,
		issued: make([]uint32, limit),
	}
}

// alloc keeps the unsteered allocator's interface, and in steering mode
// allocates on index 0 for callers that do not name an index.
func (p *teidPool) alloc() (uint32, error) {
	if p.codec == nil {
		return p.idPool.alloc()
	}
	return p.allocIndex(0)
}

// allocIndex issues a TEID whose N3 RSS hash is index. The low id's walk and
// grace period are the idPool's; the codec's full TEID is what taken and a
// pinned value see, so a pinned TEID is never issued by this path.
func (p *teidPool) allocIndex(index uint32) (uint32, error) {
	if p.codec == nil {
		return p.idPool.alloc()
	}
	if _, ok := p.codec.Encode(index, 0); !ok {
		return 0, errors.New("TEID owner index out of range")
	}
	compose := func(low uint32) (uint32, bool) {
		return p.codec.Encode(index, low)
	}
	for !p.walked {
		low := p.next
		p.next = p.advance(p.next)
		if p.next == p.start {
			p.walked = true
		}
		full, ok := compose(low)
		if !ok {
			continue
		}
		if full != 0 && !p.taken[full] {
			p.issued[low] = full
			return full, nil
		}
	}
	low, ok := p.reuseIf(func(low uint32) bool {
		full, ok := compose(low)
		return ok && full != 0 && !p.taken[full]
	})
	if !ok {
		return 0, errors.New("id space exhausted")
	}
	full, _ := compose(low)
	p.issued[low] = full
	return full, nil
}

// release gives back a TEID, whether this pool allocated it with allocIndex
// or an SMF pinned it. A generated TEID queues its low id for the grace
// period; a pinned value only ends its reservation (and queues the payload
// low id the walk skipped, if it is free).
func (p *teidPool) release(full uint32) {
	if full == 0 {
		return
	}
	if p.codec == nil {
		p.idPool.release(full)
		return
	}
	delete(p.taken, full)
	low := p.codec.Payload(full)
	if low == 0 || int(low) >= len(p.issued) {
		return
	}
	if p.issued[low] == full {
		p.issued[low] = 0
		p.enqueue(low)
		return
	}
	if p.issued[low] == 0 {
		p.enqueue(low)
	}
}
