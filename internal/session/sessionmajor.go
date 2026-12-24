// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/krsna1729/upf/internal/bess"
)

// SessionLayout is UpfSessionAppliance's shape (upfd's -target
// session-major): the module's session arguments, which bound what one
// session may hold.
type SessionLayout struct {
	// MaxSessions is session.capacity: session ids are 1..MaxSessions.
	MaxSessions uint32
	// Actions and QERs are session.max_actions and session.max_qers: the
	// actions (one per forwarding, buffering or measured PDR, plus the ATSSS
	// tunnels) and the rate-bearing QER meters one session holds.
	Actions int
	QERs    int
}

// sessionTarget is the appliance with the session-major layout
// (UpfSessionAppliance, docs/datapath.md "Session-major"): the compilation is
// the appliance's, and apply folds each session's F-TEID, PDR, meter,
// counter and tunnel writes into one "<module>/sessions" entry. Every other
// write -- buffer counters, flows, policies, ARP entries -- goes as it is.
type sessionTarget struct {
	applianceTarget
}

// sessionTables are the appliance tables a session's entry carries. The
// meters and tunnels are one resource for both directions (applianceTables):
// the uplink's name stands for it.
var sessionTables = []Table{FTEIDs, PDRUplink, PDRDownlink, MetersUplink, CountersUplink,
	CountersDownlink, TunnelsUplink}

func (t sessionTarget) SweepResources() []string {
	names := []string{t.module + "/sessions"}
	if t.cfg.Atsss != "" {
		names = append(names, t.Resource(Policies))
	}
	if rates := t.Resource(PacketRatesUplink); rates != "" {
		names = append(names, rates)
	}
	if b := t.cfg.Buffering; b != nil && b.Store != "" && b.Counter != "" {
		names = append(names, t.Resource(BufferCounters), t.Resource(Flows))
	}
	return names
}

type sessionEntryWrite uint8

const (
	replaceSessionEntry sessionEntryWrite = iota
	keepSessionEntry
)

// apply writes a compiled model, including its immutable entry decision.
// A fold refusal is definite (nothing was sent).
func (c *Compiler) apply(ctx context.Context, s *Session, write modelWrite) (result error) {
	changes := write.resources
	// Pair every successful compile with completion, even a local fold
	// refusal or a resource-neutral modification. Overlap makes the base
	// uncertain until a later isolated full write completes.
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		s.inflight--
		if result != nil {
			s.rewrite = true
		} else if !s.overlap {
			s.rewrite = false
		}
		if s.inflight == 0 {
			s.overlap = false
		}
	}()
	if _, ok := c.target.(sessionTarget); ok {
		folded, err := c.foldSession(s, changes, write.entry)
		if err != nil {
			return err
		}
		changes = folded
	}
	if len(changes) == 0 {
		return nil
	}
	var err error
	if write.recoverable {
		err = c.applyRecoverable(ctx, changes)
	} else {
		err = c.ap.Apply(ctx, changes...)
	}
	if _, ok := c.target.(sessionTarget); ok && (err == nil || !definiteRefusal(err)) {
		// What may now be in the dataplane: an unanswered write may have
		// committed, so the deletion erases the entry (and a refusal of that
		// erase for a key that is not there is the leak-safe failure).
		c.mu.Lock()
		s.sessionLive = true
		c.mu.Unlock()
	}
	return err
}

// foldSession folds full records into a replacement entry, drops entry-owned
// deltas when the resolved entry is unchanged, or erases the entry. The mode
// belongs to this compile: concurrent enforcement cannot turn an empty,
// resource-neutral plan into an empty replacement entry.
func (c *Compiler) foldSession(s *Session, changes []bess.Change, mode sessionEntryWrite) ([]bess.Change, error) {
	if mode == keepSessionEntry && len(changes) == 0 {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.foldSessionLocked(s, changes, mode)
}

// foldSessionLocked is foldSession for a caller holding the lock.
func (c *Compiler) foldSessionLocked(s *Session, changes []bess.Change, mode sessionEntryWrite) ([]bess.Change, error) {
	if mode == keepSessionEntry && len(changes) == 0 {
		return nil, nil
	}
	mine := map[string]Table{}
	for _, t := range sessionTables {
		mine[c.res(t)] = t
	}
	sessionsRes := c.cfg.Appliance + "/sessions"
	out := make([]bess.Change, 0, len(changes)+1)
	rates := c.res(PacketRatesUplink)
	rateUpsert := func(ch bess.Change) bool {
		return rates != "" && ch.Resource == rates && ch.Value != nil
	}
	// Publish new quotas before the entry that names them, and erase old
	// quotas only after the entry no longer names them.
	for _, ch := range changes {
		if rateUpsert(ch) {
			out = append(out, ch)
		}
	}
	entryAt := len(out)
	if mode != keepSessionEntry {
		out = append(out, bess.Change{})
	}
	for _, ch := range changes {
		if _, ok := mine[ch.Resource]; ok {
			continue
		}
		if rateUpsert(ch) {
			continue
		}
		out = append(out, ch)
	}
	if mode == keepSessionEntry {
		return out, nil
	}
	value, err := c.sessionValue(s, changes, mine)
	if err != nil {
		return nil, err
	}
	if s.sessionID == 0 {
		id, err := c.sessionIDs.alloc()
		if err != nil {
			return nil, fmt.Errorf("%w: session id: %v", errNoResources, err)
		}
		s.sessionID = id
	}
	// The policies' access tunnels are session-local under this layout: the
	// 1-based position of the tunnel's action in the entry. They follow the
	// entry, so a rule's steering never names a tunnel it does not have.
	for i, ch := range out {
		if ch.Resource != c.res(Policies) || ch.Value == nil {
			continue
		}
		v, ok := bess.Get[PolicyEntry](ch.Value)
		if !ok {
			return nil, fmt.Errorf("invalid typed policy entry for %s", ch.Resource)
		}
		v.Access = slices.Clone(v.Access)
		for j, a := range v.Access {
			if id := a.TunnelID; id != 0 {
				pos := 0
				for k := range value.Actions {
					if value.Actions[k].ActionID == id {
						pos = k + 1
						break
					}
				}
				if pos == 0 {
					return nil, fmt.Errorf("%w: an ATSSS access names tunnel %d, which the session does not hold", errNotExpressible, id)
				}
				v.Access[j].TunnelID = uint32(pos)
			}
		}
		out[i].Value = bess.Fields(v)
	}
	out[entryAt] = bess.Change{Resource: sessionsRes,
		Key: bess.Fields(SessionKey{SessionID: s.sessionID}), Value: bess.Fields(value)}
	return out, nil
}

// sessionValue is the UpfSession the session's appliance writes make. The
// caller holds the lock.
func (c *Compiler) sessionValue(s *Session, writes []bess.Change, mine map[string]Table) (SessionEntry, error) {
	fteidCount, ruleCount, numeric := 0, 0, 0
	for _, ch := range writes {
		t, ok := mine[ch.Resource]
		if !ok || ch.Value == nil {
			continue
		}
		switch t {
		case FTEIDs:
			fteidCount++
		case PDRUplink, PDRDownlink:
			ruleCount++
			if entry, ok := bess.Get[RuleEntry](ch.Value); ok {
				result := entry.Result
				if len(result) >= resultSize && binary.BigEndian.Uint32(result[resultActionID:]) != 0 {
					numeric += 4
					if t == PDRDownlink && len(result) >= resultSteeringID+4 {
						numeric++
					}
				}
			}
		}
	}
	var changes []bess.Change
	if n := fteidCount + ruleCount; n != 0 {
		changes = make([]bess.Change, 0, n)
	}
	fteids := changes[:0:fteidCount]
	rules := changes[fteidCount : fteidCount : fteidCount+ruleCount]
	meters := map[uint32]MeterEntry{}
	tunnels := map[uint32]TunnelEntry{}
	counted := map[uint32]bool{}
	for _, ch := range writes {
		t, ok := mine[ch.Resource]
		if !ok || ch.Value == nil {
			continue
		}
		switch t {
		case FTEIDs:
			fteids = append(fteids, ch)
		case PDRUplink, PDRDownlink:
			rules = append(rules, ch)
		case MetersUplink:
			key, _ := bess.Get[IDKey](ch.Key)
			value, _ := bess.Get[MeterEntry](ch.Value)
			meters[key.ID] = value
		case CountersUplink, CountersDownlink:
			key, _ := bess.Get[ActionKey](ch.Key)
			counted[key.ActionID] = true
		case TunnelsUplink:
			key, _ := bess.Get[ActionKey](ch.Key)
			value, _ := bess.Get[TunnelEntry](ch.Value)
			tunnels[key.ActionID] = value
		}
	}
	// A dropping rule's result is empty; its PDR says which action it is,
	// and a measured one keeps that action (and so its URR cells) in the
	// entry, as the masked layout keeps its counter entry.
	owners := map[string]*pdr{}
	for _, p := range s.PDRs().all() {
		if !p.drop || p.buffer || !counted[p.actionID] {
			continue
		}
		keys, err := c.pdrRuleKeys(p)
		if err != nil {
			return SessionEntry{}, fmt.Errorf("PDR %d: %w", p.id, err)
		}
		for _, key := range keys {
			owners[c.res(pdrTable(p.downlink()))+"\x00"+ruleID(key)] = p
		}
	}

	// Every meter the session writes is one of its QERs, in id order, named
	// or not: a QER whose rules drop for a while keeps its buckets, as its
	// meter entry does in the masked layout.
	qers := make([]SessionQER, 0, len(meters))
	for id, m := range meters {
		qers = append(qers, SessionQER{QERID: id, TrTCM: m.TrTCM})
	}
	slices.SortFunc(qers, func(a, b SessionQER) int {
		switch {
		case a.QERID < b.QERID:
			return -1
		case a.QERID > b.QERID:
			return 1
		}
		return 0
	})
	qer := func(id uint32) (int, error) {
		if id == 0 {
			return 0, nil
		}
		i, ok := slices.BinarySearchFunc(qers, id, func(q SessionQER, id uint32) int {
			switch {
			case q.QERID < id:
				return -1
			case q.QERID > id:
				return 1
			}
			return 0
		})
		if !ok {
			return 0, fmt.Errorf("%w: a PDR names meter %d, which the session does not write", errNotExpressible, id)
		}
		return i + 1, nil
	}

	actions := make([]SessionAction, 0, len(rules))
	// SessionEntry keeps pointers into these two slices. Their caps are the
	// exact upper bounds: numeric counts the four rule numbers plus the
	// optional steering policy, and one TunnelEntry is appended per tunnel id,
	// so neither append can move a pointed-to element.
	numbers := make([]uint32, 0, numeric)
	tunnelEntries := make([]TunnelEntry, 0, len(tunnels))
	number := func(v uint32) *uint32 {
		numbers = append(numbers, v)
		return &numbers[len(numbers)-1]
	}
	action := func(id uint32) int {
		for i := range actions {
			if actions[i].ActionID == id {
				return i
			}
		}
		a := SessionAction{ActionID: id, Count: counted[id]}
		if t, ok := tunnels[id]; ok {
			tunnelEntries = append(tunnelEntries, t)
			a.Tunnel = &tunnelEntries[len(tunnelEntries)-1]
		}
		actions = append(actions, a)
		return len(actions) - 1
	}

	pdrs := make([]SessionPDR, 0, len(rules))
	for _, ch := range rules {
		down := mine[ch.Resource] == PDRDownlink
		key, _ := bess.Get[RuleKey](ch.Key)
		entry, _ := bess.Get[RuleEntry](ch.Value)
		value, mask, err := packedKey(key)
		if err != nil {
			return SessionEntry{}, err
		}
		rule := SessionPDR{Downlink: down, Value: value, Mask: mask, Priority: entry.Priority, Gate: entry.Gate, Ranges: key.Ranges}
		result := entry.Result
		id := uint32(0)
		if len(result) >= resultSize {
			id = binary.BigEndian.Uint32(result[resultActionID:])
		}
		if id != 0 {
			pos := action(id)
			a := &actions[pos]
			a.NextHopID = number(binary.BigEndian.Uint32(result[resultNextHopID:]))
			a.RouteDomain = number(binary.BigEndian.Uint32(result[resultRouteDomain:]))
			a.PacketRateID = binary.BigEndian.Uint32(result[resultPacketRate:])
			if down && len(result) >= resultSteeringID+4 {
				a.SteeringPolicyID = number(binary.BigEndian.Uint32(result[resultSteeringID:]))
			}
			for i, field := range []**uint32{&a.PDRQER, &a.SessionQER} {
				meter, err := qer(binary.BigEndian.Uint32(result[resultMeterID+4*i:]))
				if err != nil {
					return SessionEntry{}, err
				}
				*field = number(uint32(meter))
			}
			rule.Action = uint32(pos + 1)
		} else if p := owners[ch.Resource+"\x00"+ruleID(key)]; p != nil && counted[p.actionID] {
			rule.Action = uint32(action(p.actionID) + 1)
		}
		pdrs = append(pdrs, rule)
	}
	// The ATSSS tunnels no rule names: tunnel-only actions, in id order.
	var orphanTunnels []uint32
	for id := range tunnels {
		found := false
		for i := range actions {
			if actions[i].ActionID == id {
				found = true
				break
			}
		}
		if !found {
			orphanTunnels = append(orphanTunnels, id)
		}
	}
	slices.Sort(orphanTunnels)
	for _, id := range orphanTunnels {
		action(id)
	}
	if layout := c.cfg.Sessions; len(actions) > layout.Actions || len(qers) > layout.QERs {
		return SessionEntry{}, fmt.Errorf("%w: the session needs %d actions and %d QER meters; the appliance's session.max_actions and session.max_qers allow %d and %d",
			errNotExpressible, len(actions), len(qers), layout.Actions, layout.QERs)
	}
	entries := make([]SessionFTEID, len(fteids))
	for i, ch := range fteids {
		key, _ := bess.Get[FTEIDKey](ch.Key)
		entry, _ := bess.Get[FTEIDEntry](ch.Value)
		entries[i] = SessionFTEID{Key: key, Entry: entry}
	}
	return SessionEntry{FTEIDs: entries, QERs: qers, Actions: actions, PDRs: pdrs}, nil
}

// packedKey is a WildcardMatch rule key's values and masks as the session
// entry's packed bytes, in the table's field order.
func packedKey(key RuleKey) ([]byte, []byte, error) {
	values, masks := key.Values, key.Masks
	if len(values) != len(masks) {
		return nil, nil, fmt.Errorf("a rule key with %d values and %d masks", len(values), len(masks))
	}
	vn, mn := 0, 0
	for i := range values {
		vn += len(values[i])
		mn += len(masks[i])
	}
	buf := make([]byte, vn+mn)
	value := buf[:0:vn]
	mask := buf[vn:vn:len(buf)]
	for i := range values {
		value = append(value, values[i]...)
		mask = append(mask, masks[i]...)
	}
	return value, mask, nil
}
