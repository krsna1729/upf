// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/binary"
	"github.com/krsna1729/upf/internal/bess"
)

// changeKey is the transaction dedupe identity without building a string for
// fixed-size keys. Resource and key kind are separate fields, so keys that
// print alike cannot collide. Rule keys keep their canonical bytes in text.
type changeKey struct {
	resource string
	kind     uint8
	id       uint64
	text     string
	local    [16]byte
	localLen uint8
	family   uint32
	endpoint uint32
	teid     uint32
}

const (
	changeActionKey uint8 = iota + 1
	changeIDKey
	changePolicyKey
	changeSessionKey
	changeARPKey
	changeFTEIDKey
	changeRuleKey
)

// changeID retains the canonical resource/key bytes as the equality oracle for
// changeKeyOf.
func changeID(resource string, key bess.Payload) string {
	if x, ok := bess.Get[RuleKey](key); ok {
		return ruleChangeID(resource, x)
	}
	k := changeKeyOf(resource, key)
	var room [512]byte
	b := append(room[:0], resource...)
	b = append(b, 0)
	switch k.kind {
	case changeActionKey:
		return string(identityUint(identityMap(b, 1), "action_id", k.id))
	case changeIDKey:
		return string(identityUint(identityMap(b, 1), "id", k.id))
	case changePolicyKey:
		return string(identityUint(identityMap(b, 1), "policy_id", k.id))
	case changeSessionKey:
		return string(identityUint(identityMap(b, 1), "session_id", k.id))
	case changeARPKey:
		b = identityField(identityMap(b, 1), "ip")
		b = binary.AppendUvarint(append(b, 's'), uint64(len(k.text)))
		return string(append(b, k.text...))
	case changeFTEIDKey:
		b = identityUint(identityMap(b, 4), "address_family", uint64(k.family))
		b = identityUint(b, "endpoint_id", uint64(k.endpoint))
		var local []byte
		if k.localLen == 255 {
			local = []byte(k.text)
		} else {
			local = k.local[:k.localLen]
		}
		b = appendByteList(identityField(b, "local_address"), local)
		return string(identityUint(b, "teid", uint64(k.teid)))
	}
	panic("unsupported compiler resource key")
}

// changeKeyOf has the same equality as changeID for every compiler key shape.
// Fixed keys do not allocate; a rule key keeps the one canonical string.
func changeKeyOf(resource string, key bess.Payload) changeKey {
	k := changeKey{resource: resource}
	if x, ok := bess.Get[ActionKey](key); ok {
		k.kind, k.id = changeActionKey, uint64(x.ActionID)
		return k
	}
	if x, ok := bess.Get[IDKey](key); ok {
		k.kind, k.id = changeIDKey, uint64(x.ID)
		return k
	}
	if x, ok := bess.Get[PolicyKey](key); ok {
		k.kind, k.id = changePolicyKey, uint64(x.PolicyID)
		return k
	}
	if x, ok := bess.Get[SessionKey](key); ok {
		k.kind, k.id = changeSessionKey, uint64(x.SessionID)
		return k
	}
	if x, ok := bess.Get[ARPKey](key); ok {
		k.kind, k.text = changeARPKey, x.IP
		return k
	}
	if x, ok := bess.Get[FTEIDKey](key); ok {
		k.kind = changeFTEIDKey
		k.family, k.endpoint, k.teid = x.AddressFamily, x.EndpointID, x.TEID
		if len(x.LocalAddress) <= len(k.local) {
			k.localLen = uint8(copy(k.local[:], x.LocalAddress))
		} else {
			k.localLen = 255
			k.text = string(x.LocalAddress)
		}
		return k
	}
	if x, ok := bess.Get[RuleKey](key); ok {
		k.kind, k.text = changeRuleKey, ruleIdentity(x)
		return k
	}
	panic("unsupported compiler resource key")
}

func ruleChangeID(resource string, key RuleKey) string {
	var room [512]byte
	b := append(room[:0], resource...)
	b = append(b, 0)
	return string(appendRuleIdentity(b, key))
}

func ruleIdentity(key RuleKey) string {
	var room [512]byte
	return string(appendRuleIdentity(room[:0], key))
}

func identityMap(b []byte, n int) []byte { return binary.AppendUvarint(append(b, 'm'), uint64(n)) }
func identityField(b []byte, name string) []byte {
	return append(binary.AppendUvarint(b, uint64(len(name))), name...)
}
func identityUint(b []byte, name string, n uint64) []byte {
	return binary.AppendUvarint(append(identityField(b, name), '+'), n)
}
func appendRuleIdentity(b []byte, key RuleKey) []byte {
	n := 2
	if len(key.Ranges) != 0 {
		n++
	}
	b = identityMap(b, n)
	b = identityField(b, "masks")
	b = appendIdentityBins(b, key.Masks)
	if len(key.Ranges) != 0 {
		b = identityField(b, "ranges")
		b = binary.AppendUvarint(append(b, 'l'), uint64(len(key.Ranges)))
		for _, r := range key.Ranges {
			b = identityUint(identityMap(b, 3), "field", uint64(r.Field))
			b = identityUint(b, "high", r.High)
			b = identityUint(b, "low", r.Low)
		}
	}
	return appendIdentityBins(identityField(b, "values"), key.Values)
}
func appendIdentityBins(b []byte, bins [][]byte) []byte {
	b = binary.AppendUvarint(append(b, 'l'), uint64(len(bins)))
	for _, x := range bins {
		b = appendByteList(b, x)
	}
	return b
}
func appendByteList(b, x []byte) []byte {
	b = binary.AppendUvarint(append(b, 'l'), uint64(len(x)))
	for _, e := range x {
		b = binary.AppendUvarint(append(b, '+'), uint64(e))
	}
	return b
}
