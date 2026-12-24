// SPDX-License-Identifier: BSD-3-Clause

// nic-qualify checks a NIC's RSS queue choice against the steering
// predictor and reports the RSS configuration the daemon applied.
//
// The runner applies a small BESS pipeline with one receive queue per
// QueueInc, a source, a rewrite template and a transmit port. It sends one
// flow at a time, reads the per-queue gate counters, and compares the queue
// that grew with the RETA index computed by internal/steer. A physical run
// needs a loopback path from the transmit port to the receive port (two
// cabled ports, or one port in loopback mode). The same pipeline runs on
// DPDK virtual devices, where the daemon refuses explicit RSS because those
// devices advertise no RSS engine.
//
// Example, two cabled ports:
//
//	nic-qualify -bess 127.0.0.1:10514 -direction n6 -family v4 \
//	  -tx pci=0000:03:00.0 -rx pci=0000:04:00.0 \
//	  -steer "key=6d5a...,index-bits=7,v4-offset=4,v6-offset=16,v6-prefix=64"
//
// The runner writes one JSON report to stdout. It exits non-zero when a queue
// differs from the prediction or BESS does not report the requested RSS
// configuration.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/krsna1729/upf/internal/steer"
)

const (
	rssIPv4              = uint64(1) << 2
	rssIPv6              = uint64(1) << 8
	rssGTPU              = uint64(1) << 23
	rssPre32             = uint64(1) << 57
	rssPre40             = uint64(1) << 56
	rssPre48             = uint64(1) << 55
	rssPre56             = uint64(1) << 54
	rssPre64             = uint64(1) << 53
	rssPre96             = uint64(1) << 52
	rssL3DstOnly         = uint64(1) << 62
	qualifyPayloadPrefix = "nic-qualify"
)

// Config is one qualification run. The RSS fields are the same nibble as
// upfd -steer; the predictor uses exactly them.
type Config struct {
	BESS          string
	Direction     string
	Family        string
	Flows         int
	Queues        int
	Hash          steer.Hash
	TXPort        PortArg
	RXPort        PortArg
	Rate          int64
	Drain         time.Duration
	Settle        time.Duration
	Timeout       time.Duration
	HashFields    uint64
	HashFieldsSet bool
	Loopback      bool
	NoBESS        bool
}

// PortArg selects one PMDPort device.
type PortArg struct {
	PCI    string
	Vdev   string
	PortID *uint64
}

func (p PortArg) equal(q PortArg) bool {
	if p.PCI != q.PCI || p.Vdev != q.Vdev {
		return false
	}
	if p.PortID == nil || q.PortID == nil {
		return p.PortID == nil && q.PortID == nil
	}
	return *p.PortID == *q.PortID
}

func (p PortArg) arg() map[string]any {
	if p.PCI != "" {
		return map[string]any{"pci": p.PCI}
	}
	if p.Vdev != "" {
		return map[string]any{"vdev": p.Vdev}
	}
	if p.PortID != nil {
		return map[string]any{"port_id": *p.PortID}
	}
	return map[string]any{}
}

func (p PortArg) String() string {
	switch {
	case p.PCI != "":
		return "pci=" + p.PCI
	case p.Vdev != "":
		return "vdev=" + p.Vdev
	case p.PortID != nil:
		return fmt.Sprintf("port=%d", *p.PortID)
	default:
		return "(unset)"
	}
}

type Flow struct {
	Name   string
	Key    string
	Packet []byte
	Index  uint32
	Queue  int
	TEID   uint32
	Addr   netip.Addr
}

type FlowResult struct {
	Name           string           `json:"name"`
	Key            string           `json:"key"`
	PredictedIndex uint32           `json:"predicted_index"`
	PredictedQueue int              `json:"predicted_queue"`
	Packets        map[string]int64 `json:"packets"`
	Pass           bool             `json:"pass"`
}

type Report struct {
	Direction       string       `json:"direction"`
	Family          string       `json:"family"`
	Queues          int          `json:"queues"`
	IndexBits       int          `json:"index_bits"`
	KeyBytes        int          `json:"key_bytes"`
	V4Offset        int          `json:"v4_offset"`
	V6Offset        int          `json:"v6_offset"`
	V6PrefixBits    int          `json:"v6_prefix_bits"`
	TEIDOffset      int          `json:"teid_offset"`
	HashFields      uint64       `json:"hash_fields"`
	ReportedRSSKey  string       `json:"reported_rss_key,omitempty"`
	ReportedRSSHF   *uint64      `json:"reported_rss_hf,omitempty"`
	ReportedRSSRETA []uint32     `json:"reported_rss_reta,omitempty"`
	DaemonVersion   string       `json:"daemon_version,omitempty"`
	Flows           []FlowResult `json:"flows,omitempty"`
	Error           string       `json:"error,omitempty"`
	DryRun          bool         `json:"dry_run,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nic-qualify:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("nic-qualify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfg, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if cfg.NoBESS {
		report, err := dryRun(cfg)
		if err != nil {
			return err
		}
		return writeReport(out, report)
	}
	report, err := qualify(cfg)
	if report.Error != "" {
		_ = writeReport(out, report)
	}
	if err != nil {
		return err
	}
	if err := writeReport(out, report); err != nil {
		return err
	}
	for _, f := range report.Flows {
		if !f.Pass {
			return fmt.Errorf("flow %s predicted queue %d, observed %v", f.Name, f.PredictedQueue, f.Packets)
		}
	}
	return nil
}

func parseFlags(fs *flag.FlagSet, args []string) (Config, error) {
	var (
		bessTarget, spec, tx, rx string
		flows, queues            int
		keyHex                   string
		indexBits                int
		v4Offset, v6Offset       int
		v6Prefix, teidOffset     int
		rate                     int64
		drain, settle, timeout   time.Duration
		noBESS, loopback         bool
		hfText                   string
		direction, family        string
	)
	fs.StringVar(&bessTarget, "bess", "", "bessd control target (host:port or unix path)")
	fs.BoolVar(&noBESS, "dry-run", false, "compute packets and predicted queues without connecting")
	fs.BoolVar(&loopback, "loopback", false, "enable PMDPort loopback (requires one port)")
	fs.StringVar(&spec, "steer", "", "key=<hex>,index-bits=<n>,v4-offset=<n>,v6-offset=<n>,v6-prefix=<bits>[,teid-offset=<n>]")
	fs.StringVar(&keyHex, "key", "", "RSS key in hex (overrides -steer key)")
	fs.IntVar(&indexBits, "index-bits", 0, "log2 of RETA size")
	fs.IntVar(&v4Offset, "v4-offset", -1, "IPv4 destination offset in the hash input")
	fs.IntVar(&v6Offset, "v6-offset", -1, "IPv6 destination offset in the hash input")
	fs.IntVar(&v6Prefix, "v6-prefix", 0, "IPv6 prefix bits hashed")
	fs.IntVar(&teidOffset, "teid-offset", 0, "GTP-U TEID offset in the N3 hash input")
	fs.StringVar(&tx, "tx", "", "transmit PMDPort: pci=ADDR, vdev=NAME or port=ID")
	fs.StringVar(&rx, "rx", "", "receive PMDPort: pci=ADDR, vdev=NAME or port=ID (default: same as -tx)")
	fs.StringVar(&direction, "direction", "n6", "n6 (destination hash) or n3 (GTP-U TEID hash)")
	fs.StringVar(&family, "family", "v4", "v4 or v6")
	fs.IntVar(&flows, "flows", 16, "number of flows")
	fs.IntVar(&queues, "queues", 2, "receive queues")
	fs.Int64Var(&rate, "rate", 1000, "source rate limit, packets per second")
	fs.DurationVar(&drain, "drain", 100*time.Millisecond, "queue drain delay between flows")
	fs.DurationVar(&settle, "settle", 100*time.Millisecond, "observation time after the first packet")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "wait for the first packet of a flow")
	fs.StringVar(&hfText, "rss-hf", "", "override the DPDK rss_hf mask")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if spec == "" {
		return Config{}, errors.New("-steer is required")
	}
	h, err := parseSteer(spec)
	if err != nil {
		return Config{}, err
	}
	if keyHex != "" {
		h.Key, err = hex.DecodeString(strings.ReplaceAll(keyHex, ":", ""))
		if err != nil {
			return Config{}, fmt.Errorf("-key: %w", err)
		}
	}
	if indexBits != 0 {
		h.IndexBits = indexBits
	}
	if v4Offset >= 0 {
		h.V4Offset = v4Offset
	}
	if v6Offset >= 0 {
		h.V6Offset = v6Offset
	}
	if v6Prefix != 0 {
		h.V6PrefixBits = v6Prefix
	}
	if teidOffset != 0 {
		h.TEIDOffset = teidOffset
	}
	if err := h.Validate(); err != nil {
		return Config{}, err
	}
	dir := strings.ToLower(direction)
	if dir != "n3" && dir != "n6" {
		return Config{}, fmt.Errorf("-direction %q: want n3 or n6", direction)
	}
	family = strings.ToLower(family)
	if family != "v4" && family != "v6" {
		return Config{}, fmt.Errorf("-family %q: want v4 or v6", family)
	}
	if dir == "n3" && family != "v4" {
		return Config{}, errors.New("-direction n3 currently sends IPv4 outer GTP-U; use -family v4")
	}
	if flows < 1 {
		return Config{}, errors.New("-flows must be positive")
	}
	if queues < 2 {
		return Config{}, errors.New("-queues must be at least 2 for RSS")
	}
	if queues > 1<<h.IndexBits {
		return Config{}, fmt.Errorf("-queues %d exceeds RETA size %d", queues, 1<<h.IndexBits)
	}
	if rate < 1 {
		return Config{}, errors.New("-rate must be positive")
	}
	if !noBESS && bessTarget == "" {
		return Config{}, errors.New("-bess is required unless -dry-run is set")
	}
	var txPort, rxPort PortArg
	if tx != "" {
		txPort, err = parsePort(tx)
		if err != nil {
			return Config{}, fmt.Errorf("-tx: %w", err)
		}
		rxPort = txPort
	} else if !noBESS {
		return Config{}, errors.New("-tx is required unless -dry-run is set")
	}
	if rx != "" {
		rxPort, err = parsePort(rx)
		if err != nil {
			return Config{}, fmt.Errorf("-rx: %w", err)
		}
	}
	if loopback && !txPort.equal(rxPort) {
		return Config{}, errors.New("-loopback requires -tx and -rx to name the same port")
	}
	var hf uint64
	hfSet := false
	if hfText != "" {
		lower := strings.ToLower(hfText)
		base := 10
		digits := lower
		if strings.HasPrefix(lower, "0x") {
			base, digits = 16, lower[2:]
		}
		hf, err = strconv.ParseUint(digits, base, 64)
		if err != nil {
			return Config{}, fmt.Errorf("-rss-hf: %w", err)
		}
		hfSet = true
	}
	return Config{
		BESS: bessTarget, Direction: dir, Family: family, Flows: flows, Queues: queues, Hash: h,
		TXPort: txPort, RXPort: rxPort, Rate: rate, Drain: drain, Settle: settle, Timeout: timeout,
		HashFields: hf, HashFieldsSet: hfSet, Loopback: loopback, NoBESS: noBESS,
	}, nil
}

func parsePort(s string) (PortArg, error) {
	key, val, ok := strings.Cut(s, "=")
	if !ok {
		return PortArg{}, fmt.Errorf("want pci=ADDR, vdev=NAME or port=ID")
	}
	switch key {
	case "pci":
		if val == "" {
			return PortArg{}, errors.New("empty pci address")
		}
		return PortArg{PCI: val}, nil
	case "vdev":
		if val == "" {
			return PortArg{}, errors.New("empty vdev")
		}
		return PortArg{Vdev: val}, nil
	case "port":
		id, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return PortArg{}, err
		}
		return PortArg{PortID: &id}, nil
	default:
		return PortArg{}, fmt.Errorf("unknown selector %q", key)
	}
}

// parseSteer is the same grammar as upfd -steer.
func parseSteer(spec string) (steer.Hash, error) {
	var h steer.Hash
	seen := map[string]bool{}
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return h, fmt.Errorf("%q is not key=value", kv)
		}
		if seen[k] {
			return h, fmt.Errorf("%s is given twice", k)
		}
		seen[k] = true
		var err error
		switch k {
		case "key":
			h.Key, err = hex.DecodeString(strings.ReplaceAll(v, ":", ""))
		case "index-bits":
			h.IndexBits, err = strconv.Atoi(v)
		case "v4-offset":
			h.V4Offset, err = strconv.Atoi(v)
		case "v6-offset":
			h.V6Offset, err = strconv.Atoi(v)
		case "v6-prefix":
			h.V6PrefixBits, err = strconv.Atoi(v)
		case "teid-offset":
			h.TEIDOffset, err = strconv.Atoi(v)
		default:
			return h, fmt.Errorf("unknown key %q", k)
		}
		if err != nil {
			return h, fmt.Errorf("%s: %w", k, err)
		}
	}
	for _, k := range []string{"key", "index-bits", "v4-offset", "v6-offset", "v6-prefix"} {
		if !seen[k] {
			return h, fmt.Errorf("%s is required", k)
		}
	}
	if _, err := steer.NewTEIDCodec(h); err != nil {
		return h, err
	}
	return h, nil
}

func hashFieldsFor(cfg Config) uint64 {
	if cfg.HashFieldsSet {
		return cfg.HashFields
	}
	if cfg.Direction == "n3" {
		return rssGTPU
	}
	hf := rssIPv4 | rssIPv6 | rssL3DstOnly
	switch cfg.Hash.V6PrefixBits {
	case 32:
		hf |= rssPre32
	case 40:
		hf |= rssPre40
	case 48:
		hf |= rssPre48
	case 56:
		hf |= rssPre56
	case 64:
		hf |= rssPre64
	case 96:
		hf |= rssPre96
	case 128:
	default:
		panic("validated V6PrefixBits")
	}
	return hf
}

func retaFor(indexBits, queues int) []uint32 {
	n := 1 << indexBits
	reta := make([]uint32, n)
	for i := range reta {
		reta[i] = uint32(i % queues)
	}
	return reta
}

// buildFlows creates the deterministic corpus. N6 flows vary the destination
// address inside the hashed prefix; N3 flows vary the GTP-U TEID.
func buildFlows(cfg Config) ([]Flow, error) {
	if cfg.Direction == "n3" {
		flows := make([]Flow, cfg.Flows)
		for i := range flows {
			// Keep two flows on one TEID with different inner packets: a NIC
			// that hashed the inner tuple would send them to different queues,
			// while a TEID-only RSS configuration keeps both on one queue.
			teid := uint32(0x10000000 + i)
			if i == 1 {
				teid = 0x10000000
			} else if i > 1 {
				teid = 0x10000000 + uint32(i-1)
			}
			pkt, err := buildN3Packet(cfg.Family, teid, i)
			if err != nil {
				return nil, err
			}
			index := cfg.Hash.TEIDIndex(teid)
			flows[i] = Flow{
				Name: fmt.Sprintf("teid-%08x-%d", teid, i), Key: fmt.Sprintf("teid=%08x", teid),
				Packet: pkt, Index: index, Queue: int(index) % cfg.Queues, TEID: teid,
			}
		}
		return flows, nil
	}
	addrs, err := flowAddresses(cfg.Hash, cfg.Family, cfg.Flows)
	if err != nil {
		return nil, err
	}
	flows := make([]Flow, len(addrs))
	for i, addr := range addrs {
		pkt, err := buildN6Packet(cfg.Family, addr, i)
		if err != nil {
			return nil, err
		}
		index := cfg.Hash.Index(addr)
		flows[i] = Flow{
			Name: fmt.Sprintf("dst-%s", addr), Key: addr.String(),
			Packet: pkt, Index: index, Queue: int(index) % cfg.Queues, Addr: addr,
		}
	}
	return flows, nil
}

func flowAddresses(h steer.Hash, family string, count int) ([]netip.Addr, error) {
	out := make([]netip.Addr, count)
	if family == "v4" {
		for i := range out {
			if i >= 65024 {
				return nil, errors.New("too many IPv4 flows")
			}
			a := netip.AddrFrom4([4]byte{10, 45, byte(i / 254), byte(i%254 + 1)})
			out[i] = a
		}
		return out, nil
	}
	prefixBytes := h.V6PrefixBits / 8
	if prefixBytes < 4 {
		return nil, fmt.Errorf("IPv6 prefix /%d has no room for a flow address corpus", h.V6PrefixBits)
	}
	for i := range out {
		b := [16]byte{0x20, 0x01}
		// Vary bytes inside the hashed prefix, never the interface identifier:
		// two addresses of one UE share the prefix and must share the queue.
		v := uint64(i + 1)
		for pos := prefixBytes - 1; pos >= 2; pos-- {
			b[pos] = byte(v)
			v >>= 8
		}
		if v != 0 {
			return nil, fmt.Errorf("IPv6 /%d prefix cannot name %d distinct flow addresses", h.V6PrefixBits, count)
		}
		out[i] = netip.AddrFrom16(b)
	}
	return out, nil
}

func buildN6Packet(family string, dst netip.Addr, flow int) ([]byte, error) {
	src := netip.MustParseAddr("192.0.2.10")
	if family == "v6" {
		src = netip.MustParseAddr("2001:db8::1")
	}
	payload := []byte(fmt.Sprintf("%s-%d", qualifyPayloadPrefix, flow))
	udp := udpDatagram(src, dst, 10000+uint16(flow), 53, payload, family == "v6")
	if family == "v4" {
		return ethernet(0x0800, ipv4Datagram(src, dst, 17, udp)), nil
	}
	return ethernet(0x86dd, ipv6Datagram(src, dst, 17, udp)), nil
}

func buildN3Packet(family string, teid uint32, flow int) ([]byte, error) {
	innerPayload := []byte(fmt.Sprintf("%s-inner-%d", qualifyPayloadPrefix, flow))
	innerSrc := netip.MustParseAddr("10.45.0.1")
	innerDst := netip.MustParseAddr("10.45.0.2")
	inner := ipv4Datagram(innerSrc, innerDst, 17, udpDatagram(innerSrc, innerDst, 20000+uint16(flow), 53, innerPayload, false))
	gtpu := make([]byte, 8+len(inner))
	gtpu[0], gtpu[1] = 0x30, 0xff
	binary.BigEndian.PutUint16(gtpu[2:4], uint16(len(inner)))
	binary.BigEndian.PutUint32(gtpu[4:8], teid)
	copy(gtpu[8:], inner)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("192.0.2.2")
	if family != "v4" {
		return nil, errors.New("N3 qualification currently uses IPv4 outer headers")
	}
	udp := udpDatagram(src, dst, 2152, 2152, gtpu, false)
	return ethernet(0x0800, ipv4Datagram(src, dst, 17, udp)), nil
}

func ethernet(etherType uint16, payload []byte) []byte {
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[14:], payload)
	return frame
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4Datagram(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	ip := make([]byte, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], 1)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], src.Unmap().AsSlice())
	copy(ip[16:20], dst.Unmap().AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip[:20]))
	copy(ip[20:], payload)
	return ip
}

func ipv6Datagram(src, dst netip.Addr, next uint8, payload []byte) []byte {
	ip := make([]byte, 40+len(payload))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(payload)))
	ip[6] = next
	ip[7] = 64
	copy(ip[8:24], src.Unmap().AsSlice())
	copy(ip[24:40], dst.Unmap().AsSlice())
	copy(ip[40:], payload)
	return ip
}

func udpDatagram(src, dst netip.Addr, sport, dport uint16, payload []byte, ipv6 bool) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	if ipv6 {
		pseudo := make([]byte, 40+len(udp))
		copy(pseudo[0:16], src.Unmap().AsSlice())
		copy(pseudo[16:32], dst.Unmap().AsSlice())
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
		pseudo[39] = 17
		copy(pseudo[40:], udp)
		sum := checksum(pseudo)
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(udp[6:8], sum)
	}
	return udp
}

func dryRun(cfg Config) (Report, error) {
	flows, err := buildFlows(cfg)
	if err != nil {
		return Report{}, err
	}
	report := baseReport(cfg)
	report.DryRun = true
	for _, f := range flows {
		report.Flows = append(report.Flows, FlowResult{
			Name: f.Name, Key: f.Key, PredictedIndex: f.Index, PredictedQueue: f.Queue,
			Pass: true,
		})
	}
	return report, nil
}

func baseReport(cfg Config) Report {
	return Report{
		Direction: cfg.Direction, Family: cfg.Family, Queues: cfg.Queues,
		IndexBits: cfg.Hash.IndexBits, KeyBytes: len(cfg.Hash.Key),
		V4Offset: cfg.Hash.V4Offset, V6Offset: cfg.Hash.V6Offset,
		V6PrefixBits: cfg.Hash.V6PrefixBits, TEIDOffset: cfg.Hash.TEIDOffset,
		HashFields: hashFieldsFor(cfg),
	}
}

func writeReport(w io.Writer, report Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
