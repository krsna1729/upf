// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/krsna1729/upf/internal/bess"
	"github.com/krsna1729/upf/internal/routing"
)

// The module names the binder looks for (ConfigFromGraph). They are the
// contract between upfd and a graph: the graph is the only description of the
// dataplane, and upfd reads which tables it has from it instead of from flags.
const (
	roleDecap      = "decap0"
	rolePDRUp      = "pdr_ul"
	rolePDRDown    = "pdr_dl"
	roleMetersUp   = "mt_ul"
	roleMetersDown = "mt_dl"
	roleTunnels    = "enc"
	roleRouter     = "rt"
	roleCountUp    = "cnt_ul"
	roleCountDown  = "cnt_dl"
	roleRatesUp    = "pr_ul"
	roleRatesDown  = "pr_dl"
	roleAtsss      = "atsss"
	roleStore      = "buf"
	roleStoreCount = "cnt_buf"
	markerPrefix   = "cp_marker"
)

// TargetKind is what the session compiler writes to.
type TargetKind string

const (
	TargetGraph        TargetKind = "graph"
	TargetAppliance    TargetKind = "appliance"
	TargetSessionMajor TargetKind = "session-major"
)

// BoundRole is one line of the binding: a role, the module that serves it, or
// what its absence turns off.
type BoundRole struct {
	Role   string
	Module string // empty: absent
	Off    string // with Module empty: what the absence turns off
}

// Binding is what ConfigFromGraph read from the graph, beyond the Config.
type Binding struct {
	Target TargetKind
	Roles  []BoundRole
	// MaxDomains bounds the route-domain ids -instances may name.
	MaxDomains uint32
	// Echo is the module whose Echo Response log feeds path monitoring; empty
	// when no module tracks them.
	Echo string
	// MarkerDomains are the transport route domains a routed End Marker and
	// Echo socket exists for, sorted. Config.EndMarker is their base path.
	MarkerDomains []uint32
	digest        string
}

// Digest identifies what decides whether a session compiles: two runs with
// the same digest compile the same sessions the same way. A checkpoint
// written under another digest is not replayed.
func (b Binding) Digest() string { return b.digest }

// WithSteer returns b with its digest extended by the steering hash and
// optional worker layout. These are supplied by flags, not the graph, so they
// extend the graph digest rather than recomputing it from the flag-adjusted
// Config; a checkpoint is replayed only under the same graph binding and
// steering configuration.
func (b Binding) WithSteer(s *Steer) Binding {
	if s == nil {
		return b
	}
	sh := s.Hash
	h := sha256.New()
	fmt.Fprintf(h, "%s|steer:%x|%d|%d|%d|%d|%d",
		b.digest, sh.Key, sh.V4Offset, sh.V6Offset, sh.TEIDOffset, sh.V6PrefixBits, sh.IndexBits)
	if len(s.Workers) != 0 || len(s.WorkerOf) != 0 {
		fmt.Fprintf(h, "|workers:")
		for _, w := range s.Workers {
			fmt.Fprintf(h, "%d:%d,", w.ID, w.Weight)
		}
		fmt.Fprintf(h, "|indexes:")
		for _, slot := range s.WorkerOf {
			fmt.Fprintf(h, "%d,", slot)
		}
	}
	fmt.Fprintln(h)
	b.digest = hex.EncodeToString(h.Sum(nil))[:16]
	return b
}

// The defaults the binder copies, for the tables that report no capacity: a
// graph Meter's (BESS core/modules/meter.cc) and an appliance's meters
// (datapath/upf_datapath.proto UpfApplianceMeterArg).
const (
	graphMeterDefault     = 1024
	applianceTableDefault = 1 << 16
	applianceSessionsMax  = 1<<27 - 1
	atsssPolicyDefault    = 1 << 16
)

// ConfigFromGraph binds the session layer to a graph: which module serves each
// role, the PDR tables' keys, the route mode, the domain bound and the id
// pools. The caller adds what the graph cannot know: the node's identity, the
// F-TEID endpoints, the network instances and next hops, limits and hooks.
func ConfigFromGraph(g bess.Graph) (Config, Binding, error) {
	modules := map[string]bess.GraphModule{}
	var appliances []bess.GraphModule
	for _, m := range g.Modules {
		modules[m.Name] = m
		if m.Class == "UpfAppliance" || m.Class == "UpfSessionAppliance" {
			appliances = append(appliances, m)
		}
	}
	var (
		cfg Config
		b   Binding
		err error
	)
	switch len(appliances) {
	case 0:
		cfg, b, err = bindGraph(g, modules)
	case 1:
		cfg, b, err = bindAppliance(g, appliances[0])
	default:
		return Config{}, Binding{}, fmt.Errorf("graph: %d appliance modules (%s, %s); one runs the user plane",
			len(appliances), appliances[0].Name, appliances[1].Name)
	}
	if err != nil {
		return Config{}, Binding{}, err
	}
	if err := bindMarkers(g, &cfg, &b); err != nil {
		return Config{}, Binding{}, err
	}
	b.digest = digest(cfg, b)
	return cfg, b, nil
}

func bindGraph(g bess.Graph, modules map[string]bess.GraphModule) (Config, Binding, error) {
	b := Binding{Target: TargetGraph}
	required := func(name, class string) (bess.GraphModule, error) {
		m, ok := modules[name]
		if !ok {
			return m, fmt.Errorf("graph: no module %q (%s); upfd binds the session layer to it", name, class)
		}
		if m.Class != class {
			return m, fmt.Errorf("graph: module %q is %s; upfd binds it as %s", name, m.Class, class)
		}
		b.Roles = append(b.Roles, BoundRole{Role: name, Module: name})
		return m, nil
	}
	optional := func(name, class, off string) (string, error) {
		m, ok := modules[name]
		if !ok {
			b.Roles = append(b.Roles, BoundRole{Role: name, Off: off})
			return "", nil
		}
		if m.Class != class {
			return "", fmt.Errorf("graph: module %q is %s; upfd binds it as %s", name, m.Class, class)
		}
		b.Roles = append(b.Roles, BoundRole{Role: name, Module: name})
		return name, nil
	}
	var cfg Config
	if _, err := required(roleDecap, "GtpuDecap"); err != nil {
		return Config{}, b, err
	}
	cfg.GTPUDecap = roleDecap
	for _, d := range []struct {
		dir              *Direction
		pdr, mt, cnt, pr string
	}{
		{&cfg.Up, rolePDRUp, roleMetersUp, roleCountUp, roleRatesUp},
		{&cfg.Down, rolePDRDown, roleMetersDown, roleCountDown, roleRatesDown},
	} {
		pdr, err := required(d.pdr, "WildcardMatch")
		if err != nil {
			return Config{}, b, err
		}
		if d.dir.PDRFields, err = pdrFields(pdr); err != nil {
			return Config{}, b, err
		}
		base := resultSize
		if d.pdr == rolePDRDown {
			base += 4
		}
		if d.dir.ResultOwnerAttr, d.dir.ResultOwnerOffset, err = pdrResultOwner(pdr, base); err != nil {
			return Config{}, b, err
		}
		d.dir.PDRTable = d.pdr
		if _, err := required(d.mt, "Meter"); err != nil {
			return Config{}, b, err
		}
		d.dir.Meters = d.mt
		d.dir.Tunnels = roleTunnels
		if d.dir.Counters, err = optional(d.cnt, "UrrCount", "usage reporting: a URR is refused"); err != nil {
			return Config{}, b, err
		}
		if d.dir.PacketRates, err = optional(d.pr, "PacketRate", "packet-rate QERs are refused"); err != nil {
			return Config{}, b, err
		}
	}
	enc, err := required(roleTunnels, "GtpuEncap")
	if err != nil {
		return Config{}, b, err
	}
	rt, err := required(roleRouter, "Router")
	if err != nil {
		return Config{}, b, err
	}
	b.MaxDomains = routing.MaxDomains
	if mode, _ := argEnum(rt.Arg, "mode"); mode == "ROUTE_MODE_DESTINATION" {
		cfg.RouteMode = RouteByDestination
		b.MaxDomains = max(uint32(argUint(rt.Arg, "max_domains")), 1)
	}
	if cfg.Atsss, err = optional(roleAtsss, "AtsssSteer", "ATSSS: a MAR is refused"); err != nil {
		return Config{}, b, err
	}
	// The compiler writes each MAR access's own tunnel record; the steered
	// packet reaches it only when AtsssSteer writes the record's id into the
	// attribute GtpuEncap reads. Without that, enc keys by action_id and a
	// MAR PDR's packets leave through no tunnel.
	if cfg.Atsss != "" {
		steer, encap := argString(modules[roleAtsss].Arg, "tunnel_attr"), argString(enc.Arg, "tunnel_attr")
		if steer == "" || steer != encap {
			return Config{}, b, fmt.Errorf("graph: %s tunnel_attr %q and %s tunnel_attr %q must name one attribute: a MAR access's tunnel is selected through it",
				roleAtsss, steer, roleTunnels, encap)
		}
	}
	store, err := optional(roleStore, "PacketStore", "buffering: a BUFF rule drops")
	if err != nil {
		return Config{}, b, err
	}
	if store != "" {
		if _, err := required(roleStoreCount, "UrrCount"); err != nil {
			return Config{}, b, fmt.Errorf("%w: the buffering branch counts in front of %q", err, roleStore)
		}
		gate, ok := ogateTo(g, rolePDRDown, roleStoreCount)
		if !ok {
			return Config{}, b, fmt.Errorf("graph: no %s gate leads to %q: a BUFF rule could not reach the store", rolePDRDown, roleStoreCount)
		}
		if storeGate, ok := ogateTo(g, roleStoreCount, store); !ok || storeGate != 0 {
			return Config{}, b, fmt.Errorf("graph: %s gate 0 must lead to %q for buffering", roleStoreCount, store)
		}
		cfg.Buffering = &Buffering{Store: roleStore, Counter: roleStoreCount, Gate: gate}
	}
	for _, track := range []struct {
		flag string
		into *string
		off  string
	}{
		{"track_errors", &cfg.GTPUErrors, "Error Indication Reports"},
		{"track_end_markers", &cfg.GTPUEndMarkers, "End Marker reports: a REEMR URR is refused"},
		{"track_echo_responses", &b.Echo, "GTP-U path monitoring"},
	} {
		name, err := tracker(g, track.flag)
		if err != nil {
			return Config{}, b, err
		}
		*track.into = name
		if name == "" {
			b.Roles = append(b.Roles, BoundRole{Role: track.flag, Off: track.off})
		} else {
			b.Roles = append(b.Roles, BoundRole{Role: track.flag, Module: name})
		}
	}
	actions := []string{roleTunnels + "/tunnels"}
	for _, name := range []string{cfg.Up.Counters, cfg.Down.Counters} {
		if name != "" {
			actions = append(actions, name+"/counters")
		}
	}
	if cfg.Buffering != nil {
		actions = append(actions, roleStoreCount+"/counters", roleStore+"/flows")
	}
	cfg.MaxActions = smallest(g.Capacity, actions)
	if cfg.Atsss != "" {
		cfg.MaxPolicies = smallest(g.Capacity, []string{cfg.Atsss + "/policies"})
		if cfg.MaxPolicies == 0 {
			if capacity := argUint(modules[cfg.Atsss].Arg, "capacity"); capacity != 0 {
				cfg.MaxPolicies = uint32(min(capacity, math.MaxUint32))
			}
		}
		if cfg.MaxPolicies == 0 {
			cfg.MaxPolicies = atsssPolicyDefault
		}
	}
	meters := uint32(math.MaxUint32)
	for _, name := range []string{roleMetersUp, roleMetersDown} {
		c := argUint(modules[name].Arg, "capacity")
		if c == 0 {
			c = graphMeterDefault
		}
		meters = min(meters, uint32(min(c, math.MaxUint32)))
	}
	if rates := smallest(g.Capacity, nonEmpty(cfg.Up.PacketRates+"/rates", cfg.Down.PacketRates+"/rates")); rates != 0 {
		meters = min(meters, rates)
	}
	cfg.MaxMeters = meters
	cfg.MaxTEIDs = smallest(g.Capacity, []string{roleDecap + "/fteids"})
	return cfg, b, nil
}

func bindAppliance(g bess.Graph, m bess.GraphModule) (Config, Binding, error) {
	b := Binding{Target: TargetAppliance, MaxDomains: routing.MaxDomains}
	cfg := Config{Appliance: m.Name}
	cfg.GTPUDecap, cfg.GTPUErrors, cfg.GTPUEndMarkers, cfg.Atsss = m.Name, m.Name, m.Name, m.Name
	if router := argMessage(m.Arg, "router"); argBool(router, "route_by_destination") {
		cfg.RouteMode = RouteByDestination
		b.MaxDomains = max(uint32(argUint(router, "max_domains")), 1)
	}
	for _, d := range []*Direction{&cfg.Up, &cfg.Down} {
		d.PDRTable, d.Meters, d.Counters, d.Tunnels = m.Name, m.Name, m.Name, m.Name
	}
	rates := argUint(m.Arg, "packet_rate_capacity")
	if rates > 1<<20 {
		return Config{}, b, fmt.Errorf("graph: %s packet_rate_capacity %d exceeds 1048576", m.Name, rates)
	}
	cfg.NativePacketRateCapacity = uint32(rates)
	cfg.Buffering = &Buffering{Store: m.Name, Counter: m.Name, Gate: ApplianceBufferGate}
	b.Roles = append(b.Roles, BoundRole{Role: "appliance", Module: m.Name})
	if rates != 0 {
		b.Roles = append(b.Roles, BoundRole{Role: "packet_rates", Module: m.Name})
	} else {
		b.Roles = append(b.Roles, BoundRole{Role: "packet_rates", Off: "packet-rate QERs are refused"})
	}
	if argBool(m.Arg, "track_echo_responses") {
		b.Echo = m.Name
		b.Roles = append(b.Roles, BoundRole{Role: "track_echo_responses", Module: m.Name})
	} else {
		b.Roles = append(b.Roles, BoundRole{Role: "track_echo_responses", Off: "GTP-U path monitoring"})
	}
	if m.Class == "UpfSessionAppliance" {
		b.Target = TargetSessionMajor
		s := argMessage(m.Arg, "session")
		l := SessionLayout{
			MaxSessions: uint32(min(argUint(s, "capacity"), math.MaxUint32)),
			Actions:     int(min(argUint(s, "max_actions"), 1<<16)),
			QERs:        int(min(argUint(s, "max_qers"), 1<<16)),
		}
		// The module's own zero defaults (UpfApplianceSessionArg).
		if l.MaxSessions == 0 {
			l.MaxSessions = applianceTableDefault
		}
		if l.Actions == 0 {
			l.Actions = 4
		}
		if l.QERs == 0 {
			l.QERs = 4
		}
		if l.MaxSessions > applianceSessionsMax || l.Actions > 16 || l.QERs > 16 {
			return Config{}, b, fmt.Errorf("graph: %s session layout %d sessions, %d actions, %d QERs is outside 1..%d, 1..16, 0..16",
				m.Name, l.MaxSessions, l.Actions, l.QERs, applianceSessionsMax)
		}
		cfg.Sessions = &l
		// The session-major module keeps its F-TEID, PDR, meter, counter and
		// tunnel tables inside each session entry rather than registering
		// resources with those capacities. Read the bounds from its arguments:
		// counters.capacity bounds action ids and decap.max_fteids bounds
		// F-TEID records. A session entry holds up to max_qers directional
		// meter ids; a replacement can retain the previous entry's ids until
		// they retire, so size the pool for two entries per session, plus the
		// one-past slot newIDPool numbers ids 1..limit-1.
		actions := argUint(argMessage(m.Arg, "counters"), "capacity")
		if actions == 0 {
			actions = applianceTableDefault
		}
		cfg.MaxActions = uint32(min(actions, math.MaxUint32))
		fteids := argUint(argMessage(m.Arg, "decap"), "max_fteids")
		if fteids == 0 {
			fteids = applianceTableDefault
		}
		cfg.MaxTEIDs = uint32(min(fteids, math.MaxUint32))
		meters := uint64(l.MaxSessions)*2*uint64(l.QERs) + 1
		cfg.MaxMeters = uint32(min(meters, math.MaxUint32))
	} else {
		cfg.MaxActions = smallest(g.Capacity, []string{m.Name + "/counters_ul", m.Name + "/counters_dl",
			m.Name + "/tunnels", m.Name + "/buffer_counters", m.Name + "/flows"})
		meters := argUint(argMessage(m.Arg, "meter"), "capacity")
		if meters == 0 {
			meters = applianceTableDefault
		}
		cfg.MaxMeters = uint32(min(meters, math.MaxUint32))
		cfg.MaxTEIDs = smallest(g.Capacity, []string{m.Name + "/fteids"})
	}
	policies := uint64(smallest(g.Capacity, []string{m.Name + "/policies"}))
	if policies == 0 {
		policies = argUint(argMessage(m.Arg, "atsss"), "capacity")
	}
	if policies == 0 {
		policies = atsssPolicyDefault
	}
	cfg.MaxPolicies = uint32(min(policies, math.MaxUint32))
	return cfg, b, nil
}

// bindMarkers finds the routed End Marker and Echo sockets: the
// UnixSocketPort ports named cp_marker* that a PortInc reads, each at
// "<base>.<transport route domain>".
func bindMarkers(g bess.Graph, cfg *Config, b *Binding) error {
	read := map[string]bool{}
	for _, m := range g.Modules {
		if m.Class == "PortInc" {
			read[argString(m.Arg, "port")] = true
		}
	}
	base := ""
	for _, p := range g.Ports {
		if p.Driver != "UnixSocketPort" || !strings.HasPrefix(p.Name, markerPrefix) || !read[p.Name] {
			continue
		}
		path := argString(p.Arg, "path")
		dot := strings.LastIndexByte(path, '.')
		domain, err := strconv.ParseUint(path[dot+1:], 10, 32)
		if dot <= 0 || err != nil || strconv.FormatUint(domain, 10) != path[dot+1:] {
			return fmt.Errorf("graph: port %s needs a path of the form <base>.<transport route domain>, got %q", p.Name, path)
		}
		if base != "" && path[:dot] != base {
			return fmt.Errorf("graph: port %s path %q does not share the other marker ports' base %q", p.Name, path, base)
		}
		if !argBool(p.Arg, "confirm_connect") {
			return fmt.Errorf("graph: port %s needs confirm_connect: true, so upfd can tell its connection was accepted", p.Name)
		}
		if slices.Contains(b.MarkerDomains, uint32(domain)) {
			return fmt.Errorf("graph: two marker ports for transport route domain %d", domain)
		}
		base = path[:dot]
		b.MarkerDomains = append(b.MarkerDomains, uint32(domain))
	}
	slices.Sort(b.MarkerDomains)
	cfg.EndMarker = base
	if base == "" {
		b.Roles = append(b.Roles, BoundRole{Role: markerPrefix, Off: "End Marker construction and GTP-U path monitoring"})
	} else {
		b.Roles = append(b.Roles, BoundRole{Role: markerPrefix, Module: base + ".*"})
	}
	return nil
}

// pdrFieldNames maps a WildcardMatch field, as the graph declares it, to the
// PDR key field it carries. Packet offsets assume an untagged IPv4 frame.
var pdrFieldNames = map[string]Field{
	"offset:26/4":          SrcIP,
	"offset:30/4":          DstIP,
	"offset:23/1":          Proto,
	"offset:34/2":          SrcPort,
	"offset:36/2":          DstPort,
	"attr:route_domain/4":  RouteDomain,
	"attr:fteid_context/4": FTEIDContext,
	"attr:qfi/1":           QFI,
	"attr:pdr_src_hi/8":    SrcIPHi,
	"attr:pdr_src_lo/8":    SrcIPLo,
	"attr:pdr_dst_hi/8":    DstIPHi,
	"attr:pdr_dst_lo/8":    DstIPLo,
	"attr:pdr_sport/2":     SrcPort,
	"attr:pdr_dport/2":     DstPort,
	"attr:pdr_flow/8":      FlowKey,
}

// pdrResultOwner finds the optional steer_owner result field. The owner is a
// 4-byte RETA index written after the base result record; a graph that does
// not declare it keeps the legacy result width.
func pdrResultOwner(m bess.GraphModule, base int) (string, int, error) {
	list := argList(m.Arg, "result_fields")
	if list == nil {
		return "", 0, nil
	}
	for i := range list.Len() {
		f := list.Get(i).Message()
		if argString(f, "attr_name") != "steer_owner" {
			continue
		}
		if argUint(f, "num_bytes") != 4 {
			return "", 0, fmt.Errorf("graph: %s result field steer_owner must be 4 bytes", m.Name)
		}
		off := int(argUint(f, "value_offset"))
		if off != base {
			return "", 0, fmt.Errorf("graph: %s result field steer_owner at offset %d; want %d after the base result",
				m.Name, off, base)
		}
		return "steer_owner", off, nil
	}
	return "", 0, nil
}

func pdrFields(m bess.GraphModule) ([]Field, error) {
	list := argList(m.Arg, "fields")
	if list == nil || list.Len() == 0 {
		return nil, fmt.Errorf("graph: %s declares no fields", m.Name)
	}
	fields := make([]Field, 0, list.Len())
	for i := range list.Len() {
		f := list.Get(i).Message()
		var key string
		if attr := argString(f, "attr_name"); attr != "" {
			key = fmt.Sprintf("attr:%s/%d", attr, argUint(f, "num_bytes"))
		} else {
			key = fmt.Sprintf("offset:%d/%d", argUint(f, "offset"), argUint(f, "num_bytes"))
		}
		field, ok := pdrFieldNames[key]
		if !ok {
			return nil, fmt.Errorf("graph: %s field %d (%s) is no PDR key field upfd knows", m.Name, i, key)
		}
		fields = append(fields, field)
	}
	return fields, nil
}

// tracker is the one GtpuResponder with the tracking flag set, "" for none.
// The plugin delivers what it tracks only behind GtpuDecap's gate 2.
func tracker(g bess.Graph, flag string) (string, error) {
	var found []string
	for _, m := range g.Modules {
		if m.Class == "GtpuResponder" && argBool(m.Arg, flag) {
			found = append(found, m.Name)
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		if gate, ok := ogateTo(g, roleDecap, found[0]); !ok || gate != 2 {
			return "", fmt.Errorf("graph: %s sets %s but is not behind %s gate 2", found[0], flag, roleDecap)
		}
		return found[0], nil
	}
	return "", fmt.Errorf("graph: %s are all set to %s; one responder tracks them", strings.Join(found, ", "), flag)
}

func ogateTo(g bess.Graph, from, to string) (uint32, bool) {
	for _, e := range g.Connections {
		if e.Upstream == from && e.Downstream == to {
			return e.OGate, true
		}
	}
	return 0, false
}

// smallest is the smallest capacity among the named resources the daemon
// sizes, 0 when it sizes none (the compiler's default applies).
func smallest(capacity map[string]uint64, names []string) uint32 {
	least := uint64(0)
	for _, name := range names {
		if c, ok := capacity[name]; ok && (least == 0 || c < least) {
			least = c
		}
	}
	return uint32(min(least, math.MaxUint32))
}

func nonEmpty(names ...string) []string {
	out := names[:0]
	for _, n := range names {
		if !strings.HasPrefix(n, "/") {
			out = append(out, n)
		}
	}
	return out
}

func digest(cfg Config, b Binding) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%q|%d|%d|%d|%d|%d|%q|%q|%q|%v|%v\n", b.Target, cfg.Appliance, cfg.RouteMode, b.MaxDomains,
		cfg.MaxActions, cfg.MaxPolicies, cfg.MaxMeters, cfg.GTPUErrors, cfg.GTPUEndMarkers, cfg.Atsss, cfg.Up, cfg.Down)
	fmt.Fprintf(h, "%d|%v|%v\n", cfg.MaxTEIDs, cfg.Buffering, cfg.Sessions)
	if cfg.NativePacketRateCapacity != 0 {
		fmt.Fprintf(h, "%d\n", cfg.NativePacketRateCapacity)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// The argument readers: a module applied without an argument, or a field the
// argument leaves unset, reads as the zero value -- the module's own default.

func argField(m protoreflect.Message, name string) (protoreflect.Value, protoreflect.FieldDescriptor, bool) {
	if m == nil {
		return protoreflect.Value{}, nil, false
	}
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil || !m.Has(fd) {
		return protoreflect.Value{}, fd, false
	}
	return m.Get(fd), fd, true
}

func argUint(m protoreflect.Message, name string) uint64 {
	v, fd, ok := argField(m, name)
	if !ok {
		return 0
	}
	switch fd.Kind() {
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
		return v.Uint()
	case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
		protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind:
		return uint64(max(v.Int(), 0))
	}
	return 0
}

func argBool(m protoreflect.Message, name string) bool {
	v, fd, ok := argField(m, name)
	return ok && fd.Kind() == protoreflect.BoolKind && v.Bool()
}

func argString(m protoreflect.Message, name string) string {
	v, fd, ok := argField(m, name)
	if !ok || fd.Kind() != protoreflect.StringKind {
		return ""
	}
	return v.String()
}

func argEnum(m protoreflect.Message, name string) (string, bool) {
	v, fd, ok := argField(m, name)
	if !ok || fd.Kind() != protoreflect.EnumKind {
		return "", false
	}
	ev := fd.Enum().Values().ByNumber(v.Enum())
	if ev == nil {
		return "", false
	}
	return string(ev.Name()), true
}

func argMessage(m protoreflect.Message, name string) protoreflect.Message {
	v, fd, ok := argField(m, name)
	if !ok || fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() {
		return nil
	}
	return v.Message()
}

func argList(m protoreflect.Message, name string) protoreflect.List {
	v, fd, ok := argField(m, name)
	if !ok || !fd.IsList() {
		return nil
	}
	return v.List()
}
