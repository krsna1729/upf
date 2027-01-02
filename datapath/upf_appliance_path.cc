// SPDX-License-Identifier: BSD-3-Clause
#include "upf_appliance.h"

#include <algorithm>
#include <array>
#include <cstring>
#include "upf_appliance_frame.h"
#include "gtpu_admission.h"
#include "packet_mutation.h"
#include "packet_reshape.h"
#include "route/forward.h"
#include "utils/time.h"

using namespace upf::appliance;
namespace gtpu = upf::datapath;
namespace route = bess::route;
namespace meter = bess::meter;
namespace classifier = bess::classifier;
namespace {
constexpr size_t kBurst = bess::PacketBatch::kMaxBurst;
bool Active(const FrameState &s) { return s.lane == Lane::kUl || s.lane == Lane::kDl; }
std::span<const uint8_t> Bytes(bess::PacketRef p) {
  return {p.head_data<const uint8_t *>(), p.head_len()};
}
// ARP, or a Neighbor Solicitation or Advertisement: what SlowIngress takes.
bool IsNeighborFrame(uint16_t ether_type, const uint8_t *frame, size_t length) {
  return ether_type == bess::utils::Ethernet::kArp ||
         (ether_type == bess::utils::Ethernet::kIpv6 && length > 54 &&
          frame[20] == route::kIpv6NextHeaderIcmpv6 && (frame[54] == 135 || frame[54] == 136));
}
}

void UpfAppliance::ProcessBatch(Context *ctx, bess::PacketBatch *batch) {
  const size_t n = batch->cnt();
  State states[kBurst]{};
  gtpu::ParsedGtpu parsed[kBurst]{};
  uint64_t values[kBurst];
  uint64_t candidates = 0, markers = 0;
  const uint16_t ingress = ctx->current_igate;
  auto &reassembler = reassembly_[ctx->wid.value()];
  reassembler.BeginBatch(ctx->current_tsc);
  const upf::pb::UpfApplianceMarkerInput *marker = nullptr;
  for (const auto &m : marker_inputs_) if (m.ingress_gate() == ingress) { marker = &m; break; }
  bool known_input = marker != nullptr;
  for (const auto &iface : interfaces_) known_input |= iface.ingress_gate == ingress;
  bool report_ready = false;
  const Interface *last = nullptr;  // the previous frame's
  for (size_t i = 0; i < n; ++i) {
    auto &s = states[i];
    if (!known_input) { Drop(s, Reason::kUnknownInput); continue; }
    auto p = batch->packet(i);
    if (p.head_len() < 14) { Drop(s, Reason::kShortEthernet); continue; }
    // Port ingress normally owns the payload exclusively. Shared input needs
    // the same unavoidable copy the graph's Vif/Router make before mutation.
    auto handle = p.handle();
    if (!bess::packet::WritableHead(handle, 14)) { Drop(s, Reason::kNotWritable); continue; }
    batch->handles()[i] = handle;
    p = bess::PacketRef(handle);
    if (marker != nullptr) {
      s.lane = Lane::kTransport;
      s.transport_route_domain = marker->transport_route_domain();
      continue;
    }
    uint16_t vlan = 0;
    auto *data = p.head_data<uint8_t *>();
    auto type = gtpu::GetWire16(data + 12);
    if (type == 0x8100 || type == 0x88a8) {
      if (p.head_len() < 18) { Drop(s, Reason::kBadVlan); continue; }
      vlan = gtpu::GetWire16(data + 14) & 0xfff;
      // Vif removes one tag and preserves the following EtherType.
      std::memmove(data + 4, data, 12);
      p.adj(4);
      data += 4;
      type = gtpu::GetWire16(data + 12);
    }
    if (IsNeighborFrame(type, data, p.head_len())) [[unlikely]] {
      SlowIngress(ctx, p, ingress, vlan, s);
      continue;
    }
    const auto *eth = p.head_data<const bess::utils::Ethernet *>();
    // A burst is mostly for one interface, and no two match one frame (Init).
    if (last == nullptr || last->vlan != vlan || std::memcmp(&last->mac, data, sizeof(last->mac)) != 0)
      last = FindInterface(ingress, vlan, eth->dst_addr);
    s.interface = last;
    if (s.interface == nullptr) {
      if (eth->dst_addr.bytes[0] & 1) PuntGroup(ctx, p, ingress, vlan);
      Drop(s, Reason::kUnknownMac);
      continue;
    }
    s.endpoint_id = s.interface->endpoint_id;
    s.route_domain = s.interface->route_domain;
    s.transport_route_domain = s.interface->transport_route_domain;
    if (s.interface->n6) {
      s.lane = Lane::kDl; s.direction = 1;
      continue;
    }
    bool reassembled = false;
    if (upf::datapath::IsOuterIpv6Fragment(p)) {
      bess::PacketHandle out = nullptr;
      const auto result = reassembler.Process(batch->handles()[i], ctx->current_tsc, &out);
      if (result == upf::datapath::ReassemblyResult::kOwned) {
        s.lane = Lane::kHeld;
        continue;
      }
      if (result == upf::datapath::ReassemblyResult::kDropped) {
        Drop(s, Reason::kReassemblyCopyFailed);
        continue;
      }
      if (result == upf::datapath::ReassemblyResult::kReassembled) {
        batch->handles()[i] = out;
        p = bess::PacketRef(out);
        reassembled = true;  // may no longer fit Linux's port
      }
    }
    switch (gtpu::ParseGtpuAdmission(Bytes(p), p.total_len(), port_, s.endpoint_id, &parsed[i])) {
      case gtpu::GtpuParseKind::kMalformed:
        if (reassembled || !Punt(p, s)) Drop(s, Reason::kMalformedGtpu);
        break;
      case gtpu::GtpuParseKind::kControl:
        // An End Marker is looked up too: its F-TEID's entry names the
        // tunnels it is relayed through (RelayEndMarkers).
        if (parsed[i].info.message_type == gtpu::kGtpuEndMarker) {
          markers |= uint64_t{1} << i;
        }
        report_ready |= ControlGtpu(ctx, p, s); break;
      case gtpu::GtpuParseKind::kGpdu:
        candidates |= uint64_t{1} << i;
        break;
    }
  }
  if (report_ready) gtpu_wakeup_.PostControl(ctx->wid);
  // Exactly one F-TEID bulk admission for this ingress burst, pending entries
  // included in the unknown-tunnel control path rather than admitted.
  const uint64_t hits = (candidates | markers) ? fteids_->LookupBatch(
      reinterpret_cast<const std::byte *>(&parsed[0].key), sizeof(parsed[0]), values, n) : 0;
  for (uint64_t m = candidates; m; m &= m - 1) {
    const size_t i = __builtin_ctzll(m);
    auto &s = states[i];
    auto p = batch->packet(i);
    uint32_t context = 0;
    const uint8_t direction = gtpu::FteidOutputGate((hits & (uint64_t{1} << i)) != 0, values[i], &context);
    if (direction == 2) { ControlGtpu(ctx, p, s); continue; }
    if (!p.is_linear()) { Drop(s, Reason::kNonlinear); continue; }
    const auto &g = parsed[i];
    const auto bytes = Bytes(p);
    if (g.info.tunnel.inner_offset >= bytes.size()) { Drop(s, Reason::kBadInner); continue; }
    const uint8_t version = bytes[g.info.tunnel.inner_offset] >> 4;
    if (version != 4 && version != 6) { Drop(s, Reason::kBadInner); continue; }
    const auto md = gtpu::BuildGtpuDecapMetadata(bytes, g, context);
    // Save the twelve Ethernet octets, which may overlap a later prepend.
    uint8_t macs[12];
    std::memcpy(macs, bytes.data(), sizeof(macs));
    p.adj(g.info.tunnel.inner_offset);
    auto *eth = static_cast<uint8_t *>(p.prepend(14));
    if (!eth) { Drop(s, Reason::kDecapNoRoom); continue; }
    gtpu::WriteDecapsulatedEthernetHeader(eth, macs, version);
    s.fteid_context = md.fteid_context; s.qfi = md.qfi;
    s.direction = direction; s.lane = direction ? Lane::kDl : Lane::kUl;
  }
  bool lanes[2]{};  // most bursts are all uplink or all downlink
  for (size_t i = 0; i < n; ++i) {
    lanes[0] |= states[i].lane == Lane::kUl;
    lanes[1] |= states[i].lane == Lane::kDl;
  }
  if (lanes[0]) ClassifyPdr(batch, states, n, false);
  if (lanes[1]) ClassifyPdr(batch, states, n, true);
  MeterCountRoute(ctx, batch, states, n);
  Transport(batch, states, n);
  Finish(ctx, batch, states, n);
  reassembler.EndBatch();
  if (markers) [[unlikely]] RelayEndMarkers(ctx, markers, hits, values);
}

// TS 29.244 Table 8.2.64-1 NOTE 2: each End Marker on an F-TEID whose entry
// names relays leaves once per relay, rewritten to that tunnel (its TEID,
// from its local address to its peer) and routed in its transport domain like
// the encap's tunnels. The received one was logged and dropped by ControlGtpu.
// The relays are emitted after Finish has emitted the burst, and one packet at
// a time: EmitPacket appends each to its gate's pending batch, behind the
// burst's frames on that gate, whether the burst left through that batch or
// as a whole (EmitBatch's one-gate case, already queued, ogate hooks run).
// So a relay leaves behind the G-PDUs its burst carried ahead of it, as the
// graph's em_relay Queue has them (the next scheduler round).
[[gnu::noinline]] void UpfAppliance::RelayEndMarkers(Context *ctx, uint64_t markers, uint64_t hits,
                                                     const uint64_t *values) {
  bess::PacketBatch out;
  out.clear();
  State states[kBurst]{};
  const auto flush = [&] {
    const size_t k = out.cnt();
    Transport(&out, states, k);
    for (size_t j = 0; j < k; ++j)
      EmitPacket(ctx, out.packet(j), states[j].lane == Lane::kOutput ? states[j].output_gate : DROP_GATE);
    out.clear();
    std::fill_n(states, k, State{});
  };
  for (uint64_t m = markers; m; m &= m - 1) {
    const size_t i = __builtin_ctzll(m);
    const auto *relays = gtpu::FteidRelays(((hits >> i) & 1) != 0, values[i]);
    for (size_t r = 0; relays != nullptr && r < relays->size(); ++r) {
      const auto &relay = (*relays)[r];
      if (static_cast<size_t>(out.cnt()) == kBurst) flush();
      bess::PacketHandle handle =
          current_worker.packet_pool()->Alloc(gtpu::EndMarkerFrameBytes(relay.family));
      if (handle == nullptr) { Count(Reason::kEndMarkerRelayUnsent); continue; }
      // A relay's family and TEID were checked when its entry was decoded
      // (fteid_codec.h), the only cases the writer refuses.
      CHECK(gtpu::WriteEndMarker(bess::PacketRef(handle).head_data<uint8_t *>(), relay.family,
                                 relay.local.data(), relay.peer.data(), relay.teid));
      auto &s = states[out.cnt()];
      s.lane = Lane::kTransport;
      s.transport_route_domain = relay.transport_route_domain;
      out.add(handle);
    }
  }
  if (out.cnt() != 0) flush();
}

[[gnu::noinline]] bool UpfAppliance::Punt(bess::PacketRef p, State &s) {
  const auto &iface = *s.interface;
  if (iface.punt_gate == DROP_GATE ||
      !upf::appliance::IsForOwnStack(
          Bytes(p), p.total_len(),
          std::span<const uint8_t, 4>(reinterpret_cast<const uint8_t *>(&iface.ipv4), 4),
          std::span<const uint8_t, 16>(iface.ipv6.bytes, 16), iface.n6 ? 0 : port_))
    return false;
  Count(Reason::kPunted);
  s.output_gate = iface.punt_gate;
  s.lane = Lane::kOutput;
  return true;
}

[[gnu::noinline]] void UpfAppliance::PuntCopy(Context *ctx, bess::PacketRef p, const Interface &iface) {
  if (iface.punt_gate == DROP_GATE) return;
  const auto handle = p.is_linear() ? current_worker.packet_pool()->Alloc(p.head_len()) : nullptr;
  if (handle == nullptr) { Count(Reason::kPuntCopyFailed); return; }
  bess::PacketRef copy(handle);
  std::memcpy(copy.head_data<uint8_t *>(), p.head_data<const uint8_t *>(), p.head_len());
  Count(Reason::kPunted);
  EmitPacket(ctx, copy, iface.punt_gate);
}

[[gnu::noinline]] void UpfAppliance::PuntGroup(Context *ctx, bess::PacketRef p, uint16_t ingress, uint16_t vlan) {
  const auto bytes = Bytes(p);
  // Any other request is answered here alone.
  const bool announced = upf::appliance::IsArpAnnouncement(bytes);
  bess::packet::ParsedFrame parsed;
  for (const auto &iface : interfaces_)
    if (iface.ingress_gate == ingress && iface.vlan == vlan &&
        (announced || upf::appliance::ParseNotGtpu(bytes, p.total_len(), iface.n6 ? 0 : port_, parsed)))
      PuntCopy(ctx, p, iface);
}

bool UpfAppliance::ControlGtpu(Context *ctx, bess::PacketRef p, State &s) {
  const gtpu::GtpuControlContext c{.port = port_, .recovery_time_stamp = stamp_,
      .errors = errors_.get(), .end_markers = end_markers_.get(), .worker = ctx->wid.value(),
      .echo_responses = echo_responses_.get(), .echo_worker = ctx->wid.value()};
  const auto v = gtpu::AnswerGtpuControl(p, c, [&] { return s.endpoint_id; });
  if (gtpu::IsGtpuReply(v)) { s.lane = Lane::kTransport; return false; }
  // Verdict order is stable in the shared helper; every consumed/drop reason
  // is distinct, and drain_errors/drain_end_markers expose the detailed events.
  switch (v) {
    case gtpu::GtpuControlVerdict::kPeerErrorIndication: Drop(s, Reason::kControlPeerError); break;
    case gtpu::GtpuControlVerdict::kEndMarker: Drop(s, Reason::kControlEndMarker); break;
    case gtpu::GtpuControlVerdict::kPeerEchoResponse: Drop(s, Reason::kControlEchoResponse); break;
    case gtpu::GtpuControlVerdict::kNotLinear: Drop(s, Reason::kControlNonlinear); break;
    case gtpu::GtpuControlVerdict::kMalformed: Drop(s, Reason::kControlMalformed); break;
    case gtpu::GtpuControlVerdict::kNotOurPort: Drop(s, Reason::kControlPort); break;
    case gtpu::GtpuControlVerdict::kUnsupportedType: Drop(s, Reason::kControlType); break;
    case gtpu::GtpuControlVerdict::kZeroTeid: Drop(s, Reason::kControlZeroTeid); break;
    case gtpu::GtpuControlVerdict::kUnsupportedL3: Drop(s, Reason::kControlL3); break;
    case gtpu::GtpuControlVerdict::kNoRoom: Drop(s, Reason::kControlNoRoom); break;
    default: break;
  }
  return v == gtpu::GtpuControlVerdict::kPeerErrorIndication ||
         v == gtpu::GtpuControlVerdict::kEndMarker;
}

void UpfAppliance::ClassifyPdr(bess::PacketBatch *batch, State *states, size_t n, bool dl) {
  auto &pdr = dl ? pdr_dl_ : pdr_ul_;
  std::byte keys[kBurst][kPdrDlBytes];
  uint8_t positions[kBurst];
  classifier::ConcurrentMaskedTable::Match matches[kBurst];
  size_t count = 0;
  for (size_t i = 0; i < n; ++i) {
    auto &s = states[i];
    if (s.lane != (dl ? Lane::kDl : Lane::kUl)) continue;
    const auto pkt = batch->packet(i);
    if (!BuildPdrKey(Bytes(pkt), pkt.total_len(), dl, s.route_domain, s.fteid_context,
                     s.qfi, keys[count], &s.inner)) {
      Drop(s, Reason::kPdrShort); continue;
    }
    positions[count++] = i;
  }
  const uint64_t hits = count ? pdr.table->LookupBatch(
      classifier::ConstBytes(&keys[0][0], sizeof(keys)), sizeof(keys[0]), matches, count) : 0;
  // UpfSessionAppliance: the rule's result id is the session, its version and
  // the action position -- no record, no index; stage-major, so the batch's
  // config lines are fetched together, then bound.
  const ActionConfig *configs[kBurst];
  for (size_t k = 0; k < count; ++k) {
    auto &s = states[positions[k]];
    configs[k] = nullptr;
    if (!(hits & (uint64_t{1} << k))) [[unlikely]] {
      // Only what arrived on N6 as it is: not a tunnel's inner packet, nor one
      // re-injected from a 5G VN.
      const bool whole = dl && s.repass == 0 && s.interface != nullptr && s.interface->n6;
      if (!whole || !Punt(batch->packet(positions[k]), s)) Drop(s, Reason::kPdrMiss);
      continue;
    }
    const auto &match = matches[k];
    if (match.gate == DROP_GATE) { Drop(s, Reason::kPdrDrop); continue; }
    if (match.gate != 0 && match.gate != 1) { Drop(s, Reason::kPdrGate); continue; }
    const uint32_t result = pdr.table->RuleAt(match.rule_id).result_id;
    if (match.gate == kBufferGate) s.lane = Lane::kBuffer;
    if (session_layout_) {
      s.session_id = SessionResource::SessionOf(result);
      s.version = SessionResource::VersionOf(result);
      s.action_index = s.tunnel_action_index = SessionResource::IndexOf(result);
      configs[k] = &sessions_->Config(s.session_id, s.version, s.action_index);
      __builtin_prefetch(configs[k]);
      continue;
    }
    if (match.gate == 1) s.held_pdr_domain = s.route_domain;
    const auto r = pdr.records->Lookup(result);
    const auto *b = reinterpret_cast<const uint8_t *>(r.data());
    s.action_id = gtpu::GetWire32(b);
    s.meters[0] = gtpu::GetWire32(b + 4); s.meters[1] = gtpu::GetWire32(b + 8);
    s.next_hop_id = gtpu::GetWire32(b + 12); s.route_domain = gtpu::GetWire32(b + 16);
    s.packet_rate_id = gtpu::GetWire32(b + 20);
    s.policy_id = dl ? gtpu::GetWire32(b + 24) : 0;
    s.direction = dl ? 1 : 0;
  }
  if (session_layout_)
    for (size_t k = 0; k < count; ++k)
      if (configs[k]) BindSession(states[positions[k]], *configs[k], dl);
}

void UpfAppliance::BindSession(State &s, const ActionConfig &c, bool dl) const noexcept {
  s.action_id = c.action_id;
  s.meters[0] = c.meter[0]; s.meters[1] = c.meter[1];
  s.next_hop_id = c.next_hop_id; s.route_domain = c.route_domain;
  s.policy_id = dl ? c.policy_id : 0;
  s.packet_rate_id = c.cell & ActionConfig::kHasRate ?
      sessions_->Rate(s.session_id, s.version, s.action_index) : 0;
  s.cell = c.cell;
  s.direction = dl ? 1 : 0;
}

// A held frame resumes against its session as it is now (as the graph's
// release re-reads the action): the current version's action with the same
// id, all of it, or nothing -- the session or the action is gone.
bool UpfAppliance::RebindSession(State &s) const noexcept {
  if (s.session_id == 0 || s.session_id > sessions_->limits().capacity) return false;
  const uint8_t version = sessions_->Active(s.session_id);
  if (version == SessionResource::kGone) return false;
  const int index = sessions_->Find(s.session_id, version, s.action_id);
  if (s.action_id == 0 || index < 0) return false;
  s.version = version;
  s.action_index = s.tunnel_action_index = static_cast<uint8_t>(index);
  BindSession(s, sessions_->Config(s.session_id, version, s.action_index), s.direction == 1);
  return true;
}

void UpfAppliance::CountSessions(Context *ctx, bess::PacketBatch *batch, State *states, size_t n) {
  // The matched action's cells in its session's stride: each worker writes
  // its own plane of the change bitmap; the cells themselves are atomic.
  const size_t worker = changes_ul_->workers() == 1 ? 0 : ctx->wid.value();
  const bool shared = changes_ul_->workers() > 1;
  const auto changed_ul = changes_ul_->ForWorker(worker);
  const auto changed_dl = changes_dl_->ForWorker(worker);
  for (size_t i = 0; i < n; ++i) {
    const auto &s = states[i];
    if (!Active(s) || !(s.cell & ActionConfig::kCount)) continue;
    sessions_->Cells(s.session_id, s.cell & ActionConfig::kCellSlot).urr[s.direction].Add(
        IpOctets(batch->packet(i).head_data<const uint8_t *>(), s.inner), ctx->current_ns, shared);
    (s.direction == 0 ? changed_ul : changed_dl).Mark(
        sessions_->CounterSlot(s.session_id, s.cell & ActionConfig::kCellSlot));
  }
}

void UpfAppliance::MeterSessions(bess::PacketBatch *batch, State *states, size_t n, uint64_t now,
    meter::MeterColor *colors, std::array<std::array<uint64_t, 3>, 2> &color_counts) {
  for (size_t level = 0; level != 2; ++level) {
    // The session's own buckets are checked in place; shared meters in one
    // MeterSet batch, read only when a frame names one.
    meter::MeterState *own[kBurst]; uint8_t own_at[kBurst]; size_t owned = 0;
    meter::MeterId ids[kBurst]; uint32_t costs[kBurst];
    meter::MeterColor compact[kBurst]; uint8_t shared_at[kBurst]; size_t shared = 0;
    for (size_t i = 0; i < n; ++i) {
      const auto &s = states[i];
      const uint32_t ref = s.meters[level];
      if (!Active(s) || ref == 0) continue;
      MeterSlot &slot = sessions_->Meter(s.session_id,
          static_cast<uint16_t>((ref & ~uint32_t{ActionConfig::kSharedMeter}) - 1));
      if (ref & ActionConfig::kSharedMeter) {
        shared_at[shared] = i; ids[shared] = meter::MeterId(slot.shared());
        costs[shared] = MeteredOctets(batch->packet(i).head_data<const uint8_t *>(), s.inner, meter_adjust_);
        compact[shared] = colors[i]; ++shared;
        continue;
      }
      own_at[owned] = i; own[owned] = &slot.meter();
      __builtin_prefetch(own[owned], 1);
      ++owned;
    }
    const auto result = [&](State &s, size_t i, meter::MeterColor color) {
      if (color == meter::MeterColor::kRed) {
        ++color_counts[s.direction][2];
        Drop(s, Reason::kMeterRed);
      } else {
        colors[i] = color;
      }
    };
    for (size_t j = 0; j < owned; ++j) {
      const size_t i = own_at[j];
      const uint32_t cost = MeteredOctets(batch->packet(i).head_data<const uint8_t *>(), states[i].inner, meter_adjust_);
      result(states[i], i, own[j]->CheckColorAware(now, cost, colors[i]));
    }
    if (shared == 0) continue;
    const uint64_t found = meter_set_.Read()->CheckBatchColorAware(
        std::span(ids, shared), std::span(costs, shared), std::span(compact, shared), now);
    for (size_t j = 0; j < shared; ++j) {
      auto &s = states[shared_at[j]];
      if (!(found & (uint64_t{1} << j))) Drop(s, Reason::kMeterUnknown);
      else result(s, shared_at[j], compact[j]);
    }
  }
}

void UpfAppliance::CountUsage(Context *ctx, bess::PacketBatch *batch, State *states,
    size_t n, Counters &bank, bool buffer) {
  if (buffer) {
    const auto worker = bank.pages->workers() == 1 ? bess::dataplane::WorkerId(0) : ctx->wid;
    uint32_t counted[kBurst];
    size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
      const auto &s = states[i];
      if (s.lane != Lane::kBuffer || !bank.paged_entries->Lookup(Id(s.action_id))) continue;
      bank.pages->Add(worker, s.action_id,
          IpOctets(batch->packet(i).head_data<const uint8_t *>(), s.inner));
      bool seen = false;
      for (size_t j = 0; j < count; ++j) seen |= counted[j] == s.action_id;
      if (!seen) counted[count++] = s.action_id;
    }
    const bool shared = bank.pages->workers() > 1;
    for (size_t j = 0; j < count; ++j) {
      auto &stamp = bank.pages->Stamp(counted[j]);
      const uint64_t now = ctx->current_ns;
      bool first = false;
      if (!shared) {
        if (stamp.first.load(std::memory_order_relaxed) == 0) {
          stamp.first.store(now, std::memory_order_relaxed);
          first = true;
        }
        stamp.last.store(now, std::memory_order_relaxed);
      } else {
        if (stamp.first.load(std::memory_order_relaxed) == 0) {
          uint64_t empty = 0;
          first = stamp.first.compare_exchange_strong(
              empty, now, std::memory_order_relaxed);
        }
        uint64_t last = stamp.last.load(std::memory_order_relaxed);
        while (last < now &&
               !stamp.last.compare_exchange_weak(last, now, std::memory_order_relaxed)) {}
      }
      if (first) buffer_wakeup_.Post(ctx->wid, counted[j]);
    }
    return;
  }
  // One plane (the default): the module's only worker writes it, whatever its id.
  const auto plane = bank.cells->ForWorker(
      bank.cells->workers() == 1 ? bess::dataplane::WorkerId(0) : ctx->wid);
  const auto changed = (&bank == &counters_dl_ ? changes_dl_ : changes_ul_)->ForWorker(
      bank.cells->workers() == 1 ? 0 : ctx->wid.value());
  uint32_t counted[kBurst];
  size_t count = 0;
  for (size_t i = 0; i < n; ++i) {
    const auto &s = states[i];
    if (!Active(s)) continue;
    if ((&bank == &counters_ul_) != (s.direction == 0)) continue;
    const Id id(s.action_id);
    if (id.value() == 0 || id.value() > capacity_ || !bank.entries->Lookup(id)) continue;
    plane.Add(id.value() - 1, 0, 1);
    plane.Add(id.value() - 1, 1, IpOctets(batch->packet(i).head_data<const uint8_t *>(), s.inner));
    bool seen = false;
    for (size_t j = 0; j < count; ++j) seen |= counted[j] == id.value();
    if (!seen) counted[count++] = id.value();
  }
  const bool shared = bank.cells->workers() > 1;
  for (size_t j = 0; j < count; ++j) {
    auto &stamp = bank.stamps[counted[j] - 1];
    if (!shared) {
      if (stamp.first.load(std::memory_order_relaxed) == 0)
        stamp.first.store(ctx->current_ns, std::memory_order_relaxed);
      stamp.last.store(ctx->current_ns, std::memory_order_relaxed);
    } else {
      if (stamp.first.load(std::memory_order_relaxed) == 0) {
        uint64_t empty = 0;
        stamp.first.compare_exchange_strong(empty, ctx->current_ns,
                                            std::memory_order_relaxed);
      }
      uint64_t last = stamp.last.load(std::memory_order_relaxed);
      while (last < ctx->current_ns &&
             !stamp.last.compare_exchange_weak(last, ctx->current_ns,
                                               std::memory_order_relaxed)) {}
    }
    changed.Mark(counted[j]);
  }
}

void UpfAppliance::MeterCountRoute(Context *ctx, bess::PacketBatch *batch, State *states, size_t n) {
  const auto *set = meter_set_.Read();
  const uint64_t now = meter::MeterNow();
  // At most one reinjection, hence at most two PDR/meter/router passes.
  for (unsigned pass = 0; pass != 2; ++pass) {
    bool buffer = false;
    for (size_t i = 0; i < n; ++i) buffer |= states[i].lane == Lane::kBuffer;
    if (buffer) [[unlikely]] {
      CountUsage(ctx, batch, states, n, buffer_counters_, true);
      for (size_t i = 0; i < n; ++i) if (states[i].lane == Lane::kBuffer) {
        if (Hold(ctx, batch->packet(i), states[i])) states[i].lane = Lane::kHeld;
        else Drop(states[i], Reason::kBufferDropped);
      }
    }
    meter::MeterColor colors[kBurst];
    std::fill_n(colors, n, meter::MeterColor::kGreen);
    std::array<std::array<uint64_t, 3>, 2> color_counts{};
    if (session_layout_) MeterSessions(batch, states, n, now, colors, color_counts);
    else for (size_t level = 0; level != 2; ++level) {
      meter::MeterId ids[kBurst]; uint32_t costs[kBurst];
      meter::MeterColor compact[kBurst]; uint8_t positions[kBurst]; size_t count = 0;
      for (size_t i = 0; i < n; ++i) if (Active(states[i]) && states[i].meters[level]) {
        positions[count] = i; ids[count] = meter::MeterId(states[i].meters[level]);
        costs[count] = MeteredOctets(batch->packet(i).head_data<const uint8_t *>(), states[i].inner, meter_adjust_);
        compact[count] = colors[i]; ++count;
      }
      const uint64_t found = count ? set->CheckBatchColorAware(
          std::span(ids, count), std::span(costs, count), std::span(compact, count), now) : 0;
      for (size_t j = 0; j < count; ++j) {
        auto &s = states[positions[j]];
        if (!(found & (uint64_t{1} << j))) Drop(s, Reason::kMeterUnknown);
        else if (compact[j] == meter::MeterColor::kRed) {
          ++color_counts[s.direction][2];
          Drop(s, Reason::kMeterRed);
        }
        else colors[positions[j]] = compact[j];
      }
    }
    for (size_t i = 0; i < n; ++i) {
      auto &s = states[i];
      if (!Active(s)) continue;
      ++color_counts[s.direction][colors[i] == meter::MeterColor::kYellow ? 1 : 0];
      // Packet-rate policing follows byte meters and precedes URR counting.
      if (s.packet_rate_id && !packet_rates_.Allows(s.packet_rate_id, ctx->current_ns, /*allow_missing=*/false))
        Drop(s, Reason::kPacketRate);
    }
    for (size_t direction = 0; direction < 2; ++direction) {
      for (size_t color = 0; color < 3; ++color) {
        if (color_counts[direction][color] != 0) {
          meter_colors_[direction][color].fetch_add(color_counts[direction][color], std::memory_order_relaxed);
        }
      }
    }
    if (session_layout_) {
      CountSessions(ctx, batch, states, n);
    } else {
      if (color_counts[0][0] + color_counts[0][1]) CountUsage(ctx, batch, states, n, counters_ul_, false);
      if (color_counts[1][0] + color_counts[1][1]) CountUsage(ctx, batch, states, n, counters_dl_, false);
    }
    // tunnel_ids[k]: action-major ATSSS tunnel override (0: the action's own).
    route::NextHopId ids[kBurst]; const route::NextHop *hops[kBurst];
    uint8_t positions[kBurst]; uint32_t tunnel_ids[kBurst]; size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
      auto &s = states[i]; if (!Active(s)) continue;
      uint32_t tunnel_id = 0;
      if (s.direction == 1) {
        const auto selected = upf::atsss::Steer(s.policy_id,
            [&](uint32_t id) { return policies_->Lookup(Id(id)); },
            [&](uint32_t id) { return health_->Lookup(Id(id)); });
        if (selected.verdict == upf::atsss::SteerVerdict::kNoPolicy) { Drop(s, Reason::kNoPolicy); continue; }
        if (selected.verdict == upf::atsss::SteerVerdict::kNoAccess) { Drop(s, Reason::kNoAccess); continue; }
        if (selected.access) {
          s.next_hop_id = selected.access->next_hop_id;
          if (const uint32_t id = selected.access->tunnel_id; id != 0) {
            // Session-major uses a 1-based action position in this version.
            if (session_layout_) s.tunnel_action_index = static_cast<uint8_t>(id - 1);
            else tunnel_id = id;
          }
        }
      }
      positions[count] = i; tunnel_ids[count] = tunnel_id; ids[count++] = route::NextHopId(s.next_hop_id);
    }
    uint64_t found = 0;
    uint16_t l3_offsets[kBurst]{};
    bool ipv6_frames[kBurst]{};
    if (inner_destination_) {
      bool done[kBurst]{};
      for (size_t first = 0; first < count; ++first) {
        if (done[first]) continue;
        const uint32_t domain = states[positions[first]].route_domain;
        std::span<const uint8_t> frames[kBurst];
        size_t lengths[kBurst], order[kBurst];
        size_t group = 0;
        for (size_t k = first; k < count; ++k) {
          if (done[k] || states[positions[k]].route_domain != domain) continue;
          done[k] = true;
          auto p = batch->packet(positions[k]);
          frames[group] = {p.head_data<const uint8_t *>(), p.head_len()};
          lengths[group] = p.total_len();
          order[group++] = k;
        }
        route::FrameRoute routes[kBurst];
        route::ResolveFrames(*router_, route::RouteDomainId(domain),
            std::span(frames, group), std::span(lengths, group), std::span(routes, group));
        for (size_t j = 0; j < group; ++j) {
          const size_t k = order[j];
          auto &s = states[positions[k]];
          const auto &r = routes[j];
          const auto failure = RouteFailureFor(r.verdict);
          if (failure == RouteFailure::kNone) {
            found |= uint64_t{1} << k;
            hops[k] = r.hop;
            l3_offsets[k] = r.l3_offset;
            ipv6_frames[k] = r.family == route::L3Family::kIpv6;
          } else {
            Drop(s, RouteFailureReason(failure));
          }
        }
      }
    } else {
      found = count ? router_->LookupNextHops(std::span(ids, count), std::span(hops, count)) : 0;
    }
    bool reinject = false;
    for (size_t k = 0; k < count; ++k) {
      const size_t i = positions[k]; auto &s = states[i];
      if (!(found & (uint64_t{1} << k))) {
        if (!inner_destination_) Drop(s, Reason::kNoNextHop);
        continue;
      }
      const auto &hop = *hops[k];
      if (!inner_destination_) {
        if (hop.kind == route::NextHopKind::kLocal) { Drop(s, Reason::kLocalHop); continue; }
        if (hop.neighbor != route::NeighborState::kResolved) { Drop(s, Reason::kUnresolved); continue; }
      }
      auto p = batch->packet(i);
      if (inner_destination_) {
        s.inner = {.offset = l3_offsets[k], .ipv6 = ipv6_frames[k]};
      }
      // Classification checked this header; meters, counters, steering and the
      // buffer, which keeps its parse, do not touch the packet's bytes.
      if (route::WriteForwarded(std::span(p.head_data<uint8_t *>(), p.head_len()),
          s.inner.ipv6 ? route::L3Family::kIpv6 : route::L3Family::kIpv4,
          s.inner.offset, hop) != route::TtlResult::kForward) { Drop(s, Reason::kTtlExpired); continue; }
      const uint32_t gate = hop.egress.value() == 0 ? DROP_GATE : hop.egress.value() - 1;
      const upf::pb::UpfApplianceNextHopClass *cls = nullptr;
      for (const auto &c : next_hop_classes_) if (c.egress_gate() == gate) { cls = &c; break; }
      if (!cls) { Drop(s, Reason::kBadEgress); continue; }
      switch (cls->action()) {
        case upf::pb::UpfApplianceNextHopClass::OUTPUT:
          s.output_gate = cls->output_gate(); s.encap_ipv6 = false; s.lane = Lane::kOutput; break;
        case upf::pb::UpfApplianceNextHopClass::ENCAP: {
          TunnelView tunnel{};  // null addresses: no tunnel
          if (!session_layout_) {
            const Tunnel *t = tunnels_->Lookup(Id(tunnel_ids[k] ? tunnel_ids[k] : s.action_id));
            if (t) tunnel = ViewOf(*t);
          } else if (s.tunnel_action_index < sessions_->limits().max_actions) {
            const auto &c = sessions_->Config(s.session_id, s.version, s.tunnel_action_index);
            if (c.action_id != 0 && c.has_tunnel()) tunnel = c.tunnel_view();
          }
          if (!tunnel.local) { Drop(s, Reason::kNoTunnel); break; }
          if (!Encap(p, tunnel)) { Drop(s, Reason::kEncapFailed); break; }
          s.transport_route_domain = tunnel.transport_route_domain;
          s.encap_ipv6 = tunnel.family == 6;
          if (tunnel.family == 4 && !transport_router_->has_groups())
            s.outer_ipv4 = gtpu::GetWire32(tunnel.peer + 12);
          s.lane = Lane::kTransport; break;
        }
        case upf::pb::UpfApplianceNextHopClass::REINJECT_DL:
          if (s.repass != 0) Drop(s, Reason::kRepassLimit);
          else {
            ++s.repass;
            s.fteid_context = 0;
            s.qfi = 0xff;
            s.lane = Lane::kDl; s.direction = 1; reinject = true;
          }
          break;
        default: Drop(s, Reason::kBadEgress); break;
      }
    }
    if (!reinject) break;
    ClassifyPdr(batch, states, n, true);
  }
}

bool UpfAppliance::Encap(bess::PacketRef p, const TunnelView &t) const {
  if (!p.is_linear() || p.total_len() < 34) return false;
  const auto *frame = p.head_data<const uint8_t *>();
  const auto ether = gtpu::GetWire16(frame + 12);
  const auto *ip = frame + 14;
  const size_t available = p.total_len() - 14;
  size_t length = 0; uint8_t traffic_class = 0;
  if (ether == 0x0800) {
    if ((ip[0] >> 4) != 4) return false;
    const size_t header = size_t(ip[0] & 15) * 4;
    length = gtpu::GetWire16(ip + 2);
    if (header < 20 || header > available || length < header || length > available) return false;
    traffic_class = ip[1];
  } else if (ether == 0x86dd) {
    if (available < 40 || (ip[0] >> 4) != 6) return false;
    length = size_t{40} + gtpu::GetWire16(ip + 4);
    if (length > available) return false;
    traffic_class = uint8_t((ip[0] & 15) << 4 | ip[1] >> 4);
  } else return false;
  const size_t outer_bytes = gtpu::GtpOuterHeaderBytes(t.family, t.has_qfi);
  if (!outer_bytes) return false;
  if (p.total_len() > 14 + length) p.trim(p.total_len() - 14 - length);
  const uint16_t source = src_port_ ? src_port_ : bess::tunnel::FlowEntropyPort(Bytes(p));
  p.adj(14);
  auto *out = static_cast<uint8_t *>(p.prepend(outer_bytes));
  return out && gtpu::WriteGtpOuterHeaders(out, t.family, t.local, t.peer, t.teid,
      source, dst_port_, t.has_qfi, t.qfi, t.pdu_type, t.marking, traffic_class, length);
}

void UpfAppliance::Finish(Context *ctx, bess::PacketBatch *batch, State *states, size_t n) {
  gate_idx_t gates[kBurst];
  std::array<bess::PacketHandle, kBurst * (upf::datapath::kMaxIpv6Fragments - 1)> extras;
  std::array<gate_idx_t, kBurst * (upf::datapath::kMaxIpv6Fragments - 1)> extra_gates;
  size_t extra_count = 0;
  size_t keep = 0;
  for (size_t i = 0; i < n; ++i) {
    if (states[i].lane == Lane::kHeld) continue;
    gate_idx_t gate = states[i].lane == Lane::kOutput ? states[i].output_gate : DROP_GATE;
    if (states[i].lane == Lane::kOutput && states[i].encap_ipv6 &&
        batch->packet(i).total_len() > size_t{14} + outer_mtu_) {
      bess::PacketHandle frags[upf::datapath::kMaxIpv6Fragments];
      size_t count = 0;
      if (!upf::datapath::FragmentIpv6(batch->handles()[i],
                                       current_worker.packet_pool()->pool(),
                                       outer_mtu_, upf::datapath::NextIpv6FragmentId(),
                                       frags, std::size(frags), &count) ||
          count == 0) {
        gate = DROP_GATE;
      } else {
        batch->handles()[i] = frags[0];
        for (size_t f = 1; f < count; ++f) {
          if (extra_count < extras.size()) {
            extras[extra_count] = frags[f];
            extra_gates[extra_count++] = gate;
          } else {
            bess::PacketFree(frags[f]);
          }
        }
      }
    }
    batch->handles()[keep] = batch->handles()[i];
    gates[keep++] = gate;
  }
  batch->set_cnt(keep);
  if (keep) EmitBatch(ctx, batch, gates);
  for (size_t e = 0; e < extra_count; ++e) {
    EmitPacket(ctx, bess::PacketRef(extras[e]), extra_gates[e]);
  }
}
void UpfAppliance::Resume(Context *ctx, bess::PacketBatch *batch, State *states, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    auto &s = states[i];
    s.lane = s.direction ? Lane::kDl : Lane::kUl;
    if (session_layout_ && !RebindSession(s)) Drop(s, Reason::kSessionGone);
  }
  if (!session_layout_ && packet_rates_.capacity()) {
    // A held packet can outlive the quota it arrived with, including ID reuse.
    // Resolve the current rule for its action before charging any allowance.
    uint32_t previous[kBurst];
    for (size_t i = 0; i < n; ++i) {
      previous[i] = states[i].action_id;
      states[i].route_domain = states[i].held_pdr_domain;
    }
    ClassifyPdr(batch, states, n, false);
    ClassifyPdr(batch, states, n, true);
    for (size_t i = 0; i < n; ++i) {
      auto &s = states[i];
      if (s.lane == Lane::kDrop) continue;
      if (s.action_id != previous[i]) Drop(s, Reason::kSessionGone);
      else if (s.lane == Lane::kBuffer) s.lane = s.direction ? Lane::kDl : Lane::kUl;
    }
  }
  MeterCountRoute(ctx, batch, states, n);
  Transport(batch, states, n);
  Finish(ctx, batch, states, n);
}
