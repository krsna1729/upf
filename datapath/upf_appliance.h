// SPDX-License-Identifier: BSD-3-Clause
#ifndef UPF_DATAPATH_UPF_APPLIANCE_H_
#define UPF_DATAPATH_UPF_APPLIANCE_H_

#include <array>
#include <atomic>
#include <memory>
#include <span>
#include <string>
#include <vector>
#include "utils/logging.h"
#include "module.h"
#include "report_wakeup.h"
#include "pb/module_msg.pb.h"
#include "upf_datapath.pb.h"
#include "ipv6_frag.h"
#include "arp_responder_resource.h"
#include "atsss_select.h"
#include "fteid_resource.h"
#include "packet_rate.h"
#include "gtpu_control.h"
#include "classifier/concurrent_masked.h"
#include "classifier/masked_rule_resource.h"
#include "classifier/record_arena.h"
#include "dataplane/action_id.h"
#include "dataplane/slot_resource.h"
#include "dataplane/slot_table.h"
#include "framework/memory_scope.h"
#include "framework/resource_bindings.h"
#include "meter/meter_resource.h"
#include "rcu/rcu_ptr.h"
#include "route/router.h"
#include "stats/keyed_counters.h"
#include "stats/metric_registry.h"
#include "utils/dpdk_memory.h"
#include "counter_ids.h"
#include "upf_appliance_sessions.h"
#include "counter_changes.h"
#include "appliance_routing.h"

namespace upf::appliance {
using Id = bess::dataplane::ActionId;
using bess::framework::Sized;
struct CounterEntry {};
struct Counters {
  Sized<bess::dataplane::SlotTable<Id, CounterEntry>> entries;
  Sized<bess::dataplane::SlotTable<Id, CounterEntry, true>> paged_entries;
  Sized<BufferCounterPages> pages;
  Sized<bess::stats::KeyedCounters> cells;
  bess::framework::MemoryLease stamps_lease, live_lease;
  bess::utils::DpdkArray<Stamps> stamps;
  std::unique_ptr<LiveIds> live;  // the ids `entries` holds, walked by get_counts
  std::unique_ptr<bess::dataplane::Resource> resource;
};
struct Pdr {
  bess::framework::MemoryLease table_lease, records_lease;
  std::shared_ptr<bess::classifier::ConcurrentMaskedTable> table;
  std::shared_ptr<bess::classifier::RecordArena> records;
  std::unique_ptr<bess::classifier::MaskedRuleResource> resource;
};
struct Interface {
  uint16_t ingress_gate = 0, output_gate = 0, vlan = 0, id = 0;
  gate_idx_t punt_gate = DROP_GATE;
  bool n6 = false;
  uint32_t endpoint_id = 0, route_domain = 0, transport_route_domain = 0;
  bess::utils::Ethernet::Address mac;
  bess::utils::be32_t ipv4{};
  bess::utils::Ipv6Address ipv6{};
};
enum class Lane : uint8_t { kDrop, kUl, kDl, kTransport, kOutput, kBuffer, kHeld };
struct FrameState {
  Lane lane = Lane::kDrop;
  uint8_t qfi = 0xff, direction = 0, repass = 0;
  uint32_t packet_rate_id = 0;
  const Interface *interface = nullptr;
  uint32_t endpoint_id = 0, fteid_context = 0;
  uint32_t route_domain = 0, transport_route_domain = 0;
  // meters[]: MeterIds (UpfAppliance) or ActionConfig meter slot refs
  // (UpfSessionAppliance).
  uint32_t action_id = 0, meters[2]{}, next_hop_id = 0, policy_id = 0;
  // UpfSessionAppliance: the matched PDR's session, the version its result
  // named and the action position in it; the tunnel's position (ATSSS may
  // pick another); ActionConfig::cell.
  uint32_t session_id = 0;
  uint8_t version = 0, action_index = 0, tunnel_action_index = 0, cell = 0;
  PdrL3 inner;
  gate_idx_t output_gate = DROP_GATE;
  uint32_t held_pdr_domain = 0;  // masked appliance: domain before the PDR result
  // The peer encap wrote an outer IPv4 header to (host order), for the transport
  // router; zero: that header is parsed.
  uint32_t outer_ipv4 = 0;
  bool encap_ipv6 = false;       // the packet carries an outer IPv6 header from encap
};
// Stable operational reason ids; consumed control frames are counted too.
enum class Reason : size_t {
  kUnknownInput, kShortEthernet, kUnknownMac, kBadVlan, kNotWritable,
  kMalformedGtpu, kNonlinear, kBadInner, kDecapNoRoom,
  kPdrShort, kPdrMiss, kPdrDrop, kPdrGate, kMeterUnknown, kMeterRed,
  kNoPolicy, kNoAccess, kNoNextHop, kUnresolved, kLocalHop, kRouterMalformed,
  kTtlExpired, kBadEgress, kRepassLimit, kNoTunnel, kEncapFailed,
  kTransportNotIp, kTransportMalformed, kTransportFragment, kTransportFamily,
  kTransportLinkScope, kTransportNoRoute, kTransportUnresolved,
  kTransportLocal, kTransportTtl, kTransportEgress,
  kControlPeerError, kControlEndMarker, kControlNonlinear, kControlMalformed,
  kControlPort, kControlType, kControlZeroTeid, kControlL3, kControlNoRoom,
  kArpShort, kArpNotRequest, kArpUnknown, kNdUnknown, kNeighborInputFull,
  kNeighborTxFull, kNeighborAlloc, kNeighborPublish, kBufferEvicted,
  kBufferExpired, kBufferDropped, kBufferRequestFull, kBufferStateFull,
  kNeighborConsumed,
  // Not a packet: an End Marker relay no packet buffer was left for.
  kEndMarkerRelayUnsent,
  kSessionGone,
  kControlEchoResponse,
  kPacketRate,
  kReassemblyCopyFailed,
  // Not dropped: handed to Linux, whole or as a copy.
  kPunted,
  kPuntCopyFailed,
  kCount
};
inline Reason RouteFailureReason(RouteFailure failure) {
  switch (failure) {
    case RouteFailure::kUnresolved:
      return Reason::kUnresolved;
    case RouteFailure::kLocalHop:
      return Reason::kLocalHop;
    case RouteFailure::kTtlExpired:
      return Reason::kTtlExpired;
    case RouteFailure::kBadEgress:
      return Reason::kBadEgress;
    case RouteFailure::kNoNextHop:
      return Reason::kNoNextHop;
    case RouteFailure::kRouterMalformed:
      return Reason::kRouterMalformed;
    case RouteFailure::kNone:
      break;
  }
  return Reason::kRouterMalformed;
}
}  // namespace upf::appliance

// UpfAppliance runs the owned masked layout; UpfSessionAppliance (below) is
// the same module with the session-major layout. A class declares its tables
// statically, so the layout is the class, not an argument.
class UpfAppliance : public Module {
 public:
  static const gate_idx_t kNumIGates = MAX_GATES;
  static const gate_idx_t kNumOGates = MAX_GATES;
  // Shared state any worker updates, unless `meter.worker_exclusive` makes
  // each meter one worker's: then every packet naming that meter must reach
  // that worker.
  static ModuleCapabilities Capabilities(const upf::pb::UpfApplianceArg &arg) {
    if (arg.meter().worker_exclusive())
      return {ModuleCapabilities::State::kPerWorker, ModuleCapabilities::FlowAffinity::kRequired};
    return {ModuleCapabilities::State::kShared, ModuleCapabilities::FlowAffinity::kNone};
  }
  static const ResourceTables resource_tables;
  static const Commands cmds;
  UpfAppliance();
  ~UpfAppliance() override;
  CommandResponse Init(const upf::pb::UpfApplianceArg &arg);
  void DeInit() override;
  int OnEvent(bess::Event event) override;
  void ProcessBatch(Context *, bess::PacketBatch *) override;
  struct task_result RunTask(Context *, bess::PacketBatch *, void *) override;
  std::string GetDesc() const override;
  CheckConstraintResult CheckModuleConstraints() const override;
  CommandResponse CommandGetCounts(const upf::pb::UrrCountCommandGetCountsArg &);
  CommandResponse CommandGetChanges(const upf::pb::UrrCountCommandGetChangesArg &);
  CommandResponse CommandGetStatus(const upf::pb::PacketRateCommandGetStatusArg &);
  CommandResponse CommandDrainErrors(const upf::pb::GtpuResponderCommandDrainErrorsArg &);
  CommandResponse CommandDrainEndMarkers(const upf::pb::GtpuResponderCommandDrainEndMarkersArg &);
  CommandResponse CommandDrainEchoResponses(const upf::pb::GtpuResponderCommandDrainEchoResponsesArg &);
  CommandResponse CommandRelease(const bess::pb::PacketStoreCommandReleaseArg &);
  CommandResponse CommandDrop(const bess::pb::PacketStoreCommandDropArg &);
  CommandResponse CommandClear(const bess::pb::PacketStoreCommandClearArg &);
  CommandResponse CommandClearTracked(const bess::pb::PacketStoreCommandClearArg &);
  CommandResponse CommandClearStatus(const bess::pb::PacketStoreCommandClearArg &);
  CommandResponse CommandSelfTest(const bess::pb::EmptyArg &);
  CommandResponse CommandGetDrops(const bess::pb::EmptyArg &);
  CommandResponse CommandGetNeighbors(const bess::pb::EmptyArg &);
  CommandResponse CommandGetTransportNeighbors(const bess::pb::EmptyArg &);

 protected:
  explicit UpfAppliance(bool session_layout);

 private:
  upf::datapath::ReportWakeup buffer_wakeup_;
  upf::datapath::ReportWakeup gtpu_wakeup_;
  using State = upf::appliance::FrameState;
  using Reason = upf::appliance::Reason;
  using Id = upf::appliance::Id;
  // A command/tick can count alongside the one worker.
  void Count(Reason reason, uint64_t n = 1) noexcept {
    reasons_[static_cast<size_t>(reason)].fetch_add(n, std::memory_order_relaxed);
  }
  void Drop(State &s, Reason r) noexcept { Count(r); s.lane = upf::appliance::Lane::kDrop; }
  CommandResponse InitResources(const upf::pb::UpfApplianceArg &);
  void ReleaseResources();
  CommandResponse InitSlow(const upf::pb::UpfApplianceArg &);
  void ReleaseSlow();
  // Called after VLAN stripping, before destination MAC admission. True means
  // handled (answer/output, resolver consume/drop); false is ordinary IP/data.
  bool SlowIngress(Context *, bess::PacketRef, uint16_t ingress, uint16_t vlan, State &);
  bool ControlGtpu(Context *, bess::PacketRef, State &);
  // The Linux handoff. All of it runs on frames already bound for a drop, or on
  // ARP and ND; a frame that matches a tunnel or a PDR never reaches it.
  // Punt sends a frame for its interface's own address to the punt gate; false:
  // not one, or the interface has none. PuntCopy sends a copy.
  bool Punt(bess::PacketRef, State &);
  void PuntCopy(Context *, bess::PacketRef, const upf::appliance::Interface &);
  // A copy of a multicast or broadcast frame to each interface it reached: IP
  // that is not GTP-U, an ARP reply or a gratuitous ARP request.
  void PuntGroup(Context *, bess::PacketRef, uint16_t ingress, uint16_t vlan);
  void Transport(bess::PacketBatch *, State *, size_t);
  // The relays of the burst's End Markers (`markers`, positions in the burst
  // whose F-TEID lookup is hits/values), as new frames through Transport,
  // emitted after the burst's own frames.
  void RelayEndMarkers(Context *, uint64_t markers, uint64_t hits, const uint64_t *values);
  void ClassifyPdr(bess::PacketBatch *, State *, size_t, bool downlink);
  void MeterCountRoute(Context *, bess::PacketBatch *, State *, size_t);
  void Finish(Context *, bess::PacketBatch *, State *, size_t);
  void Resume(Context *, bess::PacketBatch *, State *, size_t);
  void CountUsage(Context *, bess::PacketBatch *, State *, size_t,
                  upf::appliance::Counters &, bool buffer);
  // UpfSessionAppliance's stages: the matched config's fields into the frame,
  // a held frame re-bound to its session's current version, and its meters
  // and URR cells.
  void BindSession(State &, const upf::appliance::ActionConfig &, bool dl) const noexcept;
  bool RebindSession(State &) const noexcept;
  void MeterSessions(bess::PacketBatch *, State *, size_t, uint64_t now,
                     bess::meter::MeterColor *colors,
                     std::array<std::array<uint64_t, 3>, 2> &color_counts);
  void CountSessions(Context *, bess::PacketBatch *, State *, size_t);
  CommandResponse InitSessions(const upf::pb::UpfApplianceArg &,
                               const std::function<std::expected<void, std::string>(
                                   bess::dataplane::Resource *)> &enroll);
  CommandResponse SessionSelfTest(const std::array<std::byte, upf::appliance::kPdrUlBytes> &ul_key);
  bool Hold(Context *, bess::PacketRef, const State &);
  CommandResponse InitBuffer(const upf::pb::UpfApplianceArg &);
  void BufferTask(Context *, bess::PacketBatch *);
  void ReleaseBuffer();
  bool Encap(bess::PacketRef, const upf::appliance::TunnelView &) const;
  const upf::appliance::Interface *FindInterface(uint16_t ingress, uint16_t vlan,
      const bess::utils::Ethernet::Address &) const noexcept;

  bess::framework::MemoryLease interfaces_lease_;
  std::vector<upf::appliance::Interface> interfaces_;
  std::vector<upf::pb::UpfApplianceNextHopClass> next_hop_classes_;
  std::vector<upf::pb::UpfApplianceMarkerInput> marker_inputs_;
  uint16_t port_ = 2152, src_port_ = 0, dst_port_ = 2152, outer_mtu_ = 1500;
  int32_t meter_adjust_ = 0;  // UpfApplianceMeterArg.byte_adjust
  bool inner_destination_ = false;
  uint32_t stamp_ = 0;
  size_t capacity_ = 65536;
  std::array<std::atomic<uint64_t>, static_cast<size_t>(Reason::kCount)> reasons_{};
  std::array<std::array<std::atomic<uint64_t>, 3>, 2> meter_colors_{};
  bess::stats::MetricSource meter_metric_;
  bess::framework::Sized<bess::flow::SharedExactIndex> fteids_;
  bess::framework::Sized<upf::datapath::FteidResource> fteid_resource_;
  upf::appliance::Pdr pdr_ul_, pdr_dl_;
  bess::framework::Sized<bess::meter::MeterResource> meters_;
  bess::rcu::RcuPtr<bess::meter::MeterSet> meter_set_{init_context().rcu()};
  upf::appliance::Counters counters_ul_, counters_dl_, buffer_counters_;
  bess::framework::Sized<upf::datapath::CounterChanges> changes_ul_, changes_dl_;
  bess::framework::Sized<bess::dataplane::SlotTable<Id, upf::appliance::Tunnel>> tunnels_;
  std::unique_ptr<bess::dataplane::SlotResource<Id, upf::appliance::Tunnel>> tunnel_resource_;
  // UpfSessionAppliance: pdr_ul_/pdr_dl_ hold only the tables, meters_ the
  // shared meters; the session store drives the tables and F-TEIDs.
  const bool session_layout_;
  bess::framework::Sized<upf::appliance::SessionResource> sessions_;
  PacketRateStore packet_rates_;
  bess::framework::Sized<bess::dataplane::SlotTable<Id, upf::atsss::SteeringPolicy>> policies_;
  bess::framework::Sized<bess::dataplane::SlotTable<Id, upf::atsss::AccessHealth>> health_;
  std::unique_ptr<bess::dataplane::SlotResource<Id, upf::atsss::SteeringPolicy>> policy_resource_;
  std::unique_ptr<bess::dataplane::SlotResource<Id, upf::atsss::AccessHealth>> health_resource_;
  bess::framework::Sized<upf::arp::EntriesResource> entries_;
  bess::framework::Sized<upf::datapath::ErrorIndicationLog> errors_;
  bess::framework::Sized<upf::datapath::EndMarkerLog> end_markers_;
  bess::framework::Sized<upf::datapath::EchoResponseLog> echo_responses_;
  std::array<upf::datapath::Ipv6Reassembler, Worker::kMaxWorkers> reassembly_;
  bess::framework::Sized<bess::route::Router> router_, transport_router_;
  std::vector<bess::framework::ResourceBinding> bindings_;
  std::vector<std::string> registered_;
  struct Slow;
  std::shared_ptr<Slow> slow_;
  struct Buffer;
  std::shared_ptr<Buffer> buffer_;
};

// The session-major profile: one "<module>/sessions" entry per PFCP session
// (upf_appliance_sessions.h) instead of fteids/pdr_*/counters_*/tunnels, and
// "<module>/meters" holds only meters shared across sessions.
class UpfSessionAppliance final : public UpfAppliance {
 public:
  static const ResourceTables resource_tables;
  UpfSessionAppliance() : UpfAppliance(true) {}
};
#endif
